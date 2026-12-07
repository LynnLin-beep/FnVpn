// Package store 是 fnosvpn 的持久化层：SQLite schema 迁移 + 各实体仓储。
//
// 约定：
//   - 私钥/PSK 只以 secrets.Sealer 的密文形式落库（列名带 _enc 后缀），本包不产生明文；
//   - 时间列一律存 Unix 秒（INTEGER），读出时转 time.Unix；
//   - 迁移目录必须是 internal/store/migrations/：//go:embed 不允许跨到上级目录。
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/secrets"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

const (
	// MaxIdx 是隧道编号的产品上限。P1 不做编号压缩整理：一旦分配（且即使释放）
	// 该编号永久占用，因此上限即产品上限（P2 再加整理命令）。
	MaxIdx = 254

	// fwmarkBase 与计划中的分配规则一致：mark = 0x5600 | idx，供 ip rule 按 mark 分流。
	fwmarkBase uint32 = 0x5600
)

var (
	// ErrNotFound 表示目标记录不存在。
	ErrNotFound = errors.New("not found")

	// ErrDuplicate 表示名称冲突（profiles.name 全局唯一；peers 的 (profile_id,name) 唯一）。
	ErrDuplicate = errors.New("名称已存在")

	// ErrNoSealer 表示未配置 Sealer，无法读写封存内容。
	ErrNoSealer = errors.New("store: 未配置 Sealer，无法读写封存规格")

	// ErrIdxExhausted 表示 1..254 的隧道编号已用尽。
	// 文案面向 UI：用户需要"删除闲置实例后重建"这类可操作指引。
	ErrIdxExhausted = errors.New("编号已用尽（隧道编号上限 254 个），请删除闲置实例后重建")

	// errIdxExhausted 是同值的内部别名（与任务说明中的命名保持一致）。
	errIdxExhausted = ErrIdxExhausted
)

type Store struct {
	db *sql.DB
	// sealer 由 SetSealer 在启动时注入，仅 LoadProfileSpec 使用。
	// 不放进 Open 的参数里，是为了让不需要解密的路径（如 doctor）也能只读打开库。
	sealer *secrets.Sealer
}

// Open 打开（必要时创建）SQLite 库。启用 WAL、5s busy_timeout 与外键约束（级联删除依赖它）。
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	dsn := path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// 连接池保持很小：pnOS 上只有一个进程写库，WAL 下单写者足够。
	db.SetMaxOpenConns(4)
	// sql.Open 是惰性的：这里主动探一次，让坏路径/坏 pragma 在 Open 处就暴露。
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: open %s: %w", path, err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// SetSealer 注入主密钥封存器。必须在调用 LoadProfileSpec 之前完成（启动期一次性注入）。
// 传 nil 可显式关闭解密能力（之后 LoadProfileSpec 返回 ErrNoSealer）。
func (s *Store) SetSealer(sl *secrets.Sealer) { s.sealer = sl }

// Migrate 按文件名顺序应用 migrations/*.sql。
//
// 幂等：已登记的版本直接跳过，连续调用两次不产生副作用。
// 原子：每条迁移在**单事务**内执行 SQL 并写入 schema_migrations；任一步失败即回滚，
// 既不留半成品表，也不留版本号（见 store_test.go 的 TestMigrateFailureLeavesNoHalfState）。
func (s *Store) Migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		return fmt.Errorf("store: bootstrap schema_migrations: %w", err)
	}
	names, err := migrationNames()
	if err != nil {
		return err
	}
	for _, name := range names {
		ver, err := migrationVersion(name)
		if err != nil {
			return err
		}
		var applied int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version=?`, ver).Scan(&applied); err != nil {
			return err
		}
		if applied > 0 {
			continue
		}
		body, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		if err := s.applyMigration(ctx, ver, string(body)); err != nil {
			return err
		}
	}
	return nil
}

// applyMigration 在单事务内执行一条迁移并登记版本号。
func (s *Store) applyMigration(ctx context.Context, version int, body string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	// Commit 成功后 Rollback 是空操作；失败路径上它保证不留半成品。
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, body); err != nil {
		return fmt.Errorf("store: migration %04d: %w", version, err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(?,?)`,
		version, time.Now().Unix()); err != nil {
		return fmt.Errorf("store: record migration %04d: %w", version, err)
	}
	return tx.Commit()
}

// migrationNames 返回按文件名升序的迁移文件名（数字前缀即版本号）。
func migrationNames() ([]string, error) {
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return nil, errors.New("store: no migrations embedded")
	}
	sort.Strings(names)
	return names, nil
}

// migrationVersion 从 "0001_init.sql" 取 1。
func migrationVersion(name string) (int, error) {
	prefix, _, ok := strings.Cut(name, "_")
	if !ok {
		return 0, fmt.Errorf("store: bad migration name %q", name)
	}
	ver, err := strconv.Atoi(prefix)
	if err != nil || ver <= 0 {
		return 0, fmt.Errorf("store: bad migration name %q", name)
	}
	return ver, nil
}

// boolInt 把 Go bool 转成 SQLite 的 0/1。
func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// wrapWriteErr 把 SQLite 的约束错误翻译成调用方（API）能分支的哨兵错误：
//   - UNIQUE  → ErrDuplicate（名称冲突在 UI 上要给出"换个名字"）
//   - FOREIGN KEY → ErrNotFound（引用不存在的 profile）
//
// 其余错误原样返回。错误文本里不含任何密钥内容（只可能带列名）。
func wrapWriteErr(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "UNIQUE constraint failed"):
		return fmt.Errorf("%w: %v", ErrDuplicate, err)
	case strings.Contains(msg, "FOREIGN KEY constraint failed"):
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	default:
		return err
	}
}
