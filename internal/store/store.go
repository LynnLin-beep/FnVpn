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
	"sync"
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

	// ErrBusy 表示 SQLite 并发写冲突：SQLITE_BUSY(5)、SQLITE_BUSY_SNAPSHOT(517)、
	// SQLITE_LOCKED(6) 及其扩展码。上层可据此做一次整体重试（读-改-写重放），
	// 或映射成 409。注意 busy_timeout 只对"等锁"有效，对 WAL 下的快照冲突无效 ——
	// 所以写事务必须靠 _txlock=immediate + 这里的判别一起兜住。
	ErrBusy = errors.New("数据库繁忙（并发写冲突），请重试")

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
	// mu 保护它：注入发生在启动期，但读取发生在请求期，两者并发可见性必须成立。
	mu     sync.RWMutex
	sealer *secrets.Sealer
}

// buildDSN 构造 SQLite 连接串（纯函数，便于单测断言参数）。
//
// 四个参数各有明确目的：
//   - busy_timeout(5000)：等锁最多 5s，覆盖 NAS 上偶发的并发写；
//   - journal_mode(WAL)：读写不互斥，doctor/概览页可并发读；
//   - foreign_keys(1)：peers 的 ON DELETE CASCADE 依赖它，**每个连接**都要开；
//   - _txlock=immediate：BeginTx 直接拿写锁。默认的延迟事务是"先读后写"，在 WAL 下
//     一旦读到快照后别人提交，升级写锁会得到 SQLITE_BUSY_SNAPSHOT(517)，而
//     busy_timeout 对快照冲突**无效**（重试也没用，必须整体重来）。本库所有事务都是
//     写事务（迁移、AllocateIdx、CreatePeer），所以统一用 immediate。
func buildDSN(path string) string {
	return path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)" +
		"&_pragma=foreign_keys(1)&_txlock=immediate"
}

// Open 打开（必要时创建）SQLite 库。连接参数见 buildDSN。
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", buildDSN(path))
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
//
// 加锁：注入在启动期、读取在请求期，两者顺序由调用方保证，但字段本身必须对并发读可见
// （Go 内存模型下普通字段写入不保证其他 goroutine 立即可见）。
func (s *Store) SetSealer(sl *secrets.Sealer) {
	s.mu.Lock()
	s.sealer = sl
	s.mu.Unlock()
}

// sealerRef 返回当前封存器（可能为 nil）。
func (s *Store) sealerRef() *secrets.Sealer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sealer
}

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

// classifyErr 把 SQLite 的错误翻译成调用方（API）能分支的哨兵错误：
//   - 并发写冲突（BUSY/LOCKED）    → ErrBusy（上层重试一次或映射 409）
//   - UNIQUE constraint failed     → ErrDuplicate（名称冲突，UI 提示"换个名字"）
//   - FOREIGN KEY constraint failed → ErrNotFound（引用了不存在的 profile）
//
// 其余错误原样返回。错误文本里不含任何密钥内容（只可能带列名）。
func classifyErr(err error) error {
	if err == nil {
		return nil
	}
	if isBusyErr(err) {
		return fmt.Errorf("%w: %v", ErrBusy, err)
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

// coder 由 modernc.org/sqlite 的 *sqlite.Error 实现（Code() int）。
// 抽成接口是为了让单测能伪造 517（SQLITE_BUSY_SNAPSHOT）—— 该错误只在真实并发下出现，
// 没必要为了测一行判别去制造竞态。
type coder interface{ Code() int }

// isBusyErr 判定并发写冲突。扩展错误码的低 8 位是主码：
// 5=BUSY、517=BUSY_SNAPSHOT、261=BUSY_RECOVERY、6=LOCKED、262=LOCKED_SHAREDCACHE。
// 字符串兜底覆盖驱动不暴露 Code() 的情况（以及未来换驱动的场景）。
func isBusyErr(err error) bool {
	var c coder
	if errors.As(err, &c) {
		switch c.Code() & 0xff {
		case 5, 6:
			return true
		}
	}
	msg := err.Error()
	return strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "database table is locked") ||
		strings.Contains(msg, "SQLITE_BUSY")
}

// requireRow 把"0 行受影响"翻译成 ErrNotFound。
//
// 写操作必须能区分"改到了"与"根本没这个 id"：静默返回 nil 会让 API 层把 404 当成 200
// 回给用户（"保存成功"但什么都没保存）。kind 是给上层看的实体名（profile/peer/...）。
func requireRow(res sql.Result, kind, id string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%w: %s %s", ErrNotFound, kind, id)
	}
	return nil
}
