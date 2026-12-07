// Package app 是进程装配层：把 config.Config 翻译成一张可运行的依赖图。
//
// 它是**唯一**知道启动顺序的地方：
//
//	store.Open → Migrate → 主密钥/Sealer → 管理员口令引导 → Executor → Applier → API
//
// 顺序不是随意的：
//   - Sealer 必须在 Migrate 之后、任何 LoadProfileSpec 之前注入，否则规格读不出来；
//   - 管理员口令必须在 API 起来之前就绪（登录表要与库里的哈希一致）；
//   - Applier 需要 Executor（副作用唯一通道）与快照根（回滚的真相来源）。
package app

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/api"
	"github.com/fnosvpn/fnosvpn/internal/auth"
	"github.com/fnosvpn/fnosvpn/internal/config"
	"github.com/fnosvpn/fnosvpn/internal/control"
	"github.com/fnosvpn/fnosvpn/internal/doctor"
	"github.com/fnosvpn/fnosvpn/internal/exec"
	"github.com/fnosvpn/fnosvpn/internal/secrets"
	"github.com/fnosvpn/fnosvpn/internal/store"
)

// Version 由 cmd 层用 -ldflags 注入的版本号覆盖（API 的 /auth/login 会回显它）。
var Version = "dev"

// settingAdminPasswordHash 是管理员口令哈希在 settings 表里的键。
//
// 放库而不是配置文件：配置文件是可读文本，口令哈希不该跟着配置一起被备份/贴进
// issue；同时库里的存在性就是"已完成引导"的判据，重启不会重置口令。
const settingAdminPasswordHash = "admin.password_hash"

// randomPasswordLen 是首次启动生成的管理员口令长度。
const randomPasswordLen = 16

// passwordAlphabet 去掉了易混淆字符（0/O/1/l/I），NAS 上抄写时不容易看错。
const passwordAlphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// App 是一次成功装配的结果。
//
// Close 是幂等的收尾函数（关闭库连接）；调用方必须 defer 它，否则 WAL 文件会留在
// 半提交状态，下一次启动要多做一次恢复。
type App struct {
	Handler http.Handler
	Store   *store.Store
	Close   func() error
}

// Stderr 是"首次启动生成的口令"的唯一出口。
//
// 默认就是进程的 stderr；serve 会把它指向自己拿到的那个 writer，测试据此断言
// "打印了什么、有没有只打印一次"。放在包级而不是塞进 Build 的签名，是因为
// Build 刻意只收 ctx/cfg/logger —— 把 io.Writer 变成依赖项等于让"往哪打印"
// 漏进整张依赖图。
var Stderr io.Writer = os.Stderr

// Build 装配整个进程（口令引导的明文写 Stderr）。
func Build(ctx context.Context, cfg config.Config, logger *slog.Logger) (*App, error) {
	return build(ctx, cfg, logger, Stderr)
}

// build 是 Build 的可测版本：stderr 显式传入，测试才能在不断言进程 stderr 的前提下
// 验证"生成的口令只打印一次"这条契约。
func build(ctx context.Context, cfg config.Config, logger *slog.Logger, stderr io.Writer) (*App, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if cfg.DataDir == "" {
		return nil, errors.New("app: data dir is required")
	}

	st, err := store.Open(filepath.Join(cfg.DataDir, "state.db"))
	if err != nil {
		return nil, fmt.Errorf("app: 打开数据库失败: %w", err)
	}
	// 从这里开始任何失败都要关库：半开的 sql.DB 会占着 WAL 与文件句柄。
	fail := func(err error) (*App, error) {
		_ = st.Close()
		return nil, err
	}
	if err := st.Migrate(ctx); err != nil {
		return fail(fmt.Errorf("app: 迁移数据库失败: %w", err))
	}

	key, err := loadMasterKey(cfg.MasterKeyPath)
	if err != nil {
		return fail(fmt.Errorf("app: 加载主密钥失败: %w", err))
	}
	sealer, err := secrets.NewSealer(key)
	if err != nil {
		return fail(fmt.Errorf("app: 主密钥不可用: %w", err))
	}
	st.SetSealer(sealer)

	if err := ensureAdminPassword(ctx, st, cfg, stderr); err != nil {
		return fail(err)
	}
	// 引导后的哈希就是登录凭证：这里重读一次，避免把"刚写进去的值"与
	// "库里实际的值"当成同一件事（写入失败在上一步已经报错了）。
	pwHash, err := st.GetSetting(ctx, settingAdminPasswordHash)
	if err != nil {
		return fail(fmt.Errorf("app: 读取管理员口令哈希失败: %w", err))
	}

	ex, err := newExecutor(cfg)
	if err != nil {
		return fail(err)
	}
	applier := control.NewApplier(ex, filepath.Join(cfg.DataDir, "snapshots")).WithLogger(logger)

	handler := api.NewServer(api.Deps{
		Store:      st,
		Auth:       auth.NewManager(st, pwHash),
		Exec:       ex,
		Applier:    applier,
		Sealer:     sealer,
		Logger:     logger,
		Version:    Version,
		DryRun:     cfg.ExecMode == string(exec.ModeDryRun),
		TrustProxy: cfg.TrustProxy,
		DoctorEnv:  DoctorEnv(cfg),
	}).Handler()

	logger.Info("app: 装配完成",
		"data_dir", cfg.DataDir, "exec_mode", cfg.ExecMode, "dry_run", ex.Mode() == exec.ModeDryRun)
	return &App{Handler: handler, Store: st, Close: st.Close}, nil
}

// 首次启动竞争的有界重试参数（见 loadMasterKey）。
const (
	masterKeyAttempts   = 20
	masterKeyRetryDelay = 25 * time.Millisecond
)

// loadMasterKey 读取（必要时创建）主密钥，并容忍"另一个进程正在创建"的那一瞬间。
//
// 为什么需要重试：LoadOrCreateKey 用 O_CREATE|O_EXCL 抢写，抢输的一方拿到 EEXIST；
// 即使立刻重读，对方的写入也可能还没落盘（读到 0 字节 ⇒ 长度不对）。这两种都不是
// "密钥损坏"，而是"别人正在写"，不该让首启直接失败。
//
// 有界重试：超过上限就把最后一个错误如实抛出 —— 真正的坏密钥（长度错/权限错）不会被
// 无限重试掩盖，只是多等几十毫秒。
func loadMasterKey(path string) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < masterKeyAttempts; attempt++ {
		key, err := secrets.LoadOrCreateKey(path)
		if err == nil {
			return key, nil
		}
		lastErr = err
		// 只对"竞争"这一种情况重试：EEXIST，或"读到的长度不对"。
		// 其余（权限、IO）立刻失败，重试没有意义。
		if !errors.Is(err, fs.ErrExist) && !strings.Contains(err.Error(), "expected") {
			return nil, err
		}
		time.Sleep(masterKeyRetryDelay)
	}
	return nil, lastErr
}

// newExecutor 按配置选择副作用通道。
//
// dry-run 必须显式给出非空的影子根：空根会让 DryRun 拒绝一切路径（ErrUnsafePath），
// 表现为"所有写操作都失败"，远不如启动时直接报错清楚。
func newExecutor(cfg config.Config) (exec.Executor, error) {
	switch exec.Mode(cfg.ExecMode) {
	case exec.ModeLive:
		return exec.NewLive(), nil
	case exec.ModeDryRun:
		if strings.TrimSpace(cfg.ExecRoot) == "" {
			return nil, errors.New("app: exec-mode=dry-run 需要 exec_root")
		}
		return exec.NewDryRun(cfg.ExecRoot), nil
	default:
		return nil, fmt.Errorf("app: 未知 exec_mode %q（应为 live 或 dry-run）", cfg.ExecMode)
	}
}

// ensureAdminPassword 完成"首次启动口令引导"。
//
// 三条规则（顺序不可换）：
//  1. 库里已有哈希 → 什么都不做。**绝不覆盖**：覆盖等于一次重启就能改掉管理员口令。
//  2. 没有哈希且给了 DevAdminPassword → 用它（开发/CI 场景，便于脚本登录），不打印。
//  3. 没有哈希也没有 DevAdminPassword → 生成 16 位随机口令，**只往 stderr 打印一次**。
//
// 并发首启（两个进程同时起来）只会有一个赢家：写入走 PutSettingIfAbsent 的
// INSERT ... ON CONFLICT DO NOTHING，抢输的一方什么都不打印（它那份没进库）。
//
// 明文只走 stderr，绝不进 logger：日志会被采集/转发/落盘，而 stderr 是运维当场看到的
// 那一屏。打印时明确写"只显示一次"，因为库里只有哈希，丢了就只能重置库。
func ensureAdminPassword(ctx context.Context, st *store.Store, cfg config.Config, stderr io.Writer) error {
	existing, err := st.GetSetting(ctx, settingAdminPasswordHash)
	switch {
	case err == nil && strings.TrimSpace(existing) != "":
		return nil
	case err != nil && !errors.Is(err, store.ErrNotFound):
		return fmt.Errorf("app: 读取管理员口令哈希失败: %w", err)
	}

	pw := strings.TrimSpace(cfg.DevAdminPassword)
	generated := false
	if pw == "" {
		pw, err = randomPassword(randomPasswordLen)
		if err != nil {
			return fmt.Errorf("app: 生成管理员口令失败: %w", err)
		}
		generated = true
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return fmt.Errorf("app: 计算口令哈希失败: %w", err)
	}
	// 用"插入即仲裁"的写法，而不是 GetAll-then-Set：两个进程同时首启时，
	// 先查后写会让双方都以为自己该写、都打印各自的口令，而库里只留一份
	// —— 用户记下的那一串很可能登不进去（库里只有哈希，无从找回）。
	won, err := st.PutSettingIfAbsent(ctx, settingAdminPasswordHash, hash)
	if err != nil {
		return fmt.Errorf("app: 保存管理员口令哈希失败: %w", err)
	}
	if !won {
		// 抢输了：另一个进程的口令已经进库。**绝不能**打印我们这份，
		// 它不在库里，打印出去只会误导用户。Build 之后会重读库里的哈希，
		// 因此本进程的登录校验仍然对着真正生效的那一份。
		return nil
	}
	if generated {
		// 只此一次、只在这里。格式固定成两行，便于运维直接复制与脚本断言。
		fmt.Fprintf(stderr, "fnosvpn: 已生成管理员口令（只显示一次，请立即保存）：%s\n", pw)
		fmt.Fprintln(stderr, "fnosvpn: 该口令不会再次显示，也不会写入日志；丢失后需删除数据库中的 admin.password_hash 重新引导。")
	}
	return nil
}

// randomPassword 用 crypto/rand 生成 n 个字符的口令。
func randomPassword(n int) (string, error) {
	max := big.NewInt(int64(len(passwordAlphabet)))
	out := make([]byte, n)
	for i := range out {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = passwordAlphabet[idx.Int64()]
	}
	return string(out), nil
}

// DoctorEnv 从配置派生 doctor 的检查环境。
//
// ManagePort 只取 Listen 的**端口部分**：doctor 检查的是"管理端口是否被别的进程占用"，
// 而配置里它是 host:port 形式。取不到端口时留空，doctor.Run 会补默认值。
func DoctorEnv(cfg config.Config) doctor.Env {
	return doctor.Env{ManagePort: portOf(cfg.Listen), DataDir: cfg.DataDir}
}

// portOf 从监听地址里取端口（支持 "1.2.3.4:8099"、"[::1]:8099"、":8099"）。
func portOf(listen string) string {
	listen = strings.TrimSpace(listen)
	if _, port, err := net.SplitHostPort(listen); err == nil {
		return port
	}
	if strings.HasPrefix(listen, ":") {
		return strings.TrimPrefix(listen, ":")
	}
	return ""
}
