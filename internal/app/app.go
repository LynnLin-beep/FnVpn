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
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/api"
	"github.com/LynnLin-beep/FnVpn/internal/auth"
	"github.com/LynnLin-beep/FnVpn/internal/config"
	"github.com/LynnLin-beep/FnVpn/internal/control"
	"github.com/LynnLin-beep/FnVpn/internal/doctor"
	"github.com/LynnLin-beep/FnVpn/internal/domain"
	_ "github.com/LynnLin-beep/FnVpn/internal/driver/ikev2"   // 驱动 init 自注册
	_ "github.com/LynnLin-beep/FnVpn/internal/driver/openvpn" // 驱动 init 自注册
	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/netctl"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
	"github.com/LynnLin-beep/FnVpn/internal/probe"
	"github.com/LynnLin-beep/FnVpn/internal/routing"
	"github.com/LynnLin-beep/FnVpn/internal/secrets"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// Version 由 cmd 层用 -ldflags 注入的版本号覆盖（API 的 /auth/login 会回显它）。
var Version = "dev"

// settingAdminPasswordHash 是管理员口令哈希在 settings 表里的键。
//
// 放库而不是配置文件：配置文件是可读文本，口令哈希不该跟着配置一起被备份/贴进
// issue；同时库里的存在性就是"已完成引导"的判据，重启不会重置口令。
// 口令哈希的键由 auth 包定义（API 层也要用它判断是否需要引导设置）。
const settingAdminPasswordHash = auth.SettingAdminPasswordHash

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
	// Engine 是策略路由的收敛引擎（LoopStarted 可断言"dry-run 下没有后台循环"）。
	Engine *routing.Engine
	// ex 是副作用唯一通道。只在包内测试里用（注入 DryRun 的伪命令输出，例如
	// `ip -br link show` 的接口存在性）；生产代码一律通过注入的依赖使用它。
	ex    exec.Executor
	Close func() error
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
	//
	// 允许"还没有哈希"：0.2.0 起首次口令由用户在控制台设置，
	// 此时 auth.Manager 拿到空哈希 —— 等价于"任何口令都登录不进来"，
	// 直到 /api/v1/auth/setup 把哈希写进去。
	pwHash, err := st.GetSetting(ctx, settingAdminPasswordHash)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return fail(fmt.Errorf("app: 读取管理员口令哈希失败: %w", err))
	}

	ex, err := newExecutor(cfg)
	if err != nil {
		return fail(err)
	}
	applier := control.NewApplier(ex, filepath.Join(cfg.DataDir, "snapshots")).WithLogger(logger)

	// 路由引擎：装载器 + 探测 + 编译。
	//
	// **只有 live 才起后台循环**：DryRun 下一切副作用都被拦截，一个每秒跑的空循环
	// 除了把"未观测"刷成事件、让测试挂在那里不死之外没有任何价值；
	// 而 API 的 `/routing/apply` 仍然可以手动触发一次装载（那是显式请求，不是后台）。
	engine, guard, localCIDRs := newRoutingEngine(ctx, cfg, st, ex, logger)
	if ex.Mode() == exec.ModeLive {
		go func() { _ = engine.Run(ctx) }()
	}

	// 开机重放：把启用且允许自启的实例重新拉起（NAS 重启后 VPN 接口不会自己回来）。
	if ex.Mode() == exec.ModeLive {
		go RestoreEnabled(ctx, st, sealer, applier, ex, logger)
	}

	denv := DoctorEnv(cfg)
	// 路由检查要读本机 LAN 网段（守卫源维度的前提）；它存在 settings 里，
	// 所以只能在这里补进去（DoctorEnv 本身是纯配置推导，不碰库）。
	denv.LocalCIDRs = localCIDRs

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
		DoctorEnv:  denv,
		Routing:    engine,
		GuardAddrs: guard.Prefixes,
		GuardPort:  guard.Port,
	}).Handler()

	logger.Info("app: 装配完成",
		"data_dir", cfg.DataDir, "exec_mode", cfg.ExecMode, "dry_run", ex.Mode() == exec.ModeDryRun,
		"routing_loop", ex.Mode() == exec.ModeLive)
	return &App{Handler: handler, Store: st, Engine: engine, ex: ex, Close: st.Close}, nil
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
//  3. 没有哈希也没有 DevAdminPassword → **什么都不设**，只提示"首次访问时设置"。
//     口令由用户在首次打开控制台时自己设定（POST /api/v1/auth/setup）。
//     安装期不再打印随机口令：安装输出的 token 用户根本看不到（0.1.x 的真机反馈）。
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
	if pw == "" {
		// 开箱即用：写入默认口令（111）并打上"仍为默认"标记，界面上会常驻警示。
		// 用 PutSettingIfAbsent 仲裁，多个进程同时首启也不会互相覆盖。
		hash, err := auth.HashPassword(auth.DefaultAdminPassword)
		if err != nil {
			return fmt.Errorf("app: 计算默认口令哈希失败: %w", err)
		}
		won, err := st.PutSettingIfAbsent(ctx, settingAdminPasswordHash, hash)
		if err != nil {
			return fmt.Errorf("app: 写入默认管理员口令失败: %w", err)
		}
		if won {
			if err := st.SetSetting(ctx, auth.SettingPasswordIsDefault, "1"); err != nil {
				return fmt.Errorf("app: 记录默认口令标记失败: %w", err)
			}
			fmt.Fprintf(stderr, "fnosvpn: 已启用默认管理员口令 %q（界面会提示尽快修改）。\n", auth.DefaultAdminPassword)
		}
		return nil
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

// newRoutingEngine 装配策略路由引擎，并顺带返回守卫与 LAN 网段（API 也要用同一份）。
//
// 三个"必须同源"的输入：
//   - 守卫（管理面目标前缀 + 端口）：编译期拒绝显式命中，运行期 guard 链兜底，
//     API 保存策略时也要用**同一份**（否则库里的策略与内核的守卫会各说一套）；
//   - 本机 LAN 网段：从 settings 读（`routing.local_cidrs`），它是守卫**源**维度的前提；
//   - 站点网段：PeerSource 聚合**全部** profile 的对端 —— 只看单个 profile 永远看不见
//     "两个 profile 各宣告同一远端网段"这种冲突（C1）。
func newRoutingEngine(ctx context.Context, cfg config.Config, st *store.Store, ex exec.Executor,
	logger *slog.Logger) (*routing.Engine, policy.Guard, []netip.Prefix) {
	localCIDRs := settingsPrefixes(ctx, st, store.SettingLocalCIDRs)
	mgmtAddrs := managementPrefixes(cfg, settingsPrefixes(ctx, st, store.SettingMgmtCIDRs))
	guardPort := guardPortOf(cfg.Listen)
	guard := policy.NewGuard(mgmtAddrs, guardPort, localCIDRs)

	loader := netctl.NewLoader(ex, filepath.Join(cfg.DataDir, "run"))
	engine := routing.NewEngine(routing.EngineDeps{
		Store:  st,
		Exec:   ex,
		Loader: loader,
		Dialer: netctl.LiveDialer{Timeout: 1200 * time.Millisecond},
		// 探测器按健康策略的 Method 选择：tcp 用注入的 Dialer（必须能设 SO_BINDTODEVICE
		// + SO_MARK，否则探测测的是"本机有没有网"而不是"这条隧道通不通"）。
		Prober: func(h policy.HealthPolicy) probe.Prober {
			if h.Normalize().Method == "tcp" {
				return probe.NewTCP(netctl.LiveDialer{Timeout: 1200 * time.Millisecond})
			}
			return probe.NewICMP()
		},
		// ProfileSource 必须**带规格**：编译要隧道地址（探测绑定源）与 no_masquerade
		// （站点到站点不 NAT），这两项只存在于 spec 里。读不出规格的实例被跳过并记日志 ——
		// 少一条隧道好过编出一份指向不存在地址的规则集。
		ProfileSource: func(ctx context.Context) ([]domain.Profile, error) {
			return profilesWithSpecs(ctx, st, logger)
		},
		PeerSource: func(ctx context.Context) ([]domain.Peer, error) {
			return allPeers(ctx, st)
		},
		LocalCIDRs: localCIDRs,
		Guard:      guard,
		// F1：接口是否在必须**真实观测**。nil 会被按"期望在"处理（全部 tunnel 都当 Up），
		// 于是 draft/停用实例（有 idx、没有接口）也会铺 `route replace default dev fnv-wgN`，
		// live 下每次 apply 都因接口不存在而整表回滚。见 tunnelUpProbe 的 fail-closed 语义。
		TunnelUp: tunnelUpProbe(ex),
		// Now 留空 = time.Now（生产装配；单测必须注入自己的时钟）。
		Logger: logger,
		Emit: func(ctx context.Context, kind, severity, policyID, message, detail string) error {
			return st.AppendEvent(ctx, store.Event{Kind: kind, Severity: severity,
				PolicyID: policyID, Message: message, Detail: detail})
		},
	})
	return engine, guard, localCIDRs
}

// tunnelProbeIPBin 是接口存在性探测用的 ip 路径。
//
// 用 /usr/sbin/ip（与 netctl 的 ipBin 同一路径，也是 iproute2 在 Debian/fnOS 上的
// 安装位置）：写错路径的代价不是"少一条日志"，而是每条隧道都被判为 down ——
// fail-closed 会把整份规则集变成没有默认路由。该路径已在 exec 白名单内。
const (
	tunnelProbeIPBin   = "/usr/sbin/ip"
	tunnelProbeTimeout = 3 * time.Second
)

// tunnelUpProbe 返回"接口是否在"的**真实观测**（F1）。
//
// 判据（fail-closed）：`ip -br link show <iface>` 退出码 0 **且** 输出里有一行的
// 第一列恰好等于接口名 → true；命令没跑起来 / 非零退出 / 输出里没有该接口 → false。
//
// 为什么不能乐观：把"没观测到"当成 Up，会让没有接口的实例也铺默认路由（apply 必失败
// 并回滚）；而把"观测到"错判成"不在"的代价只是这一轮不铺路由（更保守、可恢复）。
func tunnelUpProbe(ex exec.Executor) routing.TunnelUpFunc {
	return func(p domain.Profile) bool {
		iface := strings.TrimSpace(p.Iface)
		if iface == "" {
			// 老数据/手写 profile 可能没有 iface 列：按 idx 投影一次（接口名格式的
			// 唯一实现是 policy.IfaceFor，不在这里另写一份）。
			if policy.ValidateIdx(p.TableID) != nil {
				return false
			}
			iface = policy.IfaceFor(p.TableID)
		}
		res, err := ex.Run(context.Background(), exec.Command{
			Argv:    []string{tunnelProbeIPBin, "-br", "link", "show", iface},
			Timeout: tunnelProbeTimeout,
		})
		if err != nil || res.ExitCode != 0 {
			return false
		}
		return outputHasIface(res.Stdout, iface)
	}
}

// outputHasIface 判定 `ip -br link show` 的输出里是否真的有这个接口。
//
// 必须有这一道：`ip link show <缺失接口>` 的退出码并不可靠（不同版本/不同写法下
// 可能是 0），而空输出/别的接口名绝不能算"在"。按整字段比较而不是 strings.Contains：
// 否则查 fnv-wg1 会被 fnv-wg10 的输出现"命中"。
func outputHasIface(out, iface string) bool {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == iface {
			return true
		}
	}
	return false
}

// profilesWithSpecs 取全部实例并解封规格（编译的唯一实例来源）。
func profilesWithSpecs(ctx context.Context, st *store.Store, logger *slog.Logger) ([]domain.Profile, error) {
	list, err := st.ListProfiles(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]domain.Profile, 0, len(list))
	for _, p := range list {
		spec, iss, err := st.LoadProfileSpec(ctx, p.ID)
		if err != nil || spec == nil {
			// 规格损坏/解不开：**不参与编译**（宁可少一条隧道，也不要编出一份指向
			// 不存在地址的规则集），但必须留日志 —— 静默跳过等于让"这条隧道为什么
			// 没有被分流"永远查不出来。
			logger.Warn("app: 跳过规格不可用的实例（不参与策略路由编译）",
				"profile_id", p.ID, "error", firstIssueOrErr(iss, err))
			continue
		}
		cp := *p
		cp.Spec = spec
		out = append(out, cp)
	}
	return out, nil
}

// allPeers 聚合**全部** profile 的对端（跨 profile 冲突检查与站点路由共同需要）。
func allPeers(ctx context.Context, st *store.Store) ([]domain.Peer, error) {
	profiles, err := st.ListProfiles(ctx)
	if err != nil {
		return nil, err
	}
	var out []domain.Peer
	for _, p := range profiles {
		peers, err := st.ListPeers(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		for _, e := range peers {
			out = append(out, *e)
		}
	}
	return out, nil
}

// firstIssueOrErr 把"规格损坏"的两个来源（issue 列表 / error）压成一句可读文本。
func firstIssueOrErr(iss []domain.Issue, err error) string {
	for _, i := range iss {
		if i.Severity == domain.SeverityError {
			return i.Code + ": " + i.Message
		}
	}
	if err != nil {
		return err.Error()
	}
	return "spec unavailable"
}

// settingsPrefixes 读一个"网段清单"类型的 settings 项（非法项由 domain 解析器丢弃）。
//
// 读不到（键不存在）返回 nil：这是"未配置"，不是错误 —— 守卫的源维度会因此不参与判定，
// Doctor 的 routing-lan-cidrs 会明确提示。
func settingsPrefixes(ctx context.Context, st *store.Store, key string) []netip.Prefix {
	raw, err := st.GetSetting(ctx, key)
	if err != nil {
		return nil
	}
	ps, _ := domain.ParsePrefixList(raw)
	return ps
}

// managementPrefixes 返回管理面的**目标**网段：配置里的 + 监听地址本身。
//
// 监听地址必须算进来：管理面默认监听 127.0.0.1（回环已在 NewGuard 里恒含），
// 但部署成 192.168.1.10:8099 时那台机器自己的地址必须受保护 ——
// 否则一条"全部出网"的策略会把用户锁在门外。
func managementPrefixes(cfg config.Config, configured []netip.Prefix) []netip.Prefix {
	out := append([]netip.Prefix(nil), configured...)
	if host, _, err := net.SplitHostPort(strings.TrimSpace(cfg.Listen)); err == nil {
		if a, aerr := netip.ParseAddr(host); aerr == nil && a.Is4() && !a.IsUnspecified() {
			out = append(out, netip.PrefixFrom(a, 32))
		}
	}
	return domain.MergeCIDRs(out)
}

// guardPortOf 取管理端口（取不到用 0 = policy 的默认 8099）。
func guardPortOf(listen string) uint16 {
	n, err := strconv.ParseUint(portOf(listen), 10, 16)
	if err != nil {
		return 0
	}
	return uint16(n)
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
