// Package routing 是策略路由的**收敛编排层**：探测 → 决策 → 重编译 → 原子装载 → 自检。
//
// 为什么引擎不在 internal/policy 里（计划原定的 policy/engine.go）：policy 是纯计算层，
// 而 netctl 已经 import policy（它用 policy.IPOp / DiffRuleOps 落地）。policy 再 import
// netctl 就是**循环依赖**。引擎必须同时看到"纯计算"（policy）与"I/O 落地"（netctl），
// 所以单独成包：routing → {policy, netctl, probe, exec}，依赖方向单向。
//
// 一次切换的完整路径（S2：≤5s）：
//
//	探测（每隧道一个 goroutine，带 timeout）
//	  ↓
//	决策（policy.Decide，纯函数；只改"用哪条候选"）
//	  ↓
//	重编译（policy.Compile/RenderNft，纯函数）+ 哈希幂等（内容没变就跳过）
//	  ↓
//	风险门禁（快照有已知缺口 → 拒绝 apply，fail-closed）
//	  ↓
//	原子装载（netctl.Loader.Apply：快照 → nft -c 预检 → nft -f → ip 差量 → 自检 → 失败回滚）
//	  ↓
//	落库（只有装载成功后才写 active hop：装载失败时库里的"生效出口"必须保持旧值）
//
// 切换只改 nft 里那条规则的 mark 常量：每张表的默认路由与 ip rule 在隧道生命周期内稳定，
// 所以一次"故障切换"= 一次整表事务，这也是 5s 预算能成立的原因。
package routing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/domain"
	"github.com/fnosvpn/fnosvpn/internal/exec"
	"github.com/fnosvpn/fnosvpn/internal/netctl"
	"github.com/fnosvpn/fnosvpn/internal/policy"
	"github.com/fnosvpn/fnosvpn/internal/probe"
)

// SwitchBudget 是 S2 的硬预算：一次故障切换（探测判定 + 重编译 + 原子装载 + 自检）
// 必须在 5s 内完成。检测耗时 ≈ interval × fail_threshold（默认 1s×3=3s），留 2s 给装载。
const SwitchBudget = 5 * time.Second

var (
	// ErrBudgetExceeded 表示切换超出 SwitchBudget。
	//
	// 两种成立方式，语义不同（都很重要，不许合并）：
	//   - **装载前**超标 → 一条命令都没发、库里 active 也没动（半应用状态为零），直接失败；
	//   - **装载后**超标 → 已生效且已落库（Result.Loaded=true）。这时**不回滚**：
	//     撤掉一次成功的装载只会制造更大的不一致；但必须把超标作为错误报出去。
	ErrBudgetExceeded = errors.New("routing: switch budget exceeded (SWITCH_SLOW)")
	// ErrBlockingRisks 表示变更前的快照存在**已知缺口**（例如 ip rule 回退到文本解析），
	// 按本项目的 fail-closed 约定拒绝 apply：一份凑出来的基线不是回滚依据。
	ErrBlockingRisks = errors.New("routing: pre-change snapshot has unresolved risks (RISK_UNACCEPTED)")
	// ErrSiteConflict 表示站点到站点的网段冲突（本机 LAN ⟷ 远端 / 远端 ⟷ 远端）。
	//
	// 它是**apply 前的硬拒绝**（C1）：一条命令都不发、库里的活动出口也不动。理由见
	// domain.SiteConflict —— 把本机 LAN 网段指向隧道会让整个局域网（含管理面）
	// 被吸进站点，而现象是"突然全断"，事后极难归因。
	ErrSiteConflict = errors.New("routing: site-to-site CIDR conflict (S2S_CIDR_CONFLICT)")
)

// PolicyStore 是引擎需要的存储子集（接口而非具体类型：单测不需要 SQLite，
// 也避免 policy/routing 与 store 之间的依赖纠缠）。
type PolicyStore interface {
	ListPolicies(ctx context.Context) ([]*policy.Policy, error)
	ActiveHops(ctx context.Context) (map[string]policy.ActiveHop, error)
	SetActiveHop(ctx context.Context, policyID, profileID string, at time.Time) error
}

// EngineDeps 是引擎的全部依赖。**没有隐藏输入**：时钟、探测器、执行器、装载器全部注入。
type EngineDeps struct {
	Store PolicyStore
	// Exec 与 Loader 是同一份执行器的两个视图（Loader 自己持有它）。保留这个字段是因为
	// 装配层只该注入一次执行器，而观测采集（Task 13）需要不经 netctl 直接读系统状态。
	Exec   exec.Executor
	Loader *netctl.Loader
	// Dialer 是 TCP 探测用的 socket 层（T13 装配时注入 LiveDialer；单测用 FakeDialer）。
	Dialer netctl.Dialer
	// Prober 按健康策略造一个探测器（icmp/tcp 由 Method 决定）。单测注入假实现，
	// **绝不在单测里真的发包**。
	Prober func(policy.HealthPolicy) probe.Prober
	// TunnelSource 直接给出编译期隧道（单测注入）。生产装配用 ProfileSource，由
	// ProjectTunnels 统一投影 —— 那条路上 Masquerade 来自 spec.NoMasquerade（C2）。
	TunnelSource func(ctx context.Context) ([]policy.Tunnel, error)
	// ProfileSource 提供 profile 集合；Engine 用 ProjectTunnels 投影（TunnelSource 优先）。
	ProfileSource func(ctx context.Context) ([]domain.Profile, error)
	// TunnelUp 判定接口是否在（nil ⇒ 期望在，见 TunnelUpFunc）。
	TunnelUp TunnelUpFunc
	// PeerSource 提供**全部** profile 的对端（跨 profile 聚合）。
	//
	// 站点冲突检查必须要它：两个 profile 各宣告同一远端网段时，冲突在单个 profile 的
	// peers 里根本看不见（C1）。
	PeerSource func(ctx context.Context) ([]domain.Peer, error)
	// LocalCIDRs 是本机 LAN 网段（来自配置/Doctor，注入）。空值只跳过"本机 LAN ⟷ 远端"
	// 这一维，远端⟷远端的检查照常进行。
	LocalCIDRs []netip.Prefix
	Guard      policy.Guard
	// Now 是注入时钟（所有时间推进都靠它；引擎与状态机里没有 time.Sleep）。
	Now    func() time.Time
	Logger *slog.Logger
	// Emit 写一条事件（policy.switched / policy.switch_slow / tunnel.degraded / tunnel.recovered）。
	//
	// 刻意用函数而不是 store.Event：store 包 import 了 policy（策略 CRUD 用 policy.Policy），
	// routing 再 import store 就把"编排层"和"持久化层"绑死；函数字段让依赖方向保持
	// routing → 无（由上层装配决定写到哪里）。
	Emit func(ctx context.Context, kind, severity, policyID, message, detail string) error
	// Budget 覆盖 SwitchBudget（0 = 用 SwitchBudget）。存在的唯一理由：
	// 让"超预算"能被**确定性**测出来（注入时钟 + 小预算），而不是靠真的跑 5 秒。
	Budget time.Duration
	// SysRoot 是 sysfs 根（空 = "/sys"）。接口计数从 <root>/class/net/<iface>/statistics
	// 读，因此单测可以注入临时目录 —— 与 ReadIfaceCounters 的 root 参数同源。
	SysRoot string
}

// Result 是一次收敛的结果（成功与"跳过"都返回，便于上层如实汇报）。
type Result struct {
	Generation int64
	// Loaded=true 表示这一次**真的**装载了（内核被改了）。
	Loaded bool
	// Skipped=true 表示内容哈希没变，未装载（spec §9.2 的零抖动）。
	Skipped bool
	// ChangedPolicies 是本轮出口发生变化的策略 ID（事件里去重）。
	ChangedPolicies []string
	// Events 是本轮的切换事件（决策层的原始输出）。
	Events   []policy.SwitchEvent
	VChecks  []netctl.Check
	Warnings []domain.Issue
	// Risks 是装载前快照里已知不完整的地方（非空即拒绝 apply，见 ErrBlockingRisks）。
	Risks []string
	// RolledBack 是 netctl 凭证里的回滚结论：true = 装载失败且**所有**被撤销的步骤都成功。
	// false 有两种可能：没发生回滚，或回滚失败（后者错误链里同时有
	// netctl.ErrRollbackFailed，用 errors.Is 区分）。注意 netctl 在 `nft -f` 提交失败
	// 那条路径上不填这个字段（其内部 Receipt 在那里被丢弃），所以 false **不能**单独
	// 读成"没有回滚" —— 要以错误链为准。
	RolledBack bool
	// Ops 是实际执行的 ip 命令条数（差量之后）。
	Ops int
	// Slow 表示这一次切换超出了预算（Result 仍然有效：如果 Loaded，内核已经一致）。
	Slow bool
	// Elapsed / Budget 是本轮切换的预算口径（裁定 I2）：
	// Elapsed 从**首次失败判定**起算（不是从本轮 tick 开始），Budget 是本轮生效的预算。
	// 两者只在"发生了切换"或"超预算"时有意义；其它情况为 0。
	Elapsed time.Duration
	Budget  time.Duration
}

// TunnelState 是观测面看到的单条隧道（index/mark/table/prio 是同一个 idx 的四个投影）。
type TunnelState struct {
	ProfileID string
	Iface     string
	Idx       int
	Mark      uint32
	Table     int
	Prio      int
	Health    policy.Health
	// Active 表示这条隧道是**某条策略当前选中的出口**（不是"接口在"）。
	Active bool
}

// PolicyState 是观测面看到的单条策略（纯投影，不含健康策略细节）。
type PolicyState struct {
	ID         string
	Name       string
	ActiveHop  string
	Hops       []policy.EgressHop
	Enabled    bool
	Switchback policy.SwitchbackMode
}

// RouteEntry 是一条路由：**期望值**（来自 policy.RuleOps）与**观测值**（main 表的站点路由）共用它。
//
// Table 的语义：1000+idx 是自有隧道的默认路由（期望值）；**254 = main 表**，那里的条目
// 是站点到站点的 `route replace <远端网段> dev fnv-*`（观测值，见 Loader.MainRoutes）。
// 两类混在同一个切片里是刻意的：UI/排障看"某个网段到底走哪"时，不会被"两张表分两栏"割裂。
// 想看观测纯度就配合 State.MainRoutesObserved（只覆盖 254 那部分）。
type RouteEntry struct {
	Table int
	Dst   string
	Dev   string
}

// State 是引擎的只读快照（Task 13 的观测采集与 UI 都读它）。
//
// 观测聚合规则（硬约束 1）：每个来源带自己的 observability，**不合并成一句**。
// 任一来源 observed ⇒ Observed=true 只是"至少有一项是真采集"，绝不代表全部可信；
// 未观测的来源逐条进 Problems（必须给出原因，不许只说"没数据"）。
type State struct {
	Health     map[string]policy.Health
	Active     map[string]policy.ActiveHop
	Generation int64
	Reloads    int
	LastHash   string
	// HopKinds 把"活动出口"翻译成可读语义（tunnel/direct/blocked/unknown）。
	//
	// 必须有它：阻断（R1 block）与直连在活动表里都是 ProfileID == ""，只看 Active
	// 会把"流量被丢弃"显示成"走直连"（M1.2）。
	HopKinds     map[string]policy.HopKind
	LastLoadedAt time.Time

	// Mark 是我方 mark 空间的基值（0x5600）。随观测面透出，是为了让 UI/排障不必
	// 自己写死魔数：MarkFor(idx) = Mark|idx、TableFor(idx) = 1000+idx。
	Mark  int64
	Guard policy.Guard

	Tunnels  []TunnelState
	Policies []PolicyState
	// Rules 是现行 `ip rule`（observed 时才有内容）。
	Rules  []policy.ExistingRule
	Routes []RouteEntry
	// Counters 是 nft 规则计数器（observed 时才有内容）。
	Counters []netctl.RuleCounter
	Iface    map[string]netctl.IfaceCounters
	// Checks 是**上一次成功装载**的自检结果（未装载过则为空：没测过，不是"通过"）。
	Checks []netctl.Check

	// Observed 是各来源的 OR（"至少有一项真采集"）。
	Observed bool
	// RulesObserved / CountersObserved / MainRoutesObserved 是本项自己的观测标记
	// （逐项，不合并）。
	RulesObserved      bool
	CountersObserved   bool
	MainRoutesObserved bool
	// Problems 逐条记录**为什么**某项未观测（含解析失败原因）。
	Problems []string
}

// Engine 是收敛循环的持有者。
type Engine struct {
	d EngineDeps
	// busy 是单飞信号量（容量 1）：同一时刻只有一个收敛任务，其余请求合并。
	// 用 channel 而不是 sync.Mutex，是为了"拿不到就立刻返回"而不是排队。
	busy chan struct{}

	mu     sync.Mutex
	health map[string]policy.Health
	// firstFail 记录每条隧道"本轮连续失败是从什么时候开始的"。
	//
	// 裁定 I2：切换预算的起点是**首次失败判定**，不是本轮 tick 的开始 ——
	// 否则"2 个探测目标 × 700ms × 3 次失败"的检测时间完全在预算之外，
	// S2 的"故障后 ≤5s"就名不副实。成功一次即清空。
	firstFail    map[string]time.Time
	lastHash     string
	gen          int64
	reloads      int
	lastLoadedAt time.Time
	// lastChecks 是上一次成功装载的自检结果（Task 13 的 State 透出它）。
	// 只有成功装载才更新：失败/回滚时的自检结果是"没测成"，不该冒充观测。
	lastChecks []netctl.Check
	// envKind/envMsg 是最近一次**环境级故障**（探测不变量违反 / 站点冲突）。
	//
	// 它同时服务两件事（I6）：
	//   - 事件去重：同一条错误每秒重发一次会把事件表刷满，只有内容变化才 Emit；
	//   - State.Problems：UI 必须看到"权限缺失/网段冲突"，而不是一份看似正常的陈旧快照。
	// 成功的探测轮会清空它。
	envKind string
	envMsg  string
}

// NewEngine 构造引擎。nil 的 Now/Logger 用默认实现（Now=time.Now 只用于生产装配；
// 单测必须注入自己的时钟，否则预算断言不可重复）。
func NewEngine(d EngineDeps) *Engine {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	return &Engine{d: d, busy: make(chan struct{}, 1), health: map[string]policy.Health{},
		firstFail: map[string]time.Time{}}
}

// RunOnce 是一次完整的"探测 → 决策 → （必要时）重编译 → 原子装载 → 自检"，带切换预算。
//
// 返回 Duration 是为了让预算**可断言**：调用方/测试不需要猜"这次到底花了多久"。
// 超预算时返回 ErrBudgetExceeded。**预算口径（裁定 I2）**：
//   - 起点是**首次失败判定**（该出口本轮第一次探测失败的时刻），不是本轮 tick 的开始，
//     因此"2 目标 × timeout × fail_threshold"的检测累积算在预算里；
//   - 终点是新规则集**装载完成**（含快照、预检、提交、自检）；
//   - 提交前再判一次（`ApplyPlan.BeforeCommit`）：超预算 → 不提交、内核零改动。
//
// 这一点与 S2 的"故障后 ≤5s"是同一个口径。
func (e *Engine) RunOnce(ctx context.Context) (Result, time.Duration, error) {
	tickStart := e.d.Now()
	if !e.begin() {
		// 单飞：已有收敛在跑，本次合并（不排队 —— 排队的 tick 会积累延迟）。
		return Result{Skipped: true}, 0, nil
	}
	defer e.end()

	policies, tunnels, err := e.inputs(ctx)
	if err != nil {
		return Result{}, e.elapsed(tickStart), err
	}
	// C1：站点冲突必须在**探测/决策/装载之前**硬拒绝。放在这里是因为它是纯配置检查：
	// 一旦冲突，后面每一步都没意义（而且探测会把健康表写脏）。
	if err := e.guardSiteConflict(ctx); err != nil {
		return Result{}, e.elapsed(tickStart), err
	}
	if err := e.probeAll(ctx, policies, tunnels); err != nil {
		// 探测层的**不变量/环境**错误（例如 mark 没设上、平台不支持、权限不足、ctx 取消）：
		// 绝不拿来判健康 —— 那是"我们没法测"，不是"隧道不通"。
		if probe.IsFatal(err) {
			// I6：环境故障必须变成一条事件 + State.Problems。否则 UI 上只有"一切照旧"
			// （健康表停在旧值），用户根本看不出是权限/能力集的问题。
			e.noteEnv(ctx, "routing.fatal_env", err.Error())
		}
		return Result{}, e.elapsed(tickStart), err
	}
	e.clearEnv()

	active, err := e.d.Store.ActiveHops(ctx)
	if err != nil {
		return Result{}, e.elapsed(tickStart), err
	}
	decided, next := policy.Decide(policy.DecideInput{
		Now:      e.d.Now(),
		Policies: deref(policies),
		Tunnels:  upTunnels(tunnels),
		Health:   e.healthSnapshot(),
		Active:   active,
	})
	res := Result{Events: decided, ChangedPolicies: changedPolicyIDs(decided)}
	if len(decided) == 0 {
		// 零抖动：决策没变就不重编译（spec §9.2）。已装载过的内容保持原样。
		res.Skipped = true
		return res, e.elapsed(tickStart), nil
	}

	budgetStart, stale := e.budgetStart(decided, tickStart)
	res.Budget = e.budget()
	if stale > 0 {
		// 上次失败判定已经比预算还老（之前几轮因为别的原因没装载成功）。
		// 诚实地说出来：SLO 早就破了，但这次仍然要把它装上去（否则 livelock：永远不切）。
		e.emit(ctx, "policy.switch_stale", "warn", "",
			fmt.Sprintf("首次失败判定已过去 %s（> 预算 %s）；SLO 已破，本轮仍会尝试装载", stale, res.Budget), "")
	}
	out, rerr := e.reconcile(ctx, next, budgetStart, "switch")
	res = merge(res, out)
	res.Elapsed = e.elapsed(budgetStart)
	if rerr != nil {
		return res, e.elapsed(tickStart), rerr
	}

	// 装载成功（或内容未变）之后才落库：装载失败时库里的"生效出口"必须保持旧值，
	// 否则库说"已切到备用"而内核里还是旧 mark —— 那是最难排查的一种半应用状态。
	for _, ev := range decided {
		if err := e.d.Store.SetActiveHop(ctx, ev.PolicyID, ev.To, ev.At); err != nil {
			return res, e.elapsed(tickStart), err
		}
		e.emit(ctx, "policy.switched", "info", ev.PolicyID, switchMessage(ev), switchDetail(ev))
	}
	if res.Slow {
		e.emit(ctx, "policy.switch_slow", "warn", "",
			fmt.Sprintf("切换耗时 %s 超过预算 %s（口径：首次失败判定 → 装载完成）", res.Elapsed, res.Budget), "")
		return res, e.elapsed(tickStart),
			fmt.Errorf("%w: elapsed %s > budget %s (measured from the first failure verdict)", ErrBudgetExceeded, res.Elapsed, res.Budget)
	}
	return res, e.elapsed(tickStart), nil
}

// budgetStart 返回本轮切换的预算起点（裁定 I2：从**首次失败判定**起算）。
//
// 返回值 stale > 0 表示那次失败判定已经比预算还老：这时**不能**拿它当起点，否则
// 预提交门禁永远为真 —— 切换永远被拒、流量一直断（livelock）。退化为本轮起点，
// 并让调用方记一条 policy.switch_stale 把"SLO 已破"如实说出来。
func (e *Engine) budgetStart(events []policy.SwitchEvent, tickStart time.Time) (time.Time, time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	start := time.Time{}
	for _, ev := range events {
		if ev.From == "" {
			continue
		}
		if t, ok := e.firstFail[ev.From]; ok && (start.IsZero() || t.Before(start)) {
			start = t
		}
	}
	if start.IsZero() {
		// 出口不是因为探测失败而失效（策略被编辑、隧道从池里消失）：用本轮起点。
		return tickStart, 0
	}
	if age := tickStart.Sub(start); age > e.budget() {
		return tickStart, age
	}
	return start, 0
}

// Tick 是一次"探测+决策+必要时重编译"，返回本轮切换事件（brief 的循环体接口；
// 需要耗时/预算判定的调用方直接用 RunOnce）。
func (e *Engine) Tick(ctx context.Context) ([]policy.SwitchEvent, error) {
	res, _, err := e.RunOnce(ctx)
	return res.Events, err
}

// Reconcile 按**库里的**活动出口做一次收敛（API 的 apply/rollback 直接调它）。
//
// 与 RunOnce 的区别：不探测、不决策。它是"把当前期望落地"的入口，
// 因此没有切换预算（那是故障切换的 SLO），但仍受 netctl 每条命令的超时约束。
func (e *Engine) Reconcile(ctx context.Context, reason string) (Result, error) {
	if !e.begin() {
		return Result{Skipped: true}, nil
	}
	defer e.end()
	// API 的 apply 路径同样要过站点冲突门禁（C1）：它不探测、不决策，但会真的落地。
	if err := e.guardSiteConflict(ctx); err != nil {
		return Result{}, err
	}
	active, err := e.d.Store.ActiveHops(ctx)
	if err != nil {
		return Result{}, err
	}
	return e.reconcile(ctx, active, time.Time{}, reason)
}

// State 返回引擎的只读快照（任务 13：观测采集 + 期望值 + 决策投影）。
//
// 采集来源与各自的失败语义（硬约束 1：真采集，失败显式）：
//
//	nft -j list table inet fnosvpn   → Counters（按 comment 归因；解析失败 = 显式 error 条目）
//	<sysfs>/class/net/<iface>/statistics → Iface（接口不在 = Observed=false，不是零流量）
//	ip -4 -j rule show                → Rules（未观测 ≠ 没有规则）
//	policy.RuleOps(Ruleset)           → Routes（期望值，不依赖观测）
//	ip -4 -j route show table main    → Routes 里 Table=main 的那部分（站点主表路由观测）
//	policy.Compile + 决策表            → Tunnels / Policies / HopKinds
//	上一次装载的 netctl.Check          → Checks
//
// 只有 store 读失败才返回 error：观测项失败进 Problems，因为它们不是"这次查询失败"，
// 而是"这台机器现在看不到现状"—— 那是要被显示出来的事实，不是把整个 State 打掉。
func (e *Engine) State(ctx context.Context) (State, error) {
	active, err := e.d.Store.ActiveHops(ctx)
	if err != nil {
		return State{}, err
	}
	policies, err := e.d.Store.ListPolicies(ctx)
	if err != nil {
		return State{}, err
	}
	// N1：隧道来源必须与 inputs 用同一套解析（TunnelSource 或 ProfileSource 投影），
	// 否则装配层选 ProfileSource 时 State.Tunnels 恒空。
	tunnels, tunnelIssues, err := e.tunnelSet(ctx)
	if err != nil {
		return State{}, err
	}

	st := State{
		Active:   active,
		Mark:     int64(policy.MarkBase),
		Guard:    e.d.Guard,
		Tunnels:  []TunnelState{},
		Policies: []PolicyState{},
		Rules:    []policy.ExistingRule{},
		Routes:   []RouteEntry{},
		Counters: []netctl.RuleCounter{},
		Checks:   []netctl.Check{},
		Iface:    map[string]netctl.IfaceCounters{},
	}

	// ① 决策投影 + 健康表（内存态，在锁内拷贝）。
	e.mu.Lock()
	health := make(map[string]policy.Health, len(e.health))
	for k, v := range e.health {
		health[k] = v
	}
	kinds := make(map[string]policy.HopKind, len(policies))
	for _, p := range policies {
		if p == nil {
			continue
		}
		kinds[p.ID] = p.HopKind(active[p.ID])
	}
	st.Health, st.HopKinds = health, kinds
	st.Generation, st.Reloads, st.LastHash, st.LastLoadedAt = e.gen, e.reloads, e.lastHash, e.lastLoadedAt
	st.Checks = append([]netctl.Check(nil), e.lastChecks...)
	envKind, envMsg := e.envKind, e.envMsg
	e.mu.Unlock()
	// I6：环境级故障（权限/能力集/站点冲突）必须出现在观测面里，不能只发一次事件就消失。
	if envMsg != "" {
		st.Problems = append(st.Problems, "env("+envKind+"): "+envMsg)
	}

	for _, i := range tunnelIssues {
		st.Problems = append(st.Problems, "profiles: "+i.Code+": "+i.Message)
	}

	// ② 隧道投影。Active 的语义是"某条策略当前选中的出口"，不是"接口在"。
	chosen := map[string]bool{}
	for _, h := range active {
		if h.ProfileID != "" {
			chosen[h.ProfileID] = true
		}
	}
	for _, t := range tunnels {
		h := health[t.ProfileID]
		if h.State == "" {
			h.State = policy.HealthUnknown // 零值不是第五种状态：归一成"还没观测过"
		}
		st.Tunnels = append(st.Tunnels, TunnelState{
			ProfileID: t.ProfileID, Iface: t.Iface, Idx: t.Idx,
			Mark: t.Mark, Table: t.Table, Prio: t.Prio,
			Health: h, Active: chosen[t.ProfileID],
		})
	}

	// ③ 策略投影（候选按优先级升序，直连以 ProfileID=="" 表达）。
	for _, p := range policies {
		if p == nil {
			continue
		}
		st.Policies = append(st.Policies, PolicyState{
			ID: p.ID, Name: p.Name, ActiveHop: active[p.ID].ProfileID,
			Hops: p.HopsSorted(), Enabled: p.Enabled, Switchback: p.Switchback,
		})
	}

	// ④ 现行 ip 规则 + nft 计数器（两个独立的观测来源，各自标记）。
	if e.d.Loader == nil {
		st.Problems = append(st.Problems, "rules: 未观测（没有注入 Loader）")
		st.Problems = append(st.Problems, "counters: 未观测（没有注入 Loader）")
	} else {
		if rules, obs, rerr := e.d.Loader.ListRules(ctx); rerr != nil {
			st.Problems = append(st.Problems, "rules: "+rerr.Error())
		} else if !obs {
			st.Problems = append(st.Problems, "rules: 未观测（`ip -4 -j rule show` 没有输出）")
		} else {
			st.Rules, st.RulesObserved = rules, true
		}
		counters, cobs, cerr := e.d.Loader.Counters(ctx)
		switch {
		case cerr != nil:
			st.Problems = append(st.Problems, "counters: "+cerr.Error())
		case !cobs:
			st.Problems = append(st.Problems, "counters: 未观测（`nft -j list table` 没有输出或表不存在）")
		default:
			st.Counters, st.CountersObserved = counters, true
			for _, c := range counters {
				if c.Present {
					continue
				}
				// I2：0 包数与"渲染漏了 counter"在数据上不可区分，只有 Present 能分开。
				// 漏了 counter 是我们的缺陷（这条规则永远不会有计数），必须显式说出来。
				st.Problems = append(st.Problems, "counters: counter missing: 规则 "+c.Comment+
					" 缺少 counter 语句（渲染漏了？该规则计数将恒为 0）")
			}
		}
	}

	// ⑤ sysfs 接口计数（直接读，不跑命令；真实路径由 SysRoot 注入）。
	sysRoot := e.d.SysRoot
	if sysRoot == "" {
		sysRoot = defaultSysRoot
	}
	for _, t := range tunnels {
		c := netctl.ReadIfaceCounters(sysRoot, t.Iface)
		st.Iface[t.Iface] = c
		if !c.Observed {
			st.Problems = append(st.Problems, "iface "+t.Iface+": 未观测（读不到 "+sysRoot+"/class/net/"+t.Iface+"/statistics）")
		}
	}

	// ⑥ 期望路由：从**同一份** Ruleset 的 RuleOps 推导（与原子装载同源）。
	compiled := projectPolicies(policies, active, tunnelIndex(tunnels))
	rs, cerr := policy.Compile(policy.CompileInput{
		Policies:   compiled,
		Tunnels:    tunnels,
		Active:     flatActive(active),
		Guard:      e.d.Guard,
		Generation: st.Generation,
	})
	if cerr != nil {
		st.Problems = append(st.Problems, "routes: 编译失败（"+cerr.Error()+"）")
	} else {
		st.Routes = routeEntries(policy.RuleOps(rs))
	}

	// ⑥b 站点主表路由（I7）：站点网段铺在 **main** 表，不观测它就会漏掉"站点到底通不通"
	// 最直接的一条证据。只取 dev 属于 fnv-* 的条目（别的 main 路由不是我们的观测面）。
	if e.d.Loader != nil {
		mainRoutes, obs, merr := e.d.Loader.MainRoutes(ctx)
		switch {
		case merr != nil:
			st.Problems = append(st.Problems, "main routes: "+merr.Error())
		case !obs:
			st.Problems = append(st.Problems, "main routes: 未观测（`ip -4 -j route show table main` 没有输出）")
		default:
			st.MainRoutesObserved = true
			for _, r := range mainRoutes {
				st.Routes = append(st.Routes, RouteEntry{Table: r.Table, Dst: r.Dst, Dev: r.Dev})
			}
		}
	}

	// ⑦ 聚合：OR 只说明"至少有一项是真采集"，逐项标记才是判据。
	st.Observed = st.RulesObserved || st.CountersObserved || st.MainRoutesObserved
	for _, c := range st.Iface {
		st.Observed = st.Observed || c.Observed
	}
	for _, c := range st.Checks {
		st.Observed = st.Observed || c.Observed
	}
	return st, nil
}

// defaultSysRoot 是生产环境的 sysfs 根（接口计数的唯一来源）。
const defaultSysRoot = "/sys"

// routeEntries 把 `route replace` 类 op 转成观测面的 RouteEntry（dst/dev/table）。
//
// 只看 Argv 不看 Kind：Kind 是 policy 包的内部语义标签，执行/观测都应以 argv 为准
// （与 netctl.tablesFromOps 的判据一致）。
func routeEntries(ops []policy.IPOp) []RouteEntry {
	out := make([]RouteEntry, 0, len(ops))
	for _, op := range ops {
		a := op.Argv
		if len(a) < 6 || a[2] != "route" || a[3] != "replace" {
			continue
		}
		re := RouteEntry{Dst: a[4]}
		for i := 5; i+1 < len(a); i++ {
			switch a[i] {
			case "dev":
				re.Dev = a[i+1]
			case "table":
				if n, err := strconv.Atoi(a[i+1]); err == nil {
					re.Table = n
				}
			}
		}
		out = append(out, re)
	}
	return out
}

// Run 是阻塞循环（DRY-RUN 部署下由 app 决定不启动）。
//
// 节奏取所有启用策略里最小的 interval（健康策略的默认 1000ms）。真正的调度/退避策略
// 属于 Task 13 的装配面，这里只保证"错了不退出循环"：一次 tick 失败不该让守护进程死掉。
func (e *Engine) Run(ctx context.Context) error {
	interval := e.tickInterval(ctx)
	e.d.Logger.Info("routing: engine loop started", "interval", interval, "budget", e.budget())
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		if _, _, err := e.RunOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			e.d.Logger.Warn("routing: tick failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

// reconcile 计算期望规则集并（必要时）原子装载 + 自检。
//
// active 是**决策后**的活动出口（RunOnce 传决策结果，Reconcile 传库里的值）。
// budgetStart 是切换预算的起点（裁定 I2：首次失败判定）；零值表示"无预算"
// （API 的显式 apply 路径 —— 那不是故障切换，不受 S2 的 5s SLO 约束）。
func (e *Engine) reconcile(ctx context.Context, active map[string]policy.ActiveHop, budgetStart time.Time, reason string) (Result, error) {
	policies, tunnels, err := e.inputs(ctx)
	if err != nil {
		return Result{}, err
	}

	// 编译输入里的 Egress 要按决策结果裁剪：编译层只能看到"接口在不在"（Tunnel.Up），
	// 看不到"健康不健康"。不裁剪的话，一条健康为 down 但接口还在的隧道会被 pickHop
	// 重新选中 —— 故障切换与 on_all_down=block/direct（R1）就都失效了。
	compiled := projectPolicies(policies, active, tunnelIndex(tunnels))

	// 哈希用"不含代数"的规则集：代数只是审计序号，若参与哈希，每次装载后代数+1
	// 会让哈希永远对不上，跳过装载（零抖动）就永远失效。
	rs, err := policy.Compile(policy.CompileInput{
		Policies:   compiled,
		Tunnels:    tunnels,
		Active:     flatActive(active),
		Guard:      e.d.Guard,
		Generation: 0,
	})
	if err != nil {
		return Result{}, err
	}
	text, err := policy.RenderNft(rs)
	if err != nil {
		return Result{}, err
	}
	hash := hashOf(text)
	e.mu.Lock()
	lastHash, gen := e.lastHash, e.gen
	e.mu.Unlock()
	if hash == lastHash {
		return Result{Generation: gen, Skipped: true, Warnings: rs.Warnings}, nil
	}

	// 预算判定（装载前，快速失败）：一旦超标就什么都别做 —— "不留半应用状态"的第一道落点。
	if !budgetStart.IsZero() && e.elapsed(budgetStart) > e.budget() {
		return Result{Warnings: rs.Warnings}, fmt.Errorf("%w: elapsed %s > budget %s before load (nothing applied)",
			ErrBudgetExceeded, e.elapsed(budgetStart), e.budget())
	}
	// 提交前的最后判定：走 Apply 的 BeforeCommit 钩子，把 Apply 自己的快照与预检耗时
	// 也算进预算（裁定 I2）。钩子返回错误时内核仍未被触碰 —— 不提交、不回滚。
	var beforeCommit func() error
	if !budgetStart.IsZero() {
		beforeCommit = func() error {
			if d := e.elapsed(budgetStart); d > e.budget() {
				return fmt.Errorf("%w: elapsed %s > budget %s before commit (nothing applied)",
					ErrBudgetExceeded, d, e.budget())
			}
			return nil
		}
	}

	// 装载用的文本带真实代数（审计/排障可读）。
	rs.Generation = gen + 1
	if text, err = policy.RenderNft(rs); err != nil {
		return Result{Warnings: rs.Warnings}, err
	}
	ops := policy.RuleOps(rs)
	tables := tablesOf(rs)

	// 风险门禁（fail-closed）由 netctl.Apply **在内部**执行（裁定 I3）：它自己取快照、
	// 自己判 Observed 与 Risks，因此不存在"引擎看过一次快照、Apply 装载前又变了"的缝。
	// 引擎只负责把它的哨兵翻译成上层能读的错误（ErrBlockingRisks）。
	plan := netctl.ApplyPlan{
		Text:         text,
		Ops:          ops,
		Probes:       probesOf(rs),
		Mgmt:         mgmtAddr(e.d.Guard),
		Tables:       tables,
		BeforeCommit: beforeCommit,
	}
	rcpt, aerr := e.d.Loader.Apply(ctx, plan)
	res := Result{Warnings: rs.Warnings, VChecks: rcpt.Checks, Risks: rcpt.Risks,
		RolledBack: rcpt.RolledBack, Ops: rcpt.Ops}
	if aerr != nil {
		if errors.Is(aerr, netctl.ErrRisksPresent) {
			// 双哨兵：调用方既能按引擎契约（ErrBlockingRisks）判定，也能按 netctl 契约
			// （ErrRisksPresent）判定 —— 两个 %w 都能被 errors.Is 命中。
			return res, fmt.Errorf("%w: %w", ErrBlockingRisks, aerr)
		}
		// netctl 已经在内部按快照回滚（ErrLoadFailed + RolledBack=true 表示回滚成功；
		// ErrRollbackFailed 表示内核处于未知状态）。引擎不重复回滚，只如实上报。
		return res, aerr
	}

	e.mu.Lock()
	e.lastHash, e.reloads, e.gen, e.lastLoadedAt = hash, e.reloads+1, gen+1, e.d.Now()
	// 自检结果只有**成功装载**才配叫观测：失败/回滚时那些 Check 是"没测成"。
	e.lastChecks = append([]netctl.Check(nil), rcpt.Checks...)
	e.mu.Unlock()
	res.Loaded, res.Generation = true, gen+1
	if !budgetStart.IsZero() && e.elapsed(budgetStart) > e.budget() {
		res.Slow = true
	}
	e.d.Logger.Info("routing: ruleset loaded", "reason", reason, "generation", res.Generation,
		"tunnels", len(rs.Tunnels), "ops", res.Ops, "slow", res.Slow)
	return res, nil
}

// probeAll 对每条被引用的隧道做一次探测，更新内存健康表并发出迁移事件。
//
// 并发：隧道之间并行（每隧道一个 goroutine），隧道内按目标串行（首个成功即止）。
// 串行会吃掉预算：2 目标 × 700ms 超时 × N 隧道，2 条隧道就是 2.8s，装载与自检就没时间了。
func (e *Engine) probeAll(ctx context.Context, policies []*policy.Policy, tunnels []policy.Tunnel) error {
	idx := tunnelIndex(tunnels)
	type job struct {
		id     string
		bind   probe.Bind
		cfg    policy.HealthPolicy
		prober probe.Prober
	}
	jobs := map[string]job{}
	for _, p := range policies {
		if !p.Enabled {
			continue
		}
		cfg := p.Health.Normalize()
		pr := e.d.Prober(cfg)
		for _, h := range p.Egress {
			if h.ProfileID == "" {
				continue
			}
			if _, seen := jobs[h.ProfileID]; seen {
				continue
			}
			t, ok := idx[h.ProfileID]
			if !ok {
				continue // 实例已删除：没有接口可绑，探测无从谈起（编译层会告警）
			}
			// Mark 是必需项（C1）：没有它，包走 main 表，探测测的是"本机有没有网"。
			jobs[h.ProfileID] = job{id: h.ProfileID,
				bind: probe.Bind{Device: t.Iface, Source: t.Source, Mark: t.Mark},
				cfg:  cfg, prober: pr}
		}
	}
	if len(jobs) == 0 {
		return nil
	}

	type outcome struct {
		id  string
		res probe.Result
		err error
	}
	results := make([]outcome, 0, len(jobs))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		go func(j job) {
			defer wg.Done()
			res, err := probeTargets(ctx, j.prober, j.cfg, j.bind)
			mu.Lock()
			results = append(results, outcome{id: j.id, res: res, err: err})
			mu.Unlock()
		}(j)
	}
	wg.Wait()
	// 不变量/环境错误优先：一条都不能拿来判健康（见 probe.IsFatal）。
	for _, o := range results {
		if o.err != nil {
			return o.err
		}
	}

	now := e.d.Now()
	var events []healthEvent
	e.mu.Lock()
	for _, o := range results {
		prev := e.health[o.id]
		next := prev.ObserveRTT(o.res.OK, o.res.RTT, now, jobs[o.id].cfg)
		e.health[o.id] = next
		// I2：首次失败判定时刻（成功一次即清空）—— 切换预算从这里起算。
		if o.res.OK {
			delete(e.firstFail, o.id)
		} else if _, seen := e.firstFail[o.id]; !seen {
			e.firstFail[o.id] = now
		}
		if next.State == prev.State {
			continue
		}
		switch next.State {
		case policy.HealthDegraded:
			events = append(events, healthEvent{"tunnel.degraded", "warn", o.id,
				fmt.Sprintf("隧道 %s 连续 %d 次探测失败（degraded）", o.id, next.ConsecFail)})
		case policy.HealthDown:
			events = append(events, healthEvent{"tunnel.down", "error", o.id,
				fmt.Sprintf("隧道 %s 连续 %d 次探测失败（down）", o.id, next.ConsecFail)})
		case policy.HealthUp:
			events = append(events, healthEvent{"tunnel.recovered", "info", o.id,
				fmt.Sprintf("隧道 %s 恢复（连续 %d 次成功）", o.id, next.ConsecOK)})
		}
	}
	e.mu.Unlock()
	for _, ev := range events {
		e.emit(ctx, ev.Kind, ev.Severity, ev.ProfileID, ev.Message, "")
	}
	return nil
}

// healthEvent 是"非决策类"健康迁移事件（tunnel.degraded / tunnel.down / tunnel.recovered）
// 的内部载体：它的 PolicyID 语义是 profileID，所以不复用 policy.SwitchEvent。
type healthEvent struct {
	Kind      string
	Severity  string
	ProfileID string
	Message   string
}

// probeTargets 在一条隧道上依次试健康策略的目标，首个成功即返回。
//
// 每次探测套一层 timeout（health.timeout_ms）：一条卡死的探测不该占满整个预算。
func probeTargets(ctx context.Context, pr probe.Prober, cfg policy.HealthPolicy, bind probe.Bind) (probe.Result, error) {
	var last probe.Result
	timeout := time.Duration(cfg.TimeoutMS) * time.Millisecond
	for _, tgt := range cfg.Targets {
		pctx := ctx
		cancel := func() {}
		if timeout > 0 {
			pctx, cancel = context.WithTimeout(ctx, timeout)
		}
		res, err := pr.Probe(pctx, probe.Target{Addr: tgt, Port: cfg.Port}, bind)
		cancel()
		if err != nil {
			// "我们没法测"（mark 没设上 / 平台不支持 / ctx 取消）必须上抛，
			// 绝不折算成"这条隧道不通"。
			if probe.IsFatal(err) {
				return probe.Result{}, err
			}
			last = probe.Result{Err: err.Error()}
			continue
		}
		if res.OK {
			return res, nil
		}
		last = res
	}
	return last, nil
}

// switchMessage 把切换事件变成一行人话（事件列表里直接可读）。
func switchMessage(ev policy.SwitchEvent) string {
	from, to := hopName(ev.From), hopName(ev.To)
	switch ev.Reason {
	case policy.SwitchReasonNoCandidate:
		return fmt.Sprintf("无可用出口：%s → %s（on_all_down=%s）", from, to, ev.DownMode)
	case policy.SwitchReasonSwitchback:
		return fmt.Sprintf("回切：%s → %s", from, to)
	default:
		return fmt.Sprintf("切换（%s）：%s → %s", ev.Reason, from, to)
	}
}

// switchDetail 是事件的 detail JSON（只放非敏感字段：出口 id 与原因）。
func switchDetail(ev policy.SwitchEvent) string {
	detail := fmt.Sprintf(`{"from":%q,"to":%q,"reason":%q`, ev.From, ev.To, ev.Reason)
	if ev.DownMode != "" {
		detail += fmt.Sprintf(`,"down_mode":%q`, ev.DownMode)
	}
	return detail + "}"
}

func hopName(id string) string {
	if id == "" {
		return "直连"
	}
	return id
}

func (e *Engine) emit(ctx context.Context, kind, severity, policyID, message, detail string) {
	if e.d.Emit == nil {
		return
	}
	if err := e.d.Emit(ctx, kind, severity, policyID, message, detail); err != nil {
		// 审计失败不拖垮主流程（与 store.AppendEvent 的约定一致），但要留痕。
		e.d.Logger.Warn("routing: emit event failed", "kind", kind, "error", err)
	}
}

func (e *Engine) inputs(ctx context.Context) ([]*policy.Policy, []policy.Tunnel, error) {
	policies, err := e.d.Store.ListPolicies(ctx)
	if err != nil {
		return nil, nil, err
	}
	tunnels, issues, err := e.tunnelSet(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, i := range issues {
		e.d.Logger.Warn("routing: profile projection issue", "field", i.Field, "code", i.Code, "message", i.Message)
	}
	return policies, tunnels, nil
}

// tunnelSet 是**唯一**的隧道来源解析（N1）。
//
// TunnelSource 优先（单测注入）；否则用 ProfileSource + ProjectTunnels（生产装配路径，
// Masquerade 由 spec.NoMasquerade 决定，见 C2）。State 与 inputs 都必须走这里 ——
// 早先 State 只读 TunnelSource，装配层给 ProfileSource 时观测面就看不到任何隧道，
// 等于把 T13 的价值归零。
func (e *Engine) tunnelSet(ctx context.Context) ([]policy.Tunnel, []domain.Issue, error) {
	if e.d.TunnelSource != nil {
		tunnels, err := e.d.TunnelSource(ctx)
		return tunnels, nil, err
	}
	if e.d.ProfileSource == nil {
		return nil, nil, nil
	}
	profiles, err := e.d.ProfileSource(ctx)
	if err != nil {
		return nil, nil, err
	}
	tunnels, issues := ProjectTunnels(profiles, e.d.TunnelUp)
	return tunnels, issues, nil
}

// guardSiteConflict 是 apply 前的站点冲突门禁（C1）。
//
// 它是**跨 profile** 的检查：PeerSource 给的是全部对端，因此"两个 profile 各宣告同一
// 远端网段"这种冲突能被看见（只看单个 profile 的 peers 永远看不见）。
// 返回的错误链里带 ErrSiteConflict，调用方可用 errors.Is 判定；消息里逐条列出冲突网段
// 与两侧归属（站点名 + profileID），便于用户直接定位该改哪一个。
//
// 没有 PeerSource 时直接放行：那是"装配层还没接对端来源"，不是"没有冲突"——
// 但 Engine 没有别的权限模型可用，只能不拦（T15 的保存校验同样会调 CheckSiteConflict）。
func (e *Engine) guardSiteConflict(ctx context.Context) error {
	if e.d.PeerSource == nil {
		return nil
	}
	peers, err := e.d.PeerSource(ctx)
	if err != nil {
		return err
	}
	if err := CheckSiteConflict(peers, e.d.LocalCIDRs); err != nil {
		e.noteEnv(ctx, "routing.site_conflict", err.Error())
		return err
	}
	return nil
}

// CheckSiteConflict 是站点冲突门禁的**可复用入口**（T15 的保存校验、control 的
// apply 前校验、以及这里的 Engine 都该调同一个函数，避免三处判据漂移）。
func CheckSiteConflict(peers []domain.Peer, localCIDRs []netip.Prefix) error {
	return SiteConflictError(domain.SiteConflict(localCIDRs, peers))
}

// noteEnv 记录一次环境级故障，并且**只在内容变化时**发事件。
//
// 为什么去重：这些故障发生在每秒一次的收敛循环里，不去重就是每秒一条 error 事件，
// 事件表会被刷爆、真正的切换事件也会被淹没。
func (e *Engine) noteEnv(ctx context.Context, kind, msg string) {
	e.mu.Lock()
	dup := e.envKind == kind && e.envMsg == msg
	e.envKind, e.envMsg = kind, msg
	e.mu.Unlock()
	if dup {
		return
	}
	e.emit(ctx, kind, "error", "", msg, "")
}

// clearEnv 在一次健康的探测轮之后清掉环境故障（否则 UI 会永远显示一条已恢复的错误）。
func (e *Engine) clearEnv() {
	e.mu.Lock()
	e.envKind, e.envMsg = "", ""
	e.mu.Unlock()
}

func (e *Engine) begin() bool {
	select {
	case e.busy <- struct{}{}:
		return true
	default:
		return false
	}
}

func (e *Engine) end() { <-e.busy }

func (e *Engine) budget() time.Duration {
	if e.d.Budget > 0 {
		return e.d.Budget
	}
	return SwitchBudget
}

func (e *Engine) elapsed(start time.Time) time.Duration {
	if start.IsZero() {
		return 0
	}
	return e.d.Now().Sub(start)
}

func (e *Engine) healthSnapshot() map[string]policy.Health {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]policy.Health, len(e.health))
	for k, v := range e.health {
		out[k] = v
	}
	return out
}

// tickInterval 取所有启用策略里最小的探测间隔（默认 1s）。
func (e *Engine) tickInterval(ctx context.Context) time.Duration {
	policies, err := e.d.Store.ListPolicies(ctx)
	if err != nil || len(policies) == 0 {
		return time.Second
	}
	min := 0
	for _, p := range policies {
		if p == nil || !p.Enabled {
			continue
		}
		iv := p.Health.Normalize().IntervalMS
		if min == 0 || iv < min {
			min = iv
		}
	}
	if min == 0 {
		return time.Second
	}
	return time.Duration(min) * time.Millisecond
}

// merge 把 reconcile 的结果并入本轮整体结果（保留事件与代理号）。
func merge(res Result, out Result) Result {
	res.Loaded = out.Loaded
	res.Skipped = out.Skipped
	res.Generation = out.Generation
	res.VChecks = out.VChecks
	res.Risks = out.Risks
	res.RolledBack = out.RolledBack
	res.Ops = out.Ops
	res.Slow = out.Slow
	if len(out.Warnings) > 0 {
		res.Warnings = append(res.Warnings, out.Warnings...)
	}
	return res
}

// projectPolicies 按决策结果裁剪每条策略的候选出口（见 reconcile 的说明）。
//
// 裁剪规则：
//   - 直连候选永远保留（它不依赖隧道）；
//   - 实例已删除的候选保留（让编译层照常发 HOP_PROFILE_MISSING 告警）；
//   - 隧道候选只在"它就是本轮决策选中的那个"时保留；
//   - 策略还没有任何决策（库里没有活动出口）时**不裁剪** —— 否则首次 apply 会把
//     所有策略判成"无候选"而阻断（一次配置下发造成一次全网中断）。
func projectPolicies(policies []*policy.Policy, active map[string]policy.ActiveHop, idx map[string]policy.Tunnel) []policy.Policy {
	out := make([]policy.Policy, 0, len(policies))
	for _, p := range policies {
		if p == nil {
			continue
		}
		cp := *p
		if _, decided := active[p.ID]; decided {
			chosen := active[p.ID].ProfileID
			hops := make([]policy.EgressHop, 0, len(p.Egress))
			for _, h := range p.HopsSorted() {
				if h.ProfileID == "" || h.ProfileID == chosen {
					hops = append(hops, h)
					continue
				}
				if _, ok := idx[h.ProfileID]; !ok {
					hops = append(hops, h) // 已删除的实例：留给编译层告警
				}
			}
			cp.Egress = hops
		}
		out = append(out, cp)
	}
	return out
}

// flatActive 把 ActiveHop 表压成编译层要的 policyID → profileID。
func flatActive(in map[string]policy.ActiveHop) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v.ProfileID
	}
	return out
}

// upTunnels 返回可用隧道池（profile 在、接口在）。
// 注意"可用"= 接口在，**不含**健康判定：健康是决策层的输入，不是隧道存在性的一部分
// （否则每次探测抖动都会让 ip rule/route 跟着重装）。
func upTunnels(tunnels []policy.Tunnel) []string {
	out := make([]string, 0, len(tunnels))
	for _, t := range tunnels {
		if t.Up {
			out = append(out, t.ProfileID)
		}
	}
	return out
}

// tablesOf 是本轮要触碰的路由表（只含 Up 隧道，与 RuleOps 的 route replace 同源）。
func tablesOf(rs policy.Ruleset) []int {
	out := make([]int, 0, len(rs.Tunnels))
	for _, t := range rs.Tunnels {
		if t.Up {
			out = append(out, t.Table)
		}
	}
	return out
}

// probesOf 是本轮的自检点：每个 Up 隧道用 `ip route get <probe> mark <mark>` 验证
// "带该 mark 的流量真的从该接口出去"。
func probesOf(rs policy.Ruleset) []netctl.RouteProbe {
	out := make([]netctl.RouteProbe, 0, len(rs.Tunnels))
	for _, t := range rs.Tunnels {
		if !t.Up {
			continue
		}
		out = append(out, netctl.RouteProbe{Probe: routeProbeAddr, Mark: t.Mark, WantIface: t.Iface})
	}
	return out
}

// routeProbeAddr 是路由自检用的探测地址（与健康探测的目标无关：自检只关心
// "内核会把这个包送去哪个接口"，任意公网地址都行）。
var routeProbeAddr = netip.MustParseAddr("1.1.1.1")

// mgmtAddr 取管理面自检地址：优先用配置的监听地址（更有意义），没有则回环。
func mgmtAddr(g policy.Guard) netip.Addr {
	lo := policy.MgmtLoopbackPrefix()
	for _, p := range g.Prefixes {
		a := p.Addr()
		if a.Is4() && !lo.Contains(a) {
			return a
		}
	}
	return lo.Addr()
}

// tunnelIndex 建立 profileID → Tunnel 的索引。
func tunnelIndex(tunnels []policy.Tunnel) map[string]policy.Tunnel {
	out := make(map[string]policy.Tunnel, len(tunnels))
	for _, t := range tunnels {
		out[t.ProfileID] = t
	}
	return out
}

// deref 把指针切片转成值切片（编译/决策层要值语义，避免别名互相改写）。
func deref(ps []*policy.Policy) []policy.Policy {
	out := make([]policy.Policy, 0, len(ps))
	for _, p := range ps {
		if p != nil {
			out = append(out, *p)
		}
	}
	return out
}

// changedPolicyIDs 从切换事件里取出去重后的策略 ID（顺序稳定：按首次出现）。
func changedPolicyIDs(events []policy.SwitchEvent) []string {
	seen := make(map[string]bool, len(events))
	out := make([]string, 0, len(events))
	for _, ev := range events {
		if seen[ev.PolicyID] {
			continue
		}
		seen[ev.PolicyID] = true
		out = append(out, ev.PolicyID)
	}
	return out
}

// hashOf 是规则集文本的内容指纹（幂等判断：哈希一致即跳过装载）。
func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
