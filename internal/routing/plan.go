package routing

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/netctl"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
)

// 计划（plan）与回滚（rollback）的哨兵错误。API 层按 errors.Is 映射成稳定错误码。
var (
	// ErrPlanStale 表示调用方手里的 plan_hash 与"此刻库状态下会装载的那一份"不一致。
	//
	// 全局裁定 R3：规则集是**全局单一产物**，所以变更走两步 —— PATCH/POST 只改库并
	// 返回新的 plan_hash，再由 `POST /routing/apply {plan_hash}` 一次性装载全量规则集。
	// 哈希校验的意义与 profiles 的 plan→apply 完全一致：用户看到的是 A，执行的必须是 A。
	ErrPlanStale = errors.New("routing: plan_hash does not match the current ruleset (PLAN_STALE)")

	// ErrBusy 表示"另一个规则变更正在进行"（单飞信号量已被占用）。
	//
	// 为什么必须是一个**错误**而不是 `Skipped:true, nil`：Skipped 的语义是
	// "内容没变，无需装载"（零抖动，内核已一致），而 busy 是"这次根本没看内容"。
	// 把 busy 当 Skipped 返回，API 会 200 并写"已装载"审计 —— 用户以为改完了，
	// 实际什么都没发生。这是最典型的一种谎报，必须可判别（API 映射 409 ROUTING_BUSY）。
	ErrBusy = errors.New("routing: another ruleset change is in flight (ROUTING_BUSY)")

	// ErrNoPreviousGeneration 表示"还没有上一代规则集可回滚"。
	//
	// 两种成因，都必须如实区分于"回滚失败"：
	//   - 从未成功装载过（没有第一代）；
	//   - 进程重启过（上一代只活在内存里 —— 规则集是**可重建产物**，不作为持久化真相，
	//     持久化真相是库里的策略与实例规格）。
	ErrNoPreviousGeneration = errors.New("routing: no previous ruleset generation to roll back to (NO_PREVIOUS_RULESET)")
)

// Preview 是"当前库状态下会装载什么"的只读视图（预览接口与 apply 的哈希同源）。
//
// Nft 是**不含代数**的渲染文本：代数只是审计序号，若参与哈希，每次装载后代数 +1 会让
// 哈希永远对不上，"预览 → apply" 就必然报 PLAN_STALE。
type Preview struct {
	PlanHash string
	Ruleset  policy.Ruleset
	Nft      string
	Ops      []policy.IPOp
	Warnings []domain.Issue
}

// planData 是一次编译的完整中间产物（装载与预览共用，避免两份计算漂移）。
//
// 不含 Generation：它由 loadPlan 在**装载前**才填（哈希口径刻意排除它）。
type planData struct {
	rs       policy.Ruleset // Generation=0 的编译产物
	text     string         // Generation=0 的渲染文本（哈希与预览的口径）
	hash     string
	ops      []policy.IPOp
	tables   []int
	probes   []netctl.RouteProbe
	warnings []domain.Issue
}

// generation 是"某一代已装载规则集"的完整记忆。
//
// 为什么连 active 一起记：回滚不只是把内核换回旧规则集，还要让**库里的生效出口**
// 一并回到那一代。只回滚内核的话，下一次 tick 的决策会立刻把新一代装回去
// （回滚等于没做），而库与内核不一致是最难排查的半应用状态。
type generation struct {
	pd     planData
	active map[string]policy.ActiveHop
	gen    int64
	hash   string
}

// Plan 计算当前库状态下的规则集（纯计算：不写盘、不跑命令、不改库）。
//
// override 非 nil 时在**内存里**把它合并进编译输入（同 ID 替换、否则追加），
// 用来预览"还没保存的改动"或"将要新建的策略"。这一点是必需的：
// 预览若只看库内现状，用户改完一条策略点"预览"看到的永远是**旧**规则集与旧哈希，
// 而 `in_ruleset` 会恒为 false —— 那不是预览，是欺骗。
//
// 站点冲突在这里就拒绝（与 apply 同一道门禁）：预览存在的意义就是让用户在**装载前**
// 看到"这份配置根本装不上去"。冲突条目由 api 层经 SiteConflictIssues 取出。
func (e *Engine) Plan(ctx context.Context, override *policy.Policy) (Preview, error) {
	if err := e.guardSiteConflict(ctx); err != nil {
		return Preview{}, err
	}
	active, err := e.d.Store.ActiveHops(ctx)
	if err != nil {
		return Preview{}, err
	}
	pd, err := e.buildPlan(ctx, active, override)
	if err != nil {
		return Preview{}, err
	}
	return Preview{
		PlanHash: pd.hash,
		Ruleset:  pd.rs,
		Nft:      pd.text,
		Ops:      append([]policy.IPOp(nil), pd.ops...),
		Warnings: append([]domain.Issue(nil), pd.warnings...),
	}, nil
}

// ApplyPlan 按给定 plan_hash 装载全量规则集（全局裁定 R3）。
//
// 顺序不可换：**先重算、再校验、最后装载**。校验与装载用**同一份** pd，
// 因此不存在"校验的这一份、装载的另一份"（TOCTOU）；两次独立计算再比较哈希的写法
// 会在两次计算之间留下一个缝（库被另一路请求改了 → 校验 A、装载 B）。
func (e *Engine) ApplyPlan(ctx context.Context, planHash string) (Result, error) {
	if !e.begin() {
		// Skipped 保留在结果里（"这一轮没有装"），但错误必须给出去：
		// 否则 API 会把它当成成功并写审计（见 ErrBusy 的注释）。
		return Result{Skipped: true}, fmt.Errorf("%w: apply %s", ErrBusy, planHash)
	}
	defer e.end()
	// 显式 apply 也会真的落地：站点冲突门禁不能因为"不是故障切换"而跳过（C1）。
	if err := e.guardSiteConflict(ctx); err != nil {
		return Result{}, err
	}
	active, err := e.d.Store.ActiveHops(ctx)
	if err != nil {
		return Result{}, err
	}
	pd, err := e.buildPlan(ctx, active, nil)
	if err != nil {
		return Result{}, err
	}
	if planHash == "" || planHash != pd.hash {
		return Result{Warnings: pd.warnings},
			fmt.Errorf("%w: given %q, current %q", ErrPlanStale, planHash, pd.hash)
	}
	return e.loadPlan(ctx, pd, active, time.Time{}, "api-apply")
}

// Rollback 把内核**与库**一起回到上一代规则集。
//
// 语义边界（必须说清楚，否则会变成一句空承诺）：
//   - 历史只活在内存里，进程重启后没有上一代（ErrNoPreviousGeneration，不是失败）；
//   - 只能回退一代：回滚之后上一代被消费掉，再调一次仍是 409 —— 回滚是"撤销上一次装载"，
//     不是一条可无限后退的时光机。要继续回退请改配置再 apply（配置才是真相）；
//   - 风险门禁照旧（ErrRisksPresent）：上一代规则集也要在一份可信的现状基线上装载。
func (e *Engine) Rollback(ctx context.Context) (Result, error) {
	if !e.begin() {
		return Result{Skipped: true}, fmt.Errorf("%w: rollback", ErrBusy)
	}
	defer e.end()

	e.mu.Lock()
	prev, gen := e.prev, e.gen
	e.mu.Unlock()
	if prev == nil {
		return Result{}, ErrNoPreviousGeneration
	}

	// 装载文本带真实代数（审计可读）；哈希口径仍是不含代数的那一份。
	rs := prev.pd.rs
	rs.Generation = gen + 1
	text, err := policy.RenderNft(rs)
	if err != nil {
		return Result{}, err
	}
	plan := netctl.ApplyPlan{
		Text:   text,
		Ops:    policy.RuleOps(rs),
		Probes: probesOf(rs),
		Mgmt:   mgmtAddr(e.d.Guard),
		Tables: tablesOf(rs),
	}
	rcpt, aerr := e.d.Loader.Apply(ctx, plan)
	res := Result{
		VChecks: rcpt.Checks, Risks: rcpt.Risks, RolledBack: rcpt.RolledBack, Ops: rcpt.Ops,
		Warnings: append([]domain.Issue(nil), prev.pd.warnings...),
	}
	e.noteRisks(rcpt.Risks, rcpt.Snapshot.Observed())
	if aerr != nil {
		if errors.Is(aerr, netctl.ErrRisksPresent) {
			return res, fmt.Errorf("%w: %w", ErrBlockingRisks, aerr)
		}
		return res, aerr
	}

	// 库与内核一起回到上一代。单个策略写回失败不撤销已经生效的回滚（内核已经换回去了，
	// 再动一次只会更糟），但必须逐条留痕 —— 静默失败等于让"生效出口"和内核悄悄分叉。
	for policyID, hop := range prev.active {
		if err := e.d.Store.SetActiveHop(ctx, policyID, hop.ProfileID, e.d.Now()); err != nil {
			res.Warnings = append(res.Warnings, domain.Issue{
				Field: "routing.rollback", Code: "ROLLBACK_STATE_RESTORE_FAILED",
				Severity: domain.SeverityWarning,
				Message:  "规则集已回滚，但策略 " + policyID + " 的生效出口未能写回库（下一个 tick 会按库重新收敛）",
				Hint:     err.Error(),
			})
		}
	}

	e.mu.Lock()
	e.gen++
	loaded := e.gen
	e.prev = nil // 只能回退一代
	e.lastHash, e.lastLoadedAt = prev.pd.hash, e.d.Now()
	e.lastChecks = append([]netctl.Check(nil), rcpt.Checks...)
	e.cur = &generation{pd: prev.pd, active: copyActive(prev.active), gen: loaded, hash: prev.pd.hash}
	e.mu.Unlock()

	res.Loaded, res.Generation, res.PlanHash = true, loaded, prev.pd.hash
	res.Notes = append(res.Notes, "已撤销到上一代规则集，并把库里的生效出口一并回到那一代；继续回退请改配置后重新 apply")
	e.emit(ctx, "routing.rollback", "warn", "",
		fmt.Sprintf("规则集已回滚到上一代（第 %d 代）", loaded), "")
	e.d.Logger.Info("routing: ruleset rolled back", "generation", loaded, "ops", res.Ops)
	return res, nil
}

// SiteConflictIssues 是站点冲突的结构化形态（与 CheckSiteConflict **同一实现**）。
//
// API 需要逐条 issue 才能把 422 的 codes（S2S_CIDR_CONFLICT / CIDR_OVERLAP）填进去，
// 而 CheckSiteConflict 只给一句聚合错误。两个入口共用 domain.SiteConflict，
// 因此不存在"保存时放过、apply 时拦下"的判据漂移。
func SiteConflictIssues(peers []domain.Peer, localCIDRs []netip.Prefix) []domain.Issue {
	return domain.SiteConflict(localCIDRs, peers)
}

// buildPlan 是 reconcile / Plan / ApplyPlan 的**唯一**编译入口。
//
// override 只被 Plan（预览）使用：它在内存里替换/追加一条策略，**不落库**。
func (e *Engine) buildPlan(ctx context.Context, active map[string]policy.ActiveHop, override *policy.Policy) (planData, error) {
	policies, tunnels, err := e.inputs(ctx)
	if err != nil {
		return planData{}, err
	}
	if override != nil {
		policies = withOverride(policies, override)
	}

	// 活动出口指向**不参与编译**的实例（停用/删除）：按"没有活动出口"处理。
	//
	// 为什么不能留给 Compile 的 ErrNoTunnel：那会让一条被停用的实例把**整份**规则集
	// 变成不可编译（所有策略都无法 apply，连预览都 422）—— 比 F1 本身更糟。
	// 投影层已经决定"停用实例不产出任何路由/标记输入"，这里只是让活动表同意这个结论。
	active = activeWithoutMissing(active, tunnelIndex(tunnels))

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
		return planData{}, err
	}
	text, err := policy.RenderNft(rs)
	if err != nil {
		return planData{}, err
	}
	return planData{
		rs: rs, text: text, hash: hashOf(text),
		ops: policy.RuleOps(rs), tables: tablesOf(rs), probes: probesOf(rs),
		warnings: rs.Warnings,
	}, nil
}

// activeWithoutMissing 丢掉指向"不在编译输入里的实例"的活动出口。
//
// 单条策略的活动出口若是已停用/已删除的实例，它在规则集里**没有可用出口**：
// 保留它只会让 Compile 按 ErrNoTunnel 拒绝整表。丢弃后该策略按正常语义
// （优先候选 / on_all_down）重新收敛 —— 这正是用户停用实例时期望的行为。
func activeWithoutMissing(active map[string]policy.ActiveHop, tuns map[string]policy.Tunnel) map[string]policy.ActiveHop {
	if len(active) == 0 {
		return active
	}
	out := make(map[string]policy.ActiveHop, len(active))
	for pid, h := range active {
		if h.ProfileID == "" {
			out[pid] = h
			continue
		}
		if _, ok := tuns[h.ProfileID]; ok {
			out[pid] = h
		}
	}
	return out
}

// loadPlan 把一份**已计算好**的规则集原子装载（必要时跳过零抖动）。
//
// active 与 pd 必须同源（同一时刻的库状态）：回滚要靠它把"生效出口"一并带回上一代。
func (e *Engine) loadPlan(ctx context.Context, pd planData, active map[string]policy.ActiveHop, budgetStart time.Time, reason string) (Result, error) {
	e.mu.Lock()
	lastHash, gen := e.lastHash, e.gen
	e.mu.Unlock()
	if pd.hash == lastHash {
		return Result{Generation: gen, Skipped: true, PlanHash: pd.hash, Warnings: pd.warnings}, nil
	}

	// 预算判定（装载前，快速失败）：一旦超标就什么都别做 —— "不留半应用状态"的第一道落点。
	if !budgetStart.IsZero() && e.elapsed(budgetStart) > e.budget() {
		return Result{Warnings: pd.warnings}, fmt.Errorf("%w: elapsed %s > budget %s before load (nothing applied)",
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
	rs := pd.rs
	rs.Generation = gen + 1
	text, err := policy.RenderNft(rs)
	if err != nil {
		return Result{Warnings: pd.warnings}, err
	}

	// 风险门禁（fail-closed）由 netctl.Apply **在内部**执行（裁定 I3）：它自己取快照、
	// 自己判 Observed 与 Risks，因此不存在"引擎看过一次快照、Apply 装载前又变了"的缝。
	// 引擎只负责把它的哨兵翻译成上层能读的错误（ErrBlockingRisks）。
	plan := netctl.ApplyPlan{
		Text:         text,
		Ops:          pd.ops,
		Probes:       pd.probes,
		Mgmt:         mgmtAddr(e.d.Guard),
		Tables:       pd.tables,
		BeforeCommit: beforeCommit,
	}
	rcpt, aerr := e.d.Loader.Apply(ctx, plan)
	res := Result{Warnings: pd.warnings, VChecks: rcpt.Checks, Risks: rcpt.Risks,
		RolledBack: rcpt.RolledBack, Ops: rcpt.Ops}
	e.noteRisks(rcpt.Risks, rcpt.Snapshot.Observed())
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
	e.lastHash, e.reloads, e.gen, e.lastLoadedAt = pd.hash, e.reloads+1, gen+1, e.d.Now()
	// 自检结果只有**成功装载**才配叫观测：失败/回滚时那些 Check 是"没测成"。
	e.lastChecks = append([]netctl.Check(nil), rcpt.Checks...)
	// 上一代只保留**成功装载**过的那一份：回滚的基线不能是"算过一遍"的计划。
	e.prev = e.cur
	e.cur = &generation{pd: pd, active: copyActive(active), gen: gen + 1, hash: pd.hash}
	e.mu.Unlock()
	res.Loaded, res.Generation, res.PlanHash = true, gen+1, pd.hash
	if !budgetStart.IsZero() && e.elapsed(budgetStart) > e.budget() {
		res.Slow = true
	}
	e.d.Logger.Info("routing: ruleset loaded", "reason", reason, "generation", res.Generation,
		"tunnels", len(rs.Tunnels), "ops", res.Ops, "slow", res.Slow)
	return res, nil
}

// withOverride 在内存里合并一条策略：同 ID 替换，否则追加。
//
// 不校验、不排序：Compile 自己会按 (sort_order, id) 排序并只编启用的策略；
// 校验是 API 保存/预览前的事（那里有 issue 列表可回给用户）。
func withOverride(policies []*policy.Policy, one *policy.Policy) []*policy.Policy {
	out := make([]*policy.Policy, 0, len(policies)+1)
	replaced := false
	for _, p := range policies {
		if p != nil && p.ID == one.ID {
			out = append(out, one)
			replaced = true
			continue
		}
		out = append(out, p)
	}
	if !replaced {
		out = append(out, one)
	}
	return out
}

// noteRisks 记住最近一次装载前快照的已知缺口（State.Risks 的来源）。
//
// **只有真的读到现状**才算"risks 判定完成"：快照未观测时我们对 risks 一无所知，
// 此时把 risksObserved 置 true 会让 State 报 `risks_observed:true, risks:[]` ——
// 那正好违反了"未观测 ≠ 没有风险"（F7）。所以这里按快照的观测状态分支。
func (e *Engine) noteRisks(risks []string, observed bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !observed {
		e.lastRisks, e.risksObserved = nil, false
		return
	}
	e.lastRisks = append([]string(nil), risks...)
	e.risksObserved = true
}

// copyActive 是活动出口表的防御性拷贝（回滚历史不能与库的读结果共享底层 map）。
func copyActive(in map[string]policy.ActiveHop) map[string]policy.ActiveHop {
	if in == nil {
		return nil
	}
	out := make(map[string]policy.ActiveHop, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
