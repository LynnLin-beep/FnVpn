package netctl

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/LynnLin-beep/FnVpn/internal/policy"
)

// ErrStateUnobserved 表示「读不到现状」—— Apply 拒绝在未知基线上叠加变更
// （API 层映射成 STATE_UNOBSERVED；审查裁定 C5）。
//
// 为什么必须 fail-closed 而不是「尽力而为」：未观测到现状时我们不知道已有哪些规则，
// 于是只能盲目 add → 已存在的条目 EEXIST；而失败后的回滚又没有基线可恢复，最终留下
// 「规则指向已复原的表」的残局 —— 那台机器要么黑洞、要么明文泄露，且状态无法解释。
var ErrStateUnobserved = errors.New("netctl: routing state unobserved (STATE_UNOBSERVED)")

// RouteProbe 是一次路由自检的输入：用该 mark 查 probe 地址，期望出口是 WantIface。
type RouteProbe struct {
	Probe     netip.Addr
	Mark      uint32
	WantIface string
}

// ApplyPlan 是一次完整的收敛计划：规则集文本 + ip 期望状态 + 自检点。
//
// 三者由**同一个** policy.Ruleset 推导（RenderNft / RuleOps），在这里被原子地落地。
// Tables 为空时从 Ops 里反解（`route replace … table N`），供快照与回滚使用；
// MgmtMarks 为空时从 Ops 的 fwmark 选择器反解（= 已上线 idx 的集合）。
type ApplyPlan struct {
	Text      string
	Ops       []policy.IPOp
	Probes    []RouteProbe
	Mgmt      netip.Addr
	MgmtMarks []uint32
	Tables    []int
	// BeforeCommit 在 `nft -c -f` 预检**通过之后**、`nft -f` 提交**之前**调用；
	// 返回错误则中止本次收敛（内核此刻仍未被触碰，因此不回滚、也不谎称回滚）。
	//
	// 为什么需要这个钩子：调用方（策略引擎）的切换预算必须覆盖到"提交前最后一刻"，
	// 包括 Apply 自己的快照与预检耗时；而只有 Apply 知道预检什么时候结束。
	BeforeCommit func() error
}

// ApplyReceipt 是一次收敛的凭证（成功与失败都返回，便于上层如实汇报）。
type ApplyReceipt struct {
	Snapshot StateSnapshot
	Checked  bool
	// Ops 是**实际执行**的 ip 命令条数（差量之后，不是 plan.Ops 的条数）。
	Ops int
	// DiffObserved 报告差量是否基于真实观测。Apply 在未观测时直接 fail-closed
	// （C5），所以成功路径上它恒为 true；保留字段是为了让上层能断言这一点。
	DiffObserved bool
	Checks       []Check
	// Risks 是本次快照里「已知不完整」的地方（文本回退等）。上层应把它记进日志/事件，
	// 不许静默：一条「能从文本凑出来」的基线不等于「逐字段完整的基线」。
	//
	// 2026-12-07 裁定 I3：Apply **自己**在装载前检查它（见 ErrRisksPresent）——
	// 只让上层检查不够：Apply 内部还会再取一次快照，两次之间的风险不能被放过。
	Risks []string
	// RolledBack 只在「所有需要恢复的步骤都成功」时为 true（C6）。
	// false + ErrRollbackFailed = 内核处于未知状态，调用方必须这样汇报，不许说"已回滚"。
	RolledBack bool
}

// appliedSteps 记录「实际已经发生的变更」，回滚只撤销这些（C3 / C6）。
type appliedSteps struct {
	Nft bool // nft -f 已提交
	IP  bool // ip 命令已执行
}

// Apply 执行 spec §6.3 的五步收敛序列（顺序不可换）：
//
//	① 取现状快照（nft 文本 + ip 规则 + 我方路由表）→ 落盘到注入目录
//	② `nft -c -f` 预检
//	③ `nft -f` 一次事务装载
//	④ ip 差量（先删后加；差量与①的观测**同源**，避免两次 show 之间被人插入规则）
//	⑤ 路由自检 + 管理面自检（管理面按每个已上线 mark 各查一次）
//
// 失败边界（C3 / C6）：
//   - ①未观测 → ErrStateUnobserved，**一条变更命令都不发**（C5）；
//   - 写文件/预检失败 → 内核未被触碰，直接返回错误，**不回滚**；
//   - ③之后（提交、ip、自检）失败 → 按快照回滚已发生的步骤。
//
// 回滚失败时 ErrRollbackFailed 同时成立（errors.Join），RolledBack=false，
// 绝不谎称已回滚。
func (l *Loader) Apply(ctx context.Context, plan ApplyPlan) (ApplyReceipt, error) {
	if strings.TrimSpace(plan.Text) == "" {
		// 空规则集等于「把表清空」：这不是一次可回滚的变更，是误用。fail-closed。
		return ApplyReceipt{}, fmt.Errorf("%w: empty ruleset text", ErrLoadFailed)
	}
	tables := plan.Tables
	if len(tables) == 0 {
		tables = tablesFromOps(plan.Ops)
	}
	snap, err := l.SnapshotState(ctx, tables)
	if err != nil {
		return ApplyReceipt{}, err
	}
	rcpt := ApplyReceipt{Snapshot: snap, Risks: snap.Risks()}

	// C5：基线不明就不许动手。这里还没有任何变更命令被下发（快照只读）。
	if !snap.Observed() {
		return rcpt, fmt.Errorf("%w: cannot read current state (%s); 无法读取现有规则集，拒绝在未知状态上叠加"+
			" — hint: 先修好 `ip -4 -j rule show` / `ip -4 -j route show table N` / `nft list table inet fnosvpn` 的可用性再 apply",
			ErrStateUnobserved, strings.Join(snap.UnobservedParts(), ", "))
	}

	// I3：快照"能读"还不够，还得"够完整"。已知缺口（文本回退等）意味着回滚出来的是
	// 一份少条件的规则集 —— 宁可拒绝 apply，也不把半份基线当回滚依据。
	if risks := rcpt.Risks; len(risks) > 0 {
		return rcpt, fmt.Errorf("%w: %s", ErrRisksPresent, strings.Join(risks, "; "))
	}

	// ①→③：写文件 + 预检 + 单事务装载。预检之前内核未被触碰 → loadFrom 直接返回。
	if _, err := l.loadFrom(ctx, plan.Text, snap.Nft, plan.BeforeCommit); err != nil {
		return rcpt, err
	}
	rcpt.Checked = true

	// ④：ip 差量（删在前加在后；与快照同源，不再单独 show）。
	ops := policy.DiffRuleOps(plan.Ops, rulesToExisting(snap.Rules.Rules))
	rcpt.DiffObserved = true
	if err := ApplyOps(ctx, l.ex, ops); err != nil {
		done := appliedSteps{Nft: true, IP: len(ops) > 0}
		rb, rerr := l.rollback(ctx, snap, done, fmt.Errorf("%w: ip converge: %v", ErrLoadFailed, err))
		rcpt.RolledBack = rb
		return rcpt, rerr
	}
	rcpt.Ops = len(ops)
	done := appliedSteps{Nft: true, IP: len(ops) > 0}

	// ⑤：路由自检。规则集装上了不等于生效 —— 只有内核的路由决策说了算。
	for _, pr := range plan.Probes {
		chk, err := VerifyRoute(ctx, l.ex, pr.Probe, pr.Mark, pr.WantIface)
		rcpt.Checks = append(rcpt.Checks, chk)
		if err != nil {
			rb, rerr := l.rollback(ctx, snap, done, err)
			rcpt.RolledBack = rb
			return rcpt, rerr
		}
	}
	if plan.Mgmt.IsValid() {
		marks := plan.MgmtMarks
		if len(marks) == 0 {
			marks = marksFromOps(plan.Ops)
		}
		chk, err := VerifyManagement(ctx, l.ex, plan.Mgmt, marks)
		rcpt.Checks = append(rcpt.Checks, chk)
		if err != nil {
			rb, rerr := l.rollback(ctx, snap, done, err)
			rcpt.RolledBack = rb
			return rcpt, rerr
		}
	}
	return rcpt, nil
}

// rulesToExisting 把结构化规则记录转成 policy 差量算法的输入。
func rulesToExisting(recs []RuleRecord) []policy.ExistingRule {
	out := make([]policy.ExistingRule, 0, len(recs))
	for _, r := range recs {
		out = append(out, r.toExisting())
	}
	return out
}

// rollback 按快照把**已经发生的**变更恢复回去，并如实汇报是否全部成功。
//
// 顺序：先撤 ip（引流入口），再撤规则集。反过来会有一个窗口：mark 规则还指着我们的表，
// 而表已经被换回旧内容 —— 旧表里可能没有对应的 default，流量直接黑洞。
//
// 返回值（C6）：只有所有被撤销的步骤都成功才 rolledBack=true。任何一步失败都要
// ErrRollbackFailed 同时成立，并把「哪一步失败」写进错误串 —— 不允许「ip 没恢复
// 却报 rolled back」。
func (l *Loader) rollback(ctx context.Context, snap StateSnapshot, did appliedSteps, orig error) (bool, error) {
	if !did.IP && !did.Nft {
		// 什么都没改：没有可回滚的东西，也不能声称回滚过。
		return false, orig
	}
	var rbErrs []error
	if did.IP {
		if err := l.restoreIP(ctx, snap); err != nil {
			rbErrs = append(rbErrs, fmt.Errorf("ip: %v", err))
		}
	}
	if did.Nft {
		if err := l.Restore(ctx, snap.Nft); err != nil {
			rbErrs = append(rbErrs, fmt.Errorf("nft: %v", err))
		}
	}
	if len(rbErrs) > 0 {
		return false, errors.Join(orig,
			fmt.Errorf("%w: %v", ErrRollbackFailed, errors.Join(rbErrs...)))
	}
	return true, fmt.Errorf("%w (rolled back to snapshot)", orig)
}

// restoreIP 把 ip rule 与路由恢复成快照里的样子（逐字段重建，C4）。
//
// 基线不完整就**报错**而不是「尽力恢复」：状态不完整的恢复会让「已回滚」变成谎话
// （C6）。调用方（rollback）据返回值把 RolledBack 置 false 并挂上 ErrRollbackFailed。
//
// 删除用 deleteRuleOps（= policy.DiffRuleOps(nil, current)）：只删我方条目，判据与
// 正常收敛同源；随后按快照记录逐条重建（from/to/fwmark/掩码、via/dev/src/metric 全保留）。
func (l *Loader) restoreIP(ctx context.Context, snap StateSnapshot) error {
	if !snap.Rules.Observed {
		return fmt.Errorf("baseline incomplete: ip rules unobserved, cannot restore")
	}
	for _, rt := range snap.Routes {
		if !rt.Observed {
			return fmt.Errorf("baseline incomplete: routes table %d unobserved, cannot restore", rt.Table)
		}
	}
	cur, observed, err := l.ListRules(ctx)
	if err != nil {
		return err
	}
	if !observed {
		// 回滚时观测丢失：此刻「内核里有什么」未知，删规则等于盲删。
		return fmt.Errorf("ip rule show returned no observation during rollback")
	}
	if err := ApplyOps(ctx, l.ex, deleteRuleOps(cur)); err != nil {
		return err
	}
	if err := ApplyOps(ctx, l.ex, restoreRuleOps(snap.Rules.Rules)); err != nil {
		return err
	}
	return ApplyOps(ctx, l.ex, restoreRouteOps(snap.Routes))
}
