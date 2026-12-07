package netctl

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/fnosvpn/fnosvpn/internal/policy"
)

// RouteProbe 是一次路由自检的输入：用该 mark 查 probe 地址，期望出口是 WantIface。
type RouteProbe struct {
	Probe     netip.Addr
	Mark      uint32
	WantIface string
}

// ApplyPlan 是一次完整的收敛计划：规则集文本 + ip 期望状态 + 自检点。
//
// 三者由**同一个** policy.Ruleset 推导（RenderNft / RuleOps），在这里被原子地落地。
// Tables 为空时从 Ops 里反解（`route replace … table N`），供快照与回滚使用。
type ApplyPlan struct {
	Text   string
	Ops    []policy.IPOp
	Probes []RouteProbe
	Mgmt   netip.Addr
	Tables []int
}

// ApplyReceipt 是一次成功收敛的凭证。
type ApplyReceipt struct {
	Snapshot StateSnapshot
	Checked  bool
	// Ops 是**实际执行**的 ip 命令条数（差量之后，不是 plan.Ops 的条数）。
	Ops int
	// DiffObserved 报告差量是否基于真实观测。false 时我们只做了幂等的 add/replace，
	// 没有删除任何残留 —— 上层不得声称「已收敛到期望状态」。
	DiffObserved bool
	Checks       []Check
}

// Apply 执行 spec §6.3 的五步收敛序列（顺序不可换）：
//
//	① 取现状快照（nft 文本 + ip 规则 + 我方路由表）→ 落盘到注入目录
//	② `nft -c -f` 预检
//	③ `nft -f` 一次事务装载
//	④ ip 差量（先删后加；差量与①的观测**同源**，避免两次 show 之间被人插入规则）
//	⑤ 路由自检 + 管理面自检
//
// 任何一步失败 → 按①的快照回滚 ip 规则/路由与 nft 表，并返回同时含「原始错误 +
// 回滚结果」的错误；回滚自身失败时 ErrRollbackFailed 同时成立（errors.Join），
// 绝不谎称已回滚。
//
// 规则增删走**真差量**：现状已经等于期望时不再有 `rule add` / `rule del`（见
// policy.DiffRuleOps）。刻意保留的唯一透传是 `route replace`（幂等，且重启后表可能已
// 被内核清空，必须重新铺）。用户点一次「应用」不该产生一次明文泄露窗口。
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
	rcpt := ApplyReceipt{Snapshot: snap}

	// ①→③：写文件 + 预检 + 单事务装载。loadFrom 失败时已按 nft 快照回滚；
	// 此刻 ip 侧还没被动过，所以不需要（也不应该）再发 ip 恢复命令。
	if _, err := l.loadFrom(ctx, plan.Text, snap.Nft); err != nil {
		return rcpt, err
	}
	rcpt.Checked = true

	// ④：ip 差量。观测不到就只做幂等的 add/replace（不删残留），并如实标记。
	ops := plan.Ops
	if snap.Rules.Observed {
		ops = policy.DiffRuleOps(plan.Ops, snap.Rules.Rules)
		rcpt.DiffObserved = true
	}
	if err := ApplyOps(ctx, l.ex, ops); err != nil {
		return rcpt, l.rollback(ctx, snap, fmt.Errorf("%w: ip converge: %v", ErrLoadFailed, err))
	}
	rcpt.Ops = len(ops)

	// ⑤：路由自检。规则集装上了不等于生效 —— 只有内核的路由决策说了算。
	for _, pr := range plan.Probes {
		chk, err := VerifyRoute(ctx, l.ex, pr.Probe, pr.Mark, pr.WantIface)
		rcpt.Checks = append(rcpt.Checks, chk)
		if err != nil {
			return rcpt, l.rollback(ctx, snap, err)
		}
	}
	if plan.Mgmt.IsValid() {
		chk, err := VerifyManagement(ctx, l.ex, plan.Mgmt)
		rcpt.Checks = append(rcpt.Checks, chk)
		if err != nil {
			return rcpt, l.rollback(ctx, snap, err)
		}
	}
	return rcpt, nil
}

// rollback 按快照把 ip 规则/路由与 nft 表恢复回去。
//
// 顺序：先撤 ip（引流入口），再撤规则集。反过来会有一个窗口：mark 规则还指着我们的表，
// 而表已经被换回旧内容 —— 旧表里可能没有对应的 default，流量直接黑洞。
func (l *Loader) rollback(ctx context.Context, snap StateSnapshot, orig error) error {
	var rbErrs []error
	if err := l.restoreIP(ctx, snap); err != nil {
		rbErrs = append(rbErrs, err)
	}
	if err := l.Restore(ctx, snap.Nft); err != nil {
		rbErrs = append(rbErrs, err)
	}
	if len(rbErrs) > 0 {
		return errors.Join(orig, fmt.Errorf("%w: %v", ErrRollbackFailed, errors.Join(rbErrs...)))
	}
	if !snap.Rules.Observed && !snap.Nft.Existed {
		return fmt.Errorf("%w (no rollback: prior state unobserved)", orig)
	}
	return fmt.Errorf("%w (rolled back to snapshot)", orig)
}

// restoreIP 把 ip rule 与路由恢复成快照里的样子。
//
// 未观测 ⇒ 不做任何事并返回 nil：没有基线就没有「恢复」，硬猜会误删用户的规则。
// 删除用 policy.DiffRuleOps(nil, current) —— 它只产出「我方条目」的删除命令，
// 他人规则一条都不碰，与正常收敛共用同一套判据（避免两处判据漂移）。
func (l *Loader) restoreIP(ctx context.Context, snap StateSnapshot) error {
	if !snap.Rules.Observed && !routesObserved(snap.Routes) {
		return nil // 什么都没观测到：不猜
	}
	if snap.Rules.Observed {
		cur, observed, err := l.ListRules(ctx)
		if err != nil {
			return err
		}
		if !observed {
			// 回滚时观测丢失：此刻「内核里有什么」未知，删规则等于盲删。
			return fmt.Errorf("ip rule show returned no observation during rollback")
		}
		if err := ApplyOps(ctx, l.ex, policy.DiffRuleOps(nil, cur)); err != nil {
			return err
		}
		if err := ApplyOps(ctx, l.ex, restoreRuleOps(snap.Rules.Rules)); err != nil {
			return err
		}
	}
	return ApplyOps(ctx, l.ex, restoreRouteOps(snap.Routes))
}

func routesObserved(routes []TableRouteSnapshot) bool {
	for _, r := range routes {
		if r.Observed {
			return true
		}
	}
	return false
}
