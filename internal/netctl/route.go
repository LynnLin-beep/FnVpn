package netctl

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"

	"github.com/fnosvpn/fnosvpn/internal/exec"
	"github.com/fnosvpn/fnosvpn/internal/policy"
)

// ListRules 读现行 ip 规则并解析成 `policy.ExistingRule`（差量算法的输入形态）。
//
// 第二个返回值 = observed：false 表示没拿到真实观测（DryRun 未注入）。调用方**不得**把
// observed=false 读成「一条规则都没有」—— Apply 在未观测时直接 fail-closed（见 apply.go）。
func (l *Loader) ListRules(ctx context.Context) ([]policy.ExistingRule, bool, error) {
	r, err := l.readRules(ctx)
	if err != nil {
		return nil, false, err
	}
	out := make([]policy.ExistingRule, 0, len(r.Rules))
	for _, rec := range r.Rules {
		out = append(out, rec.toExisting())
	}
	return out, r.Observed, nil
}

// toExisting 把结构化记录转成 policy 的差量输入形态（判据与 policy.ParseIPRules 一致）。
//
// 掩码不参与判定：`policy.MarkMatches` 只看高字节（「这个 mark 是不是我方的」是区间
// 判断）；单条规则的精确选择器保留在 RuleRecord.Fwmark 里，回滚重放时原样使用。
func (r RuleRecord) toExisting() policy.ExistingRule {
	e := policy.ExistingRule{Prio: r.Priority, Table: r.Table, FromAll: r.From == "" || r.From == "all"}
	if m, ok := parseFwmark(r.Fwmark); ok {
		e.Mark, e.HasMark = m, true
	}
	if r.To != "" {
		if p, err := netip.ParsePrefix(r.To); err == nil {
			e.To, e.HasTo = p, true
		} else if a, err := netip.ParseAddr(r.To); err == nil {
			e.To, e.HasTo = netip.PrefixFrom(a, 32), true
		}
	}
	return e
}

// ApplyOps 逐条执行 ip 命令（顺序即语义：policy.DiffRuleOps 已经保证「先删后加」）。
//
// 非零退出码 → 错误，错误串带 argv 与 stderr 全文（与 control.Applier.writeAndRun 同一形态：
// 「apply 失败」这一句毫无信息量）。
//
// ExpectAbsent 的契约（Task 7 定、Task 9 落实）：iproute2 把 netlink 错误统一映射成
// 退出码 2，ESRCH（没这条规则）与 EPERM（没权限）**同码**。所以只有当 op 标了
// ExpectAbsent **且** stderr 命中 "No such"/"Cannot find"/"does not exist" 时才放过：
//
//	RTNETLINK answers: No such process      → 放过（幂等收敛）
//	Cannot find device "fnv-wg9"            → 放过
//	Operation not permitted / Permission denied → **失败**（否则我们会假装删过，
//	                                             残留规则继续把流量引进旧表）
//
// 新增类命令（ExpectAbsent=false）的 "No such" 是真故障，一律失败。
func ApplyOps(ctx context.Context, ex exec.Executor, ops []policy.IPOp) error {
	for _, op := range ops {
		if err := applyOne(ctx, ex, op); err != nil {
			return err
		}
	}
	return nil
}

// applyOne 执行一条 ip 命令，并把「非零退出码」按 ExpectAbsent 契约翻译成 error。
func applyOne(ctx context.Context, ex exec.Executor, op policy.IPOp) error {
	timeout := op.Timeout
	if timeout <= 0 {
		timeout = ipTimeout
	}
	res, err := ex.Run(ctx, exec.Command{Argv: op.Argv, Timeout: timeout})
	if err != nil {
		return fmt.Errorf("run %v: %w", op.Argv, err)
	}
	if res.ExitCode == 0 {
		return nil
	}
	if op.ExpectAbsent {
		if absentStderr(res.Stderr) {
			return nil // 本来就不存在：这是收敛，不是失败
		}
		if deniedStderr(res.Stderr) {
			// 单列一种错误文案：这两种情况的处置完全不同（补权限 vs 重试收敛）。
			return fmt.Errorf("run %v: exit %d (expected-absent delete denied, not absent): stderr: %s",
				op.Argv, res.ExitCode, stderrOrNone(res.Stderr))
		}
	}
	return fmt.Errorf("run %v: exit %d: stderr: %s", op.Argv, res.ExitCode, stderrOrNone(res.Stderr))
}

// 回滚路径用的 Kind 标签（policy 的 Kind 常量未导出；执行只看 Argv，Kind 仅用于日志）。
const (
	opRestoreRule     = "rollback-rule-add"
	opRestoreRoute    = "rollback-route-replace"
	opRestoreRouteDel = "rollback-route-del"
	tableMainNumber   = 254 // `lookup main`
)

// restoreRuleOps 把快照里的**我方**规则逐条重建成「重新安装」的命令（审查裁定 C4）。
//
// 结构化记录保证逐字段一致：priority / from / to / fwmark（含原样掩码）/ lookup。
// 只重建我方条目：快照里可能有 fnOS 自己的规则，重放它们既不是我们的职责，也可能
// 因为已存在而 EEXIST 失败（我们从未删过它们，本来就不需要恢复）。
func restoreRuleOps(rules []RuleRecord) []policy.IPOp {
	var ops []policy.IPOp
	for _, r := range rules {
		if !r.isOurs() {
			continue
		}
		ops = append(ops, policy.IPOp{Kind: opRestoreRule, Timeout: ipTimeout, Argv: r.replayArgv()})
	}
	return ops
}

// deleteRuleOps 产出「删掉现行我方规则」的命令（回滚第一步）。
//
// 复用 policy.DiffRuleOps(nil, current)：与正常收敛共用同一套「哪些规则算我方的」判据，
// 两处各写一份判据迟早漂移（删不干净 = 残留规则指向已复原的表 = 黑洞）。
func deleteRuleOps(current []policy.ExistingRule) []policy.IPOp {
	return policy.DiffRuleOps(nil, current)
}

// restoreRouteOps 把快照里的路由表还原成「重新安装」的命令。
//
// 两条支路（审查裁定 N1）：
//
//	① 快照里该表**没有 default** → 先补一条 `ip -4 route del default table <N>`
//	   （ExpectAbsent：本来就没有也算收敛）。少了这条，apply 铺下的 default 会在回滚后
//	   残留成「幽灵默认路由」—— 它指向一条已被撤销的接口，流量进去就是黑洞。
//	② 快照里有的每条路由都重放：dst / via / dev / src / metric 全保留
//	   （C4：只还原 `default dev` 会丢掉 `via`，把经网关的默认路由变成直连 —— 数据面直接断）。
//
// 顺序：先删幽灵 default，再重放（重放里如果本来就有 default，replace 会把它换回来）。
// 判定用的是「快照里有没有 default 记录」而不是「表是不是空的」：表里只有非 default 路由
// 时同样可能被 apply 塞进一条 default，只看「空/非空」会漏掉这种残留。
// 未观测的表整张跳过：没有基线就不猜（restoreIP 在基线不完整时已经先报错）。
func restoreRouteOps(routes []TableRouteSnapshot) []policy.IPOp {
	var ops []policy.IPOp
	for _, rt := range routes {
		if !rt.Observed {
			continue
		}
		if !hasDefaultRoute(rt.Routes) {
			ops = append(ops, policy.IPOp{Kind: opRestoreRouteDel, Timeout: ipTimeout, ExpectAbsent: true, Argv: []string{
				ipBin, "-4", "route", "del", "default", "table", strconv.Itoa(rt.Table)}})
		}
		for _, rec := range rt.Routes {
			r := rec
			if r.Table == 0 {
				r.Table = rt.Table
			}
			ops = append(ops, policy.IPOp{Kind: opRestoreRoute, Timeout: ipTimeout, Argv: r.replayArgv()})
		}
	}
	return ops
}

// hasDefaultRoute 报告快照里的记录是否已包含该表的默认路由。
func hasDefaultRoute(recs []RouteRecord) bool {
	for _, r := range recs {
		if r.Dst == "" || r.Dst == "default" {
			return true
		}
	}
	return false
}

// isOurPrio 与 policy.isOurPrio 同判据：隧道规则 10001..10254、守卫 9900..9999。
//
// 守卫上界用 RuleBase（而不是 9915 这类魔法数）：9900..9999 与 10001.. 不相交，
// 且「守卫必须严格小于第一条隧道规则」这个不变式在这里是显然的。
func isOurPrio(p int) bool {
	if p >= policy.RuleBase+policy.MinIdx && p <= policy.RuleBase+policy.MaxIdx {
		return true
	}
	return p >= policy.GuardPrioBase && p < policy.RuleBase
}

// tablesFromOps 从「铺默认路由」的 op 里反解需要收藏/回滚的路由表号（升序去重）。
//
// 只认 `route replace … table N`：`lookup main` 的守卫规则不产表；规则类 op 的 table
// 与路由表是同一张（mark=0x5600|idx ↔ table=1000+idx），因此不重复收藏。
func tablesFromOps(ops []policy.IPOp) []int {
	var tables []int
	for _, op := range ops {
		if len(op.Argv) < 4 || op.Argv[1] != "-4" || op.Argv[2] != "route" || op.Argv[3] != "replace" {
			continue
		}
		for i := 0; i+1 < len(op.Argv); i++ {
			if op.Argv[i] != "table" {
				continue
			}
			if n, err := strconv.Atoi(op.Argv[i+1]); err == nil {
				tables = append(tables, n)
			}
		}
	}
	return normTables(tables)
}

// marksFromOps 收集期望状态里所有 `fwmark` 选择器的 mark 值（升序去重）。
//
// 用途：管理面自检要**按每个已上线 idx 的 mark** 各查一次（审查裁定 C2）—— 只有带上
// mark 的查询才会命中 fwmark 规则，不带 mark 的查询永远是恒真断言。
func marksFromOps(ops []policy.IPOp) []uint32 {
	seen := map[uint32]bool{}
	var out []uint32
	for _, op := range ops {
		for i := 0; i+1 < len(op.Argv); i++ {
			if op.Argv[i] != "fwmark" {
				continue
			}
			if m, ok := parseFwmark(op.Argv[i+1]); ok && !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	sortUint32(out)
	return out
}

func sortUint32(v []uint32) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j] < v[j-1]; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}
