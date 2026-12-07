package netctl

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/fnosvpn/fnosvpn/internal/exec"
	"github.com/fnosvpn/fnosvpn/internal/policy"
)

// ListRules 读 `ip -4 rule show` 并解析成结构化条目。
//
// 第二个返回值 = observed：false 表示没拿到真实观测（DryRun 未注入）。调用方**不得**把
// observed=false 读成「一条规则都没有」—— 那会让差量把「未知」当成「空」，进而重复 add
// （EEXIST）或在回滚时漏删。
func (l *Loader) ListRules(ctx context.Context) ([]policy.ExistingRule, bool, error) {
	r, err := l.readRules(ctx)
	if err != nil {
		return nil, false, err
	}
	return r.Rules, r.Observed, nil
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

// restoreRuleOps 把快照里的**我方** ip 规则还原成「重新安装」的命令序列。
//
// 只还原我方条目：快照里可能有 fnOS 自己的规则，重放它们既不是我们的职责，也可能
// 因为已存在而 EEXIST 失败（我们从未删过它们，本来就不需要恢复）。
func restoreRuleOps(rules []policy.ExistingRule) []policy.IPOp {
	var ops []policy.IPOp
	for _, r := range rules {
		if !isOurRule(r) {
			continue
		}
		switch {
		case r.HasMark && policy.MarkMatches(r.Mark):
			ops = append(ops, policy.IPOp{Kind: opRestoreRule, Timeout: ipTimeout, Argv: []string{
				ipBin, "-4", "rule", "add", "fwmark", policy.MarkSelector(r.Mark),
				"lookup", strconv.Itoa(r.Table), "priority", strconv.Itoa(r.Prio)}})
		case r.HasTo && r.Table == tableMainNumber && isOurPrio(r.Prio):
			ops = append(ops, policy.IPOp{Kind: opRestoreRule, Timeout: ipTimeout, Argv: []string{
				ipBin, "-4", "rule", "add", "to", r.To.String(),
				"lookup", "main", "priority", strconv.Itoa(r.Prio)}})
		}
	}
	return ops
}

// isOurRule 与 policy.isOurRule 同判据（那边未导出）：
// mark 落在我方空间，或「to <前缀> lookup main」且优先级落在我们的守卫档位。
func isOurRule(r policy.ExistingRule) bool {
	if r.HasMark && policy.MarkMatches(r.Mark) {
		return true
	}
	return r.HasTo && r.Table == tableMainNumber && isOurPrio(r.Prio)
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

// restoreRouteOps 把快照里的路由表还原成命令序列：快照有默认路由 → replace 回去；
// 快照没有 → 把我们刚铺的那条删掉（ExpectAbsent，本来不存在也算收敛）。
func restoreRouteOps(routes []TableRouteSnapshot) []policy.IPOp {
	var ops []policy.IPOp
	for _, rt := range routes {
		if !rt.Observed {
			continue // 未观测的表不猜：宁可留一条新路由，也不删用户的东西
		}
		if dev, ok := defaultRouteDev(rt.Text); ok {
			ops = append(ops, policy.IPOp{Kind: opRestoreRoute, Timeout: ipTimeout, Argv: []string{
				ipBin, "-4", "route", "replace", "default", "dev", dev,
				"table", strconv.Itoa(rt.Table)}})
			continue
		}
		ops = append(ops, policy.IPOp{Kind: opRestoreRouteDel, Timeout: ipTimeout, ExpectAbsent: true, Argv: []string{
			ipBin, "-4", "route", "del", "default", "table", strconv.Itoa(rt.Table)}})
	}
	return ops
}

// defaultRouteDev 从 `ip route show table N` 的文本里取默认路由的出口设备。
//
// 只认第一行 default：我们的表里只有「每条隧道一条 default」，多出来的条目是别人插的，
// 猜它们没有意义。解析不出 cs 就返回 ok=false（调用方按「没有默认路由」处理）。
func defaultRouteDev(text string) (string, bool) {
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != "default" {
			continue
		}
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "dev" && f[i+1] != "" {
				return f[i+1], true
			}
		}
		return "", false
	}
	return "", false
}

// tablesFromOps 从「铺默认路由」的 op 里反解需要收藏/回滚的路由表号（升序去重）。
//
// 只认 `route replace ... table N`：`lookup main` 的守卫规则不产表，规则类 op 的表号
// 虽然也是 1001+，但它指向的表与路由表是同一张（info: mark=0x5600|idx ↔ table=1000+idx），
// 因此不重复收藏。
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
