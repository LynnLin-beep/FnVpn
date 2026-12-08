package netctl

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
)

// testOps 是一份与 policy.RuleOps 同形的期望状态（守卫 → 路由 → 打标规则）。
// 这里直接写 argv 而不调 Compile：本包只负责执行，不该依赖编译层的入参形状。
func testOps() []policy.IPOp {
	return []policy.IPOp{
		{Kind: "guard-rule-add", Timeout: time.Second, Argv: []string{
			"/usr/sbin/ip", "-4", "rule", "add", "to", "127.0.0.0/8", "lookup", "main", "priority", "9900"}},
		{Kind: "route-replace", Timeout: time.Second, Argv: []string{
			"/usr/sbin/ip", "-4", "route", "replace", "default", "dev", "fnv-wg1", "table", "1001"}},
		{Kind: "rule-add", Timeout: time.Second, Argv: []string{
			"/usr/sbin/ip", "-4", "rule", "add", "fwmark", "0x5601/0xffff", "lookup", "1001", "priority", "10001"}},
	}
}

func fullApplyPlan() ApplyPlan {
	return ApplyPlan{
		Text:   sample,
		Ops:    testOps(),
		Probes: []RouteProbe{{Probe: netip.MustParseAddr("1.1.1.1"), Mark: 0x5601, WantIface: "fnv-wg1"}},
		Mgmt:   netip.MustParseAddr("192.168.10.133"),
	}
}

// injectHappyState 注入「变更前」的三项观测与两项自检通过输出（全部走 `-j` 结构化路径）。
func injectHappyState(t *testing.T, ex *exec.DryRun) {
	t.Helper()
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{Stdout: sampleNftList})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "-j", "rule", "show"},
		exec.Result{Stdout: sampleRulesJSON})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "-j", "route", "show", "table", "1001"},
		exec.Result{Stdout: sampleRoutesJSON})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
		exec.Result{Stdout: sampleRouteGetOK + "\n"})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "192.168.10.133", "mark", "0x5601"},
		exec.Result{Stdout: sampleRouteGetMgmtOK + "\n"})
}

// 全序列黄金：快照 → 预检 → 装载 → ip 差量（先删后加）→ 路由自检 → 管理面自检（带 mark）。
func TestApplySequenceFullGolden(t *testing.T) {
	l, ex, _ := loader(t)
	injectHappyState(t, ex)
	rcpt, err := l.Apply(context.Background(), fullApplyPlan())
	if err != nil {
		t.Fatal(err)
	}
	assertSequence(t, ex, "apply_sequence_full_ok.txt")
	if !rcpt.Checked || !rcpt.DiffObserved || rcpt.Ops != 3 {
		t.Fatalf("receipt: %+v", rcpt)
	}
	if len(rcpt.Checks) != 2 || !rcpt.Checks[0].OK || !rcpt.Checks[1].OK {
		t.Fatalf("checks: %+v", rcpt.Checks)
	}
	if !rcpt.Checks[1].Observed || rcpt.Checks[1].Checked != 1 {
		t.Fatalf("management check must really probe each online mark: %+v", rcpt.Checks[1])
	}
	if rcpt.RolledBack {
		t.Fatal("success path must not claim a rollback")
	}
	if exec := executableLines(rcpt.Snapshot.Nft.Text); len(exec) < 2 ||
		exec[0] != "delete table inet fnosvpn" || exec[1] != "table inet fnosvpn {" {
		t.Fatalf("snapshot must be a single-transaction replay script, got %v", exec)
	}
}

// 自检失败（走错接口）：返回 ROUTE_VERIFY_FAILED，并回滚（先撤 ip 引流，再撤表）。
func TestApplyRollsBackOnRouteVerifyFailure(t *testing.T) {
	l, ex, _ := loader(t)
	injectHappyState(t, ex)
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
		exec.Result{Stdout: goldenText(t, "route_get_wrong_dev.txt")})
	rcpt, err := l.Apply(context.Background(), fullApplyPlan())
	if !errors.Is(err, ErrRouteVerifyFailed) {
		t.Fatalf("want ErrRouteVerifyFailed, got %v", err)
	}
	if errors.Is(err, ErrRollbackFailed) {
		t.Fatalf("rollback must succeed here: %v", err)
	}
	if !rcpt.RolledBack {
		t.Fatalf("all steps restored ⇒ RolledBack must be true: %+v", rcpt)
	}
	if !strings.Contains(err.Error(), "rolled back to snapshot") {
		t.Fatalf("error must state the rollback outcome: %v", err)
	}
	if len(rcpt.Checks) != 1 || rcpt.Checks[0].OK {
		t.Fatalf("checks must carry the failed observation: %+v", rcpt.Checks)
	}
	assertSequence(t, ex, "apply_sequence_route_verify_fail.txt")
}

// 管理面自检失败（该 mark 会把管理地址带进隧道）同样必须回滚 —— 「别把自己锁在门外」。
func TestApplyRollsBackOnManagementFailure(t *testing.T) {
	l, ex, _ := loader(t)
	injectHappyState(t, ex)
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "192.168.10.133", "mark", "0x5601"},
		exec.Result{Stdout: "192.168.10.133 dev fnv-wg1 src 10.181.0.2 mark 0x5601 uid 0\n"})
	rcpt, err := l.Apply(context.Background(), fullApplyPlan())
	if !errors.Is(err, ErrRouteVerifyFailed) {
		t.Fatalf("want ErrRouteVerifyFailed, got %v", err)
	}
	if !rcpt.RolledBack {
		t.Fatalf("rollback must have happened: %+v", rcpt)
	}
	lines := runLines(ex)
	if last := lines[len(lines)-1]; !strings.HasSuffix(last, ".rollback") {
		t.Fatalf("nft restore must be the last command: %v", lines)
	}
	for _, want := range []string{"管理流量", "fnv-wg1"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error must explain the tunnel risk (%q): %v", want, err)
		}
	}
	// C2 反回归：管理面自检**必须带 mark**，绝不能退回「不带 mark 的恒真查询」。
	for _, line := range lines {
		if strings.Contains(line, "route get 192.168.10.133") && !strings.Contains(line, " mark ") {
			t.Fatalf("management check without mark is a vacuous assertion: %v", line)
		}
	}
}

// 回滚自身失败：ErrRollbackFailed 必须同时成立，RolledBack=false，且不许出现「已回滚」。
func TestApplyRollbackFailureIsMarked(t *testing.T) {
	l, ex, _ := loader(t)
	injectHappyState(t, ex)
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
		exec.Result{Stdout: goldenText(t, "route_get_wrong_dev.txt")})
	ex.SetRunOutput([]string{"/usr/sbin/nft", "-f", rulesetRollbackPath()},
		exec.Result{ExitCode: 1, Stderr: "restore failed: device busy"})
	rcpt, err := l.Apply(context.Background(), fullApplyPlan())
	if !errors.Is(err, ErrRouteVerifyFailed) {
		t.Fatalf("original error must stay detectable: %v", err)
	}
	if !errors.Is(err, ErrRollbackFailed) {
		t.Fatalf("want ErrRollbackFailed too, got %v", err)
	}
	if rcpt.RolledBack {
		t.Fatalf("RolledBack must be false when a restore step failed: %+v", rcpt)
	}
	if strings.Contains(err.Error(), "rolled back to snapshot") {
		t.Fatalf("must not claim a successful rollback: %v", err)
	}
}

// C4：回滚必须**逐字段**重建 —— `from <网段>` 与 `via/src/metric` 一个都不能丢。
func TestApplyRollbackPreservesRuleAndRouteFields(t *testing.T) {
	l, ex, _ := loader(t)
	injectHappyState(t, ex)
	// 变更前的现状：我方的打标规则带 from 网段；路由带 via + prefsrc + metric。
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "-j", "rule", "show"}, exec.Result{Stdout: `[` +
		`{"priority":0,"src":"all","table":"local"},` +
		`{"priority":9900,"dst":"127.0.0.0/8","table":"main"},` +
		`{"priority":10001,"src":"192.168.10.0/24","fwmark":"0x5601/0xffff","table":"1001"},` +
		`{"priority":32766,"src":"all","table":"main"}]`})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
		exec.Result{Stdout: goldenText(t, "route_get_wrong_dev.txt")})
	if _, err := l.Apply(context.Background(), fullApplyPlan()); err == nil {
		t.Fatal("want a verification failure")
	}
	got := runLines(ex)
	for _, want := range []string{
		// 删除仍按 priority 寻址（与掩码写法无关）。
		"/usr/sbin/ip -4 rule del priority 10001",
		// 重建保留 from 网段与**原样掩码**。
		"/usr/sbin/ip -4 rule add from 192.168.10.0/24 fwmark 0x5601/0xffff lookup 1001 priority 10001",
		// 路由重建保留 via/dev/src/metric。
		"/usr/sbin/ip -4 route replace default via 10.0.0.1 dev fnv-wg0 src 10.181.0.2 metric 100 table 1001",
	} {
		if !containsLine(got, want) {
			t.Fatalf("missing %q in rollback sequence:\n%s", want, strings.Join(got, "\n"))
		}
	}
}

// lastIndexOf 返回最后一次出现的下标（不存在时 -1，配合 +1 得到「之后的全部」）。
func lastIndexOf(lines []string, want string) int {
	for i := len(lines) - 1; i >= 0; i-- {
		if lines[i] == want {
			return i
		}
	}
	return -1
}

func containsLine(lines []string, want string) bool {
	for _, l := range lines {
		if l == want {
			return true
		}
	}
	return false
}

// N1：变更前该表**没有默认路由**（这里是全空表）⇒ 回滚必须删掉 apply 铺下的 default，
// 否则会留下一条指向已撤接口的「幽灵默认路由」（黑洞）。
func TestApplyRollbackDeletesGhostDefaultWhenTableWasEmpty(t *testing.T) {
	l, ex, _ := loader(t)
	injectHappyState(t, ex)
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "-j", "route", "show", "table", "1001"},
		exec.Result{Stdout: `[]`})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
		exec.Result{Stdout: goldenText(t, "route_get_wrong_dev.txt")})
	rcpt, err := l.Apply(context.Background(), fullApplyPlan())
	if !errors.Is(err, ErrRouteVerifyFailed) {
		t.Fatalf("want ErrRouteVerifyFailed, got %v", err)
	}
	if !rcpt.RolledBack {
		t.Fatalf("rollback must succeed: %+v", rcpt)
	}
	got := runLines(ex)
	want := "/usr/sbin/ip -4 route del default table 1001"
	if !containsLine(got, want) {
		t.Fatalf("ghost default must be deleted on rollback, missing %q:\n%s", want, strings.Join(got, "\n"))
	}
	// 回滚段（最后一次 `-j rule show` 之后）不得重放任何路由：快照里本来就没有。
	rollback := got[lastIndexOf(got, "/usr/sbin/ip -4 -j rule show")+1:]
	if len(rollback) == 0 {
		t.Fatalf("rollback segment missing: %v", got)
	}
	for _, line := range rollback {
		if strings.HasPrefix(line, "/usr/sbin/ip -4 route replace") {
			t.Fatalf("empty-table snapshot must not replay routes: %v", rollback)
		}
	}
	if !containsLine(rollback, want) {
		t.Fatalf("del must be part of the rollback segment: %v", rollback)
	}
}

// N1：变更前该表**已有默认路由** ⇒ 只重放记录，不发 del。
func TestApplyRollbackKeepsDefaultWhenSnapshotHadIt(t *testing.T) {
	l, ex, _ := loader(t)
	injectHappyState(t, ex) // sampleRoutesJSON 里就有 default via 10.0.0.1
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
		exec.Result{Stdout: goldenText(t, "route_get_wrong_dev.txt")})
	if _, err := l.Apply(context.Background(), fullApplyPlan()); !errors.Is(err, ErrRouteVerifyFailed) {
		t.Fatal(err)
	}
	for _, line := range runLines(ex) {
		if strings.Contains(line, "route del") {
			t.Fatalf("snapshot already had a default route; must not delete: %v", runLines(ex))
		}
	}
	if !containsLine(runLines(ex),
		"/usr/sbin/ip -4 route replace default via 10.0.0.1 dev fnv-wg0 src 10.181.0.2 metric 100 table 1001") {
		t.Fatalf("snapshot routes must be replayed: %v", runLines(ex))
	}
}

// N1③：删幽灵 default 失败（EPERM）⇒ 回滚不算成功（RolledBack=false + ErrRollbackFailed）。
func TestApplyRollbackDeleteDefaultEPERMFails(t *testing.T) {
	l, ex, _ := loader(t)
	injectHappyState(t, ex)
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "-j", "route", "show", "table", "1001"},
		exec.Result{Stdout: `[]`})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
		exec.Result{Stdout: goldenText(t, "route_get_wrong_dev.txt")})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "del", "default", "table", "1001"},
		exec.Result{ExitCode: 2, Stderr: "RTNETLINK answers: Operation not permitted"})
	rcpt, err := l.Apply(context.Background(), fullApplyPlan())
	if !errors.Is(err, ErrRollbackFailed) {
		t.Fatalf("want ErrRollbackFailed, got %v", err)
	}
	if rcpt.RolledBack {
		t.Fatalf("RolledBack must be false: %+v", rcpt)
	}
	if !strings.Contains(err.Error(), "Operation not permitted") {
		t.Fatalf("cause must be carried: %v", err)
	}
}

// N1 单元：没有 default 记录的表才会产生 del，且必须标 ExpectAbsent。
func TestRestoreRouteOpsDeleteBranch(t *testing.T) {
	empty := restoreRouteOps([]TableRouteSnapshot{{Table: 1001, Observed: true}})
	if len(empty) != 1 || !empty[0].ExpectAbsent {
		t.Fatalf("empty table must produce exactly one ExpectAbsent delete: %+v", empty)
	}
	if got := strings.Join(empty[0].Argv, " "); got != "/usr/sbin/ip -4 route del default table 1001" {
		t.Fatalf("argv = %q", got)
	}
	// 只有非 default 路由的表：仍然要删 default（apply 可能塞进来的一条），再重放记录。
	nonDefault := restoreRouteOps([]TableRouteSnapshot{{Table: 1001, Observed: true, Routes: []RouteRecord{
		{Dst: "10.0.0.0/8", Dev: "fnv-wg0", Table: 1001}}}})
	if len(nonDefault) != 2 || nonDefault[0].Kind != "rollback-route-del" || nonDefault[1].Kind != "rollback-route-replace" {
		t.Fatalf("want del then replace: %+v", nonDefault)
	}
	// 已有 default 的表：只重放。
	withDefault := restoreRouteOps([]TableRouteSnapshot{{Table: 1001, Observed: true, Routes: []RouteRecord{
		{Dst: "default", Dev: "fnv-wg0", Table: 1001}}}})
	if len(withDefault) != 1 || withDefault[0].Kind != "rollback-route-replace" {
		t.Fatalf("want replay only: %+v", withDefault)
	}
	// 未观测的表：整张跳过（restoreIP 已在基线不完整时先报错）。
	if ops := restoreRouteOps([]TableRouteSnapshot{{Table: 1001}}); len(ops) != 0 {
		t.Fatalf("unobserved table must be skipped: %+v", ops)
	}
}

// ip 收敛失败（如 EPERM）→ 回滚并报错；错误串必须带 argv 与 stderr。
func TestApplyRollsBackOnIPOpFailure(t *testing.T) {
	l, ex, _ := loader(t)
	injectHappyState(t, ex)
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "rule", "add", "to", "127.0.0.0/8", "lookup", "main", "priority", "9900"},
		exec.Result{ExitCode: 2, Stderr: "RTNETLINK answers: Operation not permitted"})
	rcpt, err := l.Apply(context.Background(), fullApplyPlan())
	if !errors.Is(err, ErrLoadFailed) {
		t.Fatalf("want ErrLoadFailed, got %v", err)
	}
	if !strings.Contains(err.Error(), "Operation not permitted") {
		t.Fatalf("stderr must be carried: %v", err)
	}
	if !rcpt.RolledBack {
		t.Fatalf("want a successful rollback: %+v", rcpt)
	}
	lines := runLines(ex)
	if last := lines[len(lines)-1]; !strings.HasSuffix(last, ".rollback") {
		t.Fatalf("must roll back after ip failure: %v", lines)
	}
}

// 空规则集 = 「把表清空」，不是一次可回滚的变更：必须在下发任何命令之前拒绝。
func TestApplyRejectsEmptyRuleset(t *testing.T) {
	l, ex, _ := loader(t)
	if _, err := l.Apply(context.Background(), ApplyPlan{Text: "   \n"}); !errors.Is(err, ErrLoadFailed) {
		t.Fatalf("want ErrLoadFailed, got %v", err)
	}
	if got := runLines(ex); len(got) != 0 {
		t.Fatalf("must not run any command: %v", got)
	}
}

// C5：读不到现状 ⇒ STATE_UNOBSERVED，且在**下发任何变更命令之前**拒绝。
func TestApplyFailsClosedWhenStateUnobserved(t *testing.T) {
	l, ex, _ := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{Stdout: sampleNftList})
	rcpt, err := l.Apply(context.Background(), fullApplyPlan())
	if !errors.Is(err, ErrStateUnobserved) {
		t.Fatalf("want ErrStateUnobserved, got %v", err)
	}
	if !strings.Contains(err.Error(), "STATE_UNOBSERVED") && !strings.Contains(err.Error(), "拒绝在未知状态上叠加") {
		t.Fatalf("error must explain the refusal: %v", err)
	}
	if rcpt.RolledBack {
		t.Fatalf("nothing was applied, so nothing was rolled back: %+v", rcpt)
	}
	for _, line := range runLines(ex) {
		if strings.Contains(line, "nft -f") || strings.Contains(line, "nft -c") ||
			strings.Contains(line, "rule add") || strings.Contains(line, "route replace") {
			t.Fatalf("fail-closed must not run mutation commands: %v", runLines(ex))
		}
	}
}

// 现状已等于期望时不再删加规则（只保留幂等的 route replace 透传）。
func TestApplyConvergedNoRuleChurn(t *testing.T) {
	l, ex, _ := loader(t)
	injectHappyState(t, ex)
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "-j", "rule", "show"}, exec.Result{Stdout: convergedRulesJSON})
	rcpt, err := l.Apply(context.Background(), fullApplyPlan())
	if err != nil {
		t.Fatal(err)
	}
	if rcpt.Ops != 1 {
		t.Fatalf("want only the idempotent route replace, got %d ops: %v", rcpt.Ops, runLines(ex))
	}
	for _, line := range runLines(ex) {
		if strings.Contains(line, " rule add ") || strings.Contains(line, " rule del ") {
			t.Fatalf("converged state must not churn rules: %v", runLines(ex))
		}
	}
}

const convergedRulesJSON = `[{"priority":0,"src":"all","table":"local"},` +
	`{"priority":9900,"dst":"127.0.0.0/8","table":"main"},` +
	`{"priority":10001,"fwmark":"0x5601/0xffff","table":"1001"},` +
	`{"priority":32766,"src":"all","table":"main"}]`

// ExpectAbsent 契约：**同时**匹配 stderr 才放过删除类失败；权限类一律失败。
func TestApplyOpsExpectAbsentContract(t *testing.T) {
	del := []string{"/usr/sbin/ip", "-4", "rule", "del", "priority", "10001"}
	add := []string{"/usr/sbin/ip", "-4", "rule", "add", "fwmark", "0x5601/0xffff", "lookup", "1001", "priority", "10001"}
	cases := []struct {
		name         string
		argv         []string
		expectAbsent bool
		res          exec.Result
		wantErr      bool
	}{
		{name: "absent-ok", argv: del, expectAbsent: true,
			res: exec.Result{ExitCode: 2, Stderr: "RTNETLINK answers: No such process"}},
		{name: "cannot-find-ok", argv: del, expectAbsent: true,
			res: exec.Result{ExitCode: 2, Stderr: `Cannot find device "fnv-wg9"`}},
		{name: "table-missing-ok", argv: del, expectAbsent: true,
			res: exec.Result{ExitCode: 2, Stderr: "Error: does not exist"}},
		{name: "eperm-fails", argv: del, expectAbsent: true, wantErr: true,
			res: exec.Result{ExitCode: 2, Stderr: "RTNETLINK answers: Operation not permitted"}},
		{name: "eacces-fails", argv: del, expectAbsent: true, wantErr: true,
			res: exec.Result{ExitCode: 2, Stderr: "RTNETLINK answers: Permission denied"}},
		{name: "add-nosuch-fails", argv: add, expectAbsent: false, wantErr: true,
			res: exec.Result{ExitCode: 2, Stderr: "RTNETLINK answers: No such process"}},
		{name: "success", argv: del, expectAbsent: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ex := exec.NewDryRun(t.TempDir())
			ex.SetRunOutput(tc.argv, tc.res)
			err := ApplyOps(context.Background(), ex, []policy.IPOp{
				{Kind: "x", ExpectAbsent: tc.expectAbsent, Argv: tc.argv}})
			if tc.wantErr && err == nil {
				t.Fatalf("want error for %q", tc.res.Stderr)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("want nil, got %v", err)
			}
		})
	}
}

// ApplyOps 在第一条失败处停下，绝不下发后续命令（半套规则比一套旧规则更危险）。
func TestApplyOpsStopsAtFirstFailure(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	second := []string{"/usr/sbin/ip", "-4", "rule", "add", "fwmark", "0x5601/0xffff", "lookup", "1001", "priority", "10001"}
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "rule", "del", "priority", "10001"},
		exec.Result{ExitCode: 2, Stderr: "RTNETLINK answers: Permission denied"})
	ex.SetRunOutput(second, exec.Result{})
	err := ApplyOps(context.Background(), ex, []policy.IPOp{
		{Kind: "del", ExpectAbsent: true, Argv: []string{"/usr/sbin/ip", "-4", "rule", "del", "priority", "10001"}},
		{Kind: "add", Argv: second},
	})
	if err == nil {
		t.Fatal("want error")
	}
	if got := runLines(ex); len(got) != 1 {
		t.Fatalf("must stop after the first failure: %v", got)
	}
}

// ListRules：observed 与「一条都没有」必须分开；结构化路径要保留 from。
func TestListRulesObservedAndUnobserved(t *testing.T) {
	l, ex, _ := loader(t)
	if _, observed, err := l.ListRules(context.Background()); err != nil || observed {
		t.Fatalf("dry-run without injection: observed=%v err=%v", observed, err)
	}
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "-j", "rule", "show"},
		exec.Result{Stdout: `[{"priority":10001,"src":"192.168.10.0/24","fwmark":"0x5601/0xffff","table":"1001"}]`})
	rules, observed, err := l.ListRules(context.Background())
	if err != nil || !observed || len(rules) != 1 {
		t.Fatalf("rules=%+v observed=%v err=%v", rules, observed, err)
	}
	if rules[0].Prio != 10001 || rules[0].Mark != 0x5601 || rules[0].Table != 1001 || rules[0].FromAll {
		t.Fatalf("%+v", rules[0])
	}
}

// marksFromOps：管理面自检的候选 mark 必须来自「已上线」的 fwmark 规则。
func TestMarksFromOps(t *testing.T) {
	got := marksFromOps(append(testOps(), policy.IPOp{Argv: []string{
		"/usr/sbin/ip", "-4", "rule", "add", "fwmark", "0x5603/0xffff", "lookup", "1003", "priority", "10003"}}))
	if len(got) != 2 || got[0] != 0x5601 || got[1] != 0x5603 {
		t.Fatalf("got %v", got)
	}
}
