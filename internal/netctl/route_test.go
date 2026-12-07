package netctl

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/exec"
	"github.com/fnosvpn/fnosvpn/internal/policy"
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

// applyPreRules 是「首次装载前」的 ip 规则：只有系统条目，没有我方的守卫/打标规则。
// 用独立常量而不是复用 nft_test 的 sampleIPRules：那份带一条我方守卫规则，会让差量
// 把守卫当成「已经在位」而跳过 add，测不到那一步。
const applyPreRules = "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n"

// injectHappyState 注入「变更前」的四项观测与两项自检通过输出。
func injectHappyState(t *testing.T, ex *exec.DryRun) {
	t.Helper()
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{Stdout: sampleNftList})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "rule", "show"},
		exec.Result{Stdout: applyPreRules})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "show", "table", "1001"},
		exec.Result{Stdout: sampleRoute})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
		exec.Result{Stdout: goldenText(t, "route_get_ok.txt")})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "192.168.10.133"},
		exec.Result{Stdout: "192.168.10.133 dev eth0 src 192.168.10.133 uid 0\n"})
}

// 全序列黄金：快照 → 预检 → 装载 → ip 差量（先删后加）→ 路由自检 → 管理面自检。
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
	if rcpt.Snapshot.Nft.Text != sampleNftList {
		t.Fatalf("snapshot nft text: %+v", rcpt.Snapshot.Nft)
	}
}

// 自检失败（走错接口）：返回 ROUTE_VERIFY_FAILED，并按快照回滚（先撤 ip 引流，再撤表）。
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
	if !strings.Contains(err.Error(), "rolled back to snapshot") {
		t.Fatalf("error must state the rollback outcome: %v", err)
	}
	if len(rcpt.Checks) != 1 || rcpt.Checks[0].OK {
		t.Fatalf("checks must carry the failed observation: %+v", rcpt.Checks)
	}
	assertSequence(t, ex, "apply_sequence_route_verify_fail.txt")
}

// 管理面自检失败（管理地址被引流进隧道）同样必须回滚 —— 这条是「别把自己锁在门外」。
func TestApplyRollsBackOnManagementFailure(t *testing.T) {
	l, ex, _ := loader(t)
	injectHappyState(t, ex)
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "192.168.10.133"},
		exec.Result{Stdout: "192.168.10.133 dev fnv-wg1 src 10.181.0.2 uid 0\n"})
	_, err := l.Apply(context.Background(), fullApplyPlan())
	if !errors.Is(err, ErrRouteVerifyFailed) {
		t.Fatalf("want ErrRouteVerifyFailed, got %v", err)
	}
	lines := runLines(ex)
	if last := lines[len(lines)-1]; !strings.HasSuffix(last, ".rollback") {
		t.Fatalf("nft restore must be the last command: %v", lines)
	}
	if !strings.Contains(err.Error(), "tunnel") {
		t.Fatalf("error must name the tunnel: %v", err)
	}
}

// 回滚自身失败：ErrRollbackFailed 必须同时成立，且不许出现「已回滚」的假话。
func TestApplyRollbackFailureIsMarked(t *testing.T) {
	l, ex, _ := loader(t)
	injectHappyState(t, ex)
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
		exec.Result{Stdout: goldenText(t, "route_get_wrong_dev.txt")})
	ex.SetRunOutput([]string{"/usr/sbin/nft", "-f", rulesetRollbackPath()},
		exec.Result{ExitCode: 1, Stderr: "restore failed: device busy"})
	_, err := l.Apply(context.Background(), fullApplyPlan())
	if !errors.Is(err, ErrRouteVerifyFailed) {
		t.Fatalf("original error must stay detectable: %v", err)
	}
	if !errors.Is(err, ErrRollbackFailed) {
		t.Fatalf("want ErrRollbackFailed too, got %v", err)
	}
	if strings.Contains(err.Error(), "rolled back to snapshot") {
		t.Fatalf("must not claim a successful rollback: %v", err)
	}
}

// ip 收敛失败（如 EPERM）→ 回滚并报错；错误串必须带 argv 与 stderr。
func TestApplyRollsBackOnIPOpFailure(t *testing.T) {
	l, ex, _ := loader(t)
	injectHappyState(t, ex)
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "rule", "add", "to", "127.0.0.0/8", "lookup", "main", "priority", "9900"},
		exec.Result{ExitCode: 2, Stderr: "RTNETLINK answers: Operation not permitted"})
	_, err := l.Apply(context.Background(), fullApplyPlan())
	if !errors.Is(err, ErrLoadFailed) {
		t.Fatalf("want ErrLoadFailed, got %v", err)
	}
	if !strings.Contains(err.Error(), "Operation not permitted") {
		t.Fatalf("stderr must be carried: %v", err)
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

// 观测不到 ip 规则时不删残留，并如实标记 DiffObserved=false —— 不谎称「已收敛」。
func TestApplyUnobservedDiffDoesNotClaimConvergence(t *testing.T) {
	l, ex, _ := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{Stdout: sampleNftList})
	rcpt, err := l.Apply(context.Background(), fullApplyPlan())
	if err != nil {
		t.Fatal(err)
	}
	if rcpt.DiffObserved {
		t.Fatalf("must not claim a verified diff: %+v", rcpt)
	}
	for _, line := range runLines(ex) {
		if strings.Contains(line, "rule") && strings.Contains(line, "del") {
			t.Fatalf("unobserved diff must never delete rules: %v", runLines(ex))
		}
	}
	for _, c := range rcpt.Checks {
		if c.OK || c.Observed {
			t.Fatalf("unobserved checks must not pass: %+v", rcpt.Checks)
		}
	}
}

// 现状已等于期望时不再删加规则（只保留幂等的 route replace 透传）。
func TestApplyConvergedNoRuleChurn(t *testing.T) {
	l, ex, _ := loader(t)
	injectHappyState(t, ex)
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "rule", "show"}, exec.Result{Stdout: convergedRules})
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

const convergedRules = "0:\tfrom all lookup local\n" +
	"9900:\tfrom all to 127.0.0.0/8 lookup main\n" +
	"10001:\tfrom all fwmark 0x5601/0xffff lookup 1001\n" +
	"32766:\tfrom all lookup main\n"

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

// ListRules：observed 与「一条都没有」必须分开。
func TestListRulesObservedAndUnobserved(t *testing.T) {
	l, ex, _ := loader(t)
	if _, observed, err := l.ListRules(context.Background()); err != nil || observed {
		t.Fatalf("dry-run without injection: observed=%v err=%v", observed, err)
	}
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "rule", "show"},
		exec.Result{Stdout: "10001:\tfrom all fwmark 0x5601/0xffff lookup 1001\n"})
	rules, observed, err := l.ListRules(context.Background())
	if err != nil || !observed || len(rules) != 1 {
		t.Fatalf("rules=%+v observed=%v err=%v", rules, observed, err)
	}
	if rules[0].Prio != 10001 || rules[0].Mark != 0x5601 || rules[0].Table != 1001 {
		t.Fatalf("%+v", rules[0])
	}
}
