package netctl

import (
	"strings"
	"testing"
)

// F3：回滚重放的"是不是我方规则"必须只有**一份**判据（policy.IsOurRule）。
//
// 曾经的漂移：netctl 的本地 isOurPrio 把守卫窗写成 9900..9999，而 policy 的
// IsOurPrio 是 9900..9915 —— 于是 9916..9999 的**外部**规则会被回滚逻辑当成我方
// 条目重新安装一份（等于把别人的规则抄进内核，还在"回滚成功"的报告里）。
//
// 这里直接钉住窗口边界：9900/9915 与 10001 是我方；9916/9999/10000 不是。
func TestRestoreRuleOpsUsesSingleOurRulePredicate(t *testing.T) {
	rules := []RuleRecord{
		{Priority: 9900, To: "127.0.0.0/8", Table: 254},         // 守卫窗口内（我方）
		{Priority: 9915, To: "127.0.0.1/32", Table: 254},        // 窗口上界（我方）
		{Priority: 9916, To: "10.0.0.0/8", Table: 254},          // 窗口外：旧判据会误认
		{Priority: 9999, To: "10.0.0.0/8", Table: 254},          // 窗口外：旧判据会误认
		{Priority: 10000, To: "10.0.0.0/8", Table: 254},         // 隧道规则前的空档（不是我方）
		{Priority: 10001, Fwmark: "0x5601/0xffff", Table: 1001}, // 我方隧道规则
		{Priority: 10002, Fwmark: "0x1234/0xffff", Table: 1002}, // 别人的 mark
		{Priority: 32766, Table: 254},                           // 系统 main
	}
	ops := restoreRuleOps(rules)
	if len(ops) != 3 {
		t.Fatalf("只应重放 3 条我方规则（9900/9915/10001），got %d: %v", len(ops), ops)
	}
	got := map[string]bool{}
	for _, op := range ops {
		got[strings.Join(op.Argv, " ")] = true
	}
	for _, want := range []string{
		"/usr/sbin/ip -4 rule add to 127.0.0.0/8 lookup 254 priority 9900",
		"/usr/sbin/ip -4 rule add to 127.0.0.1/32 lookup 254 priority 9915",
		"/usr/sbin/ip -4 rule add fwmark 0x5601/0xffff lookup 1001 priority 10001",
	} {
		if !got[want] {
			t.Fatalf("缺少我方规则的重放：%q\n实际：%v", want, got)
		}
	}
	for _, bad := range []string{
		"priority 9916", "priority 9999", "priority 10000", "priority 10002", "priority 32766",
	} {
		for line := range got {
			if strings.Contains(line, bad) {
				t.Fatalf("窗口外/他人的规则不得被重放：%q（%s）", line, bad)
			}
		}
	}
}
