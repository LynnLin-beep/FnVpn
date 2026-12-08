package netctl

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

// countArgv 统计 run 记录里以给定 argv 前缀开头的命令条数。
func countArgv(ex *exec.DryRun, prefix ...string) int {
	n := 0
	for _, r := range ex.Records() {
		if r.Kind != "run" || len(r.Argv) < len(prefix) {
			continue
		}
		hit := true
		for i := range prefix {
			if r.Argv[i] != prefix[i] {
				hit = false
				break
			}
		}
		if hit {
			n++
		}
	}
	return n
}

// I3：快照有已知缺口时 Apply 必须**自己**拒绝（不能只靠上层检查）：
// 一条装载命令都不许发，错误里带 ErrRisksPresent 与风险内容。
func TestApplyRefusesWhenSnapshotHasRisks(t *testing.T) {
	l, ex, _ := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{Stdout: sampleNftList})
	// ip rule 结构化观测不可用 ⇒ 回退到文本 ⇒ 快照有已知缺口（Risks 非空）。
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "-j", "rule", "show"}, exec.Result{})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "rule", "show"},
		exec.Result{Stdout: "0:\tfrom all lookup local\n"})
	// 路由表仍然观测得到（否则先撞 ErrStateUnobserved，测不到这条门禁）。
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "-j", "route", "show", "table", "1001"},
		exec.Result{Stdout: "[]"})

	rcpt, err := l.Apply(context.Background(), fullApplyPlan())
	if !errors.Is(err, ErrRisksPresent) {
		t.Fatalf("want ErrRisksPresent, got %v", err)
	}
	if len(rcpt.Risks) == 0 {
		t.Fatalf("receipt must carry the risks: %+v", rcpt)
	}
	if !strings.Contains(strings.Join(rcpt.Risks, " "), "ip rules") {
		t.Fatalf("risks=%v", rcpt.Risks)
	}
	if n := countArgv(ex, "/usr/sbin/nft", "-c", "-f"); n != 0 {
		t.Fatalf("precheck must not run, got %d", n)
	}
	if n := countArgv(ex, "/usr/sbin/nft", "-f"); n != 0 {
		t.Fatalf("load must not run, got %d", n)
	}
	if rcpt.RolledBack {
		t.Fatal("nothing was changed: must not claim a rollback")
	}
}

// BeforeCommit 是"提交前最后一刻"的门（预算用）：预检照跑，提交不许发生，
// 且因为内核未被触碰，既不能回滚也不能谎称回滚。
func TestApplyHonoursBeforeCommitHook(t *testing.T) {
	l, ex, _ := loader(t)
	injectHappyState(t, ex)
	plan := fullApplyPlan()
	plan.BeforeCommit = func() error { return errors.New("budget blown: expected 6s > 5s") }

	rcpt, err := l.Apply(context.Background(), plan)
	if err == nil || !strings.Contains(err.Error(), "budget blown") {
		t.Fatalf("want the hook error, got %v", err)
	}
	if !errors.Is(err, ErrLoadFailed) && errors.Is(err, ErrRollbackFailed) {
		t.Fatalf("hook abort must not be reported as a rollback failure: %v", err)
	}
	if n := countArgv(ex, "/usr/sbin/nft", "-c", "-f"); n != 1 {
		t.Fatalf("precheck must run exactly once, got %d", n)
	}
	if n := countArgv(ex, "/usr/sbin/nft", "-f"); n != 0 {
		t.Fatalf("commit must not run, got %d", n)
	}
	if rcpt.RolledBack || rcpt.Checked {
		t.Fatalf("nothing was committed: %+v", rcpt)
	}
}

// 正常路径不能因为钩子存在而变形（钩子返回 nil ⇒ 照常提交）。
func TestApplyRunsBeforeCommitHookThenCommits(t *testing.T) {
	l, ex, _ := loader(t)
	injectHappyState(t, ex)
	called := 0
	plan := fullApplyPlan()
	plan.BeforeCommit = func() error { called++; return nil }
	if _, err := l.Apply(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	if called != 1 {
		t.Fatalf("hook called %d times", called)
	}
	if n := countArgv(ex, "/usr/sbin/nft", "-f"); n != 1 {
		t.Fatalf("commit must run once, got %d", n)
	}
}
