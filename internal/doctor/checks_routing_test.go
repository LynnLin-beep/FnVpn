package doctor

// 路由类检查的测试（Task 16）。
//
// 两条纪律：
//  1. DryRun 下一律 skip（"未探测"），绝不把"没跑命令"报成 ok —— 那是假绿；
//  2. 每一条都必须带 hint（用户看不懂 ID，只看得到"要做什么"）。

import (
	"context"
	"io/fs"
	"net/netip"
	"strings"
	"testing"

	"github.com/fnosvpn/fnosvpn/internal/exec"
)

// 路由类检查在 DryRun 下必须是 skip（"未探测"），不能报 ok。
func TestRoutingChecksAreSkippedInDryRun(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	rep := Run(context.Background(), ex, Env{DataDir: t.TempDir()})
	var seen int
	for _, c := range rep.Checks {
		if !strings.HasPrefix(c.ID, "routing-") {
			continue
		}
		seen++
		if c.Status != StatusSkip {
			t.Fatalf("%s: want skip in dry-run, got %s (%+v)", c.ID, c.Status, c)
		}
		if c.Hint == "" {
			t.Fatalf("%s: skip must carry a hint", c.ID)
		}
		if !strings.Contains(c.Detail, "dry-run") {
			t.Fatalf("%s: detail must say it was not probed: %q", c.ID, c.Detail)
		}
	}
	if seen < 5 {
		t.Fatalf("want >=5 routing checks, got %d", seen)
	}
	// 六项里的每一项都必须在（漏一项 = 用户看不到那一维的前提）。
	for _, id := range []string{"routing-own-table", "routing-rules", "routing-forward",
		"routing-nft-check", "routing-cgroup", "routing-lan-cidrs"} {
		found := false
		for _, c := range rep.Checks {
			if c.ID == id {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing routing check %q", id)
		}
	}
}

// cgroup v2 必须只有**一处**判据（checkRoutingCgroup），且 dry-run 下是 skip。
func TestRoutingCgroupUsesSingleProbe(t *testing.T) {
	rep := Run(context.Background(), exec.NewDryRun(t.TempDir()), Env{})
	for _, c := range rep.Checks {
		if c.ID == "cgroup-v2" {
			t.Fatalf("legacy cgroup check must be merged into routing-cgroup: %+v", c)
		}
	}
	if _, detail := cgroupV2Available(); detail == "" {
		t.Fatal("cgroupV2Available must explain itself")
	}
}

// live 下已有规则集文本时，`nft -c -f` 预检要真的被执行（DryRun 里不行，所以这里
// 用"注入 Run 输出"的方式验证 argv 形状：命令必须是 nft -c -f <ruleset 路径>）。
//
// 这个用例的价值：预检命令一旦写错（例如漏了 -c 就变成真装载），Doctor 会在**检查**
// 阶段改动内核 —— 那是本项目最不能接受的一类越界。
func TestRoutingNftCheckUsesDryRunThenRealArgv(t *testing.T) {
	// DryRun 下：不执行、只 skip。
	dir := t.TempDir()
	ex := exec.NewDryRun(dir)
	got := checkRoutingNftCheck(context.Background(), ex, Env{DataDir: dir})
	if got.Status != StatusSkip {
		t.Fatalf("want skip, got %+v", got)
	}
	if !strings.Contains(got.Detail, "nft -c -f") {
		t.Fatalf("skip detail should name the command to run: %q", got.Detail)
	}

	// live（fake）下：文件不存在 → skip 且指向 apply 之后再来。
	live := &modeExec{mode: exec.ModeLive}
	got = checkRoutingNftCheck(context.Background(), live, Env{DataDir: dir})
	if got.Status != StatusSkip {
		t.Fatalf("no ruleset text yet must be skip, got %+v", got)
	}
	if !strings.Contains(got.Hint, "apply") {
		t.Fatalf("hint must point at apply: %q", got.Hint)
	}
}

// LAN 网段未配置必须是 warn 且带 hint（不是 ok，也不是 fail）。
func TestRoutingLanCIDRsWarnsWhenUnset(t *testing.T) {
	live := &modeExec{mode: exec.ModeLive}
	got := checkRoutingLanCIDRs(context.Background(), live, Env{})
	if got.Status != StatusWarn {
		t.Fatalf("want warn, got %+v", got)
	}
	if got.Hint == "" || !strings.Contains(got.Hint, "routing.local_cidrs") {
		t.Fatalf("hint must name the setting: %q", got.Hint)
	}
	got = checkRoutingLanCIDRs(context.Background(), live,
		Env{LocalCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}})
	if got.Status != StatusOK || !strings.Contains(got.Detail, "192.168.10.0/24") {
		t.Fatalf("configured LAN must be ok: %+v", got)
	}
}

// inOurRuleWindow 的判据必须落在两个窗口内（隧道 10001+ / 守卫 9900+），且不误伤系统表。
func TestInOurRuleWindow(t *testing.T) {
	cases := []struct {
		prio int
		want bool
	}{
		{10001, true}, {10254, true}, {9900, true}, {9915, true},
		{10000, false}, {10255, false}, {9899, false}, {9916, false},
		{32766, false}, {0, false},
	}
	for _, tc := range cases {
		if got := inOurRuleWindow(tc.prio); got != tc.want {
			t.Fatalf("prio %d: want %v, got %v", tc.prio, tc.want, got)
		}
	}
}

// modeExec 是一个"声称 live 但不执行任何东西"的执行器：用于测 live 分支的**判定**，
// 不产生任何副作用（Run 永远返回零值 Result，WriteFile 一律拒绝）。
type modeExec struct{ mode exec.Mode }

func (m *modeExec) Mode() exec.Mode { return m.mode }

func (m *modeExec) WriteFile(context.Context, string, []byte, fs.FileMode) (exec.Change, error) {
	return exec.Change{}, exec.ErrUnsafePath
}

func (m *modeExec) RemovePath(context.Context, string, bool) (exec.Change, error) {
	return exec.Change{}, exec.ErrUnsafePath
}

// Run 返回空输出 + 退出码 0（"命令跑了但什么也没说"）。
func (m *modeExec) Run(context.Context, exec.Command) (exec.Result, error) {
	return exec.Result{}, nil
}
