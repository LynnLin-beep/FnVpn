package probe

import (
	"context"
	"io/fs"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

func TestDryRunProbeIsSimulated(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	ex.SetRunOutput([]string{"/usr/bin/wg", "show", "fnv-wg1", "dump"}, exec.Result{Stdout: "fnv-wg1\tK=\t51820\toff\n"})
	p := NewWireGuard(ex)
	st, err := p.Collect(context.Background(), "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Simulated {
		t.Fatal("dry-run probe must be simulated")
	}
	if !st.Present {
		t.Fatal("should be present from injected output")
	}
	// 注入了「legacy dump」（4 列接口行）即为一次真实（虽然是模拟）的观测。
	if st.Unobserved {
		t.Fatal("injected dump must not be reported as unobserved")
	}
}

// TestDryRunProbeUnobservedWhenNotInjected 是硬约束 3 的核心：
// DryRun.Run 在未注入输出时返回空输出 + ExitCode 0。若把它当「接口不存在」，
// UI 就会显示「隧道不存在」——那是在撒谎：我们根本没观测到任何东西。
func TestDryRunProbeUnobservedWhenNotInjected(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	p := NewWireGuard(ex)

	st, err := p.Collect(context.Background(), "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Simulated {
		t.Fatal("dry-run probe must be simulated")
	}
	if !st.Unobserved {
		t.Fatal("empty dry-run output must be reported as unobserved, not as absent")
	}
	if st.Present {
		t.Fatal("unobserved must not claim present")
	}
	if len(st.Peers) != 0 {
		t.Fatalf("unobserved must not invent peers: %+v", st.Peers)
	}
}

// TestDryRunProbeInjectedEmptyIsIndistinguishable 记录已知歧义：
// 注入 Stdout == "" 时，与「未注入」在 DryRun 下无法区分，
// 因此统一按未观测处理（宁可显示「未观测/模拟」，也不谎称「不存在」）。
func TestDryRunProbeInjectedEmptyIsIndistinguishable(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	ex.SetRunOutput([]string{"/usr/bin/wg", "show", "fnv-wg1", "dump"}, exec.Result{Stdout: ""})
	p := NewWireGuard(ex)

	st, err := p.Collect(context.Background(), "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Unobserved || st.Present || !st.Simulated {
		t.Fatalf("empty injected output: %+v", st)
	}
}

// TestDryRunProbeObservesAbsentInterface 区分「观测到不存在」与「未观测」：
// 注入了 dump，但里面没有本接口 → 这是一次真实观测，Present=false 且 Unobserved=false。
//
// 这里用 `wg show all dump` 的 5 列接口行（首列是 iface，可判别）。
// 4 列接口行没有 iface 列（`wg show <iface> dump` 形态，作用域由命令决定），
// 无法判别归属，因此 parser 对它无条件按「本接口存在」处理——见 dump.go 的列数说明。
func TestDryRunProbeObservesAbsentInterface(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	ex.SetRunOutput([]string{"/usr/bin/wg", "show", "fnv-wg1", "dump"},
		exec.Result{Stdout: "fnv-wg7\tK=\tK2=\t51820\toff\n"})
	p := NewWireGuard(ex)

	st, err := p.Collect(context.Background(), "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if st.Present {
		t.Fatal("other iface must not make this iface present")
	}
	if st.Unobserved {
		t.Fatal("we did observe the dump; absence is an observation")
	}
	if !st.Simulated {
		t.Fatal("dry-run probe must be simulated")
	}
}

// TestDryRunProbeCommandShape 锁定探针拉的是 `wg show <iface> dump`（argv 数组、绝对路径、无 shell）。
func TestDryRunProbeCommandShape(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	p := NewWireGuard(ex)
	if _, err := p.Collect(context.Background(), "fnv-wg1"); err != nil {
		t.Fatal(err)
	}
	recs := ex.Records()
	if len(recs) != 1 || recs[0].Kind != "run" {
		t.Fatalf("records: %+v", recs)
	}
	got := recs[0].Argv
	want := []string{"/usr/bin/wg", "show", "fnv-wg1", "dump"}
	if len(got) != len(want) {
		t.Fatalf("argv: %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("argv[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

// stubExec 让测试能在不启动进程的前提下模拟 Live 语义。
type stubExec struct {
	mode exec.Mode
	res  exec.Result
	err  error
}

func (s stubExec) Mode() exec.Mode { return s.mode }

func (s stubExec) WriteFile(ctx context.Context, path string, data []byte, mode fs.FileMode) (exec.Change, error) {
	return exec.Change{}, nil
}

func (s stubExec) RemovePath(ctx context.Context, path string, recursive bool) (exec.Change, error) {
	return exec.Change{}, nil
}

func (s stubExec) Run(ctx context.Context, cmd exec.Command) (exec.Result, error) {
	return s.res, s.err
}

// TestLiveNonZeroExitIsUnobserved 覆盖 I3：非零退出码 = 我们没有可信观测。
// wg 未安装 / 权限不足 / 内核模块不可读都会落到这里，绝不能报「观测到不存在」。
func TestLiveNonZeroExitIsUnobserved(t *testing.T) {
	p := NewWireGuard(stubExec{mode: exec.ModeLive, res: exec.Result{
		ExitCode: 1,
		Stderr:   "Unable to access interface: Operation not permitted\n",
	}})
	st, err := p.Collect(context.Background(), "fnv-wg1")
	if err == nil {
		t.Fatal("non-zero exit must return an error, not a fake 'absent'")
	}
	if !st.Unobserved || st.Present || st.Simulated {
		t.Fatalf("non-zero exit status: %+v", st)
	}
	if st.Iface != "fnv-wg1" || st.CollectedAt.IsZero() {
		t.Fatalf("status metadata: %+v", st)
	}
	if !strings.Contains(err.Error(), "Operation not permitted") {
		t.Fatalf("error should carry a stderr summary: %v", err)
	}
}

// TestNonZeroExitDoesNotLeakStdout 是 I3 的安全半边：错误信息只取 stderr。
// stdout 里可能有 `wg show … dump` 的 interface 行（含私钥），绝不能进错误链。
func TestNonZeroExitDoesNotLeakStdout(t *testing.T) {
	p := NewWireGuard(stubExec{mode: exec.ModeLive, res: exec.Result{
		ExitCode: 2,
		Stdout:   "SECRET-PRIVATE-KEY\n",
		Stderr:   "boom",
	}})
	_, err := p.Collect(context.Background(), "fnv-wg1")
	if err == nil {
		t.Fatal("non-zero exit must return an error")
	}
	if strings.Contains(err.Error(), "SECRET-PRIVATE-KEY") {
		t.Fatalf("error must not quote stdout: %v", err)
	}
}

func TestCollectPropagatesRunError(t *testing.T) {
	p := NewWireGuard(stubExec{mode: exec.ModeLive, err: context.DeadlineExceeded})
	if _, err := p.Collect(context.Background(), "fnv-wg1"); err == nil {
		t.Fatal("run error must be propagated")
	}
}
