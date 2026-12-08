package doctor

import (
	"context"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

func TestRunFillsAllChecksAndIsDeterministic(t *testing.T) {
	r1 := Run(context.Background(), exec.NewDryRun(t.TempDir()), Env{ManagePort: "8099"})
	r2 := Run(context.Background(), exec.NewDryRun(t.TempDir()), Env{ManagePort: "8099"})
	if len(r1.Checks) == 0 {
		t.Fatal("no checks")
	}
	if len(r1.Checks) != len(r2.Checks) {
		t.Fatal("check set must be stable")
	}
	for i := range r1.Checks {
		if r1.Checks[i].ID != r2.Checks[i].ID {
			t.Fatalf("order drift at %d", i)
		}
		if r1.Checks[i].Title == "" || r1.Checks[i].Status == "" {
			t.Fatalf("incomplete check: %+v", r1.Checks[i])
		}
	}
	if !r1.Simulated {
		t.Fatal("dry-run report must be marked simulated")
	}
}

func TestDependencyCheckSurfacesMissingBinary(t *testing.T) {
	r := Run(context.Background(), exec.NewDryRun(t.TempDir()), Env{WgBinary: "/nonexistent/wg"})
	var found bool
	for _, c := range r.Checks {
		if c.ID == "wg-binary" {
			found = true
			if c.Status != StatusFail {
				t.Fatalf("want fail, got %s", c.Status)
			}
			if c.Hint == "" {
				t.Fatal("missing binary must carry a hint")
			}
		}
	}
	if !found {
		t.Fatal("wg-binary check missing")
	}
}

// fakeExec 只用来证明 Simulated 由 Mode 决定；它不产生任何副作用。
type fakeExec struct{ mode exec.Mode }

func (f fakeExec) Mode() exec.Mode { return f.mode }
func (f fakeExec) WriteFile(context.Context, string, []byte, fs.FileMode) (exec.Change, error) {
	return exec.Change{}, nil
}
func (f fakeExec) RemovePath(context.Context, string, bool) (exec.Change, error) {
	return exec.Change{}, nil
}
func (f fakeExec) Run(context.Context, exec.Command) (exec.Result, error) { return exec.Result{}, nil }

func TestSimulatedFollowsExecutorMode(t *testing.T) {
	if r := Run(context.Background(), exec.NewDryRun(t.TempDir()), Env{}); !r.Simulated {
		t.Fatal("dry-run executor must produce simulated=true")
	}
	if r := Run(context.Background(), fakeExec{mode: exec.ModeLive}, Env{}); r.Simulated {
		t.Fatal("live executor must produce simulated=false")
	}
}

// wg-binary 必须是文件系统检查（真检查），而不是常量返回。
func TestWgBinaryCheckTracksFilesystem(t *testing.T) {
	dir := t.TempDir()
	wg := filepath.Join(dir, "wg")
	if err := os.WriteFile(wg, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ex := exec.NewDryRun(t.TempDir())

	c := checkWgBinary(context.Background(), ex, Env{WgBinary: wg})
	if c.Status != StatusWarn {
		t.Fatalf("wg 存在但缺 wg-quick 应为 warn，got %s (%s)", c.Status, c.Detail)
	}
	if err := os.WriteFile(filepath.Join(dir, "wg-quick"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	c = checkWgBinary(context.Background(), ex, Env{WgBinary: wg})
	if c.Status != StatusOK {
		t.Fatalf("wg 与 wg-quick 都在应为 ok，got %s (%s)", c.Status, c.Detail)
	}
}

// 端口检查用一个**测试自己占住**的端口来断言红分支，不依赖本机 51820/1194/8099 空闲与否。
func TestPortCheckReportsBusyPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	busy := ln.Addr().(*net.TCPAddr).Port

	c := checkPorts(context.Background(), exec.NewDryRun(t.TempDir()), Env{ManagePort: "8099", ExtraPorts: []int{busy}})
	if c.Status != StatusWarn {
		t.Fatalf("被占用端口必须报 warn，got %s (%s)", c.Status, c.Detail)
	}
	if !strings.Contains(c.Detail, strconv.Itoa(busy)) {
		t.Fatalf("detail 必须点名被占用端口 %d：%s", busy, c.Detail)
	}
}

// 端口检查不得假设本机端口空闲：只断言"ok 或 warn 且 detail 非空"。
func TestPortCheckNeverAssumesFree(t *testing.T) {
	c := checkPorts(context.Background(), exec.NewDryRun(t.TempDir()), Env{ManagePort: "8099"})
	if c.Status != StatusOK && c.Status != StatusWarn {
		t.Fatalf("want ok|warn, got %s", c.Status)
	}
	if c.Detail == "" {
		t.Fatal("detail 不得为空（必须说明探测结论）")
	}
}

// 磁盘检查必须来自真实 Statfs：不假设可用空间大小，只要求结论与 detail 自洽。
func TestDiskCheckUsesRealStatfs(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	dir := t.TempDir()

	c := checkDiskSpace(context.Background(), ex, Env{DataDir: dir})
	if c.Status != StatusOK && c.Status != StatusWarn {
		t.Fatalf("want ok|warn for existing dir, got %s", c.Status)
	}
	if c.Detail == "" {
		t.Fatal("detail 不得为空")
	}

	missing := filepath.Join(dir, "not-there")
	c = checkDiskSpace(context.Background(), ex, Env{DataDir: missing})
	if c.Status != StatusSkip {
		t.Fatalf("不存在的目录应为 skip，got %s", c.Status)
	}
	if !strings.Contains(c.Detail, missing) {
		t.Fatalf("skip detail 必须点名目录：%s", c.Detail)
	}
}

// dry-run 下命令不会真的跑（Run 返回空输出 + 退出码 0），
// 因此依赖命令输出的检查必须显式标 skip，不得把"没跑"报成 ok。
func TestCommandChecksAreHonestInDryRun(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	for _, c := range []Check{
		checkWireGuardModule(context.Background(), ex, Env{}),
		checkNftBackend(context.Background(), ex, Env{}),
	} {
		if c.Status != StatusSkip {
			t.Fatalf("%s 在 dry-run 下应为 skip，got %s (%s)", c.ID, c.Status, c.Detail)
		}
		if c.Detail == "" {
			t.Fatalf("%s skip 必须说明原因", c.ID)
		}
	}
}

func TestOverallAggregatesWorst(t *testing.T) {
	rep := Report{Checks: []Check{{ID: "a", Status: StatusOK}, {ID: "b", Status: StatusWarn}, {ID: "c", Status: StatusSkip}}}
	if got := overallOf(rep.Checks); got != StatusWarn {
		t.Fatalf("want warn, got %s", got)
	}
	rep.Checks = append(rep.Checks, Check{ID: "d", Status: StatusFail})
	if got := overallOf(rep.Checks); got != StatusFail {
		t.Fatalf("want fail, got %s", got)
	}
	if got := overallOf(nil); got != StatusOK {
		t.Fatalf("empty report must be ok, got %s", got)
	}
}

func TestGeneratedAtIsUTC(t *testing.T) {
	r := Run(context.Background(), exec.NewDryRun(t.TempDir()), Env{})
	if r.GeneratedAt.IsZero() {
		t.Fatal("generated_at must be set")
	}
	if r.GeneratedAt.Location() != time.UTC {
		t.Fatalf("generated_at must be UTC, got %s", r.GeneratedAt.Location())
	}
}

// 探测失败（协议栈不支持/端口号非法/无权限）不得被说成"已被占用"。
func TestPortCheckSeparatesBusyFromUnprobeable(t *testing.T) {
	c := checkPorts(context.Background(), exec.NewDryRun(t.TempDir()), Env{ManagePort: "70000"})
	if c.Status != StatusWarn {
		t.Fatalf("want warn, got %s (%s)", c.Status, c.Detail)
	}
	if strings.Contains(c.Detail, "已被占用") {
		t.Fatalf("探测失败不得报成占用：%s", c.Detail)
	}
	if !strings.Contains(c.Detail, "无法探测") {
		t.Fatalf("必须说明是无法探测：%s", c.Detail)
	}
	if c.Hint == "" {
		t.Fatal("无法探测必须给 hint")
	}
}
