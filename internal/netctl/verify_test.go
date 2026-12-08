package netctl

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
)

func TestVerifyRouteParsesDev(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
		exec.Result{Stdout: "1.1.1.1 dev fnv-wg1 table 1001 src 10.181.0.2 mark 0x5601 uid 0\n"})
	chk, err := VerifyRoute(context.Background(), ex, netip.MustParseAddr("1.1.1.1"), 0x5601, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if !chk.Observed || !chk.OK || chk.Iface != "fnv-wg1" || chk.Table != 1001 {
		t.Fatalf("%+v", chk)
	}
}

func TestVerifyRouteReportsMismatch(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
		exec.Result{Stdout: "1.1.1.1 dev fnv-wg2 table 1002 src 10.182.0.2 mark 0x5601 uid 0\n"})
	chk, err := VerifyRoute(context.Background(), ex, netip.MustParseAddr("1.1.1.1"), 0x5601, "fnv-wg1")
	if err == nil {
		t.Fatal("mismatch must be an error")
	}
	if !errors.Is(err, ErrRouteVerifyFailed) {
		t.Fatalf("want ErrRouteVerifyFailed, got %v", err)
	}
	if chk.OK || chk.Iface != "fnv-wg2" {
		t.Fatalf("%+v", chk)
	}
}

// DryRun 未注入输出 ⇒ unobserved，绝不能算通过（否则「自检」变成假绿）。
func TestVerifyRouteUnobservedIsNotPass(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	chk, err := VerifyRoute(context.Background(), ex, netip.MustParseAddr("1.1.1.1"), 0x5601, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if chk.Observed || chk.OK {
		t.Fatalf("unobserved must not pass: %+v", chk)
	}
}

// 黄金样本：真实 `ip route get` 的输出形态必须被解析成预期接口与表。
func TestVerifyRouteGoldenOK(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
		exec.Result{Stdout: goldenText(t, "route_get_ok.txt")})
	chk, err := VerifyRoute(context.Background(), ex, netip.MustParseAddr("1.1.1.1"), 0x5601, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if !chk.OK || chk.Iface != "fnv-wg1" || chk.Table != 1001 || !chk.Observed {
		t.Fatalf("%+v", chk)
	}
}

// 黄金样本（走错接口）：必须返回 ROUTE_VERIFY_FAILED 的哨兵，且**不**静默成功。
func TestVerifyRouteGoldenWrongDev(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
		exec.Result{Stdout: goldenText(t, "route_get_wrong_dev.txt")})
	chk, err := VerifyRoute(context.Background(), ex, netip.MustParseAddr("1.1.1.1"), 0x5601, "fnv-wg1")
	if err == nil {
		t.Fatalf("wrong dev must not pass: %+v", chk)
	}
	if !errors.Is(err, ErrRouteVerifyFailed) {
		t.Fatalf("want ErrRouteVerifyFailed, got %v", err)
	}
	if chk.OK {
		t.Fatalf("chk.OK must be false on mismatch: %+v", chk)
	}
	if chk.Observed != true || chk.Iface != "fnv-wg2" || chk.Table != 1002 {
		t.Fatalf("chk must still carry the real observation: %+v", chk)
	}
}

// 查路由本身失败（rc != 0）：同样是自检失败，并把 stderr 带出来。
func TestVerifyRouteLookupFailure(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
		exec.Result{ExitCode: 2, Stderr: "RTNETLINK answers: Invalid argument"})
	_, err := VerifyRoute(context.Background(), ex, netip.MustParseAddr("1.1.1.1"), 0x5601, "fnv-wg1")
	if !errors.Is(err, ErrRouteVerifyFailed) {
		t.Fatalf("want ErrRouteVerifyFailed, got %v", err)
	}
}

// N3：输出拿到了但解析不出 dev ⇒ 失败（fail-closed，不许 Observed=true/OK=true 假绿）。
func TestVerifyRouteUnparseableOutputFails(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
		exec.Result{Stdout: "1.1.1.1 via 10.0.0.1 src 10.181.0.2\n"})
	chk, err := VerifyRoute(context.Background(), ex, netip.MustParseAddr("1.1.1.1"), 0x5601, "fnv-wg1")
	if err == nil {
		t.Fatalf("output without dev must fail: %+v", chk)
	}
	if !errors.Is(err, ErrRouteVerifyFailed) {
		t.Fatalf("want ErrRouteVerifyFailed, got %v", err)
	}
	if chk.OK {
		t.Fatalf("chk.OK must be false: %+v", chk)
	}
	if !chk.Observed {
		t.Fatalf("we did observe output; Observed must be true: %+v", chk)
	}
}

// N3：管理面自检同样 fail-closed —— 无 dev 的输出 = 失败，不是通过。
func TestVerifyManagementUnparseableOutputFails(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "192.168.10.133", "mark", "0x5601"},
		exec.Result{Stdout: "192.168.10.133 via 192.168.10.1 src 192.168.10.133\n"})
	chk, err := VerifyManagement(context.Background(), ex, netip.MustParseAddr("192.168.10.133"), []uint32{0x5601})
	if err == nil {
		t.Fatalf("unparseable management output must fail: %+v", chk)
	}
	if !errors.Is(err, ErrRouteVerifyFailed) {
		t.Fatalf("want ErrRouteVerifyFailed, got %v", err)
	}
	if chk.OK || !chk.Observed {
		t.Fatalf("Observed=true / OK=false required: %+v", chk)
	}
}

// 非 IPv4 的探测地址是调用方误用，必须在**下发命令之前**拒绝。
func TestVerifyRouteRejectsIPv6(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	if _, err := VerifyRoute(context.Background(), ex, netip.MustParseAddr("2001:db8::1"), 0x5601, "fnv-wg1"); err == nil {
		t.Fatal("IPv6 probe must be rejected")
	}
	if got := runLines(ex); len(got) != 0 {
		t.Fatalf("must not run any command: %v", got)
	}
}

// 管理面自检（C2）：带该 mark 时命中 fnv-* 隧道 ⇒ 失败。
func TestVerifyManagementRejectsTunnelDev(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	mgmt := netip.MustParseAddr("192.168.10.133")
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "192.168.10.133", "mark", "0x5601"},
		exec.Result{Stdout: "192.168.10.133 dev fnv-wg1 src 10.181.0.2 mark 0x5601 uid 0\n"})
	chk, err := VerifyManagement(context.Background(), ex, mgmt, []uint32{0x5601})
	if err == nil {
		t.Fatal("management hit a tunnel dev — must fail")
	}
	if !errors.Is(err, ErrRouteVerifyFailed) {
		t.Fatalf("want ErrRouteVerifyFailed, got %v", err)
	}
	if chk.OK || !chk.Observed || chk.Iface != "fnv-wg1" {
		t.Fatalf("%+v", chk)
	}
	if !strings.Contains(err.Error(), "管理流量") || !strings.Contains(err.Error(), "隧道") {
		t.Fatalf("detail must explain the tunnel risk: %v", err)
	}
}

// 管理面自检：命中 lo / local 表 ⇒ 通过（本机地址不经隧道）。
func TestVerifyManagementPassesOnLocalLo(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	mgmt := netip.MustParseAddr("192.168.10.133")
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "192.168.10.133", "mark", "0x5601"},
		exec.Result{Stdout: "local 192.168.10.133 dev lo table local src 192.168.10.133 uid 0\n"})
	chk, err := VerifyManagement(context.Background(), ex, mgmt, []uint32{0x5601})
	if err != nil {
		t.Fatal(err)
	}
	if !chk.OK || !chk.Observed || chk.Iface != "lo" || chk.Table != 255 {
		t.Fatalf("%+v", chk)
	}
}

// C2 反回归：管理面自检的命令行必须**真的带 mark**（不带 mark 是恒真断言）。
func TestVerifyManagementAlwaysCarriesMark(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	mgmt := netip.MustParseAddr("192.168.10.133")
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "192.168.10.133", "mark", "0x5601"},
		exec.Result{Stdout: sampleRouteGetMgmtOK + "\n"})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "192.168.10.133", "mark", "0x5603"},
		exec.Result{Stdout: sampleRouteGetMgmtOK + "\n"})
	if _, err := VerifyManagement(context.Background(), ex, mgmt, []uint32{0x5601, 0x5603}); err != nil {
		t.Fatal(err)
	}
	lines := runLines(ex)
	if len(lines) != 2 {
		t.Fatalf("want one probe per online mark, got %v", lines)
	}
	for _, line := range lines {
		if !strings.Contains(line, " mark 0x56") {
			t.Fatalf("management probe must carry a mark: %v", line)
		}
		if strings.Contains(line, "192.168.10.133") && !strings.Contains(line, " mark ") {
			t.Fatalf("unmarked management probe is vacuous: %v", line)
		}
	}
}

// 没有任何已上线隧道 ⇒ 空真（Vacuous），不是「查过没问题」，且一条命令都不发。
func TestVerifyManagementVacuousWithoutMarks(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	chk, err := VerifyManagement(context.Background(), ex, netip.MustParseAddr("192.168.10.133"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !chk.Vacuous || !chk.OK || chk.Observed || chk.Checked != 0 {
		t.Fatalf("%+v", chk)
	}
	if got := runLines(ex); len(got) != 0 {
		t.Fatalf("vacuous check must not run commands: %v", got)
	}
}

// 未观测时管理面自检也不算通过（但不算失败）。
func TestVerifyManagementUnobservedIsNotPass(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	chk, err := VerifyManagement(context.Background(), ex, netip.MustParseAddr("192.168.10.133"), []uint32{0x5601})
	if err != nil {
		t.Fatal(err)
	}
	if chk.Observed || chk.OK || chk.Vacuous {
		t.Fatalf("unobserved management check must not pass: %+v", chk)
	}
}

// 超过 8 个 mark 时等距抽样，并如实标记 Sampled（未抽到的不许当成验证过）。
func TestVerifyManagementSamplesAtMostEightMarks(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	marks := make([]uint32, 0, 12)
	for i := 1; i <= 12; i++ {
		marks = append(marks, 0x5600|uint32(i))
	}
	for _, m := range marks {
		ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "192.168.10.133", "mark", policy.MarkString(m)},
			exec.Result{Stdout: sampleRouteGetMgmtOK + "\n"})
	}
	chk, err := VerifyManagement(context.Background(), ex, netip.MustParseAddr("192.168.10.133"), marks)
	if err != nil {
		t.Fatal(err)
	}
	if chk.Checked != maxMgmtMarkProbes {
		t.Fatalf("want %d probes, got %d", maxMgmtMarkProbes, chk.Checked)
	}
	if !chk.Sampled || chk.Total != 12 {
		t.Fatalf("sampling must be reported: %+v", chk)
	}
}
