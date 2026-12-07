package netctl

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/fnosvpn/fnosvpn/internal/exec"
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

// 管理面自检：`ip route get <mgmt>` 命中任何 fnv-* 都算失败。
func TestVerifyManagementRejectsTunnelDev(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "192.168.10.133"},
		exec.Result{Stdout: "192.168.10.133 dev fnv-wg1 src 10.181.0.2 uid 0\n"})
	if _, err := VerifyManagement(context.Background(), ex, netip.MustParseAddr("192.168.10.133")); err == nil {
		t.Fatal("management hit a tunnel dev — must fail")
	}
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "192.168.10.133"},
		exec.Result{Stdout: "192.168.10.133 dev eth0 src 192.168.10.133 uid 0\n"})
	if chk, err := VerifyManagement(context.Background(), ex, netip.MustParseAddr("192.168.10.133")); err != nil || !chk.OK {
		t.Fatalf("%+v %v", chk, err)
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

// 未观测时管理面自检也不算通过（但不算失败）。
func TestVerifyManagementUnobservedIsNotPass(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	chk, err := VerifyManagement(context.Background(), ex, netip.MustParseAddr("192.168.10.133"))
	if err != nil {
		t.Fatal(err)
	}
	if chk.Observed || chk.OK {
		t.Fatalf("unobserved management check must not pass: %+v", chk)
	}
}
