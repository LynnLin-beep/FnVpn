package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/fnosvpn/fnosvpn/internal/netctl"
)

// TCP 探测必须把"绑哪条隧道 + 从哪个源地址出去 + 用哪个 mark 选表"传进 socket 层：
// 不传就等于测"本机有没有网"（主表里没有 fnv-* 路由），健康状态会永远是 down。
func TestTCPProbeUsesBindOptions(t *testing.T) {
	fd := netctl.NewFakeDialer()
	fd.Result("1.1.1.1:443", nil, errors.New("no route"))
	p := NewTCP(fd)
	res, err := p.Probe(context.Background(), Target{Addr: netip.MustParseAddr("1.1.1.1"), Port: 443},
		Bind{Device: "fnv-wg1", Source: netip.MustParseAddr("10.181.0.2"), Mark: 0x5601})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Err == "" {
		t.Fatalf("%+v", res)
	}
	got := fd.LastOptions()
	if got.BindToDevice != "fnv-wg1" || got.Source.String() != "10.181.0.2" || got.Mark != 0x5601 {
		t.Fatalf("bind options not propagated: %+v", got)
	}
}

// C1②：没有 mark 的 TCP 探测必须返回 ErrProbeMarkUnset，且**不拨号**。
func TestTCPProbeRequiresMark(t *testing.T) {
	fd := netctl.NewFakeDialer()
	p := NewTCP(fd)
	res, err := p.Probe(context.Background(), Target{Addr: netip.MustParseAddr("1.1.1.1")},
		Bind{Device: "fnv-wg1"})
	if !errors.Is(err, ErrProbeMarkUnset) {
		t.Fatalf("want ErrProbeMarkUnset, got %v (res=%+v)", err, res)
	}
	if fd.Calls() != 0 {
		t.Fatalf("must not dial without a mark, calls=%d", fd.Calls())
	}
}

// I1：refused 说明对端**可达**（网络通、端口关），必须算成功并带上 detail。
// 算成失败会让 method=tcp 且目标端口恰好没人监听时整条隧道被判死。
func TestTCPProbeRefusedIsReachable(t *testing.T) {
	fd := netctl.NewFakeDialer()
	fd.Result("1.1.1.1:443", nil, &net.OpError{Op: "dial", Net: "tcp",
		Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}})
	p := NewTCP(fd)
	res, err := p.Probe(context.Background(), Target{Addr: netip.MustParseAddr("1.1.1.1"), Port: 443},
		Bind{Device: "fnv-wg1", Mark: 0x5601})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK {
		t.Fatalf("refused must count as reachable: %+v", res)
	}
	if res.Detail != "refused(port closed)" {
		t.Fatalf("detail=%q", res.Detail)
	}
	if res.Err != "" {
		t.Fatalf("err=%q", res.Err)
	}
}

// I1：超时是失败（没有任何回应）。
func TestTCPProbeTimeoutIsFailure(t *testing.T) {
	fd := netctl.NewFakeDialer()
	fd.Result("1.1.1.1:443", nil, &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}})
	res, err := NewTCP(fd).Probe(context.Background(), Target{Addr: netip.MustParseAddr("1.1.1.1")},
		Bind{Device: "fnv-wg1", Mark: 0x5601})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || !strings.HasPrefix(res.Err, "TCP_SYN_TIMEOUT") {
		t.Fatalf("%+v", res)
	}
}

// I1：EHOSTUNREACH / ENETUNREACH 都是失败 —— 真机上"只绑接口不设 mark"正是这两种错误，
// 必须能被单独识别（否则排障时看不出是探测配置问题还是隧道真断了）。
func TestTCPProbeUnreachableIsFailure(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EHOSTUNREACH, syscall.ENETUNREACH} {
		fd := netctl.NewFakeDialer()
		fd.Result("1.1.1.1:443", nil, &net.OpError{Op: "dial", Net: "tcp",
			Err: &os.SyscallError{Syscall: "connect", Err: errno}})
		res, err := NewTCP(fd).Probe(context.Background(), Target{Addr: netip.MustParseAddr("1.1.1.1")},
			Bind{Device: "fnv-wg1", Mark: 0x5601})
		if err != nil {
			t.Fatal(err)
		}
		if res.OK || !strings.HasPrefix(res.Err, "TCP_UNREACHABLE") {
			t.Fatalf("%v: %+v", errno, res)
		}
	}
}

// 端口缺省 443；连上了就 OK 且 RTT 非负。
func TestTCPProbeSuccessAndDefaults(t *testing.T) {
	fd := netctl.NewFakeDialer()
	p := NewTCP(fd)
	res, err := p.Probe(context.Background(), Target{Addr: netip.MustParseAddr("223.5.5.5")},
		Bind{Device: "fnv-wg2", Mark: 0x5602})
	if err != nil || !res.OK {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if res.RTT < 0 {
		t.Fatalf("rtt %v", res.RTT)
	}
	if fd.Calls() != 1 {
		t.Fatalf("calls=%d", fd.Calls())
	}
	if got := fd.LastOptions(); got.BindToDevice != "fnv-wg2" || got.Source.IsValid() || got.Mark != 0x5602 {
		t.Fatalf("opts=%+v", got)
	}
}

// 目标非法必须当场拒绝（不是发一个 0.0.0.0 的包出去）。
func TestTCPProbeRejectsInvalidTarget(t *testing.T) {
	p := NewTCP(netctl.NewFakeDialer())
	res, err := p.Probe(context.Background(), Target{}, Bind{Device: "fnv-wg1", Mark: 0x5601})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Err == "" {
		t.Fatalf("%+v", res)
	}
}
