package probe

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/fnosvpn/fnosvpn/internal/netctl"
)

// TCP 探测必须把"绑哪条隧道 + 从哪个源地址出去"传进 socket 层：
// 不传就等于测"本机有没有网"，健康状态会永远是 up（故障切换永远不触发）。
func TestTCPProbeUsesBindOptions(t *testing.T) {
	fd := netctl.NewFakeDialer()
	fd.Result("1.1.1.1:443", nil, errors.New("no route"))
	p := NewTCP(fd)
	res, err := p.Probe(context.Background(), Target{Addr: netip.MustParseAddr("1.1.1.1"), Port: 443},
		Bind{Device: "fnv-wg1", Source: netip.MustParseAddr("10.181.0.2")})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Err == "" {
		t.Fatalf("%+v", res)
	}
	got := fd.LastOptions()
	if got.BindToDevice != "fnv-wg1" || got.Source.String() != "10.181.0.2" {
		t.Fatalf("bind options not propagated: %+v", got)
	}
}

// 端口缺省 443；连上了就 OK 且 RTT 非负；拨号失败是"观测结果"而不是 error。
func TestTCPProbeSuccessAndDefaults(t *testing.T) {
	fd := netctl.NewFakeDialer()
	p := NewTCP(fd)
	res, err := p.Probe(context.Background(), Target{Addr: netip.MustParseAddr("223.5.5.5")},
		Bind{Device: "fnv-wg2"})
	if err != nil || !res.OK {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if res.RTT < 0 {
		t.Fatalf("rtt %v", res.RTT)
	}
	if fd.Calls() != 1 {
		t.Fatalf("calls=%d", fd.Calls())
	}
	if got := fd.LastOptions(); got.BindToDevice != "fnv-wg2" || got.Source.IsValid() {
		t.Fatalf("opts=%+v", got)
	}
}

// 目标非法必须当场拒绝（不是发一个 0.0.0.0 的包出去）。
func TestTCPProbeRejectsInvalidTarget(t *testing.T) {
	p := NewTCP(netctl.NewFakeDialer())
	res, err := p.Probe(context.Background(), Target{}, Bind{Device: "fnv-wg1"})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Err == "" {
		t.Fatalf("%+v", res)
	}
}
