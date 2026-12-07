package probe

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/netctl"
)

// tcpProber 用"能不能建起 TCP 连接"判定隧道是否真的能出网。
//
// 与 ICMP 相比它更接近用户实际体验（很多网络会丢 ICMP 但不丢 TCP），代价是探测目标
// 必须有一个肯回 SYN 的端口（默认 443）。两种方法由健康策略的 method 选择，探测层两者同形。
type tcpProber struct{ d netctl.Dialer }

// NewTCP 返回 TCP 探测器（Dialer 注入 ⇒ 单测无需特权、也不发包）。
func NewTCP(d netctl.Dialer) Prober { return tcpProber{d: d} }

var _ Prober = tcpProber{}

func (p tcpProber) Probe(ctx context.Context, t Target, b Bind) (Result, error) {
	if !t.Addr.IsValid() {
		return Result{Err: "target must be a valid IP"}, nil
	}
	port := t.Port
	if port == 0 {
		port = 443
	}
	addr := net.JoinHostPort(t.Addr.String(), fmt.Sprint(port))
	start := time.Now()
	conn, err := p.d.DialContext(ctx, "tcp", addr, netctl.DialOptions{BindToDevice: b.Device, Source: b.Source})
	if err != nil {
		// 拨号失败**不是** Go error：它是"这条隧道此刻出不去"这个观测结果。
		return Result{OK: false, Err: err.Error()}, nil
	}
	defer func() { _ = conn.Close() }()
	return Result{OK: true, RTT: time.Since(start)}, nil
}
