//go:build linux

package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/netctl"
)

const (
	// icmpPayload 让回包可辨认（同一台机上可能有别的 ping 在跑，id 也可能撞）。
	icmpPayload = "fnosvpn-probe"
	// icmpBufSize 是单次读的缓冲大小（1500 ≥ 常见 MTU，够装一条 echo reply）。
	icmpBufSize = 1500
	// icmpMinTimeout 是 ctx 没带 deadline 时的兜底：单次探测最多等 1s。
	// 真正的节奏由健康策略（interval/timeout）与 ctx 决定，这里只防"永远等下去"。
	icmpMinTimeout = time.Second
)

// icmpProber 用标准库 raw socket 发 ICMP echo（全局裁定 R2：探测在进程内做）。
//
// 为什么不用 `golang.org/x/net/icmp`：那条路拿不到底层 fd，**无法设置 SO_BINDTODEVICE**，
// 于是"探测"退化成"本机有没有网"，故障切换永远不会触发。用 `net.ListenPacket("ip4:icmp")`
// 拿到 `*net.IPConn`，再 `SyscallConn().Control(…)` 就能在 connect/send 之前钉住接口。
//
// 源地址：ICMP raw socket 没有 `Dialer.LocalAddr` 这条通路，源地址由内核按"被强制的出口
// 接口"对应的路由选出 —— 接口被钉住后选出的源就是这条隧道的地址，因此 Bind.Source 在
// ICMP 路径上不参与（TCP 探测才需要它）。
type icmpProber struct{}

func newICMPProber() Prober { return icmpProber{} }

var _ Prober = icmpProber{}

func (icmpProber) Probe(ctx context.Context, t Target, b Bind) (Result, error) {
	if !t.Addr.IsValid() || !t.Addr.Is4() {
		return Result{Err: "target must be IPv4"}, nil
	}
	if b.Device != "" {
		if err := netctl.ValidateBindDevice(b.Device); err != nil {
			return Result{Err: err.Error()}, nil
		}
	}

	conn, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		// 没 CAP_NET_RAW / net.ipv4.ping_group_range 不匹配 → 权限问题，不是"隧道不通"。
		return Result{Err: "ICMP_SOCKET: " + err.Error()}, nil
	}
	defer func() { _ = conn.Close() }()

	ipc, ok := conn.(*net.IPConn)
	if !ok {
		return Result{Err: "ICMP_SOCKET: unexpected conn type " + fmt.Sprintf("%T", conn)}, nil
	}
	if b.Device != "" {
		if err := netctl.BindToDevice(ipc, b.Device); err != nil {
			// EPERM（无 CAP_NET_RAW）与"接口不存在（ENODEV）"都落到这里：调用方据 Err 文本
			// 区分权限缺失与隧道故障，不能一律读成"隧道断了"。
			return Result{Err: "ICMP_BIND_DEVICE " + b.Device + ": " + err.Error()}, nil
		}
	}

	deadline := time.Now().Add(icmpMinTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := ipc.SetDeadline(deadline); err != nil {
		return Result{Err: "ICMP_DEADLINE: " + err.Error()}, nil
	}

	id := uint16(os.Getpid() & 0xffff)
	seq := uint16(1)
	pkt := BuildEcho(id, seq, []byte(icmpPayload))
	start := time.Now()
	if _, err := ipc.WriteTo(pkt, &net.IPAddr{IP: t.Addr.AsSlice()}); err != nil {
		return Result{Err: "ICMP_SEND: " + err.Error()}, nil
	}

	buf := make([]byte, icmpBufSize)
	for {
		if err := ctx.Err(); err != nil {
			return Result{Err: "canceled"}, nil
		}
		n, _, err := ipc.ReadFrom(buf)
		if err != nil {
			var nerr net.Error
			if errors.As(err, &nerr) && nerr.Timeout() {
				return Result{Err: fmt.Sprintf("timeout after %s", time.Since(start).Round(time.Millisecond))}, nil
			}
			if ctx.Err() != nil {
				return Result{Err: "canceled"}, nil
			}
			return Result{Err: "ICMP_RECV: " + err.Error()}, nil
		}
		// 同一台机上可能有别人在 ping：只有 id+seq 都对上且 type=0 才算我们的回包。
		if ParseEchoReply(buf[:n], id, seq) {
			return Result{OK: true, RTT: time.Since(start)}, nil
		}
	}
}
