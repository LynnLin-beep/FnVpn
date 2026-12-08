//go:build linux

package probe

import (
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/netctl"
)

// ipConnSock 是 icmpSocket 的真实实现：`net.ListenPacket("ip4:icmp")` 出来的 *net.IPConn。
//
// 为什么用 `ip4:icmp` 而不是 `x/net/icmp`：只有拿到底层 fd 才能在 send 之前设置
// SO_BINDTODEVICE 与 SO_MARK（全局裁定 R2）。两个选项缺一不可，见 netctl.SocketOptions。
type ipConnSock struct{ conn *net.IPConn }

func openICMPSocket() (icmpSocket, error) {
	pc, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, err
	}
	ipc, ok := pc.(*net.IPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("unexpected packet conn type %T", pc)
	}
	return &ipConnSock{conn: ipc}, nil
}

func (s *ipConnSock) Apply(opt netctl.SocketOptions) error {
	raw, err := s.conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("ICMP_SYSCTL: %w", err)
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = netctl.ApplySocketOptions(int(fd), opt)
	}); err != nil {
		return fmt.Errorf("ICMP_SYSCTL: %w", err)
	}
	return serr
}

func (s *ipConnSock) Send(pkt []byte, dst netip.Addr) error {
	_, err := s.conn.WriteTo(pkt, &net.IPAddr{IP: dst.AsSlice()})
	return err
}

func (s *ipConnSock) Recv(buf []byte) (int, netip.Addr, error) {
	n, addr, err := s.conn.ReadFrom(buf)
	if err != nil {
		return 0, netip.Addr{}, err
	}
	if a, ok := addr.(*net.IPAddr); ok {
		src, _ := netip.AddrFromSlice(a.IP)
		return n, src.Unmap(), nil
	}
	return n, netip.Addr{}, nil
}

func (s *ipConnSock) SetDeadline(t time.Time) error { return s.conn.SetDeadline(t) }
func (s *ipConnSock) Close() error                  { return s.conn.Close() }

var _ icmpSocket = (*ipConnSock)(nil)
