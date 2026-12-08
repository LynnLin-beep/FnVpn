//go:build linux

package netctl

import (
	"context"
	"fmt"
	"net"
	"syscall"
	"time"
)

// 编译期核对：本包的字面量必须与标准库（linux）导出的同名常量一致。
// 用"常量下标"做断言：两值相等时下标为 0（合法），不等时下标越界/为负 → 编译失败。
// 这样抄错一个数字不会留到真机上，而是在 `go build` 就炸。
var (
	_ = [1]int{}[soBindToDevice-syscall.SO_BINDTODEVICE]
	_ = [1]int{}[soMark-syscall.SO_MARK]
)

// rawSockOpts 把 fd 包成 sockOpter（applySocketOptions 的真实实现）。
//
// 只在 Control 回调的作用域内构造：fd 的所有权属于 net 包，回调返回后可能被关闭，
// 因此 rawSockOpts 不持有 fd 的所有权、也不 Close。
type rawSockOpts struct{ fd int }

func (r rawSockOpts) SetString(level, opt int, value string) error {
	return syscall.SetsockoptString(r.fd, level, opt, value)
}

func (r rawSockOpts) SetInt(level, opt, value int) error {
	return syscall.SetsockoptInt(r.fd, level, opt, value)
}

func (r rawSockOpts) GetInt(level, opt int) (int, error) {
	return syscall.GetsockoptInt(r.fd, level, opt)
}

// ApplySocketOptions 在**已创建**的 fd 上设置绑定接口 + mark 并读回校验。
//
// 导出它是为了 ICMP 探测：raw ICMP socket 由 `net.ListenPacket("ip4:icmp")` 建出来，
// 调用方只能在 `SyscallConn().Control(fd)` 的回调里拿到 fd —— 那里正是调用本函数的地方。
func ApplySocketOptions(fd int, opt SocketOptions) error {
	return applySocketOptions(rawSockOpts{fd: fd}, opt)
}

// LiveDialer 是真实拨号器。
type LiveDialer struct{ Timeout time.Duration }

// DialContext 建立一条绑定了接口、打了 mark 的连接。
//
// 两个选项都必须**在 connect 之前**设置：`net.Dialer.Control` 是自定义 fd 的唯一时机
// （connect 之后再改已经晚了 —— 第一个 SYN 已按主表选路，测到的仍是"本机有没有网"）。
//
// 权限：SO_BINDTODEVICE 与 SO_MARK 都需要 CAP_NET_RAW/CAP_NET_ADMIN。权限不足时这里
// 返回 EPERM/ErrProbeMarkUnset，上层据此报"权限缺失"而不是"隧道不通"。
func (d LiveDialer) DialContext(ctx context.Context, network, address string, opt DialOptions) (net.Conn, error) {
	nd := net.Dialer{Timeout: d.Timeout}
	if opt.BindToDevice != "" {
		if err := ValidateBindDevice(opt.BindToDevice); err != nil {
			return nil, err
		}
	}
	if opt.Mark == 0 {
		return nil, fmt.Errorf("%w: mark must be non-zero (network=%s address=%s)", ErrProbeMarkUnset, network, address)
	}
	if opt.Source.IsValid() {
		switch network {
		case "tcp", "tcp4":
			nd.LocalAddr = &net.TCPAddr{IP: opt.Source.AsSlice()}
		case "udp", "udp4":
			nd.LocalAddr = &net.UDPAddr{IP: opt.Source.AsSlice()}
		}
	}
	so := SocketOptions{BindToDevice: opt.BindToDevice, Mark: opt.Mark}
	nd.Control = func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = applySocketOptions(rawSockOpts{fd: int(fd)}, so)
		}); err != nil {
			return err
		}
		return serr
	}
	return nd.DialContext(ctx, network, address)
}

var _ Dialer = LiveDialer{}
