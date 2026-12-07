package netctl

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sync"
	"syscall"
	"time"
)

// bindDeviceRe 是我们自己的接口命名（spec §8.1：`fnv-<proto><idx>`）。
//
// 为什么在探测层还要校验接口名：设备名会被塞进 setsockopt 的参数（不是一个 argv，
// 但同样是一条"内核接收字符串"的通道），而且探测存在的意义是"测这条隧道能不能出网" ——
// 允许绑定 eth0 就等于允许用户把健康检查做成"本机有没有网"，那会让故障切换永远不触发。
// 收窄到我们自己的命名既是注入防护，也是语义防护。
var bindDeviceRe = regexp.MustCompile(`^fnv-(wg|ovpn|ike)[0-9]{1,3}$`)

// ValidateBindDevice 校验接口名是否属于我们的隧道命名空间。
func ValidateBindDevice(dev string) error {
	if !bindDeviceRe.MatchString(dev) {
		return fmt.Errorf("netctl: bind device %q must match ^fnv-(wg|ovpn|ike)[0-9]{1,3}$", dev)
	}
	return nil
}

// BindToDevice 在**已经创建**的 socket 上设置 SO_BINDTODEVICE（全局裁定 R2：探测在进程内做）。
//
// 为什么不用子进程：SO_BINDTODEVICE 是 socket 选项，子进程的 socket 里没有它（`ip vrf exec`
// 之类的替代方案与本项目"无 shell/无注入"的约束冲突）。所以在 Go 进程内建 socket，并在
// connect/send 之前用 Control 钩子把它钉在这条隧道上。
//
// 权限：SO_BINDTODEVICE 需要 CAP_NET_RAW。权限不足时返回 EPERM —— 调用方必须把它报成
// 「权限缺失」而不是「隧道不通」，否则用户会去查一条本来好好的隧道。
func BindToDevice(c syscall.Conn, dev string) error {
	if c == nil {
		return fmt.Errorf("netctl: BindToDevice: nil conn")
	}
	if err := ValidateBindDevice(dev); err != nil {
		return err
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return fmt.Errorf("netctl: BindToDevice: syscall conn: %w", err)
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev)
	}); err != nil {
		return fmt.Errorf("netctl: BindToDevice: control: %w", err)
	}
	if serr != nil {
		return fmt.Errorf("netctl: BindToDevice %s: %w", dev, serr)
	}
	return nil
}

// DialOptions 是一次探测的绑定约束。
//
// 两者同时给才是"真实验证这条隧道能不能出网"：
//   - BindToDevice 让包**只能**从这个接口出去（内核强制，不走路由表选路）；
//   - Source 让回包的对端地址与路由是对的（否则源地址由主表选出，隧道对端不认识它）。
type DialOptions struct {
	BindToDevice string
	Source       netip.Addr
}

// Dialer 是 TCP 探测的 socket 层抽象（硬约束：Engine 只依赖接口，单测不许真发包）。
type Dialer interface {
	DialContext(ctx context.Context, network, address string, opt DialOptions) (net.Conn, error)
}

// LiveDialer 是真实拨号器。
type LiveDialer struct{ Timeout time.Duration }

// DialContext 建立一条绑定到指定接口/源地址的连接。
//
// `SO_BINDTODEVICE` 必须**在 connect 之前**设置：Control 钩子是自定义 fd 的唯一时机
// （net.Dialer 在 connect 之前调用它）。放到 connect 之后也能改，但那已经晚了 ——
// 第一个 SYN 会按主表选路，测到的仍是"本机有没有网"。
func (d LiveDialer) DialContext(ctx context.Context, network, address string, opt DialOptions) (net.Conn, error) {
	nd := net.Dialer{Timeout: d.Timeout}
	if opt.BindToDevice != "" {
		if err := ValidateBindDevice(opt.BindToDevice); err != nil {
			return nil, err
		}
	}
	if opt.Source.IsValid() {
		switch network {
		case "tcp", "tcp4":
			nd.LocalAddr = &net.TCPAddr{IP: opt.Source.AsSlice()}
		case "udp", "udp4":
			nd.LocalAddr = &net.UDPAddr{IP: opt.Source.AsSlice()}
		}
	}
	dev := opt.BindToDevice
	nd.Control = func(_, _ string, c syscall.RawConn) error {
		if dev == "" {
			return nil
		}
		var serr error
		if err := c.Control(func(fd uintptr) {
			// EPERM 走这里返回；上层据此报 PRIVILEGE_MISSING 而不是"隧道不通"。
			serr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev)
		}); err != nil {
			return err
		}
		return serr
	}
	return nd.DialContext(ctx, network, address)
}

var _ Dialer = LiveDialer{}

// FakeDialer 是可编程的假 Dialer（单测用：不需要任何特权，也不会真的发包）。
type FakeDialer struct {
	mu     sync.Mutex
	conns  map[string]error
	last   DialOptions
	called int
}

func NewFakeDialer() *FakeDialer { return &FakeDialer{conns: map[string]error{}} }

// Result 预设某个 address 的拨号结果（err=nil 表示会建一条空连接）。
func (f *FakeDialer) Result(addr string, _ net.Conn, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.conns[addr] = err
}

// LastOptions 返回最近一次拨号用的绑定约束（断言"绑定参数真的被传下去了"）。
func (f *FakeDialer) LastOptions() DialOptions {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.last
}

// Calls 返回拨号次数。
func (f *FakeDialer) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.called
}

func (f *FakeDialer) DialContext(_ context.Context, _, address string, opt DialOptions) (net.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last, f.called = opt, f.called+1
	if err, ok := f.conns[address]; ok {
		return nil, err
	}
	return &nopConn{}, nil
}

var _ Dialer = (*FakeDialer)(nil)

// nopConn 是最小 net.Conn：TCP 探测只关心"连上了没有"，随即 Close。
type nopConn struct{}

func (nopConn) Read([]byte) (int, error)         { return 0, fmt.Errorf("netctl: nop conn") }
func (nopConn) Write(b []byte) (int, error)      { return len(b), nil }
func (nopConn) Close() error                     { return nil }
func (nopConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (nopConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (nopConn) SetDeadline(time.Time) error      { return nil }
func (nopConn) SetReadDeadline(time.Time) error  { return nil }
func (nopConn) SetWriteDeadline(time.Time) error { return nil }
