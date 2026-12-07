package netctl

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sync"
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

// Linux socket 选项值。两个都由**常量**给出并注明来源（不在代码里散落魔数）：
//
//	SO_BINDTODEVICE = 25  （asm-generic/socket.h；标准库 syscall 在 linux 上导出了同名常量，
//	                        dial_linux.go 里有编译期断言核对两边一致）
//	SO_MARK         = 36  （asm-generic/socket.h；**标准库在非 linux 上不导出**，
//	                        linux 上导出 syscall.SO_MARK=36，同样由 dial_linux.go 断言核对）
//
// 这两个文件放在无 build tag 的文件里，是为了让"设置选项 + 读回校验"这段逻辑
// （applySocketOptions）在两个平台上都能编译、也都能用注入的 sockOpter 单测覆盖。
const (
	soBindToDevice = 25 // Linux SO_BINDTODEVICE
	soMark         = 36 // Linux SO_MARK
	solSocket      = 1  // Linux/BSD SOL_SOCKET
)

var (
	// ErrProbeMarkUnset 表示探测 socket 的 SO_MARK 没有按预期生效（没设上 / 读回不一致 /
	// mark 为 0）。这是**不变量违反**，不是"隧道不通"：标记缺失时探测条目根本不在隧道的
	// 路由表里，测出来的东西没有意义，必须 fail-closed 地报出来，绝不静默继续。
	ErrProbeMarkUnset = errors.New("netctl: probe socket SO_MARK not applied")
	// ErrUnsupportedPlatform 表示当前平台没有这个能力（本项目生产只跑 Linux；
	// 非 Linux 构建必须仍能 `go build`，但探测/绑定要诚实报"不支持"而不是假装成功）。
	ErrUnsupportedPlatform = errors.New("netctl: unsupported platform")
)

// SocketOptions 是一次探测 socket 必须设置的内核选项。
//
// **Mark 不是可选项**（真机上的关键点）：每条隧道的默认路由在**独立路由表**
// （table = 1000+idx），main 表里没有到公网地址的 `fnv-*` 路由。只设 SO_BINDTODEVICE
// 时，内核按主表选路会得到 ENETUNREACH/EHOSTUNREACH —— 于是所有隧道都被判"出不去"
// （全 down），配合 on_all_down=block 就是**直接断网**。
// 必须同时设 SO_MARK = MarkFor(idx)，让包命中 `ip rule fwmark 0x560N/0xffff lookup 1000+idx`，
// 才真的走这条隧道自己的默认路由。"绑定接口" 与 "打标选表" 是同一件事的两半。
type SocketOptions struct {
	BindToDevice string
	Mark         uint32
}

// sockOpter 是设置/读取 socket 选项的最小接口（真实实现是 fd 上的 setsockopt/getsockopt，
// 见 dial_linux.go；单测注入假实现，不需要任何特权）。
type sockOpter interface {
	SetString(level, opt int, value string) error
	SetInt(level, opt, value int) error
	GetInt(level, opt int) (int, error)
}

// applySocketOptions 设置探测 socket 的选项，并**读回 SO_MARK 校验**。
//
// 读回校验不是洁癖：setsockopt 成功不代表 mark 真的在（历史上有过内核/容器 netns 组合
// 静默丢弃 mark 的情况），而"标记没生效但探测照跑"正是最坏的一种假绿 —— 用户看到隧道
// 健康、实际流量走的是 main 表。宁可报 ErrProbeMarkUnset。
func applySocketOptions(o sockOpter, opt SocketOptions) error {
	// 先判 mark 再动 socket：mark=0 会让包完全不匹配任何 fwmark 规则（= 走 main 表
	// = 测错东西）。这种"输入就不成立"的情况必须在**一条 setsockopt 都不发**之前拒绝。
	if opt.Mark == 0 {
		return fmt.Errorf("%w: mark must be non-zero (an unmarked probe measures the main table, not the tunnel)", ErrProbeMarkUnset)
	}
	if opt.BindToDevice != "" {
		if err := ValidateBindDevice(opt.BindToDevice); err != nil {
			return err
		}
		if err := o.SetString(solSocket, soBindToDevice, opt.BindToDevice); err != nil {
			return fmt.Errorf("netctl: SO_BINDTODEVICE %s: %w", opt.BindToDevice, err)
		}
	}
	if err := o.SetInt(solSocket, soMark, int(opt.Mark)); err != nil {
		// 两个 %w（Go 1.20+）：既要保住 ErrProbeMarkUnset 这个不变量哨兵，也要保住底层
		// errno。用 %v 会把 EPERM/EACCES 变成纯文本，于是 probe.IsFatal 的 errors.Is
		// 判定不到 —— 权限问题又被降级成"隧道不通"（见 Commit 0 的裁定）。
		return fmt.Errorf("%w: setsockopt(SO_MARK, %#x): %w", ErrProbeMarkUnset, opt.Mark, err)
	}
	got, err := o.GetInt(solSocket, soMark)
	if err != nil {
		return fmt.Errorf("%w: getsockopt(SO_MARK): %v", ErrProbeMarkUnset, err)
	}
	if uint32(got) != opt.Mark {
		return fmt.Errorf("%w: readback %#x != %#x", ErrProbeMarkUnset, uint32(got), opt.Mark)
	}
	return nil
}

// DialOptions 是一次探测的连接约束。
//
// 三者同时给才是"真实验证这条隧道能不能出网"：
//   - BindToDevice 让包**只能**从这个接口出去（内核强制，不走主表选路）；
//   - Mark 让包命中该隧道自己的 `ip rule`（否则主表没有 fnv-* 路由 → ENETUNREACH）；
//   - Source 让回包的对端地址与路由是对的（否则源地址由主表选出，隧道对端不认识它）。
type DialOptions struct {
	BindToDevice string
	Source       netip.Addr
	Mark         uint32
}

// Dialer 是 TCP 探测的 socket 层抽象（硬约束：Engine 只依赖接口，单测不许真发包）。
type Dialer interface {
	DialContext(ctx context.Context, network, address string, opt DialOptions) (net.Conn, error)
}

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

// LastOptions 返回最近一次拨号用的约束（断言"绑定参数真的被传下去了"）。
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
