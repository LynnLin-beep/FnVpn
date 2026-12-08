package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"

	crand "crypto/rand"

	"github.com/LynnLin-beep/FnVpn/internal/netctl"
)

// Target 是一次探测的目标。Port 只对 tcp 有效（icmp 忽略它）。
type Target struct {
	Addr netip.Addr
	Port uint16
}

// Bind 把"探测哪条隧道"带进探测实现。
//
// Mark 是**必需**的（真机关键点，见 netctl.SocketOptions）：每条隧道的默认路由在
// 独立路由表（table = 1000+idx），main 表里没有到公网地址的 fnv-* 路由。只绑接口
// 不设 mark 时，内核按主表选路会 ENETUNREACH ⇒ 所有隧道被判"出不去" ⇒
// 配合 on_all_down=block 就是直接断网。
type Bind struct {
	Device string
	Source netip.Addr
	Mark   uint32
}

// Result 是一次探测的结果。
//
// Err 是给人看的原因（超时/拒绝/权限缺失），它与 Go error 刻意分开：
// "这条隧道此刻出不去"是一个**观测结果**，不是调用失败。调用失败（ctx 取消、
// 不变量违反如 mark 没设上）才走 error 返回位 —— 混用会让"隧道断了"和"我们写错了"
// 在日志里长得一样。
type Result struct {
	OK  bool
	RTT time.Duration
	Err string
	// Detail 是"成功了但要说明一下"的补充语义。目前只有 TCP 用：
	// `refused(port closed)` —— 对端回了 RST，说明**可达**（网络通、只是端口关）。
	// 把它算成失败会让 method=tcp + 目标端口恰好没人监听时整条隧道被判死。
	Detail string
}

// Prober 是探测器的抽象（硬约束：Engine 只依赖接口，单测用假实现，绝不真发包）。
type Prober interface {
	Probe(ctx context.Context, t Target, b Bind) (Result, error)
}

// ErrProbeMarkUnset 是 netctl 里同一个哨兵的别名（探测层也要能被 errors.Is 到）。
var ErrProbeMarkUnset = netctl.ErrProbeMarkUnset

// ErrUnsupportedPlatform：非 Linux 构建里探测会诚实报"不支持"。
var ErrUnsupportedPlatform = netctl.ErrUnsupportedPlatform

// ICMP 报文常量：8 = echo request，0 = echo reply。
const (
	icmpEchoRequest byte = 8
	icmpEchoReply   byte = 0
)

// BuildEcho 构造一条 ICMP echo request（含正确校验和）。
//
// 报文布局（RFC 792）：type(1) code(1) checksum(2) identifier(2) sequence(2) payload…
func BuildEcho(id, seq uint16, payload []byte) []byte {
	pkt := make([]byte, 8+len(payload))
	pkt[0] = icmpEchoRequest
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[4:], id)
	binary.BigEndian.PutUint16(pkt[6:], seq)
	copy(pkt[8:], payload)
	binary.BigEndian.PutUint16(pkt[2:], Checksum(pkt))
	return pkt
}

// Checksum 是 RFC 1071 的 internet checksum（16 位反码和）。
//
// 两个必须成立的恒等式（也是单测的判据）：
//   - 对**含校验和字段**的报文再算一次必须得到 0（"校验和正确"的定义）；
//   - 全 0 块的校验和是 0xffff（补码和的特例，不是 0）。
func Checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// ParseEchoReply 判定一段字节是否是"匹配 id/seq 的 echo reply"。
//
// 判据（全部必须成立，任何一条不符都交给调用方"继续等"）：
//   - 剥掉可选的 IPv4 头后，type == 0（echo reply）**且 code == 0**；
//   - identifier 与 sequence 都与本次探测一致。
//
// 同时接受裸 ICMP 与带 IPv4 头两种形态：`ip4:icmp` 的 raw socket 在 Linux 上读回来
// 是裸 ICMP，但其它路径（SOCK_DGRAM 的 ICMP socket）可能带 IP 头。
//
// **只接受 type=0**：echo request 的 type 是 8，把它也认成 reply 会让"我们自己发出去的
// 包"或"别人发给我们的 request"变成成功证据（假绿）—— 一个恒真的健康探测等于没有故障切换。
// **code 必须是 0**：type=0 但 code≠0 的报文不是标准 echo reply（例如某些实现把错误
// 信息塞进 code），把它算成功同样会掩盖故障。
func ParseEchoReply(b []byte, id, seq uint16) bool {
	// 剥掉 IPv4 头：IHL 以 4 字节为单位（版本号必须是 4）。
	if len(b) >= 20 && b[0]>>4 == 4 {
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || ihl > len(b) {
			return false
		}
		b = b[ihl:]
	}
	if len(b) < 8 || b[0] != icmpEchoReply || b[1] != 0 {
		return false
	}
	return binary.BigEndian.Uint16(b[4:]) == id && binary.BigEndian.Uint16(b[6:]) == seq
}

// IsFatal 报告该错误是否属于"我们没法测"（不变量违反 / 平台不支持 / 权限缺失 / ctx 取消），
// 而不是"这条隧道此刻出不去"。
//
// 为什么要这个判据：探测错误有两个来源 —— 观测结果（进 Result）与不变量违反（进 error）。
// 上层若把后者也当"隧道不通"，一次环境问题（没有 CAP_NET_RAW、mark 没设上）就会把
// 整张策略表判成全网故障并阻断流量。这里把两类**在类型层面**分开。
//
// 权限类的 EPERM/EACCES 必须在此列（Commit 0 的前置小修）：SO_BINDTODEVICE 与
// SO_MARK 都需要 CAP_NET_ADMIN/CAP_NET_RAW，权限不足时 setsockopt 返回的正是这两个
// errno。它们若被折算成"隧道不通"，就是"每轮探测都失败 → 全 down → on_all_down=block
// → 整机断网"，而真正的原因（能力集没给）在日志里根本看不出来。
// 依赖 netctl 在包装时保留 %w：errno 链一旦断掉（%v），这里的 errors.Is 就永远为假。
func IsFatal(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrProbeMarkUnset) ||
		errors.Is(err, ErrUnsupportedPlatform) ||
		errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.EACCES) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded)
}

// icmpSocket 是 ICMP 探测需要的 socket 能力。
//
// 抽成接口的理由（硬约束 1 + C1/C2 的可测性）：单测要能在**没有 CAP_NET_RAW**的机器上
// 断言"真的设置了 SO_BINDTODEVICE/SO_MARK"、"源地址不符的包不算成功"、"seq 不符不算成功"。
// 真实实现见 icmp_linux.go（*net.IPConn + syscall.RawConn）。
type icmpSocket interface {
	// Apply 设置绑定接口 + mark，并读回校验（失败即不变量违反，必须上报）。
	Apply(opt netctl.SocketOptions) error
	Send(pkt []byte, dst netip.Addr) error
	// Recv 返回收到的字节数与**源地址**（源地址必须等于目标地址，否则是别的隧道的回包）。
	Recv(buf []byte) (int, netip.Addr, error)
	SetDeadline(t time.Time) error
	Close() error
}

// icmpProber 用 raw socket 发 ICMP echo（全局裁定 R2：探测在进程内做）。
//
// 为什么不用 `golang.org/x/net/icmp`：那条路拿不到底层 fd，**无法设置 SO_BINDTODEVICE
// 与 SO_MARK**，于是"探测"退化成"本机有没有网"，故障切换永远不会触发。
type icmpProber struct {
	open  func() (icmpSocket, error)
	clock func() time.Time
}

// NewICMP 返回 ICMP 探测器。
func NewICMP() Prober { return icmpProber{open: openICMPSocket, clock: time.Now} }

var _ Prober = icmpProber{}

// newICMPProber 是包内构造（单测用它注入假 socket/假时钟）。
func newICMPProber(open func() (icmpSocket, error), clock func() time.Time) Prober {
	if clock == nil {
		clock = time.Now
	}
	return icmpProber{open: open, clock: clock}
}

const (
	// icmpPayload 让回包可辨认（同一台机上可能有别的 ping 在跑）。
	icmpPayload = "fnosvpn-probe"
	// icmpBufSize 是单次读的缓冲大小（1500 ≥ 常见 MTU，够装一条 echo reply）。
	icmpBufSize = 1500
	// icmpMinTimeout 是 ctx 没带 deadline 时的兜底：单次探测最多等 1s。
	icmpMinTimeout = time.Second
)

// seqCounter 给出**每次探测唯一**的 sequence（计数器 + 随机初值）。
//
// 为什么不能恒为 1：两条隧道并行探测时，若内核没按绑定设备过滤入站，另一条隧道的
// reply 会满足本探测（id 也可能撞上）⇒ 假绿。随机初值让"猜中一个正在被使用的 seq"
// 变得不现实。
var seqCounter atomic.Uint32

// idCounter 给 identifier 用随机 16 位（不用 pid：并发/多实例会撞）。
var idCounter atomic.Uint32

func init() {
	// 随机初值来自 crypto/rand（不可用时不致命：退化成时间派生的起点）。
	seed := make([]byte, 4)
	base := uint32(time.Now().UnixNano())
	if _, err := crand.Read(seed); err == nil {
		base = binary.BigEndian.Uint32(seed)
	}
	seqCounter.Store(base)
	idCounter.Store(base ^ 0x9e3779b9)
}

// nextSeq 返回本次探测唯一的 sequence。
func nextSeq() uint16 { return uint16(seqCounter.Add(1)) }

// nextID 返回本次探测的 identifier（16 位，跨调用不重复的概率足够高）。
func nextID() uint16 { return uint16(idCounter.Add(0x9e37)) }

// Probe 发一条 echo request 并等匹配的回包。
//
// 失败分类（都进 Result.Err，不返回 Go error）：
//   - 建 socket 失败 → `ICMP_SOCKET:`（多为权限/平台问题）；
//   - 发送失败 → `ICMP_SEND:`；
//   - 超时 → `timeout after <dur>`；
//   - ctx 取消 → `canceled`。
//
// Go error 只用于**不变量违反**（mark 没设上、ctx 已取消之外的程序错误）——
// 那种情况绝不能读成"隧道不通"。
func (p icmpProber) Probe(ctx context.Context, t Target, b Bind) (Result, error) {
	if !t.Addr.IsValid() || !t.Addr.Is4() {
		return Result{Err: "target must be IPv4"}, nil
	}
	if b.Mark == 0 {
		// 没有 mark 的探测测的是 main 表，不是这条隧道 —— 宁可不测。
		return Result{}, fmt.Errorf("%w: no mark for %s", ErrProbeMarkUnset, b.Device)
	}
	if b.Device != "" {
		if err := netctl.ValidateBindDevice(b.Device); err != nil {
			return Result{Err: err.Error()}, nil
		}
	}

	sock, err := p.open()
	if err != nil {
		// 没 CAP_NET_RAW（或平台不支持）→ 环境/权限问题，不是"隧道不通"。
		return Result{Err: "ICMP_SOCKET: " + err.Error()}, nil
	}
	defer func() { _ = sock.Close() }()

	if err := sock.Apply(netctl.SocketOptions{BindToDevice: b.Device, Mark: b.Mark}); err != nil {
		// 绑定/打标没设上 ⇒ 测的不是这条隧道。绝不静默继续（C1）。
		return Result{}, err
	}

	deadline := p.clock().Add(icmpMinTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := sock.SetDeadline(deadline); err != nil {
		return Result{Err: "ICMP_DEADLINE: " + err.Error()}, nil
	}

	id, seq := nextID(), nextSeq()
	start := p.clock()
	if err := sock.Send(BuildEcho(id, seq, []byte(icmpPayload)), t.Addr); err != nil {
		return Result{Err: "ICMP_SEND: " + err.Error()}, nil
	}

	buf := make([]byte, icmpBufSize)
	for {
		if err := ctx.Err(); err != nil {
			return Result{Err: "canceled"}, nil
		}
		n, src, err := sock.Recv(buf)
		if err != nil {
			if isTimeout(err) {
				return Result{Err: fmt.Sprintf("timeout after %s", p.clock().Sub(start).Round(time.Millisecond))}, nil
			}
			if ctx.Err() != nil {
				return Result{Err: "canceled"}, nil
			}
			return Result{Err: "ICMP_RECV: " + err.Error()}, nil
		}
		// 源地址必须等于目标地址：同一台机上可能有别的 ping，绑定的入站过滤也不保证
		// 内核一定按设备分发（≥2 隧道并行探测时，别的隧道的回包会满足 id/seq 之外的
		// 一切判据）。丢掉继续等，直到超时。
		if !src.IsValid() || src != t.Addr {
			continue
		}
		if ParseEchoReply(buf[:n], id, seq) {
			return Result{OK: true, RTT: p.clock().Sub(start)}, nil
		}
	}
}

// isTimeout 判定读错误是否"到点了"（net.Error 的超时，或 deadline exceeded）。
func isTimeout(err error) bool {
	var nerr interface{ Timeout() bool }
	if errors.As(err, &nerr) && nerr.Timeout() {
		return true
	}
	return errors.Is(err, context.DeadlineExceeded)
}
