// 本文件是健康探测的纯函数部分：报文构造、校验和、回包判定。
//
// 为什么 ICMP 自己构造报文（全局裁定 R2 + 依赖约束）：`golang.org/x/net/icmp` 拿不到底层
// fd，**无法设置 SO_BINDTODEVICE** —— 而"绑定到隧道接口"正是这个探测存在的理由，
// 否则测到的是"本机有没有网"。用标准库 `net.ListenPacket("ip4:icmp", …)` 拿到
// `*net.IPConn` → `SyscallConn().Control(…)` 就能在进程内钉住接口。
//
// 探测（I/O）与报文（纯数据）分开：报文部分可以逐字节断言（校验和必须有已知向量），
// 不需要 NET_RAW 权限，也不需要真的发包。
package probe

import (
	"context"
	"encoding/binary"
	"net/netip"
	"time"
)

// Target 是一次探测的目标。Port 只对 tcp 有效（icmp 忽略它）。
type Target struct {
	Addr netip.Addr
	Port uint16
}

// Bind 把"探测哪条隧道"带进探测实现：Device 是出口接口（内核强制绑定），
// Source 是本隧道用来出网的源地址（TCP 拨号用它，否则回包路由不对）。
type Bind struct {
	Device string
	Source netip.Addr
}

// Result 是一次探测的结果。
//
// Err 是给人看的原因（超时/拒绝/权限缺失），它与 Go error 刻意分开：
// "这条隧道此刻出不去"是一个**观测结果**，不是调用失败。调用失败（ctx 取消、
// 编程错误）才走 error 返回位 —— 混用会让"隧道断了"和"我们写错了"在日志里长得一样。
type Result struct {
	OK  bool
	RTT time.Duration
	Err string
}

// Prober 是探测器的抽象（硬约束：Engine 只依赖接口，单测用假实现，绝不真发包）。
type Prober interface {
	Probe(ctx context.Context, t Target, b Bind) (Result, error)
}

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
// 同时接受裸 ICMP 与带 IPv4 头两种形态：`ip4:icmp` 的 raw socket 在 Linux 上读回来
// 是裸 ICMP，但不同路径（含 SOCK_DGRAM 的 ICMP socket）可能带 IP 头 —— 判据里统一剥掉。
//
// **只接受 type=0（echo reply）**：echo request 的 type 是 8，把它也认成 reply 会让
// "我们自己发出去的包"或"别人发给我们的 request"被当成成功证据（假绿）。这不是洁癖：
// 一个恒真的健康探测等于没有故障切换。
func ParseEchoReply(b []byte, id, seq uint16) bool {
	// 剥掉 IPv4 头：IHL 以 4 字节为单位（版本号必须是 4）。
	if len(b) >= 20 && b[0]>>4 == 4 {
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || ihl > len(b) {
			return false
		}
		b = b[ihl:]
	}
	if len(b) < 8 || b[0] != icmpEchoReply {
		return false
	}
	return binary.BigEndian.Uint16(b[4:]) == id && binary.BigEndian.Uint16(b[6:]) == seq
}

// NewICMP 返回 ICMP 探测器（实现见 icmp_linux.go / icmp_unsupported.go）。
//
// 在**进程内**建 raw socket（全局裁定 R2）：需要 CAP_NET_RAW（服务以 root 运行时具备）。
// 权限不足时 Probe 返回 Result{Err: "…"} —— 那是可上报的观测结果，不是 Go error。
func NewICMP() Prober { return newICMPProber() }
