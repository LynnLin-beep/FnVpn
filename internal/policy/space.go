// Package policy 是策略路由引擎的纯计算层：标识空间、分类器、规则集编译、渲染、
// 健康与切换决策。本包不做任何 I/O —— 副作用全部由 internal/netctl 经 exec.Executor 落地。
package policy

import (
	"fmt"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/driver/openvpn"
	"github.com/LynnLin-beep/FnVpn/internal/driver/wireguard"
)

// 标识空间的**值**只在 internal/domain/marks.go 有一份（spec §8.1）。
// 这里保留 policy.* 这些名字是为了让 Task 5+ 的规则编译/渲染读起来更贴近本包语境，
// 但它们全部是 domain 常量的别名，不是第二份定义 —— 改值只改 domain 一处。
const (
	MarkBase  = uint32(domain.MarkBase) // 我方 mark 高字节
	MarkMask  = uint32(domain.MarkMask) // 只比高字节
	TableBase = domain.TableBase        // 自有路由表 1001..1254
	RuleBase  = domain.RulePriorityBase // ip rule 优先级 10001..
	// GuardPrioBase：管理面守卫规则起点。必须 < RuleBase+1（ip rule 升序求值），
	// 且避开内核保留优先级 0（local）/32766（main）/32767（default）。
	// 守卫档位是 9900..9915（共 maxGuardPrefixes=16 条），与 10001..10254 不相交，
	// 也远离三个保留值。
	GuardPrioBase = 9900
	MinIdx        = domain.MinIdx
	MaxIdx        = domain.MaxIdx
)

var ErrIdxRange = fmt.Errorf("policy: idx must be in %d..%d", MinIdx, MaxIdx)

// TunnelMark 返回 idx 的 fwmark（0x5600|idx）。idx 必须在 1..254（见 ValidateIdx）：
// 越界会 panic，因为 0x5600（idx=0）形似合法规则号，静默返回会让规则无法归因。
func TunnelMark(idx int) uint32 { return domain.MarkFor(idx) }

// TunnelTable 返回 idx 的自有路由表号（1000+idx）。idx 越界 panic（同上）。
func TunnelTable(idx int) int { return domain.TableFor(idx) }

// TunnelPrio 返回 idx 的 ip rule 优先级（10000+idx）。idx 越界 panic（同上）。
func TunnelPrio(idx int) int { return domain.RulePriorityFor(idx) }

// GuardPrio 返回第 i 条管理面守卫规则的优先级（9900+i，严格小于 10001）。
func GuardPrio(i int) int { return GuardPrioBase + i }

// IfaceFor 返回 idx 对应的接口名（P2 只处理 WireGuard：fnv-wg<idx>，≤15 字符）。
//
// 不在这里重写 "fnv-wg%d"：接口名与 /etc/fnosvpn/profiles/<id>/ 下的配置文件名是
// 同一个字符串，格式只由 driver/wireguard 拥有（本包仅只读引用，避免第二处格式漂移）。
func IfaceFor(idx int) string { return wireguard.IfaceName(idx) }

// IfaceForProtocol 按协议给出隧道接口名。
//
// 为什么需要它：策略路由是**协议无关**的（按 mark/table 分流），但接口名要跟驱动
// 实际创建的设备一致。WireGuard 是 fnv-wg<idx>，OpenVPN 是 fnv-ovpn<idx>；
// IKEv2（strongSwan）的 tun 由 charon 自己管理、名字不可预测，因此返回空串，
// 调用方据此把该实例排除在"我们自己铺路"的集合之外。
func IfaceForProtocol(proto domain.Protocol, idx int) string {
	switch proto {
	case domain.ProtoOpenVPN:
		return openvpn.IfaceName(idx)
	case domain.ProtoIKEv2:
		return ""
	default:
		return wireguard.IfaceName(idx)
	}
}

// MarkString 输出 nft 与 ip 都吃的十六进制形态（固定 4 位，便于黄金文件比对）。
func MarkString(m uint32) string { return fmt.Sprintf("0x%04x", m) }

// MarkSelector 输出 `ip rule fwmark` 的**精确**选择器形态（全掩码 0xffff）。
//
// 为什么不能用 MarkMask（0xff00）：内核的匹配是 `(mark ^ value) & mask == 0`，
// 即 `(mark & mask) == (value & mask)`。用 0xff00 时 0x5601/0xff00 与 0x5602/0xff00
// 都收敛成同一个条件「高字节是 0x56」，而 `ip rule` 按 priority 升序求值、首中即停
// （ip-rule(8)：「if the selector matches … the RPDB lookup is terminated」）——
// 于是 prio 10001 会吃掉所有打标流量、全走 table 1001，后面的隧道永远进不去。
// 全掩码才让每条规则只认自己那一个 mark 值。
//
// MarkMask 仍然有用，但只用于「这个 mark 是不是我方的」这类**区间**判断
// （MarkMatches、差量清理），不能用于单隧道选择。
func MarkSelector(m uint32) string { return fmt.Sprintf("0x%04x/0xffff", m) }

// MarkMatches 判定 mark 是否落在我方空间（清理残留规则时用）。
// 注意 R1 的保留 mark 0x5f00 不在本空间内，不会被这里误判成我方规则。
func MarkMatches(m uint32) bool { return m&MarkMask == MarkBase }

// ValidateIdx 校验隧道编号在 1..254。上层在做任何 mark/table/rule 计算前先调它，
// 这样越界是 error 而不是 panic（domain 层的 panic 只兜底内部误用）。
func ValidateIdx(idx int) error {
	if idx < MinIdx || idx > MaxIdx {
		return fmt.Errorf("%w: got %d", ErrIdxRange, idx)
	}
	return nil
}
