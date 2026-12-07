// Package policy 是策略路由引擎的纯计算层：标识空间、分类器、规则集编译、渲染、
// 健康与切换决策。本包不做任何 I/O —— 副作用全部由 internal/netctl 经 exec.Executor 落地。
package policy

import "fmt"

// 标识空间是 spec §8.1 的硬约定，本文件是它在仓库里的唯一来源。
// 任何地方再写一遍 0x5600 / 1000 / 10000 都是缺陷（漂移后规则互相踩）。
const (
	MarkBase  uint32 = 0x5600 // 我方 mark 高字节
	MarkMask  uint32 = 0xff00 // 只比高字节
	TableBase int    = 1000   // 自有路由表 1001..1254
	RuleBase  int    = 10000  // ip rule 优先级 10001..
	// GuardPrioBase：管理面守卫规则起点。必须 < RuleBase+1（ip rule 升序求值），
	// 且避开内核保留优先级 0（local）/32766（main）/32767（default）。
	GuardPrioBase = 9900
	MinIdx        = 1
	MaxIdx        = 254
)

var ErrIdxRange = fmt.Errorf("policy: idx must be in %d..%d", MinIdx, MaxIdx)

func TunnelMark(idx int) uint32 { return MarkBase | uint32(idx) }
func TunnelTable(idx int) int   { return TableBase + idx }
func TunnelPrio(idx int) int    { return RuleBase + idx }
func GuardPrio(i int) int       { return GuardPrioBase + i }

// MarkString 输出 nft 与 ip 都吃的十六进制形态（固定 4 位，便于黄金文件比对）。
func MarkString(m uint32) string { return fmt.Sprintf("0x%04x", m) }

// MarkSelector 输出 `ip rule fwmark` 的选择器形态。
func MarkSelector(m uint32) string { return fmt.Sprintf("0x%04x/0x%04x", m, MarkMask) }

// MarkMatches 判定 mark 是否落在我方空间（清理残留规则时用）。
func MarkMatches(m uint32) bool { return m&MarkMask == MarkBase }

func ValidateIdx(idx int) error {
	if idx < MinIdx || idx > MaxIdx {
		return fmt.Errorf("%w: got %d", ErrIdxRange, idx)
	}
	return nil
}
