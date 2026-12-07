package domain

import "fmt"

// 标识空间是 spec §8.1 的硬约定（mark / 路由表 / ip rule 优先级 / nft 表），
// 本文件是它在**整个仓库**的唯一来源。
//
// 为什么放在 domain：domain 不 import 任何内部包（只有标准库与 netip），
// 因此 store、policy、api 都可以安全引用它而不会形成循环。任何地方再写一遍
// 0x5600 / 1000 / 10000 都是缺陷 —— 数值一旦漂移，ip rule 与 nft 规则就会互相踩。
const (
	// MarkBase 是我方 mark 的高字节；mark = MarkBase | idx，idx 落在低字节。
	MarkBase uint16 = 0x5600
	// MarkMask 只比高字节，因此 0x5600/0xff00 能一网打尽全部 idx（1..254）。
	MarkMask uint16 = 0xff00

	// MinIdx/MaxIdx 是隧道编号（= 接口序号 = 路由表后缀）的闭区间。
	// 0 表示"未分配"，255 越界（`fnv-wg255` 也超出 IFNAMSIZ）。
	MinIdx = 1
	MaxIdx = 254

	// TableBase 是自有路由表基数：table = 1000+idx → 1001..1254，
	// 从而避开系统默认 255(local)/254(main)/253(default)。
	TableBase = 1000
	// RulePriorityBase 是 ip rule 优先级基数：priority = 10000+idx → 10001..10254。
	// 管理面守卫规则用 9900+i，必须严格小于 10001（ip rule 升序求值）。
	RulePriorityBase = 10000

	// NFTTable 是本项目唯一的 nft 表；只碰它，绝不 flush 他人表。
	NFTTable = "inet fnosvpn"
)

// MarkFor 返回 idx 对应的 fwmark（0x5600|idx）。idx 越界即 panic —— 调用方必须
// 先用 ValidateIdx 语义校验；越界值若被静默钳制，会生成指向别人隧道的规则。
func MarkFor(idx int) uint32 {
	mustValidIdx(idx)
	return uint32(MarkBase) | uint32(idx)
}

// TableFor 返回 idx 对应的自有路由表号（1000+idx）。
func TableFor(idx int) int {
	mustValidIdx(idx)
	return TableBase + idx
}

// RulePriorityFor 返回 idx 对应的 ip rule 优先级（10000+idx）。
func RulePriorityFor(idx int) int {
	mustValidIdx(idx)
	return RulePriorityBase + idx
}

// mustValidIdx 是越界判据的单点实现：panic 而不是返回零值，
// 因为零值 mark/table 会静默落进系统空间（0 = 无 mark，0 = 未指定表）。
func mustValidIdx(idx int) {
	if idx < MinIdx || idx > MaxIdx {
		panic(fmt.Sprintf("domain: tunnel idx %d out of range %d..%d", idx, MinIdx, MaxIdx))
	}
}
