package policy

import (
	"errors"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/driver/wireguard"
)

func TestTunnelSpaceArithmetic(t *testing.T) {
	for _, c := range []struct {
		idx   int
		mark  uint32
		table int
		prio  int
		sel   string
	}{
		{1, 0x5601, 1001, 10001, "0x5601/0xffff"},
		{2, 0x5602, 1002, 10002, "0x5602/0xffff"},
		{254, 0x56fe, 1254, 10254, "0x56fe/0xffff"},
	} {
		if TunnelMark(c.idx) != c.mark || TunnelTable(c.idx) != c.table || TunnelPrio(c.idx) != c.prio ||
			MarkSelector(TunnelMark(c.idx)) != c.sel {
			t.Fatalf("idx=%d mark=%#x table=%d prio=%d sel=%q", c.idx, TunnelMark(c.idx),
				TunnelTable(c.idx), TunnelPrio(c.idx), MarkSelector(TunnelMark(c.idx)))
		}
	}
}

// 掩码只覆盖高字节，idx 落低字节：0x5600/0xff00 才能一网打尽我方 mark。
func TestMarkMaskCoversAllIdxs(t *testing.T) {
	for idx := 1; idx <= 254; idx++ {
		if m := TunnelMark(idx); !MarkMatches(m) || m&MarkMask != MarkBase {
			t.Fatalf("idx=%d mark=%#x", idx, m)
		}
	}
	for _, m := range []uint32{0, 1, 0x1234, 0x5700, 0xff00} {
		if MarkMatches(m) {
			t.Fatalf("mark %#x must not match", m)
		}
	}
}

// 守卫优先级必须严格小于最小 mark 规则优先级，且不撞内核保留值。
func TestGuardPriority(t *testing.T) {
	if GuardPrio(0) >= TunnelPrio(1) {
		t.Fatalf("%d >= %d", GuardPrio(0), TunnelPrio(1))
	}
	for i := 0; i < 16; i++ {
		switch GuardPrio(i) {
		case 0, 32766, 32767:
			t.Fatalf("collides: %d", GuardPrio(i))
		}
	}
}

func TestValidateIdxRange(t *testing.T) {
	for _, bad := range []int{-1, 0, 255} {
		if ValidateIdx(bad) == nil {
			t.Fatalf("idx %d accepted", bad)
		}
	}
	for _, ok := range []int{1, 127, 254} {
		if err := ValidateIdx(ok); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTablesAvoidSystemTables(t *testing.T) {
	for idx := 1; idx <= 254; idx++ {
		switch TunnelTable(idx) {
		case 255, 254, 253:
			t.Fatalf("idx=%d hits system table", idx)
		}
	}
}

// MarkString 的固定四位是渲染黄金文件的依赖点（"%04x"）：值必须补齐到 4 位，
// 而不是 0x5601 之外的变体（0x5601/0x560f/0x56fe 三档覆盖个位/字母/双字母）。
func TestMarkStringFormat(t *testing.T) {
	for _, c := range []struct {
		idx  int
		want string
	}{
		{1, "0x5601"},
		{15, "0x560f"}, // 低字节是字母，必须小写且补位到 2 位
		{254, "0x56fe"},
	} {
		if got := MarkString(TunnelMark(c.idx)); got != c.want {
			t.Fatalf("idx=%d MarkString = %q, want %q", c.idx, got, c.want)
		}
	}
	// 同一 mark 的 selector 形态必须是**全掩码**：0xff00 会让 prio 10001 匹配所有
	// 0x56xx（内核 (mark ^ value) & mask == 0），首中即停 → 全走 table 1001。
	if got := MarkSelector(TunnelMark(1)); got != "0x5601/0xffff" {
		t.Fatalf("selector = %q", got)
	}
	// 回归：selector 不得再出现 0xff00 作为 fwmark 掩码。
	for _, idx := range []int{1, 2, 254} {
		if sel := MarkSelector(TunnelMark(idx)); strings.Contains(sel, "0xff00") {
			t.Fatalf("idx=%d selector 用了过宽的掩码: %q", idx, sel)
		}
	}
}

// 越界行为：policy 层给 error（供 API 转 400）；domain 层给 panic（兜底内部误用）。
// 两者都不能静默产出形似合法的 mark —— 0x5600/0x56ff 之外的静默钳制会让规则指向别人。
func TestValidateIdxRejectsOutOfRangeAndDomainPanics(t *testing.T) {
	for _, bad := range []int{0, 255, -1, 1 << 20} {
		err := ValidateIdx(bad)
		if err == nil {
			t.Fatalf("idx=%d accepted", bad)
		}
		if !errors.Is(err, ErrIdxRange) {
			t.Fatalf("idx=%d: err %v is not ErrIdxRange", bad, err)
		}
	}
	for _, bad := range []int{0, 255} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("domain.MarkFor(%d) must panic", bad)
				}
			}()
			_ = TunnelMark(bad)
		}()
	}
	// 边界值本身合法。
	for _, ok := range []int{MinIdx, 128, MaxIdx} {
		if err := ValidateIdx(ok); err != nil {
			t.Fatalf("idx=%d rejected: %v", ok, err)
		}
	}
}

// 标识空间只有一个来源（评审 F3）：policy 的常量与函数必须与 domain 逐值一致，
// 且 domain.MarkFor 的算术就是 spec §8.1 的 mark = 0x5600|idx。
func TestIdentitySpaceSingleSource(t *testing.T) {
	if domain.MarkFor(1) != 0x5601 {
		t.Fatalf("domain.MarkFor(1) = %#x, want 0x5601", domain.MarkFor(1))
	}
	if MarkBase != uint32(domain.MarkBase) {
		t.Fatalf("policy.MarkBase=%#x != domain.MarkBase=%#x", MarkBase, domain.MarkBase)
	}
	if MarkMask != uint32(domain.MarkMask) {
		t.Fatalf("policy.MarkMask=%#x != domain.MarkMask=%#x", MarkMask, domain.MarkMask)
	}
	if TableBase != domain.TableBase {
		t.Fatalf("policy.TableBase=%d != domain.TableBase=%d", TableBase, domain.TableBase)
	}
	if RuleBase != domain.RulePriorityBase {
		t.Fatalf("policy.RuleBase=%d != domain.RulePriorityBase=%d", RuleBase, domain.RulePriorityBase)
	}
	if MinIdx != domain.MinIdx || MaxIdx != domain.MaxIdx {
		t.Fatalf("policy idx range %d..%d != domain %d..%d", MinIdx, MaxIdx, domain.MinIdx, domain.MaxIdx)
	}
	if domain.NFTTable != "inet fnosvpn" {
		t.Fatalf("domain.NFTTable = %q", domain.NFTTable)
	}
	// 三个派生式（mark/table/rule 优先级）在两个包里必须逐 idx 相同，
	// 否则规则编译（policy）与落库（store）会各算一套。
	for idx := MinIdx; idx <= MaxIdx; idx++ {
		if TunnelMark(idx) != domain.MarkFor(idx) ||
			TunnelTable(idx) != domain.TableFor(idx) ||
			TunnelPrio(idx) != domain.RulePriorityFor(idx) {
			t.Fatalf("idx=%d: policy(%#x,%d,%d) != domain(%#x,%d,%d)", idx,
				TunnelMark(idx), TunnelTable(idx), TunnelPrio(idx),
				domain.MarkFor(idx), domain.TableFor(idx), domain.RulePriorityFor(idx))
		}
	}
}

// 接口名的一致性：policy.IfaceFor 不重写格式，与 driver/wireguard.IfaceName 完全一致，
// 且符合 spec §8.1 的 fnv-wg<idx> 与 IFNAMSIZ(15) 上限。
func TestIfaceNameConsistency(t *testing.T) {
	for _, c := range []struct {
		idx  int
		want string
	}{
		{1, "fnv-wg1"},
		{15, "fnv-wg15"},
		{254, "fnv-wg254"},
	} {
		got := IfaceFor(c.idx)
		if got != wireguard.IfaceName(c.idx) {
			t.Fatalf("policy.IfaceFor(%d)=%q != wireguard.IfaceName=%q", c.idx, got, wireguard.IfaceName(c.idx))
		}
		if got != c.want {
			t.Fatalf("idx=%d iface=%q, want %q", c.idx, got, c.want)
		}
		if len(got) > 15 {
			t.Fatalf("idx=%d iface=%q 超过 IFNAMSIZ 15", c.idx, got)
		}
	}
}
