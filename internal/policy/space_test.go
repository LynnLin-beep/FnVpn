package policy

import "testing"

func TestTunnelSpaceArithmetic(t *testing.T) {
	for _, c := range []struct {
		idx   int
		mark  uint32
		table int
		prio  int
		sel   string
	}{
		{1, 0x5601, 1001, 10001, "0x5601/0xff00"},
		{2, 0x5602, 1002, 10002, "0x5602/0xff00"},
		{254, 0x56fe, 1254, 10254, "0x56fe/0xff00"},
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
