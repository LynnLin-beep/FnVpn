package policy

import (
	"net/netip"
	"sort"
)

// MergePrefixes 归并成 nft interval set 接受的形态：去包含、并相邻兄弟、排序
// （IPv4 优先 → 地址 → 位数）。用户同时填 10.0.0.0/8 与 10.1.0.0/16 是正常行为，
// 不能让它在 apply 期变成 "interval conflicts"。确定性 ⇒ 可进黄金文件。
func MergePrefixes(in []netip.Prefix) []netip.Prefix {
	ps := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if p.IsValid() {
			ps = append(ps, p.Masked()) // 10.1.2.3/8 → 10.0.0.0/8
		}
	}
	sortPrefixes(ps)
	ps = dropContained(ps)
	// 反复合并直到稳定：一次合并会造出新的兄弟对（/24 ×4 → /23 ×2 → /22）。
	for changed := true; changed; {
		changed = false
		for i := 0; i < len(ps) && !changed; i++ {
			for j := i + 1; j < len(ps); j++ {
				parent, ok := mergeSiblings(ps[i], ps[j])
				if !ok {
					continue
				}
				ps[i] = parent
				ps = append(ps[:j], ps[j+1:]...)
				sortPrefixes(ps)
				ps = dropContained(ps)
				changed = true
				break
			}
		}
	}
	if ps == nil {
		return []netip.Prefix{} // 永不返回 nil：JSON 必须是 [] 而非 null
	}
	return ps
}

func sortPrefixes(ps []netip.Prefix) {
	sort.Slice(ps, func(i, j int) bool {
		ai, aj := ps[i].Addr(), ps[j].Addr()
		if ai.Is4() != aj.Is4() {
			return ai.Is4()
		}
		if c := ai.Compare(aj); c != 0 {
			return c < 0
		}
		return ps[i].Bits() < ps[j].Bits()
	})
}

// dropContained 丢掉被集合中任一其它前缀完全包含的前缀（输入已排序）。
func dropContained(ps []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		covered := false
		for _, q := range out {
			if q.Addr().Is4() == p.Addr().Is4() && q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, p)
		}
	}
	return out
}

// mergeSiblings：同位数 + 同一父 = 兄弟，返回父前缀。
func mergeSiblings(a, b netip.Prefix) (netip.Prefix, bool) {
	if a.Bits() == 0 || a.Bits() != b.Bits() || a.Addr().Is4() != b.Addr().Is4() {
		return netip.Prefix{}, false
	}
	parent, err := a.Addr().Prefix(a.Bits() - 1)
	if err != nil {
		return netip.Prefix{}, false
	}
	if parent.Contains(b.Addr()) {
		return parent, true
	}
	return netip.Prefix{}, false
}

// PrefixStrings 输出归并后的字符串列表（nft 元素与 API 响应共用）。
func PrefixStrings(in []netip.Prefix) []string {
	merged := MergePrefixes(in)
	out := make([]string, 0, len(merged))
	for _, p := range merged {
		out = append(out, p.String())
	}
	return out
}

// Overlaps 报告两前缀是否相交（互为包含即相交）。
func Overlaps(a, b netip.Prefix) bool {
	if !a.IsValid() || !b.IsValid() || a.Addr().Is4() != b.Addr().Is4() {
		return false
	}
	return a.Contains(b.Addr()) || b.Contains(a.Addr())
}

// CIDRConflicts 找两组前缀里的第一处冲突（站点到站点双向网段检查用）。
func CIDRConflicts(a, b []netip.Prefix) (netip.Prefix, netip.Prefix, bool) {
	for _, x := range a {
		for _, y := range b {
			if Overlaps(x, y) {
				return x, y, true
			}
		}
	}
	return netip.Prefix{}, netip.Prefix{}, false
}
