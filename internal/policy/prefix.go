package policy

import (
	"net/netip"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

// MergePrefixes 归并成 nft interval set 接受的形态：去包含、并相邻兄弟、排序
// （IPv4 优先 → 地址 → 位数）。用户同时填 10.0.0.0/8 与 10.1.0.0/16 是正常行为，
// 不能让它在 apply 期变成 "interval conflicts"。确定性 ⇒ 可进黄金文件。
//
// 实现只有一份，在 domain.MergeCIDRs：driver/wireguard 生成主表路由也要归并远端网段，
// 而本包 import 了 driver/wireguard（IfaceFor），反向 import 会成环。两个包各写一份
// 算法必然漂移（"能不能把 .0/24 与 .128/25 并成 /24"差一个判据就是路由条数不同）。
func MergePrefixes(in []netip.Prefix) []netip.Prefix { return domain.MergeCIDRs(in) }

// PrefixStrings 输出归并后的字符串列表（nft 元素与 API 响应共用）。
func PrefixStrings(in []netip.Prefix) []string {
	merged := MergePrefixes(in)
	out := make([]string, 0, len(merged))
	for _, p := range merged {
		out = append(out, p.String())
	}
	return out
}

// Overlaps 报告两前缀是否相交（互为包含即相交）。实现同 domain.PrefixesOverlap。
func Overlaps(a, b netip.Prefix) bool { return domain.PrefixesOverlap(a, b) }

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
