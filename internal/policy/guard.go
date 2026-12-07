package policy

import (
	"net/netip"
	"strconv"

	"github.com/fnosvpn/fnosvpn/internal/domain"
)

// Guard 描述「管理面」在路由维度上的身份：一组目的地前缀 + 管理端口。
//
// 两层保护，缺一不可：
//  1. 编译期拒绝**显式**命中（本文件）——用户明确写了「到 192.168.10.133 走 VPN」时
//     不能默默纠正，必须报错；
//  2. 运行期兜底（compile.go 的 guard 规则 + render_ip.go 的高优先级 ip rule）——
//     「全部出网」这类合法策略必然覆盖管理面，靠规则豁免而不是拒绝。
//
// 只做 1 会让「双线冗余」主用例不可用；只做 2 则丢掉不变量 4 的编译期保证。
type Guard struct {
	Prefixes   []netip.Prefix // 管理面目的地（含 127.0.0.0/8）
	Port       uint16
	LocalCIDRs []netip.Prefix // NAS 所在 LAN（站点到站点冲突源）
}

// NewGuard 构造守卫。127.0.0.0/8 恒定在内：管理面默认监听 127.0.0.1:8099，
// 本机自连是 boot_guard 的检查项之一，回环必须永远受保护。
func NewGuard(mgmtAddrs []netip.Prefix, port uint16, localCIDRs []netip.Prefix) Guard {
	all := append([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, mgmtAddrs...)
	if port == 0 {
		port = 8099
	}
	return Guard{Prefixes: MergePrefixes(all), Port: port, LocalCIDRs: MergePrefixes(localCIDRs)}
}

// CheckClassifier 判定一条分类条件是否会命中管理面。
//
// 判据刻意不对称（漏报=把用户锁在门外；误报=一条可读的错误信息）：
//   - 目标前缀与管理面前缀相交且**不是 0.0.0.0/0** → error；
//   - 端口覆盖管理端口，且（fallback 或没有任何目标限制）→ error（"所有目标的管理端口"）；
//   - 仅被 0.0.0.0/0 / fallback / 无任何条件覆盖 → warning（由运行期兜底保护）。
//
// 判据是纯函数：不读全局、不读时钟、不查库 —— 同样的 Guard + Classifier 永远给同一组 issue。
func (g Guard) CheckClassifier(c Classifier) []domain.Issue {
	var iss []domain.Issue
	for _, dst := range c.DstCIDRs {
		if isUniversal(dst) {
			continue
		}
		for _, gp := range g.Prefixes {
			if Overlaps(dst, gp) {
				iss = append(iss, managementConflict("match.dst_cidrs",
					"策略目标网段 "+dst.String()+" 覆盖了管理面 "+gp.String()+"，会把管理流量送进隧道",
					"把目标收窄到不包含管理地址，或去掉目标改用兜底策略（兜底由守卫规则保护）"))
				break
			}
		}
	}
	if portsCover(c.Ports, g.Port) && (c.Fallback || len(c.DstCIDRs) == 0) {
		iss = append(iss, managementConflict("match.ports",
			"策略命中端口 "+strconv.Itoa(int(g.Port))+" 且不限制目标，会连管理端口一起打标",
			"给策略加上目标网段，或去掉该端口段"))
	}
	if c.Fallback || anyUniversal(c.DstCIDRs) || c.isUnconditioned() {
		iss = append(iss, domain.Issue{Field: "match", Code: "POLICY_MANAGEMENT_COVERED",
			Severity: domain.SeverityWarning,
			Message:  "该策略覆盖了管理流量；已由 guard 规则与高优先级 ip rule 豁免（管理面不受影响）"})
	}
	return iss
}

func managementConflict(field, msg, hint string) domain.Issue {
	return domain.Issue{Field: field, Code: "POLICY_MANAGEMENT_CONFLICT", Severity: domain.SeverityError, Message: msg, Hint: hint}
}

// isUnconditioned 报告"一个条件维度都没写"的分类器。它在规则集里等价于无条件的
// match-all（不是 fallback 也不带目标），因此同样属于**隐式**全量覆盖：
// 显式拒绝会误伤合法写法，但必须告警，否则用户以为策略只影响某个子集。
func (c Classifier) isUnconditioned() bool {
	return !c.Fallback && len(c.SrcCIDRs)+len(c.DstCIDRs)+len(c.Ports)+len(c.Cgroups) == 0
}

func isUniversal(p netip.Prefix) bool {
	return p.IsValid() && p.Bits() == 0 && p.Addr().IsUnspecified()
}

func anyUniversal(ps []netip.Prefix) bool {
	for _, p := range ps {
		if isUniversal(p) {
			return true
		}
	}
	return false
}

func portsCover(ports []PortRange, port uint16) bool {
	for _, p := range ports {
		if p.From <= port && port <= p.To {
			return true
		}
	}
	return false
}
