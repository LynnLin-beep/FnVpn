package policy

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

const (
	// MgmtPortDefault 是管理面默认端口（spec §16.3：127.0.0.1:8099）。
	MgmtPortDefault uint16 = 8099
	// MgmtUnitName 是控制面自己所属的 systemd unit。把控制面进程自己的流量路由进
	// 隧道，等于让"改路由"这件事本身失去回程 —— 只能报错，不能纠正。
	MgmtUnitName = "fnosvpn.service"
	// MgmtSliceName 是控制面的顶层 slice 名；systemd 的子 slice 目录名带父前缀
	// （system.slice/fnosvpn.slice → "system-fnosvpn.slice"），判据见 isMgmtCgroup。
	MgmtSliceName = "fnosvpn.slice"
)

// mgmtLoopback 是管理面恒定的回环前缀：默认监听 127.0.0.1:8099。
var mgmtLoopback = netip.MustParsePrefix("127.0.0.0/8")

// MgmtLoopbackPrefix 返回管理面回环前缀（Task 6 渲染 guard 链豁免时要用同一个值）。
func MgmtLoopbackPrefix() netip.Prefix { return mgmtLoopback }

// maxGuardPrefixes 是守卫规则的数量上限：守卫优先级 9900..9915 必须严格小于 10001，
// 否则隧道规则（10001..10254）会和守卫抢同一个优先级 —— 谁先匹配谁定路由，
// 管理面可能因此被带进隧道。越过上限由 Compile 直接拒绝（见 ErrGuardOverflow）。
const maxGuardPrefixes = 16

// guardPrefixes 返回归一后的管理面目标集，**恒含回环**。
//
// nft 的 @fnv_mgmt 与 ip rule 的守卫规则都必须用这一个函数：两处各写一份
// "Guard.Prefixes + 127.0.0.0/8" 的合并逻辑，迟早有一处忘了加回环，
// 而回环自连是 boot_guard 的检查项。
func guardPrefixes(g Guard) []netip.Prefix {
	return MergePrefixes(append(append([]netip.Prefix{}, g.Prefixes...), MgmtLoopbackPrefix()))
}

// GuardExemptPort 返回"管理面豁免"要用的端口（0 → 8099）。
//
// 编译期守卫（本文件）与运行期 guard 链（Task 6）必须用**同一个**端口来源：
// 编译期放行一条全量策略的前提是运行期真的豁免了这个端口。两处各写一个数字，
// 改了一处没改另一处就会锁死管理面 —— 而管理面是故障态下用户唯一的入口。
func GuardExemptPort(port uint16) uint16 {
	if port == 0 {
		return MgmtPortDefault
	}
	return port
}

// Guard 描述「管理面」在路由维度上的身份：一组目的地前缀、管理端口、管理源网段。
//
// 两层保护，缺一不可（这是编译期放行的**契约**）：
//  1. 编译期拒绝**显式**命中（本文件）——用户明确点名管理地址、管理端口、管理源网段
//     或控制面进程时，不能默默纠正，必须报错；
//  2. 运行期兜底（Task 6 的 guard 链**首条**）——「全部出网」这类合法策略必然覆盖
//     管理面，放行的前提是 guard 链首条先豁免管理流量：
//     tcp sport <GuardExemptPort(port)> return
//     tcp dport <GuardExemptPort(port)> return
//     ip daddr 127.0.0.0/8 return
//     另配高优先级 `ip rule to <mgmt> lookup main priority 990x`（< 10001）。
//     端口与回环前缀都由本文件导出（GuardExemptPort / MgmtLoopbackPrefix），Task 6
//     必须调它们，不得另写一份 8099：编译期放行、运行期不豁免 = 锁死管理面。
//
// 只做 1 会让「双线冗余」主用例不可用；只做 2 则丢掉不变量 4 的编译期保证。
type Guard struct {
	Prefixes   []netip.Prefix // 管理目标集：127.0.0.0/8 ∪ 配置的监听地址前缀
	Port       uint16         // 管理端口（GuardExemptPort 的结果）
	LocalCIDRs []netip.Prefix // 管理源网段：管理客户端所在的 LAN（来自配置/Doctor，不硬编码）
}

// NewGuard 构造守卫。127.0.0.0/8 恒定在内：管理面默认监听 127.0.0.1:8099，
// 本机自连是 boot_guard 的检查项之一，回环必须永远受保护。
//
// localCIDRs 是管理客户端所在的 LAN 网段（Doctor/配置给出）。**不在这里猜**
// 192.168.0.0/16 之类的 RFC1918：猜错会让源维度静默失效，或者误伤合法策略。
// 传 nil 表示"未配置"——目标/端口/进程三维仍然生效，源维度**不参与判定**，
// 但 CheckClassifier 会为"按源分类却没配网段"的策略补一条
// POLICY_SRC_GUARD_UNAVAILABLE 告警（静默放行等于谎报"已检查"）。
func NewGuard(mgmtAddrs []netip.Prefix, port uint16, localCIDRs []netip.Prefix) Guard {
	all := append([]netip.Prefix{mgmtLoopback}, mgmtAddrs...)
	return Guard{Prefixes: MergePrefixes(all), Port: GuardExemptPort(port), LocalCIDRs: MergePrefixes(localCIDRs)}
}

// CheckClassifier 判定一条分类条件是否会命中管理面（纯函数：不读全局、不读时钟、不查库）。
//
// 三维 + 端口，判据刻意不对称（漏报=把用户锁在门外；误报=一条可读的错误信息）：
//
//	① 目标维度：归一后的目标前缀与管理目标集相交，且端口约束会打到管理端口 → error；
//	② 源维度：归一后的源前缀与管理源网段相交，且端口约束会打到管理端口 → error
//	   （管理客户端的回程包会被带进隧道）；
//	③ 进程维度：cgroup 路径指向控制面自己 → error；
//	④ 端口维度：命中管理端口且没有目标限制（空/兜底/全 IPv4）→ error；
//	⑤ 以上都不命中，但该策略是全量兜底 → 仅 warning POLICY_CATCH_ALL
//	   （由运行期 guard 链豁免，见 Guard 的契约说明）；
//	⑥ 策略按源网段分类、但 Guard 没拿到本机 LAN 网段 → 仅 warning
//	   POLICY_SRC_GUARD_UNAVAILABLE（源维度无从判定，不等于"没有风险"）。
//
// "是否显式"只由**归一后的语义**决定，不由用户写法决定：判定前先 MergePrefixes，
// 所以 [0.0.0.0/1,128.0.0.0/1] 与 0.0.0.0/0 得到完全相同的结论。
func (g Guard) CheckClassifier(c Classifier) []domain.Issue {
	var iss []domain.Issue
	dst := MergePrefixes(c.DstCIDRs)
	src := MergePrefixes(c.SrcCIDRs)

	// 全量只认归一后的 0.0.0.0/0：半个 /1 写法在归并后就是 /0，两者同判。
	allDst := coversAllIPv4(dst)
	// 端口约束为空 = 不限端口 = 会打到管理端口（含在内）。
	reachesMgmt := len(c.Ports) == 0 || portsCover(c.Ports, g.Port)

	// ① 目标维度。
	if !allDst {
		for _, d := range dst {
			hit := false
			for _, gp := range g.Prefixes {
				if Overlaps(d, gp) {
					hit = true
					break
				}
			}
			if !hit || !reachesMgmt {
				continue
			}
			iss = append(iss, managementConflict("match.dst_cidrs",
				"策略目标网段 "+d.String()+" 覆盖了管理面，会把管理流量送进隧道",
				"把目标收窄到不包含管理地址，或去掉目标改用兜底策略（兜底由 guard 规则保护）"))
			break
		}
	}

	// 源维度是否「根本无从判定」：策略按源分类，但没配本机 LAN 网段。
	// 这不是"没有风险"，而是"无法评估风险"——必须说出来，否则用户看到的是一片绿。
	srcUndecided := len(g.LocalCIDRs) == 0 && len(src) > 0

	// ② 源维度：管理客户端的流量被当成隧道的源，回程也会跟着进隧道 → 自锁。
	for _, s := range src {
		hit := false
		for _, lp := range g.LocalCIDRs {
			if Overlaps(s, lp) {
				hit = true
				break
			}
		}
		if !hit || !reachesMgmt {
			continue
		}
		iss = append(iss, managementConflict("match.src_cidrs",
			"策略源网段 "+s.String()+" 覆盖了管理源网段，管理面回程会被带进隧道",
			"把源收窄到不含管理客户端的网段；管理客户端所在 LAN 由配置的 local CIDR 决定"))
		break
	}

	// ③ 进程维度：控制面自己进隧道 = 改了路由之后再也连不上来改回来。
	for _, cg := range c.Cgroups {
		if isMgmtCgroup(cg) {
			iss = append(iss, managementConflict("match.cgroups",
				"策略命中了控制面自己的 cgroup "+cg+"，会让管理服务失去回程",
				"去掉该 cgroup 条件；控制面流量永远不参与策略路由"))
			break
		}
	}

	// ④ 端口维度：命中管理端口且没有任何目标限制（空 / 兜底 / 全 IPv4 同判）。
	if portsCover(c.Ports, g.Port) && (c.Fallback || len(dst) == 0 || allDst) {
		iss = append(iss, managementConflict("match.ports",
			"策略命中端口 "+strconv.Itoa(int(g.Port))+" 且不限制目标，会连管理端口一起打标",
			"给策略加上目标网段，或去掉该端口段"))
	}

	// ⑤ 只有在一条 error 都没有时，全量兜底才降级为告警。
	// 判据用 hasError 而非 len(iss)==0：这里之后还会追加告警，不能用"有告警"当成"有冲突"。
	if !hasError(iss) && (c.Fallback || allDst || c.isUnconditioned()) {
		iss = append(iss, domain.Issue{Field: "match", Code: "POLICY_CATCH_ALL",
			Severity: domain.SeverityWarning,
			Message:  "该策略覆盖了管理流量；已由 guard 链首条豁免与高优先级 ip rule 兜住（管理面不受影响）",
			Hint:     "如需彻底避开管理面，给策略加上明确的目标或端口条件"})
	}

	// ⑥ 源维度不可判定：策略按源网段分类，但 Guard 没拿到本机 LAN 网段
	// （NewGuard 的 localCIDRs 为 nil）。旧实现在这里静默放行且零 issue ——
	// 用户看到"校验通过"，运维却以为源维度被检查过了。必须留一条 warning。
	if srcUndecided && !hasError(iss) {
		iss = append(iss, domain.Issue{Field: "match.src_cidrs", Code: "POLICY_SRC_GUARD_UNAVAILABLE",
			Severity: domain.SeverityWarning,
			Message:  "未提供本机网段，源维度无法判定：无法确认该策略的源网段是否覆盖了管理客户端",
			Hint:     "未提供本机网段，源维度无法判定，请在设置里配置 LAN 网段"})
	}
	return iss
}

// hasError 报告是否已有 error 级 issue（告警不算）。
func hasError(iss []domain.Issue) bool {
	for _, i := range iss {
		if i.Severity == domain.SeverityError {
			return true
		}
	}
	return false
}

func managementConflict(field, msg, hint string) domain.Issue {
	return domain.Issue{Field: field, Code: "POLICY_MANAGEMENT_CONFLICT", Severity: domain.SeverityError, Message: msg, Hint: hint}
}

// coversAllIPv4 报告归一后的集合是否覆盖全部 IPv4（只能是 0.0.0.0/0 一条）。
func coversAllIPv4(ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.IsValid() && p.Addr().Is4() && p.Bits() == 0 {
			return true
		}
	}
	return false
}

// isUnconditioned 报告"一个条件维度都没写"的分类器。它在规则集里等价于无条件的
// match-all（不是 fallback 也不带目标），因此同样属于**隐式**全量覆盖：
// 显式拒绝会误伤合法写法，但必须告警，否则用户以为策略只影响某个子集。
func (c Classifier) isUnconditioned() bool {
	return !c.Fallback && len(c.SrcCIDRs)+len(c.DstCIDRs)+len(c.Ports)+len(c.Cgroups) == 0
}

// isMgmtCgroup 报告 cgroup v2 相对路径是否指向控制面自己：
// 最后一段是 fnosvpn.service，或以 fnosvpn.slice 结尾的 slice。
func isMgmtCgroup(path string) bool {
	name := path
	if i := strings.LastIndex(path, "/"); i >= 0 {
		name = path[i+1:]
	}
	if name == MgmtUnitName {
		return true
	}
	if !strings.HasSuffix(name, MgmtSliceName) {
		return false
	}
	// 边界检查：notfnosvpn.slice 不是控制面（后缀匹配不能放过粘连的名字）。
	prefixLen := len(name) - len(MgmtSliceName)
	return prefixLen == 0 || name[prefixLen-1] == '-'
}

func portsCover(ports []PortRange, port uint16) bool {
	for _, p := range ports {
		if p.From <= port && port <= p.To {
			return true
		}
	}
	return false
}
