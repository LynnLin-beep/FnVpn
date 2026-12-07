package wireguard

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/domain"
	"github.com/fnosvpn/fnosvpn/internal/driver"
	"github.com/fnosvpn/fnosvpn/internal/exec"
)

// 命令超时。wg-quick up/down 要建/拆接口、跑 ip 与 DNS 钩子，给 30s；
// syncconf 只改内核里的对端集合，20s 足够——它也不该被"慢 DNS"拖住。
const (
	upTimeout       = 30 * time.Second
	downTimeout     = 30 * time.Second
	syncconfTimeout = 20 * time.Second
	// ipRouteTimeout：主表路由是本地 netlink 调用，5s 与 policy.opTimeout 同量级。
	ipRouteTimeout = 5 * time.Second
)

// ipBin 是 /usr/sbin/ip 的绝对路径（exec allowlist 内）。站点路由由**本包**产出 argv，
// 因此路径常量也由本包声明一份；不允许走 PATH 查找（那等于允许被同名程序劫持）。
const ipBin = "/usr/sbin/ip"

// wgDriver 是 WireGuard 协议驱动。P1 只需要 Plan；运行期探测（接口是否存在、
// handshake 时间）属于 P2，届时会以 Probe 方法扩展同一个类型。
type wgDriver struct{}

// New 返回 WireGuard 驱动实例。
func New() driver.Driver { return &wgDriver{} }

// init 自注册：谁 import 了本包，谁就拿到了 wireguard 驱动。
//
// 没有它，上层 `driver.Get(domain.ProtoWireGuard)` 永远返回 ok=false，
// 所有 BuildPlan 都会以 "driver not registered" 失败。注册放在 init 而不是
// main 里，是为了让任何入口（serve / CLI / 测试）都不必记得手工接线。
func init() { driver.Register(New()) }

func (d *wgDriver) Protocol() domain.Protocol { return domain.ProtoWireGuard }

// ArtifactStrippedPath 是给 `wg syncconf` 用的原生配置文件。
//
// 与 wg-quick 的 .conf 分开存：同一份内容不能既给 wg-quick 又给 syncconf
// （前者需要 Address/MTU/Table，后者见到这些键会拒绝），所以 Plan 同时产出两份。
func ArtifactStrippedPath(profileID string, idx int) string {
	return fmt.Sprintf("%s/%s.wg.conf", ProfileDir(profileID), IfaceName(idx))
}

// Plan 生成该 profile 的全部文件与命令序列。纯函数：不写盘、不执行、不读环境。
//
// 命令策略：
//   - Generation == 0（首次）：`wg-quick up <conf>` —— 建接口、配地址、按 Table=off 不写路由；
//   - Generation > 0（已有代际）：`wg syncconf <iface> <stripped>` —— 只热更新对端集合，
//     不重建接口，因此不会打断已有的其它连接（尤其是服务端上几十个对端）。
//
// 任何一步失败都返回 error 且**不返回**半份产物：调用方拿到的 Artifacts 要么可用，
// 要么为空（空产物也不会被 control 层写盘）。
func (d *wgDriver) Plan(p domain.Profile, peers []domain.Peer) (driver.Artifacts, error) {
	var arts driver.Artifacts
	// profileID 直接决定配置路径（/etc/fnosvpn/profiles/<id>/…），必须在拼路径**之前**
	// 校验形状：`../etc` 这类值会逃出 profile 目录（硬约束 3）。
	if err := ValidateProfileID(p.ID); err != nil {
		return arts, err
	}
	if p.Protocol != "" && p.Protocol != domain.ProtoWireGuard {
		return arts, fmt.Errorf("wireguard: profile protocol %q is not wireguard", p.Protocol)
	}
	// TableID 是接口序号与配置路径的唯一来源。0 表示"还没分配"：
	// 照渲染会得到 fnv-wg0，与其它未分配实例撞名，因此必须拒绝。
	if err := ValidateIfaceIdx(p.TableID); err != nil {
		if p.TableID < MinIfaceIdx {
			return arts, errors.New("wireguard: profile idx not allocated (table_id=0)")
		}
		return arts, err
	}
	iface := IfaceName(p.TableID)
	confPath := ConfPath(p.ID, p.TableID)
	strippedPath := ArtifactStrippedPath(p.ID, p.TableID)

	var rendered string
	var err error
	// siteRoutes 只在**服务端**分支被填充（M1）：客户端不转发别人的网段，给它铺主表
	// 站点路由等于把 LAN 流量吸进一条不通的隧道。空切片 ⇒ 不追加任何命令。
	var siteRoutes []exec.Command
	switch spec := p.Spec.(type) {
	case domain.WGServerSpec:
		if p.Role != "" && p.Role != domain.RoleServer {
			return arts, fmt.Errorf("wireguard: server spec with role %q", p.Role)
		}
		if iss := spec.Validate(); domain.HasErrors(iss) {
			return arts, fmt.Errorf("wireguard: invalid server spec: %s", firstIssue(iss))
		}
		// no_masquerade 的语义是「让对端自己知道回程路由」，它只有在对端带了远端网段时
		// 才成立。开着它却没有任何站点对端 = 对端会把 NAS 的私网地址当源地址收到，
		// 回程无路由 —— 配置 100% 不通，且现象是「握手成功但访问不了」，必须提前拒。
		//
		// 判定放在 Plan 而不是 WGServerSpec.Validate：Validate 的签名没有 peers，
		// 而这是一条**跨对象**（spec × peers）的一致性约束。
		if spec.NoMasquerade && !anySitePeer(peers) {
			return arts, fmt.Errorf("wireguard: no_masquerade 需要至少一个带远端网段（非 /32）的站点对端")
		}
		// 非法 CIDR 不会被写进配置（见 allowedForPeer），但也不能静默消失：
		// 用户会以为"这个网段已经下发了"，而实际什么都没发生。
		arts.Warnings = append(arts.Warnings, peerCIDRIssues(peers)...)
		// 站点到站点的主表路由（M1：仅服务端）。prev = 上一代已生效的集合，
		// 用来撤掉"上一代有、本代没有"的网段（删对端/改网段后的残留就是黑洞）。
		var siteIss []domain.Issue
		siteRoutes, siteIss = SiteRoutes(peers, iface, spec.PrevSiteCIDRs)
		arts.Warnings = append(arts.Warnings, siteIss...)
		rendered, err = RenderServer(spec, peers, iface)
	case domain.WGClientSpec:
		if p.Role != "" && p.Role != domain.RoleClient {
			return arts, fmt.Errorf("wireguard: client spec with role %q", p.Role)
		}
		if iss := spec.Validate(); domain.HasErrors(iss) {
			return arts, fmt.Errorf("wireguard: invalid client spec: %s", firstIssue(iss))
		}
		rendered, err = RenderClient(spec, iface)
	default:
		return arts, errors.New("wireguard: spec type mismatch with protocol/role")
	}
	if err != nil {
		return arts, err
	}

	stripped, err := StripToWGNative(rendered)
	if err != nil {
		return arts, err
	}

	arts.Files = append(arts.Files,
		driver.File{Path: confPath, Data: []byte(rendered), Mode: 0o600},
		driver.File{Path: strippedPath, Data: []byte(stripped), Mode: 0o600},
	)

	if p.Generation == 0 {
		// 首次：创建接口并配地址。
		arts.Commands = append(arts.Commands, exec.Command{
			Argv:    []string{"/usr/bin/wg-quick", "up", confPath},
			Timeout: upTimeout,
		})
	} else {
		// 已有代际：热同步对端，不重启接口（不断其他连接）。
		arts.Commands = append(arts.Commands, exec.Command{
			Argv:    []string{"/usr/bin/wg", "syncconf", iface, strippedPath},
			Timeout: syncconfTimeout,
		})
	}

	// 站点到站点的主表路由：远端子网必须能在 main 表里找到隧道，否则 LAN 客户端与
	// 其它对端的流量无处可去（它们没有 mark，不命中任何 fwmark 规则）。
	//
	// **必须追加在最后**：接口不存在时 `ip route … dev fnv-wgN` 直接失败，
	// 而 wg-quick up 才是建接口的那一步（syncconf 分支同理依赖接口已存在）。
	// 客户端 profile 的 siteRoutes 是 nil（M1），这里不会产出任何站点路由。
	arts.Commands = append(arts.Commands, siteRoutes...)
	return arts, nil
}

// peerCIDRIssues 收集对端 AllowedCIDRs 里**不会写进配置**的非法前缀（I8）。
//
// 只报 warning（不拒绝整份配置）：一个对端填错网段不该让服务端起不来；但也绝不能
// 静默跳过 —— 用户会以为该网段已生效。
func peerCIDRIssues(peers []domain.Peer) []domain.Issue {
	var iss []domain.Issue
	for _, p := range peers {
		if !p.Enabled || p.RevokedAt != nil {
			continue
		}
		for _, c := range p.AllowedCIDRs {
			if c.IsValid() {
				continue
			}
			iss = append(iss, domain.Issue{
				Field: "peers.allowed_cidrs", Code: "PEER_CIDR_INVALID", Severity: domain.SeverityWarning,
				Message: "对端 " + p.Name + " 有一个非法的远端网段，已跳过（不会写进 AllowedIPs，也不会生成主表路由）",
				Hint:    "改成合法的 CIDR，例如 192.168.50.0/24",
			})
		}
	}
	return iss
}

// SiteRoutes 生成服务端的站点主表路由命令序列：**先铺新生效网段，再撤销陈旧网段**。
//
// 铺设：每个非 /32 的启用对端子网一条 `ip -4 route replace <cidr> dev <iface> table main`
// （幂等：重复 apply 不会 EEXIST）。
//
// 撤销（I3/N5）：`prev`（= 上一代已生效的集合，由 spec.PrevSiteCIDRs 持久化）里存在、
// 而本代不再宣告的网段要删掉 —— 否则删对端/改网段之后，旧 `route replace` 残留在 main 表，
// 把整个网段吸进一个不再有对端的隧道（黑洞，现象是"远端局域网访问超时"）。
//
// 三个安全选择（N5）：
//  1. **精确前缀**：用 `ip route del <cidr> dev <iface> table main`（dst/len + dev + table
//     全精确），**不用** `flush to <cidr>` —— 后者的 `to` 是包含匹配，会一并删掉同 dev 上
//     更具体的路由；若陈旧项是 0.0.0.0/0 还会连内核的接口路由一起删掉。
//  2. **容错而不是 flush**：`del` 在"路由本就不存在"时返回 2。命令带
//     AcceptExitCodes=[2] + AcceptStderr（"No such"/"Cannot find"），由 exec 层放行；
//     权限类 stderr 不匹配这两个串，仍然失败（ESRCH 与 EPERM 同为 2，必须靠 stderr 分流）。
//  3. **先 replace 后 del**：replace 失败时 control 会中止整次 apply，此时陈旧网段**还没被
//     删掉**（方案原顺序会先删后铺，一旦 replace 失败就留下一个没有路由的洞）。
//
// 拒绝过宽的陈旧前缀（SITE_ROUTE_TOO_BROAD）：0.0.0.0/0、或覆盖对端自身隧道地址/本代仍在
// 使用的站点网段的前缀，一律不产生撤销命令并报 issue —— 那种删除会顺手把正常路由打掉。
//
// 只处理 IPv4（N2）：`ip -4` 命令碰到 IPv6 前缀必然失败，而失败的撤销会让**每次** apply
// 整次失败。IPv6 站点网段一律跳过并报 `SITE_CIDR_IPV6_UNSUPPORTED` warning。
func SiteRoutes(peers []domain.Peer, iface string, prev []netip.Prefix) ([]exec.Command, []domain.Issue) {
	var iss []domain.Issue
	seenIssue := map[string]bool{}
	addIssue := func(i domain.Issue) {
		if seenIssue[i.Code+"|"+i.Message] {
			return
		}
		seenIssue[i.Code+"|"+i.Message] = true
		iss = append(iss, i)
	}
	cur := domain.MergeCIDRs(siteCIDRs(peers, addIssue))

	var stale []netip.Prefix
	for _, old := range domain.MergeCIDRs(prev) {
		if !old.IsValid() || !old.Addr().Is4() {
			if old.IsValid() {
				addIssue(issueIPv6(old))
			}
			continue
		}
		if old.Bits() >= 32 {
			continue // 上一代的 /32 从来没铺成站点路由，也不需要撤
		}
		if containsPrefix(cur, old) {
			continue
		}
		if why, broad := tooBroadToRevoke(old, peers, cur); broad {
			addIssue(domain.Issue{
				Field: "prev_site_cidrs", Code: "SITE_ROUTE_TOO_BROAD", Severity: domain.SeverityError,
				Message: "拒绝撤销站点路由 " + old.String() + "（" + why + "）——该前缀过宽，撤销会连带删掉正常路由",
				Hint:    "手工清理这条残留路由（ip route del " + old.String() + "），或把上一代网段改回精确的子网",
			})
			continue
		}
		stale = append(stale, old)
	}

	out := make([]exec.Command, 0, len(stale)+len(cur))
	for _, c := range cur {
		out = append(out, exec.Command{
			Argv:    []string{ipBin, "-4", "route", "replace", c.String(), "dev", iface, "table", "main"},
			Timeout: ipRouteTimeout,
		})
	}
	for _, old := range stale {
		out = append(out, exec.Command{
			Argv:            []string{ipBin, "-4", "route", "del", old.String(), "dev", iface, "table", "main"},
			Timeout:         ipRouteTimeout,
			AcceptExitCodes: []int{2},
			AcceptStderr:    []string{"No such", "Cannot find"},
		})
	}
	return out, iss
}

// SiteCIDRs 返回**本代会铺到 main 表**的站点网段集合（排序去重后）。
//
// 装配层（T16）在 apply 成功后用它回写 profile 的 spec.PrevSiteCIDRs ——
// 撤销算法要的是"上一代真的铺过什么"，所以历史必须来自一次**成功落地**的记录，
// 而不是"计划里算过一遍"。过滤规则与 SiteRoutes 内部**同一实现**（siteCIDRs），
// 两处各写一遍就等于两套判据：一边算"本代"，一边算"上一代"，撤销迟早多删或漏删。
//
// 返回 nil 表示本代没有任何站点网段（不是错误）：此时历史被清空，
// 下一代的撤销集合也随之为空 —— 这与"没有站点"的语义一致。
func SiteCIDRs(peers []domain.Peer) []netip.Prefix {
	return domain.MergeCIDRs(siteCIDRs(peers, func(domain.Issue) {}))
}

// siteCIDRs 收集本代要铺的站点网段（启用、未吊销、非 /32）；IPv6 跳过并记 warning（N2）。
func siteCIDRs(peers []domain.Peer, addIssue func(domain.Issue)) []netip.Prefix {
	var cidrs []netip.Prefix
	for _, p := range peers {
		if !p.Enabled || p.RevokedAt != nil {
			continue
		}
		for _, c := range p.AllowedCIDRs {
			if !c.IsValid() {
				continue
			}
			if !c.Addr().Is4() {
				// 站点主表路由只有 `ip -4` 一套：v6 网段在这里无法生效，也不能静默当没看见。
				addIssue(issueIPv6(c))
				continue
			}
			if c.Bits() >= 32 {
				continue
			}
			cidrs = append(cidrs, c)
		}
	}
	return cidrs
}

// issueIPv6 是"IPv6 站点网段暂不支持"的统一 warning（N2）。同一网段只报一次。
func issueIPv6(p netip.Prefix) domain.Issue {
	return domain.Issue{
		Field: "peers.allowed_cidrs", Code: "SITE_CIDR_IPV6_UNSUPPORTED", Severity: domain.SeverityWarning,
		Message: "站点网段 " + p.String() + " 是 IPv6，本版站点路由只支持 IPv4，已跳过（不会生成任何 ip 命令）",
		Hint:    "暂用 IPv4 站点网段，或等 IPv6 站点路由支持",
	}
}

// tooBroadToRevoke 判定一条陈旧前缀是否**宽到不该自动撤销**（N5.3）。
//
// 三种情形：
//   - 0.0.0.0/0：删掉它会连该接口上内核自动生成的整票路由一起删；
//   - 覆盖任何启用对端的隧道地址：那等于把这条隧道的锚点路由打掉；
//   - 覆盖本代仍在使用的站点网段：先 replace 后 del 的顺序下，这条 del 会把刚铺好的
//     路由删掉（比"没清理"更糟）。
//
// 返回的 why 是给人看的原因，直接进 issue 文案。
func tooBroadToRevoke(old netip.Prefix, peers []domain.Peer, cur []netip.Prefix) (string, bool) {
	if old.Bits() == 0 {
		return "0.0.0.0/0 会删除该接口上的全部路由（含内核接口路由）", true
	}
	for _, p := range peers {
		if !p.Enabled || p.RevokedAt != nil || !p.TunnelIP.IsValid() || !p.TunnelIP.Is4() {
			continue
		}
		if old.Contains(p.TunnelIP) {
			return "覆盖对端自身隧道地址 " + p.TunnelIP.String(), true
		}
	}
	for _, c := range cur {
		if old.Bits() <= c.Bits() && old.Contains(c.Addr()) {
			return "覆盖本代仍在使用中的站点网段 " + c.String(), true
		}
	}
	return "", false
}

// containsPrefix 报告 cur 里是否已有与 old 相等的前缀（归并后两者都无包含冗余）。
func containsPrefix(cur []netip.Prefix, old netip.Prefix) bool {
	for _, c := range cur {
		if c == old {
			return true
		}
	}
	return false
}

// anySitePeer 判定是否存在「站点类型且带非 /32 网段」的启用对端。
//
// 判据要三条同时成立（启用 + 未吊销 + 真带远端网段）：只有 device 对端的服务端
// 开 no_masquerade 是纯误配（设备接入必须 masquerade，否则对端收到私网源地址）。
func anySitePeer(peers []domain.Peer) bool {
	for _, p := range peers {
		if !p.Enabled || p.RevokedAt != nil || p.Kind != domain.PeerSite {
			continue
		}
		for _, c := range p.AllowedCIDRs {
			if c.Bits() < 32 {
				return true
			}
		}
	}
	return false
}

// firstIssue 取第一条 error 级 issue 的字段与文案。
// 只拼 Field/Message：Issue 里不含密钥材料（见 domain 的校验文案）。
func firstIssue(iss []domain.Issue) string {
	for _, i := range iss {
		if i.Severity == domain.SeverityError {
			return i.Field + ": " + i.Message
		}
	}
	return ""
}

// DownCommands 返回停止该实例所需的命令（供 control 的 Stop 使用）。
//
// P1 无条件 down（DryRun 下安全）；P2 改为状态感知：只有观测到接口存在才 down。
// 返回值是**新切片**，每次调用互不共享，避免调用方修改后污染后续调用。
//
// 与 Plan 同样先校验 profileID/idx：非法 ID 无法产生过合法配置，因此返回**空切片**
// （fail-safe 的 no-op），而不是把 `../` 拼进 wg-quick 的路径去撞到别的 conf。
func DownCommands(profileID string, idx int) []exec.Command {
	if ValidateProfileID(profileID) != nil || ValidateIfaceIdx(idx) != nil {
		return []exec.Command{}
	}
	return []exec.Command{{
		Argv:    []string{"/usr/bin/wg-quick", "down", ConfPath(profileID, idx)},
		Timeout: downTimeout,
	}}
}
