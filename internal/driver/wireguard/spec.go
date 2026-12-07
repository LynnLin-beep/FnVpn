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
		siteRoutes = SiteRoutes(peers, iface, spec.PrevSiteCIDRs)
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

// SiteRoutes 生成服务端的站点主表路由命令序列：**先撤销、后铺设**。
//
// 铺设：每个非 /32 的启用对端子网一条 `ip -4 route replace <cidr> dev <iface> table main`
// （幂等：重复 apply 不会 EEXIST）。
//
// 撤销（I3）：`prev`（= 上一代已生效的集合，由 spec.PrevSiteCIDRs 持久化）里存在、
// 而本代不再宣告的网段必须撤掉 —— 否则删对端/改网段之后，旧 `route replace` 残留在
// main 表，把整个网段吸进一个不再有对端的隧道（黑洞，现象是"远端局域网访问超时"）。
//
// 为什么用 `route flush to <cidr>` 而不是 `route del <cidr>`：本项目的命令走
// control.Applier，**非零退出码 = 整次 apply 失败**（exec.Command 上没有 ExpectAbsent
// 这个通道）。`ip route del` 在"路由本就不存在"时返回 2（RTNETLINK: No such process），
// 而这种情形很常见：重启后 wg-quick up 重建接口，内核已经把 dev 绑定的旧路由回收了，
// 此时 del 会失败 ⇒ apply 永久失败（livelock）。`ip route flush to <cidr> dev <iface>
// table main` 是 `del` 的幂等等价物：没有匹配路由时退出 0。语义上仍只碰
// 「该目的网段 + 该接口 + main 表」，与 ExpectAbsent 想表达的完全一致。
//
// 顺序：先撤后铺。先撤让"不再属于本代的网段"立刻停止被吸入隧道；再铺保证当前网段
// 一条不缺。归并使用 domain.MergeCIDRs（唯一实现，与 policy.MergePrefixes 同源）。
func SiteRoutes(peers []domain.Peer, iface string, prev []netip.Prefix) []exec.Command {
	cur := domain.MergeCIDRs(siteCIDRs(peers))
	stale := make([]netip.Prefix, 0, len(prev))
	for _, old := range domain.MergeCIDRs(prev) {
		if old.Bits() >= 32 {
			continue // 上一代的 /32 从来没铺成站点路由，也不需要撤
		}
		if containsPrefix(cur, old) {
			continue
		}
		stale = append(stale, old)
	}

	out := make([]exec.Command, 0, len(stale)+len(cur))
	for _, old := range stale {
		out = append(out, exec.Command{
			Argv:    []string{ipBin, "-4", "route", "flush", "to", old.String(), "dev", iface, "table", "main"},
			Timeout: ipRouteTimeout,
		})
	}
	for _, c := range cur {
		out = append(out, exec.Command{
			Argv:    []string{ipBin, "-4", "route", "replace", c.String(), "dev", iface, "table", "main"},
			Timeout: ipRouteTimeout,
		})
	}
	return out
}

// siteCIDRs 收集本代要铺的站点网段（启用、未吊销、合法 IPv4、非 /32），归并后返回。
func siteCIDRs(peers []domain.Peer) []netip.Prefix {
	var cidrs []netip.Prefix
	for _, p := range peers {
		if !p.Enabled || p.RevokedAt != nil {
			continue
		}
		for _, c := range p.AllowedCIDRs {
			if !c.IsValid() || !c.Addr().Is4() || c.Bits() >= 32 {
				continue
			}
			cidrs = append(cidrs, c)
		}
	}
	return cidrs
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
