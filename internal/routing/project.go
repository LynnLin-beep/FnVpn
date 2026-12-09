package routing

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
)

// TunnelUpFunc 判定某实例的接口当前**是否在**（观测面给出，通常是 `ip link show`）。
//
// nil 表示"装配层还没有接口观测"：此时按**期望在**处理（Up=true）。这不是偷懒：
// compile 层的 Up 决定"要不要给这条隧道打标 + 铺默认路由"，首次 apply 时接口还不存在，
// 若按 Up=false 编译就会产出一份空规则集（= 断网）。生产装配**必须**注入真实观测
// （见 app.tunnelUpProbe）：那是 fail-closed 的，命令失败/未观测一律按 down 处理。
//
// 参数是完整的 profile（而不是 profileID）：判定需要接口名，而接口名由 profile 的
// idx 投影而来。只给 ID 会逼调用方在闭包里再查一次库，把"观测"和"存储"耦合起来。
type TunnelUpFunc func(p domain.Profile) bool

// ProjectTunnels 把 profile 投影成编译期的 policy.Tunnel（C2 的唯一生产来源）。
//
// 关键字段的来源（没有第二处硬编码）：
//   - Enabled    ← profile.Enabled（false ⇒ 整条跳过，见下）
//   - Idx        ← profile.TableID（标识空间唯一来源；0 表示未分配，跳过并报 issue）
//   - Iface      ← policy.IfaceFor(idx)（接口名格式只由 driver/wireguard 拥有）
//   - Mark/Table/Prio ← policy 的 idx 投影（Compile 会再校验三者自洽）
//   - Masquerade ← **!WGServerSpec.NoMasquerade**（站点到站点必须让对端看到原始源地址）
//   - Source     ← spec 的 Address 地址（探测要绑它，否则回包路由不对）
//   - Up         ← up(profile)（nil ⇒ 期望在）
//   - AllowedIPs ← 客户端取 spec 的模式；服务端取**启用对端**的并集（见 allowedPrefixesOf）
//
// 为什么 Masquerade 必须在这里填：渲染层（policy.RenderNft 的 postrouting）只看
// `Tunnel.Masquerade`。若投影不填，服务端即便 `no_masquerade=true` 也照样渲染出
// `oifname "fnv-wg3" masquerade` —— 对端收到的源地址被改写成 10.181.0.1，
// 回程路由指向隧道，站点间通信表现为"能握手、能 ping 隧道地址、但访问不了远端 LAN"。
//
// 只投影**启用**的实例：`!p.Enabled`（新建后尚未启用、或用户停用）的实例没有
// 应当存在的接口，绝不能产出 `ip route replace default dev fnv-wgN` —— 那条命令
// 在 live 下必然失败（接口不存在），而它出现在 apply 里就等于每次收敛都整表回滚。
func ProjectTunnels(profiles []domain.Profile, up TunnelUpFunc) ([]policy.Tunnel, []domain.Issue) {
	return ProjectTunnelsWithPeers(profiles, nil, up)
}

// ProjectTunnelsWithPeers 是 ProjectTunnels 的带对端版本：服务端实例的 AllowedIPs
// 由**它自己的对端**决定（wg 的 crypto-routing：目的地址不在对端 AllowedIPs 里的包
// 直接丢弃），所以 F2 的探测可达性检查必须有这份输入。
func ProjectTunnelsWithPeers(profiles []domain.Profile, peers []domain.Peer, up TunnelUpFunc) ([]policy.Tunnel, []domain.Issue) {
	var tunnels []policy.Tunnel
	var iss []domain.Issue
	for _, p := range profiles {
		t, ok, tIss := ProjectTunnel(p, peers, up)
		if len(tIss) > 0 {
			iss = append(iss, tIss...)
			continue
		}
		if !ok {
			continue // 未启用的实例：不是 issue，只是**不参与**编译
		}
		tunnels = append(tunnels, t)
	}
	return tunnels, iss
}

// ProjectTunnel 投影单个 profile（见 ProjectTunnels 的字段来源表）。
//
// ok=false 表示该实例**不参与**编译（未启用），不是错误；issue 为空。
func ProjectTunnel(p domain.Profile, peers []domain.Peer, up TunnelUpFunc) (policy.Tunnel, bool, []domain.Issue) {
	if !p.Enabled {
		// 停用 / 尚未启用（新建即 draft）：没有接口，也没有任何路由/标记输入。
		// 刻意不报 issue：这是用户的正常状态，不是配置错误；把它渲染成警告会让
		// "新建一个实例"立刻在策略页出现一条黄条。
		return policy.Tunnel{}, false, nil
	}
	if p.Protocol != "" && p.Protocol != domain.ProtoWireGuard {
		return policy.Tunnel{}, false, []domain.Issue{{
			Field: "protocol", Code: "TUNNEL_PROTOCOL_UNSUPPORTED", Severity: domain.SeverityWarning,
			Message: "实例 " + p.Name + " 的协议 " + string(p.Protocol) + " 还没有策略路由实现，已跳过",
		}}
	}
	if err := policy.ValidateIdx(p.TableID); err != nil {
		return policy.Tunnel{}, false, []domain.Issue{{
			Field: "table_id", Code: "TUNNEL_IDX_INVALID", Severity: domain.SeverityError,
			Message: "实例 " + p.Name + " 的 idx 非法（" + err.Error() + "），无法生成标记/路由表",
			Hint:    "重新分配实例编号",
		}}
	}
	iface := p.Iface
	if iface == "" {
		iface = policy.IfaceForProtocol(p.Protocol, p.TableID)
	}
	// 接口名解析不出（IKEv2：charon 自己管 tun）⇒ 不参与我们的策略路由编译。
	// 这不是错误：那些实例的分流由 strongSwan 自己的 install_routes 负责。
	if iface == "" {
		return policy.Tunnel{}, false, nil
	}
	addr, ok := specAddress(p.Spec)
	// OpenVPN 客户端的隧道地址由服务端动态分配，本地拿不到静态源地址：
	// 此时仍可为它建 mark/table 规则（fwmark 写进了 client.conf），只是探测不能绑源。
	if !ok && p.Spec.Protocol() == domain.ProtoWireGuard {
		return policy.Tunnel{}, false, []domain.Issue{{
			Field: "address", Code: "TUNNEL_ADDRESS_INVALID", Severity: domain.SeverityError,
			Message: "实例 " + p.Name + " 的地址无效，无法确定隧道源地址",
		}}
	}
	masq := true
	if s, isServer := p.Spec.(domain.WGServerSpec); isServer {
		// 站点到站点（no_masquerade=true）⇒ 服务端不 NAT，让对端看到真实源地址。
		masq = !s.NoMasquerade
	}
	return policy.Tunnel{
		ProfileID:  p.ID,
		Iface:      iface,
		Idx:        p.TableID,
		Mark:       policy.TunnelMark(p.TableID),
		Table:      policy.TunnelTable(p.TableID),
		Prio:       policy.TunnelPrio(p.TableID),
		Masquerade: masq,
		Up:         up == nil || up(p),
		Source:     addr,
		AllowedIPs: allowedPrefixesOf(p, peers),
	}, true, nil
}

// allowedPrefixesOf 返回该实例这一侧的 AllowedIPs（wg crypto-routing 的可达集）。
//
// 两种角色的语义不同（与 driver/wireguard 的渲染保持同源）：
//   - 客户端：本机发出的包能进这条隧道的前提是目的地址落在 AllowedIPs 内 ——
//     full = 0.0.0.0/0、分隧 = SplitCIDRs、lan_only = SplitCIDRs（空则退化为隧道网段）；
//   - 服务端：可达集由**对端**声明（每个启用对端自身的隧道地址 /32 + 它的 AllowedCIDRs）。
//     这正是 F2 的坑：server 角色的 AllowedIPs 常常只有远端子网，默认探测目标
//     （1.1.1.1 / 223.5.5.5）不在其中，wg 侧直接丢包 ⇒ 探针永久 down。
func allowedPrefixesOf(p domain.Profile, peers []domain.Peer) []netip.Prefix {
	switch s := p.Spec.(type) {
	case domain.WGClientSpec:
		return clientAllowedPrefixes(s)
	case domain.WGServerSpec:
		return serverAllowedPrefixes(p.ID, peers)
	case domain.OpenVPNServerSpec:
		// OpenVPN 服务端的可达集 = 隧道网段 + 推给客户端的内网网段。
		out := []netip.Prefix{s.Network.Masked()}
		return append(out, dedupePrefixes(s.PushRoutes)...)
	case domain.OpenVPNClientSpec:
		// 客户端默认全流量（服务端 push redirect-gateway 时即为 0/0）。
		return []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	}
	return nil
}

// clientAllowedPrefixes 与 driver/wireguard.clientAllowedIPs 同一套规则（IPv4 部分）。
func clientAllowedPrefixes(s domain.WGClientSpec) []netip.Prefix {
	switch s.Mode {
	case domain.WGFull:
		return []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	case domain.WGSplit:
		return dedupePrefixes(s.SplitCIDRs)
	default: // lan_only：只允许服务端下发的内网网段（空则退化为本机隧道网段）
		out := dedupePrefixes(s.SplitCIDRs)
		if len(out) == 0 && s.Address.IsValid() {
			out = append(out, s.Address.Masked())
		}
		return out
	}
}

// serverAllowedPrefixes 汇总该服务端实例**全部启用对端**的 AllowedIPs。
// 停用/已吊销的对端不参与（它们的 peer 段不会写进 wg 配置，自然不可达）。
func serverAllowedPrefixes(profileID string, peers []domain.Peer) []netip.Prefix {
	var out []netip.Prefix
	for _, pr := range peers {
		if pr.ProfileID != profileID || !pr.Enabled || pr.RevokedAt != nil {
			continue
		}
		if pr.TunnelIP.IsValid() {
			bits := 128
			if pr.TunnelIP.Is4() {
				bits = 32
			}
			out = append(out, netip.PrefixFrom(pr.TunnelIP, bits))
		}
		out = append(out, pr.AllowedCIDRs...)
	}
	return dedupePrefixes(out)
}

// dedupePrefixes 去重（掩码归一后比较）并丢弃非法前缀。
//
// 输出按字符串排序：这份集合只用于"是否覆盖某个地址"的判定与 UI 展示，
// 排序让同一份配置永远投影出同一份 AllowedIPs（可断言、可 diff）。
func dedupePrefixes(in []netip.Prefix) []netip.Prefix {
	seen := make(map[string]bool, len(in))
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if !p.IsValid() {
			continue
		}
		k := p.Masked().String()
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, p.Masked())
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// specAddress 从 spec 里取隧道地址（服务端/客户端都有 Address 字段）。
func specAddress(spec domain.Spec) (netip.Addr, bool) {
	switch s := spec.(type) {
	case domain.WGServerSpec:
		if s.Address.IsValid() {
			return s.Address.Addr(), true
		}
	case domain.WGClientSpec:
		if s.Address.IsValid() {
			return s.Address.Addr(), true
		}
	case domain.OpenVPNServerSpec:
		// 服务端地址是静态的（spec 里就写明），探测可以绑它。
		if s.ServerAddr.IsValid() {
			return s.ServerAddr, true
		}
	case domain.OpenVPNClientSpec:
		// 客户端地址由服务端动态分配：没有静态源地址可绑。
		return netip.Addr{}, false
	}
	return netip.Addr{}, false
}

// SiteConflictError 把冲突条目拼成一条可读错误（列网段与两侧归属）。
func SiteConflictError(iss []domain.Issue) error {
	if len(iss) == 0 {
		return nil
	}
	msg := ""
	for i, one := range iss {
		if i > 0 {
			msg += "; "
		}
		msg += one.Message
	}
	return fmt.Errorf("%w: %s", ErrSiteConflict, msg)
}
