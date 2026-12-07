package routing

import (
	"fmt"
	"net/netip"

	"github.com/fnosvpn/fnosvpn/internal/domain"
	"github.com/fnosvpn/fnosvpn/internal/policy"
)

// TunnelUpFunc 判定某实例的接口当前**是否在**（观测面给出，通常是 wg dump / 链路探测）。
//
// nil 表示"装配层还没有接口观测"：此时按**期望在**处理（Up=true）。这不是偷懒：
// compile 层的 Up 决定"要不要给这条隧道打标 + 铺默认路由"，首次 apply 时接口还不存在，
// 若按 Up=false 编译就会产出一份空规则集（= 断网）。
type TunnelUpFunc func(profileID string) bool

// ProjectTunnels 把 profile 投影成编译期的 policy.Tunnel（C2 的唯一生产来源）。
//
// 关键字段的来源（没有第二处硬编码）：
//   - Idx        ← profile.TableID（标识空间唯一来源；0 表示未分配，跳过并报 issue）
//   - Iface      ← policy.IfaceFor(idx)（接口名格式只由 driver/wireguard 拥有）
//   - Mark/Table/Prio ← policy 的 idx 投影（Compile 会再校验三者自洽）
//   - Masquerade ← **!WGServerSpec.NoMasquerade**（站点到站点必须让对端看到原始源地址）
//   - Source     ← spec 的 Address 地址（探测要绑它，否则回包路由不对）
//   - Up         ← up(profileID)（nil ⇒ 期望在）
//
// 为什么 Masquerade 必须在这里填：渲染层（policy.RenderNft 的 postrouting）只看
// `Tunnel.Masquerade`。若投影不填，服务端即便 `no_masquerade=true` 也照样渲染出
// `oifname "fnv-wg3" masquerade` —— 对端收到的源地址被改写成 10.181.0.1，
// 回程路由指向隧道，站点间通信表现为"能握手、能 ping 隧道地址、但访问不了远端 LAN"。
//
// 跳过而不是猜测：协议不是 WireGuard、idx 未分配/越界、Address 非法 —— 全部返回 issue
// 且不产出该隧道（一条坏配置不该让整份规则集编不出来，但也绝不能悄悄变成直连）。
func ProjectTunnels(profiles []domain.Profile, up TunnelUpFunc) ([]policy.Tunnel, []domain.Issue) {
	var tunnels []policy.Tunnel
	var iss []domain.Issue
	for _, p := range profiles {
		t, tIss := ProjectTunnel(p, up)
		if len(tIss) > 0 {
			iss = append(iss, tIss...)
			continue
		}
		tunnels = append(tunnels, t)
	}
	return tunnels, iss
}

// ProjectTunnel 投影单个 profile（见 ProjectTunnels 的字段来源表）。
func ProjectTunnel(p domain.Profile, up TunnelUpFunc) (policy.Tunnel, []domain.Issue) {
	if p.Protocol != "" && p.Protocol != domain.ProtoWireGuard {
		return policy.Tunnel{}, []domain.Issue{{
			Field: "protocol", Code: "TUNNEL_PROTOCOL_UNSUPPORTED", Severity: domain.SeverityWarning,
			Message: "实例 " + p.Name + " 的协议 " + string(p.Protocol) + " 还没有策略路由实现，已跳过",
		}}
	}
	if err := policy.ValidateIdx(p.TableID); err != nil {
		return policy.Tunnel{}, []domain.Issue{{
			Field: "table_id", Code: "TUNNEL_IDX_INVALID", Severity: domain.SeverityError,
			Message: "实例 " + p.Name + " 的 idx 非法（" + err.Error() + "），无法生成标记/路由表",
			Hint:    "重新分配实例编号",
		}}
	}
	addr, ok := specAddress(p.Spec)
	if !ok {
		return policy.Tunnel{}, []domain.Issue{{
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
		Iface:      policy.IfaceFor(p.TableID),
		Idx:        p.TableID,
		Mark:       policy.TunnelMark(p.TableID),
		Table:      policy.TunnelTable(p.TableID),
		Prio:       policy.TunnelPrio(p.TableID),
		Masquerade: masq,
		Up:         up == nil || up(p.ID),
		Source:     addr,
	}, nil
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
