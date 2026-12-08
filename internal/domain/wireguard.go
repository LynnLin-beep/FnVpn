package domain

import (
	"encoding/base64"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

type WGRouteMode string

const (
	WGFull    WGRouteMode = "full"
	WGSplit   WGRouteMode = "split"
	WGLanOnly WGRouteMode = "lan_only"
)

// WGServerSpec 是 WireGuard 服务端规格。含私钥：不得打印、不得进日志/API 响应。
type WGServerSpec struct {
	ListenPort   int          `json:"listen_port"`
	Address      netip.Prefix `json:"address"`
	MTU          int          `json:"mtu"`
	DNS          []netip.Addr `json:"dns,omitempty"`
	PrivateKey   string       `json:"private_key"`
	NoMasquerade bool         `json:"no_masquerade,omitempty"` // 站点到站点：对端自己知道回程路由
	// PrevSiteCIDRs 是**上一代已生效**的站点主表路由集合（装配层在 apply 成功后回写）。
	//
	// 为什么存在：删对端 / 把某网段从 AllowedCIDRs 里去掉之后，上一代铺在 main 表的
	// `route replace <cidr> dev fnv-*` 不会自己消失 —— 它会把整个网段吸进一个不再有
	// 对端的隧道（黑洞，且现象是"远端局域网访问超时"，极难归因）。Plan 用这份历史
	// 算出「上一代有、本代没有」的网段并生成撤销命令，因此它必须**随 profile 持久化**
	// （spec 本身就是加密落库的 JSON blob，不需要额外的表结构）。
	//
	// 空值 = 没有历史（首次 apply / 老版本升级）：此时不产生任何撤销命令。
	PrevSiteCIDRs []netip.Prefix `json:"prev_site_cidrs,omitempty"`
}

func (WGServerSpec) Protocol() Protocol { return ProtoWireGuard }

// Validate 是纯函数：不读文件、不跑命令、不读环境变量，只看入参字段。
// 返回的 Issue.Code 是对外契约（见 issue.go）。
func (s WGServerSpec) Validate() []Issue {
	var iss []Issue
	if s.ListenPort < 1 || s.ListenPort > 65535 {
		iss = append(iss, errIssue("listen_port", "PORT_RANGE", "监听端口必须在 1-65535", "常用 51820"))
	}
	// 服务端网段掩码取值区间为 [/8, /30]：/8 与 /30 合法，/7 与 /31 拒绝。
	if !s.Address.IsValid() || !s.Address.Addr().Is4() {
		iss = append(iss, errIssue("address", "PREFIX_INVALID", "服务端地址必须是合法 IPv4 网段", "例如 10.181.0.1/24"))
	} else if ones := s.Address.Bits(); ones < 8 || ones > 30 {
		iss = append(iss, errIssue("address", "PREFIX_TOO_LARGE", "网段掩码必须在 /8 与 /30 之间", "建议 /24"))
	}
	if s.MTU < 576 || s.MTU > 1600 {
		iss = append(iss, errIssue("mtu", "MTU_RANGE", "MTU 必须在 576-1600", "默认 1420"))
	}
	if !keyShapeOK(s.PrivateKey) {
		iss = append(iss, errIssue("private_key", "KEY_INVALID", "私钥格式非法", "应为 44 字符 base64，可用 fnosvpn genkey 生成"))
	}
	return iss
}

// WGClientSpec 是 WireGuard 客户端规格。含私钥/PSK：不得打印、不得进日志/API 响应。
type WGClientSpec struct {
	Address       netip.Prefix   `json:"address"`
	MTU           int            `json:"mtu"`
	PrivateKey    string         `json:"private_key"`
	PeerPublicKey string         `json:"peer_public_key"`
	PresharedKey  string         `json:"preshared_key,omitempty"`
	Endpoint      string         `json:"endpoint"`
	Keepalive     int            `json:"keepalive,omitempty"`
	Mode          WGRouteMode    `json:"mode"`
	SplitCIDRs    []netip.Prefix `json:"split_cidrs,omitempty"`
	DNS           []netip.Addr   `json:"dns,omitempty"`
}

func (WGClientSpec) Protocol() Protocol { return ProtoWireGuard }

// Validate 是纯函数：不读文件、不跑命令、不读环境变量，只看入参字段。
// 返回的 Issue.Code 是对外契约（见 issue.go）。
func (s WGClientSpec) Validate() []Issue {
	var iss []Issue
	if !s.Address.IsValid() || !s.Address.Addr().Is4() {
		iss = append(iss, errIssue("address", "PREFIX_INVALID", "本机地址必须是合法 IPv4 网段", "例如 10.181.0.2/24"))
	}
	if s.MTU < 576 || s.MTU > 1600 {
		iss = append(iss, errIssue("mtu", "MTU_RANGE", "MTU 必须在 576-1600", "默认 1420"))
	}
	if !keyShapeOK(s.PrivateKey) {
		iss = append(iss, errIssue("private_key", "KEY_INVALID", "私钥格式非法", "应为 44 字符 base64"))
	}
	if !keyShapeOK(s.PeerPublicKey) {
		iss = append(iss, errIssue("peer_public_key", "KEY_INVALID", "对端公钥格式非法", "应为 44 字符 base64"))
	}
	if s.PresharedKey != "" && !keyShapeOK(s.PresharedKey) {
		iss = append(iss, errIssue("preshared_key", "KEY_INVALID", "预共享密钥格式非法", "应为 44 字符 base64"))
	}
	if !endpointOK(s.Endpoint) {
		iss = append(iss, errIssue("endpoint", "ENDPOINT_INVALID", "对端地址必须是 host:port", "例如 vpn.example.com:51820"))
	}
	switch s.Mode {
	case WGFull, WGLanOnly:
	case WGSplit:
		if len(s.SplitCIDRs) == 0 {
			iss = append(iss, errIssue("split_cidrs", "SPLIT_EMPTY", "分流模式必须至少给出一个 CIDR", "例如 192.168.50.0/24"))
		}
	default:
		iss = append(iss, errIssue("mode", "MODE_INVALID", "路由模式非法", "full|split|lan_only"))
	}
	if s.Keepalive < 0 || s.Keepalive > 3600 {
		iss = append(iss, errIssue("keepalive", "KEEPALIVE_RANGE", "keepalive 必须在 0-3600 秒", "NAT 后建议 25"))
	}
	return iss
}

// keyShapeOK 做**真实解码**而不是只看形状：必须能按标准 base64 解出且恰好 32 字节。
//
// 理由：只查"44 字符 + '=' 结尾"会放过 44 个任意字符，落库后才在 wg 侧报
// "not the correct length or format" —— 错误延迟到 apply，文案也不可控。
// 这里提前挡住；它仍然**不校验熵**（全零 32 字节也算形状合法），真实密钥由 wg genkey 产生。
func keyShapeOK(k string) bool {
	raw, err := base64.StdEncoding.DecodeString(k)
	if err != nil {
		return false
	}
	return len(raw) == 32
}

// endpointOK 校验 host:port。端口必须是**纯十进制整串**（strconv.Atoi 严格匹配，
// 且显式拒绝 '+' 前缀与空白），范围 1-65535。
//
// host 支持 hostname、IPv4、以及**方括号形式的 IPv6 字面量**（如 [::1]:51820）。
// 裸 IPv6（如 ::1:51820）被拒绝：它的最后一个冒号到底属于 IPv6 还是 port 分隔符无法
// 从字符串本身判定，而 wg 配置本身也要求 IPv6 端点写成 [::1]:51820。
func endpointOK(ep string) bool {
	i := strings.LastIndex(ep, ":")
	if i <= 0 || i == len(ep)-1 {
		return false
	}
	host, port := ep[:i], ep[i+1:]
	if !hostOK(host) {
		return false
	}
	// Atoi 接受 "+51820"，而 endpoint 里不该出现正号；空白同理（Atoi 会拒绝，
	// 这里显式挡一次以便错误归因清楚）。
	if strings.ContainsAny(port, " \t\r\n+") {
		return false
	}
	p, err := strconv.Atoi(port)
	if err != nil { // Atoi 要求整串都是数字：51820junk 在这里被拒
		return false
	}
	return p >= 1 && p <= 65535
}

func hostOK(host string) bool {
	if host == "" {
		return false
	}
	if strings.ContainsAny(host, " \t\r\n/") {
		return false
	}
	bracketed := strings.HasPrefix(host, "[") || strings.HasSuffix(host, "]")
	if bracketed {
		if !strings.HasPrefix(host, "[") || !strings.HasSuffix(host, "]") {
			return false
		}
		if _, err := netip.ParseAddr(host[1 : len(host)-1]); err != nil {
			return false
		}
		return true
	}
	// 未加括号的 host 不允许含冒号，否则就是有歧义的裸 IPv6。
	return !strings.Contains(host, ":")
}

// ---------- 站点到站点（P2 T14） ----------

// 站点到站点的冲突码（对外契约）。
//
//   - CIDR_OVERLAP：本机 LAN ⟷ 远端站点子网（会把局域网含管理面打进站点）。
//   - S2S_CIDR_CONFLICT：远端 ⟷ 远端（两个站点/两条隧道宣告同一网段，双向冲突）。
//
// 一个冲突**只发一个码**（I5）：早期实现给远端⟷远端同时发两个码，UI 上一条冲突显示两遍，
// 且"哪个码才是判据"说不清。现在按冲突的两侧归类，消费方按码分支即可。
const (
	CodeCIDROverlap     = "CIDR_OVERLAP"
	CodeS2SCIDRConflict = "S2S_CIDR_CONFLICT"
	// CodeSiteConflictTruncated 是"冲突太多、已截断"的中性说明（N4）。
	//
	// 它刻意**不复用**上面两个码：截断说明不属于任何一种冲突（一批里可能同时有
	// LAN⟷远端与远端⟷远端），挂错码会让 UI 归类到错的那一类。
	CodeSiteConflictTruncated = "SITE_CONFLICT_TRUNCATED"
)

// maxSiteConflicts 是一次校验最多返回多少条冲突（I5 的噪声上界）。
//
// 20 条足够让人看清"哪几段撞了"，又不会让一个 200 对端的 profile 把 API 响应/事件表
// 冲爆。超出后被截断的冲突不再逐条列出（消息里带"已截断"，不假装只有 20 条）。
const maxSiteConflicts = 20

// peerIdentity 返回对端的身份键（I4：用 PublicKey，而不是 Name）。
//
// 为什么不能用 Name：不同 profile 下同名对端（运维常写 "bj-office"）会被误判成
// "同一个对端"，于是两个站点抢同一网段这种真冲突被静默放过。公钥在 WireGuard 里
// 全局唯一，才是"这是哪个对端"的正确答案。
// 退化顺序（老数据/测试可能没填公钥）：PublicKey → ID → Name|ProfileID。
func peerIdentity(p Peer) string {
	switch {
	case p.PublicKey != "":
		return "key:" + p.PublicKey
	case p.ID != "":
		return "id:" + p.ID
	default:
		return "name:" + p.Name + "|profile:" + p.ProfileID
	}
}

// SiteConflict 做站点到站点的**双向**网段冲突检查：本地 LAN ⟷ 对端子网、对端 ⟷ 对端。
//
// 为什么必须在 apply 前拦：主表路由一旦把 192.168.10.0/24 指向隧道，整个局域网
// （含管理面）会被打进站点，且现象是「突然全断」而不是「这条不通」—— 事后极难归因。
//
// 语义（I5）：
//   - 本机 LAN ⟷ 远端 ⇒ 一个 CIDR_OVERLAP；
//   - 远端 ⟷ 远端（不同身份）⇒ 一个 S2S_CIDR_CONFLICT；
//   - **按冲突网段去重**：3 个对端都宣告 192.168.50.0/24 只报 1 条（不是 3 条）；
//   - 最多 maxSiteConflicts 条，超出截断并明说。
//
// 只检查**启用且未吊销**的对端：停用/吊销的对端不参与渲染，也不该拦住 apply。
// 同一对端自己内部的父/子段（.0/24 与 .128/25）不算冲突（校验的是"谁宣告"，不是
// "宣告得是否啰嗦"）。
func SiteConflict(localCIDRs []netip.Prefix, peers []Peer) []Issue {
	type claim struct {
		id, name, profile string
		p                 netip.Prefix
	}
	var claims []claim
	for _, p := range peers {
		if !p.Enabled || p.RevokedAt != nil {
			continue
		}
		id := peerIdentity(p)
		for _, c := range p.AllowedCIDRs {
			if !c.IsValid() {
				continue
			}
			claims = append(claims, claim{id: id, name: p.Name, profile: p.ProfileID, p: c})
		}
	}

	var iss []Issue
	seen := map[string]bool{}
	truncated := false
	add := func(code, subnet, msg, hint string) {
		key := code + "|" + subnet
		if seen[key] {
			return // 同一网段的多对冲突只报一次
		}
		if len(iss) >= maxSiteConflicts {
			truncated = true
			return
		}
		seen[key] = true
		iss = append(iss, Issue{Field: "peers.allowed_cidrs", Code: code, Severity: SeverityError,
			Message: msg, Hint: hint})
	}

	// ① 本机 LAN ⟷ 远端：最危险的一类（会把管理面自己打进隧道）。
	for _, c := range claims {
		for _, l := range localCIDRs {
			if !PrefixesOverlap(l, c.p) {
				continue
			}
			add(CodeCIDROverlap, c.p.String(),
				"站点 "+c.name+" 的子网 "+c.p.String()+" 与本机 LAN "+l.String()+" 冲突，会切断局域网访问",
				"把该站点远端网段改成不重叠的地址段，或先调整本机 LAN")
		}
	}
	// ② 远端 ⟷ 远端：两个站点（可能是两个 profile / 两条 tunnel）抢同一远端网段。
	// 同身份的两条 claim 是同一个对端自己的两个网段，不参与这一维。
	for i := 0; i < len(claims); i++ {
		for j := i + 1; j < len(claims); j++ {
			if claims[i].id == claims[j].id {
				continue
			}
			if !PrefixesOverlap(claims[i].p, claims[j].p) {
				continue
			}
			add(CodeS2SCIDRConflict, conflictSubnet(claims[i].p, claims[j].p),
				"站点到站点双向网段冲突：站点 "+claims[i].name+"（"+claims[i].profile+"）的 "+
					claims[i].p.String()+" 与 "+claims[j].name+"（"+claims[j].profile+"）的 "+
					claims[j].p.String()+" 重叠，主表路由只能指向一条隧道",
				"两端各自宣告的远端子网必须互不重叠，否则只有先下发的那条能通")
		}
	}
	if truncated {
		iss = append(iss, Issue{Field: "peers.allowed_cidrs", Code: CodeSiteConflictTruncated,
			Severity: SeverityError,
			Message:  "冲突超过 20 条，已截断；请先修掉上面列出的冲突再重新校验",
			Hint:     "两个站点的远端网段必须互不重叠"})
	}
	return iss
}

// conflictSubnet 返回一处远端⟷远端冲突的**去重键**：重叠里更具体的那个前缀。
//
// 用更具体的一侧（例如 /24 与 /25 重叠时取 /25）作为键，才能让"同一段被多方宣告"
// 收敛成一条；返回具体一侧也让消息里的网段最短、最容易定位。
func conflictSubnet(a, b netip.Prefix) string {
	switch {
	case a.Bits() >= b.Bits():
		return a.String()
	default:
		return b.String()
	}
}

// PrefixesOverlap 报告两前缀是否相交（互为包含即相交）。
//
// 双栈/无效前缀一律 false：拿 IPv4 与 IPv6 前缀"比较"没有意义，而把无效前缀算成
// 冲突会让空白字段误伤整份配置（调用方已经在校验里挡过格式）。
func PrefixesOverlap(a, b netip.Prefix) bool {
	if !a.IsValid() || !b.IsValid() || a.Addr().Is4() != b.Addr().Is4() {
		return false
	}
	return a.Contains(b.Addr()) || b.Contains(a.Addr())
}

// MergeCIDRs 归并一组前缀：归零（Masked）→ 排序 → 去包含 → 合并相邻兄弟，反复到稳定。
//
// 为什么放在 domain 而不是 policy：`driver/wireguard` 生成主表路由要用它归并远端网段，
// 而 policy **反向** import 了 driver/wireguard（policy.IfaceFor 只读引用接口名格式）。
// 归并留在 policy 就形成 import 环，两个包各写一份算法则必然漂移
// （一份认 192.168.50.0/24+192.168.50.128/25 可并、另一份不可并 → 路由条数不同）。
// policy.MergePrefixes 现在只是本函数的别名，唯一的实现就在这里。
//
// 确定性：IPv4 优先 → 地址升序 → 位数升序，所以输出可进黄金文件。
func MergeCIDRs(in []netip.Prefix) []netip.Prefix {
	ps := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if p.IsValid() {
			ps = append(ps, p.Masked())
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

// ParsePrefixList 解析配置里的"网段清单"：逗号/空白分隔的 CIDR 字符串。
//
// 项目里只有配置与 settings 会给出这种形状（`routing.local_cidrs`、
// `routing.management_cidrs`），而 api 与 app 两侧都要读同一份字符串 ——
// 各写一个解析器就是两套"非法项怎么处理"的判据。这里只做一件事：
// **不合法或非 IPv4 的项被丢弃**（返回的第二个值给出被丢的原始串，调用方负责提示，
// 例如 doctor 的"本地 LAN 网段未配置"检查）。
//
// 刻意不报错：一个填错的网段不该让整个服务起不来；但它也绝不能被静默当成合法网段
// （那样守卫的源维度会静默失效），所以调用方必须能拿到 dropped 列表。
func ParsePrefixList(s string) (out []netip.Prefix, dropped []string) {
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	}) {
		p, err := netip.ParsePrefix(tok)
		if err != nil || !p.Addr().Is4() {
			dropped = append(dropped, tok)
			continue
		}
		out = append(out, p.Masked())
	}
	return MergeCIDRs(out), dropped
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
