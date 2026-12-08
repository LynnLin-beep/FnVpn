package wireguard

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

// 全局硬约束：本包渲染出的**每一份**配置都必须带 `Table = off`。
//
// 理由：路由权归我方策略引擎（P2 的 routes 生成器）。若让 wg-quick 自己写路由，
// 它会加 default route / 覆盖 fwmark 表，与策略路由表互相打架，且 down 时
// 无法保证只回收自己加的那几条。`Table = off` 让 wg-quick 只建接口、配地址。
const tableOff = "Table = off\n"

// ProfileDir 返回该实例的配置目录（绝对路径）。
//
// 路径刻意**不放在 /etc/wireguard/**：那里是 wg-quick 的默认搜索目录，
// `wg-quick up <name>` 会把 <name> 当成该目录下的文件名，同名实例会互相覆盖；
// 而且其它管理工具会把它当成"用户手写配置"来接管。
//
// 安全不变量：本函数**不做校验**，它只把 profileID 当一个已校验的路径分量拼接。
// profileID 的安全判据在 ValidateProfileID（`^[a-z0-9_-]{8,32}$`，不允许 `/`/`.`），
// 并且所有产生写盘路径的入口（Plan / DownCommands）在调用本函数之前都先跑了它。
// 这样既保持了签名稳定（T14 的 Stop 直接消费 DownCommands），又不让 `../` 逃出目录。
func ProfileDir(profileID string) string {
	return "/etc/fnosvpn/profiles/" + profileID
}

// IfaceName 生成 ≤15 字符的接口名（IFNAMSIZ 上限 15 个可见字符 + NUL）。
func IfaceName(idx int) string {
	return fmt.Sprintf("fnv-wg%d", idx)
}

// ConfPath 是 wg-quick 使用的配置文件路径（basename 即接口名）。
func ConfPath(profileID string, idx int) string {
	return fmt.Sprintf("%s/%s.conf", ProfileDir(profileID), IfaceName(idx))
}

func sortedPeers(peers []domain.Peer) []domain.Peer {
	out := append([]domain.Peer(nil), peers...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].TunnelIP != out[j].TunnelIP {
			return out[i].TunnelIP.Compare(out[j].TunnelIP) < 0
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// allowedForPeer 返回对端的 AllowedIPs：**恒以对端自身隧道地址 /32 打头**，其后是远端网段（I8）。
//
// 为什么必须先放 /32（这是一次回归修复）：AllowedIPs 决定"哪些目的地址的包被送进这个对端"。
// 站点对端若只写远端子网，对端自己的隧道地址不在列表里 —— 本机发往该对端隧道地址的包
// （包括我们自己的健康探测目标、以及任何以隧道地址为源的通信）就**不会**被送进这个对端，
// 现象是"站点通了但对端 ping 不到自己"。渲染层必须在任何情况下都保留它。
//
// 站点网段：按输入顺序追加、去重、跳过非法前缀（`netip.Prefix.String()` 对无效值返回
// "invalid Prefix"，原样写出会让 wg 拒绝**整份**配置 —— 一个坏对端打挂所有连接）。
// 非法前缀不静默消失：Plan 会把它们作为 warning issue 透出（见 peerCIDRIssues）。
func allowedForPeer(p domain.Peer) []string {
	out := make([]string, 0, len(p.AllowedCIDRs)+1)
	seen := make(map[string]bool, len(p.AllowedCIDRs)+1)
	if p.TunnelIP.IsValid() {
		// 自身地址前缀按**地址族**生成（N3）：IPv4 是 /32，IPv6 是 /128。写死 /32 会让
		// IPv6 隧道地址变成 `2001:db8::1/32` —— 那既不是"对端自己"，还是一个巨大的
		// 前缀（wg 会把整个 2001:db8::/32 送进这个对端）。
		self := p.TunnelIP.String() + "/32"
		if !p.TunnelIP.Is4() {
			self = p.TunnelIP.String() + "/128"
		}
		out = append(out, self)
		seen[self] = true
	}
	for _, c := range p.AllowedCIDRs {
		if !c.IsValid() {
			continue
		}
		key := c.Masked().String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	return out
}

// errInjection 表示某个来自用户/导入的字段里出现了控制字符。
//
// 配置文件最终由 wg-quick（root 权限的 shell 脚本）消费。字段里带 `\n` 就等于
// 往配置里插指令——`PostUp = ...`、`PostDown = ...` 都会被以 root 执行。
// 因此这里 fail-closed，并且不回显字段值（Endpoint/Key 可能是敏感材料）。
var errInjection = errors.New("wireguard: field contains control character")

// hasControlChar 判定是否含控制字符（C0、DEL 与换行）。
func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func requireClean(field, v string) error {
	if hasControlChar(v) {
		return fmt.Errorf("%w: %s", errInjection, field)
	}
	return nil
}

// sanitizeComment 把一段自由文本压成单行注释内容。
//
// 对端名是用户输入，写进 `# name: <x>` 时若含换行，后半段会变成真正的配置指令。
// 这里把所有控制字符替换成空格：名字仍可辨认，但始终留在同一行注释里。
func sanitizeComment(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func dnsLine(addrs []netip.Addr) string {
	parts := make([]string, 0, len(addrs))
	for _, d := range addrs {
		parts = append(parts, d.String())
	}
	return strings.Join(parts, ", ")
}

// RenderServer 生成 wg-quick 可用的服务端配置。纯函数，输出确定。
//
// iface 参数当前未使用：P2 需要按接口名生成 routes（以及按接口下发策略路由 /
// fwmark），签名先保留，调用点不必再改一次。
func RenderServer(spec domain.WGServerSpec, peers []domain.Peer, _ string) (string, error) {
	if !spec.Address.IsValid() {
		return "", errors.New("wireguard: server address invalid")
	}
	if err := requireClean("private key", spec.PrivateKey); err != nil {
		return "", err
	}
	if spec.ListenPort < 1 || spec.ListenPort > 65535 {
		return "", errors.New("wireguard: listen port out of range")
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "Address = %s\n", spec.Address)
	fmt.Fprintf(&b, "ListenPort = %d\n", spec.ListenPort)
	fmt.Fprintf(&b, "PrivateKey = %s\n", spec.PrivateKey)
	if spec.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", spec.MTU)
	}
	if len(spec.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", dnsLine(spec.DNS))
	}
	// 路由权归策略引擎：永远不交给 wg-quick。
	b.WriteString(tableOff)

	for _, p := range sortedPeers(peers) {
		if !p.Enabled || p.RevokedAt != nil {
			continue
		}
		if p.PublicKey == "" {
			continue
		}
		// 先算 AllowedIPs 再决定是否写 [Peer]：没有 AllowedIPs 的对端写出去
		// 会让 wg 拒绝**整份**配置（一个坏对端打挂所有连接）。
		allowed := allowedForPeer(p)
		if len(allowed) == 0 {
			continue
		}
		if err := requireClean("peer public key", p.PublicKey); err != nil {
			return "", err
		}
		if err := requireClean("peer preshared key", p.PresharedKey); err != nil {
			return "", err
		}
		b.WriteString("\n[Peer]\n")
		fmt.Fprintf(&b, "# name: %s\n", sanitizeComment(p.Name))
		// 站点对端在配置里标出来：排障时一眼能区分「设备接入」与「站点互联」
		// （两者的 AllowedIPs 形态不同，但都是 CIDR 列表，只看地址分不出来）。
		// 用注释而不是新键：wg 会拒绝未知键，而 wg-quick 只把它当注释。
		if p.Kind == domain.PeerSite {
			b.WriteString("# kind: site\n")
		}
		fmt.Fprintf(&b, "PublicKey = %s\n", p.PublicKey)
		if p.PresharedKey != "" {
			fmt.Fprintf(&b, "PresharedKey = %s\n", p.PresharedKey)
		}
		fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(allowed, ", "))
	}
	return b.String(), nil
}

// RenderClient 生成客户端配置。Mode 决定 AllowedIPs。
//
// iface 参数当前未使用：P2 需要按接口名生成 routes（客户端侧同样由我方接管路由，
// AllowedIPs 只作"允许哪些对端地址"，不交给 wg-quick 落路由表）。
func RenderClient(spec domain.WGClientSpec, _ string) (string, error) {
	if !spec.Address.IsValid() {
		return "", errors.New("wireguard: client address invalid")
	}
	// 分流模式必须有网段：空列表会渲染出 `AllowedIPs = `，wg 会拒绝**整份**配置
	// （这不是"什么都不走"，而是配置非法）。宁可报错让用户补 CIDR。
	if spec.Mode == domain.WGSplit && len(spec.SplitCIDRs) == 0 {
		return "", errors.New("wireguard: split mode requires at least one CIDR")
	}
	for _, f := range []struct{ name, val string }{
		{"private key", spec.PrivateKey},
		{"peer public key", spec.PeerPublicKey},
		{"preshared key", spec.PresharedKey},
		{"endpoint", spec.Endpoint},
	} {
		if err := requireClean(f.name, f.val); err != nil {
			return "", err
		}
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "Address = %s\n", spec.Address)
	fmt.Fprintf(&b, "PrivateKey = %s\n", spec.PrivateKey)
	if spec.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", spec.MTU)
	}
	if len(spec.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", dnsLine(spec.DNS))
	}
	b.WriteString(tableOff)
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", spec.PeerPublicKey)
	if spec.PresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", spec.PresharedKey)
	}
	fmt.Fprintf(&b, "Endpoint = %s\n", spec.Endpoint)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(clientAllowedIPs(spec), ", "))
	if spec.Keepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", spec.Keepalive)
	}
	return b.String(), nil
}

func clientAllowedIPs(spec domain.WGClientSpec) []string {
	switch spec.Mode {
	case domain.WGFull:
		return []string{"0.0.0.0/0", "::/0"}
	case domain.WGSplit:
		out := make([]string, 0, len(spec.SplitCIDRs))
		for _, c := range spec.SplitCIDRs {
			out = append(out, c.String())
		}
		return out
	default: // lan_only：只允许服务端下发的内网网段
		out := make([]string, 0, len(spec.SplitCIDRs))
		for _, c := range spec.SplitCIDRs {
			out = append(out, c.String())
		}
		if len(out) == 0 {
			if spec.Address.IsValid() {
				out = append(out, spec.Address.Masked().String())
			}
		}
		return out
	}
}

// MustParsePrefixes 便利函数，把 API 请求里的 JSON 字符串数组（如
// ["192.168.50.0/24"]）转成前缀。**保留给 T15 的 createProfile 处理器使用**
// （plan 第 5668 行 `cidrs, err := wireguard.MustParsePrefixes(sp.SplitCIDRs)`），
// 本包内部不消费它。
func MustParsePrefixes(in []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}
