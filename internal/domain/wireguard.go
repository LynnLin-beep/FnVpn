package domain

import (
	"encoding/base64"
	"net/netip"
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
	NoMasquerade bool         `json:"no_masquerade,omitempty"` // P2 site-to-site 使用，P1 仅存储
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
