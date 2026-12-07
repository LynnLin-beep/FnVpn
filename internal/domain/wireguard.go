package domain

import (
	"fmt"
	"net/netip"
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

// keyShapeOK 只校验"形状"：44 字符且以 '=' 结尾（32 字节 base64）。
// 它不校验熵、不校验 base64 字符集，也不代表密钥可用 —— 真正的密钥由 wg genkey 产生。
func keyShapeOK(k string) bool {
	if len(k) != 44 || !strings.HasSuffix(k, "=") {
		return false
	}
	return true
}

func endpointOK(ep string) bool {
	i := strings.LastIndex(ep, ":")
	if i <= 0 || i == len(ep)-1 {
		return false
	}
	host, port := ep[:i], ep[i+1:]
	if host == "" {
		return false
	}
	var p int
	if _, err := fmt.Sscanf(port, "%d", &p); err != nil {
		return false
	}
	return p >= 1 && p <= 65535
}
