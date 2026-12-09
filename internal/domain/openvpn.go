package domain

import (
	"fmt"
	"net/netip"
	"regexp"
)

// OpenVPNServerSpec 是 OpenVPN 服务端规格。
//
// 证书材料在**创建实例时**一次性生成并随 spec 一起加密入库，
// 渲染阶段只是把 PEM 原样写盘 —— 这样 Plan 保持纯函数（同输入同产物），
// 否则每次 Plan 都会生成新密钥，计划哈希与幂等判断全部失效。
type OpenVPNServerSpec struct {
	ListenPort int          `json:"listen_port"`
	Proto      string       `json:"proto"` // udp | tcp
	Network    netip.Prefix `json:"network"`
	ServerAddr netip.Addr   `json:"server_addr"`
	MTU        int          `json:"mtu"`
	DNS        []netip.Addr `json:"dns,omitempty"`
	// PushRoutes 是推给客户端的路由（通常是 NAS 所在局域网），客户端据此回程。
	PushRoutes []netip.Prefix `json:"push_routes,omitempty"`
	// RedirectGateway=true 时下推全流量（客户端所有流量走 VPN）。
	RedirectGateway bool   `json:"redirect_gateway,omitempty"`
	Cipher          string `json:"cipher,omitempty"`
	Keepalive       int    `json:"keepalive,omitempty"`

	// 证书与密钥（PEM / tls-crypt 原文）。只经渲染写盘，绝不进日志与 API 响应。
	// CAKeyPEM 是 CA 私钥：**必须**随 spec 加密保存在库里，否则无法再签发对端证书。
	// 它绝不出现在 Plan 的 Files 里（CA 私钥不落盘），也不进日志与 API 响应。
	CAKeyPEM      string `json:"ca_key_pem"`
	CACertPEM     string `json:"ca_cert_pem"`
	ServerCertPEM string `json:"server_cert_pem"`
	ServerKeyPEM  string `json:"server_key_pem"`
	TLSCryptKey   string `json:"tls_crypt_key"`
}

func (OpenVPNServerSpec) Protocol() Protocol { return ProtoOpenVPN }

var pemBlockRe = regexp.MustCompile(`-----BEGIN [A-Z ]+-----`)

func (s OpenVPNServerSpec) Validate() []Issue {
	var iss []Issue
	if s.ListenPort < 1 || s.ListenPort > 65535 {
		iss = append(iss, errIssue("listen_port", "PORT_RANGE", "监听端口必须在 1-65535", "常用 1194"))
	}
	if s.Proto != "udp" && s.Proto != "tcp" {
		iss = append(iss, errIssue("proto", "PROTO_INVALID", "协议只能是 udp 或 tcp", "移动网络推荐 udp"))
	}
	if !s.Network.IsValid() || !s.Network.Addr().Is4() {
		iss = append(iss, errIssue("network", "PREFIX_INVALID", "服务端网段必须是合法 IPv4 前缀", "例如 10.8.0.0/24"))
	} else if ones := s.Network.Bits(); ones < 8 || ones > 29 {
		iss = append(iss, errIssue("network", "PREFIX_TOO_LARGE", "网段掩码必须在 /8 与 /29 之间", "建议 /24"))
	}
	if !s.ServerAddr.IsValid() || !s.ServerAddr.Is4() {
		iss = append(iss, errIssue("server_addr", "ADDR_INVALID", "服务端地址必须是合法 IPv4", "通常是网段的第一个可用地址"))
	} else if s.Network.IsValid() && !s.Network.Contains(s.ServerAddr) {
		iss = append(iss, errIssue("server_addr", "ADDR_OUTSIDE", "服务端地址必须落在网段内", ""))
	}
	if s.MTU != 0 && (s.MTU < 576 || s.MTU > 1600) {
		iss = append(iss, errIssue("mtu", "MTU_RANGE", "MTU 必须在 576-1600", "默认 1500"))
	}
	if !pemBlockRe.MatchString(s.CAKeyPEM) {
		iss = append(iss, errIssue("ca_key_pem", "KEY_MISSING", "缺少 CA 私钥", "创建实例时会自动生成"))
	}
	if !pemBlockRe.MatchString(s.CACertPEM) {
		iss = append(iss, errIssue("ca_cert_pem", "CERT_MISSING", "缺少 CA 证书", "创建实例时会自动生成"))
	}
	if !pemBlockRe.MatchString(s.ServerCertPEM) {
		iss = append(iss, errIssue("server_cert_pem", "CERT_MISSING", "缺少服务端证书", "创建实例时会自动生成"))
	}
	if !pemBlockRe.MatchString(s.ServerKeyPEM) {
		iss = append(iss, errIssue("server_key_pem", "KEY_MISSING", "缺少服务端私钥", "创建实例时会自动生成"))
	}
	if s.TLSCryptKey == "" {
		iss = append(iss, errIssue("tls_crypt_key", "KEY_MISSING", "缺少 tls-crypt 密钥", "创建实例时会自动生成"))
	}
	return iss
}

// OpenVPNClientSpec 是「连别人的 OpenVPN 服务端」所需的规格（客户端角色）。
type OpenVPNClientSpec struct {
	RemoteHost string `json:"remote_host"`
	RemotePort int    `json:"remote_port"`
	Proto      string `json:"proto"`
	MTU        int    `json:"mtu,omitempty"`
	// 客户端侧地址由服务端分配（topology subnet + pull），因此这里不写死。
	// 客户端**不持有** CA 私钥：它只带自己的证书与 CA 证书。
	CACertPEM     string `json:"ca_cert_pem"`
	ClientCertPEM string `json:"client_cert_pem"`
	ClientKeyPEM  string `json:"client_key_pem"`
	TLSCryptKey   string `json:"tls_crypt_key,omitempty"`
	// RemoteCertTLS=true 时使用 `remote-cert-tls server`（服务端证书必须带 serverAuth）。
	RemoteCertTLS bool         `json:"remote_cert_tls,omitempty"`
	DNS           []netip.Addr `json:"dns,omitempty"`
}

func (OpenVPNClientSpec) Protocol() Protocol { return ProtoOpenVPN }

func (s OpenVPNClientSpec) Validate() []Issue {
	var iss []Issue
	if s.RemoteHost == "" {
		iss = append(iss, errIssue("remote_host", "HOST_REQUIRED", "缺少服务端地址", "域名或 IP"))
	}
	if s.RemotePort < 1 || s.RemotePort > 65535 {
		iss = append(iss, errIssue("remote_port", "PORT_RANGE", "端口必须在 1-65535", "常见 1194"))
	}
	if s.Proto != "udp" && s.Proto != "tcp" {
		iss = append(iss, errIssue("proto", "PROTO_INVALID", "协议只能是 udp 或 tcp", ""))
	}
	if !pemBlockRe.MatchString(s.CACertPEM) {
		iss = append(iss, errIssue("ca_cert_pem", "CERT_MISSING", "缺少 CA 证书", "从服务端获取 .ovpn 后导入"))
	}
	return iss
}

// openvpnDefaultNetwork 给 UI 的默认值：10.8.0.0/24（OpenVPN 社区惯例）。
func OpenVPNDefaultNetwork() netip.Prefix { return netip.MustParsePrefix("10.8.0.0/24") }

// OpenVPNDefaultServerAddr 与 OpenVPNDefaultNetwork 配套。
func OpenVPNDefaultServerAddr() netip.Addr { return netip.MustParseAddr("10.8.0.1") }

func (s OpenVPNServerSpec) String() string {
	return fmt.Sprintf("openvpn/server port=%d network=%s", s.ListenPort, s.Network)
}
