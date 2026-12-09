package domain

import (
	"fmt"
	"net/netip"
)

// IKEv2ServerSpec 是 IKEv2（strongSwan）服务端规格。
//
// 选型说明：以 **PSK + 虚拟 IP 池** 起步，而不是先做证书链。
//   - 证书链（EAP-TLS）需要给每台客户端装客户端证书，手机端体验很差；
//   - PSK 模式下用户只需"服务器地址 + 用户名 + 预共享密钥"，与家用 NAS 的场景匹配；
//   - strongSwan 一条 swanctl 配置即可承载全部对端（secrets 按 identity 区分），
//     因此 Plan 拿到 peers 后一次渲染完成，不需要 per-peer 文件。
//
// 规格里的 PSK 是**服务端默认密钥**（可选）；对端各自的密钥存放在 peer 的
// preshared_key（同样是 Sealer 密文），两者都会写进 swanctl 的 secrets 段。
type IKEv2ServerSpec struct {
	// LocalID 是本机在 IKE 里的身份（域名或 IP）。客户端配置里填的就是它。
	LocalID  string       `json:"local_id"`
	PoolCIDR netip.Prefix `json:"pool_cidr"`
	// LocalNetworks 是允许客户端访问的本机网段（NAS 所在局域网）。
	LocalNetworks []netip.Prefix `json:"local_networks,omitempty"`
	DNS           []netip.Addr   `json:"dns,omitempty"`
	// Proposal 是 IKE/CHILD 的加密套件；留空用默认值（见 driver 的 defaultProposal）。
	Proposal string `json:"proposal,omitempty"`
	// PSK 是默认预共享密钥（可空：那就只认对端各自的密钥）。
	PSK string `json:"psk,omitempty"`
}

func (IKEv2ServerSpec) Protocol() Protocol { return ProtoIKEv2 }

func (s IKEv2ServerSpec) Validate() []Issue {
	var iss []Issue
	if s.LocalID == "" {
		iss = append(iss, errIssue("local_id", "ID_REQUIRED", "缺少本机 IKE 身份", "填 NAS 的域名或公网 IP"))
	}
	if !s.PoolCIDR.IsValid() || !s.PoolCIDR.Addr().Is4() {
		iss = append(iss, errIssue("pool_cidr", "PREFIX_INVALID", "虚拟 IP 池必须是合法 IPv4 前缀", "例如 10.20.0.0/24"))
	} else if ones := s.PoolCIDR.Bits(); ones < 8 || ones > 29 {
		iss = append(iss, errIssue("pool_cidr", "PREFIX_TOO_LARGE", "IP 池掩码必须在 /8 与 /29 之间", "建议 /24"))
	}
	for _, n := range s.LocalNetworks {
		if !n.IsValid() || !n.Addr().Is4() {
			iss = append(iss, errIssue("local_networks", "PREFIX_INVALID", "本机网段必须是合法 IPv4 前缀", "例如 192.168.1.0/24"))
		}
	}
	return iss
}

// IKEv2ClientSpec 是"连别人的 IKEv2 服务端"所需的规格。
type IKEv2ClientSpec struct {
	RemoteAddr string `json:"remote_addr"`
	RemoteID   string `json:"remote_id"`
	LocalID    string `json:"local_id"`
	PSK        string `json:"psk"`
}

func (IKEv2ClientSpec) Protocol() Protocol { return ProtoIKEv2 }

func (s IKEv2ClientSpec) Validate() []Issue {
	var iss []Issue
	if s.RemoteAddr == "" {
		iss = append(iss, errIssue("remote_addr", "ADDR_REQUIRED", "缺少服务端地址", "域名或 IP"))
	}
	if s.PSK == "" {
		iss = append(iss, errIssue("psk", "KEY_MISSING", "缺少预共享密钥", ""))
	}
	return iss
}

func (s IKEv2ServerSpec) String() string {
	return fmt.Sprintf("ikev2/server id=%s pool=%s", s.LocalID, s.PoolCIDR)
}
