package domain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"
)

type Protocol string

const (
	ProtoWireGuard Protocol = "wireguard"
	ProtoOpenVPN   Protocol = "openvpn"
	ProtoIKEv2     Protocol = "ikev2"
)

type Role string

const (
	RoleServer Role = "server"
	RoleClient Role = "client"
)

type State string

const (
	StateDraft     State = "draft"
	StatePreparing State = "preparing"
	StateUp        State = "up"
	StateDegraded  State = "degraded"
	StateDown      State = "down"
	StateFailed    State = "failed"
)

type PeerKind string

const (
	PeerDevice PeerKind = "device"
	PeerSite   PeerKind = "site"
	PeerUser   PeerKind = "user"
)

// Spec 是协议规格的统一入口。JSON 序列化后由 secrets.Sealer 加密入库。
//
// 注意：Spec 里含有私钥/PSK，调用方不得打印、不得写日志、不得直接放进 API 响应；
// 也刻意不为实现类型提供 String()，避免 %v/%s 把密钥带进日志。
type Spec interface {
	Protocol() Protocol
	Validate() []Issue
}

type Profile struct {
	ID          string
	Name        string
	Protocol    Protocol
	Role        Role
	Enabled     bool
	AutoStart   bool
	BootGuard   bool
	Spec        Spec
	Generation  int64
	Iface       string
	TableID     int
	Mark        uint32
	State       State
	StateReason string
	LastError   string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type Peer struct {
	ID           string
	ProfileID    string
	Name         string
	Kind         PeerKind
	PublicKey    string
	PresharedKey string
	TunnelIP     netip.Addr
	AllowedCIDRs []netip.Prefix
	Enabled      bool
	QuotaBytes   int64
	RevokedAt    *time.Time
	CreatedAt    time.Time
	// CertSerial 是证书型协议（OpenVPN/IKEv2）的对端证书序列号（十六进制）。
	// 吊销/审计都靠它定位到具体那张证书；WireGuard 对端为空。
	CertSerial string
}

// specEnvelope 让 store 层在不知道具体协议类型时也能反序列化。
type specEnvelope struct {
	Protocol Protocol        `json:"protocol"`
	Role     Role            `json:"role"`
	Raw      json.RawMessage `json:"raw"`
}

func EncodeSpec(protocol Protocol, role Role, s Spec) ([]byte, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	return json.Marshal(specEnvelope{Protocol: protocol, Role: role, Raw: raw})
}

// DecodeSpec 只做结构反序列化，不做语义校验：调用方拿到 spec 后必须自己调用
// Validate()。对任何输入都不会 panic —— 解不开就返回错误，未知 protocol+role
// 组合返回 ErrUnsupportedSpec。
func DecodeSpec(blob []byte) (Spec, error) {
	var env specEnvelope
	if err := json.Unmarshal(blob, &env); err != nil {
		return nil, fmt.Errorf("domain: decode spec envelope: %w", err)
	}
	// 缺失 raw、显式 null 都视为不可解码。json.Unmarshal(nil) 会报错，但 "null"
	// 会静默解出零值 spec —— 这里统一挡掉，避免调用方拿到"看似成功"的空规格。
	raw := bytes.TrimSpace(env.Raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, ErrUnsupportedSpec
	}
	switch env.Protocol {
	case ProtoIKEv2:
		switch env.Role {
		case RoleServer:
			var s IKEv2ServerSpec
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, fmt.Errorf("domain: decode ikev2/server spec: %w", err)
			}
			return s, nil
		case RoleClient:
			var s IKEv2ClientSpec
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, fmt.Errorf("domain: decode ikev2/client spec: %w", err)
			}
			return s, nil
		}
		return nil, ErrUnsupportedSpec
	case ProtoOpenVPN:
		switch env.Role {
		case RoleServer:
			var s OpenVPNServerSpec
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, fmt.Errorf("domain: decode openvpn/server spec: %w", err)
			}
			return s, nil
		case RoleClient:
			var s OpenVPNClientSpec
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, fmt.Errorf("domain: decode openvpn/client spec: %w", err)
			}
			return s, nil
		}
		return nil, ErrUnsupportedSpec
	case ProtoWireGuard:
		switch env.Role {
		case RoleServer:
			var s WGServerSpec
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, fmt.Errorf("domain: decode wireguard/server spec: %w", err)
			}
			return s, nil
		case RoleClient:
			var s WGClientSpec
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, fmt.Errorf("domain: decode wireguard/client spec: %w", err)
			}
			return s, nil
		}
	}
	return nil, ErrUnsupportedSpec
}

// DecodeSpecValidated 是 store/driver/API 的推荐入口：解码后立刻校验。
//
// 三种出口：
//   - 解不开（信封坏、载荷坏、未知 protocol+role）→ (nil, nil, err)
//   - 解开了但存在 error 级 issue        → (nil, issues, nil)   ← 不返回"能用"的 spec
//   - 解开了且无 error 级 issue          → (spec, issues, nil)  ← issues 只可能剩 warning
//
// 注意 error 为 nil 不代表规格非法之外的错误不存在：调用方按 `len(issues)`/spec 是否为 nil
// 分支。校验逻辑本身仍是纯函数（Validate），本函数只是把"解码 + 校验"粘在一起，避免调用方
// 漏掉 Validate（DecodeSpec 本身刻意不校验，见其注释）。
func DecodeSpecValidated(blob []byte) (Spec, []Issue, error) {
	s, err := DecodeSpec(blob)
	if err != nil {
		return nil, nil, err
	}
	iss := s.Validate()
	if HasErrors(iss) {
		return nil, iss, nil
	}
	return s, iss, nil
}
