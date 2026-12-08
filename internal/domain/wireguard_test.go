package domain

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// 脱敏摘要：失败信息里**绝不**打印 spec 本体（含 PrivateKey/PeerPublicKey/PresharedKey）。
// 现在 fixture 是假密钥，但这条规则要提前生效 —— 否则将来真实密钥进 fixture 就会进 CI 日志。
func describe(s Spec) string {
	switch v := s.(type) {
	case WGServerSpec:
		return fmt.Sprintf("WGServerSpec{listen_port=%d address=%v mtu=%d dns=%d private_key=***}",
			v.ListenPort, v.Address, v.MTU, len(v.DNS))
	case WGClientSpec:
		return fmt.Sprintf("WGClientSpec{address=%v mtu=%d endpoint=%q mode=%q keepalive=%d cidrs=%d dns=%d private_key=*** peer_public_key=*** preshared_key=***}",
			v.Address, v.MTU, v.Endpoint, v.Mode, v.Keepalive, len(v.SplitCIDRs), len(v.DNS))
	case nil:
		return "<nil>"
	default:
		return fmt.Sprintf("%T{***}", s)
	}
}

// 测试用密钥占位符：44 字符 base64（32 字节）形状合法。
// keyShapeOK 只检查形状（长度 44 + '=' 结尾），不检查熵，这些值不可用于真实链路。
const (
	testPrivKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	testPeerKey = "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA="
	testPSKKey  = "YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODk="
)

func TestTestKeyShapes(t *testing.T) {
	for name, k := range map[string]string{"priv": testPrivKey, "peer": testPeerKey, "psk": testPSKKey} {
		if len(k) != 44 || k[len(k)-1] != '=' {
			t.Fatalf("%s fixture must be 44 chars ending '=', got len=%d", name, len(k))
		}
		raw, err := base64.StdEncoding.DecodeString(k)
		if err != nil {
			t.Fatalf("%s fixture must be valid base64: %v", name, err)
		}
		if len(raw) != 32 {
			t.Fatalf("%s fixture must decode to 32 bytes, got %d", name, len(raw))
		}
	}
}

// b64 返回 n 个字节（内容确定）的标准 base64 编码，用于构造各种长度的密钥样本。
func b64(n int) string {
	buf := make([]byte, n)
	for i := range buf {
		buf[i] = byte(i)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

// TestKeyShapeOK 钉死 keyShapeOK：[F1] 必须是"能解码且恰好 32 字节"，不是"44 字符"。
func TestKeyShapeOK(t *testing.T) {
	tests := []struct {
		name string
		key  string
		want bool
	}{
		{"valid 32 bytes", b64(32), true},
		{"valid 32 bytes fixture", testPrivKey, true},
		{"valid zero-entropy 32 bytes", strings.Repeat("A", 43) + "=", true},
		{"empty", "", false},
		{"44 chars but not base64", strings.Repeat("!", 44), false},
		{"44 chars, '=' inside garbage", strings.Repeat("!", 43) + "=", false},
		{"44 chars base64 but 16 bytes", "Zm9vYmFyYmF6cXV1eA==", false},
		{"44 chars base64 but 31 bytes", b64(31), false},
		{"44 chars base64 but 33 bytes", b64(33), false},
		{"one char short", b64(32)[:43], false},
		{"one char long", b64(32) + "A", false},
		{"raw private key bytes, not base64", "0123456789abcdef0123456789abcdef", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := keyShapeOK(tc.key); got != tc.want {
				t.Fatalf("keyShapeOK(len=%d) = %v, want %v", len(tc.key), got, tc.want)
			}
		})
	}
}

// TestEndpointOK 钉死 endpointOK：[F2] 端口必须整串是十进制数字，垃圾后缀/正号/空白一律拒绝。
// IPv6 字面量仅支持方括号形式（[::1]:51820）；裸 IPv6 因与 host:port 有歧义而拒绝。
func TestEndpointOK(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		want     bool
	}{
		{"domain", "vpn.example.com:51820", true},
		{"ipv4", "203.0.113.7:51820", true},
		{"port low bound", "vpn.example.com:1", true},
		{"port high bound", "vpn.example.com:65535", true},
		{"bracketed ipv6", "[::1]:51820", true},
		{"bracketed ipv6 full", "[2001:db8::1]:51820", true},
		{"port with junk suffix", "vpn.example.com:51820junk", false},
		{"port with plus", "vpn.example.com:+51820", false},
		{"port with leading space", "vpn.example.com: 51820", false},
		{"port with trailing space", "vpn.example.com:51820 ", false},
		{"host with leading space", " vpn.example.com:51820", false},
		{"host with trailing space", "vpn.example.com :51820", false},
		{"host with slash", "vpn.example.com/path:51820", false},
		{"no port", "vpn.example.com", false},
		{"empty port", "vpn.example.com:", false},
		{"empty host", ":51820", false},
		{"port zero", "vpn.example.com:0", false},
		{"port too big", "vpn.example.com:65536", false},
		{"port negative", "vpn.example.com:-1", false},
		{"port hex", "vpn.example.com:0x14", false},
		{"bare ipv6", "::1:51820", false},
		{"bracketed empty", "[]:51820", false},
		{"bracketed nonsense", "[not-an-ip]:51820", false},
		{"half bracketed open", "[::1:51820", false},
		{"half bracketed close", "::1]:51820", false},
		{"empty", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := endpointOK(tc.endpoint); got != tc.want {
				t.Fatalf("endpointOK(%q) = %v, want %v", tc.endpoint, got, tc.want)
			}
		})
	}
}

// TestWGServerSpecIssueCodes [F3] 把服务端 5 个 Code 全部钉住：任何一个被改名都会红。
func TestWGServerSpecIssueCodes(t *testing.T) {
	tests := []struct {
		name string
		edit func(*WGServerSpec)
		code string
	}{
		{"port zero", func(s *WGServerSpec) { s.ListenPort = 0 }, "PORT_RANGE"},
		{"port negative", func(s *WGServerSpec) { s.ListenPort = -1 }, "PORT_RANGE"},
		{"port too big", func(s *WGServerSpec) { s.ListenPort = 65536 }, "PORT_RANGE"},
		{"prefix zero", func(s *WGServerSpec) { s.Address = netip.Prefix{} }, "PREFIX_INVALID"},
		{"prefix ipv6", func(s *WGServerSpec) { s.Address = netip.MustParsePrefix("fd00::1/64") }, "PREFIX_INVALID"},
		{"prefix too wide", func(s *WGServerSpec) { s.Address = netip.MustParsePrefix("10.0.0.0/7") }, "PREFIX_TOO_LARGE"},
		{"prefix too narrow", func(s *WGServerSpec) { s.Address = netip.MustParsePrefix("10.181.0.1/31") }, "PREFIX_TOO_LARGE"},
		{"mtu low", func(s *WGServerSpec) { s.MTU = 575 }, "MTU_RANGE"},
		{"mtu high", func(s *WGServerSpec) { s.MTU = 1601 }, "MTU_RANGE"},
		{"mtu zero", func(s *WGServerSpec) { s.MTU = 0 }, "MTU_RANGE"},
		{"empty key", func(s *WGServerSpec) { s.PrivateKey = "" }, "KEY_INVALID"},
		{"short key", func(s *WGServerSpec) { s.PrivateKey = "short" }, "KEY_INVALID"},
		{"44 non-base64 key", func(s *WGServerSpec) { s.PrivateKey = strings.Repeat("!", 44) }, "KEY_INVALID"},
		{"key decodes to 31 bytes", func(s *WGServerSpec) { s.PrivateKey = b64(31) }, "KEY_INVALID"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := validServerSpec()
			tc.edit(&s)
			for _, i := range s.Validate() {
				if i.Code == tc.code && i.Severity == SeverityError && i.Field != "" {
					return
				}
			}
			t.Fatalf("want error code %s (non-empty Field), got %d issue(s): %v", tc.code, len(s.Validate()), issueCodes(s.Validate()))
		})
	}
}

// TestWGServerSpecAcceptedVariants 服务端合法边界值不得被误判。
func TestWGServerSpecAcceptedVariants(t *testing.T) {
	tests := []struct {
		name string
		edit func(*WGServerSpec)
	}{
		{"port low bound", func(s *WGServerSpec) { s.ListenPort = 1 }},
		{"port high bound", func(s *WGServerSpec) { s.ListenPort = 65535 }},
		{"mtu low bound", func(s *WGServerSpec) { s.MTU = 576 }},
		{"mtu high bound", func(s *WGServerSpec) { s.MTU = 1600 }},
		{"prefix /8", func(s *WGServerSpec) { s.Address = netip.MustParsePrefix("10.181.0.1/8") }},
		{"prefix /30", func(s *WGServerSpec) { s.Address = netip.MustParsePrefix("10.181.0.1/30") }},
		{"no dns", func(s *WGServerSpec) { s.DNS = nil }},
		{"keyword-shaped key ok", func(s *WGServerSpec) { s.PrivateKey = b64(32) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := validServerSpec()
			tc.edit(&s)
			if iss := s.Validate(); HasErrors(iss) {
				t.Fatalf("expected ok, got codes %v", issueCodes(iss))
			}
		})
	}
}

// issueCodes 只取 Code 列表：失败信息里不出现 Message/Hint 之外的东西，也不打印 spec。
func issueCodes(iss []Issue) []string {
	out := make([]string, 0, len(iss))
	for _, i := range iss {
		out = append(out, i.Code)
	}
	return out
}

func TestWGServerSpecValidate(t *testing.T) {
	good := WGServerSpec{
		ListenPort: 51820,
		Address:    netip.MustParsePrefix("10.181.0.1/24"),
		MTU:        1420,
		PrivateKey: testPrivKey,
	}
	if iss := good.Validate(); HasErrors(iss) {
		t.Fatalf("expected ok, got codes %v", issueCodes(iss))
	}

	bad := WGServerSpec{ListenPort: 0, Address: netip.MustParsePrefix("10.0.0.0/7"), MTU: 100}
	iss := bad.Validate()
	if !HasErrors(iss) {
		t.Fatal("expected errors")
	}
	codes := map[string]bool{}
	for _, i := range iss {
		codes[i.Code] = true
	}
	for _, want := range []string{"PORT_RANGE", "PREFIX_TOO_LARGE", "MTU_RANGE"} {
		if !codes[want] {
			t.Fatalf("missing code %s in %+v", want, iss)
		}
	}
}

// TestWGServerSpecPrefixBoundary 钉死服务端掩码边界：/8 与 /30 合法，/7 与 /31 拒绝。
func TestWGServerSpecPrefixBoundary(t *testing.T) {
	tests := []struct {
		address     string
		wantTooWide bool
	}{
		{"10.0.0.0/7", true},
		{"10.181.0.1/8", false},
		{"10.181.0.1/24", false},
		{"10.181.0.1/30", false},
		{"10.181.0.1/31", true},
	}
	for _, tc := range tests {
		t.Run(tc.address, func(t *testing.T) {
			s := WGServerSpec{
				ListenPort: 51820,
				Address:    netip.MustParsePrefix(tc.address),
				MTU:        1420,
				PrivateKey: testPrivKey,
			}
			var got bool
			for _, i := range s.Validate() {
				if i.Code == "PREFIX_TOO_LARGE" {
					got = true
				}
			}
			if got != tc.wantTooWide {
				t.Fatalf("PREFIX_TOO_LARGE=%v, want %v", got, tc.wantTooWide)
			}
		})
	}
}

func TestWGClientSpecValidateAndMode(t *testing.T) {
	s := WGClientSpec{
		Address:       netip.MustParsePrefix("10.181.0.2/24"),
		MTU:           1420,
		PrivateKey:    testPrivKey,
		PeerPublicKey: testPeerKey,
		Endpoint:      "vpn.example.com:51820",
		Mode:          WGSplit,
		SplitCIDRs:    []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")},
	}
	if iss := s.Validate(); HasErrors(iss) {
		t.Fatalf("expected ok: %+v", iss)
	}

	s.Mode = WGSplit
	s.SplitCIDRs = nil
	if iss := s.Validate(); !HasErrors(iss) {
		t.Fatal("split mode without cidrs must fail")
	}

	s.Mode = WGFull
	s.SplitCIDRs = nil
	if iss := s.Validate(); HasErrors(iss) {
		t.Fatalf("full mode ok: %+v", iss)
	}
}

func baseClient() WGClientSpec {
	return WGClientSpec{
		Address:       netip.MustParsePrefix("10.181.0.2/24"),
		MTU:           1420,
		PrivateKey:    testPrivKey,
		PeerPublicKey: testPeerKey,
		Endpoint:      "vpn.example.com:51820",
		Keepalive:     25,
		Mode:          WGFull,
	}
}

func TestWGClientSpecBaselineIsValid(t *testing.T) {
	if iss := baseClient().Validate(); HasErrors(iss) {
		t.Fatalf("baseline client spec must be valid, got codes %v", issueCodes(iss))
	}
}

// TestWGClientSpecIssueCodes 逐个字段钉死稳定错误码（后续 API/UI 按 Code 分支）。
func TestWGClientSpecIssueCodes(t *testing.T) {
	tests := []struct {
		name string
		edit func(*WGClientSpec)
		code string
	}{
		{"ipv6 address", func(s *WGClientSpec) { s.Address = netip.MustParsePrefix("fd00::2/64") }, "PREFIX_INVALID"},
		{"zero address", func(s *WGClientSpec) { s.Address = netip.Prefix{} }, "PREFIX_INVALID"},
		{"mtu low", func(s *WGClientSpec) { s.MTU = 575 }, "MTU_RANGE"},
		{"mtu high", func(s *WGClientSpec) { s.MTU = 1601 }, "MTU_RANGE"},
		{"private key", func(s *WGClientSpec) { s.PrivateKey = "short" }, "KEY_INVALID"},
		{"peer public key", func(s *WGClientSpec) { s.PeerPublicKey = "" }, "KEY_INVALID"},
		{"preshared key", func(s *WGClientSpec) { s.PresharedKey = "notbase64" }, "KEY_INVALID"},
		{"endpoint no port", func(s *WGClientSpec) { s.Endpoint = "vpn.example.com" }, "ENDPOINT_INVALID"},
		{"endpoint empty port", func(s *WGClientSpec) { s.Endpoint = "vpn.example.com:" }, "ENDPOINT_INVALID"},
		{"endpoint empty host", func(s *WGClientSpec) { s.Endpoint = ":51820" }, "ENDPOINT_INVALID"},
		{"endpoint port too big", func(s *WGClientSpec) { s.Endpoint = "vpn.example.com:70000" }, "ENDPOINT_INVALID"},
		{"endpoint port zero", func(s *WGClientSpec) { s.Endpoint = "vpn.example.com:0" }, "ENDPOINT_INVALID"},
		{"mode invalid", func(s *WGClientSpec) { s.Mode = "weird" }, "MODE_INVALID"},
		{"mode empty", func(s *WGClientSpec) { s.Mode = "" }, "MODE_INVALID"},
		{"split empty", func(s *WGClientSpec) { s.Mode = WGSplit }, "SPLIT_EMPTY"},
		{"keepalive negative", func(s *WGClientSpec) { s.Keepalive = -1 }, "KEEPALIVE_RANGE"},
		{"keepalive too big", func(s *WGClientSpec) { s.Keepalive = 3601 }, "KEEPALIVE_RANGE"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := baseClient()
			tc.edit(&s)
			iss := s.Validate()
			for _, i := range iss {
				if i.Code == tc.code && i.Severity == SeverityError && i.Field != "" {
					return
				}
			}
			t.Fatalf("want error code %s (non-empty Field), got codes %v", tc.code, issueCodes(iss))
		})
	}
}

// TestWGClientSpecAcceptedVariants 覆盖合法边界值，避免把边界值误判为错误。
func TestWGClientSpecAcceptedVariants(t *testing.T) {
	tests := []struct {
		name string
		edit func(*WGClientSpec)
	}{
		{"keepalive zero", func(s *WGClientSpec) { s.Keepalive = 0 }},
		{"keepalive max", func(s *WGClientSpec) { s.Keepalive = 3600 }},
		{"mtu low bound", func(s *WGClientSpec) { s.MTU = 576 }},
		{"mtu high bound", func(s *WGClientSpec) { s.MTU = 1600 }},
		{"endpoint port low bound", func(s *WGClientSpec) { s.Endpoint = "vpn.example.com:1" }},
		{"endpoint port high bound", func(s *WGClientSpec) { s.Endpoint = "vpn.example.com:65535" }},
		{"endpoint ipv4", func(s *WGClientSpec) { s.Endpoint = "203.0.113.7:51820" }},
		{"preshared key set", func(s *WGClientSpec) { s.PresharedKey = testPSKKey }},
		{"lan only mode", func(s *WGClientSpec) { s.Mode = WGLanOnly }},
		{"split with cidrs", func(s *WGClientSpec) {
			s.Mode = WGSplit
			s.SplitCIDRs = []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24"), netip.MustParsePrefix("fd00::/64")}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := baseClient()
			tc.edit(&s)
			if iss := s.Validate(); HasErrors(iss) {
				t.Fatalf("expected ok, got codes %v", issueCodes(iss))
			}
		})
	}
}

func validServerSpec() WGServerSpec {
	return WGServerSpec{
		ListenPort:   51820,
		Address:      netip.MustParsePrefix("10.181.0.1/24"),
		MTU:          1420,
		DNS:          []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("10.181.0.1")},
		PrivateKey:   testPrivKey,
		NoMasquerade: true,
	}
}

func validClientSpec() WGClientSpec {
	return WGClientSpec{
		Address:       netip.MustParsePrefix("10.181.0.2/24"),
		MTU:           1420,
		PrivateKey:    testPrivKey,
		PeerPublicKey: testPeerKey,
		PresharedKey:  testPSKKey,
		Endpoint:      "vpn.example.com:51820",
		Keepalive:     25,
		Mode:          WGSplit,
		SplitCIDRs:    []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")},
		DNS:           []netip.Addr{netip.MustParseAddr("1.1.1.1")},
	}
}

// TestSpecInterface 确认两种规格都实现 Spec（生产代码依赖该接口存取规格）。
func TestSpecInterface(t *testing.T) {
	var (
		_ Spec = WGServerSpec{}
		_ Spec = WGClientSpec{}
	)
	if got := (WGServerSpec{}).Protocol(); got != ProtoWireGuard {
		t.Fatalf("server protocol = %q", got)
	}
	if got := (WGClientSpec{}).Protocol(); got != ProtoWireGuard {
		t.Fatalf("client protocol = %q", got)
	}
}

// TestSpecRoundTrip 三种规格组合的编解码往返一致性。
func TestSpecRoundTrip(t *testing.T) {
	tests := []struct {
		name     string
		protocol Protocol
		role     Role
		spec     Spec
	}{
		{"wireguard server", ProtoWireGuard, RoleServer, validServerSpec()},
		{"wireguard client", ProtoWireGuard, RoleClient, validClientSpec()},
		{"wireguard client minimal", ProtoWireGuard, RoleClient, WGClientSpec{
			Address:       netip.MustParsePrefix("10.181.0.9/24"),
			MTU:           1280,
			PrivateKey:    testPrivKey,
			PeerPublicKey: testPeerKey,
			Endpoint:      "203.0.113.7:51820",
			Mode:          WGFull,
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			blob, err := EncodeSpec(tc.protocol, tc.role, tc.spec)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			got, err := DecodeSpec(blob)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !reflect.DeepEqual(got, tc.spec) {
				t.Fatalf("round-trip mismatch:\n got: %s\nwant: %s", describe(got), describe(tc.spec))
			}
			if got.Protocol() != ProtoWireGuard {
				t.Fatalf("decoded protocol = %q", got.Protocol())
			}
		})
	}
}

// TestDecodeSpecUnsupportedCombination 未知 protocol+role 组合必须是 ErrUnsupportedSpec。
func TestDecodeSpecUnsupportedCombination(t *testing.T) {
	tests := []struct {
		name     string
		protocol Protocol
		role     Role
		spec     Spec
	}{
		{"openvpn server", ProtoOpenVPN, RoleServer, validServerSpec()},
		{"openvpn client", ProtoOpenVPN, RoleClient, validClientSpec()},
		{"ikev2 server", ProtoIKEv2, RoleServer, validServerSpec()},
		{"ikev2 client", ProtoIKEv2, RoleClient, validClientSpec()},
		{"wireguard empty role", ProtoWireGuard, "", validServerSpec()},
		{"wireguard unknown role", ProtoWireGuard, "gateway", validClientSpec()},
		{"empty protocol", "", RoleServer, validServerSpec()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			blob, err := EncodeSpec(tc.protocol, tc.role, tc.spec)
			if err != nil {
				t.Fatalf("encode must tolerate unknown combos: %v", err)
			}
			got, err := DecodeSpec(blob)
			if !errors.Is(err, ErrUnsupportedSpec) {
				t.Fatalf("err = %v, want ErrUnsupportedSpec", err)
			}
			if got != nil {
				t.Fatalf("got %s, want nil", describe(got))
			}
		})
	}
}

// TestEncodeSpecStructuralOnly 编码只管结构：非法规格不会被拒绝也不会 panic，
// 有效性由 Validate() 负责（与 DecodeSpec 的边界一致）。
// 实测：netip.Prefix 零值在当前工具链下序列化为 ""（不报错），解码后仍是非法零值。
func TestEncodeSpecStructuralOnly(t *testing.T) {
	blob, err := EncodeSpec(ProtoWireGuard, RoleServer, WGServerSpec{})
	if err != nil {
		t.Fatalf("encode must not reject invalid spec: %v", err)
	}
	got, err := DecodeSpec(blob)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	s, ok := got.(WGServerSpec)
	if !ok {
		t.Fatalf("got %T", got)
	}
	if s.Address.IsValid() {
		t.Fatalf("zero prefix must stay invalid, got %v", s.Address)
	}
	if !HasErrors(s.Validate()) {
		t.Fatal("invalid spec must fail Validate")
	}
}

// TestDecodeSpecMalformedInput 畸形输入一律返回错误，绝不 panic，也绝不返回半成品。
func TestDecodeSpecMalformedInput(t *testing.T) {
	inputs := []string{
		``,
		`   `,
		`not json`,
		`[]`,
		`123`,
		`"str"`,
		`null`,
		`{"protocol":"wireguard","role":"server"}`,
		`{"protocol":"wireguard","role":"server","raw":null}`,
		`{"protocol":"wireguard","role":"server","raw":""}`,
		`{"protocol":"wireguard","role":"server","raw":"str"}`,
		`{"protocol":"wireguard","role":"server","raw":123}`,
		`{"protocol":"wireguard","role":"client","raw":{"address":"bogus"}}`,
		`{"protocol":"wireguard","role":"client","raw":{"address":123}}`,
		`{"protocol":"wireguard","role":"client","raw":{"mtu":"big"}}`,
		`{"protocol":123,"role":"server","raw":{}}`,
	}
	for i, in := range inputs {
		t.Run(fmt.Sprintf("case-%02d", i), func(t *testing.T) {
			got, err := DecodeSpec([]byte(in))
			if err == nil {
				t.Fatalf("DecodeSpec(%q) must error, got %s", in, describe(got))
			}
			if got != nil {
				t.Fatalf("DecodeSpec(%q) returned spec %s alongside error", in, describe(got))
			}
		})
	}
}

// TestDecodeSpecStructuralOnly 记录 DecodeSpec 的边界：只做反序列化，不做语义校验。
// 空对象解出零值 spec 且不报错 —— 调用方必须自己调用 Validate()。
func TestDecodeSpecStructuralOnly(t *testing.T) {
	got, err := DecodeSpec([]byte(`{"protocol":"wireguard","role":"server","raw":{}}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	s, ok := got.(WGServerSpec)
	if !ok {
		t.Fatalf("got %T", got)
	}
	if !HasErrors(s.Validate()) {
		t.Fatal("zero-value spec must fail Validate; decode must not pretend validity")
	}
}

// TestDecodeSpecValidated [F5] 解码 + 校验的粘合入口：三种出口分别钉住。
func TestDecodeSpecValidated(t *testing.T) {
	t.Run("valid server blob", func(t *testing.T) {
		want := validServerSpec()
		blob, err := EncodeSpec(ProtoWireGuard, RoleServer, want)
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		got, iss, err := DecodeSpecValidated(blob)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(iss) != 0 {
			t.Fatalf("want no issues, got codes %v", issueCodes(iss))
		}
		if got == nil {
			t.Fatal("want spec, got nil")
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("mismatch:\n got: %s\nwant: %s", describe(got), describe(want))
		}
	})

	t.Run("valid client blob", func(t *testing.T) {
		want := validClientSpec()
		blob, err := EncodeSpec(ProtoWireGuard, RoleClient, want)
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		got, iss, err := DecodeSpecValidated(blob)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(iss) != 0 {
			t.Fatalf("want no issues, got codes %v", issueCodes(iss))
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("mismatch:\n got: %s\nwant: %s", describe(got), describe(want))
		}
	})

	t.Run("corrupt blob", func(t *testing.T) {
		for _, in := range []string{"", "not json", `{"protocol":"wireguard"}`, `{"protocol":"wireguard","role":"client","raw":{"address":"bogus"}}`} {
			got, iss, err := DecodeSpecValidated([]byte(in))
			if err == nil {
				t.Fatalf("DecodeSpecValidated(%q) must error", in)
			}
			if got != nil || iss != nil {
				t.Fatalf("DecodeSpecValidated(%q) = %s / %v, want nil / nil", in, describe(got), issueCodes(iss))
			}
		}
	})

	t.Run("unsupported combination", func(t *testing.T) {
		blob, err := EncodeSpec(ProtoOpenVPN, RoleServer, validServerSpec())
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		got, iss, err := DecodeSpecValidated(blob)
		if !errors.Is(err, ErrUnsupportedSpec) {
			t.Fatalf("err = %v, want ErrUnsupportedSpec", err)
		}
		if got != nil || iss != nil {
			t.Fatalf("want nil / nil, got %s / %v", describe(got), issueCodes(iss))
		}
	})

	t.Run("decodes but invalid spec", func(t *testing.T) {
		bad := validServerSpec()
		bad.ListenPort = 0
		bad.MTU = 100
		blob, err := EncodeSpec(ProtoWireGuard, RoleServer, bad)
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		got, iss, err := DecodeSpecValidated(blob)
		if err != nil {
			t.Fatalf("decode error must be nil for a structurally valid blob, got %v", err)
		}
		if got != nil {
			t.Fatalf("must not return a usable spec, got %s", describe(got))
		}
		if !HasErrors(iss) {
			t.Fatalf("want error-level issues, got codes %v", issueCodes(iss))
		}
		codes := map[string]bool{}
		for _, i := range iss {
			codes[i.Code] = true
		}
		for _, want := range []string{"PORT_RANGE", "MTU_RANGE"} {
			if !codes[want] {
				t.Fatalf("missing code %s, got %v", want, issueCodes(iss))
			}
		}
	})

	t.Run("decodes to zero-value spec", func(t *testing.T) {
		got, iss, err := DecodeSpecValidated([]byte(`{"protocol":"wireguard","role":"server","raw":{}}`))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != nil {
			t.Fatalf("must not return zero-value spec as usable, got %s", describe(got))
		}
		for _, want := range []string{"PORT_RANGE", "PREFIX_INVALID", "MTU_RANGE", "KEY_INVALID"} {
			found := false
			for _, i := range iss {
				if i.Code == want {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing code %s, got %v", want, issueCodes(iss))
			}
		}
	})
}

// TestDecodeSpecNeverPanics 任意随机字节 + 合法 blob 的随机截断/翻转都不得 panic。
func TestDecodeSpecNeverPanics(t *testing.T) {
	valid, err := EncodeSpec(ProtoWireGuard, RoleClient, validClientSpec())
	if err != nil {
		t.Fatalf("encode fixture: %v", err)
	}
	const cases = 600
	rnd := rand.New(rand.NewSource(20261207))
	for i := 0; i < cases; i++ {
		var blob []byte
		switch i % 3 {
		case 0: // 纯随机字节
			blob = make([]byte, rnd.Intn(96))
			for j := range blob {
				blob[j] = byte(rnd.Intn(256))
			}
		case 1: // 合法 blob 随机截断
			blob = valid[:rnd.Intn(len(valid)+1)]
		case 2: // 合法 blob 随机位翻转
			blob = append([]byte(nil), valid...)
			for k := 0; k < 1+rnd.Intn(4); k++ {
				blob[rnd.Intn(len(blob))] ^= byte(1 << uint(rnd.Intn(8)))
			}
		}
		t.Run(fmt.Sprintf("case-%03d", i), func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("DecodeSpec panicked on %x: %v", blob, r)
				}
			}()
			_, _ = DecodeSpec(blob)
		})
	}
}

// FuzzDecodeSpec 作为 go test 的种子语料常驻；-fuzz 时可继续扩展。
func FuzzDecodeSpec(f *testing.F) {
	valid, err := EncodeSpec(ProtoWireGuard, RoleServer, validServerSpec())
	if err != nil {
		f.Fatalf("encode seed: %v", err)
	}
	for _, seed := range [][]byte{
		[]byte(nil),
		[]byte(``),
		[]byte(`null`),
		[]byte(`{"protocol":"wireguard","role":"client","raw":{}}`),
		[]byte(`{"protocol":"openvpn","role":"server","raw":{}}`),
		valid,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, blob []byte) {
		got, err := DecodeSpec(blob)
		if err != nil && got != nil {
			t.Fatalf("spec returned alongside error: %s / %v", describe(got), err)
		}
		if err == nil && got == nil {
			t.Fatal("nil spec returned with nil error")
		}
	})
}

func TestIssueHelperSemantics(t *testing.T) {
	if HasErrors(nil) {
		t.Fatal("nil issues has no errors")
	}
	if HasErrors([]Issue{{Code: "X", Severity: SeverityWarning}}) {
		t.Fatal("warning-only must not count as error")
	}
	if !HasErrors([]Issue{{Code: "X", Severity: SeverityWarning}, {Code: "Y", Severity: SeverityError}}) {
		t.Fatal("error among warnings must count")
	}
	i := errIssue("field", "CODE", "msg", "hint")
	if i.Severity != SeverityError || i.Field != "field" || i.Code != "CODE" || i.Message != "msg" || i.Hint != "hint" {
		t.Fatalf("errIssue shape: %+v", i)
	}
}

// TestIssueJSONShape 钉死 API 契约：hint 为空时不出现在 JSON 里，其余字段恒在。
func TestIssueJSONShape(t *testing.T) {
	b, err := json.Marshal(Issue{Field: "mtu", Code: "MTU_RANGE", Severity: SeverityError, Message: "bad"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, k := range []string{"field", "code", "severity", "message"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("missing key %q in %s", k, b)
		}
	}
	if _, ok := m["hint"]; ok {
		t.Fatalf("empty hint must be omitted: %s", b)
	}
}

// TestDomainTypesDoNotImplementStringer 守住硬约束：私钥/PSK 不得经由 Stringer 进入日志。
func TestDomainTypesDoNotImplementStringer(t *testing.T) {
	if _, ok := any(WGServerSpec{}).(fmt.Stringer); ok {
		t.Fatal("WGServerSpec must not implement fmt.Stringer (private key leak risk)")
	}
	if _, ok := any(WGClientSpec{}).(fmt.Stringer); ok {
		t.Fatal("WGClientSpec must not implement fmt.Stringer (private key leak risk)")
	}
	if _, ok := any(Profile{}).(fmt.Stringer); ok {
		t.Fatal("Profile must not implement fmt.Stringer (spec leak risk)")
	}
	if _, ok := any(Peer{}).(fmt.Stringer); ok {
		t.Fatal("Peer must not implement fmt.Stringer (psk leak risk)")
	}
}

// TestDomainConstants 钉死对外字符串取值（DB 与 API 均按字面量持久化/比较）。
func TestDomainConstants(t *testing.T) {
	pairs := map[string]string{
		"ProtoWireGuard":  string(ProtoWireGuard),
		"ProtoOpenVPN":    string(ProtoOpenVPN),
		"ProtoIKEv2":      string(ProtoIKEv2),
		"RoleServer":      string(RoleServer),
		"RoleClient":      string(RoleClient),
		"StateDraft":      string(StateDraft),
		"StatePreparing":  string(StatePreparing),
		"StateUp":         string(StateUp),
		"StateDegraded":   string(StateDegraded),
		"StateDown":       string(StateDown),
		"StateFailed":     string(StateFailed),
		"PeerDevice":      string(PeerDevice),
		"PeerSite":        string(PeerSite),
		"PeerUser":        string(PeerUser),
		"WGFull":          string(WGFull),
		"WGSplit":         string(WGSplit),
		"WGLanOnly":       string(WGLanOnly),
		"SeverityError":   string(SeverityError),
		"SeverityWarning": string(SeverityWarning),
	}
	want := map[string]string{
		"ProtoWireGuard":  "wireguard",
		"ProtoOpenVPN":    "openvpn",
		"ProtoIKEv2":      "ikev2",
		"RoleServer":      "server",
		"RoleClient":      "client",
		"StateDraft":      "draft",
		"StatePreparing":  "preparing",
		"StateUp":         "up",
		"StateDegraded":   "degraded",
		"StateDown":       "down",
		"StateFailed":     "failed",
		"PeerDevice":      "device",
		"PeerSite":        "site",
		"PeerUser":        "user",
		"WGFull":          "full",
		"WGSplit":         "split",
		"WGLanOnly":       "lan_only",
		"SeverityError":   "error",
		"SeverityWarning": "warning",
	}
	for k, v := range want {
		if pairs[k] != v {
			t.Fatalf("%s = %q, want %q", k, pairs[k], v)
		}
	}
}
