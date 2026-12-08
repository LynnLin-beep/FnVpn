package wireguard

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

const sampleConf = `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.181.0.2/24
DNS = 10.181.0.1

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
PresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
Endpoint = vpn.example.com:51820
AllowedIPs = 10.181.0.0/24, 192.168.50.0/24
PersistentKeepalive = 25
`

func TestParseClientConfFull(t *testing.T) {
	spec, iss, err := ParseClientConf([]byte(sampleConf), "公司")
	if err != nil {
		t.Fatal(err)
	}
	if domain.HasErrors(iss) {
		t.Fatalf("unexpected errors: %+v", iss)
	}
	if spec.Address.String() != "10.181.0.2/24" {
		t.Fatalf("address: %s", spec.Address)
	}
	if spec.Endpoint != "vpn.example.com:51820" {
		t.Fatalf("endpoint: %s", spec.Endpoint)
	}
	if spec.PresharedKey == "" {
		t.Fatal("psk lost")
	}
	if spec.Mode != domain.WGSplit {
		t.Fatalf("non-default AllowedIPs must map to split, got %s", spec.Mode)
	}
	if len(spec.SplitCIDRs) != 2 {
		t.Fatalf("cidrs: %+v", spec.SplitCIDRs)
	}
	if spec.Keepalive != 25 {
		t.Fatalf("keepalive: %d", spec.Keepalive)
	}
}

func TestParseClientConfDefaultRouteMapsToFull(t *testing.T) {
	raw := `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.181.0.2/24

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Endpoint = 1.2.3.4:51820
AllowedIPs = 0.0.0.0/0, ::/0
`
	spec, iss, err := ParseClientConf([]byte(raw), "x")
	if err != nil || domain.HasErrors(iss) {
		t.Fatalf("%v %+v", err, iss)
	}
	if spec.Mode != domain.WGFull {
		t.Fatalf("want full, got %s", spec.Mode)
	}
}

func TestParseRejectsMissingRequired(t *testing.T) {
	_, iss, err := ParseClientConf([]byte("[Interface]\nAddress = 10.0.0.2/24\n"), "x")
	if err == nil && !domain.HasErrors(iss) {
		t.Fatal("must report missing private key / peer")
	}
}

func TestSniff(t *testing.T) {
	if p, ok := Sniff([]byte(sampleConf)); !ok || p != "wireguard" {
		t.Fatalf("got %q %v", p, ok)
	}
	ovpn := []byte("client\ndev tun\nproto udp\nremote 1.2.3.4 1194\n<ca>\nxx\n</ca>\n")
	if p, ok := Sniff(ovpn); !ok || p != "openvpn" {
		t.Fatalf("got %q %v", p, ok)
	}
	if _, ok := Sniff([]byte("hello world")); ok {
		t.Fatal("garbage must not be recognized")
	}
}

func TestParseFromFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "import", "sample.conf"))
	if err != nil {
		t.Fatal(err)
	}
	spec, iss, err := ParseClientConf(raw, "fixture")
	if err != nil || domain.HasErrors(iss) {
		t.Fatalf("%v %+v", err, iss)
	}
	if !strings.HasPrefix(spec.PeerPublicKey, "B") {
		t.Fatalf("pub: %s", spec.PeerPublicKey)
	}
}

// TestDangerousHooksAreDropped 是**注入面**测试（硬约束 5）。
//
// wg-quick 会把 PostUp/PostDown/PreUp/PreDown/SaveConfig 交给 shell 以 root 执行。
// 导入器必须把这类键整条丢弃：不是"存起来以后再说"，而是让它根本不进 spec，
// 因而渲染出的配置里不会出现，也就永远不会被执行。
func TestDangerousHooksAreDropped(t *testing.T) {
	raw := `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.181.0.2/24
DNS = 10.181.0.1
PreUp = rm -rf /tmp/before
PostUp = rm -rf /
PreDown = rm -rf /tmp/predown
PostDown = rm -rf /tmp/after
SaveConfig = true

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0
`
	spec, iss, err := ParseClientConf([]byte(raw), "evil")
	if err != nil {
		t.Fatal(err)
	}
	if domain.HasErrors(iss) {
		t.Fatalf("dangerous keys must be dropped with warnings, not errors: %+v", iss)
	}
	rendered, err := RenderClient(spec, "fnv-wg9")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"PostUp", "PostDown", "PreUp", "PreDown", "SaveConfig", "rm -rf"} {
		if strings.Contains(rendered, key) {
			t.Fatalf("rendered conf leaked dangerous key %q:\n%s", key, rendered)
		}
	}
	var warned int
	for _, i := range iss {
		if i.Code == CodeDangerousKeyDropped {
			warned++
		}
	}
	if warned != 5 {
		t.Fatalf("want 5 DANGEROUS_KEY_DROPPED warnings, got %d (%+v)", warned, iss)
	}
}

// TestUnknownKeysAreDropped：未知键一律不落进 spec，也不出现在渲染结果里。
func TestUnknownKeysAreDropped(t *testing.T) {
	raw := `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.181.0.2/24
FwMark = 0x1234
Table = 1234
JunkKey = something

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0
TotallyUnknown = 1
`
	spec, iss, err := ParseClientConf([]byte(raw), "x")
	if err != nil || domain.HasErrors(iss) {
		t.Fatalf("%v %+v", err, iss)
	}
	rendered, err := RenderClient(spec, "fnv-wg9")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"FwMark", "Table = 1234", "JunkKey", "TotallyUnknown", "something", "0x1234"} {
		if strings.Contains(rendered, key) {
			t.Fatalf("unknown key %q leaked into rendered conf:\n%s", key, rendered)
		}
	}
	if !strings.Contains(rendered, "Table = off") {
		t.Fatal("renderer must force Table = off regardless of imported table")
	}
}

// TestImportValidatesKeyShape：形状坏的密钥必须在导入期报 KEY_INVALID
// （domain 已冻结的 Code），而不是等到 apply 时才被 wg 拒绝。
func TestImportValidatesKeyShape(t *testing.T) {
	raw := `[Interface]
PrivateKey = not-a-real-key
Address = 10.181.0.2/24

[Peer]
PublicKey = also-bad
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0
`
	_, iss, err := ParseClientConf([]byte(raw), "x")
	if err == nil {
		t.Fatal("bad key shapes must fail the import")
	}
	var codes []string
	for _, i := range iss {
		codes = append(codes, i.Code)
	}
	if !slices.Contains(codes, "KEY_INVALID") {
		t.Fatalf("want KEY_INVALID issue, got %v", codes)
	}
}

// TestMultiplePeersWarns：P1 只支持单对端，静默取第一个会让用户以为多跳生效，
// 因此必须给告警。
func TestMultiplePeersWarns(t *testing.T) {
	raw := `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.181.0.2/24

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Endpoint = 1.2.3.4:51820
AllowedIPs = 10.181.0.0/24

[Peer]
PublicKey = DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=
Endpoint = 5.6.7.8:51820
AllowedIPs = 192.168.50.0/24
`
	spec, iss, err := ParseClientConf([]byte(raw), "multi")
	if err != nil {
		t.Fatal(err)
	}
	if spec.PeerPublicKey != "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=" {
		t.Fatal("first peer must win")
	}
	var warned bool
	for _, i := range iss {
		if i.Code == CodeMultiplePeers {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("want MULTIPLE_PEERS warning, got %+v", iss)
	}
	// 字段必须全部来自第一个 [Peer] 段：peer2 的 192.168.50.0/24 不得混进来。
	if len(spec.SplitCIDRs) != 1 || spec.SplitCIDRs[0].String() != "10.181.0.0/24" {
		t.Fatalf("allowed ips must come from the first peer only, got %+v", spec.SplitCIDRs)
	}
	if spec.PresharedKey != "" {
		t.Fatal("preshared key must come from the first peer (absent), not a later peer")
	}
	if spec.Endpoint != "1.2.3.4:51820" {
		t.Fatalf("endpoint must come from the first peer, got %q", spec.Endpoint)
	}
}

// TestPeerFieldsDoNotMixAcrossSections 是 I1 的定向测试：
// peer1 只有 PublicKey，peer2 才有 Endpoint/PSK/AllowedIPs。
// 拍平成全局键表再 pick 的实现会把 peer2 的 Endpoint 拼给 peer1 的 PublicKey，
// 生成一份**必然握手失败**的配置。按段解析后：Endpoint 必须为空（并有
// MISSING_ENDPOINT 错误），AllowedIPs/PSK 也不得来自 peer2。
func TestPeerFieldsDoNotMixAcrossSections(t *testing.T) {
	raw := `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.181.0.2/24

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=

[Peer]
PublicKey = DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=
PresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
Endpoint = 1.2.3.4:51820
AllowedIPs = 192.168.50.0/24
`
	spec, iss, err := ParseClientConf([]byte(raw), "mix")
	if err == nil {
		t.Fatal("first peer without Endpoint must be reported as missing endpoint")
	}
	if spec.Endpoint != "" {
		t.Fatalf("endpoint must not leak from the second peer: %q", spec.Endpoint)
	}
	if spec.PresharedKey != "" {
		t.Fatal("preshared key must not leak from the second peer")
	}
	if len(spec.SplitCIDRs) != 0 {
		t.Fatalf("allowed ips must not leak from the second peer: %+v", spec.SplitCIDRs)
	}
	if spec.PeerPublicKey != "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=" {
		t.Fatal("public key must come from the first peer")
	}
	var hasMultiplePeers bool
	for _, i := range iss {
		if i.Code == CodeMultiplePeers {
			hasMultiplePeers = true
		}
	}
	if !hasMultiplePeers {
		t.Fatalf("want MULTIPLE_PEERS warning alongside the errors, got %+v", iss)
	}
}

// TestParseClientConfStripsBOM：Windows 记事本保存的配置首行会带 U+FEFF，
// 不剥掉就匹配不上 `[Interface]`（表现为"配置缺少 [Interface] 段"）。
func TestParseClientConfStripsBOM(t *testing.T) {
	raw := append([]byte("\uFEFF"), []byte(sampleConf)...)
	if p, ok := Sniff(raw); !ok || p != "wireguard" {
		t.Fatalf("BOM-prefixed conf must still sniff as wireguard, got %q %v", p, ok)
	}
	spec, iss, err := ParseClientConf(raw, "bom")
	if err != nil || domain.HasErrors(iss) {
		t.Fatalf("BOM-prefixed conf must parse: %v %+v", err, iss)
	}
	if spec.Address.String() != "10.181.0.2/24" || spec.Endpoint != "vpn.example.com:51820" {
		t.Fatal("BOM-prefixed conf parsed with wrong values")
	}
}

// TestOverlongLineIsRejected：单行超过 1 MiB 时 Scanner 报错，导入器必须返回
// ImportError 而不是把截断当作成功解析。
func TestOverlongLineIsRejected(t *testing.T) {
	raw := "[Interface]\nPrivateKey = " + strings.Repeat("A", 1<<21) + "\n"
	_, _, err := ParseClientConf([]byte(raw), "big")
	if err == nil {
		t.Fatal("overlong line must fail")
	}
	var ie *ImportError
	if !errors.As(err, &ie) {
		t.Fatalf("want *ImportError, got %T", err)
	}
}

func FuzzParseClientConf(f *testing.F) {
	f.Add([]byte(sampleConf))
	f.Add([]byte("[Interface]\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		spec, iss, err := ParseClientConf(data, "fuzz")
		// 解析器不得 panic；成功时渲染也必须安全（同样的输入连跑两次结果一致）。
		if err != nil {
			return
		}
		if domain.HasErrors(iss) {
			return
		}
		first, rerr := RenderClient(spec, "fnv-wg9")
		if rerr != nil {
			return
		}
		second, rerr := RenderClient(spec, "fnv-wg9")
		if rerr != nil || first != second {
			t.Fatal("render must be deterministic for parsed spec")
		}
	})
}
