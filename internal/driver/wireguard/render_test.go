package wireguard

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

func serverSpec() domain.WGServerSpec {
	return domain.WGServerSpec{
		ListenPort: 51820,
		Address:    netip.MustParsePrefix("10.181.0.1/24"),
		MTU:        1420,
		PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}
}

func peer(name, pub, ip string) domain.Peer {
	return domain.Peer{
		Name: name, Kind: domain.PeerDevice, PublicKey: pub,
		TunnelIP: netip.MustParseAddr(ip), Enabled: true,
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix(ip + "/32")},
	}
}

// readGolden 读取 testdata/golden 下的黄金文件。
//
// 四个黄金文件（wg_server.conf / wg_client_full.conf / wg_client_split.conf /
// wg_stripped.conf）都以**渲染器/剥离器的实际输出**落盘：改渲染逻辑就必须
// 同步改这里的期望值，否则测试红。
func readGolden(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "golden", name))
	if err != nil {
		t.Fatalf("golden %s missing: %v", name, err)
	}
	return string(b)
}

func TestRenderServerGolden(t *testing.T) {
	peers := []domain.Peer{
		peer("手机", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=", "10.181.0.2"),
		peer("笔记本", "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=", "10.181.0.3"),
	}
	got, err := RenderServer(serverSpec(), peers, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	// 逐字节比对（不 TrimSpace）：换行/空格变化同样算回归——配置文件的
	// 每一行都会被 wg-quick 解析，多一个空行或多一个尾随空格都应被看见。
	// 这里的 fixture 私钥是全 A 的占位值，不是真实密钥，可以打印。
	if want := readGolden(t, "wg_server.conf"); got != want {
		t.Fatalf("golden mismatch (byte-exact):\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

// goldenClientFullSpec 是 wg_client_full.conf 的**输入**（spec 逐字段见下），
// 改它必须同步改黄金文件。输出末尾恰好一个换行（渲染器保证）。
func goldenClientFullSpec() domain.WGClientSpec {
	return domain.WGClientSpec{
		Address:       netip.MustParsePrefix("10.181.0.2/24"),
		MTU:           1420,
		PrivateKey:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		PeerPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		Endpoint:      "vpn.example.com:51820",
		Keepalive:     25,
		Mode:          domain.WGFull,
		DNS:           []netip.Addr{netip.MustParseAddr("10.181.0.1")},
	}
}

// goldenClientSplitSpec 是 wg_client_split.conf 的输入：带 PresharedKey、
// 非默认 MTU 1280、Keepalive 0（因此不写 PersistentKeepalive 行）、两段 CIDR。
func goldenClientSplitSpec() domain.WGClientSpec {
	return domain.WGClientSpec{
		Address:       netip.MustParsePrefix("10.181.0.2/24"),
		MTU:           1280,
		PrivateKey:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		PeerPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		PresharedKey:  "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
		Endpoint:      "1.2.3.4:51820",
		Keepalive:     0,
		Mode:          domain.WGSplit,
		SplitCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.181.0.0/24"),
			netip.MustParsePrefix("192.168.50.0/24"),
		},
	}
}

func TestRenderClientFullGolden(t *testing.T) {
	got, err := RenderClient(goldenClientFullSpec(), "fnv-wg2")
	if err != nil {
		t.Fatal(err)
	}
	if want := readGolden(t, "wg_client_full.conf"); got != want {
		t.Fatalf("golden mismatch (byte-exact):\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestRenderClientSplitGolden(t *testing.T) {
	got, err := RenderClient(goldenClientSplitSpec(), "fnv-wg2")
	if err != nil {
		t.Fatal(err)
	}
	if want := readGolden(t, "wg_client_split.conf"); got != want {
		t.Fatalf("golden mismatch (byte-exact):\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestRenderServerForcesTableOff(t *testing.T) {
	got, err := RenderServer(serverSpec(), nil, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "Table = off") {
		t.Fatal("server conf must set Table = off")
	}
	if strings.Count(got, "[Interface]") != 1 {
		t.Fatal("exactly one interface section")
	}
}

func TestRenderClientModes(t *testing.T) {
	base := domain.WGClientSpec{
		Address:       netip.MustParsePrefix("10.181.0.2/24"),
		MTU:           1420,
		PrivateKey:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		PeerPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		Endpoint:      "vpn.example.com:51820",
		Keepalive:     25,
	}
	full := base
	full.Mode = domain.WGFull
	got, err := RenderClient(full, "fnv-wg2")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "AllowedIPs = 0.0.0.0/0, ::/0") {
		t.Fatalf("full mode must route all:\n%s", got)
	}
	if !strings.Contains(got, "Table = off") {
		t.Fatal("client conf must set Table = off")
	}
	if !strings.Contains(got, "PersistentKeepalive = 25") {
		t.Fatal("keepalive missing")
	}

	split := base
	split.Mode = domain.WGSplit
	split.SplitCIDRs = []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}
	got, err = RenderClient(split, "fnv-wg2")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "AllowedIPs = 192.168.50.0/24") {
		t.Fatalf("split mode wrong:\n%s", got)
	}
	if strings.Contains(got, "0.0.0.0/0") {
		t.Fatal("split mode must not include default route")
	}
}

func TestIfaceName(t *testing.T) {
	if got := IfaceName(3); got != "fnv-wg3" {
		t.Fatalf("got %q", got)
	}
	if len(IfaceName(254)) > 15 {
		t.Fatal("iface name must fit IFNAMSIZ")
	}
}

// TestRenderServerSkipsPeerWithoutAllowedIPs 锁定"不写半截 [Peer]"：
// 没有 TunnelIP 也没有 AllowedCIDRs 的对端若仍写出 PublicKey，wg 会因缺少
// AllowedIPs 拒绝整份配置——即一个坏对端把服务端打挂。
func TestRenderServerSkipsPeerWithoutAllowedIPs(t *testing.T) {
	peers := []domain.Peer{{
		Name: "半成品", PublicKey: "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=", Enabled: true,
	}}
	got, err := RenderServer(serverSpec(), peers, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "[Peer]") || strings.Contains(got, "半成品") {
		t.Fatalf("peer without allowed IPs must be skipped entirely:\n%s", got)
	}
}

// TestRenderServerSanitizesPeerName 是配置注入面测试：
// 对端名是用户输入，直接写进 `# name:` 行时，名字里的换行会把后半段变成
// wg-quick 以 root 执行的指令（PostUp/PostDown）。渲染必须让它留在同一行内。
func TestRenderServerSanitizesPeerName(t *testing.T) {
	peers := []domain.Peer{peer("x\nPostUp = rm -rf /", "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE=", "10.181.0.4")}
	got, err := RenderServer(serverSpec(), peers, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(got, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "PostUp") {
			t.Fatalf("peer name injected a config directive:\n%s", got)
		}
	}
	if strings.Count(got, "[Peer]") != 1 {
		t.Fatalf("injected name must not create extra sections:\n%s", got)
	}
}

// TestRenderClientRejectsInjectedEndpoint：Endpoint 来自导入或手工输入，
// 含换行等于注入一条 root 指令；渲染层必须 fail-closed。
func TestRenderClientRejectsInjectedEndpoint(t *testing.T) {
	spec := domain.WGClientSpec{
		Address:       netip.MustParsePrefix("10.181.0.2/24"),
		MTU:           1420,
		PrivateKey:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		PeerPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		Endpoint:      "vpn.example.com:51820\nPostUp = rm -rf /",
		Mode:          domain.WGFull,
	}
	if _, err := RenderClient(spec, "fnv-wg2"); err == nil {
		t.Fatal("endpoint with newline must be rejected")
	}
}

// TestRenderRejectsInvalidAddress：渲染函数被 API/control 直接调用时不会先跑
// Validate，因此这里必须自己挡住"零值前缀"——否则会写出 `Address = invalid Prefix`。
func TestRenderRejectsInvalidAddress(t *testing.T) {
	spec := serverSpec()
	spec.Address = netip.Prefix{}
	if _, err := RenderServer(spec, nil, "fnv-wg1"); err == nil {
		t.Fatal("invalid server address must not render")
	}
	cs := domain.WGClientSpec{
		MTU: 1420, PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		PeerPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=", Endpoint: "vpn.example.com:51820",
		Mode: domain.WGFull,
	}
	if _, err := RenderClient(cs, "fnv-wg2"); err == nil {
		t.Fatal("invalid client address must not render")
	}
}

// TestRenderClientSplitRequiresCIDR：分流模式没有 CIDR 时，旧行为是渲染出
// `AllowedIPs = `（空值）——wg 会拒绝**整份**配置。必须改为渲染期报错。
func TestRenderClientSplitRequiresCIDR(t *testing.T) {
	spec := goldenClientSplitSpec()
	spec.SplitCIDRs = nil
	if _, err := RenderClient(spec, "fnv-wg2"); err == nil {
		t.Fatal("split mode without CIDR must be rejected, not rendered as empty AllowedIPs")
	}
}

// TestRenderClientOtherModesAllowEmptyCIDR：full 不需要 CIDR（默认路由）；
// lan_only 在 CIDR 为空时退化为"本机网段"，两者都必须照常渲染。
func TestRenderClientOtherModesAllowEmptyCIDR(t *testing.T) {
	full := goldenClientFullSpec()
	full.SplitCIDRs = nil
	got, err := RenderClient(full, "fnv-wg2")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "AllowedIPs = 0.0.0.0/0, ::/0") {
		t.Fatalf("full mode must still route all:\n%s", got)
	}

	lan := goldenClientFullSpec()
	lan.Mode = domain.WGLanOnly
	lan.SplitCIDRs = nil
	got, err = RenderClient(lan, "fnv-wg2")
	if err != nil {
		t.Fatalf("lan_only without CIDR must fall back to local prefix: %v", err)
	}
	if !strings.Contains(got, "AllowedIPs = 10.181.0.0/24") {
		t.Fatalf("lan_only must use masked client prefix:\n%s", got)
	}
}
