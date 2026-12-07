package wireguard

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/fnosvpn/fnosvpn/internal/domain"
	"github.com/fnosvpn/fnosvpn/internal/exec"
)

// s2sPeers 是两条站点对端（两个 profile / 两条 tunnel），覆盖：
//   - 主表路由归并（192.168.50.0/24 + .128/25 → 一条 /24）
//   - /32 不产生路由（那是隧道内地址）
//   - 两个站点的网段互不重叠（否则 domain.SiteConflict 会拒绝）
func s2sPeers() []domain.Peer {
	return []domain.Peer{
		{Name: "bj-office", ProfileID: "prof_aaaaaaaa", Kind: domain.PeerSite, Enabled: true,
			PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
			TunnelIP:  mustAddr("10.181.0.9"),
			AllowedCIDRs: []netipPrefix{
				mustPrefix("10.181.0.9/32"),
				mustPrefix("192.168.50.0/24"),
				mustPrefix("192.168.50.128/25"),
			}},
		{Name: "sh-office", ProfileID: "prof_cccccccc", Kind: domain.PeerSite, Enabled: true,
			PublicKey: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
			TunnelIP:  mustAddr("10.181.0.10"),
			AllowedCIDRs: []netipPrefix{
				mustPrefix("10.181.0.10/32"),
				mustPrefix("172.20.0.0/24"),
			}},
	}
}

// 服务端渲染：站点对端的 AllowedIPs 必须带子网（不是 /32），且标出 kind。
func TestRenderServerSiteToSiteGolden(t *testing.T) {
	spec := serverSpec()
	spec.NoMasquerade = true
	peers := []domain.Peer{{
		Name: "bj-office", Kind: domain.PeerSite, PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		TunnelIP: mustAddr("10.181.0.9"), Enabled: true,
		AllowedCIDRs: []netipPrefix{mustPrefix("10.181.0.9/32"), mustPrefix("192.168.50.0/24")}}}
	got, err := RenderServer(spec, peers, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if want := readGolden(t, "wg_server_s2s.conf"); got != want {
		t.Fatalf("--- got ---\n%s\n--- want ---\n%s", got, want)
	}
	// Table = off 仍然必须在（站点到站点也不交给 wg-quick 写路由）。
	if !strings.Contains(got, "Table = off") {
		t.Fatal("Table = off is mandatory")
	}
	// AllowedIPs 里必须有远端网段：只写 /32 的话对端只会接受"发往对端自己"的包，
	// 远端子网（192.168.50.0/24）根本不会被送进隧道。
	if !strings.Contains(got, "AllowedIPs = 10.181.0.9/32, 192.168.50.0/24") {
		t.Fatalf("site peer must carry the remote subnet:\n%s", got)
	}
}

// 主表路由：每个非 /32 的子网一条 route replace（幂等），/32 不产生路由。
func TestSiteRoutes(t *testing.T) {
	peers := []domain.Peer{{Kind: domain.PeerSite, Enabled: true, AllowedCIDRs: []netipPrefix{
		mustPrefix("10.181.0.9/32"), mustPrefix("192.168.50.0/24"), mustPrefix("192.168.50.128/25")}}}
	cmds := SiteRoutes(peers, "fnv-wg1", nil)
	if len(cmds) != 1 {
		t.Fatalf("want 1 merged route, got %d: %v", len(cmds), cmds)
	}
	want := "/usr/sbin/ip -4 route replace 192.168.50.0/24 dev fnv-wg1 table main"
	if strings.Join(cmds[0].Argv, " ") != want {
		t.Fatalf("%v", cmds[0].Argv)
	}
	// 全 argv 都是字面量：没有 shell 元字符，Argv[0] 是绝对路径。
	for _, a := range cmds[0].Argv {
		if strings.ContainsAny(a, " \t'\"|&;$`()<>\\") {
			t.Fatalf("argv must be shell-free: %q", a)
		}
	}
	if cmds[0].Timeout <= 0 {
		t.Fatal("ip route needs a timeout (netlink hang must not stall the apply)")
	}
}

// 3 条黄金文件之二：主表路由序列逐字节比对（顺序 = 归并后的地址升序，确定性）。
func TestSiteRoutesGolden(t *testing.T) {
	cmds := SiteRoutes(s2sPeers(), "fnv-wg1", nil)
	var b strings.Builder
	for _, c := range cmds {
		b.WriteString(strings.Join(c.Argv, " "))
		b.WriteString("\n")
	}
	if want := readGolden(t, "route_s2s.txt"); b.String() != want {
		t.Fatalf("--- got ---\n%s\n--- want ---\n%s", b.String(), want)
	}
	if len(cmds) != 2 {
		t.Fatalf("two disjoint remote subnets → 2 routes, got %d: %v", len(cmds), cmds)
	}
}

// Route replace 必须排在 wg-quick up **之后**：接口不存在时 ip route 会失败。
// 同时锁定"只有 /32 的站点对端不产生任何 route"（否则会多出一条无意义的主表条目）。
func TestPlanAppendsSiteRoutesAfterUp(t *testing.T) {
	d := New()
	p := testProfileServer()
	arts, err := d.Plan(p, s2sPeers())
	if err != nil {
		t.Fatal(err)
	}
	up := -1
	routes := 0
	for i, c := range arts.Commands {
		if strings.Join(c.Argv, " ") == "/usr/bin/wg-quick up "+ConfPath(p.ID, p.TableID) {
			up = i
		}
		if c.Argv[0] == ipBin && len(c.Argv) > 3 && c.Argv[3] == "replace" {
			routes++
			if up < 0 || i < up {
				t.Fatalf("site route must come after wg-quick up: %v", arts.Commands)
			}
		}
	}
	if up != 0 {
		t.Fatalf("first command must be wg-quick up, got %v", arts.Commands)
	}
	if routes != 2 {
		t.Fatalf("want 2 site routes, got %d: %v", routes, arts.Commands)
	}

	// 只有 /32 的对端（设备接入）不产生主表路由。
	only32 := []domain.Peer{{Kind: domain.PeerSite, Enabled: true,
		AllowedCIDRs: []netipPrefix{mustPrefix("10.181.0.9/32")}}}
	if got := SiteRoutes(only32, "fnv-wg1", nil); len(got) != 0 {
		t.Fatalf("%v", got)
	}
	// 停用/吊销的对端同样不产生路由。
	disabled := []domain.Peer{{Kind: domain.PeerSite, Enabled: false,
		AllowedCIDRs: []netipPrefix{mustPrefix("192.168.50.0/24")}}}
	if got := SiteRoutes(disabled, "fnv-wg1", nil); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

// no_masquerade 是**跨对象**约束（spec × peers）：开着它却没有任何站点对端时必须拒绝。
// 否则对端会收到 NAS 的私网源地址、回程无路由 —— 现象是"握手成功但访问不了"。
func TestPlanRejectsNoMasqueradeWithoutSitePeer(t *testing.T) {
	d := New()
	p := testProfileServer()
	base := p.Spec.(domain.WGServerSpec)

	cases := map[string][]domain.Peer{
		"没有任何对端": nil,
		"只有设备对端": {
			{Name: "phone", Kind: domain.PeerDevice, Enabled: true, PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
				TunnelIP: mustAddr("10.181.0.2"), AllowedCIDRs: []netipPrefix{mustPrefix("10.181.0.2/32")}},
		},
		"站点对端但只有 /32": {
			{Name: "bj", Kind: domain.PeerSite, Enabled: true, PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
				TunnelIP: mustAddr("10.181.0.9"), AllowedCIDRs: []netipPrefix{mustPrefix("10.181.0.9/32")}},
		},
		"站点对端已停用": {
			{Name: "bj", Kind: domain.PeerSite, Enabled: false, PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
				TunnelIP: mustAddr("10.181.0.9"), AllowedCIDRs: []netipPrefix{mustPrefix("192.168.50.0/24")}},
		},
	}
	for name, peers := range cases {
		p.Spec = withNoMasquerade(base, true)
		if arts, err := d.Plan(p, peers); err == nil {
			t.Fatalf("%s: no_masquerade must be rejected, got %+v", name, arts)
		}
	}
	// 真带远端网段的站点对端 ⇒ 允许。
	p.Spec = withNoMasquerade(base, true)
	if _, err := d.Plan(p, []domain.Peer{{Name: "bj", Kind: domain.PeerSite, Enabled: true,
		PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=", TunnelIP: mustAddr("10.181.0.9"),
		AllowedCIDRs: []netipPrefix{mustPrefix("192.168.50.0/24")}}}); err != nil {
		t.Fatalf("valid site peer must be accepted: %v", err)
	}
	// 关掉 no_masquerade 时，没有站点对端也完全正常（普通客户端接入）。
	p.Spec = withNoMasquerade(base, false)
	if _, err := d.Plan(p, nil); err != nil {
		t.Fatalf("masquerade server without peers is fine: %v", err)
	}
}

// I3：上一代有、本代没有的站点网段必须被**撤销**，否则旧 route 残留把整段吸进死隧道。
//
// 顺序也有语义：先撤后铺（不再属于本代的网段立刻停止被吸入，当前网段一条不缺）。
func TestSiteRoutesRevokesStaleSubnets(t *testing.T) {
	peers := []domain.Peer{{Name: "bj", Kind: domain.PeerSite, Enabled: true, PublicKey: "K1",
		AllowedCIDRs: []netipPrefix{mustPrefix("192.168.50.0/24")}}}
	prev := []netipPrefix{mustPrefix("192.168.50.0/24"), mustPrefix("172.20.0.0/24"), mustPrefix("10.181.0.9/32")}
	cmds := SiteRoutes(peers, "fnv-wg1", prev)
	if len(cmds) != 2 {
		t.Fatalf("want 1 revoke + 1 replace, got %d: %v", len(cmds), argvOf(cmds))
	}
	// ① 撤销：只针对"上一代有、本代没有"的那一段；/32 不产生撤销（它从来没铺成路由）。
	if got, want := strings.Join(cmds[0].Argv, " "),
		"/usr/sbin/ip -4 route flush to 172.20.0.0/24 dev fnv-wg1 table main"; got != want {
		t.Fatalf("stale revoke command:\n got %q\nwant %q", got, want)
	}
	// ② 当前的网段照常铺。
	if got, want := strings.Join(cmds[1].Argv, " "),
		"/usr/sbin/ip -4 route replace 192.168.50.0/24 dev fnv-wg1 table main"; got != want {
		t.Fatalf("current replace command:\n got %q\nwant %q", got, want)
	}
	// 不许对已撤销的网段再发 replace（那等于先删后加，撤销毫无意义）。
	for _, c := range cmds {
		joined := strings.Join(c.Argv, " ")
		if strings.Contains(joined, "172.20.0.0/24") && strings.Contains(joined, "replace") {
			t.Fatalf("stale subnet must not be re-added: %v", c.Argv)
		}
	}
	// 没有历史（首次 apply）⇒ 不产生任何撤销命令。
	for _, c := range SiteRoutes(peers, "fnv-wg1", nil) {
		if c.Argv[3] == "flush" {
			t.Fatalf("no history must not revoke anything: %v", c.Argv)
		}
	}
	// 撤销命令必须能被执行通道接受（白名单 + 无 shell 元字符）。
	ex := exec.NewDryRun(t.TempDir())
	for _, c := range cmds {
		if _, err := ex.Run(context.Background(), c); err != nil {
			t.Fatalf("executor rejected %v: %v", c.Argv, err)
		}
	}
}

func argvOf(cmds []exec.Command) []string {
	out := make([]string, 0, len(cmds))
	for _, c := range cmds {
		out = append(out, strings.Join(c.Argv, " "))
	}
	return out
}

// M1：站点主表路由**只属于服务端**。客户端 profile 即便被塞进带站点网段的对端，
// 也不许生成任何 `ip route` 命令（客户端不转发别人的网段；铺了就是把 LAN 吸进死隧道）。
func TestPlanClientNeverGetsSiteRoutes(t *testing.T) {
	d := New()
	p := domain.Profile{
		ID: "prof_bbbbbbbb", Name: "laptop", Protocol: domain.ProtoWireGuard, Role: domain.RoleClient,
		TableID: 2,
		Spec: domain.WGClientSpec{
			Address: mustPrefix("10.181.0.2/24"), MTU: 1420,
			PrivateKey:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			PeerPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
			Endpoint:      "vpn.example.com:51820", Mode: domain.WGFull,
		},
	}
	arts, err := d.Plan(p, s2sPeers())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range arts.Commands {
		if c.Argv[0] == ipBin {
			t.Fatalf("client must not get main-table site routes: %v", c.Argv)
		}
	}
	// 服务端对照组：同样的 peers 必须产生站点路由。
	srv := testProfileServer()
	srvArts, err := d.Plan(srv, s2sPeers())
	if err != nil {
		t.Fatal(err)
	}
	routes := 0
	for _, c := range srvArts.Commands {
		if c.Argv[0] == ipBin {
			routes++
		}
	}
	if routes != 2 {
		t.Fatalf("server must get site routes, got %d: %v", routes, argvOf(srvArts.Commands))
	}
}

// I8（回归）：站点对端的 AllowedIPs **必须**先含对端自身 /32，再追加站点网段。
// 只写站点网段会让本机发往对端隧道地址的包不进这个对端（"站点通了但对端 ping 不到自己"）。
func TestAllowedIPsKeepsPeerTunnelAddressFirst(t *testing.T) {
	peers := []domain.Peer{{
		Name: "bj", Kind: domain.PeerSite, Enabled: true, PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		TunnelIP: mustAddr("10.181.0.9"),
		// 故意把站点网段写在前面、并且不带自身 /32：渲染器必须自己补。
		AllowedCIDRs: []netipPrefix{mustPrefix("192.168.50.0/24"), mustPrefix("172.20.0.10/16")},
	}}
	got, err := RenderServer(serverSpec(), peers, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	line := ""
	for _, l := range strings.Split(got, "\n") {
		if strings.HasPrefix(l, "AllowedIPs = ") {
			line = strings.TrimPrefix(l, "AllowedIPs = ")
		}
	}
	parts := strings.Split(line, ", ")
	if len(parts) == 0 || parts[0] != "10.181.0.9/32" {
		t.Fatalf("first AllowedIPs entry must be the peer's own /32, got %q", line)
	}
	// 非法前缀不原样写出（否则 wg 拒绝整份配置）；IPv4 网段归零后再写。
	for _, p := range parts {
		if strings.Contains(p, "invalid") {
			t.Fatalf("invalid prefix leaked into config: %q", line)
		}
	}
	if !strings.Contains(line, "172.20.0.0/16") {
		t.Fatalf("host bits must be masked: %q", line)
	}
	// 非法 CIDR 必须作为 warning 透出（不能静默消失）。
	arts := domain.Peer{Name: "bad", Kind: domain.PeerSite, Enabled: true, PublicKey: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
		TunnelIP: mustAddr("10.181.0.10"), AllowedCIDRs: []netipPrefix{{}}}
	d := New()
	p := testProfileServer()
	got2, err := d.Plan(p, []domain.Peer{arts})
	if err != nil {
		t.Fatal(err)
	}
	var sawWarn bool
	for _, w := range got2.Warnings {
		if w.Code == "PEER_CIDR_INVALID" && w.Message != "" {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatalf("invalid peer CIDR must surface as a warning: %+v", got2.Warnings)
	}
	// 且它绝不能把 invalid 写进配置。
	for _, f := range got2.Files {
		if strings.HasSuffix(f.Path, ".conf") && strings.Contains(string(f.Data), "invalid") {
			t.Fatalf("invalid prefix leaked into %s", f.Path)
		}
	}
}

// 站点路由必须能被**真实执行通道**接受：argv[0] 在白名单内、整条 argv 无 shell 元字符。
//
// 这条断言很容易被忽略：SiteRoutes 是本包直接产出 argv 的少数地方之一，路径写错
// （比如相对路径 "ip"）不会在编译期炸，只会在真机 apply 时以 ErrNotAllowed 失败，
// 而那时 nft 可能已经换完表了。
func TestSiteRoutesPassExecutorAllowlist(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	for _, c := range SiteRoutes(s2sPeers(), "fnv-wg1", nil) {
		if _, err := ex.Run(context.Background(), c); err != nil {
			t.Fatalf("executor rejected %v: %v", c.Argv, err)
		}
		for _, a := range c.Argv {
			if strings.ContainsAny(a, ";&|`$()<>\n\r\x00") {
				t.Fatalf("shell metacharacter in %q: %v", a, c.Argv)
			}
		}
	}
}

func withNoMasquerade(s domain.WGServerSpec, v bool) domain.WGServerSpec {
	s.NoMasquerade = v
	return s
}

// ---------- 包内别名（避免测试文件里到处写 net/netip 全名） ----------

type netipPrefix = netip.Prefix

func mustPrefix(s string) netipPrefix { return netip.MustParsePrefix(s) }

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
