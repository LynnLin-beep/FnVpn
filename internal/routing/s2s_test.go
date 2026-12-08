package routing

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"syscall"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
)

func mustP(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// sitePeerFixture 造一个站点对端（公钥唯一 ⇒ 身份唯一，见 I4）。
func sitePeerFixture(name, profile, key, cidr string) domain.Peer {
	return domain.Peer{
		Name: name, ProfileID: profile, Kind: domain.PeerSite, Enabled: true,
		PublicKey: key, AllowedCIDRs: []netip.Prefix{mustP(cidr)},
	}
}

// C1：站点冲突必须是 **apply 前的硬拒绝** —— 一条变更命令都不发，库与内核都不动。
//
// 两条 profile 各自宣告同一远端网段（跨 profile，单个 profile 的 peers 里看不见）。
func TestRunOnceRejectsSiteConflict(t *testing.T) {
	f := newBareFixture(t, twoHopPolicy())
	f.eng.d.PeerSource = func(context.Context) ([]domain.Peer, error) {
		return []domain.Peer{
			sitePeerFixture("bj-office", profA, "KEY_BJ_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "192.168.50.0/24"),
			sitePeerFixture("sh-office", profB, "KEY_SH_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "192.168.50.0/24"),
		}, nil
	}

	_, _, err := f.eng.RunOnce(context.Background())
	if !errors.Is(err, ErrSiteConflict) {
		t.Fatalf("want ErrSiteConflict, got %v", err)
	}
	// 零变更命令：任何 argv 都不许被下发。
	if n := f.countRun(); n != 0 {
		t.Fatalf("conflict must abort before any command, got %d runs: %v", n, f.ex.Records())
	}
	// 错误里必须列出冲突网段与两侧归属（用户要能直接定位改哪个 profile）。
	for _, want := range []string{"192.168.50.0/24", profA, profB, "bj-office", "sh-office"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error must mention %q: %v", want, err)
		}
	}
	// 事件也必须发（否则用户只能看到"什么都没发生"）。
	if kinds := strings.Join(f.eventKinds(), ","); !strings.Contains(kinds, "routing.site_conflict") {
		t.Fatalf("events=%v", f.eventKinds())
	}

	// API 的 apply 路径（Reconcile）走同一个门禁，且同样零命令。
	before := f.countRun()
	if _, rerr := f.eng.Reconcile(context.Background(), "apply"); !errors.Is(rerr, ErrSiteConflict) {
		t.Fatalf("Reconcile must reject too, got %v", rerr)
	}
	if n := f.countRun(); n != before {
		t.Fatalf("no commands may be issued on the apply path either, got %d→%d", before, n)
	}

	// 观测面（State.Problems）必须能看到"为什么没动"（I6 同一条要求）。
	// 注意：State 自己会发只读命令（ip rule show / nft -j / route show），所以放在最后。
	st, serr := f.eng.State(context.Background())
	if serr != nil {
		t.Fatal(serr)
	}
	joined := strings.Join(st.Problems, "\n")
	if !strings.Contains(joined, "routing.site_conflict") || !strings.Contains(joined, "192.168.50.0/24") {
		t.Fatalf("state must expose the conflict: %v", st.Problems)
	}
}

// C1 第二维：本机 LAN ⟷ 远端子网（会把管理面自己打进站点）。
func TestRunOnceRejectsLocalLANCollision(t *testing.T) {
	f := newBareFixture(t, twoHopPolicy())
	f.eng.d.LocalCIDRs = []netip.Prefix{mustP("192.168.10.0/24")}
	f.eng.d.PeerSource = func(context.Context) ([]domain.Peer, error) {
		return []domain.Peer{
			sitePeerFixture("bj-office", profA, "KEY_BJ_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "192.168.10.0/24"),
		}, nil
	}
	_, _, err := f.eng.RunOnce(context.Background())
	if !errors.Is(err, ErrSiteConflict) {
		t.Fatalf("want ErrSiteConflict, got %v", err)
	}
	if !strings.Contains(err.Error(), "192.168.10.0/24") {
		t.Fatalf("%v", err)
	}
	if n := f.countRun(); n != 0 {
		t.Fatalf("no commands allowed, got %d", n)
	}
}

// C2：`policy.Tunnel.Masquerade` 的**唯一生产来源**是 spec.NoMasquerade。
//
// 端到端：profile(no_masquerade=true) → ProjectTunnels → Compile → RenderNft，
// 渲染文本里不许出现该接口的 masquerade 行（否则对端收到的源地址被改写，站点间
// 表现为"能握手、能 ping 隧道地址、访问不了远端 LAN"）。
func TestProjectTunnelsMapsNoMasquerade(t *testing.T) {
	key := strings.Repeat("A", 43) + "="
	profiles := []domain.Profile{
		{ID: profA, Name: "site", Protocol: domain.ProtoWireGuard, Role: domain.RoleServer, Enabled: true, TableID: 1,
			Spec: domain.WGServerSpec{Address: mustP("10.181.0.1/24"), ListenPort: 51820, MTU: 1420,
				PrivateKey: key, NoMasquerade: true}},
		{ID: profB, Name: "clients", Protocol: domain.ProtoWireGuard, Role: domain.RoleServer, Enabled: true, TableID: 2,
			Spec: domain.WGServerSpec{Address: mustP("10.182.0.1/24"), ListenPort: 51821, MTU: 1420,
				PrivateKey: key}},
	}
	tunnels, iss := ProjectTunnels(profiles, nil)
	if len(iss) != 0 || len(tunnels) != 2 {
		t.Fatalf("tunnels=%+v issues=%+v", tunnels, iss)
	}
	if tunnels[0].Masquerade {
		t.Fatalf("no_masquerade=true must map to Masquerade=false: %+v", tunnels[0])
	}
	if !tunnels[1].Masquerade {
		t.Fatalf("default server must masquerade: %+v", tunnels[1])
	}
	// idx 的四个投影必须自洽（Compile 会再校验一次）。
	if tunnels[0].Iface != "fnv-wg1" || tunnels[0].Mark != policy.TunnelMark(1) ||
		tunnels[0].Table != policy.TunnelTable(1) || tunnels[0].Prio != policy.TunnelPrio(1) {
		t.Fatalf("%+v", tunnels[0])
	}

	// 端到端：渲染文本不含 masquerade 行，且带 no_masquerade 注释。
	rs, err := policy.Compile(policy.CompileInput{
		Policies: []policy.Policy{{ID: polID, Name: "all", Enabled: true,
			Match:  policy.Classifier{Fallback: true},
			Egress: []policy.EgressHop{{Priority: 1, ProfileID: profA}}}},
		Tunnels:    tunnels,
		Active:     map[string]string{polID: profA},
		Guard:      policy.NewGuard(nil, 0, nil),
		Generation: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	text, err := policy.RenderNft(rs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, `oifname "fnv-wg1" masquerade`) {
		t.Fatalf("no_masquerade 隧道被渲染成 masquerade:\n%s", text)
	}
	if !strings.Contains(text, "# no_masquerade: fnv-wg1") {
		t.Fatalf("缺少 no_masquerade 注释:\n%s", text)
	}
	// 对照：另一条（默认）隧道仍然 masquerade。
	if !strings.Contains(text, `oifname "fnv-wg2" masquerade`) {
		t.Fatalf("default tunnel must still masquerade:\n%s", text)
	}
}

// C2 的 Engine 端：Engine 用 ProfileSource 投影时，装载的规则集里确实没有 masquerade。
func TestEngineProjectionHonoursNoMasquerade(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	key := strings.Repeat("A", 43) + "="
	// 用 ProfileSource 替换 TunnelSource：走生产路径（ProjectTunnels）。
	f.eng.d.TunnelSource = nil
	f.eng.d.TunnelUp = func(domain.Profile) bool { return true }
	f.eng.d.ProfileSource = func(context.Context) ([]domain.Profile, error) {
		return []domain.Profile{
			{ID: profA, Name: "site", Protocol: domain.ProtoWireGuard, Role: domain.RoleServer, Enabled: true, TableID: 1,
				Spec: domain.WGServerSpec{Address: mustP("10.181.0.1/24"), ListenPort: 51820, MTU: 1420,
					PrivateKey: key, NoMasquerade: true}},
			{ID: profB, Name: "clients", Protocol: domain.ProtoWireGuard, Role: domain.RoleServer, Enabled: true, TableID: 2,
				Spec: domain.WGServerSpec{Address: mustP("10.182.0.1/24"), ListenPort: 51821, MTU: 1420,
					PrivateKey: key}},
		}, nil
	}
	f.mustReconcile(t, "initial")
	txt := f.rulesetText(t)
	if strings.Contains(txt, `oifname "fnv-wg1" masquerade`) {
		t.Fatalf("Engine 装载的规则集把 no_masquerade 隧道 masquerade 了:\n%s", txt)
	}
	if !strings.Contains(txt, "# no_masquerade: fnv-wg1") {
		t.Fatalf("规则集缺少 no_masquerade 注释:\n%s", txt)
	}
	if !strings.Contains(txt, `oifname "fnv-wg2" masquerade`) {
		t.Fatalf("默认隧道必须继续 masquerade:\n%s", txt)
	}
}

// I6：`IsFatal` 命中时必须发 `routing.fatal_env` 事件并写进 State.Problems，
// 而且要**去重**（每秒一次收敛循环，不去重会把事件表刷爆）。
func TestFatalEnvErrorIsEmittedOnceAndExposed(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	f.mustReconcile(t, "initial")
	f.prober.setFatal(fmt.Errorf("netctl: SO_BINDTODEVICE fnv-wg1: %w", syscall.EPERM))

	for i := 0; i < 3; i++ {
		if _, _, err := f.eng.RunOnce(context.Background()); !errors.Is(err, syscall.EPERM) {
			t.Fatalf("round %d: %v", i, err)
		}
	}
	n := 0
	for _, k := range f.eventKinds() {
		if k == "routing.fatal_env" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("fatal_env must be emitted exactly once for the same cause, got %d: %v", n, f.eventKinds())
	}
	st, err := f.eng.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(st.Problems, "\n")
	if !strings.Contains(joined, "routing.fatal_env") || !strings.Contains(joined, "operation not permitted") {
		t.Fatalf("state must expose the fatal env error: %v", st.Problems)
	}
	// 恢复后必须清掉（否则 UI 永远显示一条已恢复的错误）。
	f.prober.setFatal(nil)
	if _, _, err := f.eng.RunOnce(context.Background()); err != nil {
		t.Fatalf("recovered round: %v", err)
	}
	st2, err := f.eng.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(st2.Problems, "\n"), "routing.fatal_env") {
		t.Fatalf("recovered state must not keep the fatal env error: %v", st2.Problems)
	}
}

// N1：装配层给的是 ProfileSource 时，`State.Tunnels` 必须**非空**。
//
// 早先 State 只读 TunnelSource ⇒ 生产装配（ProfileSource + ProjectTunnels）下观测面
// 一条隧道都看不到：UI 显示"没有隧道"，而实际规则集里有三条 —— T13 的价值归零。
func TestStateTunnelsFromProfileSource(t *testing.T) {
	f := newBareFixture(t, twoHopPolicy())
	key := strings.Repeat("A", 43) + "="
	f.eng.d.TunnelSource = nil
	f.eng.d.TunnelUp = func(p domain.Profile) bool { return p.ID == profA } // profB 接口不在
	f.eng.d.ProfileSource = func(context.Context) ([]domain.Profile, error) {
		return []domain.Profile{
			{ID: profA, Name: "site", Protocol: domain.ProtoWireGuard, Role: domain.RoleServer, Enabled: true, TableID: 1,
				Spec: domain.WGServerSpec{Address: mustP("10.181.0.1/24"), ListenPort: 51820, MTU: 1420,
					PrivateKey: key, NoMasquerade: true}},
			{ID: profB, Name: "clients", Protocol: domain.ProtoWireGuard, Role: domain.RoleServer, Enabled: true, TableID: 2,
				Spec: domain.WGServerSpec{Address: mustP("10.182.0.1/24"), ListenPort: 51821, MTU: 1420,
					PrivateKey: key}},
		}, nil
	}
	st, err := f.eng.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Tunnels) != 2 {
		t.Fatalf("State.Tunnels must be projected from profiles, got %d: %+v", len(st.Tunnels), st.Tunnels)
	}
	tn := st.Tunnels[0]
	if tn.ProfileID != profA || tn.Iface != "fnv-wg1" || tn.Idx != 1 ||
		tn.Mark != policy.TunnelMark(1) || tn.Table != policy.TunnelTable(1) || tn.Prio != policy.TunnelPrio(1) {
		t.Fatalf("projected tunnel fields: %+v", tn)
	}
	// 期望路由来自同一条投影，且只给 Up 的隧道铺（profB 的接口不在 ⇒ 不产生路由）。
	if len(st.Routes) != 1 || st.Routes[0].Dev != "fnv-wg1" || st.Routes[0].Table != policy.TunnelTable(1) {
		t.Fatalf("routes: %+v", st.Routes)
	}
}
