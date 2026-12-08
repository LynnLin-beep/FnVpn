package routing

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
)

const testWGKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

// F1：未启用的实例（新建即 draft / 用户停用）**不参与**编译。
//
// 这是 F1 的根：ProjectTunnels 若把它投影出来，RuleOps 就会铺
// `route replace default dev fnv-wgN`，而那个接口根本不存在 —— live 下每次
// apply 都必然失败并整表回滚。
func TestProjectTunnelsSkipsDisabledProfiles(t *testing.T) {
	profiles := []domain.Profile{
		{ID: profA, Name: "on", Protocol: domain.ProtoWireGuard, Enabled: true, TableID: 1,
			Spec: domain.WGServerSpec{Address: mustP("10.181.0.1/24"), ListenPort: 51820, MTU: 1420, PrivateKey: testWGKey}},
		{ID: profB, Name: "draft", Protocol: domain.ProtoWireGuard, Enabled: false, TableID: 2,
			Spec: domain.WGServerSpec{Address: mustP("10.182.0.1/24"), ListenPort: 51821, MTU: 1420, PrivateKey: testWGKey}},
	}
	var probed []string
	tunnels, iss := ProjectTunnels(profiles, func(p domain.Profile) bool {
		probed = append(probed, p.ID)
		return true
	})
	if len(iss) != 0 {
		t.Fatalf("停用实例不是 issue：%v", iss)
	}
	if len(tunnels) != 1 || tunnels[0].ProfileID != profA {
		t.Fatalf("只有启用的实例参与编译，got %+v", tunnels)
	}
	// 关键：连"接口是否在"都不该问 —— 问一次就说明它进了投影路径。
	if len(probed) != 1 || probed[0] != profA {
		t.Fatalf("未启用实例不得触发接口探测，probed=%v", probed)
	}
}

// F2：AllowedIPs 必须按**角色**投影（客户端的模式 / 服务端的对端）。
//
// 这份投影是探测可达性检查的唯一输入：投影错了，检查就是摆设。
func TestProjectTunnelsAllowedIPs(t *testing.T) {
	cases := []struct {
		name string
		spec domain.WGClientSpec
		want []string
	}{
		{name: "full", spec: domain.WGClientSpec{Address: mustP("10.181.0.2/24"), Mode: domain.WGFull},
			want: []string{"0.0.0.0/0"}},
		{name: "split", spec: domain.WGClientSpec{Address: mustP("10.181.0.2/24"), Mode: domain.WGSplit,
			SplitCIDRs: []netip.Prefix{mustP("192.168.50.0/24"), mustP("192.168.50.0/24")}},
			want: []string{"192.168.50.0/24"}},
		{name: "lan-only-empty-falls-back-to-tunnel-prefix", spec: domain.WGClientSpec{Address: mustP("10.181.0.2/24"), Mode: domain.WGLanOnly},
			want: []string{"10.181.0.0/24"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := domain.Profile{ID: profA, Name: "c", Protocol: domain.ProtoWireGuard, Enabled: true, TableID: 1, Spec: tc.spec}
			tunnels, iss := ProjectTunnels([]domain.Profile{p}, nil)
			if len(iss) != 0 || len(tunnels) != 1 {
				t.Fatalf("tunnels=%+v iss=%+v", tunnels, iss)
			}
			got := make([]string, 0, len(tunnels[0].AllowedIPs))
			for _, x := range tunnels[0].AllowedIPs {
				got = append(got, x.String())
			}
			if len(got) != len(tc.want) {
				t.Fatalf("allowed = %v, want %v", got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("allowed = %v, want %v", got, tc.want)
				}
			}
		})
	}

	t.Run("server-union-of-enabled-peers", func(t *testing.T) {
		p := domain.Profile{ID: profA, Name: "s", Protocol: domain.ProtoWireGuard, Enabled: true, TableID: 1,
			Spec: domain.WGServerSpec{Address: mustP("10.181.0.1/24"), ListenPort: 51820, MTU: 1420, PrivateKey: testWGKey}}
		revokedAt := t0
		revoked := domain.Peer{ProfileID: profA, Name: "old", Kind: domain.PeerSite, Enabled: true,
			RevokedAt: &revokedAt, AllowedCIDRs: []netip.Prefix{mustP("10.9.0.0/16")}}
		peers := []domain.Peer{
			{ProfileID: profA, Name: "site", Kind: domain.PeerSite, Enabled: true,
				TunnelIP: netip.MustParseAddr("10.181.0.5"), AllowedCIDRs: []netip.Prefix{mustP("192.168.50.0/24")}},
			{ProfileID: profA, Name: "off", Kind: domain.PeerSite, Enabled: false,
				TunnelIP: netip.MustParseAddr("10.181.0.6"), AllowedCIDRs: []netip.Prefix{mustP("10.7.0.0/16")}},
			{ProfileID: profB, Name: "other-profile", Kind: domain.PeerSite, Enabled: true,
				AllowedCIDRs: []netip.Prefix{mustP("10.8.0.0/16")}},
			revoked,
		}
		tunnels, iss := ProjectTunnelsWithPeers([]domain.Profile{p}, peers, nil)
		if len(iss) != 0 || len(tunnels) != 1 {
			t.Fatalf("tunnels=%+v iss=%+v", tunnels, iss)
		}
		got := map[string]bool{}
		for _, x := range tunnels[0].AllowedIPs {
			got[x.String()] = true
		}
		for _, want := range []string{"10.181.0.5/32", "192.168.50.0/24"} {
			if !got[want] {
				t.Fatalf("服务端 AllowedIPs 必须含 %s，got %v", want, got)
			}
		}
		for _, bad := range []string{"10.7.0.0/16", "10.8.0.0/16", "10.9.0.0/16", "10.181.0.6/32"} {
			if got[bad] {
				t.Fatalf("停用/吊销/别的实例的对端不得计入 AllowedIPs：%s（got %v）", bad, got)
			}
		}
	})
}

// F2 的 Engine 端：编译期拒绝时**一条命令都不发**。
//
// "拒绝 apply"必须发生在装载之前：一旦先装了一半再发现探测目标不可达，
// 用户会得到一份"看起来装上了、实际会阻断"的规则集。
func TestReconcileRejectsUnreachableProbeTargetWithZeroCommands(t *testing.T) {
	f := newFixture(t, twoHopPolicy()) // 默认 on_all_down=block
	f.eng.d.TunnelSource = func(context.Context) ([]policy.Tunnel, error) {
		tun := testTunnels()[0]
		tun.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}
		return []policy.Tunnel{tun}, nil
	}
	if _, err := f.eng.Reconcile(context.Background(), "probe-unreachable"); !errors.Is(err, policy.ErrProbeUnreachable) {
		t.Fatalf("want ErrProbeUnreachable, got %v", err)
	}
	if n := len(f.ex.Records()); n != 0 {
		t.Fatalf("编译期拒绝必须零副作用，got %d records: %+v", n, f.ex.Records())
	}
	if n := f.countRun("/usr/sbin/nft"); n != 0 {
		t.Fatalf("不得调用 nft，got %d", n)
	}
}

// F1 的配套：活动出口指向**已停用**的实例时，不能让整份规则集变成不可编译。
//
// 如果只做"停用实例不投影"而不处理 policy_runtime 里的旧活动出口，Compile 会按
// ErrNoTunnel 拒绝整表 —— 用户停用一个实例，所有策略都 apply 不了（比原缺陷更糟）。
func TestReconcileToleratesActiveHopToDisabledProfile(t *testing.T) {
	f := newFixture(t, twoHopPolicy()) // 活动出口 = profA
	f.eng.d.TunnelSource = nil
	f.eng.d.TunnelUp = func(domain.Profile) bool { return true }
	f.eng.d.ProfileSource = func(context.Context) ([]domain.Profile, error) {
		return []domain.Profile{
			// profA 已停用：不参与编译，但它仍是库里的活动出口。
			{ID: profA, Name: "off", Protocol: domain.ProtoWireGuard, Enabled: false, TableID: 1,
				Spec: domain.WGServerSpec{Address: mustP("10.181.0.1/24"), ListenPort: 51820, MTU: 1420, PrivateKey: testWGKey}},
			{ID: profB, Name: "on", Protocol: domain.ProtoWireGuard, Enabled: true, TableID: 2,
				Spec: domain.WGServerSpec{Address: mustP("10.182.0.1/24"), ListenPort: 51821, MTU: 1420, PrivateKey: testWGKey}},
		}, nil
	}
	res, err := f.eng.Reconcile(context.Background(), "active-hop-disabled")
	if err != nil {
		t.Fatalf("停用实例不得让整表不可编译：%v", err)
	}
	if !res.Loaded {
		t.Fatalf("规则集应正常装载：%+v", res)
	}
	txt := f.rulesetText(t)
	if strings.Contains(txt, "fnv-wg1") {
		t.Fatalf("停用实例不得出现在规则集里：\n%s", txt)
	}
	if !strings.Contains(txt, "fnv-wg2") {
		t.Fatalf("仍然可用的候选必须被使用：\n%s", txt)
	}
}

// F2 的 "direct 仍可 apply" 一侧：探测目标不可达只告警，不阻断装载。
//
// 用户显式选择 on_all_down=direct = "宁可明文也要通"，此时探针不可达不会造成
// 永久断网（block 分支不会触发），所以不能拒绝 apply —— 只把"这条候选永远测不通"
// 作为 warning 交给 UI。
func TestReconcileAllowsDirectFallbackWithUnreachableProbeTarget(t *testing.T) {
	pol := twoHopPolicy()
	pol.OnAllDown = policy.OnAllDownDirect
	f := newFixture(t, pol)
	f.eng.d.TunnelSource = func(context.Context) ([]policy.Tunnel, error) {
		var out []policy.Tunnel
		for _, tun := range testTunnels() {
			tun.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}
			out = append(out, tun)
		}
		return out, nil
	}
	res, err := f.eng.Reconcile(context.Background(), "direct-unreachable")
	if err != nil {
		t.Fatalf("on_all_down=direct 不得因探测可达性被拒绝：%v", err)
	}
	if !res.Loaded {
		t.Fatalf("direct 策略必须照常装载：%+v", res)
	}
	warned := false
	for _, w := range res.Warnings {
		if w.Code == "PROBE_TARGET_UNREACHABLE" && w.Severity == domain.SeverityWarning {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("必须给出 PROBE_TARGET_UNREACHABLE 告警：%+v", res.Warnings)
	}
}
