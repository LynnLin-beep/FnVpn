package domain_test

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func sitePeer(name, profile string, cidrs ...string) domain.Peer {
	out := domain.Peer{Name: name, ProfileID: profile, Kind: domain.PeerSite, Enabled: true}
	for _, c := range cidrs {
		out.AllowedCIDRs = append(out.AllowedCIDRs, pfx(c))
	}
	return out
}

// codesOf 取出全部 Issue code（顺序保留），便于断言"两个码都在"。
func codesOf(iss []domain.Issue) []string {
	out := make([]string, 0, len(iss))
	for _, i := range iss {
		out = append(out, i.Code)
	}
	return out
}

// 站点到站点的第一类事故：对端子网撞上 NAS 自己的 LAN（会把整个局域网打进隧道）。
func TestSiteConflictDetectsLocalLANCollision(t *testing.T) {
	local := []netip.Prefix{pfx("192.168.10.0/24")}
	peers := []domain.Peer{sitePeer("bj", "prof_aaaaaaaa", "10.181.0.0/24", "192.168.10.0/24")}
	iss := domain.SiteConflict(local, peers)
	if !domain.HasErrors(iss) || iss[0].Code != "CIDR_OVERLAP" {
		t.Fatalf("%+v", iss)
	}
	if !strings.Contains(iss[0].Message, "192.168.10.0/24") {
		t.Fatalf("%+v", iss[0])
	}
	// 必须指名是谁的子网（多站点时用户要能定位到那条对端）。
	if !strings.Contains(iss[0].Message, "bj") {
		t.Fatalf("%+v", iss[0])
	}
	// 这一类只在"对端撞本机 LAN"时触发，不该顺带报双向冲突码。
	for _, c := range codesOf(iss) {
		if c == "S2S_CIDR_CONFLICT" {
			t.Fatalf("local-LAN collision must not report the peer↔peer code: %+v", iss)
		}
	}
}

// 第二类：两个站点对端抢同一网段（先到的能通，后到的黑洞）。
func TestSiteConflictDetectsPeerPeerCollision(t *testing.T) {
	peers := []domain.Peer{
		sitePeer("bj", "prof_aaaaaaaa", "192.168.50.0/24"),
		sitePeer("sh", "prof_bbbbbbbb", "192.168.50.128/25"),
	}
	iss := domain.SiteConflict(nil, peers)
	if !domain.HasErrors(iss) {
		t.Fatalf("%+v", iss)
	}
	// I5：远端⟷远端**只发一个码**（S2S_CIDR_CONFLICT），不再额外附 CIDR_OVERLAP。
	if len(iss) != 1 {
		t.Fatalf("one conflict must yield exactly one issue, got %d: %+v", len(iss), iss)
	}
	if iss[0].Code != "S2S_CIDR_CONFLICT" {
		t.Fatalf("%+v", iss[0])
	}
	// 消息里必须点名两侧归属（站点名 + profileID）与被撞的网段。
	for _, want := range []string{"bj", "sh", "prof_aaaaaaaa", "prof_bbbbbbbb"} {
		if !strings.Contains(iss[0].Message, want) {
			t.Fatalf("message must name %q: %+v", want, iss[0])
		}
	}
	if !strings.Contains(iss[0].Message, "192.168.50") {
		t.Fatalf("%+v", iss[0])
	}
}

// 同一远端网段被**两个 profile / 两条 tunnel** 同时宣告（跨实例重复声明）：
// 主表路由只能指向一条隧道，另一条必然成黑洞 —— 必须在编译/校验期拦下。
func TestSiteConflictDetectsCrossProfileDuplicate(t *testing.T) {
	peers := []domain.Peer{
		sitePeer("bj-office", "prof_aaaaaaaa", "10.181.0.9/32", "172.20.0.0/16"),
		sitePeer("sh-office", "prof_cccccccc", "10.181.0.10/32", "172.20.0.0/16"),
	}
	iss := domain.SiteConflict([]netip.Prefix{pfx("192.168.10.0/24")}, peers)
	if !domain.HasErrors(iss) {
		t.Fatalf("duplicate remote subnet across two profiles must be rejected: %+v", iss)
	}
	// I5：一个冲突一个码。
	if got := codesOf(iss); len(got) != 1 || got[0] != "S2S_CIDR_CONFLICT" {
		t.Fatalf("want exactly one S2S_CIDR_CONFLICT, got %v", got)
	}
	if !strings.Contains(iss[0].Message, "172.20.0.0/16") {
		t.Fatalf("conflict must name the duplicated subnet: %+v", iss[0])
	}
	if !strings.Contains(iss[0].Message, "prof_cccccccc") {
		t.Fatalf("conflict must name the peer's profile: %+v", iss[0])
	}
}

// I4：对端身份用 PublicKey 而不是 Name —— 跨 profile 同名对端不许被当成同一个。
func TestSiteConflictIdentityIsPublicKeyNotName(t *testing.T) {
	const keyA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	const keyB = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
	// 同名、不同公钥、不同 profile：两个真对端抢同一网段 → 必须报冲突。
	same := []domain.Peer{
		{Name: "bj-office", ProfileID: "prof_aaaaaaaa", Kind: domain.PeerSite, Enabled: true,
			PublicKey: keyA, AllowedCIDRs: []netip.Prefix{pfx("192.168.50.0/24")}},
		{Name: "bj-office", ProfileID: "prof_cccccccc", Kind: domain.PeerSite, Enabled: true,
			PublicKey: keyB, AllowedCIDRs: []netip.Prefix{pfx("192.168.50.0/24")}},
	}
	if iss := domain.SiteConflict(nil, same); !domain.HasErrors(iss) {
		t.Fatalf("same name + different public key must still be a conflict: %+v", iss)
	}
	// 同一公钥（同一个对端）在两个 profile 下重复登记：不是"两个站点抢网段"。
	sameKey := []domain.Peer{
		{Name: "bj-a", ProfileID: "prof_aaaaaaaa", Kind: domain.PeerSite, Enabled: true,
			PublicKey: keyA, AllowedCIDRs: []netip.Prefix{pfx("192.168.50.0/24")}},
		{Name: "bj-b", ProfileID: "prof_cccccccc", Kind: domain.PeerSite, Enabled: true,
			PublicKey: keyA, AllowedCIDRs: []netip.Prefix{pfx("192.168.50.128/25")}},
	}
	if iss := domain.SiteConflict(nil, sameKey); domain.HasErrors(iss) {
		t.Fatalf("same public key = same peer, not a conflict: %+v", iss)
	}
}

// I5：同一网段被 3 个对端宣告 → 只报 1 条（按网段去重，不是 O(n²) 堆叠）。
func TestSiteConflictDedupesBySubnet(t *testing.T) {
	peers := []domain.Peer{
		sitePeer("a", "prof_a", "192.168.50.0/24"),
		sitePeer("b", "prof_b", "192.168.50.0/24"),
		sitePeer("c", "prof_c", "192.168.50.0/24"),
	}
	for i := range peers {
		peers[i].PublicKey = "KEY" + peers[i].Name + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	}
	iss := domain.SiteConflict(nil, peers)
	if len(iss) != 1 || iss[0].Code != "S2S_CIDR_CONFLICT" {
		t.Fatalf("3 peers announcing the same subnet must yield exactly 1 issue: %+v", iss)
	}
	// 本机 LAN 维度的去重同理：同一远端网段撞多个 local 前缀只报一次。
	local := []netip.Prefix{pfx("10.0.0.0/8"), pfx("10.20.0.0/16")}
	one := []domain.Peer{sitePeer("a", "prof_a", "10.20.30.0/24")}
	if iss := domain.SiteConflict(local, one); len(iss) != 1 || iss[0].Code != "CIDR_OVERLAP" {
		t.Fatalf("local-side dedupe: %+v", iss)
	}
}

// I5：条数上界 20（超出截断并明说，不假装只有 20 条）。
func TestSiteConflictCapsIssueCount(t *testing.T) {
	var peers []domain.Peer
	for i := 0; i < 30; i++ {
		p := sitePeer("p", "prof_"+string(rune('a'+i%26)), "10."+itoa(i)+".0.0/16")
		p.PublicKey = "KEY" + itoa(i) + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
		peers = append(peers, p)
	}
	iss := domain.SiteConflict([]netip.Prefix{pfx("10.0.0.0/8")}, peers)
	if len(iss) > 21 { // 20 条冲突 + 1 条截断说明
		t.Fatalf("too many issues: %d", len(iss))
	}
	if len(iss) != 21 {
		t.Fatalf("want 20 conflicts + 1 truncation note, got %d", len(iss))
	}
	// N4：截断说明必须是中性文案 + 中性码（不冒充某一种冲突的码）。
	last := iss[len(iss)-1]
	if last.Code != "SITE_CONFLICT_TRUNCATED" {
		t.Fatalf("truncation note must carry its own code, got %q", last.Code)
	}
	if !strings.Contains(last.Message, "已截断") {
		t.Fatalf("truncation must be explicit: %+v", last)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

// 隧道网段（10.181.0.0/24）与站点网段不冲突时必须放行。
func TestSiteConflictAllowsDisjoint(t *testing.T) {
	peers := []domain.Peer{sitePeer("bj", "prof_aaaaaaaa", "10.181.0.9/32", "192.168.60.0/24")}
	if iss := domain.SiteConflict([]netip.Prefix{pfx("192.168.10.0/24")}, peers); domain.HasErrors(iss) {
		t.Fatalf("%+v", iss)
	}
}

// 停用/吊销的对端不参与渲染，也不该拦住 apply（否则"停用一个站点"会变成改不动配置）。
func TestSiteConflictIgnoresDisabledAndRevoked(t *testing.T) {
	revoked := time.Unix(1700000000, 0).UTC()
	peers := []domain.Peer{
		{Name: "old", Kind: domain.PeerSite, Enabled: true, RevokedAt: &revoked,
			AllowedCIDRs: []netip.Prefix{pfx("192.168.10.0/24")}},
		{Name: "off", Kind: domain.PeerSite, Enabled: false,
			AllowedCIDRs: []netip.Prefix{pfx("192.168.10.0/24")}},
	}
	if iss := domain.SiteConflict([]netip.Prefix{pfx("192.168.10.0/24")}, peers); domain.HasErrors(iss) {
		t.Fatalf("%+v", iss)
	}
}

// 设备对端（device）的 /32 与站点网段并存不产生冲突；但同一对端自己内部的
// "父段 + 子段"不算冲突（不是"两个宣告者抢同一段"）。
func TestSiteConflictSamePeerOwnNestingIsNotConflict(t *testing.T) {
	peers := []domain.Peer{
		sitePeer("bj", "prof_aaaaaaaa", "192.168.50.0/24", "192.168.50.128/25"),
		{Name: "phone", Kind: domain.PeerDevice, Enabled: true,
			AllowedCIDRs: []netip.Prefix{pfx("10.181.0.2/32")}},
	}
	if iss := domain.SiteConflict(nil, peers); domain.HasErrors(iss) {
		t.Fatalf("%+v", iss)
	}
}

// 交叉网段（既不包含也不相等，但用 /24 覆盖不了一半的情况）也必须判冲突：
// 192.168.50.0/24 与 192.168.50.128/25 是包含关系，而 192.168.50.0/25 与
// 192.168.50.0/24 亦然。真正的"部分重叠"在 CIDR 里只可能是包含，
// 因此用一对同长但需要父段覆盖的情况来断言判定不是只比字符串。
func TestSiteConflictUsesPrefixOverlapNotStringEquality(t *testing.T) {
	peers := []domain.Peer{
		sitePeer("bj", "prof_aaaaaaaa", "10.0.0.0/8"),
		sitePeer("sh", "prof_bbbbbbbb", "10.20.30.0/24"),
	}
	if iss := domain.SiteConflict(nil, peers); !domain.HasErrors(iss) {
		t.Fatalf("10.0.0.0/8 contains 10.20.30.0/24: %+v", iss)
	}
	// 双栈/无效前缀不得误判（IPv6 与 IPv4"比较"没有意义）。
	if iss := domain.SiteConflict([]netip.Prefix{pfx("2001:db8::/32")},
		[]domain.Peer{sitePeer("bj", "prof_aaaaaaaa", "192.168.10.0/24")}); domain.HasErrors(iss) {
		t.Fatalf("%+v", iss)
	}
}

// MergeCIDRs 是 policy.MergePrefixes 的唯一实现（driver/wireguard 归并站点网段用）。
func TestMergeCIDRs(t *testing.T) {
	got := domain.MergeCIDRs([]netip.Prefix{
		pfx("192.168.50.128/25"), pfx("192.168.50.0/25"), // 兄弟 → /24
		pfx("10.0.0.0/8"), pfx("10.1.0.0/16"), // 包含 → 只留 /8
		pfx("172.20.0.0/24"),
	})
	want := []string{"10.0.0.0/8", "172.20.0.0/24", "192.168.50.0/24"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Fatalf("got[%d]=%s want %s", i, got[i], want[i])
		}
	}
	if empty := domain.MergeCIDRs(nil); empty == nil || len(empty) != 0 {
		t.Fatalf("empty input must yield empty non-nil slice: %#v", empty)
	}
	// 归零：10.1.2.3/8 的"主机位"必须被掩掉（否则 nft interval set 会报 interval conflict）。
	if got := domain.MergeCIDRs([]netip.Prefix{pfx("10.1.2.3/8")}); len(got) != 1 || got[0].String() != "10.0.0.0/8" {
		t.Fatalf("%v", got)
	}
}
