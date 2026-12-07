package domain_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/domain"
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
	if !domain.HasErrors(iss) || iss[0].Code != "CIDR_OVERLAP" {
		t.Fatalf("%+v", iss)
	}
	// 双向冲突（两侧都宣告同一网段/其子段）必须能按 S2S 专属码单独识别。
	var sawS2S bool
	for _, i := range iss {
		if i.Code == "S2S_CIDR_CONFLICT" {
			sawS2S = true
			if !strings.Contains(i.Message, "192.168.50.0/24") && !strings.Contains(i.Message, "192.168.50.128/25") {
				t.Fatalf("%+v", i)
			}
			if !strings.Contains(i.Message, "prof_aaaaaaaa") || !strings.Contains(i.Message, "prof_bbbbbbbb") {
				t.Fatalf("S2S issue must name both sides' profiles: %+v", i)
			}
		}
	}
	if !sawS2S {
		t.Fatalf("bidirectional conflict must carry S2S_CIDR_CONFLICT: %+v", iss)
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
	if got := codesOf(iss); len(got) < 2 {
		t.Fatalf("want both CIDR_OVERLAP and S2S_CIDR_CONFLICT, got %v", got)
	}
	var msg string
	for _, i := range iss {
		if i.Code == "S2S_CIDR_CONFLICT" {
			msg = i.Message
		}
	}
	if !strings.Contains(msg, "172.20.0.0/16") {
		t.Fatalf("conflict must name the duplicated subnet: %q", msg)
	}
}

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
