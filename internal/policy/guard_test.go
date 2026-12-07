package policy

import (
	"net/netip"
	"testing"

	"github.com/fnosvpn/fnosvpn/internal/domain"
)

func guard() Guard {
	return NewGuard([]netip.Prefix{netip.MustParsePrefix("192.168.10.133/32")}, 8099, nil)
}

func hasCode(iss []domain.Issue, code string, sev domain.Severity) bool {
	for _, i := range iss {
		if i.Code == code && i.Severity == sev {
			return true
		}
	}
	return false
}

// 必须被拒①：显式点名管理面地址。
func TestGuardRejectsExplicitDst(t *testing.T) {
	for _, dst := range []string{"192.168.10.133/32", "127.0.0.1/32", "127.0.0.0/8", "192.168.10.0/24"} {
		c := Classifier{DstCIDRs: []netip.Prefix{netip.MustParsePrefix(dst)}}
		if !hasCode(guard().CheckClassifier(c), "POLICY_MANAGEMENT_CONFLICT", domain.SeverityError) {
			t.Fatalf("dst %s must be rejected", dst)
		}
	}
}

// 必须被拒②：无目标限制 + 命中管理端口（纯粹的自我锁定意图）。
func TestGuardRejectsMgmtPortWithCatchAllDst(t *testing.T) {
	for _, c := range []Classifier{
		{Ports: []PortRange{{Proto: "tcp", From: 8000, To: 9000}}},
		{Fallback: true, Ports: []PortRange{{Proto: "tcp", From: 8099, To: 8099}}},
	} {
		if !hasCode(guard().CheckClassifier(c), "POLICY_MANAGEMENT_CONFLICT", domain.SeverityError) {
			t.Fatalf("%+v must be rejected", c)
		}
	}
}

// 全量策略（fallback / 0.0.0.0/0）是主用例（双线冗余、全部出网），不能拒：只给 warning。
func TestGuardAllowsUniversalWithWarning(t *testing.T) {
	for _, c := range []Classifier{{Fallback: true}, {DstCIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}} {
		iss := guard().CheckClassifier(c)
		if hasCode(iss, "POLICY_MANAGEMENT_CONFLICT", domain.SeverityError) {
			t.Fatalf("universal rejected: %v", iss)
		}
		if !hasCode(iss, "POLICY_MANAGEMENT_COVERED", domain.SeverityWarning) {
			t.Fatalf("want warning: %v", iss)
		}
	}
}

// 只命中管理端口的「外部」策略合法（到不了 127.0.0.1 或 NAS 管理地址）。
func TestGuardAllowsPortWithExternalDst(t *testing.T) {
	c := Classifier{DstCIDRs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		Ports: []PortRange{{Proto: "tcp", From: 8099, To: 8099}}}
	if hasCode(guard().CheckClassifier(c), "POLICY_MANAGEMENT_CONFLICT", domain.SeverityError) {
		t.Fatal("legal policy rejected")
	}
}

func TestNewGuardDefaults(t *testing.T) {
	g := NewGuard(nil, 0, nil)
	if g.Port != 8099 {
		t.Fatalf("default port %d", g.Port)
	}
	found := false
	for _, p := range g.Prefixes {
		if p.String() == "127.0.0.0/8" {
			found = true
		}
	}
	if !found {
		t.Fatalf("loopback must always be guarded: %v", g.Prefixes)
	}
}

// 回归：默认管理地址是 127.0.0.1:8099；"故意命中 8099"必须被拒，
// 而"0.0.0.0/0 兜底"必须只告警 —— 这两条是 R1/spec §16.3 的双向边界，单独钉死。
func TestGuardPortAndUniversalBoundaries(t *testing.T) {
	mgmt := NewGuard([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, 8099, nil)
	if !hasCode(mgmt.CheckClassifier(Classifier{Ports: []PortRange{{Proto: "tcp", From: 8099, To: 8099}}}),
		"POLICY_MANAGEMENT_CONFLICT", domain.SeverityError) {
		t.Fatal("无目标限制 + 8099 必须被拒")
	}
	if hasCode(mgmt.CheckClassifier(Classifier{DstCIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}),
		"POLICY_MANAGEMENT_CONFLICT", domain.SeverityError) {
		t.Fatal("0.0.0.0/0 兜底不得被判 error")
	}
}
