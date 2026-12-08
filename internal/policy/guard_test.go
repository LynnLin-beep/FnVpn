package policy

import (
	"net/netip"
	"reflect"
	"sort"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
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
		if !hasCode(iss, "POLICY_CATCH_ALL", domain.SeverityWarning) {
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

// issueSig 把一组 issue 变成可比较的签名（排序后），用于"两种写法必须同判"。
func issueSig(iss []domain.Issue) []string {
	out := make([]string, 0, len(iss))
	for _, i := range iss {
		out = append(out, string(i.Severity)+"|"+i.Code+"|"+i.Field)
	}
	sort.Strings(out)
	return out
}

// G2：判据随归一后的语义走，不随用户写法走。
// [0.0.0.0/1,128.0.0.0/1] 与 0.0.0.0/0 是同一个集合 → 必须得到完全相同的判定。
func TestGuardNormalizesEquivalentWritings(t *testing.T) {
	halves := Classifier{DstCIDRs: []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}}
	whole := Classifier{DstCIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}
	if got, want := issueSig(guard().CheckClassifier(halves)), issueSig(guard().CheckClassifier(whole)); !reflect.DeepEqual(got, want) {
		t.Fatalf("两个 /1 与 /0 判定不同: %v vs %v", got, want)
	}
	// 关键回归：旧实现把 [0.0.0.0/1] 当"显式覆盖 127.0.0.0/8"判 error，挡住主用例。
	if hasCode(guard().CheckClassifier(halves), "POLICY_MANAGEMENT_CONFLICT", domain.SeverityError) {
		t.Fatal("全 IPv4（两个 /1 写法）不得被判 error")
	}
	if !hasCode(guard().CheckClassifier(halves), "POLICY_CATCH_ALL", domain.SeverityWarning) {
		t.Fatal("全 IPv4 必须告警")
	}

	// 0.0.0.0/0+8099 与 fallback+8099 同判：都显式点名了管理端口 → 都 error。
	explicitUniv := Classifier{DstCIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		Ports: []PortRange{{Proto: "tcp", From: 8099, To: 8099}}}
	fallbackPort := Classifier{Fallback: true, Ports: []PortRange{{Proto: "tcp", From: 8099, To: 8099}}}
	got, want := issueSig(guard().CheckClassifier(explicitUniv)), issueSig(guard().CheckClassifier(fallbackPort))
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("0.0.0.0/0+8099 与 fallback+8099 判定不同: %v vs %v", got, want)
	}
	if !hasCode(guard().CheckClassifier(explicitUniv), "POLICY_MANAGEMENT_CONFLICT", domain.SeverityError) {
		t.Fatal("0.0.0.0/0 + 8099 必须 error")
	}
	// 重复/被包含的写法不能重复报错：[10.0.0.0/8, 10.1.0.0/16] 只算一次。
	dup := Classifier{DstCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("10.1.0.0/16")}}
	if iss := guard().CheckClassifier(dup); len(iss) != 0 {
		t.Fatalf("无关网段不应有 issue: %v", iss)
	}
}

// G1②：源维度。把管理客户端所在的网段当源 → 管理面回程会被带进隧道。
func TestGuardRejectsMgmtSourceDimension(t *testing.T) {
	g := NewGuard([]netip.Prefix{netip.MustParsePrefix("192.168.10.133/32")}, 8099,
		[]netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")})

	// 端口不限（= 含管理端口）→ error。
	if !hasCode(g.CheckClassifier(Classifier{SrcCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.10.133/32")}}),
		"POLICY_MANAGEMENT_CONFLICT", domain.SeverityError) {
		t.Fatal("管理网段当源必须被拒")
	}
	// 明确指出端口 → error。
	if !hasCode(g.CheckClassifier(Classifier{SrcCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")},
		Ports: []PortRange{{Proto: "tcp", From: 8000, To: 9000}}}),
		"POLICY_MANAGEMENT_CONFLICT", domain.SeverityError) {
		t.Fatal("管理网段当源 + 端口覆盖 8099 必须被拒")
	}
	// 只打非管理端口 → 不构成自锁。
	if hasCode(g.CheckClassifier(Classifier{SrcCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")},
		Ports: []PortRange{{Proto: "tcp", From: 51413, To: 51413}}}),
		"POLICY_MANAGEMENT_CONFLICT", domain.SeverityError) {
		t.Fatal("只打非管理端口不该被拒")
	}
	// 源不在管理网段 → 不报。
	if iss := g.CheckClassifier(Classifier{SrcCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}); len(iss) != 0 {
		t.Fatalf("非管理源网段不该有 issue: %v", iss)
	}
	// 未配置管理源网段（nil）时源维度不参与判定 —— 不硬编码猜测 RFC1918，
	// 但也不能装成"检查过了"：必须给一条 warning（见下一条用例）。
	if iss := guard().CheckClassifier(Classifier{SrcCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.10.133/32")}}); len(iss) != 1 ||
		!hasCode(iss, "POLICY_SRC_GUARD_UNAVAILABLE", domain.SeverityWarning) {
		t.Fatalf("LocalCIDRs 未配置时必须告警（且不猜）: %v", iss)
	}
}

// G0 回归：LocalCIDRs 未配置时，源维度旧实现是「静默放行 + 零 issue」。
// 用户看到全绿、以为自己被检查过，实际源维度根本没判 —— 改为 warning。
func TestGuardSrcDimensionUnavailableWithoutLocalCIDRs(t *testing.T) {
	g := NewGuard(nil, 0, nil) // 未配置 LAN 网段
	// ① 按源分类 → 必须告警，且不得误判 error（没有网段可比，不能凭空拒绝）。
	iss := g.CheckClassifier(Classifier{SrcCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}})
	if !hasCode(iss, "POLICY_SRC_GUARD_UNAVAILABLE", domain.SeverityWarning) {
		t.Fatalf("want POLICY_SRC_GUARD_UNAVAILABLE, got %v", iss)
	}
	if hasCode(iss, "POLICY_MANAGEMENT_CONFLICT", domain.SeverityError) {
		t.Fatalf("缺网段不得判 error: %v", iss)
	}
	for _, i := range iss {
		if i.Code == "POLICY_SRC_GUARD_UNAVAILABLE" && i.Hint == "" {
			t.Fatal("告警必须给出如何修复（配置 LAN 网段）")
		}
	}
	// ② 不按源分类的策略不该被这条告警刷屏。
	if iss := g.CheckClassifier(Classifier{DstCIDRs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}); len(iss) != 0 {
		t.Fatalf("无源条件的策略不该有 issue: %v", iss)
	}
	// ③ 配了 LAN 网段就不再有这条告警（改为真判定）。
	withLocal := NewGuard(nil, 0, []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")})
	if iss := withLocal.CheckClassifier(Classifier{SrcCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}); len(iss) != 0 {
		t.Fatalf("已配网段且不相交时不该有 issue: %v", iss)
	}
	// ④ 全量兜底 + 源条件：两条告警相互独立，不能因为先写了一条就吞掉另一条。
	catchAll := g.CheckClassifier(Classifier{Fallback: true, SrcCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}})
	if !hasCode(catchAll, "POLICY_CATCH_ALL", domain.SeverityWarning) ||
		!hasCode(catchAll, "POLICY_SRC_GUARD_UNAVAILABLE", domain.SeverityWarning) {
		t.Fatalf("两条告警都必须存在: %v", catchAll)
	}
}

// G1③：进程维度。控制面自己进隧道 = 改完路由再也连不上来改回去。
func TestGuardRejectsMgmtCgroup(t *testing.T) {
	for _, cg := range []string{
		"system.slice/" + MgmtUnitName,      // system.slice/fnosvpn.service
		MgmtUnitName,                        // fnosvpn.service
		MgmtSliceName,                       // fnosvpn.slice
		"system.slice/system-fnosvpn.slice", // systemd 子 slice 的目录名
	} {
		c := Classifier{Cgroups: []string{cg}}
		if !hasCode(guard().CheckClassifier(c), "POLICY_MANAGEMENT_CONFLICT", domain.SeverityError) {
			t.Fatalf("cgroup %q 必须被拒", cg)
		}
	}
	for _, cg := range []string{"system.slice/qbittorrent.service", "system.slice/notfnosvpn.slice"} {
		if iss := guard().CheckClassifier(Classifier{Cgroups: []string{cg}}); len(iss) != 0 {
			t.Fatalf("cgroup %q 不该有 issue: %v", cg, iss)
		}
	}
}

// 只打到管理地址的**非管理端口**（443）不是自锁：新判据要求端口也打到管理端口。
func TestGuardAllowsExplicitMgmtDstOnNonMgmtPort(t *testing.T) {
	c := Classifier{DstCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.10.133/32")},
		Ports: []PortRange{{Proto: "tcp", From: 443, To: 443}}}
	if iss := guard().CheckClassifier(c); len(iss) != 0 {
		t.Fatalf("443 到管理地址不该有 issue: %v", iss)
	}
}

// G3：运行期豁免的契约在守卫里导出，Task 6 必须复用同一来源。
func TestGuardExemptContract(t *testing.T) {
	if GuardExemptPort(0) != MgmtPortDefault {
		t.Fatalf("默认端口来源不一致: %d", GuardExemptPort(0))
	}
	if GuardExemptPort(9000) != 9000 {
		t.Fatalf("显式端口必须原样返回")
	}
	g := NewGuard(nil, 0, nil)
	if g.Port != GuardExemptPort(0) {
		t.Fatalf("NewGuard 未复用 GuardExemptPort: %d", g.Port)
	}
	if got := MgmtLoopbackPrefix().String(); got != "127.0.0.0/8" {
		t.Fatalf("回环前缀 = %q", got)
	}
	found := false
	for _, p := range g.Prefixes {
		if p == MgmtLoopbackPrefix() {
			found = true
		}
	}
	if !found {
		t.Fatalf("管理目标集必须含回环: %v", g.Prefixes)
	}
	// 导出的 unit 名与被拒的路径必须是同一个字符串（避免两处各写一份）。
	if !hasCode(g.CheckClassifier(Classifier{Cgroups: []string{"system.slice/" + MgmtUnitName}}),
		"POLICY_MANAGEMENT_CONFLICT", domain.SeverityError) {
		t.Fatal("MgmtUnitName 未被守卫使用")
	}
}
