package policy

import (
	"net/netip"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

func validPolicy() Policy {
	return Policy{ID: "pol_a1b2c3d4", Name: "全部出网", Enabled: true, Match: Classifier{Fallback: true},
		Egress: []EgressHop{{Priority: 2, ProfileID: "prof_bbbbbbbb"}, {Priority: 1, ProfileID: "prof_aaaaaaaa"}},
		Health: HealthPolicy{Method: "icmp"}, Switchback: SwitchbackAuto}
}

func hasErr(iss []domain.Issue, code string) bool {
	for _, i := range iss {
		if i.Code == code && i.Severity == domain.SeverityError {
			return true
		}
	}
	return false
}

func TestPolicyValidateOKAndHopOrder(t *testing.T) {
	if iss := validPolicy().Validate(); domain.HasErrors(iss) {
		t.Fatalf("%v", iss)
	}
	if h := validPolicy().HopsSorted(); h[0].Priority != 1 || h[1].Priority != 2 {
		t.Fatalf("%v", h)
	}
}

// 优先级是「有序候选」的唯一表达：必须唯一且从 1 连续。
func TestPolicyHopPriorityRules(t *testing.T) {
	p := validPolicy()
	p.Egress[0].Priority = 1
	if iss := p.Validate(); !hasErr(iss, "HOP_PRIORITY_INVALID") {
		t.Fatalf("dup: %v", iss)
	}
	p = validPolicy()
	p.Egress = []EgressHop{{Priority: 2, ProfileID: "prof_aaaaaaaa"}}
	if iss := p.Validate(); !hasErr(iss, "HOP_PRIORITY_INVALID") {
		t.Fatalf("gap: %v", iss)
	}
	p = validPolicy()
	p.Egress = nil
	if iss := p.Validate(); !hasErr(iss, "EGRESS_EMPTY") {
		t.Fatalf("empty: %v", iss)
	}
}

// cgroup 路径会逐字进规则集文本 → 形状必须严格。
func TestClassifierValidates(t *testing.T) {
	if iss := (Classifier{Ports: []PortRange{{Proto: "sctp", From: 1, To: 2}}}).Validate("match"); !hasErr(iss, "PORT_PROTO_INVALID") {
		t.Fatalf("%v", iss)
	}
	if iss := (Classifier{Ports: []PortRange{{Proto: "tcp", From: 100, To: 99}}}).Validate("match"); !hasErr(iss, "PORT_RANGE") {
		t.Fatalf("%v", iss)
	}
	for _, bad := range []string{"/a/b", "a/../b", "a//b", "a\nb", "", "a b", `a"b`} {
		if iss := (Classifier{Cgroups: []string{bad}}).Validate("match"); !hasErr(iss, "CGROUP_PATH_INVALID") {
			t.Fatalf("cgroup %q accepted", bad)
		}
	}
	if CgroupLevel("system.slice/qbittorrent.service") != 2 {
		t.Fatal("level = component count")
	}
}

func TestHealthDefaultsAndValidation(t *testing.T) {
	h := HealthPolicy{}.Normalize()
	if h.Method != "icmp" || h.IntervalMS != 1000 || h.TimeoutMS != 700 || h.FailThreshold != 3 ||
		h.RecoverThreshold != 2 || h.HoldDownS != 30 || len(h.Targets) != 2 {
		t.Fatalf("%+v", h)
	}
	if (HealthPolicy{Method: "tcp"}).Normalize().Port != 443 {
		t.Fatal("tcp default port 443")
	}
	bad := HealthPolicy{Method: "http", IntervalMS: 1000, TimeoutMS: 700, FailThreshold: 3,
		RecoverThreshold: 2, Targets: []netip.Addr{netip.MustParseAddr("1.1.1.1")}}
	if iss := bad.Validate("health"); !hasErr(iss, "PROBE_METHOD_INVALID") {
		t.Fatalf("%v", iss)
	}
	bad.Method, bad.TimeoutMS = "icmp", 2000 // 超时 ≥ 间隔
	if iss := bad.Validate("health"); !hasErr(iss, "PROBE_TIMEOUT_INVALID") {
		t.Fatalf("%v", iss)
	}
}

// R1：全候选不可用时默认 block（不是 direct）。空值必须是合法默认，未知值必须拒绝。
func TestOnAllDownDefaultAndValidation(t *testing.T) {
	if got := validPolicy().DownMode(); got != OnAllDownBlock {
		t.Fatalf("empty must mean block, got %q", got)
	}
	if got := (Policy{OnAllDown: OnAllDownDirect}).DownMode(); got != OnAllDownDirect {
		t.Fatalf("explicit direct lost: %q", got)
	}
	for _, ok := range []string{"", OnAllDownBlock, OnAllDownDirect} {
		p := validPolicy()
		p.OnAllDown = ok
		if iss := p.Validate(); domain.HasErrors(iss) {
			t.Fatalf("on_all_down=%q rejected: %v", ok, iss)
		}
	}
	p := validPolicy()
	p.OnAllDown = "drop" // 名字像我们自己的语义，但不是契约值
	if iss := p.Validate(); !hasErr(iss, "ON_ALL_DOWN_INVALID") {
		t.Fatalf("unknown mode accepted: %v", iss)
	}
}

// 兜底策略带条件是 warning 而非 error：兜底生效时条件本来就会被忽略。
func TestFallbackWithConditionsIsWarningOnly(t *testing.T) {
	c := Classifier{Fallback: true, DstCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	iss := c.Validate("match")
	if domain.HasErrors(iss) {
		t.Fatalf("must not be error: %v", iss)
	}
	found := false
	for _, i := range iss {
		if i.Code == "FALLBACK_NOT_EXCLUSIVE" && i.Severity == domain.SeverityWarning {
			found = true
		}
	}
	if !found {
		t.Fatalf("want FALLBACK_NOT_EXCLUSIVE warning: %v", iss)
	}
}

// 库里的 JSON 与 API 契约同形：归并后的 CIDR 集合、默认值都必须是 [] 而非 null。
func TestClassifierJSONRoundTripNeverNil(t *testing.T) {
	s, err := MarshalClassifier(Classifier{Fallback: true})
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnmarshalClassifier(s)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Fallback {
		t.Fatalf("%s", s)
	}
	if c, err := UnmarshalClassifier(""); err != nil || c.Fallback {
		t.Fatalf("empty must decode to zero value: %+v %v", c, err)
	}
	h, err := UnmarshalHealth("")
	if err != nil || h.Method != "icmp" || len(h.Targets) != 2 {
		t.Fatalf("empty health must normalize: %+v %v", h, err)
	}
}

// 取值集合只有一个 owner：OnAllDownValue。Validate 与 store 的写入归一都走它。
func TestOnAllDownValueNormalizes(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"", OnAllDownBlock, true},
		{OnAllDownBlock, OnAllDownBlock, true},
		{OnAllDownDirect, OnAllDownDirect, true},
		{"drop", "", false},
		{"BLOCK", "", false}, // 大小写敏感：契约值是逐字比对
	}
	for _, c := range cases {
		got, ok := OnAllDownValue(c.in)
		if ok != c.ok || got != c.want {
			t.Fatalf("OnAllDownValue(%q) = %q,%v want %q,%v", c.in, got, ok, c.want, c.ok)
		}
	}
	// 未知值不 panic 也不静默成 direct。
	if got := (Policy{OnAllDown: "drop"}).DownMode(); got != OnAllDownBlock {
		t.Fatalf("unknown mode must fall back to block, got %q", got)
	}
}
