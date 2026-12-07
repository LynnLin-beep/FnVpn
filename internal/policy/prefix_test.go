package policy

import (
	"net/netip"
	"reflect"
	"testing"
)

func mustP(t *testing.T, ss ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// nft interval set 拒绝重叠元素（"interval ... conflicts"）→ 归并是装载前提。
func TestMergePrefixes(t *testing.T) {
	cases := []struct{ in, want []string }{
		{[]string{"10.0.0.0/8", "10.1.0.0/16"}, []string{"10.0.0.0/8"}},
		{[]string{"192.168.0.0/24", "192.168.1.0/24"}, []string{"192.168.0.0/23"}},
		{[]string{"192.168.0.0/24", "192.168.1.0/24", "192.168.2.0/24", "192.168.3.0/24"}, []string{"192.168.0.0/22"}},
		{[]string{"10.1.2.3/8", "192.168.50.0/24"}, []string{"10.0.0.0/8", "192.168.50.0/24"}},
		{[]string{"0.0.0.0/0"}, []string{"0.0.0.0/0"}},
	}
	for _, c := range cases {
		if got, want := MergePrefixes(mustP(t, c.in...)), mustP(t, c.want...); !reflect.DeepEqual(got, want) {
			t.Fatalf("in=%v got %v want %v", c.in, got, want)
		}
	}
	if MergePrefixes(nil) == nil {
		t.Fatal("must not return nil (JSON null)")
	}
}

func TestOverlapsAndCIDRConflicts(t *testing.T) {
	if !Overlaps(netip.MustParsePrefix("192.168.10.0/24"), netip.MustParsePrefix("192.168.0.0/16")) {
		t.Fatal("nested must overlap")
	}
	if Overlaps(netip.MustParsePrefix("192.168.10.0/24"), netip.MustParsePrefix("192.168.20.0/24")) {
		t.Fatal("disjoint")
	}
	a, b, ok := CIDRConflicts(mustP(t, "10.181.0.0/24"), mustP(t, "192.168.10.0/24", "10.181.0.0/24"))
	if !ok || a.String() != "10.181.0.0/24" || b.String() != "10.181.0.0/24" {
		t.Fatalf("%v %v %v", a, b, ok)
	}
	if _, _, ok := CIDRConflicts(mustP(t, "10.0.0.0/8"), mustP(t, "192.168.0.0/16")); ok {
		t.Fatal("disjoint sets")
	}
}
