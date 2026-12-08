package routing

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/netctl"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
)

// writeIfaceStat 在注入的 sysfs 根下造一个接口的 statistics（与真机同路径形状）。
func writeIfaceStat(t *testing.T, root, iface string, rx, tx int64) {
	t.Helper()
	dir := filepath.Join(root, "class", "net", iface, "statistics")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rx_bytes"), []byte(fmt.Sprintf("%d\n", rx)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tx_bytes"), []byte(fmt.Sprintf("%d\n", tx)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// nftCountersGolden 读 testdata/golden/nft_json_counters.json（nft -j 的真实形状样本）。
func nftCountersGolden(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "golden", "nft_json_counters.json"))
	if err != nil {
		t.Fatalf("golden missing: %v", err)
	}
	return string(b)
}

func ifaceOf(t *testing.T, st State, name string) netctl.IfaceCounters {
	t.Helper()
	got, ok := st.Iface[name]
	if !ok {
		t.Fatalf("state must carry an entry for %s (even when unobserved): %+v", name, st.Iface)
	}
	return got
}

// T13 的核心：State 是**真采集**的聚合 —— nft 计数器（按 comment 归因）、sysfs 接口计数、
// 现行 ip 规则、期望路由、隧道/策略投影、上一次自检结果，逐项带自己的 observed 标记。
func TestStateCollectsObservations(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	// 管理面自检查的是 Guard 回环前缀的**网络地址**（127.0.0.0/8 → 127.0.0.0），
	// 与 injectHappyState 里那两个 127.0.0.1 不是同一条 argv，这里补齐。
	for _, mark := range []string{"0x5601", "0x5602"} {
		f.ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "127.0.0.0", "mark", mark},
			exec.Result{Stdout: "local 127.0.0.0 dev lo table local src 127.0.0.1 mark " + mark + " uid 0\n"})
	}
	f.mustReconcile(t, "initial")

	// 真机接口计数：一条观测得到、另一条不存在（不得读成"零流量"）。
	writeIfaceStat(t, f.sysRoot, "fnv-wg1", 1048576, 2048)
	// nft 计数器：注入 `nft -j list table inet fnosvpn` 的样本输出。
	argv := []string{"/usr/sbin/nft", "-j", "list", "table", "inet", "fnosvpn"}
	f.ex.SetRunOutput(argv, exec.Result{Stdout: nftCountersGolden(t)})
	// 站点主表路由（I7）：`ip -4 -j route show table main` 里只取 dev 属于 fnv-* 的条目。
	f.ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "-j", "route", "show", "table", "main"},
		exec.Result{Stdout: `[
		 {"dst":"default","gateway":"192.168.10.1","dev":"eth0"},
		 {"dst":"172.20.0.0/24","dev":"fnv-wg1"}
		]`})

	st, err := f.eng.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// ① nft 计数器：三条带 comment 的规则，逐条可归因。
	if !st.CountersObserved {
		t.Fatalf("counters must be observed: %+v", st.Problems)
	}
	if len(st.Counters) != 3 {
		t.Fatalf("counters: %+v", st.Counters)
	}
	if c := st.Counters[0]; c.Comment != "guard:management" || c.Packets != 12345 || c.Bytes != 9876543 {
		t.Fatalf("counters[0]: %+v", c)
	}
	if c := st.Counters[2]; c.Chain != "mark_pre" || c.Comment != "pol_a1b2c3d4:hop1:fwd" {
		t.Fatalf("counters[2]: %+v", c)
	}

	// ② sysfs 接口计数：观测到的带值，缺失的 Observed=false（不是 0）。
	if got := ifaceOf(t, st, "fnv-wg1"); !got.Observed || got.RxBytes != 1048576 || got.TxBytes != 2048 {
		t.Fatalf("fnv-wg1: %+v", got)
	}
	if got := ifaceOf(t, st, "fnv-wg2"); got.Observed {
		t.Fatalf("absent iface must not be observed: %+v", got)
	}

	// ③ 现行 ip 规则（注入的是空数组：observed 但没有我方规则）。
	if !st.RulesObserved {
		t.Fatalf("rules must be observed: %+v", st.Problems)
	}
	if len(st.Rules) != 0 {
		t.Fatalf("rules: %+v", st.Rules)
	}

	// ④ 期望路由来自 RuleOps（table 1000+idx / default / dev），不是从文本里猜。
	want := []RouteEntry{
		{Table: policy.TunnelTable(1), Dst: "default", Dev: "fnv-wg1"},
		{Table: policy.TunnelTable(2), Dst: "default", Dev: "fnv-wg2"},
		// I7：站点网段铺在 main 表（不观测它就看不出"站点到底通不通"）。
		// eth0 的 default 不属于我们，必须被过滤掉。
		{Table: 254, Dst: "172.20.0.0/24", Dev: "fnv-wg1"},
	}
	if len(st.Routes) != len(want) {
		t.Fatalf("routes: %+v", st.Routes)
	}
	for i := range want {
		if st.Routes[i] != want[i] {
			t.Fatalf("routes[%d]=%+v want %+v", i, st.Routes[i], want[i])
		}
	}
	if !st.MainRoutesObserved {
		t.Fatalf("main-table site routes must be observed: %v", st.Problems)
	}

	// ⑤ 隧道投影：idx 的三个投影（mark/table/prio）必须自洽且与 testTunnels 一致。
	if len(st.Tunnels) != 2 {
		t.Fatalf("tunnels: %+v", st.Tunnels)
	}
	tn := st.Tunnels[0]
	if tn.ProfileID != profA || tn.Iface != "fnv-wg1" || tn.Idx != 1 ||
		tn.Mark != policy.TunnelMark(1) || tn.Table != policy.TunnelTable(1) ||
		tn.Prio != policy.TunnelPrio(1) || !tn.Active {
		t.Fatalf("tunnel[0]: %+v", tn)
	}
	// 健康状态零值时归一成 unknown（"从没观测过"不是第四种状态）。
	if tn.Health.State != policy.HealthUnknown {
		t.Fatalf("tunnel health: %+v", tn.Health)
	}
	if st.Tunnels[1].Active {
		t.Fatalf("only the active hop may be marked active: %+v", st.Tunnels[1])
	}

	// ⑥ 策略投影：活动出口、候选（含直连语义由 ProfileID=="" 表达）、回切模式。
	if len(st.Policies) != 1 {
		t.Fatalf("policies: %+v", st.Policies)
	}
	ps := st.Policies[0]
	if ps.ID != polID || ps.ActiveHop != profA || !ps.Enabled || ps.Switchback != policy.SwitchbackAuto {
		t.Fatalf("policy: %+v", ps)
	}
	if len(ps.Hops) != 2 || ps.Hops[0].ProfileID != profA || ps.Hops[1].ProfileID != profB {
		t.Fatalf("policy hops: %+v", ps.Hops)
	}

	// ⑦ 自检结果来自上一次装载（两条隧道各一条路由自检 + 一次管理面自检）。
	if len(st.Checks) == 0 {
		t.Fatalf("checks must be carried over from the last apply")
	}
	for _, c := range st.Checks {
		if !c.Observed || !c.OK {
			t.Fatalf("check: %+v", c)
		}
	}

	// ⑧ 聚合与常量。
	if !st.Observed {
		t.Fatalf("any observed source must make Observed true")
	}
	if st.Mark != int64(policy.MarkBase) {
		t.Fatalf("mark base: %#x", st.Mark)
	}
	if st.Generation != 1 {
		t.Fatalf("generation: %d", st.Generation)
	}
	if len(st.Guard.Prefixes) == 0 {
		t.Fatalf("guard must be reported: %+v", st.Guard)
	}
	// 唯一未观测的是那条**不存在**的接口：它必须被逐项说出来（而不是被静默当成零流量）。
	if len(st.Problems) != 1 || !strings.Contains(st.Problems[0], "fnv-wg2") {
		t.Fatalf("only fnv-wg2 may be unobserved: %v", st.Problems)
	}
}

// 未观测必须**逐项**说清原因，不能合并成一句"没数据"，也不能谎报 Observed=true。
func TestStateUnobservedIsPerSourceExplicit(t *testing.T) {
	f := newBareFixture(t, twoHopPolicy()) // 完全没有注入任何命令输出

	st, err := f.eng.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Observed {
		t.Fatalf("nothing was observable: %+v", st)
	}
	if st.RulesObserved || st.CountersObserved {
		t.Fatalf("rules/counters must be unobserved: %+v", st)
	}
	for name, c := range st.Iface {
		if c.Observed {
			t.Fatalf("iface %s must be unobserved: %+v", name, c)
		}
	}
	joined := strings.Join(st.Problems, "\n")
	for _, want := range []string{"rules", "counters", "fnv-wg1"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("problems must name %q, got:\n%s", want, joined)
		}
	}
	// 期望路由是**算出来的**（不依赖观测），未观测时仍然可用 —— 这也是它必须与
	// 观测到的计数器分开放的理由。
	if len(st.Routes) != 2 {
		t.Fatalf("expected routes must still be derived: %+v", st.Routes)
	}
}

// 解析不了的 nft 输出：CountersObserved=false，原因进 Problems；其它来源照常观测。
func TestStateCountersParseFailureIsReported(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	f.mustReconcile(t, "initial")
	argv := []string{"/usr/sbin/nft", "-j", "list", "table", "inet", "fnosvpn"}
	f.ex.SetRunOutput(argv, exec.Result{Stdout: `{"nftables":[{`})

	st, err := f.eng.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.CountersObserved {
		t.Fatalf("malformed json must not count as observed: %+v", st.Counters)
	}
	if len(st.Counters) != 0 {
		t.Fatalf("counters: %+v", st.Counters)
	}
	if !strings.Contains(strings.Join(st.Problems, "\n"), "nft json") {
		t.Fatalf("problems must carry the parse failure: %v", st.Problems)
	}
	// 个股失败不影响其它来源（逐项标记的意义就在这里）。
	if !st.RulesObserved {
		t.Fatalf("rules must still be observed: %v", st.Problems)
	}
	if !st.Observed {
		t.Fatalf("Observed must be the OR of the sources")
	}
}

// State 不能因为"没有隧道"就 panic 或把 iface 表写成 nil。
func TestStateWithoutTunnels(t *testing.T) {
	f := newBareFixture(t, twoHopPolicy())
	f.eng.d.TunnelSource = nil
	st, err := f.eng.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Iface == nil || st.Tunnels == nil || st.Policies == nil || st.Routes == nil {
		t.Fatalf("empty collections must be non-nil (JSON 契约): %+v", st)
	}
}

// I2：渲染漏了 `counter` 时，观测面必须报 **counter missing** —— 不能显示成"流量为 0"。
//
// 0 包数是一条真实观测（规则在、只是没命中）；漏 counter 是我们的缺陷（这条规则永远
// 不会有计数）。两者在数据上完全一样，只有 RuleCounter.Present 能把它们分开。
func TestStateReportsMissingCounter(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	f.mustReconcile(t, "initial")
	argv := []string{"/usr/sbin/nft", "-j", "list", "table", "inet", "fnosvpn"}
	f.ex.SetRunOutput(argv, exec.Result{Stdout: `{"nftables":[
	 {"rule":{"chain":"mark_out","handle":1,"comment":"guard:management",
	   "expr":[{"counter":{"packets":0,"bytes":0}},{"return":null}]}},
	 {"rule":{"chain":"mark_out","handle":2,"comment":"pol_a1b2c3d4:hop1",
	   "expr":[{"return":null}]}}
	]}`})

	st, err := f.eng.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(st.Problems, "\n")
	if !strings.Contains(joined, "counter missing") {
		t.Fatalf("missing counter must be reported: %v", st.Problems)
	}
	if !strings.Contains(joined, "pol_a1b2c3d4:hop1") {
		t.Fatalf("problem must name the offending rule: %v", st.Problems)
	}
	// 有 counter 的那条（0 包数）不该被报成缺陷。
	if strings.Contains(joined, "guard:management") {
		t.Fatalf("a rule with a (zero) counter is not a defect: %v", st.Problems)
	}
	for _, c := range st.Counters {
		if c.Comment == "pol_a1b2c3d4:hop1" && c.Present {
			t.Fatalf("Present must be false: %+v", c)
		}
	}
}
