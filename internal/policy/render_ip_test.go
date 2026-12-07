package policy

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/fnosvpn/fnosvpn/internal/exec"
)

func TestRuleOpsGolden(t *testing.T) {
	rs, err := Compile(input())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := RenderOpsText(RuleOps(rs)), golden(t, "route_ops_basic.txt"); got != want {
		t.Fatalf("--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

// 守卫规则必须排在最前（优先级 9900/9901）且 lookup main。
func TestRuleOpsGuardFirst(t *testing.T) {
	rs, err := Compile(input())
	if err != nil {
		t.Fatal(err)
	}
	ops := RuleOps(rs)
	for i, want := range []struct{ cidr, prio string }{{"127.0.0.0/8", "9900"}, {"192.168.10.133/32", "9901"}} {
		argv := ops[i].Argv
		if ops[i].Kind != "guard-rule-add" || argv[3] != "add" || argv[4] != "to" || argv[5] != want.cidr ||
			argv[6] != "lookup" || argv[7] != "main" || argv[9] != want.prio {
			t.Fatalf("guard op %d: %v", i, argv)
		}
	}
	// 守卫优先级必须严格小于最小的隧道规则优先级（ip rule 升序求值）。
	for _, o := range ops[:2] {
		if got := parsePrioFromDel(o.Argv); got >= RuleBase+MinIdx {
			t.Fatalf("守卫优先级 %d 不小于 %d", got, RuleBase+MinIdx)
		}
	}
}

// 每隧道一条 route（table 1000+idx）+ 一条 fwmark rule（priority 10000+idx）。
// 接口名来自 profile（Tunnel.Iface）、table/prio 来自 idx：三者必须同源。
func TestRuleOpsPerTunnel(t *testing.T) {
	rs := mustCompile(t, input())
	byIface := map[string]Tunnel{}
	for _, tn := range rs.Tunnels {
		byIface[tn.Iface] = tn
	}
	var routes, rules int
	for _, o := range RuleOps(rs) {
		switch o.Kind {
		case "route-replace":
			routes++
			if o.Argv[2] != "route" || o.Argv[3] != "replace" || o.Argv[4] != "default" || o.Argv[5] != "dev" {
				t.Fatalf("%v", o.Argv)
			}
			tn, ok := byIface[o.Argv[6]]
			if !ok {
				t.Fatalf("接口名不来自 profile: %v", o.Argv)
			}
			if o.Argv[7] != "table" || o.Argv[8] != strconv.Itoa(TunnelTable(tn.Idx)) {
				t.Fatalf("table 号必须由 idx 推导: %v (idx=%d)", o.Argv, tn.Idx)
			}
		case "rule-add":
			rules++
			if o.Argv[4] != "fwmark" || (o.Argv[5] != MarkSelector(0x5601) && o.Argv[5] != MarkSelector(0x5602)) {
				t.Fatalf("%v", o.Argv)
			}
			if o.Argv[6] != "lookup" || o.Argv[8] != "priority" {
				t.Fatalf("%v", o.Argv)
			}
			matched := false
			for _, tn := range rs.Tunnels {
				if MarkSelector(tn.Mark) != o.Argv[5] {
					continue
				}
				matched = true
				if o.Argv[7] != strconv.Itoa(tn.Table) || o.Argv[9] != strconv.Itoa(tn.Prio) {
					t.Fatalf("mark/table/prio 不同源: %v (idx=%d)", o.Argv, tn.Idx)
				}
			}
			if !matched {
				t.Fatalf("fwmark 不来自任何隧道: %v", o.Argv)
			}
		}
	}
	if routes != 2 || rules != 2 {
		t.Fatalf("routes=%d rules=%d", routes, rules)
	}
}

// 差量：只删我方规则，且所有 del 在 add 之前（先加后删会出现两条抢流的中间态）。
func TestDiffRuleOpsGoldenAndSafety(t *testing.T) {
	rs, err := Compile(input())
	if err != nil {
		t.Fatal(err)
	}
	got := DiffRuleOps(RuleOps(rs), ParseIPRules(golden(t, "iprule_show.txt")))
	if text, want := RenderOpsText(got), golden(t, "route_ops_after_restart.txt"); text != want {
		t.Fatalf("--- got ---\n%s\n--- want ---\n%s", text, want)
	}
	seenAdd := false
	for _, o := range got {
		switch o.Kind {
		case "rule-add", "route-replace", "guard-rule-add":
			seenAdd = true
			if o.MissingOK {
				t.Fatalf("新增类操作不该标 MissingOK: %v", o.Argv)
			}
		case "rule-del", "route-del":
			if seenAdd {
				t.Fatalf("del after add: %v", o.Argv)
			}
			if !o.MissingOK {
				t.Fatalf("删除不存在的条目必须容错（MissingOK）: %v", o.Argv)
			}
			if !isOurPrio(parsePrioFromDel(o.Argv)) {
				t.Fatalf("删除的优先级不在我方区间: %v", o.Argv)
			}
			oursMark := MarkMatches(parseMarkFromDel(o.Argv))
			oursGuard := strings.Contains(strings.Join(o.Argv, " "), " lookup main ")
			if !oursMark && !oursGuard {
				t.Fatalf("deleting foreign rule: %v", o.Argv)
			}
		}
	}
}

func TestParseIPRules(t *testing.T) {
	got := ParseIPRules(golden(t, "iprule_show.txt"))
	if len(got) != 4 {
		t.Fatalf("want 4, got %d: %+v", len(got), got)
	}
	if got[0].Prio != 0 || got[0].Table != 255 {
		t.Fatalf("%+v", got[0])
	}
	if !got[2].HasMark || got[2].Mark != 0x5603 || got[2].Table != 1003 {
		t.Fatalf("%+v", got[2])
	}
	// `lookup main` 必须解析成 254（否则守卫规则永远删不掉 → 每次收敛 EEXIST 失败）。
	if got[1].Table != 254 || !got[1].HasTo || got[1].To.String() != "127.0.0.0/8" {
		t.Fatalf("%+v", got[1])
	}
}

// 解析是外部输入：坏行忽略，不 panic、不返回半条规则。
func TestParseIPRulesToleratesGarbage(t *testing.T) {
	in := "0:\tfrom all lookup local\n" +
		"garbage line without colon\n" +
		"abc:\tfrom all lookup main\n" + // 优先级不是数字
		"10001:\tfrom all fwmark zzz lookup 1001\n" + // mark 不是十六进制
		"10002:\tfrom all to not-a-cidr lookup 1002\n" + // 目标不是前缀
		"10003:\tfrom all fwmark 0x5603/0xff00 lookup 1003\n" +
		"\n"
	got := ParseIPRules(in)
	if len(got) != 4 {
		t.Fatalf("%+v", got)
	}
	for _, r := range got {
		if r.Prio == 10001 && (r.HasMark || r.Mark != 0) {
			t.Fatalf("坏 mark 行必须只留优先级: %+v", r)
		}
		if r.Prio == 10002 && r.HasTo {
			t.Fatalf("坏目标行必须只留优先级: %+v", r)
		}
	}
}

// 差量只碰我方：别人的 fwmark、别人的优先级区间、以及 9900 但指向非 main 表的规则都不动。
func TestDiffRuleOpsLeavesForeignRules(t *testing.T) {
	existing := []ExistingRule{
		{Prio: 100, HasMark: true, Mark: 0x1, Table: 100, HasTo: false},
		{Prio: 9900, HasTo: true, To: netip.MustParsePrefix("10.9.0.0/16"), Table: 100, HasMark: false},
		{Prio: 32766, Table: tableMain},
	}
	desired := RuleOps(mustCompile(t, input()))
	got := DiffRuleOps(desired, existing)
	if len(got) != len(desired) {
		t.Fatalf("不该产生任何删除: %v", RenderOpsText(got))
	}
}

// 同一条残留规则在 show 里重复出现时只删一次（第二次删除必然 ENOENT）。
func TestDiffRuleOpsDedupes(t *testing.T) {
	rs := mustCompile(t, input())
	one := ExistingRule{Prio: 10003, HasMark: true, Mark: 0x5603, Table: 1003}
	got := DiffRuleOps(RuleOps(rs), []ExistingRule{one, one})
	dels := 0
	for _, o := range got {
		if o.Kind == "rule-del" {
			dels++
		}
	}
	if dels != 1 {
		t.Fatalf("重复残留只该删一次，实际 %d: %v", dels, RenderOpsText(got))
	}
}

// down 的隧道不产 route/rule：nft 也不会给它打标，两边必须由同一份 Ruleset 推导。
// 同时保证"给不存在的接口加默认路由"这种必然失败的命令根本不会生成。
func TestRuleOpsSkipsDownTunnel(t *testing.T) {
	in := input()
	in.Tunnels = []Tunnel{tun("prof_aaaaaaaa", 1, true), tun("prof_bbbbbbbb", 2, false)}
	rs := mustCompile(t, in)
	var routes, rules int
	for _, o := range RuleOps(rs) {
		if strings.Contains(strings.Join(o.Argv, " "), "fnv-wg2") {
			t.Fatalf("down 隧道不该产生操作: %v", o.Argv)
		}
		switch o.Kind {
		case "route-replace":
			routes++
		case "rule-add":
			rules++
		}
	}
	if routes != 1 || rules != 1 {
		t.Fatalf("routes=%d rules=%d", routes, rules)
	}
}

// 所有 argv 必须能过 exec 的 allowlist 与 shell 元字符校验：
// 这是"生成内核命令"的最后一道闸门，用真实的 DryRun 执行器验，而不是复制一份规则。
func TestRuleOpsArgvAllowedByExecutor(t *testing.T) {
	rs := mustCompile(t, input())
	dry := exec.NewDryRun(t.TempDir())
	for _, o := range RuleOps(rs) {
		if _, err := dry.Run(context.Background(), exec.Command{Argv: o.Argv, Timeout: o.Timeout}); err != nil {
			t.Fatalf("%v 未通过白名单: %v", o.Argv, err)
		}
	}
}

// 守卫规则数量超过 9900..9915 的档位 → 编译期拒绝（否则与隧道规则抢优先级）。
func TestCompileRejectsGuardOverflow(t *testing.T) {
	in := input()
	var addrs []netip.Prefix
	for i := 0; i < maxGuardPrefixes; i++ {
		addrs = append(addrs, netip.MustParsePrefix("203.0."+strconv.Itoa(i)+".1/32"))
	}
	in.Guard = NewGuard(addrs, 8099, nil)
	if _, err := Compile(in); err == nil {
		t.Fatal("守卫超限必须拒绝编译")
	}
}

func mustCompile(t *testing.T, in CompileInput) Ruleset {
	t.Helper()
	rs, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}
