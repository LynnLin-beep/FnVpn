package policy

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

func TestRuleOpsGolden(t *testing.T) {
	rs := mustCompile(t, input())
	if got, want := RenderOpsText(RuleOps(rs)), golden(t, "route_ops_basic.txt"); got != want {
		t.Fatalf("--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

// C1 回归：fwmark 必须用全掩码。
//
// 内核的匹配是 `(mark ^ value) & mask == 0`，`0x5601/0xff00` 等价于「高字节是 0x56」；
// 而 ip rule 按 priority 升序、首中即停（ip-rule(8)：if the selector matches … the
// RPDB lookup is terminated）。用 0xff00 时 prio 10001 会吃掉所有打标流量，
// 全部走 table 1001，idx≥2 的隧道永远进不去。
func TestRuleOpsFullMarkMask(t *testing.T) {
	in := input()
	in.Tunnels = []Tunnel{
		tun("prof_aaaaaaaa", 1, true),
		{ProfileID: "prof_cccccccc", Iface: "fnv-wg3", Idx: 3, Mark: TunnelMark(3),
			Table: TunnelTable(3), Prio: TunnelPrio(3), Masquerade: false, Up: true},
	}
	in.Active = map[string]string{"pol_a1b2c3d4": "prof_aaaaaaaa"} // 只保留仍然存在的隧道
	rs := mustCompile(t, in)
	text := RenderOpsText(RuleOps(rs))
	for _, want := range []string{
		"fwmark 0x5601/0xffff lookup 1001 priority 10001",
		"fwmark 0x5603/0xffff lookup 1003 priority 10003",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("缺少精确选择器 %q:\n%s", want, text)
		}
	}
	// 过宽掩码不得再出现在任何 fwmark 选择器里（0xff00 作为**掩码**一律判红）。
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "fwmark") && strings.Contains(line, "0xff00") {
			t.Fatalf("fwmark 用了过宽掩码: %q", line)
		}
	}
	// 反过来钉死：0xff00 只能是"我方空间"判据（MarkMatches），不能进 argv。
	if MarkMatches(0x5603) != true || MarkSelector(0x5603) == "0x5603/0xff00" {
		t.Fatal("MarkSelector 必须是全掩码")
	}
}

// 守卫规则必须排在最前（优先级 9900/9901）且 lookup main。
func TestRuleOpsGuardFirst(t *testing.T) {
	rs := mustCompile(t, input())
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
	rs := mustCompile(t, input())
	got := DiffRuleOps(RuleOps(rs), ParseIPRules(golden(t, "iprule_show.txt")))
	if text, want := RenderOpsText(got), golden(t, "route_ops_after_restart.txt"); text != want {
		t.Fatalf("--- got ---\n%s\n--- want ---\n%s", text, want)
	}
	seenAdd := false
	for _, o := range got {
		switch o.Kind {
		case "rule-add", "route-replace", "guard-rule-add":
			seenAdd = true
			if o.ExpectAbsent {
				t.Fatalf("新增类操作不该标 ExpectAbsent: %v", o.Argv)
			}
		case "rule-del", "route-del":
			if seenAdd {
				t.Fatalf("del after add: %v", o.Argv)
			}
			if !o.ExpectAbsent {
				t.Fatalf("删除类操作必须标 ExpectAbsent: %v", o.Argv)
			}
			if !IsOurPrio(parsePrioFromDel(o.Argv)) {
				t.Fatalf("删除的优先级不在我方区间: %v", o.Argv)
			}
			// I4：删除只用 priority 寻址，不再用 fwmark 选择器。
			if strings.Contains(strings.Join(o.Argv, " "), "fwmark") {
				t.Fatalf("删除不该再用 fwmark 选择器: %v", o.Argv)
			}
		}
	}
}

// I2：真差量 —— 现状与期望完全一致时，一条多余命令都不产生。
// 用无隧道规则集（否则 route replace 是恒透传的幂等操作，见下一条用例）。
func TestDiffRuleOpsNoOpWhenInSync(t *testing.T) {
	rs := mustCompile(t, CompileInput{Guard: NewGuard([]netip.Prefix{netip.MustParsePrefix("192.168.10.133/32")}, 8099, nil)})
	desired := RuleOps(rs)
	if len(desired) != 2 {
		t.Fatalf("期望两条守卫: %v", RenderOpsText(desired))
	}
	// 现状 = 期望：把期望的 argv 反过来当作 `ip rule show` 的输出。
	existing := ParseIPRules(renderOpsAsRuleShow(desired))
	if got := RenderOpsText(DiffRuleOps(desired, existing)); got != "" {
		t.Fatalf("已同步时不该产生任何操作，实际:\n%s", got)
	}
}

// I2：现状多一条我方残留 → 只产生一条 del（不重装、不重加）。
func TestDiffRuleOpsOnlyDeletesExtra(t *testing.T) {
	rs := mustCompile(t, CompileInput{Guard: NewGuard([]netip.Prefix{netip.MustParsePrefix("192.168.10.133/32")}, 8099, nil)})
	desired := RuleOps(rs)
	existing := ParseIPRules(renderOpsAsRuleShow(desired) +
		"10002:\tfrom all fwmark 0x5602/0xffff lookup 1002\n")
	got := DiffRuleOps(desired, existing)
	if len(got) != 1 || got[0].Kind != "rule-del" {
		t.Fatalf("只该有一条 del，实际:\n%s", RenderOpsText(got))
	}
	want := "/usr/sbin/ip -4 rule del priority 10002"
	if line := strings.Join(got[0].Argv, " "); line != want {
		t.Fatalf("删命令 = %q, want %q", line, want)
	}
	if !got[0].ExpectAbsent {
		t.Fatal("del 必须标 ExpectAbsent")
	}
}

// 路由是幂等的 replace，且现状里没有路由信息可解析 → 恒透传（不删不加）。
// 这条用例把"透传"写成显式契约，免得后来者以为是漏做差量。
func TestDiffRuleOpsRoutesAlwaysPassThrough(t *testing.T) {
	rs := mustCompile(t, input())
	desired := RuleOps(rs)
	existing := ParseIPRules(renderOpsAsRuleShow(desired))
	got := DiffRuleOps(desired, existing)
	for _, o := range got {
		if o.Kind != "route-replace" {
			t.Fatalf("规则已同步时只该剩 route replace，实际: %v", o.Argv)
		}
	}
	if len(got) != 2 {
		t.Fatalf("两条隧道的 route 都应透传，实际 %d 条", len(got))
	}
}

// renderOpsAsRuleShow 把一批"新增类"op 反向渲染成 `ip -4 rule show` 的形态，
// 让差量用例可以用"我们自己装出来的现状"当输入（真实 show 的格式见 iprule_show.txt）。
func renderOpsAsRuleShow(ops []IPOp) string {
	var b strings.Builder
	for _, o := range ops {
		k, ok := desiredRuleKey(o)
		if !ok {
			continue
		}
		b.WriteString(strconv.Itoa(k.Prio))
		b.WriteString(":\tfrom all ")
		if k.To != "" {
			b.WriteString("to " + k.To + " ")
		}
		if o.Kind == opRuleAdd {
			b.WriteString("fwmark " + o.Argv[5] + " ")
		}
		if k.Table == tableMain {
			b.WriteString("lookup main\n")
			continue
		}
		b.WriteString("lookup " + strconv.Itoa(k.Table) + "\n")
	}
	return b.String()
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
	// from all 必须被识别（from 前缀不同 = 内容不同 → 必须换掉，不能当成"已同步"）。
	for _, r := range got {
		if !r.FromAll {
			t.Fatalf("from all 未识别: %+v", r)
		}
	}
}

// 解析是外部输入：坏行忽略，不 panic、不返回半条规则。
func TestParseIPRulesToleratesGarbage(t *testing.T) {
	in := "0:\tfrom all lookup local\n" +
		"garbage line without colon\n" +
		"abc:\tfrom all lookup main\n" + // 优先级不是数字
		"10001:\tfrom all fwmark zzz lookup 1001\n" + // mark 不是十六进制
		"10002:\tfrom all to not-a-cidr lookup 1002\n" + // 目标不是前缀
		"10003:\tfrom all fwmark 0x5603/0xffff lookup 1003\n" +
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
		{Prio: 100, HasMark: true, Mark: 0x1, Table: 100, FromAll: true},
		{Prio: 9900, HasTo: true, To: netip.MustParsePrefix("10.9.0.0/16"), Table: 100, FromAll: true},
		{Prio: 32766, Table: tableMain, FromAll: true},
	}
	desired := RuleOps(mustCompile(t, input()))
	got := DiffRuleOps(desired, existing)
	for _, o := range got {
		if o.Kind == "rule-del" {
			t.Fatalf("不该产生任何删除: %v", o.Argv)
		}
	}
	if len(got) != len(desired) {
		t.Fatalf("只该透传期望状态: %d vs %d", len(got), len(desired))
	}
}

// 同一条残留规则在 show 里重复出现时只删一次（第二次删除必然 ENOENT）。
func TestDiffRuleOpsDedupes(t *testing.T) {
	rs := mustCompile(t, CompileInput{Guard: NewGuard(nil, 8099, nil)})
	one := ExistingRule{Prio: 10003, HasMark: true, Mark: 0x5603, Table: 1003, FromAll: true}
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

// 内容变了（同优先级、不同表）→ 删旧 + 加新。
func TestDiffRuleOpsReplacesChangedRule(t *testing.T) {
	rs := mustCompile(t, input())
	desired := RuleOps(rs)
	// 现状：prio 10001 指到 1002（错表），其余一致。
	existing := ParseIPRules(strings.Replace(renderOpsAsRuleShow(desired),
		"10001:\tfrom all fwmark 0x5601/0xffff lookup 1001",
		"10001:\tfrom all fwmark 0x5601/0xffff lookup 1002", 1))
	got := RenderOpsText(DiffRuleOps(desired, existing))
	if !strings.Contains(got, "rule del priority 10001") {
		t.Fatalf("内容不一致必须删旧:\n%s", got)
	}
	if !strings.Contains(got, "rule add fwmark 0x5601/0xffff lookup 1001 priority 10001") {
		t.Fatalf("内容不一致必须加新:\n%s", got)
	}
}

// from 不是 all 的同优先级规则视为"内容不同" → 必须换掉（否则留下一条来源受限的规则）。
func TestDiffRuleOpsReplacesNonFromAll(t *testing.T) {
	rs := mustCompile(t, input())
	desired := RuleOps(rs)
	show := strings.Replace(renderOpsAsRuleShow(desired),
		"10002:\tfrom all fwmark 0x5602/0xffff lookup 1002",
		"10002:\tfrom 10.0.0.0/8 fwmark 0x5602/0xffff lookup 1002", 1)
	got := RenderOpsText(DiffRuleOps(desired, ParseIPRules(show)))
	if !strings.Contains(got, "rule del priority 10002") ||
		!strings.Contains(got, "rule add fwmark 0x5602/0xffff lookup 1002 priority 10002") {
		t.Fatalf("from 不同的规则必须换掉:\n%s", got)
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

// M2：手工拼的 Ruleset 带坏接口名时，RuleOps 不得把它变成一条会 late-fail（或被 ip
// 当成选项）的命令。纵深防御：编译期已经用 validateIface 拒绝，这里兜住绕过 Compile 的路径。
func TestRuleOpsRejectsBadIface(t *testing.T) {
	for _, bad := range []string{"-fnv-wg1", "fnv wg1", ".fnv", "fnv-wg1\n", strings.Repeat("a", 16)} {
		rs := Ruleset{Tunnels: []Tunnel{
			{ProfileID: "prof_x", Iface: bad, Idx: 1, Mark: TunnelMark(1),
				Table: TunnelTable(1), Prio: TunnelPrio(1), Up: true},
		}}
		for _, o := range RuleOps(rs) {
			if strings.Contains(strings.Join(o.Argv, " "), bad) {
				t.Fatalf("坏接口名 %q 泄漏进 argv: %v", bad, o.Argv)
			}
		}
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
	// 差量产出的删除命令同样要过白名单。
	for _, o := range DiffRuleOps(RuleOps(rs), ParseIPRules(golden(t, "iprule_show.txt"))) {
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

// mark 与 table 错配的残留（例如 idx 重排后遗留）在 (prio,to,table) 上和期望"同名"，
// 但它指向的是另一条隧道 —— 必须删掉重装，否则那条 mark 的流量进错表。
func TestDiffRuleOpsReplacesInconsistentMark(t *testing.T) {
	rs := mustCompile(t, input())
	desired := RuleOps(rs)
	show := strings.Replace(renderOpsAsRuleShow(desired),
		"10001:\tfrom all fwmark 0x5601/0xffff lookup 1001",
		"10001:\tfrom all fwmark 0x5602/0xffff lookup 1001", 1)
	got := RenderOpsText(DiffRuleOps(desired, ParseIPRules(show)))
	if !strings.Contains(got, "rule del priority 10001") {
		t.Fatalf("mark/table 错配必须删旧:\n%s", got)
	}
	if !strings.Contains(got, "rule add fwmark 0x5601/0xffff lookup 1001 priority 10001") {
		t.Fatalf("mark/table 错配必须加新:\n%s", got)
	}
}
