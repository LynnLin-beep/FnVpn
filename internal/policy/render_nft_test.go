package policy

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

func golden(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "golden", name))
	if err != nil {
		t.Fatalf("golden %s: %v", name, err)
	}
	return string(b)
}

// 逐字节比对：规则集会被 nft 逐行解析，多一个空行/少一个空格都是回归。
func TestRenderNftBasicsGolden(t *testing.T) {
	rs, err := Compile(input())
	if err != nil {
		t.Fatal(err)
	}
	rs.Generation = 7
	got, err := RenderNft(rs)
	if err != nil {
		t.Fatal(err)
	}
	if want := golden(t, "ruleset_basic.nft"); got != want {
		t.Fatalf("--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestRenderNftGuardOnlyGolden(t *testing.T) {
	rs, err := Compile(CompileInput{Guard: NewGuard(nil, 8099, nil), Generation: 1})
	if err != nil {
		t.Fatal(err)
	}
	got, err := RenderNft(rs)
	if err != nil {
		t.Fatal(err)
	}
	if want := golden(t, "ruleset_guard_only.nft"); got != want {
		t.Fatalf("--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

// s2sInput 是 ruleset_s2s.nft 的**完整输入**（报告里逐条列出，可复现）。
//
// 站点到站点是**双向**的：本机有两个远端站点（bj / sh），各一条 no_masquerade 隧道，
// 各自一条策略把去往远端子网的流量钉到那条隧道上。第三个隧道（fnv-wg1）是普通
// 客户端接入（masquerade），用来对照「站点互联」与「设备接入」在规则集里的差别。
//
//	generation = 12
//	guard      = NewGuard([192.168.10.133/32], 0, [192.168.10.0/24])
//	             → 端口归一为 8099；管理目标集 = {127.0.0.0/8, 192.168.10.133/32}
//	tunnels    = idx1 prof_aaaaaaaa fnv-wg1 Masquerade=true  Up=true  (设备接入，对照)
//	             idx3 prof_cccccccc fnv-wg3 Masquerade=false Up=true  (站点 bj，no_masquerade)
//	             idx4 prof_dddddddd fnv-wg4 Masquerade=false Up=true  (站点 sh，no_masquerade)
//	policies   = pol_c0ffee01「s2s-office」SortOrder=0
//	             match.dst_cidrs=[10.20.0.0/24] → 集合 fnv_dst_pol_c0ffee01
//	             egress=[{1, prof_cccccccc}]
//	             pol_c0ffee02「s2s-branch」SortOrder=1
//	             match.dst_cidrs=[10.30.0.0/24] → 集合 fnv_dst_pol_c0ffee02
//	             egress=[{1, prof_dddddddd}]
//	active     = {pol_c0ffee01: prof_cccccccc, pol_c0ffee02: prof_dddddddd}
func s2sInput() CompileInput {
	return CompileInput{
		Policies: []Policy{
			{ID: "pol_c0ffee01", Name: "s2s-office", Enabled: true, SortOrder: 0,
				Match:  Classifier{DstCIDRs: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}},
				Egress: []EgressHop{{Priority: 1, ProfileID: "prof_cccccccc"}}},
			{ID: "pol_c0ffee02", Name: "s2s-branch", Enabled: true, SortOrder: 1,
				Match:  Classifier{DstCIDRs: []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24")}},
				Egress: []EgressHop{{Priority: 1, ProfileID: "prof_dddddddd"}}},
		},
		Tunnels: []Tunnel{
			tun("prof_aaaaaaaa", 1, true),
			{ProfileID: "prof_cccccccc", Iface: "fnv-wg3", Idx: 3, Mark: TunnelMark(3),
				Table: TunnelTable(3), Prio: TunnelPrio(3), Masquerade: false, Up: true},
			{ProfileID: "prof_dddddddd", Iface: "fnv-wg4", Idx: 4, Mark: TunnelMark(4),
				Table: TunnelTable(4), Prio: TunnelPrio(4), Masquerade: false, Up: true},
		},
		Active:     map[string]string{"pol_c0ffee01": "prof_cccccccc", "pol_c0ffee02": "prof_dddddddd"},
		Guard:      NewGuard([]netip.Prefix{netip.MustParsePrefix("192.168.10.133/32")}, 0, []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}),
		Generation: 12,
	}
}

// site-to-site：对端自己知道回程路由 → 那些隧道**不许** masquerade（只留注释）。
//
// 同时锁定站点互联需要的另外两件事：
//   - forward 链对每条 fnv-* 接口**双向**放行（iifname 与 oifname 各一条 MSS clamp）；
//   - 两个站点各自的远端子网有各自的集合与打标规则（不是合成一条）。
func TestRenderNftS2SGolden(t *testing.T) {
	rs, err := Compile(s2sInput())
	if err != nil {
		t.Fatal(err)
	}
	got, err := RenderNft(rs)
	if err != nil {
		t.Fatal(err)
	}
	if want := golden(t, "ruleset_s2s.nft"); got != want {
		t.Fatalf("--- got ---\n%s\n--- want ---\n%s", got, want)
	}
	for _, iface := range []string{"fnv-wg3", "fnv-wg4"} {
		if strings.Contains(got, `oifname "`+iface+`" masquerade`) {
			t.Fatalf("no_masquerade 隧道 %s 被 masquerade 了", iface)
		}
		if !strings.Contains(got, "# no_masquerade: "+iface) {
			t.Fatalf("no_masquerade 注释丢失（评审时需要一眼看出为什么没有 %s 的 nat 行）", iface)
		}
		// 站点流量是**转发**流量：forward 链必须两个方向都放行。
		if !strings.Contains(got, `iifname "`+iface+`" tcp flags syn`) {
			t.Fatalf("forward 链缺少 %s 的入向放行", iface)
		}
		if !strings.Contains(got, `oifname "`+iface+`" tcp flags syn`) {
			t.Fatalf("forward 链缺少 %s 的出向放行", iface)
		}
	}
	// 对照：普通客户端隧道仍然 masquerade。
	if !strings.Contains(got, `oifname "fnv-wg1" masquerade comment "tun:fnv-wg1"`) {
		t.Fatal("设备接入隧道必须继续 masquerade")
	}
}

// 不变式：永不出现 flush ruleset / 他表名 / 明文密钥；只声明自有表。
func TestRenderNftTouchesOnlyOwnTable(t *testing.T) {
	rs, err := Compile(input())
	if err != nil {
		t.Fatal(err)
	}
	got, err := RenderNft(rs)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"flush ruleset", "table ip ", "table inet filter", "iptables", "PrivateKey"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("ruleset contains %q", forbidden)
		}
	}
	if !strings.Contains(got, "table inet fnosvpn") {
		t.Fatal("must declare own table")
	}
	// 除 fnosvpn 之外不许出现任何 table 名（含 `table inet fnosvpn {` 这类带花括号的写法）。
	for _, line := range strings.Split(got, "\n") {
		line = strings.TrimSuffix(strings.TrimSpace(line), " {")
		if !strings.HasPrefix(line, "table ") && !strings.HasPrefix(line, "delete table ") {
			continue
		}
		if !strings.HasSuffix(line, "fnosvpn") {
			t.Fatalf("foreign table: %q", line)
		}
	}
}

// 管理面豁免必须是 mark 链的**首三条**，且端口/前缀来自 Guard 的导出契约。
func TestRenderNftGuardIsFirstRule(t *testing.T) {
	rs, err := Compile(input())
	if err != nil {
		t.Fatal(err)
	}
	got, err := RenderNft(rs)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"\t\ttcp sport 8099 counter return comment \"guard:mgmt-sport\"",
		"\t\ttcp dport 8099 counter return comment \"guard:mgmt-dport\"",
		"\t\tip daddr @fnv_mgmt counter return comment \"guard:management\"",
	}
	for _, chain := range []string{"mark_out", "mark_pre"} {
		body := chainBody(t, got, chain)
		lines := strings.Split(body, "\n")
		if len(lines) < 3 {
			t.Fatalf("%s 太短: %q", chain, body)
		}
		for i, w := range want {
			if lines[i] != w {
				t.Fatalf("%s 第 %d 条 = %q, want %q", chain, i+1, lines[i], w)
			}
		}
	}
	// 端口必须来自 Guard（改端口要跟着改），不是渲染层写死的 8099。
	rs.Guard.Port = 9000
	out, err := RenderNft(rs)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "tcp sport 9000 counter return") || strings.Contains(out, "tcp sport 8099") {
		t.Fatal("guard 端口未复用 Guard.Port")
	}
}

// chainBody 取某条链里 base-chain 声明行之后的规则行（不含结尾的右括号）。
func chainBody(t *testing.T, ruleset, chain string) string {
	t.Helper()
	lines := strings.Split(ruleset, "\n")
	for i, l := range lines {
		if l != "\tchain "+chain+" {" {
			continue
		}
		var body []string
		for _, r := range lines[i+2:] { // i+1 是 base 声明行
			if r == "\t}" {
				return strings.Join(body, "\n")
			}
			body = append(body, r)
		}
	}
	t.Fatalf("chain %s 不存在或未闭合", chain)
	return ""
}

// R1：block 必须渲染成 drop（只打 0x5f00 不丢包 = 静默明文泄露）。
func TestRenderNftBlockedDrops(t *testing.T) {
	in := input()
	in.Tunnels = []Tunnel{tun("prof_aaaaaaaa", 1, false), tun("prof_bbbbbbbb", 2, false)}
	rs, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	got, err := RenderNft(rs)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "counter meta mark set 0x5f00 drop comment \"pol_a1b2c3d4:blocked\"") {
		t.Fatalf("blocked 未渲染成 drop:\n%s", got)
	}
	// 阻断不得变成"打一个没有表可查的 mark 然后 return"。
	if strings.Contains(got, "0x5f00 return") {
		t.Fatal("blocked 规则被渲染成 return（= 直连泄露）")
	}
}

// 注入面：任何会写进规则集文本的字段都必须先校验（nft 没有转义层）。
func TestRenderNftRejectsInjection(t *testing.T) {
	cases := map[string]func(Ruleset) Ruleset{
		"iface 带引号": func(rs Ruleset) Ruleset {
			rs.Tunnels[0].Iface = `fnv-wg1" accept comment "x`
			return rs
		},
		"iface 带换行": func(rs Ruleset) Ruleset {
			rs.ForwardIfaces[0] = "fnv-wg1\ndrop"
			return rs
		},
		"iface 超长": func(rs Ruleset) Ruleset {
			rs.ForwardIfaces[0] = "fnv-wg0012345678901"
			return rs
		},
		"集合名带空格": func(rs Ruleset) Ruleset {
			rs.Sets[0].Name = "fnv_dst_x drop"
			return rs
		},
		"comment 带引号": func(rs Ruleset) Ruleset {
			rs.MarkOut[1].Comment = `pol" drop comment "x`
			return rs
		},
		"cgroup 带引号": func(rs Ruleset) Ruleset {
			rs.MarkOut[1].Match.Cgroup = `system.slice/a"b.service`
			return rs
		},
	}
	for name, mutate := range cases {
		rs, err := Compile(input())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := RenderNft(mutate(rs)); err == nil {
			t.Fatalf("%s: 必须被拒绝", name)
		}
	}
}

// 渲染是纯函数且末尾恰好一个换行（`nft -f` 对文件末尾的空行不敏感，但 diff 敏感）。
func TestRenderNftDeterministicAndTerminated(t *testing.T) {
	a, err := Compile(input())
	if err != nil {
		t.Fatal(err)
	}
	first, err := RenderNft(a)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(first, "}\n") || strings.HasSuffix(first, "\n\n") {
		t.Fatalf("结尾必须是单个换行: %q", first[len(first)-8:])
	}
	for i := 0; i < 5; i++ {
		b, err := Compile(input())
		if err != nil {
			t.Fatal(err)
		}
		again, err := RenderNft(b)
		if err != nil {
			t.Fatal(err)
		}
		if again != first {
			t.Fatalf("第 %d 次渲染不同", i)
		}
	}
}

// 空 Ruleset（零值 Guard）也要渲染出合法的表：不许 panic、不许空 elements 行。
func TestRenderNftZeroRuleset(t *testing.T) {
	got, err := RenderNft(Ruleset{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "elements = { 127.0.0.0/8 }") {
		t.Fatalf("零值 Guard 也必须保护回环:\n%s", got)
	}
	if strings.Contains(got, "elements = { }") {
		t.Fatal("空集合元素必须跳过而不是写空 elements")
	}
	if !strings.Contains(got, "tcp dport 8099 counter return") {
		t.Fatal("零值 Guard 必须回落到默认管理端口")
	}
}

// 结构自检：本机没有 CAP_NET_ADMIN（`nft -c -f` 直接 EPERM），拿不到内核方的语法校验，
// 就用一组"装载前必然成立"的结构不变量兜底：
//   - 花括号平衡（不平衡 = nft 一定语法错）；
//   - 规则里引用的每个 @set 都必须在同一份文本里定义过（否则 nft 报 "No such file"）；
//   - 每条规则的 hook/priority 行都在链内、且只有四条链。
func TestRenderNftStructuralInvariants(t *testing.T) {
	rs, err := Compile(input())
	if err != nil {
		t.Fatal(err)
	}
	got, err := RenderNft(rs)
	if err != nil {
		t.Fatal(err)
	}
	// ① 花括号平衡。
	if open, closed := strings.Count(got, "{"), strings.Count(got, "}"); open != closed {
		t.Fatalf("花括号不平衡: %d 个 { vs %d 个 }", open, closed)
	}
	// ② @set 引用必须在文本里定义过。
	sets := map[string]bool{}
	refs := map[string]bool{}
	for _, line := range strings.Split(got, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "set ") && strings.HasSuffix(trimmed, "{") {
			sets[strings.Fields(trimmed)[1]] = true
		}
		for _, f := range strings.Fields(trimmed) {
			if strings.HasPrefix(f, "@") {
				refs[strings.TrimPrefix(f, "@")] = true
			}
		}
	}
	for name := range refs {
		if !sets[name] {
			t.Fatalf("引用了未定义的集合 @%s", name)
		}
	}
	// ③ 四条链各有一条 base 声明，且 policy 都是 accept（本工具不做默认丢弃）。
	if n := strings.Count(got, "policy accept;"); n != 4 {
		t.Fatalf("base 链声明数量 = %d, want 4", n)
	}
	// ④ 没有任何一行超过 400 字节（nft 没有行长限制，但超长行通常意味着拼接出错）。
	for _, line := range strings.Split(got, "\n") {
		if len(line) > 400 {
			t.Fatalf("超长行: %q", line)
		}
	}
}

// mssClampBeforeAccept 断言：任何规则级 accept 都不能出现在 clamp 之前。
// nft 里 `accept` 立即终止求值 → 先 accept 再 clamp，等于 clamp 是死代码（PMTU 防护不存在）。
// 单独成函数，是为了让"谓词本身不空转"可以被反向用例验证。
func mssClampBeforeAccept(lines []string) error {
	acceptAt := -1
	for i, l := range lines {
		if strings.Contains(l, " accept") {
			acceptAt = i
			break
		}
	}
	if acceptAt < 0 {
		return nil
	}
	for i, l := range lines {
		if strings.Contains(l, "maxseg size set rt mtu") && i > acceptAt {
			return fmt.Errorf("clamp 落在 accept 之后（clamp 第 %d 行，accept 第 %d 行）", i+1, acceptAt+1)
		}
	}
	return nil
}

// I1：forward 链只放 clamp，不写规则级 accept（放行交给显式声明的 policy accept）。
func TestRenderNftForwardClampOrder(t *testing.T) {
	rs := mustCompile(t, input())
	got, err := RenderNft(rs)
	if err != nil {
		t.Fatal(err)
	}
	body := chainBody(t, got, "forward")
	lines := strings.Split(body, "\n")
	if err := mssClampBeforeAccept(lines); err != nil {
		t.Fatal(err)
	}
	// 规则级 accept 一条都不该有：它会把后面的 clamp 变成死代码。
	for _, l := range lines {
		if strings.Contains(l, " accept") {
			t.Fatalf("forward 链出现规则级 accept: %q", l)
		}
	}
	// 每条隧道两条 clamp（in/out），共 4 条（input() 有两条隧道）。
	if n := strings.Count(body, "maxseg size set rt mtu"); n != 4 {
		t.Fatalf("clamp 条数 = %d, want 4:\n%s", n, body)
	}
	// 谓词非空转：把 accept 插到 clamp 前面必须判红。
	bad := append([]string{"\t\tiifname \"fnv-wg1\" accept comment \"x\""}, lines...)
	if mssClampBeforeAccept(bad) == nil {
		t.Fatal("mssClampBeforeAccept 对 accept 前置的输入没有判红（谓词失灵）")
	}
	// 反向再验一次：夹在中间（clamp → accept → clamp）也必须判红，
	// 这说明判据覆盖"任意一条 clamp 落在 accept 之后"，而不只是首行。
	bad2 := append([]string{}, lines...)
	bad2 = append(bad2[:1], append([]string{"\t\toifname \"fnv-wg2\" accept comment \"x\""}, bad2[1:]...)...)
	if mssClampBeforeAccept(bad2) == nil {
		t.Fatal("mssClampBeforeAccept 对夹在中间的 accept 没有判红")
	}
}

// M1：表名来自 domain.NFTTable，不是渲染层手写的字面量。
func TestRenderNftUsesDomainTableName(t *testing.T) {
	rs := mustCompile(t, input())
	got, err := RenderNft(rs)
	if err != nil {
		t.Fatal(err)
	}
	if want := "table " + domain.NFTTable + "\n"; !strings.Contains(got, want) {
		t.Fatalf("缺少 %q", want)
	}
	if want := "delete table " + domain.NFTTable + "\n"; !strings.Contains(got, want) {
		t.Fatalf("缺少 %q", want)
	}
	if want := "table " + domain.NFTTable + " {\n"; !strings.Contains(got, want) {
		t.Fatalf("缺少 %q", want)
	}
}
