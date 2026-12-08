package policy

import (
	"errors"
	"net/netip"
	"reflect"
	"strconv"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

func tun(id string, idx int, up bool) Tunnel {
	return Tunnel{ProfileID: id, Iface: "fnv-wg" + strconv.Itoa(idx), Idx: idx, Mark: TunnelMark(idx),
		Table: TunnelTable(idx), Prio: TunnelPrio(idx), Masquerade: true, Up: up}
}

func input() CompileInput {
	return CompileInput{
		Policies: []Policy{
			{ID: "pol_e5f6a7b8", Name: "qb", Enabled: true, SortOrder: 0,
				Match:  Classifier{DstCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}, Cgroups: []string{"system.slice/qbittorrent.service"}},
				Egress: []EgressHop{{Priority: 1, ProfileID: "prof_bbbbbbbb"}}},
			{ID: "pol_a1b2c3d4", Name: "all", Enabled: true, SortOrder: 1,
				Match:  Classifier{SrcCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}, Fallback: true},
				Egress: []EgressHop{{Priority: 1, ProfileID: "prof_aaaaaaaa"}, {Priority: 2, ProfileID: "prof_bbbbbbbb"}}},
			{ID: "pol_off00000", Name: "off", Enabled: false, Egress: []EgressHop{{Priority: 1}}},
		},
		Tunnels: []Tunnel{tun("prof_aaaaaaaa", 1, true), tun("prof_bbbbbbbb", 2, true)},
		Active:  map[string]string{"pol_e5f6a7b8": "prof_bbbbbbbb", "pol_a1b2c3d4": "prof_aaaaaaaa"},
		Guard:   NewGuard([]netip.Prefix{netip.MustParsePrefix("192.168.10.133/32")}, 8099, nil),
	}
}

func hasWarn(iss []domain.Issue, code string) bool {
	for _, i := range iss {
		if i.Code == code {
			return true
		}
	}
	return false
}

func TestCompileOrderingAndMarks(t *testing.T) {
	rs, err := Compile(input())
	if err != nil {
		t.Fatal(err)
	}
	if len(rs.MarkOut) != 3 || rs.MarkOut[0].Comment != GuardComment {
		t.Fatalf("%+v", rs.MarkOut)
	}
	if rs.MarkOut[1].Mark != 0x5602 || rs.MarkOut[2].Mark != 0x5601 {
		t.Fatalf("marks %+v", rs.MarkOut)
	}
	if !rs.MarkOut[2].Match.fallback {
		t.Fatal("fallback policy must be last")
	}
	for _, r := range rs.MarkOut {
		if r.PolicyID == "pol_off00000" {
			t.Fatal("disabled policy compiled")
		}
	}
}

// cgroup 只在 output 钩子可用：带 cgroups 的策略不得进 mark_pre（否则误伤全部转发流量）。
func TestCompileCgroupNotForwarded(t *testing.T) {
	rs, err := Compile(input())
	if err != nil {
		t.Fatal(err)
	}
	if len(rs.MarkPre) != 2 {
		t.Fatalf("%+v", rs.MarkPre)
	}
	for _, r := range rs.MarkPre {
		if r.PolicyID == "pol_e5f6a7b8" {
			t.Fatal("cgroup policy leaked into mark_pre")
		}
	}
	if !hasWarn(rs.Warnings, "CLASSIFIER_CGROUP_LOCAL_ONLY") {
		t.Fatalf("%v", rs.Warnings)
	}
}

// 故障切换的真实语义：只改 active → 同一条规则的 mark 变，集合与顺序不动。
func TestCompileSwitchOnlyChangesMark(t *testing.T) {
	in := input()
	in.Active["pol_a1b2c3d4"] = "prof_bbbbbbbb"
	rs, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if rs.MarkOut[2].Mark != 0x5602 || len(rs.Sets) != 2 {
		t.Fatalf("%+v %v", rs.MarkOut[2], rs.Sets)
	}
}

// 所有候选都不可用 = 默认阻断（全局裁定 R1）：不产生可用 mark，写保留 mark 0x5f00，
// 且绝不保留一个 down 的出口。
func TestCompileAllHopsDownBlocks(t *testing.T) {
	in := input()
	in.Tunnels = []Tunnel{tun("prof_aaaaaaaa", 1, false), tun("prof_bbbbbbbb", 2, false)}
	rs, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	got := rs.MarkOut[2]
	if !got.Blocked || got.Direct || got.Mark != BlockMark {
		t.Fatalf("默认必须阻断: %+v", got)
	}
	if !hasWarn(rs.Warnings, "POLICY_ALL_EGRESS_DOWN") {
		t.Fatalf("%v", rs.Warnings)
	}
	// 阻断也必须进 prerouting（转发流量同样不能回落明文出口）。
	if !rs.MarkPre[1].Blocked || rs.MarkPre[1].Mark != BlockMark {
		t.Fatalf("mark_pre 未阻断: %+v", rs.MarkPre[1])
	}
	// 保留 mark 不得落在我方 mark 空间，否则差量清理会把它当成隧道规则。
	if MarkMatches(BlockMark) {
		t.Fatalf("BlockMark %s 落在 %s/0xff00 内", MarkString(BlockMark), MarkString(MarkBase))
	}
}

// 显式 on_all_down=direct 才回落明文出口，并且要额外报出一条"你在明文出口上"的告警。
func TestCompileAllHopsDownDirectWhenOptedIn(t *testing.T) {
	in := input()
	in.Tunnels = []Tunnel{tun("prof_aaaaaaaa", 1, false), tun("prof_bbbbbbbb", 2, false)}
	for i := range in.Policies {
		in.Policies[i].OnAllDown = OnAllDownDirect
	}
	rs, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs.MarkOut[1:] {
		if !r.Direct || r.Blocked || r.Mark != 0 {
			t.Fatalf("direct 策略不得打标: %+v", r)
		}
	}
	if !hasWarn(rs.Warnings, "POLICY_ALL_EGRESS_DOWN") || !hasWarn(rs.Warnings, "POLICY_ALL_DOWN_DIRECT") {
		t.Fatalf("%v", rs.Warnings)
	}
}

// 显式命中管理面 → 编译失败（不变量 4 的落点）。
func TestCompileRejectsManagementConflict(t *testing.T) {
	in := input()
	in.Policies = []Policy{{ID: "pol_badbad12", Name: "bad", Enabled: true,
		Match:  Classifier{Ports: []PortRange{{Proto: "tcp", From: 8099, To: 8099}}},
		Egress: []EgressHop{{Priority: 1, ProfileID: "prof_aaaaaaaa"}}}}
	if _, err := Compile(in); !errors.Is(err, ErrMgmtConflict) {
		t.Fatalf("want ErrMgmtConflict, got %v", err)
	}
}

// 引用了不存在的隧道（active 决策）→ 拒绝（不能编出指向幻影接口的规则）。
func TestCompileRejectsUnknownTunnel(t *testing.T) {
	in := input()
	in.Active["pol_a1b2c3d4"] = "prof_missing0"
	if _, err := Compile(in); !errors.Is(err, ErrNoTunnel) {
		t.Fatalf("want ErrNoTunnel, got %v", err)
	}
}

// 候选里引用了已删除的实例：降级为不可用 + 告警，不让整表编译失败。
func TestCompileMissingHopProfileDegrades(t *testing.T) {
	in := input()
	in.Policies[1].Egress = []EgressHop{
		{Priority: 1, ProfileID: "prof_deleted"}, // 已删除的实例
		{Priority: 2, ProfileID: "prof_bbbbbbbb"},
	}
	delete(in.Active, "pol_a1b2c3d4")
	rs, err := Compile(in)
	if err != nil {
		t.Fatalf("已删除的候选不该让编译失败: %v", err)
	}
	if !hasWarn(rs.Warnings, "HOP_PROFILE_MISSING") {
		t.Fatalf("want HOP_PROFILE_MISSING: %v", rs.Warnings)
	}
	// 顺延到下一个可用候选，而不是整条策略降级。
	if got := rs.MarkOut[2]; got.Blocked || got.Direct || got.Mark != 0x5602 || got.HopPriority != 2 {
		t.Fatalf("应顺延到候选 2: %+v", got)
	}
	// 只剩已删除的候选 → 该策略按 R1 阻断，且两条告警都在。
	in.Policies[1].Egress = []EgressHop{{Priority: 1, ProfileID: "prof_deleted"}}
	rs, err = Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if !rs.MarkOut[2].Blocked || !hasWarn(rs.Warnings, "HOP_PROFILE_MISSING") ||
		!hasWarn(rs.Warnings, "POLICY_ALL_EGRESS_DOWN") {
		t.Fatalf("%+v %v", rs.MarkOut[2], rs.Warnings)
	}
}

// 直连候选排在首位时必须生效 —— active 只在隧道候选之间"优先"，不能挤掉更靠前的直连。
func TestCompileDirectHopWinsByOrder(t *testing.T) {
	in := input()
	in.Policies[1].Egress = []EgressHop{{Priority: 1}, {Priority: 2, ProfileID: "prof_aaaaaaaa"}}
	delete(in.Active, "pol_a1b2c3d4")
	rs, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if got := rs.MarkOut[2]; !got.Direct || got.Blocked || got.HopPriority != 1 {
		t.Fatalf("首位直连候选应胜出: %+v", got)
	}
}

// 一致性：mark/table/prio 必须由同一个 idx 推导，否则规则会指向不存在的表。
func TestCompileRejectsInconsistentTunnel(t *testing.T) {
	in := input()
	in.Tunnels[0].Table = 1999
	if _, err := Compile(in); err == nil {
		t.Fatal("表号与 idx 不一致必须失败")
	}
	in = input()
	in.Tunnels[0].Iface = ""
	if _, err := Compile(in); err == nil {
		t.Fatal("空接口名必须失败")
	}
}

// 重复 policy id：两个同名 nft 集合会让整表语法错，必须在编译层断。
func TestCompileRejectsDuplicatePolicy(t *testing.T) {
	in := input()
	in.Policies = append(in.Policies, in.Policies[0])
	if _, err := Compile(in); !errors.Is(err, ErrDuplicatePolicy) {
		t.Fatalf("want ErrDuplicatePolicy, got %v", err)
	}
}

// 纯函数：同输入 → 逐字段相同（无隐藏输入、无 map 迭代顺序泄漏）。
func TestCompileIsDeterministic(t *testing.T) {
	a, err := Compile(input())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		b, err := Compile(input())
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("第 %d 次编译结果不同:\n%+v\n%+v", i, a, b)
		}
	}
	// 集合名与元素顺序也必须稳定（黄金文件依赖它）。
	var names []string
	for _, s := range a.Sets {
		names = append(names, s.Name)
	}
	if want := []string{"fnv_dst_pol_e5f6a7b8", "fnv_src_pol_a1b2c3d4"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("集合顺序 %v", names)
	}
}

// 空输入必须产出「只有 guard」的合法规则集，而不是 nil/panic。
func TestCompileEmptyInput(t *testing.T) {
	rs, err := Compile(CompileInput{Guard: NewGuard(nil, 8099, nil), Generation: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(rs.MarkOut) != 1 || rs.MarkOut[0].Comment != GuardComment {
		t.Fatalf("%+v", rs.MarkOut)
	}
	if len(rs.MarkPre) != 1 || rs.MarkPre[0].Comment != GuardComment {
		t.Fatalf("%+v", rs.MarkPre)
	}
	if len(rs.Tunnels) != 0 || len(rs.Sets) != 0 || len(rs.Warnings) != 0 {
		t.Fatalf("%+v", rs)
	}
}

// F2：探测目标必须落在候选隧道的 AllowedIPs 内，否则探针永远 down。
//
// 三种形态是这条规则的完整边界：
//
//	① block（默认）+ 没有任何候选覆盖探测目标 → **编译期 error**（拒绝 apply，
//	   否则会变成"永久阻断且不会自愈"的真实断网）；
//	② block + 覆盖 → 通过；
//	③ direct + 不覆盖 → 只告警（用户明确接受明文回落，不阻断）。
func TestCompileProbeTargetReachability(t *testing.T) {
	base := func(allowed []netip.Prefix) CompileInput {
		in := input()
		in.Policies = []Policy{{
			ID: "pol_a1b2c3d4", Name: "all", Enabled: true,
			Match:  Classifier{Fallback: true},
			Egress: []EgressHop{{Priority: 1, ProfileID: "prof_aaaaaaaa"}},
		}}
		tun := tun("prof_aaaaaaaa", 1, true)
		tun.AllowedIPs = allowed
		in.Tunnels = []Tunnel{tun}
		in.Active = nil
		return in
	}
	split := []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24"), netip.MustParsePrefix("10.181.0.0/24")}

	// ① block + 不覆盖 → error（默认 on_all_down 就是 block，空值也算）。
	_, err := Compile(base(split))
	if !errors.Is(err, ErrProbeUnreachable) {
		t.Fatalf("want ErrProbeUnreachable, got %v", err)
	}

	// ①b 服务端角色的真实形态：AllowedIPs 只有远端子网（这正是线上踩到的坑）。
	in := base([]netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")})
	in.Policies[0].Health = HealthPolicy{Targets: []netip.Addr{netip.MustParseAddr("192.168.50.1")}}
	if _, err := Compile(in); err != nil {
		t.Fatalf("探测目标在 AllowedIPs 内时必须通过：%v", err)
	}

	// ② block + 目标在 AllowedIPs 内 → 通过（0.0.0.0/0 也是覆盖）。
	if _, err := Compile(base([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")})); err != nil {
		t.Fatalf("全量隧道必须覆盖默认探测目标：%v", err)
	}

	// ③ direct + 不覆盖 → warning，但可 apply。
	direct := base(split)
	direct.Policies[0].OnAllDown = OnAllDownDirect
	rs, err := Compile(direct)
	if err != nil {
		t.Fatalf("on_all_down=direct 不得拒绝编译：%v", err)
	}
	if !hasWarn(rs.Warnings, codeProbeUnreachable) {
		t.Fatalf("direct + 不覆盖必须给出 %s 告警：%v", codeProbeUnreachable, rs.Warnings)
	}

	// ④ block + 不覆盖，但有直连候选 → block 永远不会触发，只告警。
	withDirect := base(split)
	withDirect.Policies[0].Egress = []EgressHop{{Priority: 1, ProfileID: "prof_aaaaaaaa"}, {Priority: 2}}
	rs, err = Compile(withDirect)
	if err != nil {
		t.Fatalf("有直连候选时不得拒绝编译：%v", err)
	}
	if !hasWarn(rs.Warnings, codeProbeUnreachable) {
		t.Fatalf("有直连候选时必须给出告警：%v", rs.Warnings)
	}

	// ⑤ 未声明 AllowedIPs（空切片）= "不知道"，不判定（老调用方/单测的字面量）。
	in = base(nil)
	if _, err := Compile(in); err != nil {
		t.Fatalf("未声明可达集时不得拒绝：%v", err)
	}
}
