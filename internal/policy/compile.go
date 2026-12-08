package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

var (
	// ErrMgmtConflict：策略显式命中管理面。编译期必须拒绝（不变量 4 的落点）。
	ErrMgmtConflict = errors.New("policy: management conflict")
	// ErrNoTunnel：引用了不存在的隧道。不能"查不到就当直连"——那会把一条本该走
	// VPN 的策略静默变成直连（等于泄露），而用户看到的是"一切正常"。
	ErrNoTunnel = errors.New("policy: policy references an unknown tunnel")
	// ErrDuplicatePolicy：同一个 policy ID 出现两次。两个同名集合会让 `nft -f`
	// 直接语法错，整表装载失败 —— 必须在编译层就断，而不是在装载层炸。
	ErrDuplicatePolicy = errors.New("policy: duplicate policy id")
	// ErrGuardOverflow：管理面目标集超过守卫优先级的档位数（9900..9915）。
	// 超出就会与隧道规则（10001+）抢优先级，管理面可能被带进隧道 → 拒绝编译。
	ErrGuardOverflow = errors.New("policy: too many management prefixes for guard priorities")
	// ErrProbeUnreachable：on_all_down=block 的策略，其**所有**候选隧道的 AllowedIPs
	// 都不覆盖任何探测目标。此时探针会永久失败（wg 的 crypto-routing 直接丢包），
	// 引擎判定"全候选不可用"→ 永久阻断且不会自愈：真实断网，只能人工改配置。
	// 这是**编译期**拒绝：一条命令都不发、库里活动出口也不动。
	ErrProbeUnreachable = errors.New("policy: probe target unreachable from every candidate tunnel")
)

const (
	// BlockMark 是全局裁定 R1 的保留 mark：全候选不可用且 on_all_down=block 时
	// 用它打标。它落在 0x5600/0xff00 之外，因此 MarkMatches 不会把它当成我方
	// 隧道规则（清理/差量时不会被误删，也不会被当成"有效出口"）。
	//
	// ⚠️ 光有 mark 并不能丢包：fwmark 只在有匹配它的 ip rule 时才有意义，
	// 否则包继续走到 main 表（= 直连 = 泄露）。所以渲染期在打标之后紧跟
	// `drop`（见 render_nft.go 的 markRuleLine）：保留 mark 是为了可观测
	// （计数可按 mark 归因），真正阻断靠 drop。
	BlockMark uint32 = 0x5f00

	// GuardComment 是 mark 链首条（管理面豁免）的注释，也是"这条不是策略规则"的
	// 标记。编译与渲染共用这一个字符串：渲染器靠它跳过 guard 条目，两处各写一份
	// 就会漂移成"guard 规则被渲染两次"或"首条被当成策略规则"。
	GuardComment = "guard:management"
)

// 编译期产生的 issue code。集中在此，避免同一语义在不同分支写了不同字符串。
const (
	codeAllEgressDown    = "POLICY_ALL_EGRESS_DOWN"
	codeAllDownDirect    = "POLICY_ALL_DOWN_DIRECT"
	codeHopProfileMissng = "HOP_PROFILE_MISSING"
	codeCgroupLocalOnly  = "CLASSIFIER_CGROUP_LOCAL_ONLY"
	codeCgroupMulti      = "CLASSIFIER_CGROUP_MULTI_UNSUPPORTED"
	codeProbeUnreachable = "PROBE_TARGET_UNREACHABLE"
)

// Tunnel 是编译期看到的隧道视图（engine 从 profiles 表投影而来）。
//
// Mark/Table/Prio 不是"调用方随便填的三个数"：它们是同一个 idx 的三个投影，
// Compile 会逐条校验一致性（见 checkTunnel）——否则 mark 打到 A 表、ip rule
// 指向 B 表，就是一个查不到路由的静默黑洞。
type Tunnel struct {
	ProfileID  string
	Iface      string
	Idx        int
	Mark       uint32
	Table      int
	Prio       int
	Masquerade bool // false = site-to-site 的 no_masquerade
	Up         bool
	// Source 是本隧道用来出网的源地址（探测时绑定它，否则回包路由不对）。
	// 由 app.tunnelsFromStore 从 spec 的 Address 投影而来。
	Source netip.Addr
	// AllowedIPs 是该隧道这一侧的 wg 可达集（crypto-routing：目的地址不在其中的包
	// 会被直接丢弃，不会出现在网络上）。探测可达性检查用它判定"探针能不能真的通"。
	//
	// 空切片 = **未声明**（老调用方/单测的 Tunnel 字面量）：此时不判定可达性，
	// 因为"不知道"不等于"不可达"。生产投影（routing.ProjectTunnel）总会填它。
	AllowedIPs []netip.Prefix
}

// Set 是一个 nft interval 集合（IPv4）。
type Set struct {
	Name     string
	Elements []netip.Prefix
}

// Match 是一条 nft 规则的匹配部分（空字段 = 不匹配该维度）。
type Match struct {
	DstSet, SrcSet string
	Ports          []PortRange
	Cgroup         string // 空 = 不按进程匹配
	fallback       bool   // 仅用于表达"这是兜底策略"，渲染不使用
}

// MarkRule 是一条打标规则。三种终态互斥：
//
//	Blocked → counter meta mark set 0x5f00 drop（R1：全断时阻断，不回落明文出口）
//	Direct  → counter return（不打标 = 走系统默认路由）
//	其余    → counter meta mark set <Mark> return
type MarkRule struct {
	Comment     string
	PolicyID    string
	HopPriority int
	Mark        uint32
	Direct      bool
	Blocked     bool
	Match       Match
}

// Ruleset 是一次编译的完整产物：纯数据，可 JSON 化、可 diff、可落 golden。
type Ruleset struct {
	Generation    int64
	Guard         Guard
	Sets          []Set
	Tunnels       []Tunnel
	MarkOut       []MarkRule
	MarkPre       []MarkRule
	NoMasqIfaces  []string
	ForwardIfaces []string
	Warnings      []domain.Issue
}

// CompileInput 是编译的全部输入。**没有隐藏输入**：不读环境变量、不读时钟、
// 不查库、不跑命令。同样的 CompileInput 必然得到逐字节相同的 Ruleset。
type CompileInput struct {
	Policies   []Policy
	Tunnels    []Tunnel
	Active     map[string]string // policyID → 当前生效 profileID（"" = 直连）
	Guard      Guard
	Generation int64
}

// hopChoice 是编译期的出口选择结果（Mark 由隧道决定，不进持久化模型）。
type hopChoice struct {
	Priority  int
	ProfileID string
	Mark      uint32
}

// Compile 把策略集合编译成规则集。**纯函数**：不读环境、不跑命令、不看时钟。
//
// 顺序规则（决定语义，不可调）：
//  1. 只编启用的策略；
//  2. 非兜底策略按 SortOrder 在前，兜底一律最后（否则兜底会吞掉后面所有策略）；
//  3. 每条策略产出一条 mark_out 规则；带 cgroups 的策略不进 mark_pre
//     （转发流量没有 socket，放进去只会误伤全部转发流量）。
func Compile(in CompileInput) (Ruleset, error) {
	rs := Ruleset{Generation: in.Generation, Guard: in.Guard}
	if n := len(guardPrefixes(in.Guard)); n > maxGuardPrefixes {
		return Ruleset{}, fmt.Errorf("%w: %d prefixes, guard priorities %d..%d",
			ErrGuardOverflow, n, GuardPrioBase, GuardPrioBase+maxGuardPrefixes-1)
	}
	tuns, err := tunnelIndex(in.Tunnels)
	if err != nil {
		return Ruleset{}, err
	}
	// Active 里指向不存在的隧道 → 立刻失败（理由见 ErrNoTunnel）。
	for pid, profileID := range in.Active {
		if profileID == "" {
			continue
		}
		if _, ok := tuns[profileID]; !ok {
			return Ruleset{}, fmt.Errorf("%w: policy %s active hop %q", ErrNoTunnel, pid, profileID)
		}
	}

	rs.Tunnels = append(rs.Tunnels, in.Tunnels...)
	sort.Slice(rs.Tunnels, func(i, j int) bool { return rs.Tunnels[i].Idx < rs.Tunnels[j].Idx })
	for _, t := range rs.Tunnels {
		rs.ForwardIfaces = append(rs.ForwardIfaces, t.Iface)
		if !t.Masquerade {
			rs.NoMasqIfaces = append(rs.NoMasqIfaces, t.Iface)
		}
	}

	policies, err := orderedPolicies(in.Policies)
	if err != nil {
		return Ruleset{}, err
	}

	var errs error
	rs.MarkOut = append(rs.MarkOut, MarkRule{Comment: GuardComment})
	rs.MarkPre = append(rs.MarkPre, MarkRule{Comment: GuardComment})

	for _, p := range policies {
		// 分类条件自身的校验 + 管理面守卫。error 级会累积成编译失败。
		for _, i := range append(p.Match.Validate("match"), in.Guard.CheckClassifier(p.Match)...) {
			if i.Severity == domain.SeverityError {
				errs = errors.Join(errs, fmt.Errorf("%w: policy %s %s: %s", ErrMgmtConflict, p.ID, i.Field, i.Message))
				continue
			}
			rs.Warnings = append(rs.Warnings, i)
		}
		// 候选里引用了已删除的实例：只是这条候选不可用，不该让整表编译失败。
		// （Active 指向已删除实例是数据完整性问题 → 上面已按 ErrNoTunnel 拒绝。）
		rs.Warnings = append(rs.Warnings, missingHopWarnings(p, tuns)...)

		// F2：探测目标必须落在候选隧道的 AllowedIPs 内，否则探针永远 down ——
		// on_all_down=block 时会变成"真实断网且不会自愈"。error 级 → 拒绝编译
		// （apply 前硬失败，一条命令都不发）；warning 级只提示（见函数注释）。
		for _, i := range probeReachabilityIssues(p, tuns) {
			if i.Severity == domain.SeverityError {
				// Hint 必须进错误文本：编译错误最终只以 error 的形式到达 API
				// （detail 字段），Issue.Hint 在那条路径上没有承载者 —— 用户看到的
				// 必须包含"该怎么改"，否则只知道被拒绝了。
				msg := i.Message
				if i.Hint != "" {
					msg += "（" + i.Hint + "）"
				}
				errs = errors.Join(errs, fmt.Errorf("%w: policy %s %s: %s",
					ErrProbeUnreachable, p.ID, i.Field, msg))
				continue
			}
			rs.Warnings = append(rs.Warnings, i)
		}

		hop, direct, ok := pickHop(p, in.Active[p.ID], tuns)
		blocked := false
		switch {
		case !ok && p.DownMode() == OnAllDownDirect:
			// R1 的 direct 分支：用户显式选择"宁可明文，也要通"。
			direct = true
			rs.Warnings = append(rs.Warnings,
				allDownIssue(p, domain.SeverityWarning, codeAllEgressDown,
					"策略 "+p.Name+" 的所有候选隧道当前都不可用，已临时改为直连（走系统默认路由）",
					"确认过该策略的明文回落风险；想改为阻断请把 on_all_down 设为 block（默认）"),
				allDownIssue(p, domain.SeverityWarning, codeAllDownDirect,
					"策略 "+p.Name+" 因 on_all_down=direct 回落到明文出口",
					"隐私类流量（BT/PT）建议改回默认的 block"))
		case !ok:
			// R1 的 block 分支（默认）：不产生可用 mark，流量被内核拒绝。
			blocked = true
			rs.Warnings = append(rs.Warnings,
				allDownIssue(p, domain.SeverityWarning, codeAllEgressDown,
					"策略 "+p.Name+" 的所有候选隧道当前都不可用，已按 on_all_down=block 阻断（不回落明文出口）",
					"恢复任一候选隧道，或（确认可接受明文回落时）把 on_all_down 设为 direct"))
		}

		m, sets := buildMatch(p)
		rs.Sets = append(rs.Sets, sets...)
		rule := MarkRule{PolicyID: p.ID, HopPriority: hop.Priority, Direct: direct, Blocked: blocked, Match: m}
		switch {
		case blocked:
			rule.Mark, rule.Comment = BlockMark, p.ID+":blocked"
		case direct:
			// 直连 = 不打标（留在 main 表），但仍 return：避免被后面的兜底策略抢走。
			rule.Comment = p.ID + ":direct"
		default:
			rule.Mark, rule.Comment = hop.Mark, p.ID+":hop"+strconv.Itoa(hop.Priority)
		}
		rs.MarkOut = append(rs.MarkOut, rule)

		if len(p.Match.Cgroups) > 0 {
			rs.Warnings = append(rs.Warnings, domain.Issue{Field: "match.cgroups", Code: codeCgroupLocalOnly,
				Severity: domain.SeverityWarning,
				Message:  "策略 " + p.Name + " 按进程分类，只对本机进程生效（转发流量无法按进程匹配）"})
			if len(p.Match.Cgroups) > 1 {
				rs.Warnings = append(rs.Warnings, domain.Issue{Field: "match.cgroups", Code: codeCgroupMulti,
					Severity: domain.SeverityWarning,
					Message:  "策略 " + p.Name + " 配了多个 cgroup，实际只按第一个 " + p.Match.Cgroups[0] + " 匹配",
					Hint:     "把多个进程拆成多条策略，或合并到同一个 slice"})
			}
			continue
		}
		pre := rule
		pre.Match.Cgroup, pre.Comment = "", rule.Comment+":fwd"
		rs.MarkPre = append(rs.MarkPre, pre)
	}
	if errs != nil {
		return Ruleset{}, errs
	}
	sort.Slice(rs.Sets, func(i, j int) bool { return rs.Sets[i].Name < rs.Sets[j].Name })
	return rs, nil
}

// tunnelIndex 建立 profileID → Tunnel 的索引，并做一致性校验。
func tunnelIndex(in []Tunnel) (map[string]Tunnel, error) {
	tuns := make(map[string]Tunnel, len(in))
	for _, t := range in {
		if t.ProfileID == "" {
			return nil, fmt.Errorf("policy: tunnel with empty profile id (idx %d)", t.Idx)
		}
		// 接口名的校验放在这里（而不是渲染/装载层）：它会逐字进 nft 的 oifname 与
		// ip 的 dev 参数，坏名字在装载期才炸时，nft 可能已经换完表了。
		if err := validateIface(t.Iface); err != nil {
			return nil, fmt.Errorf("policy: tunnel %s: %w", t.ProfileID, err)
		}
		if err := ValidateIdx(t.Idx); err != nil {
			return nil, fmt.Errorf("%w (tunnel %s, idx %d)", err, t.ProfileID, t.Idx)
		}
		if t.Mark != TunnelMark(t.Idx) || t.Table != TunnelTable(t.Idx) || t.Prio != TunnelPrio(t.Idx) {
			return nil, fmt.Errorf("policy: tunnel %s has inconsistent id space (idx %d: mark=%s table=%d prio=%d)",
				t.ProfileID, t.Idx, MarkString(t.Mark), t.Table, t.Prio)
		}
		if _, dup := tuns[t.ProfileID]; dup {
			return nil, fmt.Errorf("policy: duplicate tunnel for profile %s", t.ProfileID)
		}
		tuns[t.ProfileID] = t
	}
	return tuns, nil
}

// orderedPolicies 过滤出启用策略并按「非兜底（SortOrder 升序）→ 兜底」排序。
func orderedPolicies(in []Policy) ([]Policy, error) {
	seen := make(map[string]bool, len(in))
	policies := make([]Policy, 0, len(in))
	for _, p := range in {
		if p.ID == "" {
			return nil, fmt.Errorf("policy: policy with empty id (name %q)", p.Name)
		}
		if seen[p.ID] {
			return nil, fmt.Errorf("%w: %s", ErrDuplicatePolicy, p.ID)
		}
		seen[p.ID] = true
		if p.Enabled {
			policies = append(policies, p)
		}
	}
	sort.SliceStable(policies, func(i, j int) bool {
		if fi, fj := policies[i].Match.Fallback, policies[j].Match.Fallback; fi != fj {
			return !fi // 兜底永远在后
		}
		return policies[i].SortOrder < policies[j].SortOrder
	})
	return policies, nil
}

// missingHopWarnings 报告策略候选里引用了已删除实例的那些 hop。
func missingHopWarnings(p Policy, tuns map[string]Tunnel) []domain.Issue {
	var iss []domain.Issue
	for _, h := range p.HopsSorted() {
		if h.ProfileID == "" {
			continue
		}
		if _, ok := tuns[h.ProfileID]; ok {
			continue
		}
		iss = append(iss, domain.Issue{
			Field: "egress.priority." + strconv.Itoa(h.Priority), Code: codeHopProfileMissng,
			Severity: domain.SeverityWarning,
			Message:  "策略 " + p.Name + " 的候选 " + strconv.Itoa(h.Priority) + " 引用了已删除的实例 " + h.ProfileID + "，本次按不可用处理",
			Hint:     "编辑该策略，删除这条候选或换上现有实例"})
	}
	return iss
}

func allDownIssue(p Policy, sev domain.Severity, code, msg, hint string) domain.Issue {
	return domain.Issue{Field: "egress", Code: code, Severity: sev, Message: msg, Hint: hint}
}

// probeReachabilityIssues 报告"探针不可能成功"的策略（F2）。
//
// 判据：策略的健康探测目标（Normalize 之后的 1..4 个 IPv4）里，至少有一个必须落在
// **每个**候选隧道的 AllowedIPs 内；否则那条隧道的探针会一直失败。
//
// 严重度分两档（不是一刀切 error）：
//   - error：on_all_down=block **且没有直连候选** **且没有任何候选可达**。
//     这是唯一会"永久断网且不会自愈"的形态，必须在编译期拒绝 apply。
//   - warning：其余不可达的候选（含 on_all_down=direct）。它们只是"永远不会被选中"，
//     不会造成永久阻断（有直连候选 / 允许明文回落），但用户该知道自己的探测白配了。
//
// 未声明 AllowedIPs（空切片）的隧道不参与判定：那是"不知道"，不是"不可达"。
func probeReachabilityIssues(p Policy, tuns map[string]Tunnel) []domain.Issue {
	targets := p.Health.Normalize().Targets
	if len(targets) == 0 {
		return nil
	}
	hasDirect := false
	declared := 0
	anyReachable := false
	var unreachable []string
	for _, h := range p.HopsSorted() {
		if h.ProfileID == "" {
			hasDirect = true // 直连候选永远"可用"，block 分支不会被触发
			continue
		}
		t, ok := tuns[h.ProfileID]
		if !ok || len(t.AllowedIPs) == 0 {
			continue // 实例已删除 / 未声明可达集：无从判定
		}
		declared++
		if prefixSetCoversAny(t.AllowedIPs, targets) {
			anyReachable = true
			continue
		}
		unreachable = append(unreachable, t.Iface)
	}
	if declared == 0 {
		return nil
	}
	targetText := joinTargets(targets)
	if p.DownMode() == OnAllDownBlock && !hasDirect && !anyReachable {
		return []domain.Issue{{
			Field: "health.targets", Code: codeProbeUnreachable, Severity: domain.SeverityError,
			Message: "策略 " + p.Name + " 的候选隧道（" + joinComma(unreachable) + "）的 AllowedIPs 都不覆盖任何探测目标（" +
				targetText + "）：探针会一直失败，on_all_down=block 会把这些流量永久阻断且不会自愈",
			Hint: "把探测目标加入该隧道的 AllowedIPs（客户端：分流网段；服务端：对端 allowed_cidrs），或把 on_all_down 改为 direct",
		}}
	}
	out := make([]domain.Issue, 0, len(unreachable))
	for _, iface := range unreachable {
		out = append(out, domain.Issue{
			Field: "health.targets", Code: codeProbeUnreachable, Severity: domain.SeverityWarning,
			Message: "策略 " + p.Name + " 的候选隧道 " + iface + " 的 AllowedIPs 不覆盖任何探测目标（" +
				targetText + "）：该候选的探针会一直失败，永远不会被选中",
			Hint: "把探测目标加入该隧道的 AllowedIPs，或改用能覆盖探测目标的健康检查目标",
		})
	}
	return out
}

// prefixSetCoversAny 报告 targets 中是否有任一地址落在 prefixes 内。
func prefixSetCoversAny(prefixes []netip.Prefix, targets []netip.Addr) bool {
	for _, t := range targets {
		if !t.IsValid() {
			continue
		}
		for _, p := range prefixes {
			if p.IsValid() && p.Contains(t) {
				return true
			}
		}
	}
	return false
}

func joinTargets(targets []netip.Addr) string {
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		if t.IsValid() {
			out = append(out, t.String())
		}
	}
	return joinComma(out)
}

func joinComma(in []string) string {
	msg := ""
	for i, s := range in {
		if i > 0 {
			msg += "、"
		}
		msg += s
	}
	return msg
}

// pickHop 按优先级挑第一个「隧道存在且 up」的候选；active 优先（它是健康决策的结果），
// 只有它确实不可用时才顺延。都不行 → ok=false（调用方按 on_all_down 阻断或直连）。
//
// 注意 active 的「优先」只发生在**隧道候选之间**：排在前面的直连候选照旧生效，
// 否则 active 会把用户显式排在首位的「直连」挤掉。
func pickHop(p Policy, activeID string, tuns map[string]Tunnel) (hopChoice, bool, bool) {
	hops := p.HopsSorted()
	if activeID != "" {
		for _, h := range hops {
			if h.ProfileID == "" {
				return hopChoice{Priority: h.Priority}, true, true
			}
			if h.ProfileID != activeID {
				continue
			}
			if t, ok := tuns[h.ProfileID]; ok && t.Up {
				return hopChoice{Priority: h.Priority, ProfileID: t.ProfileID, Mark: t.Mark}, false, true
			}
			break // active 存在但不可用 → 走下面的按序重挑
		}
	}
	for _, h := range hops {
		if h.ProfileID == "" {
			return hopChoice{Priority: h.Priority}, true, true
		}
		if t, ok := tuns[h.ProfileID]; ok && t.Up {
			return hopChoice{Priority: h.Priority, ProfileID: t.ProfileID, Mark: t.Mark}, false, true
		}
	}
	return hopChoice{}, false, false
}

// buildMatch 把分类条件转成「引用命名集合」的匹配描述并产出集合。
// 引用集合而不是内联列表：改 CIDR 时集合整体替换，规则文本不变（diff 一眼可读）。
func buildMatch(p Policy) (Match, []Set) {
	var m Match
	var sets []Set
	if dst := MergePrefixes(p.Match.DstCIDRs); len(dst) > 0 {
		m.DstSet = "fnv_dst_" + p.ID
		sets = append(sets, Set{Name: m.DstSet, Elements: dst})
	}
	if src := MergePrefixes(p.Match.SrcCIDRs); len(src) > 0 {
		m.SrcSet = "fnv_src_" + p.ID
		sets = append(sets, Set{Name: m.SrcSet, Elements: src})
	}
	m.Ports = append([]PortRange(nil), p.Match.Ports...)
	m.fallback = p.Match.Fallback
	if len(p.Match.Cgroups) > 0 {
		m.Cgroup = p.Match.Cgroups[0]
	}
	return m, sets
}
