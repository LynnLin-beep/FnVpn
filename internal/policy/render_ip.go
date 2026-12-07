package policy

import (
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// ip 命令的绝对路径与超时。
//
// ipBin 必须在 exec 的 allowlist 内（/usr/sbin/ip 已收录）：本包只产出 argv，
// 真正执行由 internal/netctl 经 exec.Executor 完成 —— policy 包不碰 os/exec。
const (
	ipBin = "/usr/sbin/ip"

	// opTimeout：ip 是本地 netlink 调用，5s 已非常宽松；超时说明内核/网络栈异常，
	// 而不是"命令慢"，所以不要靠调大超时来绕过。
	opTimeout = 5 * time.Second
)

// IPOp.Kind 的取值。Kind 只用于排序、日志与容错判断，**执行只看 Argv**。
const (
	opGuardRule    = "guard-rule-add"
	opRuleAdd      = "rule-add"
	opRuleDel      = "rule-del"
	opRouteReplace = "route-replace"
	opRouteDel     = "route-del"
)

// 内核保留的路由表号（`ip rule` 打印的是名字，`ip route` 用的是数字）。
const (
	tableDefault = 253
	tableMain    = 254
	tableLocal   = 255
)

// tableByName 把 `ip rule` 输出的表名映射成表号。
//
// 不做这个映射会得到一个**看起来对、其实错**的解析结果：`lookup main` 的 Table
// 会停在 0，于是差量阶段既认不出守卫规则、也删不掉它，每次收敛都会 EEXIST 失败。
var tableByName = map[string]int{"local": tableLocal, "main": tableMain, "default": tableDefault}

// IPOp 是一条 ip 命令：Kind 是语义标签，Argv 是唯一被执行的形态。
//
// ExpectAbsent 表示「这条命令要删的东西可能本来就不存在」，**仅删除类操作**为 true。
// 为什么必须配一个布尔而不是"看到 rc=2 就放过"：iproute2 把netlink 错误统一
// 映射成退出码 2，`ESRCH`（没这条规则）与 `EPERM`（没权限）**同码**。所以装载层
// （Task 8）必须先看这个布尔，再**同时匹配 stderr**：
//
//	"RTNETLINK answers: No such" / "Cannot find"  → 放过（幂等收敛）
//	"Operation not permitted" / "Permission denied" → 必须报错（否则会假装删过）
//
// 只放宽 stderr、不看布尔同样不安全（新增类命令的 "No such" 是真故障）。
type IPOp struct {
	Kind         string
	Argv         []string
	Timeout      time.Duration
	ExpectAbsent bool
}

// RuleOps 生成期望状态的完整命令序列。
//
// 顺序有语义：守卫必须在打标规则之前生效 →
//  1. 守卫（priority 9900+i，lookup main）
//  2. 每隧道默认路由（table 1000+idx）
//  3. 每隧道 fwmark → 该表（priority 10000+idx）
//
// 只给 Up 的隧道生成 route/rule：nft 也只给 Up 的隧道打标（pickHop 跳过 down），
// 两边必须由**同一份 Ruleset** 推导，否则会出现「有 mark 但没有表」的静默黑洞。
func RuleOps(rs Ruleset) []IPOp {
	var ops []IPOp
	for i, p := range guardPrefixes(rs.Guard) {
		ops = append(ops, IPOp{Kind: opGuardRule, Timeout: opTimeout, Argv: []string{
			ipBin, "-4", "rule", "add", "to", p.String(), "lookup", "main", "priority", strconv.Itoa(GuardPrio(i))}})
	}
	for _, t := range rs.Tunnels {
		// 接口名在 Compile 里已用 validateIface 校验过（这里是纵深防御）：手工拼的
		// Ruleset 不该让一条 `dev <垃圾>` 的命令流到装载层 —— `ip` 会把以 '-' 开头的
		// 参数当选项，空格/超长名则会 late-fail（那时 nft 可能已经换完表了）。
		if !t.Up || validateIface(t.Iface) != nil {
			continue
		}
		ops = append(ops, IPOp{Kind: opRouteReplace, Timeout: opTimeout, Argv: []string{
			ipBin, "-4", "route", "replace", "default", "dev", t.Iface, "table", strconv.Itoa(t.Table)}})
	}
	for _, t := range rs.Tunnels {
		if !t.Up || validateIface(t.Iface) != nil {
			continue
		}
		ops = append(ops, IPOp{Kind: opRuleAdd, Timeout: opTimeout, Argv: []string{
			ipBin, "-4", "rule", "add", "fwmark", MarkSelector(t.Mark), "lookup", strconv.Itoa(t.Table),
			"priority", strconv.Itoa(t.Prio)}})
	}
	return ops
}

// ExistingRule 是 `ip -4 rule show` 里的一条。
type ExistingRule struct {
	Prio    int
	HasMark bool
	Mark    uint32
	Table   int
	To      netip.Prefix
	HasTo   bool
	// FromAll 报告该规则的源条件是「全部」（`from all`，或干脆没写 from）。
	// 我们只装 from all 的规则，所以 FromAll=false 的条目一律视为"内容不同"→ 换掉。
	FromAll bool
}

// ParseIPRules 解析 `ip -4 rule show`。样本（含 fnOS 自己的规则）：
//
//	0:	from all lookup local
//	9900:	from all to 127.0.0.0/8 lookup main
//	10003:	from all fwmark 0x5603/0xffff lookup 1003
//	32766:	from all lookup main
//
// 解析不了的行忽略而不是报错：它是外部输出，一行坏掉不该让整次收敛失败。
// 但表名必须映射成表号（`main` → 254），否则守卫规则会被认成 Table=0 的陌生规则。
func ParseIPRules(out string) []ExistingRule {
	var rs []ExistingRule
	for _, line := range strings.Split(out, "\n") {
		prioStr, rest, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		prio, err := strconv.Atoi(strings.TrimSpace(prioStr))
		if err != nil {
			continue
		}
		r := ExistingRule{Prio: prio, FromAll: true}
		f := strings.Fields(rest)
		for i := 0; i < len(f); i++ {
			switch f[i] {
			case "from":
				if i+1 < len(f) {
					r.FromAll = f[i+1] == "all"
					i++
				}
			case "fwmark":
				if i+1 < len(f) {
					raw := strings.SplitN(f[i+1], "/", 2)[0]
					if m, err := strconv.ParseUint(strings.TrimPrefix(raw, "0x"), 16, 32); err == nil {
						r.Mark, r.HasMark = uint32(m), true
					}
					i++
				}
			case "to":
				if i+1 < len(f) {
					if p, err := netip.ParsePrefix(f[i+1]); err == nil {
						r.To, r.HasTo = p, true
					} else if a, err := netip.ParseAddr(f[i+1]); err == nil {
						r.To, r.HasTo = netip.PrefixFrom(a, 32), true
					}
					i++
				}
			case "lookup", "table":
				if i+1 < len(f) {
					if t, err := parseTable(f[i+1]); err == nil {
						r.Table = t
					}
					i++
				}
			}
		}
		rs = append(rs, r)
	}
	return rs
}

func parseTable(s string) (int, error) {
	if n, ok := tableByName[s]; ok {
		return n, nil
	}
	return strconv.Atoi(s)
}

// ruleKey 是 `ip rule` 条目的身份：优先级 + 目标前缀 + 表 + 是否 from all。
//
// 只有这四个字段参与"是否同一条"。刻意不含 mark：同一个优先级不可能同时存在两条
// （priority 在内核里唯一），而 mark 与 table 在我方标识空间里是一一对应的
// （mark=0x5600|idx ↔ table=1000+idx），把 mark 也放进 key 只会让"mark 形式不同、
// 其实同一条"的残留永远删不掉。
type ruleKey struct {
	Prio    int
	To      string // "" = 无 to 条件
	Table   int
	FromAll bool
}

// desiredRuleKey 从一条"新增类"op 的 argv 里还原出身份。
// 期望状态里我们只装 `from all` 的规则，所以 FromAll 恒为 true。
func desiredRuleKey(o IPOp) (ruleKey, bool) {
	if o.Kind != opGuardRule && o.Kind != opRuleAdd {
		return ruleKey{}, false
	}
	k := ruleKey{FromAll: true}
	f := o.Argv
	for i := 0; i+1 < len(f); i++ {
		switch f[i] {
		case "to":
			k.To = f[i+1]
		case "lookup":
			t, err := parseTable(f[i+1])
			if err != nil {
				return ruleKey{}, false
			}
			k.Table = t
		case "priority":
			n, err := strconv.Atoi(f[i+1])
			if err != nil {
				return ruleKey{}, false
			}
			k.Prio = n
		}
	}
	if k.Prio == 0 || k.Table == 0 {
		return ruleKey{}, false
	}
	return k, true
}

// markConsistent 报告一条"我方 mark"规则是否自洽：mark 必须等于 0x5600|(table-1000)。
//
// key 里刻意不含 mark（mark 与 table 在我方空间是一一对应的），代价是需要这道自洽检查：
// idx 重排/手工插手可能留下 `prio 10001 fwmark 0x5602 lookup 1001` 这种条目 ——
// 它在 (priority,to,table) 上和期望"看起来一样"，但 mark 指向的是另一条隧道。
// 不自洽就必须删掉重装，否则那条 mark 的流量会被送进错表。
func markConsistent(r ExistingRule) bool {
	if !r.HasMark {
		return true
	}
	idx := r.Table - TableBase
	if idx < MinIdx || idx > MaxIdx {
		return false
	}
	return TunnelMark(idx) == r.Mark
}

// existingRuleKey 把一条现状条目转成身份（与 desiredRuleKey 同一套坐标）。
func existingRuleKey(r ExistingRule) ruleKey {
	k := ruleKey{Prio: r.Prio, Table: r.Table, FromAll: r.FromAll}
	if r.HasTo {
		k.To = r.To.String()
	}
	return k
}

// DiffRuleOps 返回「删掉我方多余的旧规则 + 期望状态」的最终序列 —— 是**真差量**：
// 现状与期望一致时一条多余命令都不产生（不做"无脑先删后加"）。
//
// 为什么不能无脑删加：删掉 fwmark 规则到重新加上之间，被策略匹配的流量会落回 main
// 表（= 明文出口），管理面守卫规则同样有一个消失窗口。用户点一次"应用"就泄露一次，
// 而大多数收敛其实什么都没变。
//
// 只碰我方条目：mark 落在我方空间，或优先级落在 10001..10254 / 9900..9915 且
// lookup main 的守卫规则；他人的规则一条都不删。
//
// 删除**只用 priority**（`ip rule del priority <P>`）：我方优先级区间是契约
// （10001+idx、9900+i），按优先级寻址与 mark 的掩码写法无关 —— 用
// `fwmark 0x5600/0xff00` 删不掉以更宽/更窄掩码安装的同段规则，还会被容错吞掉，
// 留下一条把我方 mark 引向旧表的残留。fwmark 只用于"加"和人工查询。
//
// 顺序：删多余 → 加守卫 → 铺路由 → 加打标规则。
// 守卫最早加（管理面暴露窗口最短），路由先于打标规则（否则规则一到位就指向空表）。
func DiffRuleOps(desired []IPOp, existing []ExistingRule) []IPOp {
	want := map[ruleKey]bool{}
	have := map[ruleKey]bool{}
	var guardAdds, otherAdds, passthrough []IPOp
	for _, o := range desired {
		k, ok := desiredRuleKey(o)
		if !ok {
			passthrough = append(passthrough, o) // route replace 等幂等操作恒透传
			continue
		}
		if want[k] {
			continue
		}
		want[k] = true
		if o.Kind == opGuardRule {
			guardAdds = append(guardAdds, o)
			continue
		}
		otherAdds = append(otherAdds, o)
	}

	var dels []IPOp
	seenDel := map[ruleKey]bool{}
	for _, r := range existing {
		k := existingRuleKey(r)
		// 该删的三种情形：目标里没有它、或者它虽然"同名"但内容不自洽（mark/table 错配）。
		// 同一条现状重复出现（多个来源拼出的 show）只删一次：priority 在内核里唯一，
		// 重复的 del 第二次必然 ENOENT。
		if IsOurRule(r) && (!want[k] || !markConsistent(r)) && !seenDel[k] {
			seenDel[k] = true
			dels = append(dels, IPOp{Kind: opRuleDel, Timeout: opTimeout, ExpectAbsent: true, Argv: []string{
				ipBin, "-4", "rule", "del", "priority", strconv.Itoa(r.Prio)}})
			continue // 要被删的条目不算"已在位"，下面会重新 add
		}
		have[k] = true
	}

	var addsGuard, addsOther []IPOp
	for _, o := range append(guardAdds, otherAdds...) {
		k, _ := desiredRuleKey(o)
		if have[k] {
			continue // 已经在位：不重复 add（重复 add 会 EEXIST）
		}
		if o.Kind == opGuardRule {
			addsGuard = append(addsGuard, o)
			continue
		}
		addsOther = append(addsOther, o)
	}

	ops := make([]IPOp, 0, len(dels)+len(addsGuard)+len(passthrough)+len(addsOther))
	ops = append(ops, dels...)
	ops = append(ops, addsGuard...)
	ops = append(ops, passthrough...)
	ops = append(ops, addsOther...)
	return ops
}

// IsOurRule 判定一条现状规则是不是我们自己装的。
//
// 导出给 Doctor（routing-rules 检查）：守卫规则（`to <mgmt> lookup main` 落在
// 9900..9915）也是我方规则，把它判成"外部占用"会让每次 apply 之后 Doctor 永久黄灯 ——
// 那种"永远修不掉的告警"最终会让用户学会忽略整个 Doctor 页面。
//
// 判据（与差量删除、回滚重放**同一套**，不许各写一份）：
//   - 有 fwmark 且落在 0x5600/0xff00 → 我方隧道规则；
//   - 有 to 前缀、表是 main、优先级在我方区间 → 我方守卫规则。
func IsOurRule(r ExistingRule) bool {
	if r.HasMark && MarkMatches(r.Mark) {
		return true
	}
	return r.HasTo && r.Table == tableMain && IsOurPrio(r.Prio)
}

// IsOurPrio 判定优先级是否落在我们的两个区间：隧道规则 10001..10254、守卫规则 9900..9915。
//
// 它只回答"这个优先级属于我们的窗口"，不回答"这条规则的形态对不对"——
// 前者用于圈定范围（Doctor 的可疑项、回滚重放），后者用 IsOurRule。
func IsOurPrio(p int) bool {
	if p >= RuleBase+MinIdx && p <= RuleBase+MaxIdx {
		return true // 10001..10254
	}
	return p >= GuardPrioBase && p < GuardPrioBase+maxGuardPrefixes // 9900..9915
}

// RenderOpsText 渲染成黄金文件形态（每行一条 argv，空格分隔）。
func RenderOpsText(ops []IPOp) string {
	var b strings.Builder
	for _, o := range ops {
		b.WriteString(strings.Join(o.Argv, " "))
		b.WriteString("\n")
	}
	return b.String()
}

// parsePrioFromDel 只给测试与日志用：从一条 argv 里反解被操作的优先级。
func parsePrioFromDel(argv []string) int {
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] == "priority" {
			n, _ := strconv.Atoi(argv[i+1])
			return n
		}
	}
	return 0
}
