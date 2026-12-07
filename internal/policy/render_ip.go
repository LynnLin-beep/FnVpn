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
// MissingOK 表示「目标不存在也算成功」（仅删除类操作为 true）：`ip rule del` /
// `ip route del` 删除不存在的条目返回退出码 2（ESRCH），而我们的收敛策略是
// "先删后加"，删除的对象本来就可能是上一次残留——把它当失败会让整次 apply
// 回滚，且永远收敛不了。装载层（Task 8）必须据此放过退出码 2。
type IPOp struct {
	Kind      string
	Argv      []string
	Timeout   time.Duration
	MissingOK bool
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
		if !t.Up {
			continue
		}
		ops = append(ops, IPOp{Kind: opRouteReplace, Timeout: opTimeout, Argv: []string{
			ipBin, "-4", "route", "replace", "default", "dev", t.Iface, "table", strconv.Itoa(t.Table)}})
	}
	for _, t := range rs.Tunnels {
		if !t.Up {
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
}

// ParseIPRules 解析 `ip -4 rule show`。样本（含 fnOS 自己的规则）：
//
//	0:	from all lookup local
//	9900:	from all to 127.0.0.0/8 lookup main
//	10003:	from all fwmark 0x5603 lookup 1003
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
		r := ExistingRule{Prio: prio}
		f := strings.Fields(rest)
		for i := 0; i < len(f); i++ {
			switch f[i] {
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

// DiffRuleOps 返回「删掉我们自己的旧规则 + 期望状态」的最终序列。
//
// 为什么要先删：`ip rule add` 重复添加返回 EEXIST（退出码 2），会让整次收敛失败，
// 而 `ip rule` 没有 replace。只删「我方」规则（mark 落在我方空间，或优先级落在
// 10001..10254 / 9900..9915 且 table=main 的守卫规则），他人的规则一条都不碰。
//
// 删除顺序也有讲究：先撤打标规则、后撤守卫规则。守卫（`to <mgmt> lookup main`）
// 是管理面的最后一道保险——撤得越晚、加得越早（desired 里守卫排最前），
// 管理面暴露窗口越短。
func DiffRuleOps(desired []IPOp, existing []ExistingRule) []IPOp {
	var markDels, guardDels []IPOp
	seen := map[string]bool{}
	// add 是"两段式"的写入器：markDels 段在前、guardDels 段在后（顺序见函数注释）。
	add := func(dst *[]IPOp, argv ...string) {
		key := strings.Join(argv, "\x00")
		if seen[key] {
			return // 同一份 show 里重复出现时只删一次，少一次注定失败的 ENOENT
		}
		seen[key] = true
		*dst = append(*dst, IPOp{Kind: opRuleDel, Argv: argv, Timeout: opTimeout, MissingOK: true})
	}
	for _, r := range existing {
		switch {
		case r.HasMark && MarkMatches(r.Mark):
			add(&markDels, ipBin, "-4", "rule", "del", "fwmark", MarkSelector(r.Mark),
				"lookup", strconv.Itoa(r.Table), "priority", strconv.Itoa(r.Prio))
		case r.HasTo && r.Table == tableMain && isOurPrio(r.Prio):
			add(&guardDels, ipBin, "-4", "rule", "del", "to", r.To.String(),
				"lookup", "main", "priority", strconv.Itoa(r.Prio))
		}
	}
	// 幂等的代价是「删 + 加」两条命令，收益是「不需要记住上次装了什么」。
	return append(append(markDels, guardDels...), desired...)
}

// isOurPrio 判定优先级是否落在我们的两个区间：隧道规则 10001..10254、守卫 9900..9915。
func isOurPrio(p int) bool {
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

// parseMarkFromDel / parsePrioFromDel 只给测试与日志用：从一条 argv 里反解
// 被删规则的身份，用来断言"删的确实是我方条目"。
func parseMarkFromDel(argv []string) uint32 {
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] == "fwmark" {
			m, _ := strconv.ParseUint(strings.TrimPrefix(strings.SplitN(argv[i+1], "/", 2)[0], "0x"), 16, 32)
			return uint32(m)
		}
	}
	return 0
}

func parsePrioFromDel(argv []string) int {
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] == "priority" {
			n, _ := strconv.Atoi(argv[i+1])
			return n
		}
	}
	return 0
}
