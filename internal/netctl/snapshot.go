package netctl

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
)

// 快照文件的命名是**调用方可以读的契约**（排障/审计/事后取证都靠它），改动需同步文档。
//
// 结构化（`-j`）与文本回退分开命名：看文件名就知道这份快照是「逐字段可重建」还是
// 「只能尽力解析」，回滚前不必猜。
const (
	nftSnapFile       = "nft.txt"
	rulesSnapFileJSON = "rules.json"
	rulesSnapFileText = "rules.txt"
)

// RulesSnapFileJSON / RulesSnapFileText 返回 ip 规则快照的文件路径。
func RulesSnapFileJSON(dir string) string { return path.Join(dir, rulesSnapFileJSON) }
func RulesSnapFileText(dir string) string { return path.Join(dir, rulesSnapFileText) }

// RouteSnapFileJSON / RouteSnapFileText 返回某张路由表快照的文件路径。
//
// 表名进文件名（而不是一个合并的大文件）：回滚时按表逐条恢复，单表解析失败不应该
// 让其它表的恢复一起失效。
func RouteSnapFileJSON(dir string, table int) string {
	return path.Join(dir, "routes-"+strconv.Itoa(table)+".json")
}
func RouteSnapFileText(dir string, table int) string {
	return path.Join(dir, "routes-"+strconv.Itoa(table)+".txt")
}

// RuleRecord 是一条 ip 规则的**结构化**形态（审查裁定 C4）。
//
// 为什么不能只用 `policy.ExistingRule` 或文本：回滚要「逐字段重建」，而文本解析会
// 丢掉 `from <网段>`，掩码也只能猜（写死 /0xffff 会把别人用别的掩码装的规则改坏）。
// Fwmark 原样保留观察到的选择器字符串（含掩码），From/To 保留前缀原文。
type RuleRecord struct {
	Priority int
	From     string // "" = 未指定（等价 all）
	To       string
	Fwmark   string // 原样，如 "0x5601/0xffff"
	Table    int
}

// RouteRecord 是一条路由的结构化形态：dst/gateway/dev/src/metric 全保留。
type RouteRecord struct {
	Dst    string // "default" 或前缀
	Via    string
	Dev    string
	Src    string
	Metric int
	Table  int
}

// replayArgv 把规则记录重建成「重新安装」的 argv。
//
// 参数顺序固定为 from → to → fwmark → lookup → priority：确定性的 argv 才能被黄金文件
// 与审计日志比对，也能让「回滚后逐字段一致」这件事可断言。
func (r RuleRecord) replayArgv() []string {
	argv := []string{ipBin, "-4", "rule", "add"}
	if r.From != "" {
		argv = append(argv, "from", r.From)
	}
	if r.To != "" {
		argv = append(argv, "to", r.To)
	}
	if r.Fwmark != "" {
		argv = append(argv, "fwmark", r.Fwmark)
	}
	if r.Table != 0 {
		argv = append(argv, "lookup", strconv.Itoa(r.Table))
	}
	return append(argv, "priority", strconv.Itoa(r.Priority))
}

// replayArgv 把路由记录重建成「重新安装」的 argv。
//
// 用 `replace` 而不是 `add`：回滚时目标 dst 可能仍以别的属性存在（例如我们刚铺的
// default），replace 是幂等的；对不存在的路由等价于 add。
func (rt RouteRecord) replayArgv() []string {
	dst := rt.Dst
	if dst == "" {
		dst = "default"
	}
	argv := []string{ipBin, "-4", "route", "replace", dst}
	if rt.Via != "" {
		argv = append(argv, "via", rt.Via)
	}
	if rt.Dev != "" {
		argv = append(argv, "dev", rt.Dev)
	}
	if rt.Src != "" {
		argv = append(argv, "src", rt.Src)
	}
	if rt.Metric > 0 {
		argv = append(argv, "metric", strconv.Itoa(rt.Metric))
	}
	return append(argv, "table", strconv.Itoa(rt.Table))
}

// isOurs 判定一条规则记录是不是我们自己装的（回滚只重建/只删自己的）。
//
// **委托 policy.IsOurRule**（F3）：判据只能有一份。此前本文件另有一份 isOurPrio，
// 守卫窗取 9900..9999，而 policy.IsOurPrio 取 9900..9915 —— 回滚重放会把 9916..9999
// 的外部规则当成我方条目重新装回去（等于把别人的规则抄一份进内核）。
func (r RuleRecord) isOurs() bool { return policy.IsOurRule(r.toExisting()) }

// parseFwmark 解析 "0x5601/0xffff"（或裸值）里的 mark 值；掩码不参与判定。
func parseFwmark(s string) (uint32, bool) {
	if s == "" {
		return 0, false
	}
	raw := strings.SplitN(s, "/", 2)[0]
	v, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(raw, "0x"), "0X"), 16, 32)
	if err != nil {
		if d, derr := strconv.ParseUint(raw, 10, 32); derr == nil {
			return uint32(d), true
		}
		return 0, false
	}
	return uint32(v), true
}

// RuleSnapshot 是 `ip -j rule show` 的观测结果。
//
// Observed=false 表示**没有拿到真实观测**（DryRun 未注入 / 命令异常）。它与「一条规则
// 都没有」是两件事：前者不能据此删规则，后者可以。
type RuleSnapshot struct {
	Text     string
	Rules    []RuleRecord
	JSON     bool // 来自 `ip -j`（逐字段可重建）
	Fallback bool // `-j` 不可用而退回文本解析（字段可能不全，见 FallbackRisk）
	Observed bool
}

// FallbackRisk 说明文本回退路径的已知风险（进报告/日志，不静默）。
const FallbackRisk = "ip -j unavailable: rule/route snapshot parsed from text; " +
	"fields not printed by the text form (e.g. uidrange, suppress_ifgroup, src-port ranges) are lost"

// TableRouteSnapshot 是 `ip -j route show table <n>` 的观测结果。
//
// 观测语义（与 RuleSnapshot 同构，但有一处必要的补充）：
//
//	JSON：`[]` 也是有效观测（表存在但没有路由）；
//	文本：Live 下 rc=0 即 observed（空输出 = 该表确实没有路由）；
//	      DryRun 下 rc=0 + 空输出无法与「未注入」区分，保守判未观测（否则回滚会删用户的路由）。
type TableRouteSnapshot struct {
	Table    int
	Text     string
	Routes   []RouteRecord
	JSON     bool
	Fallback bool
	Observed bool
}

// StateSnapshot 是「一次变更前」的完整现状：nft 表脚本 + ip 规则 + 我方路由表。
//
// 为什么三样都要：回滚的目标是「规则集、ip rule、ip route 都回到变更前」。
// 只存 nft 文本，ip 规则留在新状态 ⇒ mark 仍指向我们的表，而表已被换回旧内容，
// 数据面会走进一条旧表里不存在的路由（黑洞）。
type StateSnapshot struct {
	Nft         Snapshot
	Rules       RuleSnapshot
	Routes      []TableRouteSnapshot
	Dir         string
	CollectedAt time.Time
}

// Observed 报告这份状态是否全部拿到了真实观测。
//
// 用途（C5）：Apply 在未观测时必须 fail-closed —— 基线不明还往上叠 add，只会 EEXIST
// 或留下指向已复原表的残留规则。
func (s StateSnapshot) Observed() bool {
	if s.Nft.Unobserved {
		return false
	}
	if !s.Rules.Observed {
		return false
	}
	for _, r := range s.Routes {
		if !r.Observed {
			return false
		}
	}
	return true
}

// Risks 列出这份快照里「已知不完整」的地方（文本回退路径），供上层记日志/事件。
//
// 为什么必须显式透出：`-j` 回退到文本解析后，uidrange/端口段等没被打印的属性无法重建，
// 回滚出来的是「少一圈条件」的规则。这不致命，但必须让运维看得见（不许静默降级）。
func (s StateSnapshot) Risks() []string {
	var out []string
	if s.Rules.Fallback {
		out = append(out, "ip rules: "+FallbackRisk)
	}
	for _, rt := range s.Routes {
		if rt.Fallback {
			out = append(out, "routes table "+strconv.Itoa(rt.Table)+": "+FallbackRisk)
		}
	}
	return out
}

// UnobservedParts 列出未观测到的分量（错误串/hint 用，不含内部结构）。
func (s StateSnapshot) UnobservedParts() []string {
	var out []string
	if s.Nft.Unobserved {
		out = append(out, "nft table")
	}
	if !s.Rules.Observed {
		out = append(out, "ip rules")
	}
	for _, r := range s.Routes {
		if !r.Observed {
			out = append(out, "ip routes table "+strconv.Itoa(r.Table))
		}
	}
	return out
}

// SnapshotState 取「变更前」的完整现状，并把观测到的内容落盘到注入的快照目录。
//
// 顺序：nft 表 → ip 规则 → 每张我方路由表（表号升序、去重），用于黄金文件逐行比对。
//
// 落盘策略：**只写观测到的**内容。未观测时写空文件会让后来的人/工具把「未知」读成
// 「空规则集」，那正是最危险的一种谎报。
//
// 失败语义（fail-closed）：快照是回滚的唯一依据，读不到就**不许继续**变更。
// 因此 `ip rule show` / `ip route show table N` 的非零退出码是错误 —— 只有
// 「该表本来就没有」这一种（stderr 命中 absentMarkers）被当作「观测到的空」。
func (l *Loader) SnapshotState(ctx context.Context, tables []int) (StateSnapshot, error) {
	nft, err := l.Snapshot(ctx)
	if err != nil {
		return StateSnapshot{}, err
	}
	st := StateSnapshot{Nft: nft, Dir: l.snapDir, CollectedAt: time.Now().UTC()}
	if nft.replayable() {
		if _, err := l.ex.WriteFile(ctx, path.Join(l.snapDir, nftSnapFile), []byte(nft.Text), 0o600); err != nil {
			return StateSnapshot{}, fmt.Errorf("%w: write nft snapshot: %v", ErrLoadFailed, err)
		}
	}

	rules, err := l.readRules(ctx)
	if err != nil {
		return StateSnapshot{}, err
	}
	st.Rules = rules
	if rules.Observed {
		file := RulesSnapFileText(l.snapDir)
		if rules.JSON {
			file = RulesSnapFileJSON(l.snapDir)
		}
		if _, err := l.ex.WriteFile(ctx, file, []byte(rules.Text), 0o600); err != nil {
			return StateSnapshot{}, fmt.Errorf("%w: write ip rule snapshot: %v", ErrLoadFailed, err)
		}
	}

	for _, t := range normTables(tables) {
		rt, err := l.readRouteTable(ctx, t)
		if err != nil {
			return StateSnapshot{}, err
		}
		st.Routes = append(st.Routes, rt)
		if !rt.Observed {
			continue
		}
		file := RouteSnapFileText(l.snapDir, t)
		if rt.JSON {
			file = RouteSnapFileJSON(l.snapDir, t)
		}
		if _, err := l.ex.WriteFile(ctx, file, []byte(rt.Text), 0o600); err != nil {
			return StateSnapshot{}, fmt.Errorf("%w: write route snapshot table %d: %v", ErrLoadFailed, t, err)
		}
	}
	return st, nil
}

// readRules 读 `ip -j rule show`，`-j` 不可用时回退到 `ip rule show` 文本。
//
// 非零退出码（两条路径都失败）是**错误**（fail-closed）：快照读不到就不该继续变更。
// 空输出只意味着「未观测」，不是错误 —— DryRun 未注入就是这种形态。
func (l *Loader) readRules(ctx context.Context) (RuleSnapshot, error) {
	if snap, ok, err := l.readRulesJSON(ctx); err != nil {
		return RuleSnapshot{}, err
	} else if ok {
		return snap, nil
	}
	res, err := l.runRaw(ctx, []string{ipBin, "-4", "rule", "show"}, ipTimeout)
	if err != nil {
		return RuleSnapshot{}, fmt.Errorf("%w: ip rule show: %v", ErrLoadFailed, err)
	}
	if res.ExitCode != 0 {
		return RuleSnapshot{}, fmt.Errorf("%w: ip rule show: exit %d: stderr: %s",
			ErrLoadFailed, res.ExitCode, stderrOrNone(res.Stderr))
	}
	out := RuleSnapshot{Text: res.Stdout, Fallback: true}
	if strings.TrimSpace(res.Stdout) == "" {
		if l.ex.Mode() == exec.ModeLive {
			out.Observed = true // Live：空 = 确实没有规则
		}
		return out, nil
	}
	out.Observed = true
	out.Rules = parseRuleText(res.Stdout)
	return out, nil
}

// readRulesJSON 尝试 `ip -4 -j rule show`；返回 ok=false 表示需要回退到文本路径。
func (l *Loader) readRulesJSON(ctx context.Context) (RuleSnapshot, bool, error) {
	argv := []string{ipBin, "-4", "-j", "rule", "show"}
	res, err := l.runRaw(ctx, argv, ipTimeout)
	if err != nil {
		return RuleSnapshot{}, false, fmt.Errorf("%w: %v: %v", ErrLoadFailed, argv, err)
	}
	if res.ExitCode != 0 || strings.TrimSpace(res.Stdout) == "" || !json.Valid([]byte(res.Stdout)) {
		return RuleSnapshot{}, false, nil // 回退到文本路径（-j 不被支持 / DryRun 未注入）
	}
	recs, perr := parseRuleJSON(res.Stdout)
	if perr != nil {
		return RuleSnapshot{}, false, nil // JSON 形状不认得 → 回退，别把解析失败当「空」
	}
	return RuleSnapshot{Text: res.Stdout, Rules: recs, JSON: true, Observed: true}, true, nil
}

// readRouteTable 读 `ip -j route show table <n>`，`-j` 不可用时回退到文本。
//
// 「表不存在」被当作「观测到的空」：iproute2 在不同版本上对不存在的表可能是 rc=0 空输出，
// 也可能是 rc!=0 + "No such"。两种都等价于「这张表没有路由」，而回滚需要恢复的正是
// 「没有路由」这个事实。
func (l *Loader) readRouteTable(ctx context.Context, table int) (TableRouteSnapshot, error) {
	rt := TableRouteSnapshot{Table: table}
	if snap, ok, err := l.readRouteJSON(ctx, table); err != nil {
		return TableRouteSnapshot{}, err
	} else if ok {
		return snap, nil
	}
	argv := []string{ipBin, "-4", "route", "show", "table", strconv.Itoa(table)}
	res, err := l.runRaw(ctx, argv, ipTimeout)
	if err != nil {
		return TableRouteSnapshot{}, fmt.Errorf("%w: %v: %v", ErrLoadFailed, argv, err)
	}
	rt.Text, rt.Fallback = res.Stdout, true
	if res.ExitCode != 0 {
		if absentStderr(res.Stderr) {
			rt.Observed = true // 观测到的空（表不存在 == 没有路由）
			return rt, nil
		}
		return TableRouteSnapshot{}, fmt.Errorf("%w: %v: exit %d: stderr: %s",
			ErrLoadFailed, argv, res.ExitCode, stderrOrNone(res.Stderr))
	}
	if strings.TrimSpace(res.Stdout) == "" && l.ex.Mode() != exec.ModeLive {
		return rt, nil // DryRun 未注入：无法与「空表」区分 → 保守判未观测
	}
	rt.Observed = true
	rt.Routes = parseRouteText(res.Stdout, table)
	return rt, nil
}

// readRouteJSON 尝试 `ip -4 -j route show table <n>`。
func (l *Loader) readRouteJSON(ctx context.Context, table int) (TableRouteSnapshot, bool, error) {
	argv := []string{ipBin, "-4", "-j", "route", "show", "table", strconv.Itoa(table)}
	res, err := l.runRaw(ctx, argv, ipTimeout)
	if err != nil {
		return TableRouteSnapshot{}, false, fmt.Errorf("%w: %v: %v", ErrLoadFailed, argv, err)
	}
	if res.ExitCode != 0 || strings.TrimSpace(res.Stdout) == "" || !json.Valid([]byte(res.Stdout)) {
		return TableRouteSnapshot{}, false, nil
	}
	recs, perr := parseRouteJSON(res.Stdout, table)
	if perr != nil {
		return TableRouteSnapshot{}, false, nil
	}
	return TableRouteSnapshot{Table: table, Text: res.Stdout, Routes: recs, JSON: true, Observed: true}, true, nil
}

// parseRuleJSON 解析 `ip -j rule show`：`[{"priority":10001,"src":"192.168.10.0/24",
// "fwmark":"0x5601/0xffff","table":"1001"}]`。
//
// 用 map[string]json.RawMessage 而不是固定 struct：字段名/类型在 iproute2 各版本间
// 有差异（table 可能是字符串或数字，src 也可能写成 from），宽容解析比 fail 更稳
// （但解析不了的行不会被静默当成「不存在」，而是整份回退文本路径）。
func parseRuleJSON(text string) ([]RuleRecord, error) {
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &rows); err != nil {
		return nil, err
	}
	out := make([]RuleRecord, 0, len(rows))
	for _, m := range rows {
		r := RuleRecord{
			Priority: jsonInt(m["priority"]),
			From:     firstOf(jsonString(m["src"]), jsonString(m["from"])),
			To:       firstOf(jsonString(m["dst"]), jsonString(m["to"])),
			Fwmark:   jsonString(m["fwmark"]),
			Table:    jsonTable(m["table"]),
		}
		if r.Priority == 0 && r.Table == 0 && r.Fwmark == "" {
			continue // 认不出的行：不猜
		}
		out = append(out, r)
	}
	return out, nil
}

// parseRouteJSON 解析 `ip -j route show`：`[{"dst":"default","gateway":"10.0.0.1",
// "dev":"fnv-wg1","prefsrc":"10.181.0.2","metric":100,"table":1001}]`。
func parseRouteJSON(text string, table int) ([]RouteRecord, error) {
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &rows); err != nil {
		return nil, err
	}
	out := make([]RouteRecord, 0, len(rows))
	for _, m := range rows {
		r := RouteRecord{
			Dst:    jsonString(m["dst"]),
			Via:    jsonString(m["gateway"]),
			Dev:    jsonString(m["dev"]),
			Src:    firstOf(jsonString(m["prefsrc"]), jsonString(m["src"])),
			Metric: jsonInt(m["metric"]),
			Table:  jsonTable(m["table"]),
		}
		if r.Table == 0 {
			r.Table = table // table 字段常被过滤掉：补上查询时用的表号
		}
		if r.Dst == "" && r.Dev == "" {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// tableNames 把 `ip rule` 文本里的表名映射成表号（不做这层映射，`lookup main` 会停在 0）。
var tableNames = map[string]int{"local": 255, "main": 254, "default": 253}

// parseRuleText 是 `-j` 不可用时的回退解析（保留 from/to/fwmark 原文）。
//
// 风险（见 FallbackRisk）：文本形态不打印 uidrange / suppress_ifgroup / 端口段等属性，
// 这类规则回滚后会「少一圈条件」；因此回退路径必须在报告与日志里标注（RuleSnapshot.Fallback）。
func parseRuleText(text string) []RuleRecord {
	var out []RuleRecord
	for _, line := range strings.Split(text, "\n") {
		prioStr, rest, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		prio, err := strconv.Atoi(strings.TrimSpace(prioStr))
		if err != nil {
			continue
		}
		r := RuleRecord{Priority: prio}
		f := strings.Fields(rest)
		for i := 0; i < len(f); i++ {
			switch f[i] {
			case "from":
				if i+1 < len(f) {
					r.From = f[i+1]
					i++
				}
			case "to":
				if i+1 < len(f) {
					r.To = f[i+1]
					i++
				}
			case "fwmark":
				if i+1 < len(f) {
					r.Fwmark = f[i+1]
					i++
				}
			case "lookup", "table":
				if i+1 < len(f) {
					r.Table = parseTableName(f[i+1])
					i++
				}
			}
		}
		out = append(out, r)
	}
	return out
}

// parseRouteText 是 `-j` 不可用时的回退解析（保留 via/dev/src/metric）。
func parseRouteText(text string, table int) []RouteRecord {
	var out []RouteRecord
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		r := RouteRecord{Dst: f[0], Table: table}
		for i := 1; i < len(f); i++ {
			switch f[i] {
			case "via":
				if i+1 < len(f) {
					r.Via = f[i+1]
					i++
				}
			case "dev":
				if i+1 < len(f) {
					r.Dev = f[i+1]
					i++
				}
			case "src":
				if i+1 < len(f) {
					r.Src = f[i+1]
					i++
				}
			case "metric":
				if i+1 < len(f) {
					if n, err := strconv.Atoi(f[i+1]); err == nil {
						r.Metric = n
					}
					i++
				}
			case "table":
				if i+1 < len(f) {
					r.Table = parseTableName(f[i+1])
					i++
				}
			}
		}
		out = append(out, r)
	}
	return out
}

// parseTableName 把表名/表号统一成表号。
func parseTableName(s string) int {
	if n, ok := tableNames[s]; ok {
		return n
	}
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return 0
}

func jsonString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err == nil {
		return n.String()
	}
	return ""
}

func jsonInt(raw json.RawMessage) int {
	s := jsonString(raw)
	if s == "" {
		return 0
	}
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	if v, ok := parseFwmark(s); ok {
		return int(v)
	}
	return 0
}

func jsonTable(raw json.RawMessage) int {
	s := jsonString(raw)
	if s == "" {
		return 0
	}
	return parseTableName(s)
}

func firstOf(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// normTables 去重并升序：命令顺序必须确定，否则黄金文件与审计日志会随机漂移。
func normTables(tables []int) []int {
	if len(tables) == 0 {
		return nil
	}
	seen := make(map[int]bool, len(tables))
	out := make([]int, 0, len(tables))
	for _, t := range tables {
		if t <= 0 || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	sort.Ints(out)
	return out
}
