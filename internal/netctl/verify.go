package netctl

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
)

// ErrRouteVerifyFailed 是「路由自检不通过」的哨兵（API 层映射成 ROUTE_VERIFY_FAILED）。
//
// 为什么自检失败要单独成型：规则集装上了但内核的路由决策不符合预期，意味着数据面
// 此刻可能正把流量送进错误的隧道（或黑洞）。这不是「装载失败」，但同样必须回滚，
// 而且错误码要让用户看懂「不是语法问题，是路由没生效」。
var ErrRouteVerifyFailed = errors.New("netctl: route verification failed")

// tunnelIfacePrefix 是我们接口名的前缀（fnv-<proto><idx>）。判定用前缀而不是枚举：
// 任何 fnv-* 出口对探测/管理面都是错的（P2 是 fnv-wg*，将来还有 fnv-ip*）。
const tunnelIfacePrefix = "fnv-"

// maxMgmtMarkProbes 是管理面自检最多打多少个 mark（审查裁定 C2：最多 8 个，其余抽样）。
const maxMgmtMarkProbes = 8

// Check 是一次自检结果。
//
// Observed=false 表示「没有拿到真实观测」（DryRun 未注入输出）—— 它**不同于失败**，
// 但也**不算通过**：上层必须把 unobserved 原样透出（与 probe 的语义一致），
// 否则「自检」会变成一块永远绿的招牌。
//
// Vacuous=true 表示「没有被检验的对象」（例如没有任何已上线隧道 ⇒ 没有任何 fwmark
// 规则 ⇒ 管理面不可能被 mark 带走）。它与 Observed 刻意分开：空的断言不能冒充
// 「查过了、没问题」。
type Check struct {
	Probe    netip.Addr
	Mark     uint32
	Iface    string
	Table    int
	Observed bool
	OK       bool
	Raw      string
	// Checked 是实际执行的自检探测次数（管理面自检按 mark 逐个查）。
	Checked int
	// Total / Sampled 描述抽样：Total 是候选 mark 数，Sampled=true 表示只查了子集。
	Total   int
	Sampled bool
	// Vacuous 表示没有任何可检验对象（不是「通过」，也不是「没测」）。
	Vacuous bool
}

// VerifyRoute 断言「带该 mark 的探测流量走预期接口」。
//
// 这是 spec §6.3 第 5 步的最终一致性校验：规则集是否真的生效，只有内核的路由决策说了算。
// 用 `ip route get` 而不是看 nft 计数，是因为前者直接回答「这个包会从哪出去」。
//
// 失败三种，全部 ErrRouteVerifyFailed：
//   - 查路由本身失败（rc != 0）；
//   - 输出解析出的出口 ≠ 期望接口（含 mark 规则没生效、掩码写错、表被覆盖）；
//   - 输出拿到了但解析不出 dev（畸形输出）。
//
// 未观测（空 stdout + rc=0）**不**返回 error，只把 Observed=false 透出给上层：
// 那是「没测」，不是「测失败」，把它当失败会在 DryRun 下把每次 apply 都判红。
func VerifyRoute(ctx context.Context, ex exec.Executor, probe netip.Addr, mark uint32, wantIface string) (Check, error) {
	if !probe.IsValid() || !probe.Is4() {
		return Check{}, fmt.Errorf("verify: probe must be IPv4, got %q", probe)
	}
	argv := []string{ipBin, "-4", "route", "get", probe.String(), "mark", policy.MarkString(mark)}
	res, err := ex.Run(ctx, exec.Command{Argv: argv, Timeout: ipTimeout})
	if err != nil {
		return Check{}, fmt.Errorf("verify: run %v: %w", argv, err)
	}
	chk := Check{Probe: probe, Mark: mark, Total: 1, Raw: strings.TrimSpace(res.Stdout)}
	if res.ExitCode != 0 {
		return chk, fmt.Errorf("%w: %v exit %d: stderr: %s",
			ErrRouteVerifyFailed, argv, res.ExitCode, stderrOrNone(res.Stderr))
	}
	if chk.Raw == "" {
		return chk, nil // DryRun 未注入：Observed=false（不算通过，也不算失败）
	}
	iface, table, parsed := parseRouteGet(chk.Raw)
	// 拿到了输出就是「观测到了」；解析不出 dev 说明输出形态不在预期内，判失败（fail-closed，
	// N3）：把「看不懂的输出」当成通过，是自检最典型的假绿。
	chk.Iface, chk.Table, chk.Observed = iface, table, true
	chk.Checked = 1
	chk.OK = parsed && iface == wantIface
	if !chk.OK {
		return chk, fmt.Errorf("%w: probe %s mark %s went via %q (want %q); raw: %s",
			ErrRouteVerifyFailed, probe, policy.MarkString(mark), chk.Iface, wantIface, rawSummary(chk.Raw))
	}
	return chk, nil
}

// VerifyManagement 断言「管理面不会被任何 mark 规则带进隧道」（防「开了 VPN 把自己锁在门外」）。
//
// 审查裁定 C2（2026-12-07）：**必须带 mark 查**。旧实现用 `ip route get <mgmt>`（不带 mark）
// 是个恒真断言 —— 不带 mark 的流量根本不匹配 fwmark 规则，永远走 local/main，
// 于是这条「自检」既证明不了守卫规则存在，也发现不了「某条 mark 会把管理地址送进隧道」。
//
// 现在的判据：对每个已上线的 idx（= 每条 fwmark 规则的 mark，最多 8 个，其余按等距抽样）
// 各查一次
//
//	ip -4 route get <mgmt> mark 0x560N
//
// 期望出口**不得**是 `fnv-*`。它证明的（且仅证明的）结论是：
// 「以该 mark 发出的、目的为管理地址的包，不会被路由进任何 fnv-* 隧道」——
// 通常是命中了 `ip rule 0: from all lookup local`（管理地址是本机地址）或守卫规则
// `to <mgmt> lookup main`。它不证明端口维度、也不证明未抽样的 mark 是安全的（见 Check.Sampled）。
func VerifyManagement(ctx context.Context, ex exec.Executor, mgmt netip.Addr, marks []uint32) (Check, error) {
	if !mgmt.IsValid() || !mgmt.Is4() {
		return Check{}, fmt.Errorf("verify: management address must be IPv4, got %q", mgmt)
	}
	probes := sampleMarks(marks, maxMgmtMarkProbes)
	chk := Check{Probe: mgmt, Total: len(marks), Sampled: len(probes) < len(marks)}
	if len(probes) == 0 {
		// 没有任何已上线隧道 ⇒ 内核里没有我们的 fwmark 规则 ⇒ 管理面不可能被 mark 带走。
		// 这是**空真**，不是「查过没问题」：用 Vacuous 标出来，别让它冒充一次验证。
		chk.Vacuous, chk.OK = true, true
		return chk, nil
	}
	for _, m := range probes {
		argv := []string{ipBin, "-4", "route", "get", mgmt.String(), "mark", policy.MarkString(m)}
		res, err := ex.Run(ctx, exec.Command{Argv: argv, Timeout: ipTimeout})
		if err != nil {
			return chk, fmt.Errorf("verify: run %v: %w", argv, err)
		}
		if res.ExitCode != 0 {
			return chk, fmt.Errorf("%w: management lookup with mark %s failed: %v exit %d: stderr: %s",
				ErrRouteVerifyFailed, policy.MarkString(m), argv, res.ExitCode, stderrOrNone(res.Stderr))
		}
		chk.Mark = m
		raw := strings.TrimSpace(res.Stdout)
		if raw == "" {
			continue // 未观测（DryRun 未注入）：不能算通过
		}
		iface, table, ok := parseRouteGet(raw)
		chk.Iface, chk.Table, chk.Observed, chk.Raw = iface, table, true, raw
		chk.Checked++
		if !ok {
			// 观测到了输出、但解析不出 dev（N3：fail-closed，不许 Observed=true/OK=true）。
			chk.OK = false
			return chk, fmt.Errorf("%w: management lookup with mark %s produced output without a dev (unparseable); raw: %s",
				ErrRouteVerifyFailed, policy.MarkString(m), rawSummary(raw))
		}
		if strings.HasPrefix(iface, tunnelIfacePrefix) {
			chk.OK = false
			return chk, fmt.Errorf("%w: mark %s 会把管理流量带进隧道 %q（management %s would leave via %q, dev must not be %s*）; raw: %s",
				ErrRouteVerifyFailed, policy.MarkString(m), iface, mgmt, iface, tunnelIfacePrefix, rawSummary(raw))
		}
	}
	// 只有「至少查过一次、且每次都观测到、且都不是隧道」才算通过。
	chk.OK = chk.Observed && chk.Checked > 0
	return chk, nil
}

// sampleMarks 去重排序后按需等距抽样（确定性：同一输入 → 同一批探测，黄金文件可断言）。
func sampleMarks(marks []uint32, max int) []uint32 {
	if len(marks) == 0 || max <= 0 {
		return nil
	}
	seen := make(map[uint32]bool, len(marks))
	uniq := make([]uint32, 0, len(marks))
	for _, m := range marks {
		if seen[m] {
			continue
		}
		seen[m] = true
		uniq = append(uniq, m)
	}
	sort.Slice(uniq, func(i, j int) bool { return uniq[i] < uniq[j] })
	if len(uniq) <= max {
		return uniq
	}
	if max == 1 {
		return uniq[:1]
	}
	// 等距取满 max 个（含首尾）：i*(len-1)/(max-1) 在 len>max 时严格递增且必得 max 个元素。
	out := make([]uint32, 0, max)
	for i := 0; i < max; i++ {
		out = append(out, uniq[i*(len(uniq)-1)/(max-1)])
	}
	return out
}

// parseRouteGet 从一行 `ip route get` 输出里取 dev 与 table。
//
// 形态：`1.1.1.1 dev fnv-wg1 table 1001 src 10.181.0.2 mark 0x5601 uid 0`
// 也可能带 `via 10.0.0.1`，或者完全不带 table（= main，254）。本机地址会打印成
// `local 192.168.10.133 dev lo table local` 这类形态。
//
// 解析不出来（没有 dev）时返回 ok=false：没有出口设备的路由对「走哪个接口」这个问题
// 没有答案，不能当成通过。
func parseRouteGet(out string) (iface string, table int, ok bool) {
	table = 254
	f := strings.Fields(out)
	for i := 0; i < len(f); i++ {
		switch f[i] {
		case "dev":
			if i+1 < len(f) {
				iface, ok = f[i+1], true
			}
		case "table":
			if i+1 < len(f) {
				if t, err := strconv.Atoi(f[i+1]); err == nil {
					table = t
					continue
				}
				if t := parseTableName(f[i+1]); t != 0 {
					table = t
				}
			}
		}
	}
	return iface, table, ok
}

// maxRawSummary 是错误串里原始输出的上限（字符数）。
//
// 只截「原始输出摘要」：它是外部命令的 stdout，可能很长（多路径路由会打印多行），
// 而错误串会进 API 响应与事件表。argv / 期望值 / stderr 一律不截断（那些才是判据）。
const maxRawSummary = 160

func rawSummary(raw string) string {
	s := strings.Join(strings.Fields(raw), " ")
	if r := []rune(s); len(r) > maxRawSummary {
		return string(r[:maxRawSummary]) + "…"
	}
	return s
}
