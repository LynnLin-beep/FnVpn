package netctl

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/fnosvpn/fnosvpn/internal/exec"
	"github.com/fnosvpn/fnosvpn/internal/policy"
)

// ErrRouteVerifyFailed 是「路由自检不通过」的哨兵（API 层映射成 ROUTE_VERIFY_FAILED）。
//
// 为什么自检失败要单独成型：规则集装上了但内核的路由决策不符合预期，意味着数据面
// 此刻可能正把流量送进错误的隧道（或黑洞）。这不是「装载失败」，但同样必须回滚，
// 而且错误码要让用户看懂「不是语法问题，是路由没生效」。
var ErrRouteVerifyFailed = errors.New("netctl: route verification failed")

// Check 是一次自检结果。
//
// Observed=false 表示「没有拿到真实观测」（DryRun 未注入输出）—— 它**不同于失败**，
// 但也**不算通过**：上层必须把 unobserved 原样透出（与 probe 的语义一致），
// 否则「自检」会变成一块永远绿的招牌。
type Check struct {
	Probe    netip.Addr
	Mark     uint32
	Iface    string
	Table    int
	Observed bool
	OK       bool
	Raw      string
}

// VerifyRoute 断言「带该 mark 的探测流量走预期接口」。
//
// 这是 spec §6.3 第 5 步的最终一致性校验：规则集是否真的生效，只有内核的路由决策说了算。
// 用 `ip route get` 而不是看 nft 计数，是因为前者直接回答「这个包会从哪出去」。
//
// 失败三种，全部 ErrRouteVerifyFailed：
//   - 查路由本身失败（rc != 0）；
//   - 输出解析出的出口 ≠ 期望接口（含 mark 规则没生效、掩码写错、表被覆盖）；
//   - 输出拿到了但解析不出 dev（Observed=false 之外的畸形输出）。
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
	chk := Check{Probe: probe, Mark: mark, Raw: strings.TrimSpace(res.Stdout)}
	if res.ExitCode != 0 {
		return chk, fmt.Errorf("%w: %v exit %d: stderr: %s",
			ErrRouteVerifyFailed, argv, res.ExitCode, stderrOrNone(res.Stderr))
	}
	if chk.Raw == "" {
		return chk, nil // DryRun 未注入：Observed=false（不算通过，也不算失败）
	}
	chk.Iface, chk.Table, chk.Observed = parseRouteGet(chk.Raw)
	chk.OK = chk.Observed && chk.Iface == wantIface
	if !chk.OK {
		return chk, fmt.Errorf("%w: probe %s mark %s went via %q (want %q); raw: %s",
			ErrRouteVerifyFailed, probe, policy.MarkString(mark), chk.Iface, wantIface, rawSummary(chk.Raw))
	}
	return chk, nil
}

// VerifyManagement 断言管理面**不进任何隧道**（防「开了 VPN 把自己锁在门外」）。
//
// 选型说明（spec §16.3 的兜底保护，二选一，这里选前者）：
//
//	用 `ip route get <mgmt>`（不带 mark）而不是遍历 `ip rule`：
//	1. 它直接回答用户关心的问题——「管理流量会从哪个设备出去」，而 ip rule 只能间接
//	   推断（还要自己重演内核的 priority 求值顺序与掩码匹配，容易写错）；
//	2. 不带 mark 正是模拟「管理面自己的流量」：管理进程不打标，所以它命中的是
//	   main 表/守卫规则。若这个查询返回 fnv-* 设备，说明有东西把它引流进了隧道
//	   （守卫规则缺失、或有人装了更宽的选择器），必须判失败。
//
// 判据是「dev 以 fnv- 开头」而不是「dev 等于某条隧道」：接口名空间是我们自己的
// （fnv-<proto><idx>），任何 fnv-* 出口对管理面都是错的（包括未来 IPSec 的 fnv-ip*）。
func VerifyManagement(ctx context.Context, ex exec.Executor, mgmt netip.Addr) (Check, error) {
	if !mgmt.IsValid() || !mgmt.Is4() {
		return Check{}, fmt.Errorf("verify: management address must be IPv4, got %q", mgmt)
	}
	argv := []string{ipBin, "-4", "route", "get", mgmt.String()}
	res, err := ex.Run(ctx, exec.Command{Argv: argv, Timeout: ipTimeout})
	if err != nil {
		return Check{}, fmt.Errorf("verify: run %v: %w", argv, err)
	}
	chk := Check{Probe: mgmt, Raw: strings.TrimSpace(res.Stdout)}
	if res.ExitCode != 0 {
		return chk, fmt.Errorf("%w: management route lookup failed: %v exit %d: stderr: %s",
			ErrRouteVerifyFailed, argv, res.ExitCode, stderrOrNone(res.Stderr))
	}
	if chk.Raw == "" {
		return chk, nil // 未观测
	}
	chk.Iface, chk.Table, chk.Observed = parseRouteGet(chk.Raw)
	if chk.Observed && strings.HasPrefix(chk.Iface, "fnv-") {
		return chk, fmt.Errorf("%w: management %s would leave via tunnel %q; raw: %s",
			ErrRouteVerifyFailed, mgmt, chk.Iface, rawSummary(chk.Raw))
	}
	chk.OK = chk.Observed
	return chk, nil
}

// parseRouteGet 从一行 `ip route get` 输出里取 dev 与 table。
//
// 形态：`1.1.1.1 dev fnv-wg1 table 1001 src 10.181.0.2 mark 0x5601 uid 0`
// 也可能带 `via 10.0.0.1`，或者完全不带 table（= main，254）。
//
// 解析不出来（没有 dev）时返回 ok=false：没有出口设备的路由对「走哪个接口」这个问题
// 没有答案（例如 `local 10.0.0.1 dev lo` 之外的畸形输出），不能当成通过。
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
