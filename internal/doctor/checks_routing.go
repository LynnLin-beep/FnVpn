package doctor

// 策略路由（P2）的检查项。
//
// 与 checks.go 的分工：那种检查回答"这台机器能不能跑 WireGuard"，这里回答
// "策略路由在**这台机器**上能不能真的生效"。两者共享同一条纪律：
// **DryRun 下必须是 skip（未探测），不许把"没跑命令"报成 ok**。
//
// 为什么路由类在 DryRun 下**一律** skip（连读 /proc 的也 skip）：DryRun 描述的不是
// 本机（exec 的影子根、规则集临时文件都在别处），在这里读到 0.0.0.0/0 的 ip_forward=1
// 只说明"跑测试的那台机器开着转发"，对目标机器毫无意义 —— 那是假绿。

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/netctl"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// routingSkip 是路由类检查在 DryRun 下的统一出口。
//
// what 是"本该探测什么"（例如 "nft list table inet fnosvpn"）：写进 Detail 才让
// 用户知道 live 模式会去查哪一条，而不是只看到一句"未探测"。
func routingSkip(c Check, what string) Check {
	c.Status = StatusSkip
	c.Detail = "dry-run：未实际探测（" + what + "）"
	c.Hint = "以 live 模式启动后复查"
	return c
}

// checkRoutingOwnTable 检查我们自己的 nft 表是否存在、有多少条带 counter 的规则。
//
// 只看 `table inet fnosvpn`：它不存在是**正常**的（还没应用过任何策略），
// 所以是 warn 而不是 fail —— 把它报成 fail 会让新装机器第一次打开 Doctor 就一片红。
func checkRoutingOwnTable(ctx context.Context, ex exec.Executor, _ Env) Check {
	c := Check{ID: "routing-own-table", Title: "自有 nft 表（inet fnosvpn）"}
	if ex.Mode() == exec.ModeDryRun {
		return routingSkip(c, "nft list table inet fnosvpn")
	}
	res, err := ex.Run(ctx, exec.Command{
		Argv: []string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"}})
	if err != nil {
		c.Status, c.Detail = StatusSkip, "无法执行 nft list"
		c.Hint = "检查 /usr/sbin/nft 是否存在、当前用户是否有读取 nftables 的权限"
		return c
	}
	if res.ExitCode != 0 {
		if absentStderrText(res.Stderr) {
			c.Status = StatusWarn
			c.Detail = "尚无规则集（尚未应用任何策略）"
			c.Hint = "配置策略后 POST /api/v1/routing/apply 装载；此前流量全部走系统默认路由"
			return c
		}
		c.Status, c.Detail = StatusWarn, "读取自有表失败："+firstLine(res.Stderr)
		c.Hint = "权限不足时 apply 会 fail-closed（STATE_UNOBSERVED），请先修好 nft 可用性"
		return c
	}
	// counter 规则条数：渲染层给每条打标规则都挂了 counter（归因位），
	// 数是它就能回答"规则集到底装上没有、装了几条"。
	n := strings.Count(res.Stdout, "counter ")
	c.Status, c.Detail = StatusOK, "规则集已装载（"+strconv.Itoa(n)+" 条带 counter 的规则）"
	return c
}

// checkRoutingRules 解析 `ip -4 rule show`，报告我方规则条数与"窗口内可疑条目"。
//
// 判据（与 policy/render_ip.go 同一套常量）：
//   - 优先级落在 10001..10254（隧道规则）或 9900..9915（守卫规则）= 我方窗口；
//   - 窗口内**没有 fwmark** 或 fwmark 不在 0x5600/0xff00 空间 = 被外部占用或被改写
//     （典型症状：`from all lookup 100` 挂在 prio 10005 上，把某张表整段劫走）。
//
// 编号"已释放但规则还在"这一维在 Doctor 里看不到（需要 store），所以这里只报
// **窗口占用**这一类 —— 不猜，也不假装检查过。
func checkRoutingRules(ctx context.Context, ex exec.Executor, _ Env) Check {
	c := Check{ID: "routing-rules", Title: "ip rule 区间（10001+ / 守卫 9900+）"}
	if ex.Mode() == exec.ModeDryRun {
		return routingSkip(c, "ip -4 rule show")
	}
	res, err := ex.Run(ctx, exec.Command{Argv: []string{"/usr/sbin/ip", "-4", "rule", "show"}})
	if err != nil {
		c.Status, c.Detail = StatusSkip, "无法执行 ip rule show"
		c.Hint = "检查 /usr/sbin/ip 是否存在、是否有 NET_ADMIN 权限"
		return c
	}
	if res.ExitCode != 0 {
		c.Status, c.Detail = StatusWarn, "读取 ip rule 失败："+firstLine(res.Stderr)
		c.Hint = "apply 会 fail-closed（STATE_UNOBSERVED），请先修好 ip 命令可用性"
		return c
	}
	rules := policy.ParseIPRules(res.Stdout)
	ours := 0
	var suspects []string
	for _, r := range rules {
		if !policy.IsOurPrio(r.Prio) {
			continue
		}
		// F6：判"是不是我方形态"必须用 policy.IsOurRule（与差量删除/回滚重放同一判据）。
		// 旧实现只认 fwmark，于是运行期的**守卫规则**（`to <mgmt> lookup main` 落在 9900+）
		// 被当成"外部占用" —— 每次 apply 之后 Doctor 永久黄灯，用户会学会忽略整个页面。
		if policy.IsOurRule(r) {
			ours++
			continue
		}
		suspects = append(suspects, describeForeignRule(r))
	}
	if len(suspects) > 0 {
		c.Status = StatusWarn
		c.Detail = "我方窗口内有 " + strconv.Itoa(len(suspects)) + " 条可疑规则：" + strings.Join(suspects, "、")
		c.Hint = "这些优先级会被 apply 的差量替换；若是别的程序在用，请改它或改本项目的 idx 区间"
		return c
	}
	if ours == 0 {
		c.Status = StatusWarn
		c.Detail = "尚无我方规则（尚未应用任何策略）"
		c.Hint = "apply 之后应出现 10001+ 的隧道规则与 9900+ 的守卫规则"
		return c
	}
	c.Status, c.Detail = StatusOK, "我方规则 "+strconv.Itoa(ours)+" 条（10001+ / 9900+）"
	return c
}

// checkRoutingForward 只看"站点到站点的前置条件"。
//
// 与既有 ip-forward 互补：那一条面向"用户要知道有没有开转发"，这一条只在路由的语境下
// 说"没有转发 = 站点间不通（但按策略分流仍然可用）"，避免把一条前置条件的缺失
// 讲成"整个功能坏了"。
func checkRoutingForward(ctx context.Context, ex exec.Executor, _ Env) Check {
	c := Check{ID: "routing-forward", Title: "IPv4 转发（站点到站点前置条件）"}
	if ex.Mode() == exec.ModeDryRun {
		return routingSkip(c, "/proc/sys/net/ipv4/ip_forward")
	}
	raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		c.Status, c.Detail = StatusSkip, "无法读取 /proc/sys/net/ipv4/ip_forward"
		return c
	}
	if strings.TrimSpace(string(raw)) == "1" {
		c.Status, c.Detail = StatusOK, "已开启（站点间与转发流量的前提满足）"
		return c
	}
	c.Status = StatusWarn
	c.Detail = "未开启：站点到站点 / 转发流量不会被内核转发"
	c.Hint = "服务端在 apply 时会按需开启并记录，卸载时还原；按策略分流的本机流量不受影响"
	return c
}

// checkRoutingNftCheck 用 `nft -c -f` 预检**最近一份规则集文本**（只读：-c 不提交）。
//
// 为什么要检查它：语法/语义错误在真实 apply 时会让整次变更失败并回滚。Doctor 提前
// 用同一份文本跑一次 `-c`，就能把"nft 版本不认某个表达式"这类环境问题在**变更之前**
// 暴露出来。没有规则集文本时不是故障（还没应用过），skip 并说明。
func checkRoutingNftCheck(ctx context.Context, ex exec.Executor, env Env) Check {
	c := Check{ID: "routing-nft-check", Title: "nft 可装载（nft -c -f 预检）"}
	if ex.Mode() == exec.ModeDryRun {
		return routingSkip(c, "nft -c -f <data_dir>/run/ruleset.nft")
	}
	runDir := filepath.Join(env.DataDir, "run")
	path := netctl.RulesetPath(runDir)
	if _, err := os.Stat(path); err != nil {
		c.Status, c.Detail = StatusSkip, "还没有规则集文本（"+path+"）"
		c.Hint = "先 apply 一次（会在 <data_dir>/run/ruleset.nft 留下文本），之后这里可预检"
		return c
	}
	res, err := ex.Run(ctx, exec.Command{Argv: []string{"/usr/sbin/nft", "-c", "-f", path}})
	if err != nil {
		c.Status, c.Detail = StatusSkip, "无法执行 nft -c -f"
		c.Hint = "检查 /usr/sbin/nft 是否存在与权限"
		return c
	}
	if res.ExitCode != 0 {
		c.Status = StatusWarn
		c.Detail = "预检不通过：" + firstLine(res.Stderr)
		c.Hint = "当前 nft 版本可能不认识规则集里的某条表达式；apply 会在预检阶段拒绝并回滚"
		return c
	}
	c.Status, c.Detail = StatusOK, "预检通过（"+path+"）"
	return c
}

// checkRoutingCgroup 报告 cgroup v2 是否可用（按进程分流的前提）。
//
// nft 的 `socket cgroupv2` 只在 cgroup v2 上成立：没有它，"按服务/进程分流"的策略
// 会被编译成一条永远不匹配的规则 —— 流量静默走默认路由，而 UI 显示"已配置"。
func checkRoutingCgroup(ctx context.Context, ex exec.Executor, _ Env) Check {
	c := Check{ID: "routing-cgroup", Title: "cgroup v2（按进程分流前提）"}
	if ex.Mode() == exec.ModeDryRun {
		return routingSkip(c, "/sys/fs/cgroup/cgroup.controllers")
	}
	ok, detail := cgroupV2Available()
	c.Detail = detail
	if ok {
		c.Status = StatusOK
		return c
	}
	c.Status = StatusWarn
	c.Hint = "无法按进程/服务分流；按源/目标/端口分流的策略不受影响"
	return c
}

// checkRoutingLanCIDRs 检查"本机 LAN 网段是否已配置"（守卫**源维度**的前提）。
//
// 没配置时守卫不参与源维度判定，而按源分类的策略会带 POLICY_SRC_GUARD_UNAVAILABLE
// 告警 —— 那种告警在 UI 上很容易被忽略，所以这里再明确提示一次：**没配置不等于安全**。
func checkRoutingLanCIDRs(ctx context.Context, ex exec.Executor, env Env) Check {
	c := Check{ID: "routing-lan-cidrs", Title: "本机 LAN 网段（守卫源维度前提）"}
	if ex.Mode() == exec.ModeDryRun {
		return routingSkip(c, "settings: "+store.SettingLocalCIDRs)
	}
	if len(env.LocalCIDRs) == 0 {
		c.Status = StatusWarn
		c.Detail = "未配置（settings 里没有 " + store.SettingLocalCIDRs + "）"
		c.Hint = "配置 settings." + store.SettingLocalCIDRs + "（本机 LAN 网段，如 192.168.1.0/24）；" +
			"没有它，按源分类的策略无法判定是否会命中管理面"
		return c
	}
	parts := make([]string, 0, len(env.LocalCIDRs))
	for _, p := range env.LocalCIDRs {
		parts = append(parts, p.String())
	}
	c.Status, c.Detail = StatusOK, "已配置："+strings.Join(parts, "、")
	return c
}

// ---------- 小工具 ----------

// describeForeignRule 说明"落在我方窗口里、但不是我方形态"的那条规则长什么样。
//
// 两种实际形态：
//   - 有 fwmark 但不在 0x5600/0xff00 → 别的程序也在用 fwmark 规则，掩码/数值撞上了；
//   - 没有 fwmark（而是 from/to 条件）→ 手工规则或别的工具占了我们的优先级。
func describeForeignRule(r policy.ExistingRule) string {
	if r.HasMark {
		return strconv.Itoa(r.Prio) + "（fwmark " + policy.MarkString(r.Mark) + " 不在我方空间）"
	}
	return strconv.Itoa(r.Prio) + "（无 fwmark，位于我方优先级窗口）"
}

// absentStderrText 报告 stderr 是否在说"这张表不存在"（与 netctl 的判据同义）。
func absentStderrText(stderr string) bool {
	low := strings.ToLower(stderr)
	return strings.Contains(low, "no such") || strings.Contains(low, "does not exist")
}

// firstLine 取输出的第一行（Doctor 的 Detail 是单行展示位）。
func firstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) != "" {
			return strings.TrimSpace(line)
		}
	}
	return "（无输出）"
}
