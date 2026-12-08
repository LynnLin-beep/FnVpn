package probe

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

// WireGuard 通过 Executor 观测某个接口的现状。
//
// 它不 import internal/wireguard：探针只需要接口名，不需要任何配置渲染/驱动知识，
// 保持这条依赖方向能让 probe 在 driver 之外单独测试与复用。
type WireGuard struct {
	ex exec.Executor
}

func NewWireGuard(ex exec.Executor) *WireGuard { return &WireGuard{ex: ex} }

// probeTimeout 是一次 `wg show` 的上限。读内核状态是本地操作，10s 已经非常宽松；
// 超时就当错误上报，而不是静默返回「不存在」。
const probeTimeout = 10 * time.Second

// stderrLimit 是错误信息里 stderr 摘要的长度上限（避免把整份日志搬进 API 响应/审计）。
const stderrLimit = 200

// Collect 采集接口现状。
//
// 语义（与硬约束 3 对齐，三种结果严格区分）：
//   - Run 返回 error（白名单拒绝、超时、ctx 取消）→ 原样返回 error，绝不降级成「不存在」；
//   - ExitCode != 0（wg 未安装 / 无权限 / 内核模块不可读 / 接口不可读）→ 我们**没有**
//     可信观测，返回 `Status{Unobserved:true, Present:false, Simulated:false}` **且**附带
//     error（含 stderr 摘要，不含任何 stdout：stdout 里可能有私钥）。这里绝不能报
//     「观测到不存在」——那正是「把未观测伪装成不存在」；
//   - 正常退出（ExitCode == 0）→ 解析 dump。DryRun 且 Stdout 为空时置
//     `Unobserved=true / Present=false / Simulated=true`：DryRun.Run 在未注入输出时正是
//     「空输出 + ExitCode 0」，与「接口真的不存在」在数据上不可区分，故统一按未观测处理
//     （宁可显示「未观测/模拟」，也不谎称「不存在」）。
func (w *WireGuard) Collect(ctx context.Context, iface string) (Status, error) {
	res, err := w.ex.Run(ctx, exec.Command{
		Argv:    []string{"/usr/bin/wg", "show", iface, "dump"},
		Timeout: probeTimeout,
	})
	if err != nil {
		return Status{}, err
	}

	if res.ExitCode != 0 {
		return Status{
			Iface:       iface,
			CollectedAt: time.Now().UTC(),
			Simulated:   false,
			Present:     false,
			Unobserved:  true,
		}, fmt.Errorf("probe: wg show %s dump failed (exit %d): %s", iface, res.ExitCode, stderrSummary(res.Stderr))
	}

	st, err := ParseWGDump(res.Stdout, iface)
	if err != nil {
		return Status{}, err
	}
	st.Simulated = w.ex.Mode() == exec.ModeDryRun

	// 只认「DryRun + 空输出」。ExitCode 已在上面被单独处理，所以走到这里恒为 0。
	if st.Simulated && strings.TrimSpace(res.Stdout) == "" {
		st.Unobserved = true
		st.Present = false
		st.Peers = nil
	}
	return st, nil
}

// stderrSummary 把 stderr 压成一行短摘要，用于错误信息。
//
// 只取 stderr：stdout 可能含私钥（`wg show … dump` 的 interface 行），绝不能进错误链。
func stderrSummary(s string) string {
	s = strings.Join(strings.Fields(s), " ") // 去掉换行/连续空白
	if s == "" {
		return "no stderr"
	}
	if r := []rune(s); len(r) > stderrLimit {
		return string(r[:stderrLimit]) + "…"
	}
	return s
}
