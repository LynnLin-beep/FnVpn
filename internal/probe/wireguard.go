package probe

import (
	"context"
	"strings"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/exec"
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

// Collect 采集接口现状。
//
// 语义（与硬约束 3 对齐）：
//   - Run 报错（白名单拒绝、超时、上下文取消）→ 原样返回 error，绝不降级成「不存在」；
//   - DryRun 且 Stdout 为空 → Unobserved=true、Present=false、Simulated=true。
//     DryRun.Run 在未注入输出时正是「空输出 + ExitCode 0」，若当成「接口不存在」，
//     UI 就会撒谎。注意 DryRun 下无法区分「未注入」与「接口真的不存在」，
//     所以统一按未观测处理（宁可显示「未观测/模拟」）。
//   - DryRun 注入了输出 → 按真实观测解析（Simulated=true，Unobserved=false）。
//   - Live 空输出 → Present=false：`wg show <iface> dump` 对不存在的接口会以非零退出码
//     结束并给空输出，那是「观测到不存在」，不是「未观测」。
func (w *WireGuard) Collect(ctx context.Context, iface string) (Status, error) {
	res, err := w.ex.Run(ctx, exec.Command{
		Argv:    []string{"/usr/bin/wg", "show", iface, "dump"},
		Timeout: probeTimeout,
	})
	if err != nil {
		return Status{}, err
	}

	st, err := ParseWGDump(res.Stdout, iface)
	if err != nil {
		return Status{}, err
	}
	st.Simulated = w.ex.Mode() == exec.ModeDryRun

	// 只认「DryRun + 空输出」。这里不看 ExitCode：DryRun 恒为 0，而 Live 的
	// 非零退出码已在上面被 Run 之外的语义覆盖（Live.Run 不把非零当 error，见 exec 包注释）。
	if st.Simulated && strings.TrimSpace(res.Stdout) == "" {
		st.Unobserved = true
		st.Present = false
		st.Peers = nil
	}
	return st, nil
}
