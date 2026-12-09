package probe

import (
	"context"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

// DaemonStatus 是长驻型协议（OpenVPN / IKEv2）的运行状态。
//
// 与 WireGuard 的差异：WG 的状态在**内核**里（能直接读 handshake/传输字节），
// 而 OpenVPN/IKEv2 是用户态守护进程 —— 状态来自 pidfile 与它们自己的状态文件。
// 这里刻意不假装能给出"字节数/handshake"：拿不到就明说 unknown，而不是显示 0。
type DaemonStatus struct {
	Protocol string `json:"protocol"`
	Running  bool   `json:"running"`
	PID      int    `json:"pid,omitempty"`
	Clients  int    `json:"clients,omitempty"`
	Observed bool   `json:"observed"`
	Note     string `json:"note,omitempty"`
}

// CollectOpenVPN 读 pidfile 与 openvpn 的 --status 文件。
//
// 不跑命令：两者都是磁盘上的事实，读文件比 exec 更轻也更安全
// （exec 需要 allowlist，而且 DryRun 下拿不到真实进程）。
func CollectOpenVPN(pidPath, statusPath string) DaemonStatus {
	st := DaemonStatus{Protocol: "openvpn"}
	raw, err := os.ReadFile(pidPath)
	if err != nil {
		st.Note = "pidfile 不存在（进程未启动或尚未 apply）"
		return st
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		st.Note = "pidfile 内容非法"
		return st
	}
	st.PID = pid
	// 进程存活判定用 signal 0 的等价物：向 /proc/<pid> 看一眼即可，不需要发信号。
	if _, err := os.Stat("/proc/" + strconv.Itoa(pid)); err != nil {
		st.Note = "pidfile 指向的进程已不存在"
		return st
	}
	st.Running, st.Observed = true, true
	if body, err := os.ReadFile(statusPath); err == nil {
		// OpenVPN 状态文件：首行表头，随后每个客户端一行；CLIENT_LIST 开头的行就是已连客户端。
		for _, line := range strings.Split(string(body), "\n") {
			if strings.HasPrefix(line, "CLIENT_LIST") {
				st.Clients++
			}
		}
		st.Note = "状态来自 openvpn --status 文件（客户端数按 CLIENT_LIST 计）"
	}
	return st
}

// CollectIKEv2 通过 swanctl 查询该连接的活动 SA 数量。
//
// 为什么要 exec：strongSwan 的运行态在 charon 里，只能经 vici（swanctl）读到。
// 失败时返回 observed=false + 原因，绝不把"查不到"写成"未运行"。
func CollectIKEv2(ctx context.Context, ex exec.Executor, connName string) DaemonStatus {
	st := DaemonStatus{Protocol: "ikev2"}
	// 模拟模式下命令根本不会执行（DryRun 返回空结果、退出码 0）。此时若照常解析，
	// 会得到 "observed=true + 未运行" —— 那是把"没看"说成"看了且没跑"，是谎报。
	if ex.Mode() == exec.ModeDryRun {
		st.Note = "模拟模式：未连接真实 charon，状态不可观测"
		return st
	}
	res, err := ex.Run(ctx, exec.Command{
		Argv:    []string{"/usr/sbin/swanctl", "--list-sas"},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		st.Note = "无法执行 swanctl: " + err.Error()
		return st
	}
	if res.ExitCode != 0 {
		st.Note = "swanctl 返回非零（charon 未运行或未安装）"
		return st
	}
	out := string(res.Stdout)
	st.Observed = true
	// 输出形如 `<conn>: #1, ESTABLISHED, ...`；按连接名统计已建立的 SA。
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, connName+":") {
			continue
		}
		if strings.Contains(trimmed, "ESTABLISHED") {
			st.Clients++
			st.Running = true
		}
	}
	if !st.Running {
		st.Note = "没有已建立的 IKE SA（客户端尚未连接）"
	}
	return st
}
