// Package driver 定义协议驱动：把一份 profile 规格渲染成"要写哪些文件、要跑哪些命令"。
//
// 边界（P1 起就是硬约束）：
//   - Plan 是**纯函数**：不读环境、不读时钟、不写盘、不跑命令。同样的输入必然给出
//     同样的 Artifacts，control 层据此计算 plan hash 并做幂等/回滚判断。
//   - 驱动只描述副作用，**不执行**：写文件与跑命令统一由 exec.Executor 落地。
//   - 驱动不接触私钥以外的持久化：密钥只出现在 File.Data 里（0600），不进日志。
package driver

import (
	"io/fs"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

// File 是一份要落盘的文件。Mode 由驱动给出（配置含私钥，一律 0600）。
type File struct {
	Path string
	Data []byte
	Mode fs.FileMode
}

// Artifacts 是一次 Plan 的完整产物：文件 + 命令 + 告警。
//
// Hash 由 control 层在 BuildPlan 时统一计算并回填，驱动不填（驱动拿不到
// 跨驱动的统一哈希口径，也不该决定幂等键）。
type Artifacts struct {
	Files    []File
	Commands []exec.Command
	Warnings []domain.Issue
	// Hash 由 control 层在 Plan 时统一计算，驱动不填。
	Hash string
}

// Driver 是协议实现的注册单元。
type Driver interface {
	Protocol() domain.Protocol
	// Plan 必须是纯函数：不执行、不写盘、不读环境。
	Plan(p domain.Profile, peers []domain.Peer) (Artifacts, error)
}

// Stopper 是可选能力：需要"停止"语义的协议实现它。
//
// 为什么不是 Driver 的必需方法：WireGuard 的 down 是 `ip link del`（由包内纯函数给出），
// 而 OpenVPN/IPsec 是长驻守护进程，停止=按 pidfile 杀进程。把两者塞进同一个签名会让
// WireGuard 驱动被迫知道 pidfile 这类它根本用不到的概念。
type Stopper interface {
	DownCommands(p domain.Profile) []exec.Command
}
