// Package exec 是项目里唯一允许产生副作用的通道。
//
// 所有写文件、删路径、执行外部命令都必须经过 Executor，这样：
//   - 生产环境（Live）的副作用集中在一处，可审计、可加保护；
//   - 本机开发/测试（DryRun）能把同一套逻辑端到端跑通，不需要 NET_ADMIN。
package exec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"strings"
	"time"
)

type Mode string

const (
	ModeLive   Mode = "live"
	ModeDryRun Mode = "dry-run"
)

// Command 描述一条要执行的外部命令。
//
// Argv 必须是 argv 数组（Argv[0] 为绝对路径且在 allowlist 内），绝不接受 shell 字符串：
// 本项目不经过 sh，因此不存在引号/转义/管道被解释的可能。
type Command struct {
	Argv    []string
	Env     []string
	Timeout time.Duration
	Stdin   []byte
	// AcceptExitCodes 列出**可以接受**的非零退出码（N5：只有"删本来就不存在的东西"
	// 这类幂等操作该用它）。空 = 任何非零退出都算失败。
	//
	// 为什么需要它：control.Applier 把任何非零退出码当整次 apply 失败，而
	// `ip route del <已消失的路由>` 会返回 2（RTNETLINK: No such process）——
	// NAS 重启后 wg-quick 重建接口，内核已回收 dev 绑定的路由，旧撤销命令必然失败，
	// 于是 apply 永久失败（livelock）。有了这个通道，"删不存在"才是幂等的。
	AcceptExitCodes []int
	// AcceptStderr 非空时，AcceptExitCodes 里的退出码还**必须**伴随 stderr 命中
	// 其中之一才被接受（大小写不敏感）。
	//
	// 存在的理由（安全）：iproute2 把 netlink 错误统一映射成退出码 2，
	// ESRCH（本来就没有）与 EPERM（没权限）**同码**。只按退出码放过会把"没删掉"
	// 当成"删过了"——残留路由继续把流量引进一条死隧道，而且我们以为已经清理干净。
	AcceptStderr []string
}

// Result 是一次命令执行的结果。
//
// ExitCode 非零**不是** error：见 Live.Run 的语义说明。
type Result struct {
	Stdout   string
	Stderr   string
	ExitCode int
	// Tolerated=true 表示这次非零退出被 Command.AcceptExitCodes/AcceptStderr 接受：
	// 此时 ExitCode 已被归一成 0（调用方按成功处理），真实退出码保留在 RawExitCode。
	//
	// 为什么归一而不是留原值：命令执行方（control.Applier）只认 ExitCode，
	// 归一才能让"幂等删除"真的幂等；而审计/排障要看真话，因此 RawExitCode 必须保留。
	Tolerated   bool
	RawExitCode int
}

// Change 描述一次已发生的副作用，用于审计日志与回滚判断。
type Change struct {
	Op     string // write | remove
	Path   string
	Bytes  int
	SHA256 string
}

// Executor 是 Live 与 DryRun 的公共接口。上层（store/auth/control/协议驱动）
// 只依赖它，从而天然支持 dry-run。
type Executor interface {
	Mode() Mode
	WriteFile(ctx context.Context, path string, data []byte, mode fs.FileMode) (Change, error)
	RemovePath(ctx context.Context, path string, recursive bool) (Change, error)
	Run(ctx context.Context, cmd Command) (Result, error)
}

var (
	// ErrNotAllowed 表示命令未通过白名单/参数校验，命令**从未**被启动。
	ErrNotAllowed = errors.New("command not allowed")
	// ErrUnsafePath 表示路径未通过安全校验（相对路径、符号链接目标等），**未**发生任何写入。
	ErrUnsafePath = errors.New("unsafe path")
)

func hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ensureNoSymlinkTarget 拒绝把内容写进一个"本身是符号链接"的路径。
//
// 理由：/etc/fnosvpn/master.key 这类文件承载密钥。若攻击者（或一次误操作）
// 把它替换成指向 /etc/shadow 的软链，跟随写入等于把密钥内容写进别人的文件。
// 这里选择 fail-closed（报错），而不是静默把软链替换成普通文件——后者会掩盖篡改。
//
// 范围：只校验路径的最后一段。父目录按 POSIX 语义跟随软链接，因为 NAS 上
// data_dir / exec_root 常被软链到数据盘，拒绝父目录软链会让合法部署不可用。
func ensureNoSymlinkTarget(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // 目标不存在：没有可跟随的软链
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return ErrUnsafePath
	}
	return nil
}

// acceptedExit 报告这次非零退出是否被 Command 显式接受（N5 的容错判据）。
//
// 两道闸：退出码必须列在 AcceptExitCodes；若给了 AcceptStderr，还必须命中其中之一。
// 权限类 stderr（Operation not permitted / Permission denied）永远不命中
// AcceptStderr 的常见取值，因此不会与 ESRCH 一起被放过。
func acceptedExit(cmd Command, res Result) bool {
	if res.ExitCode == 0 || len(cmd.AcceptExitCodes) == 0 {
		return false
	}
	codeOK := false
	for _, c := range cmd.AcceptExitCodes {
		if c == res.ExitCode {
			codeOK = true
			break
		}
	}
	if !codeOK {
		return false
	}
	if len(cmd.AcceptStderr) == 0 {
		return true
	}
	hay := strings.ToLower(res.Stderr)
	for _, m := range cmd.AcceptStderr {
		if m != "" && strings.Contains(hay, strings.ToLower(m)) {
			return true
		}
	}
	return false
}

// tolerate 把"被接受的非零退出"归一成成功（真实退出码进 RawExitCode）。
func tolerate(cmd Command, res Result) Result {
	if acceptedExit(cmd, res) {
		res.RawExitCode, res.ExitCode, res.Tolerated = res.ExitCode, 0, true
	}
	return res
}
