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
}

// Result 是一次命令执行的结果。
//
// ExitCode 非零**不是** error：见 Live.Run 的语义说明。
type Result struct {
	Stdout   string
	Stderr   string
	ExitCode int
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
