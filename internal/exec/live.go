package exec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// Live 是真正产生副作用的实现：写真实文件、跑真实命令。
type Live struct{}

func NewLive() *Live { return &Live{} }

// 编译期确认 Live 满足 Executor。
var _ Executor = (*Live)(nil)

// cmdWaitDelay 是 WaitDelay 的取值：子进程退出后最多再等这么久就把
// 继承的 stdout/stderr 管道关掉。openvpn / dnsmasq 这类会 fork 的程序
// 常把管道留给孙进程，没有这个上限时 Run 会在超时后永久阻塞。
const cmdWaitDelay = 5 * time.Second

func (l *Live) Mode() Mode { return ModeLive }

// WriteFile 原子且持久地写入 path。
//
// 顺序：临时文件 → 写 → Sync（数据落盘）→ Chmod → rename → 父目录 Sync。
//   - 临时文件 + rename 保证读方看不到半截文件；
//   - 临时文件 Sync 保证掉电后不会是 0 字节（master.key 变空 = 密钥丢失）；
//   - 父目录 Sync 保证 rename 这条目录项本身落盘，否则重启后文件可能"没出现过"。
//
// 写入前显式拒绝符号链接目标（见 ensureNoSymlinkTarget）。
func (l *Live) WriteFile(ctx context.Context, path string, data []byte, mode fs.FileMode) (Change, error) {
	if err := ctx.Err(); err != nil {
		return Change{}, err
	}
	if !filepath.IsAbs(path) {
		// 相对路径会随进程 cwd 漂移，"唯一副作用通道"不能有这种不确定落点。
		return Change{}, fmt.Errorf("%w: relative path %q", ErrUnsafePath, path)
	}
	if err := ensureNoSymlinkTarget(path); err != nil {
		return Change{}, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Change{}, err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return Change{}, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return Change{}, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return Change{}, err
	}
	if err := tmp.Close(); err != nil {
		return Change{}, err
	}
	// mode.Perm()：只取权限位。否则 fs.ModeSetuid|0o755 会静默产出 setuid-root 文件。
	if err := os.Chmod(tmpName, mode.Perm()); err != nil {
		return Change{}, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return Change{}, err
	}
	if err := syncDir(dir); err != nil {
		return Change{}, err
	}
	return Change{Op: "write", Path: path, Bytes: len(data), SHA256: hash(data)}, nil
}

// RemovePath 删除路径；目标不存在视为成功（幂等，便于状态机反复收敛）。
func (l *Live) RemovePath(ctx context.Context, path string, recursive bool) (Change, error) {
	if err := ctx.Err(); err != nil {
		return Change{}, err
	}
	if !filepath.IsAbs(path) {
		return Change{}, fmt.Errorf("%w: relative path %q", ErrUnsafePath, path)
	}
	var err error
	if recursive {
		err = os.RemoveAll(path)
	} else {
		err = os.Remove(path)
	}
	if err != nil && !os.IsNotExist(err) {
		return Change{}, err
	}
	return Change{Op: "remove", Path: path}, nil
}

// Run 执行白名单内的命令。
//
// 语义（上层 control 层依赖这条契约，务必保持）：
//   - 命令启动成功且以非零退出码结束 → 返回 Result{ExitCode:n}, err == nil。
//     "命令失败"是业务信息，不是 Go error；control 层据此判定并决定回滚。
//   - 只有**启动失败**（二进制不存在/无权限）、**超时**或 ctx 取消才返回 err。
//
// 这样上层可以把"进程跑了但返回 1"（例如 `ip link del` 目标不存在）
// 与"进程根本没跑起来"（例如 wg 未安装）区分开。
//
// 环境：**不继承** fnosvpn 自身环境，见 buildEnv。参数：不经过 shell。
func (l *Live) Run(ctx context.Context, cmd Command) (Result, error) {
	if err := checkAllowed(cmd.Argv); err != nil {
		return Result{}, err
	}
	ec, cctx, cancel := newCmd(ctx, cmd)
	defer cancel()
	var out, errb bytes.Buffer
	ec.Stdout, ec.Stderr = &out, &errb
	err := ec.Run()
	res := Result{Stdout: out.String(), Stderr: errb.String()}
	if err != nil {
		// 超时/取消优先判定：被杀掉的进程也会给出 ExitError，不能当成普通非零退出。
		if cerr := cctx.Err(); cerr != nil {
			return res, fmt.Errorf("command %q did not finish within %s: %w", cmd.Argv[0], cmd.timeout(), cerr)
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			res.ExitCode = ee.ExitCode()
			// N5：被 Command.AcceptExitCodes/AcceptStderr 显式接受的退出码归一成成功
			// （真实退出码留在 RawExitCode，审计不丢）。
			return tolerate(cmd, res), nil
		}
		return res, err
	}
	return res, nil
}

// newCmd 是 Live.Run 的可测接缝：把"最终 cmd 配置"集中在一处，
// 便于单测断言 WaitDelay / Setpgid / 环境，而不必真的启动进程。
//
// 取消策略：命令进入独立进程组（Setpgid），取消时 kill(-pid) 杀掉整组。
// 否则 wg-quick 派生出的 wg、ipsec 派生出的 pluto 会变成孤儿进程继续改路由。
func newCmd(ctx context.Context, cmd Command) (*exec.Cmd, context.Context, context.CancelFunc) {
	if cmd.Timeout <= 0 {
		cmd.Timeout = 30 * time.Second
	}
	c, cancel := context.WithTimeout(ctx, cmd.Timeout)
	ec := exec.CommandContext(c, cmd.Argv[0], cmd.Argv[1:]...)
	ec.Env = buildEnv(baseEnv, cmd.Env)
	if len(cmd.Stdin) > 0 {
		ec.Stdin = bytes.NewReader(cmd.Stdin)
	}
	ec.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	ec.WaitDelay = cmdWaitDelay
	ec.Cancel = func() error {
		// Cancel 可能在 Start 之前被调用（此时 Process 为 nil），必须判空。
		p := ec.Process
		if p == nil {
			return os.ErrProcessDone
		}
		if err := syscall.Kill(-p.Pid, syscall.SIGKILL); err != nil {
			if !errors.Is(err, syscall.ESRCH) {
				return err
			}
			// 进程组已不存在（子进程自己 setsid 或已退出）：退回只杀直接子进程。
			if kerr := p.Kill(); kerr != nil && !errors.Is(kerr, os.ErrProcessDone) {
				return kerr
			}
		}
		return nil
	}
	return ec, c, cancel
}

func (cmd Command) timeout() time.Duration {
	if cmd.Timeout <= 0 {
		return 30 * time.Second
	}
	return cmd.Timeout
}

// syncDir 把目录项（rename 结果）刷到磁盘。
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
