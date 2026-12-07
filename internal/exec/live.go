package exec

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Live 是真正产生副作用的实现：写真实文件、跑真实命令。
type Live struct{}

func NewLive() *Live { return &Live{} }

// 编译期确认 Live 满足 Executor。
var _ Executor = (*Live)(nil)

func (l *Live) Mode() Mode { return ModeLive }

// WriteFile 原子写入 path：先写同目录临时文件，chmod 后再 rename 覆盖。
//
// 因此读方永远看不到"写了一半"的文件；rename 也不跟随符号链接，
// 但我们在写入前就显式拒绝符号链接目标（见 ensureNoSymlinkTarget）。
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
	if err := tmp.Close(); err != nil {
		return Change{}, err
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return Change{}, err
	}
	if err := os.Rename(tmpName, path); err != nil {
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
func (l *Live) Run(ctx context.Context, cmd Command) (Result, error) {
	if err := checkAllowed(cmd.Argv); err != nil {
		return Result{}, err
	}
	if cmd.Timeout <= 0 {
		cmd.Timeout = 30 * time.Second
	}
	c, cancel := context.WithTimeout(ctx, cmd.Timeout)
	defer cancel()
	ec := exec.CommandContext(c, cmd.Argv[0], cmd.Argv[1:]...)
	ec.Env = append(os.Environ(), cmd.Env...)
	if len(cmd.Stdin) > 0 {
		ec.Stdin = bytes.NewReader(cmd.Stdin)
	}
	var out, errb bytes.Buffer
	ec.Stdout, ec.Stderr = &out, &errb
	err := ec.Run()
	res := Result{Stdout: out.String(), Stderr: errb.String()}
	if err != nil {
		// 超时/取消优先判定：被杀掉的进程也会给出 ExitError，不能当成普通非零退出。
		if cerr := c.Err(); cerr != nil {
			return res, fmt.Errorf("command %q did not finish within %s: %w", cmd.Argv[0], cmd.Timeout, cerr)
		}
		if ee, ok := err.(*exec.ExitError); ok {
			res.ExitCode = ee.ExitCode()
			return res, nil
		}
		return res, err
	}
	return res, nil
}
