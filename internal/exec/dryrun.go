package exec

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Record 是 DryRun 下发生的一次"副作用"记录，供测试断言与端到端旅程校验。
type Record struct {
	Kind   string // write | remove | run
	Path   string
	Argv   []string
	Stdin  string
	Bytes  int
	SHA256 string
	// Env 是"最终传给子进程的环境"（已过 buildEnv 过滤）。
	// 记录它才能在不启动进程的前提下断言"环境没有被继承/没有被注入"。
	Env []string
}

// DryRun 把一切副作用重定向到 root 之下的影子目录，并记录到 recs。
//
// 它的存在是为了让本机（无 NET_ADMIN、无 root）能端到端验证全部业务逻辑：
// 文件真的会被写出来（便于断言内容），但落在 root 里；命令不会被真的执行。
type DryRun struct {
	root string
	mu   sync.Mutex
	recs []Record
	// runOutput 允许测试注入"伪命令输出"（如 wg dump），key 为 argv 拼接。
	runOutput map[string]Result
}

func NewDryRun(root string) *DryRun {
	return &DryRun{root: root, runOutput: map[string]Result{}}
}

// 编译期确认 DryRun 满足 Executor（接口漂移会在这里炸，而不是在调用方）。
var _ Executor = (*DryRun)(nil)

func (d *DryRun) Mode() Mode { return ModeDryRun }

// SetRunOutput 让测试模拟命令输出（DryRun 下探针靠它拿到确定结果）。
func (d *DryRun) SetRunOutput(argv []string, res Result) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.runOutput[strings.Join(argv, " ")] = res
}

func (d *DryRun) Records() []Record {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]Record, len(d.recs))
	copy(out, d.recs)
	return out
}

func (d *DryRun) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.recs = nil
}

// shadow 把"沙盒内绝对路径"映射到 root 之下，并保证结果不会逃出 root。
//
// 两条规则：
//  1. 路径本来就在 root 内 → 原样返回（调用方可以直接给影子路径）；
//  2. 否则按"沙盒内绝对路径"解释，映射成 root + 同一相对路径。
//
// 逃逸防护：相对路径先补前导分隔符再 Clean，于是 `../` 会被折叠掉
// （../../etc/passwd 与 /etc/passwd 落到同一处）；随后再对映射结果做一次
// 前缀复核，作为纵深防御。
func (d *DryRun) shadow(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%w: empty path", ErrUnsafePath)
	}
	if d.root == "" {
		// 空 root 会静默把影子文件写到进程 cwd，属于"落点不确定"，直接拒绝。
		return "", fmt.Errorf("%w: empty dry-run root", ErrUnsafePath)
	}
	rootAbs, err := filepath.Abs(d.root)
	if err != nil {
		return "", err
	}
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		clean = filepath.Clean(string(filepath.Separator) + clean)
	}
	if withinRoot(rootAbs, clean) {
		return clean, nil
	}
	rel := strings.TrimPrefix(clean, string(filepath.Separator))
	target, err := filepath.Abs(filepath.Join(rootAbs, rel))
	if err != nil {
		return "", err
	}
	if !withinRoot(rootAbs, target) {
		return "", fmt.Errorf("%w: %q escapes dry-run root", ErrUnsafePath, path)
	}
	return target, nil
}

// withinRoot 报告 target（已绝对化）是否位于 rootAbs 之内（含 rootAbs 本身）。
func withinRoot(rootAbs, target string) bool {
	if rootAbs == string(filepath.Separator) {
		// root 为 / 时一切绝对路径都在其内（避免 "//" 前缀判断失误）。
		return strings.HasPrefix(target, string(filepath.Separator))
	}
	if target == rootAbs {
		return true
	}
	return strings.HasPrefix(target, rootAbs+string(filepath.Separator))
}

func (d *DryRun) WriteFile(ctx context.Context, path string, data []byte, mode fs.FileMode) (Change, error) {
	if err := ctx.Err(); err != nil {
		return Change{}, err
	}
	if !filepath.IsAbs(path) {
		// 与 Live 同契约：相对路径一律拒绝，否则 e2e 会"dry-run 绿、live 红"。
		return Change{}, fmt.Errorf("%w: relative path %q", ErrUnsafePath, path)
	}
	target, err := d.shadow(path)
	if err != nil {
		return Change{}, err
	}
	// 与 Live 保持同一套路径安全语义：影子树里的符号链接目标同样拒绝。
	if err := ensureNoSymlinkTarget(target); err != nil {
		return Change{}, err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return Change{}, err
	}
	if err := os.WriteFile(target, data, mode); err != nil {
		return Change{}, err
	}
	// 与 Live 保持一致：目标已存在时 os.WriteFile 不改权限，这里显式对齐。
	if err := os.Chmod(target, mode.Perm()); err != nil {
		return Change{}, err
	}
	ch := Change{Op: "write", Path: path, Bytes: len(data), SHA256: hash(data)}
	d.mu.Lock()
	d.recs = append(d.recs, Record{Kind: "write", Path: path, Bytes: len(data), SHA256: ch.SHA256})
	d.mu.Unlock()
	return ch, nil
}

func (d *DryRun) RemovePath(ctx context.Context, path string, recursive bool) (Change, error) {
	if err := ctx.Err(); err != nil {
		return Change{}, err
	}
	if !filepath.IsAbs(path) {
		return Change{}, fmt.Errorf("%w: relative path %q", ErrUnsafePath, path)
	}
	target, err := d.shadow(path)
	if err != nil {
		return Change{}, err
	}
	if recursive {
		err = os.RemoveAll(target)
	} else {
		err = os.Remove(target)
	}
	if err != nil && !os.IsNotExist(err) {
		return Change{}, err
	}
	d.mu.Lock()
	d.recs = append(d.recs, Record{Kind: "remove", Path: path})
	d.mu.Unlock()
	return Change{Op: "remove", Path: path}, nil
}

// Run 校验白名单后**不执行**命令，只记录；返回注入的伪输出（未注入则零值 Result）。
func (d *DryRun) Run(ctx context.Context, cmd Command) (Result, error) {
	if err := checkAllowed(cmd.Argv); err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	key := strings.Join(cmd.Argv, " ")
	d.mu.Lock()
	res, ok := d.runOutput[key]
	rec := Record{
		Kind:  "run",
		Argv:  append([]string(nil), cmd.Argv...),
		Stdin: string(cmd.Stdin),
		Env:   buildEnv(baseEnv, cmd.Env),
	}
	d.recs = append(d.recs, rec)
	d.mu.Unlock()
	if ok {
		// 与 Live.Run 同一套容错判据（DryRun 必须能与生产同构地验证"幂等删除"）。
		return tolerate(cmd, res), nil
	}
	return Result{}, nil
}
