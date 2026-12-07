// Package netctl 是策略路由的 I/O 层：规则集装载、ip rule/route 执行、路由自检。
//
// 一切副作用都经 exec.Executor；本包只做「把纯函数（internal/policy）的产物落地」
// 与「读回真实现状」。它不 import os/exec，也不自己拼 shell 字符串 —— argv 全部是
// 数组，Argv[0] 是白名单内的绝对路径（见 internal/exec/allowlist.go）。
//
// 事务模型（顺序不可换，见 spec §6.3）：
//
//	① 快照现状（nft 表文本 + ip 规则 + 我方路由表）→ 落盘到**调用方注入**的目录
//	② `nft -c -f` 预检：语法/语义错误在这里暴露，绝不带病装载
//	③ `nft -f` 一次装载：单 netlink 事务，中间态对数据面不可见
//	④ ip 差量（先删后加，见 policy.DiffRuleOps）
//	⑤ 路由自检 + 管理面自检（见 verify.go）
//
// 任何一步失败都**按快照回滚**，并把「原始错误 + 回滚结果」一起返回；回滚自身失败
// 必须单独标记（ErrRollbackFailed），绝不谎称已回滚。
package netctl

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/exec"
)

const (
	// nftBin / ipBin 是白名单里的绝对路径（allowlist.go 已含 /usr/sbin/nft 与 /usr/sbin/ip）。
	// 本包只产出 argv，执行由 exec.Executor 完成。
	nftBin = "/usr/sbin/nft"
	ipBin  = "/usr/sbin/ip"

	// tableName 是我们唯一拥有的表名（与 domain.NFTTable = "inet fnosvpn" 的 name 部分一致）。
	tableName = "fnosvpn"

	// nftTimeout：装载是本地 netlink 事务，10s 已很宽松；超时说明内核/netlink 异常，
	// 而不是「命令慢」，不要靠调大它绕过硬故障。
	nftTimeout = 10 * time.Second

	// ipTimeout：ip 是本地 netlink 调用，5s 已非常宽松（与 policy.opTimeout 同一个量级，
	// 但那是「生成命令时写的 Timeout 字段」；执行侧的兜底超时属于本包，刻意各写一份，
	// 避免两个包互相引用）。
	ipTimeout = 5 * time.Second
)

var (
	// ErrLoadFailed 表示规则集装载（含预检/写文件/ip 收敛）失败。
	ErrLoadFailed = errors.New("netctl: ruleset load failed")
	// ErrRollbackFailed 表示**回滚本身**失败。它与 ErrLoadFailed 可以同时成立
	// （errors.Join）：调用方必须据此知道「内核现在处于未知状态」，而不是「已恢复」。
	ErrRollbackFailed = errors.New("netctl: ruleset rollback failed")
)

// RulesetPath 是规则集临时文件的落点（在 run 目录，不进 /etc：它是可重建的产物）。
func RulesetPath(runDir string) string { return path.Join(runDir, "ruleset.nft") }

// rollbackPath 是「回滚用」的规则集文件。与 RulesetPath 分开是刻意的：
// 装载失败时 ruleset.nft 正是那份坏文件，回滚必须读另一份，否则等于再装一次坏文件。
func rollbackPath(runDir string) string { return RulesetPath(runDir) + ".rollback" }

// SnapshotsDir 是默认的快照目录（调用方可用 WithSnapshotDir 覆盖成注入的目录）。
func SnapshotsDir(runDir string) string { return path.Join(runDir, "snapshots") }

// Snapshot 是一次 `nft list table inet fnosvpn` 的结果。
//
// Unobserved 与「表不存在」必须**分开**：DryRun 下没注入输出时拿不到真实观测，
// 谎称「不存在」会让回滚路径跳过恢复（把用户手工加的规则弄丢）。
type Snapshot struct {
	Existed     bool
	Unobserved  bool
	Text        string
	CollectedAt time.Time
}

// Receipt 是成功装载的凭证（失败路径不返回 Receipt）。
//
// Checked=true 意味着预检通过**且**装载已提交（单事务）。Path 是落盘的那份规则集文本，
// 供审计/排障比对。
type Receipt struct {
	Before  Snapshot
	Path    string
	Checked bool
}

// Loader 是规则集装载器。并发：内核规则集是全局资源，调用方需自行串行化
// （本包不持有锁，与 control.Applier 的分工一致：串行化在那层）。
type Loader struct {
	ex      exec.Executor
	runDir  string
	snapDir string
}

// NewLoader 构造装载器。runDir 是规则集临时文件的落点（生产为 /var/lib/fnosvpn/run）。
func NewLoader(ex exec.Executor, runDir string) *Loader {
	return &Loader{ex: ex, runDir: runDir, snapDir: SnapshotsDir(runDir)}
}

// WithSnapshotDir 覆盖快照目录（调用方注入；测试用 t.TempDir()）。
//
// 快照**不写 /tmp**：它是回滚的唯一依据，落点必须由调用方指定且在可持久化/可审计的
// 位置。空串视为「不覆盖」，避免调用方误把快照写到进程 cwd。
func (l *Loader) WithSnapshotDir(dir string) *Loader {
	if dir != "" {
		l.snapDir = dir
	}
	return l
}

// Snapshot 取当前 `table inet fnosvpn` 的文本。
//
// 退出码非零有三种含义，靠 stderr 区分（不能一刀切当成「表不存在」）：
//   - 含 "No such"/"does not exist" → 表不存在（首次装载，预期）；
//   - 含权限类字样（"Operation not permitted" 等）→ 未观测（异常：我们看不到现状，
//     就不能声称现状为空 —— 否则回滚会跳过恢复）；
//   - 其它 → 未观测。
//
// DryRun 下未注入输出（空 stdout + exit 0）同样判为未观测。
func (l *Loader) Snapshot(ctx context.Context) (Snapshot, error) {
	res, err := l.runRaw(ctx, []string{nftBin, "list", "table", "inet", tableName}, nftTimeout)
	if err != nil {
		return Snapshot{}, fmt.Errorf("%w: snapshot: %v", ErrLoadFailed, err)
	}
	snap := Snapshot{CollectedAt: time.Now().UTC()}
	switch {
	case res.ExitCode == 0 && strings.TrimSpace(res.Stdout) != "":
		// 存在的表至少会打印 "table inet fnosvpn { … }"：空 stdout + rc=0 只能是未注入。
		snap.Existed, snap.Text = true, res.Stdout
	case res.ExitCode == 0:
		snap.Unobserved = true
	case notExistMsg(res.Stderr):
		snap.Existed = false
	default:
		snap.Unobserved = true
	}
	return snap, nil
}

// Load 原子装载一份规则集文本。顺序不可换：
//
//  1. 快照（失败也要能回滚）
//  2. 写临时文件（0600）
//  3. `nft -c -f` 预检（语法/语义错误在这里暴露，绝不带病装载）
//  4. `nft -f` 一次装载（单事务原子替换）
//  5. 失败 → 按快照回滚（见 fail）；快照「未观测」或「表不存在」→ 没有可恢复的东西
func (l *Loader) Load(ctx context.Context, text string) (Receipt, error) {
	snap, err := l.Snapshot(ctx)
	if err != nil {
		return Receipt{}, err
	}
	return l.loadFrom(ctx, text, snap)
}

// loadFrom 是 Load 的内核部分（不取 nft 快照），由 Load 与 Apply 共用。
//
// 分成两层是为了让 Apply 只取**一份**现状：它需要 nft 文本 + ip 规则 + 路由表在同一个
// 时刻的观测（见 SnapshotState），再交给这里提交。若这里自己再取一次 nft 快照，
// 两次 list 之间可能被人插入规则，回滚就会回到一个「从未存在过的混搭状态」。
func (l *Loader) loadFrom(ctx context.Context, text string, snap Snapshot) (Receipt, error) {
	p := RulesetPath(l.runDir)
	if _, err := l.ex.WriteFile(ctx, p, []byte(text), 0o600); err != nil {
		return Receipt{}, l.fail(ctx, snap, fmt.Errorf("write ruleset: %v", err))
	}
	if err := l.run(ctx, []string{nftBin, "-c", "-f", p}, nftTimeout); err != nil {
		// 预检失败不提交；但依然按快照恢复 —— 契约是「任何一步失败都按快照回滚」，
		// 而快照「表不存在/未观测」时 Restore 是无动作的（不会产生多余命令）。
		return Receipt{}, l.fail(ctx, snap, fmt.Errorf("check failed: %v", err))
	}
	if err := l.run(ctx, []string{nftBin, "-f", p}, nftTimeout); err != nil {
		return Receipt{}, l.fail(ctx, snap, fmt.Errorf("commit failed: %v", err))
	}
	return Receipt{Before: snap, Path: p, Checked: true}, nil
}

// fail 把「原始错误 + 回滚结果」合成一个可判定的错误。
//
// 三种回滚结论必须能被区分（errors.Is 与错误串同时给出）：
//   - 回滚成功 → ErrLoadFailed（"rolled back to snapshot"）
//   - 没有可回滚的东西 → ErrLoadFailed（"nothing to roll back: ..."）
//   - 回滚失败 → ErrLoadFailed **与** ErrRollbackFailed 同时成立（errors.Join）
//
// 绝不把「回滚失败」说成「已回滚」：那会让上层以为内核回到了旧状态，而实际停在未知态。
func (l *Loader) fail(ctx context.Context, snap Snapshot, orig error) error {
	rbErr := l.Restore(ctx, snap)
	if rbErr != nil {
		return errors.Join(
			fmt.Errorf("%w: %v", ErrLoadFailed, orig),
			fmt.Errorf("%w: %v", ErrRollbackFailed, rbErr),
		)
	}
	switch {
	case snap.Existed:
		return fmt.Errorf("%w: %v (rolled back to snapshot)", ErrLoadFailed, orig)
	case snap.Unobserved:
		return fmt.Errorf("%w: %v (no rollback: prior table state unobserved, restore skipped)", ErrLoadFailed, orig)
	default:
		return fmt.Errorf("%w: %v (no rollback: table did not exist)", ErrLoadFailed, orig)
	}
}

// Restore 把快照文本装回去。
//
// 快照「未观测」或「表不存在」时**不做任何事**并返回 nil：硬猜一个状态再覆盖，可能把
// 用户手工加的规则抹掉。调用方据 Snapshot 的字段在错误串里说明「为什么没有回滚」。
func (l *Loader) Restore(ctx context.Context, snap Snapshot) error {
	if !snap.Existed || strings.TrimSpace(snap.Text) == "" {
		return nil
	}
	p := rollbackPath(l.runDir)
	if _, err := l.ex.WriteFile(ctx, p, []byte(snap.Text), 0o600); err != nil {
		return fmt.Errorf("write snapshot: %v", err)
	}
	if err := l.run(ctx, []string{nftBin, "-f", p}, nftTimeout); err != nil {
		return fmt.Errorf("restore: %v", err)
	}
	return nil
}

// runRaw 只把「executor 层面的失败」翻译成 error；非零退出码照原样返回给调用方判断。
func (l *Loader) runRaw(ctx context.Context, argv []string, timeout time.Duration) (exec.Result, error) {
	if timeout <= 0 {
		timeout = ipTimeout
	}
	return l.ex.Run(ctx, exec.Command{Argv: argv, Timeout: timeout})
}

// run 执行一条命令并把非零退出码翻译成错误。
//
// stderr **不截断**：nft 的语法错误是多行且定位到 token 的，截断正好切掉「错在哪」，
// 让排障者以为错误是别的原因（误导比信息少更糟）。空 stderr 才替换成占位串。
func (l *Loader) run(ctx context.Context, argv []string, timeout time.Duration) error {
	res, err := l.runRaw(ctx, argv, timeout)
	if err != nil {
		return fmt.Errorf("run %v: %w", argv, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("run %v: exit %d: stderr: %s", argv, res.ExitCode, stderrOrNone(res.Stderr))
	}
	return nil
}

// stderrOrNone 返回原样的 stderr（仅去掉尾部换行），空则给占位串。
func stderrOrNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "<no stderr>"
	}
	return strings.TrimRight(s, "\n")
}

// notExistMsg 报告 stderr 是否在说「这个对象本来就不存在」。
func notExistMsg(stderr string) bool {
	return absentStderr(stderr)
}

// absentMarkers / deniedMarkers 是「删除类命令非零退出」的**唯一**判据来源。
//
// iproute2 把 netlink 错误统一映射成退出码 2：ESRCH（没这条规则）与 EPERM（没权限）
// **同码**。只看退出码会把「没删掉」当成「删过了」（残留规则继续引流），
// 所以必须**同时匹配 stderr**，且权限类优先判定为失败。
var (
	absentMarkers = []string{"no such", "cannot find", "does not exist"}
	deniedMarkers = []string{"operation not permitted", "permission denied"}
)

// absentStderr 报告 stderr 是否属于「本来就不存在」那一类（且**不是**权限类）。
func absentStderr(stderr string) bool {
	s := strings.ToLower(stderr)
	for _, d := range deniedMarkers {
		if strings.Contains(s, d) {
			return false // 权限类一律失败：我们看不到「不存在」，我们看到的是「没权限」
		}
	}
	for _, a := range absentMarkers {
		if strings.Contains(s, a) {
			return true
		}
	}
	return false
}

// deniedStderr 报告 stderr 是否明确是权限/能力不足。
func deniedStderr(stderr string) bool {
	s := strings.ToLower(stderr)
	for _, d := range deniedMarkers {
		if strings.Contains(s, d) {
			return true
		}
	}
	return false
}
