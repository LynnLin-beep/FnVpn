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
// 回滚边界（2026-12-07 审查裁定 C3）：**只有已经发生的变更才回滚**。
// 预检失败时内核从未被触碰，因此直接返回预检错误（前缀 precheck failed），
// 一条回滚命令都不发。提交之后的任何失败才回滚（见 Apply）。
//
// 回滚自身失败必须单独标记（ErrRollbackFailed），绝不谎称已回滚。
package netctl

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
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
	// ErrRisksPresent：变更前的快照存在已知缺口（例如 ip rule 回退到文本解析，
	// uidrange/端口段等属性无法重建）。一份凑出来的基线不是回滚依据，
	// 所以 Apply 在**装载前**直接拒绝（fail-closed），而不是装载完再回滚。
	ErrRisksPresent = errors.New("netctl: pre-change snapshot has unresolved risks (RISKS_PRESENT)")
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
// 字段语义分三层（审查裁定 C1 —— 快照必须能**重放**，否则回滚等于没实现）：
//   - Existed：观测到表存在；
//   - Text：**可直接 `nft -f` 的完整脚本**（`table inet fnosvpn { … }` + 来源注释头），
//     不是在 `ip`/`nft` 输出上原样转存 —— 原样转存会在表已存在时报 `File exists`；
//   - Raw：原始输出，只用于审计/排障（不可重放，绝不喂给 nft）。
//
// Unobserved 与「表不存在」必须**分开**：DryRun 下没注入输出时拿不到真实观测，
// 谎称「不存在」会让回滚路径跳过恢复（把用户手工加的规则弄丢）。
type Snapshot struct {
	Existed     bool
	Unobserved  bool
	Text        string
	Raw         string
	CollectedAt time.Time
}

// replayable 报告这份快照是否可以作为回滚基线（有可执行的脚本文本）。
func (s Snapshot) replayable() bool {
	return s.Existed && !s.Unobserved && strings.TrimSpace(s.Text) != ""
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

// Snapshot 取当前 `table inet fnosvpn` 的文本并规范成可重放脚本。
//
// 退出码非零有三种含义，靠 stderr 区分（不能一刀切当成「表不存在」）：
//   - 含 "No such"/"does not exist" → 表不存在（首次装载，预期）；
//   - 含权限类字样（"Operation not permitted" 等）→ 未观测（异常：我们看不到现状，
//     就不能声称现状为空 —— 否则回滚会跳过恢复）；
//   - 其它 → 未观测。
//
// 拿到了输出但拼不出可重放脚本（首行不是我们的 table 声明）→ 同样判未观测：
// 一份「不能重放」的快照不是回滚基线，假装它是会让回滚静默失效。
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
		snap.Raw = res.Stdout
		norm, ok := normalizeNftSnapshot(res.Stdout, snap.CollectedAt)
		if !ok {
			snap.Unobserved = true
			break
		}
		snap.Existed, snap.Text = true, norm
	case res.ExitCode == 0:
		snap.Unobserved = true
	case notExistMsg(res.Stderr):
		snap.Existed = false
	default:
		snap.Unobserved = true
	}
	return snap, nil
}

// normalizeNftSnapshot 把 `nft list table` 的输出规范成**可直接 `nft -f` 的脚本**。
//
// 为什么需要它（C1）：`nft list table` 打印的是 `table inet fnosvpn { … }` 这样的
// 声明块，它在「表不存在」时能创建表，但在「表已存在」时会因 `File exists` 失败；
// 而回滚的第一步正是 `nft delete table inet fnosvpn`（见 Restore），两步合起来才是
// 一次真正的恢复。这里做三件事：
//
//  1. 丢弃表声明之前的空白/注释行（`nft list` 正常不会产出，但不要假设）；
//  2. 校验首个有效行确实是我们这张表的声明（`table inet fnosvpn {` 或 `add table …`）；
//     不是就返回 ok=false —— 拼不出脚本就不许当基线；
//  3. 加来源注释头（谁在什么时候抓的、怎么重放）。注释在 nft 脚本里合法；
//  4. 把 `delete table inet fnosvpn` 作为**脚本的第一条语句**（审查裁定 N2）。
//     回滚必须一次 `nft -f` 完成：分成「先 delete 再 -f」两次事务会在中间留下
//     「表已删未重建」的毫秒窗口，数据面会回落到 main 表（= 明文出口）。
//     同一个 batch 里 delete + 定义是原子提交的，中间态对数据面不可见。
func normalizeNftSnapshot(raw string, at time.Time) (string, bool) {
	lines := strings.Split(raw, "\n")
	start := -1
	for i, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		// 表声明形如 `table inet fnosvpn {`（nft 输出）或 `add table inet fnosvpn {`（script 写法）。
		if strings.HasPrefix(t, "table inet "+tableName) || strings.HasPrefix(t, "add table inet "+tableName) {
			start = i
		}
		break // 首个有效行必须就是表声明；否则不是可重放的片段
	}
	if start < 0 {
		return "", false
	}
	body := strings.Join(lines[start:], "\n")
	if !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# fnosvpn rollback snapshot — source: nft list table inet %s\n", tableName)
	fmt.Fprintf(&b, "# captured: %s\n", at.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "# replay: single transaction — nft -f <this file> (delete table + table definition)\n")
	// 单事务：先删再建，都在这一份脚本里。
	fmt.Fprintf(&b, "delete table inet %s\n", tableName)
	b.WriteString(body)
	return b.String(), true
}

// Load 原子装载一份规则集文本。顺序不可换：
//
//  1. 快照（失败也要能回滚）
//  2. 写临时文件（0600）
//  3. `nft -c -f` 预检（语法/语义错误在这里暴露，绝不带病装载）
//  4. `nft -f` 一次装载（单事务原子替换）
//  5. 提交失败 → 按快照回滚（见 Restore）；预检失败 → 不回滚（内核未被触碰）
func (l *Loader) Load(ctx context.Context, text string) (Receipt, error) {
	snap, err := l.Snapshot(ctx)
	if err != nil {
		return Receipt{}, err
	}
	return l.loadFrom(ctx, text, snap, nil)
}

// loadFrom 是 Load 的内核部分（不取 nft 快照），由 Load 与 Apply 共用。
//
// 分成两层是为了让 Apply 只取**一份**现状：它需要 nft 文本 + ip 规则 + 路由表在同一个
// 时刻的观测（见 SnapshotState），再交给这里提交。若这里自己再取一次 nft 快照，
// 两次 list 之间可能被人插入规则，回滚就会回到一个「从未存在过的混搭状态」。
//
// 回滚边界（C3）：写文件/预检失败时内核里什么都没变 → 直接返回错误，**不发回滚命令**。
// 只有 `nft -f`（提交）之后的失败才进入回滚。
func (l *Loader) loadFrom(ctx context.Context, text string, snap Snapshot, beforeCommit func() error) (Receipt, error) {
	p := RulesetPath(l.runDir)
	if _, err := l.ex.WriteFile(ctx, p, []byte(text), 0o600); err != nil {
		return Receipt{}, fmt.Errorf("%w: precheck failed: write ruleset %s: %v", ErrLoadFailed, p, err)
	}
	if err := l.run(ctx, []string{nftBin, "-c", "-f", p}, nftTimeout); err != nil {
		// 预检失败 = 内核未被触碰：不回滚（回滚会写文件、发命令，且可能因表不存在而
		// 报「回滚失败」，把一次干净的语法错误伪装成半个事故）。
		return Receipt{}, fmt.Errorf("%w: precheck failed: %v", ErrLoadFailed, err)
	}
	// 提交前的最后一道门（预算等）。此刻内核仍未被触碰：钩子返回错误就中止，
	// 不提交、不回滚 —— 不能把"没开始改"说成"回滚过了"。
	if beforeCommit != nil {
		if err := beforeCommit(); err != nil {
			return Receipt{}, err
		}
	}
	if err := l.run(ctx, []string{nftBin, "-f", p}, nftTimeout); err != nil {
		return Receipt{}, l.failCommit(ctx, snap, err)
	}
	return Receipt{Before: snap, Path: p, Checked: true}, nil
}

// failCommit 把「提交失败 + 回滚结果」合成一个可判定的错误。
//
// 三种回滚结论必须能被区分（errors.Is 与错误串同时给出）：
//   - 回滚成功 → ErrLoadFailed（"rolled back to snapshot"）
//   - 没有可信基线（未观测）→ ErrLoadFailed + 明确说明「内核状态未知」，**不说已回滚**
//   - 回滚失败 → ErrLoadFailed **与** ErrRollbackFailed 同时成立（errors.Join）
//
// 绝不把「回滚失败」说成「已回滚」：那会让上层以为内核回到了旧状态，而实际停在未知态。
func (l *Loader) failCommit(ctx context.Context, snap Snapshot, commitErr error) error {
	rbErr := l.Restore(ctx, snap)
	if rbErr != nil {
		return errors.Join(
			fmt.Errorf("%w: commit failed: %v", ErrLoadFailed, commitErr),
			fmt.Errorf("%w: %v", ErrRollbackFailed, rbErr),
		)
	}
	switch {
	case snap.replayable():
		return fmt.Errorf("%w: commit failed: %v (rolled back to snapshot)", ErrLoadFailed, commitErr)
	case snap.Unobserved:
		return fmt.Errorf("%w: commit failed: %v (no rollback: prior table state unobserved, kernel state unknown)",
			ErrLoadFailed, commitErr)
	default:
		return fmt.Errorf("%w: commit failed: %v (rolled back: table did not exist before, deleted it)",
			ErrLoadFailed, commitErr)
	}
}

// Restore 把快照装回去，两步都走 Executor（审查裁定 C1）：
//
//  1. `nft delete table inet fnosvpn` —— 先删掉当前（可能是半成品/新）的表。
//     表本来就不存在时 stderr 会命中 "No such"/"does not exist"，按 ExpectAbsent 放过。
//  2. `nft -f <snapshot>` —— 再装快照文本。Text 在**快照时刻**已被规范化成完整脚本
//     （见 normalizeNftSnapshot），所以这一步是「创建并填充」而不是「向旧表追加」。
//
// 快照「未观测」时**不做任何事**并返回 nil：我们连现状是什么都不知道，删表就是盲操作。
// 调用方据 Snapshot 字段在错误串里说明「为什么没有回滚」（见 failCommit / Apply）。
func (l *Loader) Restore(ctx context.Context, snap Snapshot) error {
	if snap.Unobserved {
		return nil
	}
	if !snap.replayable() {
		// 观测到「此前没有我们的表」：删掉即恢复原状，绝不喂一个空文件给 nft。
		if err := l.runExpectAbsent(ctx, deleteTableArgv()); err != nil {
			return fmt.Errorf("delete table: %v", err)
		}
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

// deleteTableArgv 是「删掉我们自己那张表」的 argv（唯一允许我们删的表）。
func deleteTableArgv() []string {
	return []string{nftBin, "delete", "table", "inet", tableName}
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

// runExpectAbsent 执行一条「删的东西可能本来就不存在」的命令（当前只有 nft delete table）。
//
// 契约与 ApplyOps 的 ExpectAbsent 完全一致（同一组 stderr 判据）：只有 stderr 明确说
// 「不存在」才放过；权限类（EPERM/EACCES）一律失败 —— 否则我们会在没删成功的情况下
// 继续往下走，回滚把新表「恢复」成同一份内容，而旧规则仍在。
func (l *Loader) runExpectAbsent(ctx context.Context, argv []string) error {
	res, err := l.runRaw(ctx, argv, nftTimeout)
	if err != nil {
		return fmt.Errorf("run %v: %w", argv, err)
	}
	if res.ExitCode == 0 {
		return nil
	}
	if absentStderr(res.Stderr) {
		return nil // 本来就不存在：这就是想要的终态
	}
	return fmt.Errorf("run %v: exit %d: stderr: %s", argv, res.ExitCode, stderrOrNone(res.Stderr))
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
