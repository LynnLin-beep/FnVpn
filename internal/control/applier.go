// Package control 是变更执行的**事务层**：把驱动渲染出的文件与命令安全地
// 应用、快照、回滚。T15 的 API 与 T16 的 UI 都建立在这套语义之上。
//
// 事务模型：
//
//	BuildPlan → 调用驱动渲染 + 计算确定性哈希（纯计算，无副作用）
//	Apply     → 校验 plan_hash（防"看着 A 实际执行 B"）→ 幂等短路
//	            → 把"上一代"固化为快照 → 写文件 → 跑命令
//	Rollback  → 取最近一份快照（= 上一次成功计划）→ 重放 → 成为新的已应用状态
//	Stop      → 下发 down 命令（P1 无条件；P2 改为状态感知）
//
// 不变式：
//   - 一切副作用经 exec.Executor；本包唯一的直接文件 I/O 是快照与 current.json 元数据（见硬约束 1）。
//   - Apply 幂等：同一 plan.Hash 连续调用不产生任何写入或命令。
//   - plan_hash 与本计划内容不符 → ErrPlanStale（T15 映射成 409）。
//   - 回滚不得静默成功：没有快照 → ErrNoSnapshot；快照/状态损坏 → ErrSnapshotCorrupt。
//   - 回滚不得对着已停的接口重放 `wg syncconf`：按 current.json 的 Applied 判断，
//     换成 `wg-quick up` 重建接口（见 adjustForDownState）。
//   - 命令以非零退出码结束时**不**提交 applied/last：状态必须停留在上一次成功的那一代。
//   - "当前已应用计划"持久化在 <snapRoot>/<profileID>/current.json（0600），
//     进程重启后据此还原"上一代"（否则回滚会跳代或 ErrNoSnapshot）。
package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/driver"
	_ "github.com/LynnLin-beep/FnVpn/internal/driver/ikev2"   // 驱动 init 自注册
	_ "github.com/LynnLin-beep/FnVpn/internal/driver/openvpn" // 驱动 init 自注册
	"github.com/LynnLin-beep/FnVpn/internal/driver/wireguard"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

// ErrPlanStale 表示调用方手里的 plan 不是"刚由 BuildPlan 产出、内容与哈希自洽"的那一份。
// T15 把它映射成 409 PLAN_STALE（用户需要重新预览）。
var ErrPlanStale = errors.New("plan is stale; re-plan before applying")

// Plan 是一次待执行的变更：驱动产物 + 内容哈希。
//
// Artifacts 被 `json:"-"` 排除在序列化之外：它含配置私钥，且体量随对端数增长，
// 对外只暴露 Hash 就够了（T15 的响应里就是 `{"plan": {"hash": ...}}`）。
type Plan struct {
	ProfileID string           `json:"profile_id"`
	Hash      string           `json:"hash"`
	Artifacts driver.Artifacts `json:"-"`
	CreatedAt time.Time        `json:"created_at"`
}

// Applier 负责"渲染 → 写文件 → 跑命令"的事务化执行与回滚。
//
// 并发模型：进程内全串行（文件与内核规则集都是全局资源）。mu 覆盖写入与命令执行，
// 所以两个并发的 Apply 不会交错写同一份配置；代价是一条命令（wg-quick 最长 30s）
// 执行期间其它 Apply/Stop 会等待——这是刻意的。
type Applier struct {
	ex   exec.Executor
	snap *SnapshotStore
	log  *slog.Logger

	mu      sync.Mutex
	pending map[string]Plan
	applied map[string]string // profileID -> 最近一次**成功**应用的哈希
	last    map[string]Plan   // profileID -> 最近一次成功应用的计划（回滚源的来源）
	seq     map[string]int64  // profileID -> 已固化过的最高快照代数
	// loaded 记录"该 profile 的持久化状态是否已回填过"：key 存在即已回填，
	// value 为当时的错误（nil = 回填成功）。损坏必须**每次**复现同一个错误，
	// 不能"错一次就忘"——那正是静默忽略的另一种写法。
	loaded map[string]error
}

func NewApplier(ex exec.Executor, snapRoot string) *Applier {
	return &Applier{
		ex:      ex,
		snap:    NewSnapshotStore(snapRoot),
		pending: map[string]Plan{},
		applied: map[string]string{},
		last:    map[string]Plan{},
		seq:     map[string]int64{},
		loaded:  map[string]error{},
	}
}

// WithLogger 注入排障用 logger（返回自身以便链式调用）。
//
// 返回自身而不是新实例：Applier 内含 sync.Mutex，按值复制会被 go vet 的 copylocks
// 拦下，也会让两个"实例"共享同一份加锁状态而看不出问题。请在并发使用前注入。
func (a *Applier) WithLogger(l *slog.Logger) *Applier {
	if l == nil {
		l = slog.Default()
	}
	a.log = l
	return a
}

// logger 返回注入的 logger；未注入时用进程默认 logger（绝不静默丢弃告警）。
func (a *Applier) logger() *slog.Logger {
	if a.log != nil {
		return a.log
	}
	return slog.Default()
}

// BuildPlan 调用驱动渲染并计算确定性哈希；纯计算，无副作用。
//
// 产出的 plan 记在 pending 里，Apply 只接受与之一致的那一份（见 Apply 的注释）。
func (a *Applier) BuildPlan(p domain.Profile, peers []domain.Peer) (Plan, error) {
	d, ok := driver.Get(p.Protocol)
	if !ok {
		return Plan{}, fmt.Errorf("driver for %s not registered", p.Protocol)
	}
	arts, err := d.Plan(p, peers)
	if err != nil {
		return Plan{}, err
	}
	h, err := artifactsHash(arts)
	if err != nil {
		return Plan{}, err
	}
	arts.Hash = h
	plan := Plan{ProfileID: p.ID, Hash: h, Artifacts: arts, CreatedAt: time.Now().UTC()}
	a.mu.Lock()
	a.pending[p.ID] = plan
	a.mu.Unlock()
	return plan, nil
}

// artifactsHash 计算"这份计划会做什么"的确定性指纹。
//
// 覆盖范围刻意包含**执行语义**而不仅是文件内容：
//   - 文件按 Path 排序后取 (path, sha256(data), mode)：同一组文件与顺序无关；
//   - 命令保持声明顺序并取 (argv, timeout, stdin 摘要)：命令顺序与超时都会改变
//     实际行为，因此必须进哈希；stdin 可能就是 `wg setconf` 的载荷。
//
// 不进哈希的：Artifacts.Hash（本函数的结果，防止自指）、Warnings（不是副作用）、
// Plan.CreatedAt（每次 BuildPlan 都会变，进哈希就没有幂等了）。
func artifactsHash(arts driver.Artifacts) (string, error) {
	type fileDigest struct {
		Path string `json:"path"`
		SHA  string `json:"sha256"`
		Mode uint32 `json:"mode"`
	}
	type commandDigest struct {
		Argv      []string `json:"argv"`
		TimeoutNS int64    `json:"timeout_ns"`
		StdinSHA  string   `json:"stdin_sha256,omitempty"`
	}
	digests := make([]fileDigest, 0, len(arts.Files))
	for _, f := range arts.Files {
		sum := sha256.Sum256(f.Data)
		digests = append(digests, fileDigest{Path: f.Path, SHA: hex.EncodeToString(sum[:]), Mode: uint32(f.Mode)})
	}
	sort.Slice(digests, func(i, j int) bool { return digests[i].Path < digests[j].Path })
	cmds := make([]commandDigest, 0, len(arts.Commands))
	for _, c := range arts.Commands {
		cd := commandDigest{Argv: c.Argv, TimeoutNS: int64(c.Timeout)}
		if len(c.Stdin) > 0 {
			sum := sha256.Sum256(c.Stdin)
			cd.StdinSHA = hex.EncodeToString(sum[:])
		}
		cmds = append(cmds, cd)
	}
	payload, err := json.Marshal(struct {
		Files    []fileDigest    `json:"files"`
		Commands []commandDigest `json:"commands"`
	}{digests, cmds})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), nil
}

// Apply 执行一次计划。
//
// 五步，顺序不可换：
//  1. **校验**：plan.Hash 必须等于"从 plan.Artifacts 重算出来的哈希"，并且等于最近一次
//     BuildPlan 的 pending。前者挡"哈希没变、内容被换"，后者挡"拿了别的实例/旧轮次的 plan"。
//  2. **回填**：`ensureState` 读 current.json 还原 last/applied/seq（见 ensureState）。
//     重启后内存态全空，没有这一步"上一代"就凭空消失（F1）。
//  3. **幂等**：applied 已是同一哈希 → 直接返回 nil，不写文件、不跑命令。
//  4. **快照上一代**：若 last 存在，先把它固化为 seq+1 代快照，再落地新计划。
//  5. **持久化当前代**：落地成功后写 current.json（hash/files/commands/seq），
//     使"上一代"跨进程可恢复。
//
// 代数语义（T15 的回滚依赖，改这里必须同步改注释与测试）：
//
//	seq[profile] 是"已固化过的最高代数"，第 1 代是**第一次覆盖前**的那一代。
//	每次成功 Apply 之前，last（= 上一次成功计划）被存成 seq+1 代；于是第 k 代快照的
//	内容 = 第 k-1 次成功 Apply 的计划，Rollback 取最近一份快照，回到的是"上一代"
//	而不是"当前代"。第一次成功 Apply 之前没有上一代，因此不产生快照 —— 此时
//	Rollback 返回 ErrNoSnapshot（"回到从未应用"不是回滚，是另一件事）。
//
// 失败语义：命令以非零退出码结束（或 ctx 取消、写盘失败）时**不**写 applied/last，
// 状态停在上一代；快照已在写文件之前取好，因此半成品也能被 Rollback 换回去。
// 失败会留下那一代快照，这是刻意的：下一次尝试会再取一份"尝试前"的快照。
// 命令阶段失败时，磁盘上的配置已经是新的（错误串里会标明），只是运行时没跟上。
func (a *Applier) Apply(ctx context.Context, plan Plan) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	if h, err := artifactsHash(plan.Artifacts); err != nil {
		return fmt.Errorf("hash plan artifacts: %w", err)
	} else if h != plan.Hash {
		// 哈希与内容不自洽：要么调用方改了内容，要么把两个 plan 拼在了一起。
		return ErrPlanStale
	}
	pending, ok := a.pending[plan.ProfileID]
	if !ok || pending.Hash != plan.Hash {
		return ErrPlanStale
	}
	// 回填持久化的"当前已应用计划"：重启后 last/applied/seq 都空，必须先读盘，
	// 否则既会误判幂等，也会漏掉"上一代"这个快照源（F1）。
	if err := a.ensureState(plan.ProfileID); err != nil {
		return err // ErrSnapshotCorrupt：不降级成"从没应用过"，交给上层决定
	}
	if a.applied[plan.ProfileID] == plan.Hash {
		return nil // 幂等：磁盘与内核已经是这一代
	}
	if prev, exists := a.last[plan.ProfileID]; exists {
		gen := a.genFor(plan.ProfileID)
		if err := a.snap.Save(plan.ProfileID, gen, prev); err != nil {
			return fmt.Errorf("snapshot %s gen %d: %w", plan.ProfileID, gen, err)
		}
		a.seq[plan.ProfileID] = gen
	}
	if err := a.writeAndRun(ctx, plan); err != nil {
		return err
	}
	a.applied[plan.ProfileID] = plan.Hash
	a.last[plan.ProfileID] = plan
	// 落地成功后立刻持久化"当前已应用计划"，这样进程重启也认得"上一代"。
	// 写盘失败不回滚已生效的变更（那会让状态更糟），但必须大声报告：
	// 否则下一次重启会以为磁盘上还是上一代，回滚随即跳代。
	if err := a.persistCurrent(plan.ProfileID, plan, true); err != nil {
		return fmt.Errorf("apply %s: applied on disk but persisting current state failed: %w", plan.ProfileID, err)
	}
	return nil
}

// ensureState 懒加载 `<snapRoot>/<profileID>/current.json`，回填 applied/last/seq。
//
// 这是 F1 的核心：重启后内存态全空，若不回填，"上一代"就凭空消失了 —— 第一次 Apply
// 不会取快照，Rollback 只能跳到更早一代或 ErrNoSnapshot。
//
// 调用方必须持有 a.mu（读取会写这三张表）。三种出口：
//   - 没有 current.json（从未应用过）→ 视为无历史状态，返回 nil；
//   - 损坏 → 返回 ErrSnapshotCorrupt，并把它记住（后续调用一律复现，不静默忽略）；
//   - 正常 → 回填 last/applied/seq（seq 与磁盘上的最高代数取大，防"内存比磁盘旧"）。
func (a *Applier) ensureState(profileID string) error {
	if err, ok := a.loaded[profileID]; ok {
		return err
	}
	cur, err := a.snap.LoadCurrent(profileID)
	switch {
	case err == nil:
		// applied 只在"磁盘上仍然处于已应用状态"时才回填：Stop 之后是 false，
		// 否则重启后的 Apply 会以为已经起来了而静默跳过（接口其实没起）。
		if cur.Applied {
			a.applied[profileID] = cur.Plan.Hash
		}
		a.last[profileID] = cur.Plan
		seq := cur.Seq
		if m := a.snap.MaxGen(profileID); m > seq {
			seq = m
		}
		a.seq[profileID] = seq
		a.loaded[profileID] = nil
		return nil
	case errors.Is(err, ErrNoSnapshot):
		a.loaded[profileID] = nil
		return nil
	default:
		a.loaded[profileID] = err
		return err
	}
}

// genFor 返回下一次固化应使用的代数（调用方必须持有 a.mu）。
//
// seq 惰性从磁盘播种：进程重启后 seq 为空，直接从 1 开始会覆盖上一轮进程留下的
// 第 1 代快照——那样"上一代"就悄悄变成了更新的内容（见 SnapshotStore.MaxGen）。
// 这里再与磁盘的最高代数取大：即便 seq 因故落后于磁盘，也绝不覆盖既有快照。
func (a *Applier) genFor(profileID string) int64 {
	if _, ok := a.seq[profileID]; !ok {
		a.seq[profileID] = a.snap.MaxGen(profileID)
	}
	next := a.seq[profileID] + 1
	if m := a.snap.MaxGen(profileID) + 1; m > next {
		next = m
	}
	return next
}

// persistCurrent 把"当前已应用的计划"落盘（调用方必须持有 a.mu）。
//
// 每次成功 Apply / Rollback / Stop 之后都要写：它是重启后唯一能恢复"上一代"的来源。
func (a *Applier) persistCurrent(profileID string, plan Plan, applied bool) error {
	return a.snap.SaveCurrent(profileID, plan, a.seq[profileID], applied)
}

// writeAndRun 落地一份计划的全部副作用：先写文件，再按声明顺序跑命令。
//
// 顺序是刻意的：配置文件必须先到位，命令（wg-quick up / wg syncconf）才有东西可读。
// 命令非零退出码不算 Go error（见 exec.Live.Run 的契约），这里把它翻译成业务错误，
// 并且**回显 argv 与退出码**——排障时"apply 失败"这一句毫无信息量。
//
// 错误串统一带 `files written; runtime command failed` 前缀（F3）：走到这一步时磁盘
// 上的配置**已经换成了新的一份**，只是内核/接口没跟上。上层据此区分"什么都没发生"
// 与"已写入但未生效"（提示用户、触发回滚、或标记 degraded）。
func (a *Applier) writeAndRun(ctx context.Context, plan Plan) error {
	for _, f := range plan.Artifacts.Files {
		if _, err := a.ex.WriteFile(ctx, f.Path, f.Data, f.Mode); err != nil {
			return fmt.Errorf("write %s: %w", f.Path, err)
		}
	}
	for _, c := range plan.Artifacts.Commands {
		res, err := a.ex.Run(ctx, c)
		if err != nil {
			return fmt.Errorf("files written; runtime command failed: run %v: %w", c.Argv, err)
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("files written; runtime command failed: run %v: exit %d: %s",
				c.Argv, res.ExitCode, summarizeStderr(res.Stderr))
		}
	}
	return nil
}

// maxStderrSummary 是错误信息里 stderr 的上限（字符数，非字节数）。
//
// 两个理由：它会进 T15 的事件表与 API 响应；某些命令的 stdout 可能含密钥材料，
// 因此只取 stderr，并且截断。
const maxStderrSummary = 200

// summarizeStderr 把子进程 stderr 压成单行限长摘要（空则返回 "<no stderr>"）。
func summarizeStderr(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return "<no stderr>"
	}
	if r := []rune(s); len(r) > maxStderrSummary {
		s = string(r[:maxStderrSummary]) + "…"
	}
	return s
}

// Stop 停止该实例（P1 无条件下发 down）。
//
// DownCommands 是 fail-safe 的：profileID 非法或接口序号越界时返回**空切片**，
// 因为拼不出一条可信的 wg-quick 路径。此时 Stop 既不报错也不静默：
//   - 不报错：非法 ID 下"没有可停的东西"不是错误，拿它去 500 会让 UI 卡在中间态；
//   - 不静默：留一条 warn 日志（带 profile_id / table_id / 具体哪一项非法），
//     否则这条路径在生产里等于"点了停止、什么都没发生、也没有任何痕迹"；
//   - 不清 applied：什么都没做，就不能声称"已停止"——否则下一次 Apply 会对着
//     还在跑的接口再 up 一次。
func (a *Applier) Stop(ctx context.Context, p domain.Profile) error {
	// DownCommands 是纯函数（不读盘、不跑命令）：先算出来，好在锁外打日志。
	//
	// 按协议分派：WireGuard 用 `ip link del`（wireguard.DownCommands），
	// OpenVPN/IPsec 这类长驻进程实现 driver.Stopper，按 pidfile 停。
	// 协议为空（老数据）时按 WireGuard 处理，保持向后兼容。
	cmds := wireguard.DownCommands(p.ID, p.TableID)
	if p.Protocol != "" {
		if d, ok := driver.Get(p.Protocol); ok {
			if st, ok2 := d.(driver.Stopper); ok2 {
				cmds = st.DownCommands(p)
			}
		}
	}
	if len(cmds) == 0 {
		a.logger().Warn("stop: no down command produced; nothing was stopped",
			"profile_id", p.ID,
			"table_id", p.TableID,
			"profile_id_valid", wireguard.ValidateProfileID(p.ID) == nil,
			"iface_idx_valid", wireguard.ValidateIfaceIdx(p.TableID) == nil,
		)
		return nil
	}

	// 锁内只做状态与命令；日志（I/O）一律留在锁外。
	var stateErr, runErr error
	func() {
		a.mu.Lock()
		defer a.mu.Unlock()

		// 回填持久化状态：Stop 也要知道 last/seq，才能把"已停止"持久化正确，
		// 否则重启后 applied 会被 current.json 复活成"仍已应用"。
		stateErr = a.ensureState(p.ID)
		if stateErr != nil {
			// current.json 损坏不该阻止"停止"这条逃生路径，但要让后续操作重新尝试回填，
			// 而不是永久沿用这个失败结论。
			delete(a.loaded, p.ID)
		}
		for _, c := range cmds {
			res, err := a.ex.Run(ctx, c)
			if err != nil {
				runErr = fmt.Errorf("down %v: %w", c.Argv, err)
				return
			}
			if res.ExitCode != 0 {
				runErr = fmt.Errorf("down %v: exit %d: %s", c.Argv, res.ExitCode, summarizeStderr(res.Stderr))
				return
			}
		}
		// 接口已 down：磁盘上的配置还在，但"已应用"这件事不再成立。
		delete(a.applied, p.ID)
		// 持久化"已停止"：last 保留（它仍是磁盘上那份配置，Rollback 理应还能回到上一代），
		// applied=false 让重启后的 Apply 不会误判幂等而静默跳过。
		if prev, ok := a.last[p.ID]; ok {
			if err := a.persistCurrent(p.ID, prev, false); err != nil {
				runErr = fmt.Errorf("stop %s: interface down but persisting current state failed: %w", p.ID, err)
			}
		} else if err := a.snap.RemoveCurrent(p.ID); err != nil {
			// 没有任何已知计划：truthful 的状态就是"没有当前计划"。
			runErr = fmt.Errorf("stop %s: interface down but clearing current state failed: %w", p.ID, err)
		}
	}()
	if stateErr != nil {
		a.logger().Warn("stop: persisted current state is unusable; the down command was still issued",
			"profile_id", p.ID, "error", stateErr.Error())
	}
	return runErr
}

// Rollback 恢复到最近一代快照，并把它作为新的"已应用状态"。
//
// 恢复后 applied 与 last 都指向被恢复的那一代（否则紧接着的 Apply 会把"当前状态"
// 误判成"已经应用过"，或者在取快照时把更新的内容当成"上一代"），并把结果写回
// current.json —— 重启后仍必须认得这一代（F1）。
//
// 读盘与提交在同一个临界区里（F2）：LoadLatest 与"写 applied/last/current.json"
// 若是分开的，并发 Apply 可以在两者之间落新一代，回滚就会停在非最新代。
//
// 第六条不变式（合入前修复 F1）：**回滚必须尊重"接口已停"这个事实**。current.json 的
// Applied=false 表示用户先停后回滚；此时被恢复那一代的 `wg syncconf` 无接口可改，
// 必须换成 `wg-quick up`（见 adjustForDownState），否则回滚恒定 502。
func (a *Applier) Rollback(ctx context.Context, profileID string) (Plan, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return Plan{}, err
	}
	// 刻意不调 ensureState：回滚是 current.json 损坏时的逃生路径，
	// 它不依赖那份文件（真相在快照目录里），成功后会把 current.json 修好。
	prev, err := a.snap.LoadLatest(profileID)
	if err != nil {
		// ErrNoSnapshot / ErrSnapshotCorrupt 原样上抛（T15 分别映射 409 / 502）。
		return Plan{}, err
	}
	// 接口已被停用（current.json 的 Applied=false）时，被恢复的那一代命令可能是
	// `wg syncconf` —— 它只改**已存在的**接口。原样重放必然失败并回 502，用户看到的是
	// "回滚失败"而不是"配置回去了"。这里把它换成 `wg-quick up`（重建接口）。
	down := a.interfaceDown(profileID)
	replay, replaced := adjustForDownState(prev, down)
	if err := a.writeAndRun(ctx, replay); err != nil {
		if down && !replaced && hasSyncconf(prev) {
			// 推不出 wg-quick 的目标路径：保持原命令（不猜路径），但必须说明为什么没适配。
			return Plan{}, fmt.Errorf("rollback %s: 接口已停用，但无法从计划推导出 wg-quick 的配置路径，已按原命令（wg syncconf）重放: %w", profileID, err)
		}
		return Plan{}, fmt.Errorf("rollback %s: %w", profileID, err)
	}
	// 替换过命令时，prev 必须是**真正执行的那一份**：applied/last 与 current.json 都指向它，
	// 否则下一次 Apply 的幂等判断会拿一个从未执行过的哈希作比较。
	prev = replay
	a.applied[profileID] = prev.Hash
	a.last[profileID] = prev
	if m := a.snap.MaxGen(profileID); m > a.seq[profileID] {
		a.seq[profileID] = m
	}
	a.loaded[profileID] = nil // 回滚成功即修复了 current.json，丢掉"损坏"的记忆
	if err := a.persistCurrent(profileID, prev, true); err != nil {
		return Plan{}, fmt.Errorf("rollback %s: restored on disk but persisting current state failed: %w", profileID, err)
	}
	return prev, nil
}

// SnapshotDir 返回该实例的快照目录（`<root>/<profileID>`）。
//
// 导出给上层（API 的删除路径）用它清理孤儿快照：快照里有上一代配置与私钥，
// 实例删掉之后它们不该继续躺在磁盘上。刻意**不让**调用方自己拼路径 —— 布局只属于
// control 包（见 SnapshotStore.InstanceDir），两处各写一份就会漂移。
func (a *Applier) SnapshotDir(profileID string) (string, error) {
	return a.snap.InstanceDir(profileID)
}

// interfaceDown 报告"该实例的接口此刻是否已经被停掉"。
//
// 真相来自 current.json 的 Applied（Stop 会把它写成 false，见 SnapshotStore.SaveCurrent）。
// 读不到或是损坏时保守地返回 false —— 也就是**不做**任何命令替换：此时"接口还在"与
// "接口已停"都可能成立，而猜错的两种代价不对称：
//   - 猜成已停（换成 wg-quick up）会在接口仍然存在时把它拆掉重建，打断全部已有连接；
//   - 猜成还在（保留 syncconf）最多换来一次命令失败，错误串里能看到真实原因。
func (a *Applier) interfaceDown(profileID string) bool {
	cur, err := a.snap.LoadCurrent(profileID)
	if err != nil {
		return false
	}
	return !cur.Applied
}

// downStateRebuildTimeout 是"接口已停后用 wg-quick up 重建"的命令超时。
//
// 与驱动在 Generation==0 时生成的那条 up 命令同一个量级（wg-quick 要建接口、配地址、
// 跑 DNS/ip 钩子，30s 是留了余量的）。常量在本包重复一份而不是从驱动导入，是因为
// 驱动按协议区分超时，而这里是"重放时的执行策略"，不应反向依赖某个驱动的私有常量。
const downStateRebuildTimeout = 30 * time.Second

// adjustForDownState 把"接口已停（down=true）时要重放的命令"适配到真实状态。
//
// 只做一件事：把 `wg syncconf <iface> <stripped>` 换成 `wg-quick up <conf>`。
// syncconf 只更新**已存在**接口的对端表；接口 already down 时它必然失败（找不到设备），
// 而 wg-quick up 会重新建接口、配地址（Table=off 仍然不写路由）。
//
// wg-quick 的目标配置**不靠拼字符串推导**，而是在这份计划自己的文件里找 basename 等于
// `<iface>.conf` 的那一份（wg-quick 正是用 basename 决定接口名，两者必须一致）。
// 找不到就整份保持原样并返回 replaced=false，由调用方把"无法适配"写进错误 ——
// 绝不猜一个路径去动别人的接口。
//
// 替换后必须重算 Hash：计划的所有完整性校验（快照 meta.json / current.json）都要求
// "哈希能从内容重算出来"。内容变了而哈希没变，下一次启动会把这份状态判成损坏。
//
// 纯函数：只读取入参，返回新 Plan（入参不被修改）。
func adjustForDownState(plan Plan, down bool) (Plan, bool) {
	if !down || !hasSyncconf(plan) {
		return plan, false
	}
	cmds := make([]exec.Command, 0, len(plan.Artifacts.Commands))
	for _, c := range plan.Artifacts.Commands {
		if !isSyncconfCmd(c.Argv) {
			cmds = append(cmds, c)
			continue
		}
		confPath, ok := confPathForSyncconf(plan, c.Argv)
		if !ok {
			// 全有或全无：一半替换的命令序列比"完全不替换"更难推理。
			return plan, false
		}
		cmds = append(cmds, exec.Command{
			Argv:    []string{"/usr/bin/wg-quick", "up", confPath},
			Timeout: downStateRebuildTimeout,
		})
	}
	out := plan
	out.Artifacts = plan.Artifacts
	out.Artifacts.Commands = cmds
	h, err := artifactsHash(out.Artifacts)
	if err != nil {
		return plan, false // 算不出哈希就不替换：宁可让原命令失败，也不制造一份自相矛盾的计划
	}
	out.Hash = h
	return out, true
}

// hasSyncconf 报告计划里是否有 `wg syncconf` 命令。
func hasSyncconf(plan Plan) bool {
	for _, c := range plan.Artifacts.Commands {
		if isSyncconfCmd(c.Argv) {
			return true
		}
	}
	return false
}

// isSyncconfCmd 判定一条命令是否是 `wg syncconf …`。
//
// 用 path.Base 比较程序名：同一份二进制可能被写成 /usr/bin/wg 或 /usr/sbin/wg，
// 而 `wg-quick`/`wg` 必须区分开（base("…/wg-quick") != "wg"）。
func isSyncconfCmd(argv []string) bool {
	if len(argv) < 2 {
		return false
	}
	return path.Base(argv[0]) == "wg" && argv[1] == "syncconf"
}

// confPathForSyncconf 在计划自身的文件里找出 `wg-quick up` 该加载的那份配置。
//
// 判据是 basename == `<iface>.conf`（iface 取自 `wg syncconf <iface> …` 的第二个参数）：
// 这是驱动既有的落盘布局（ConfPath 的 basename 就是接口名），而不是新约定的命名。
func confPathForSyncconf(plan Plan, argv []string) (string, bool) {
	if len(argv) < 3 {
		return "", false
	}
	iface := argv[2]
	if iface == "" {
		return "", false
	}
	want := iface + ".conf"
	for _, f := range plan.Artifacts.Files {
		if path.Base(f.Path) == want {
			return f.Path, true
		}
	}
	return "", false
}
