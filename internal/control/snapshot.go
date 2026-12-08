package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/driver"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

var (
	// ErrNoSnapshot 表示该实例从未有过可回滚的快照（T15 映射 409）。
	ErrNoSnapshot = errors.New("no snapshot available")

	// ErrSnapshotCorrupt 表示快照目录存在、但内容不可用（meta 坏、身份不符、
	// 内容与声明的哈希不符）。
	//
	// 刻意与 ErrNoSnapshot 分开：前者是"本来就没有可回滚的东西"，后者是
	// "我们自己的数据坏了"。两者的运维动作完全不同（等下一次变更 vs 查磁盘/查篡改），
	// 合并成一个错误会让损坏被当成"没快照"而静默降级。
	ErrSnapshotCorrupt = errors.New("snapshot is corrupt")
)

const (
	metaFile    = "meta.json"
	currentFile = "current.json"
)

// snapshotIDRe 限定 profileID 可以安全地作为单一目录分量。
//
// 快照根是 <snapRoot>/<profileID>/<gen>/meta.json：profileID 若含 `/`、`.`，
// `../..` 这类值就能让回滚读到 / 写到快照根之外。这里不改用 wireguard 的
// 8..32 位校验：快照层是协议无关的（P2 还有 openvpn/ikev2 的实例），
// 只保证"路径分量安全"这一条，形状由各协议驱动自己负责。
var snapshotIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func validSnapshotID(id string) bool { return snapshotIDRe.MatchString(id) }

// snapshotMeta 是快照的落盘结构（meta.json）。
//
// 它必须足以**重放**一次变更，而不只是"记得有这么一次变更"：因此保存文件内容
// （driver.File 含 Data/Mode）与命令的完整 argv/超时/stdin，不保存 Warnings
// （告警不是副作用，也不参与 plan hash）。
//
// 安全：文件内容是配置（WireGuard 私钥在其中），所以 meta.json 落 0600、目录 0700，
// 与 /etc/fnosvpn/profiles 下的配置文件同一敏感级别。
type snapshotMeta struct {
	ProfileID string            `json:"profile_id"`
	Gen       int64             `json:"gen"`
	Hash      string            `json:"hash"`
	Files     []driver.File     `json:"files"`
	Commands  []snapshotCommand `json:"commands"`
	// CreatedAt 是被快照的那份计划的生成时间；SavedAt 是快照自身的落盘时间。
	// 两者都保留：回滚后 Plan.CreatedAt 仍应是"计划被生成"的时刻，而不是快照时刻。
	CreatedAt time.Time `json:"created_at"`
	SavedAt   time.Time `json:"saved_at"`
}

type snapshotCommand struct {
	Argv    []string `json:"argv"`
	Timeout int64    `json:"timeout_ns"`
	Stdin   []byte   `json:"stdin,omitempty"`
}

// currentMeta 是"当前已应用的计划"（`current.json`）的落盘结构。
//
// 为什么需要它：Applier 的 applied/last/seq 是进程内状态，进程重启就没了。没有
// 这份文件时，重启后的第一次 Apply **不知道"上一代"是什么**，于是不取快照，
// Rollback 只能跳到更早一代、甚至 ErrNoSnapshot —— "上一代"语义在重启后失效。
//
// 它必须连同**完整产物**（Files/Commands）一起落盘：重启后要能把这一代固化进
// 快照目录（SnapshotStore.Save 需要 Files/Commands），否则回滚出来的只是哈希。
//
// Applied 记录"最后一次操作后接口是否处于已应用状态"：Stop 会把同一个计划写成
// applied=false（接口已 down，磁盘配置仍在）。少了这个标记，重启后 applied 会被
// 复活成"仍已应用"，下一次 Apply 就变成静默 no-op——以为起了，其实没起。
type currentMeta struct {
	ProfileID string            `json:"profile_id"`
	Hash      string            `json:"hash"`
	Seq       int64             `json:"seq"`
	Applied   bool              `json:"applied"`
	Files     []driver.File     `json:"files"`
	Commands  []snapshotCommand `json:"commands"`
	UpdatedAt time.Time         `json:"updated_at"`
}

// AppliedPlan 是 LoadCurrent 的读取结果。
//
// 导出它，是为了让 T15/T16 能直接回答"这个实例当前应用的是哪一代"——**不要**从
// Applier 的内存态读（那是进程内的，重启后就没了）。
type AppliedPlan struct {
	Plan      Plan
	Seq       int64
	Applied   bool
	UpdatedAt time.Time
}

// SnapshotStore 是快照目录的读写器。root 之下按 <profileID>/<gen>/ 分层。
type SnapshotStore struct{ root string }

func NewSnapshotStore(root string) *SnapshotStore { return &SnapshotStore{root: root} }

func (s *SnapshotStore) dir(profileID string, gen int64) string {
	return filepath.Join(filepath.Join(s.root, profileID), strconv.FormatInt(gen, 10))
}

// InstanceDir 返回该实例的快照目录（`<root>/<profileID>`），也就是"这一代/历史代"
// 全部元数据的父目录。
//
// 导出它的理由：删除实例时要整目录清掉（快照里是上一代配置，含私钥），而**路径布局
// 只属于本包**。让上层自己拼 `<root>/<id>` 就是把同一份规则写两处，迟早漂移
// （改一次布局，清理就会指向错误目录 —— 那是会静默删错东西的一类 bug）。
// 非法分量（`../`、`.`、空串）一律拒绝，不把不可信的字符串当路径。
func (s *SnapshotStore) InstanceDir(profileID string) (string, error) {
	if !validSnapshotID(profileID) {
		return "", fmt.Errorf("control: profile id %q is not a safe path component", profileID)
	}
	return filepath.Join(s.root, profileID), nil
}

// Save 把一份计划固化到 gen 代快照。
//
// 调用方（Applier）保证 gen 单调递增（见 seq/genFor）：快照目录**从不覆盖**，
// 因为"上一代"一旦被覆盖，回滚目标就变成了更新的内容——那是最难被发现的一类错误。
func (s *SnapshotStore) Save(profileID string, gen int64, plan Plan) error {
	if !validSnapshotID(profileID) {
		return fmt.Errorf("control: profile id %q is not a safe path component", profileID)
	}
	if gen < 1 {
		return fmt.Errorf("control: snapshot gen %d out of range (want >= 1)", gen)
	}
	d := s.dir(profileID, gen)
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	meta := snapshotMeta{
		ProfileID: profileID,
		Gen:       gen,
		Hash:      plan.Hash,
		Files:     append([]driver.File(nil), plan.Artifacts.Files...),
		CreatedAt: plan.CreatedAt,
		SavedAt:   time.Now().UTC(),
	}
	for _, c := range plan.Artifacts.Commands {
		meta.Commands = append(meta.Commands, snapshotCommand{
			Argv:    append([]string(nil), c.Argv...),
			Timeout: int64(c.Timeout),
			Stdin:   append([]byte(nil), c.Stdin...),
		})
	}
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return writeMetaFile(d, metaFile, raw)
}

// SaveCurrent 把"当前已应用的计划"写到 <root>/<profileID>/current.json。
//
// applied 表示接口此刻是否处于已应用状态（Stop 会写 false）；seq 是该实例已固化过的
// 最高快照代数，供重启后接着往下编号（不覆盖既有快照）。
func (s *SnapshotStore) SaveCurrent(profileID string, plan Plan, seq int64, applied bool) error {
	if !validSnapshotID(profileID) {
		return fmt.Errorf("control: profile id %q is not a safe path component", profileID)
	}
	if seq < 0 {
		return fmt.Errorf("control: snapshot seq %d out of range (want >= 0)", seq)
	}
	dir := filepath.Join(s.root, profileID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	meta := currentMeta{
		ProfileID: profileID,
		Hash:      plan.Hash,
		Seq:       seq,
		Applied:   applied,
		Files:     append([]driver.File(nil), plan.Artifacts.Files...),
		UpdatedAt: time.Now().UTC(),
	}
	for _, c := range plan.Artifacts.Commands {
		meta.Commands = append(meta.Commands, snapshotCommand{
			Argv:    append([]string(nil), c.Argv...),
			Timeout: int64(c.Timeout),
			Stdin:   append([]byte(nil), c.Stdin...),
		})
	}
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return writeMetaFile(dir, currentFile, raw)
}

// RemoveCurrent 删除 current.json（"从未应用过"的状态）。目标不存在视为成功。
func (s *SnapshotStore) RemoveCurrent(profileID string) error {
	if !validSnapshotID(profileID) {
		return fmt.Errorf("control: profile id %q is not a safe path component", profileID)
	}
	if err := os.Remove(s.currentPath(profileID)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// LoadCurrent 读取"当前已应用的计划"。
//
// 三种出口：
//   - 没有 current.json（从未应用过 / 已删除）→ ErrNoSnapshot，调用方视为"无历史状态"；
//   - 文件存在但坏掉（截断、身份不符、哈希与内容不符）→ ErrSnapshotCorrupt。
//     **不**当成"没有"，否则损坏会被静默忽略：调用方会以为"从没应用过"而重新取一代，
//     回滚历史就此错位；
//   - 正常 → AppliedPlan。
func (s *SnapshotStore) LoadCurrent(profileID string) (AppliedPlan, error) {
	if !validSnapshotID(profileID) {
		return AppliedPlan{}, fmt.Errorf("%w: profile id %q is not a safe path component", ErrNoSnapshot, profileID)
	}
	raw, err := os.ReadFile(s.currentPath(profileID))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return AppliedPlan{}, ErrNoSnapshot
		}
		return AppliedPlan{}, fmt.Errorf("%w: reading %s: %v", ErrSnapshotCorrupt, currentFile, err)
	}
	var meta currentMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return AppliedPlan{}, fmt.Errorf("%w: %s: %v", ErrSnapshotCorrupt, currentFile, err)
	}
	if meta.ProfileID != profileID {
		return AppliedPlan{}, fmt.Errorf("%w: %s identity mismatch (claims %q)", ErrSnapshotCorrupt, currentFile, meta.ProfileID)
	}
	plan := Plan{
		ProfileID: meta.ProfileID,
		Hash:      meta.Hash,
		Artifacts: driver.Artifacts{Files: meta.Files},
	}
	for _, c := range meta.Commands {
		plan.Artifacts.Commands = append(plan.Artifacts.Commands, exec.Command{
			Argv:    c.Argv,
			Timeout: time.Duration(c.Timeout),
			Stdin:   c.Stdin,
		})
	}
	// 与快照同一套完整性校验：哈希必须能从内容重算出来。
	h, err := artifactsHash(plan.Artifacts)
	if err != nil {
		return AppliedPlan{}, fmt.Errorf("%w: %s: %v", ErrSnapshotCorrupt, currentFile, err)
	}
	if meta.Hash == "" || h != meta.Hash {
		return AppliedPlan{}, fmt.Errorf("%w: %s content hashes to %s but claims %s", ErrSnapshotCorrupt, currentFile, h, meta.Hash)
	}
	return AppliedPlan{Plan: plan, Seq: meta.Seq, Applied: meta.Applied, UpdatedAt: meta.UpdatedAt}, nil
}

func (s *SnapshotStore) currentPath(profileID string) string {
	return filepath.Join(filepath.Join(s.root, profileID), currentFile)
}

// writeMetaFile 以"临时文件 → fsync → rename → 目录 fsync"落盘一份元数据。
//
// 快照是回滚的唯一数据源，current.json 是"上一代"的唯一数据源：掉电留下半份
// JSON 等于把其中一半能力打掉。这里直接写盘而不是走 exec.Executor，是因为
// 快照元数据属于 Executor 契约明确豁免的一类 I/O（见本任务硬约束 1）。
func writeMetaFile(dir, name string, raw []byte) error {
	tmp, err := os.CreateTemp(dir, ".meta-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // rename 成功后是 no-op
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(dir, name)); err != nil {
		return err
	}
	return syncDir(dir)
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

// LoadLatest 返回该实例最近一代快照。
//
// 两种"没有"必须被区分开：
//   - 目录不存在 / 从没写过任何一代 → ErrNoSnapshot（回滚不得静默成功）；
//   - 某一代的 meta.json 存在但坏掉 / 身份不符 / 内容与哈希不符 → ErrSnapshotCorrupt。
//
// 唯一的例外是"目录建了但 meta.json 没写成"（写盘途中崩溃的窗口）：此时跳过该代、
// 退到更早一代。这不是静默降级——它仍然回到了一个真实存在且自洽的状态；
// 而**损坏**的 meta 绝不回退（把用户悄悄带到一个更老的配置里，比报错危险得多）。
func (s *SnapshotStore) LoadLatest(profileID string) (Plan, error) {
	if !validSnapshotID(profileID) {
		// fail-closed：不给非法 ID 任何读盘机会，也不假装"读过但没有"。
		return Plan{}, fmt.Errorf("%w: profile id %q is not a safe path component", ErrNoSnapshot, profileID)
	}
	gens := s.gens(profileID)
	for i := len(gens) - 1; i >= 0; i-- {
		plan, err := s.load(profileID, gens[i])
		if errors.Is(err, fs.ErrNotExist) {
			continue // 崩溃窗口：这一代没写成，用更早的一代
		}
		return plan, err
	}
	return Plan{}, ErrNoSnapshot
}

// load 读取指定代数的快照，并做完整性校验（哈希必须能从内容重算出来）。
func (s *SnapshotStore) load(profileID string, gen int64) (Plan, error) {
	if !validSnapshotID(profileID) || gen < 1 {
		return Plan{}, fmt.Errorf("control: invalid snapshot path (%q, %d)", profileID, gen)
	}
	raw, err := os.ReadFile(filepath.Join(s.dir(profileID, gen), metaFile))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Plan{}, err // 交给 LoadLatest 决定是否回退到更早一代
		}
		return Plan{}, fmt.Errorf("%w: gen %d: reading %s: %v", ErrSnapshotCorrupt, gen, metaFile, err)
	}
	var meta snapshotMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return Plan{}, fmt.Errorf("%w: gen %d: %s: %v", ErrSnapshotCorrupt, gen, metaFile, err)
	}
	if meta.ProfileID != profileID || meta.Gen != gen {
		return Plan{}, fmt.Errorf("%w: gen %d: identity mismatch (meta claims %q/%d)", ErrSnapshotCorrupt, gen, meta.ProfileID, meta.Gen)
	}
	plan := Plan{
		ProfileID: meta.ProfileID,
		Hash:      meta.Hash,
		CreatedAt: meta.CreatedAt,
		Artifacts: driver.Artifacts{Files: meta.Files},
	}
	for _, c := range meta.Commands {
		plan.Artifacts.Commands = append(plan.Artifacts.Commands, exec.Command{
			Argv:    c.Argv,
			Timeout: time.Duration(c.Timeout),
			Stdin:   c.Stdin,
		})
	}
	// 完整性：哈希必须能从快照内容重算出来。否则回滚会"静默还原一份内容与
	// 声明不符的配置"——伪造/损坏的快照正是这样最不容易被发现。
	h, err := artifactsHash(plan.Artifacts)
	if err != nil {
		return Plan{}, fmt.Errorf("%w: gen %d: %v", ErrSnapshotCorrupt, gen, err)
	}
	if meta.Hash == "" || h != meta.Hash {
		return Plan{}, fmt.Errorf("%w: gen %d: content hashes to %s but meta claims %s", ErrSnapshotCorrupt, gen, h, meta.Hash)
	}
	return plan, nil
}

// MaxGen 返回该实例已落盘的最高代数（没有任何一代时返回 0）。
//
// Applier 用它给 seq「播种」：进程重启后 seq 从 0 开始，若直接 seq+1 就会用
// 新内容覆盖上一轮进程留下的第 1 代快照。
func (s *SnapshotStore) MaxGen(profileID string) int64 {
	gens := s.gens(profileID)
	if len(gens) == 0 {
		return 0
	}
	return gens[len(gens)-1]
}

// gens 返回该实例所有合法代数，升序。
func (s *SnapshotStore) gens(profileID string) []int64 {
	if !validSnapshotID(profileID) {
		return nil
	}
	entries, err := os.ReadDir(filepath.Join(s.root, profileID))
	if err != nil {
		return nil
	}
	out := make([]int64, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		gen, err := strconv.ParseInt(e.Name(), 10, 64)
		if err != nil || gen < 1 {
			continue // 非代数目录（如临时目录/手工文件）一律忽略
		}
		out = append(out, gen)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
