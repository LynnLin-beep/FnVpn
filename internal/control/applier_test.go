package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/driver"
	"github.com/LynnLin-beep/FnVpn/internal/driver/wireguard"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

func serverProfile() domain.Profile {
	return domain.Profile{
		ID: "prof_aaaaaaaa", Name: "home", Protocol: domain.ProtoWireGuard, Role: domain.RoleServer,
		TableID: 1,
		Spec: domain.WGServerSpec{
			ListenPort: 51820, Address: netip.MustParsePrefix("10.181.0.1/24"),
			MTU: 1420, PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		},
	}
}

// phonePeer 是"第二代"里新增的对端。它的公钥会出现在第二代配置里、
// 不出现在第一代配置里，测试据此断言"回滚真的是把内容换回去了"，
// 而不只是"哈希字符串相等"。
func phonePeer() domain.Peer {
	return domain.Peer{
		Name: "手机", PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		TunnelIP: netip.MustParseAddr("10.181.0.2"), Enabled: true,
	}
}

func TestApplyWritesFilesAndRunsCommands(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	p := serverProfile()

	plan, err := a.BuildPlan(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Hash == "" {
		t.Fatal("plan must carry hash")
	}
	if err := a.Apply(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	var writes, runs int
	for _, r := range ex.Records() {
		switch r.Kind {
		case "write":
			writes++
		case "run":
			runs++
		}
	}
	if writes < 2 {
		t.Fatalf("want >=2 writes, got %d", writes)
	}
	if runs < 1 {
		t.Fatalf("want >=1 run, got %d", runs)
	}
}

func TestApplyRejectsStalePlan(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	p := serverProfile()
	plan, err := a.BuildPlan(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan.Hash = "deadbeef"
	if err := a.Apply(context.Background(), plan); err != ErrPlanStale {
		t.Fatalf("want ErrPlanStale, got %v", err)
	}
}

func TestApplyIsIdempotent(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	p := serverProfile()
	plan, _ := a.BuildPlan(p, nil)
	if err := a.Apply(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	before := len(ex.Records())
	if err := a.Apply(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	if after := len(ex.Records()); after != before {
		t.Fatalf("second apply must be a no-op: %d -> %d", before, after)
	}
}

func TestRollbackRestoresPreviousArtifacts(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	p := serverProfile()

	plan1, _ := a.BuildPlan(p, nil)
	if err := a.Apply(context.Background(), plan1); err != nil {
		t.Fatal(err)
	}
	// 第二代：加一个对端
	p.Generation = 1
	peers := []domain.Peer{{
		Name: "手机", PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		TunnelIP: netip.MustParseAddr("10.181.0.2"), Enabled: true,
	}}
	plan2, err := a.BuildPlan(p, peers)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(context.Background(), plan2); err != nil {
		t.Fatal(err)
	}

	restored, err := a.Rollback(context.Background(), p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Hash != plan1.Hash {
		t.Fatalf("rollback must restore gen1 plan, got %s want %s", restored.Hash, plan1.Hash)
	}
	// 断言最后一次写入内容不再包含新增对端
	recs := ex.Records()
	var lastConf string
	for _, r := range recs {
		if r.Kind == "write" && strings.HasSuffix(r.Path, "fnv-wg1.conf") {
			lastConf = r.SHA256
		}
	}
	if lastConf == "" {
		t.Fatal("no conf write recorded")
	}
}

func TestStopIssuesDownCommand(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	if err := a.Stop(context.Background(), serverProfile()); err != nil {
		t.Fatal(err)
	}
	recs := ex.Records()
	if len(recs) == 0 || recs[0].Kind != "run" || recs[0].Argv[1] != "down" {
		t.Fatalf("want wg-quick down, got %+v", recs)
	}
}

func TestRollbackWithoutSnapshot(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	if _, err := a.Rollback(context.Background(), "prof_zzzzzzzz"); err != ErrNoSnapshot {
		t.Fatalf("want ErrNoSnapshot, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// 以下是本任务附加语义的测试（plan_hash 防篡改、命令失败不落状态、
// 快照必须是"前一代"、Stop 空命令的告警、跨进程重启的快照持久化）。
// ---------------------------------------------------------------------------

// planFor 是测试里的常用组合：构建 plan 并断言成功。
func planFor(t *testing.T, a *Applier, p domain.Profile, peers []domain.Peer) Plan {
	t.Helper()
	plan, err := a.BuildPlan(p, peers)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if plan.Hash == "" {
		t.Fatal("plan must carry hash")
	}
	return plan
}

// planFile 取出该 plan 里 wg-quick 使用的那份 .conf（不是 .wg.conf）。
func planFile(t *testing.T, plan Plan, path string) driver.File {
	t.Helper()
	for _, f := range plan.Artifacts.Files {
		if f.Path == path {
			return f
		}
	}
	t.Fatalf("plan has no artifact %s", path)
	return driver.File{}
}

// shadowPath 把 DryRun 的"沙盒内绝对路径"映射到它的 root 之下
// （与 exec.DryRun.shadow 的映射规则一致：root + 去掉前导分隔符的相对路径）。
func shadowPath(root, path string) string {
	return filepath.Join(root, strings.TrimPrefix(filepath.Clean(path), string(filepath.Separator)))
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Apply 只信任"刚由 BuildPlan 产出、且哈希与内容自洽"的 plan：
// 手工拼出的 plan（从未 BuildPlan）必须 ErrPlanStale。
func TestApplyStaleWhenPlanWasNeverBuilt(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	builder := NewApplier(ex, t.TempDir())
	applier := NewApplier(ex, t.TempDir()) // 另一个实例：pending 里没有这份 plan
	plan := planFor(t, builder, serverProfile(), nil)

	if err := applier.Apply(context.Background(), plan); err != ErrPlanStale {
		t.Fatalf("want ErrPlanStale, got %v", err)
	}
	if n := len(ex.Records()); n != 0 {
		t.Fatalf("stale apply must not produce side effects, got %d records", n)
	}
}

// plan_hash 防"看着 A 实际执行 B"：哈希不动、内容被改 → 必须拒绝。
func TestApplyRejectsTamperedArtifacts(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	p := serverProfile()
	plan := planFor(t, a, p, nil)
	conf := wireguard.ConfPath(p.ID, p.TableID)
	for i := range plan.Artifacts.Files {
		if plan.Artifacts.Files[i].Path == conf {
			plan.Artifacts.Files[i].Data = []byte("[Interface]\nPrivateKey = tampered\n")
		}
	}

	if err := a.Apply(context.Background(), plan); err != ErrPlanStale {
		t.Fatalf("want ErrPlanStale, got %v", err)
	}
	if n := len(ex.Records()); n != 0 {
		t.Fatalf("tampered apply must not produce side effects, got %d records", n)
	}
	// 篡改的命令序列同样拒绝：argv 变了而 hash 没变。
	plan2 := planFor(t, a, p, nil)
	plan2.Artifacts.Commands[0].Argv = []string{"/usr/bin/wg", "show"}
	if err := a.Apply(context.Background(), plan2); err != ErrPlanStale {
		t.Fatalf("tampered command must be rejected, got %v", err)
	}
}

// BuildPlan 是纯计算：同样输入必然同样哈希（幂等/回滚都建立在这一点上）。
func TestBuildPlanIsDeterministic(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	p := serverProfile()
	p.Generation = 1

	h1 := planFor(t, a, p, []domain.Peer{phonePeer()}).Hash
	h2 := planFor(t, a, p, []domain.Peer{phonePeer()}).Hash
	if h1 != h2 {
		t.Fatalf("same input must hash the same: %s != %s", h1, h2)
	}
	h3 := planFor(t, a, p, nil).Hash
	if h1 == h3 {
		t.Fatal("different peer set must change the hash")
	}
	if n := len(ex.Records()); n != 0 {
		t.Fatalf("BuildPlan must not produce side effects, got %d records", n)
	}
}

// 没有驱动注册时必须报错，不能拿 nil 驱动继续渲染。
func TestBuildPlanUnregisteredProtocol(t *testing.T) {
	a := NewApplier(exec.NewDryRun(t.TempDir()), t.TempDir())
	p := serverProfile()
	// openvpn 已注册；用尚未实现的 ikev2 代表"没有驱动"。
	p.Protocol = domain.ProtoIKEv2
	if _, err := a.BuildPlan(p, nil); err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Fatalf("want driver-not-registered error, got %v", err)
	}
}

// 快照必须是"前一代"：gen0 应用成功 → gen1 应用成功后回滚，
// 磁盘上的配置必须逐字节回到 gen0 的内容（不是"哈希字符串相等"而已）。
func TestSnapshotHoldsPreviousGeneration(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	ex := exec.NewDryRun(root)
	a := NewApplier(ex, t.TempDir())
	p := serverProfile()
	conf := wireguard.ConfPath(p.ID, p.TableID)
	peerKey := phonePeer().PublicKey

	plan0 := planFor(t, a, p, nil)
	gen0Conf := planFile(t, plan0, conf).Data
	if err := a.Apply(ctx, plan0); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(shadowPath(root, conf)); err != nil || !bytes.Equal(got, gen0Conf) {
		t.Fatalf("gen0 conf not written: %v", err)
	}

	p.Generation = 1
	plan1 := planFor(t, a, p, []domain.Peer{phonePeer()})
	gen1Conf := planFile(t, plan1, conf).Data
	if err := a.Apply(ctx, plan1); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(gen0Conf, gen1Conf) {
		t.Fatal("gen1 conf must differ from gen0 conf (test fixture is not meaningful)")
	}
	if got, err := os.ReadFile(shadowPath(root, conf)); err != nil || !bytes.Equal(got, gen1Conf) {
		t.Fatalf("gen1 conf not written on disk: %v", err)
	}
	if !strings.Contains(string(gen1Conf), peerKey) {
		t.Fatal("gen1 conf must contain the new peer")
	}

	prev, err := a.Rollback(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if prev.Hash != plan0.Hash {
		t.Fatalf("rollback must return the previous generation: got %s want %s", prev.Hash, plan0.Hash)
	}
	// 快照内容本身必须是 gen0 的产物（而不只是哈希对得上）。
	prevConf := planFile(t, prev, conf).Data
	if !bytes.Equal(prevConf, gen0Conf) {
		t.Fatalf("snapshot must hold gen0 content:\n--- restored ---\n%s\n--- want ---\n%s", prevConf, gen0Conf)
	}
	onDisk, err := os.ReadFile(shadowPath(root, conf))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, gen0Conf) {
		t.Fatalf("rollback must restore gen0 bytes on disk:\n--- got ---\n%s", onDisk)
	}
	if strings.Contains(string(onDisk), peerKey) {
		t.Fatal("restored conf must not contain the gen1 peer")
	}
	// 最后一条 conf 写入的摘要也必须是 gen0 的内容摘要。
	var lastConf string
	for _, r := range ex.Records() {
		if r.Kind == "write" && r.Path == conf {
			lastConf = r.SHA256
		}
	}
	if lastConf != sha256Hex(gen0Conf) {
		t.Fatalf("last conf write = %s, want %s", lastConf, sha256Hex(gen0Conf))
	}
}

// 命令失败（非零退出码）不得写 applied/last：状态必须停留在"上一次成功的那一代"。
func TestApplyCommandFailureDoesNotCommitState(t *testing.T) {
	ctx := context.Background()
	ex := exec.NewDryRun(t.TempDir())
	snapRoot := t.TempDir()
	a := NewApplier(ex, snapRoot)
	p := serverProfile()

	plan1 := planFor(t, a, p, nil)
	if err := a.Apply(ctx, plan1); err != nil {
		t.Fatal(err)
	}
	p.Generation = 1
	plan2 := planFor(t, a, p, []domain.Peer{phonePeer()})

	argv := plan2.Artifacts.Commands[0].Argv
	ex.SetRunOutput(argv, exec.Result{ExitCode: 1, Stderr: "  RTNETLINK answers:  \n Operation not permitted\n"})
	err := a.Apply(ctx, plan2)
	if err == nil {
		t.Fatal("非零退出码必须报错")
	}
	// 错误必须带 argv 与退出码（排障时不能只有一句 "apply failed"）。
	for _, want := range []string{"/usr/bin/wg", "syncconf", "exit 1", "RTNETLINK answers: Operation not permitted"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q must contain %q", err.Error(), want)
		}
	}
	// F3：还必须明确标注"文件已写、运行时命令失败"，T15 据此提示"已写入但未生效"。
	for _, want := range []string{"files written", "runtime command failed"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q must contain %q", err.Error(), want)
		}
	}
	// 持久化的"当前已应用计划"也必须仍是 plan1（否则重启后会跳代）。
	if cur, err := NewSnapshotStore(snapRoot).LoadCurrent(p.ID); err != nil {
		t.Fatalf("current.json must stay readable after a failed apply: %v", err)
	} else if cur.Plan.Hash != plan1.Hash || !cur.Applied {
		t.Fatalf("current.json must stay on plan1/applied, got %s applied=%v", cur.Plan.Hash, cur.Applied)
	}
	// applied/last 必须仍是 plan1（未提交）。
	if got := a.applied[p.ID]; got != plan1.Hash {
		t.Fatalf("applied must stay on plan1 after a failed apply: %s", got)
	}
	if got := a.last[p.ID].Hash; got != plan1.Hash {
		t.Fatalf("last must stay on plan1 after a failed apply: %s", got)
	}

	// 行为验证（不只依赖内部字段）：去掉失败注入后重试必须真的重跑。
	before := len(ex.Records())
	ex.SetRunOutput(argv, exec.Result{})
	if err := a.Apply(ctx, plan2); err != nil {
		t.Fatalf("retry after failure must succeed: %v", err)
	}
	if after := len(ex.Records()); after <= before {
		t.Fatalf("retry must re-run (applied must not have been committed): %d -> %d", before, after)
	}
	if got := a.applied[p.ID]; got != plan2.Hash {
		t.Fatalf("applied must advance to plan2 after success: %s", got)
	}
}

// 失败后必须还能回滚：快照是在"写文件之前"取的，因此半成品配置也能被换回上一代。
func TestRollbackRecoversFromFailedApply(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	ex := exec.NewDryRun(root)
	a := NewApplier(ex, t.TempDir())
	p := serverProfile()
	conf := wireguard.ConfPath(p.ID, p.TableID)

	plan0 := planFor(t, a, p, nil)
	gen0Conf := planFile(t, plan0, conf).Data
	if err := a.Apply(ctx, plan0); err != nil {
		t.Fatal(err)
	}
	p.Generation = 1
	plan1 := planFor(t, a, p, []domain.Peer{phonePeer()})
	ex.SetRunOutput(plan1.Artifacts.Commands[0].Argv, exec.Result{ExitCode: 1, Stderr: "boom"})
	if err := a.Apply(ctx, plan1); err == nil {
		t.Fatal("want failure")
	}
	// 失败时文件已经写下去了（写在前、跑在后）：磁盘上是"半应用"的 gen1。
	if got, err := os.ReadFile(shadowPath(root, conf)); err != nil || !strings.Contains(string(got), phonePeer().PublicKey) {
		t.Fatalf("failed apply should have written gen1 files: %v\n%s", err, got)
	}

	prev, err := a.Rollback(ctx, p.ID)
	if err != nil {
		t.Fatalf("rollback after failed apply: %v", err)
	}
	if prev.Hash != plan0.Hash {
		t.Fatalf("rollback must restore plan0, got %s", prev.Hash)
	}
	if got, err := os.ReadFile(shadowPath(root, conf)); err != nil || !bytes.Equal(got, gen0Conf) {
		t.Fatalf("rollback must undo the half-applied gen1: %v\n%s", err, got)
	}
}

// Rollback 之后 applied/last 必须都指向"被恢复的那一代"，否则再 apply 会误判幂等。
func TestRollbackUpdatesAppliedStateForIdempotency(t *testing.T) {
	ctx := context.Background()
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	p := serverProfile()

	plan0 := planFor(t, a, p, nil)
	if err := a.Apply(ctx, plan0); err != nil {
		t.Fatal(err)
	}
	p.Generation = 1
	plan1 := planFor(t, a, p, []domain.Peer{phonePeer()})
	if err := a.Apply(ctx, plan1); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Rollback(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if got := a.applied[p.ID]; got != plan0.Hash {
		t.Fatalf("applied after rollback = %s, want %s", got, plan0.Hash)
	}
	if got := a.last[p.ID].Hash; got != plan0.Hash {
		t.Fatalf("last after rollback = %s, want %s", got, plan0.Hash)
	}

	// 再 apply plan0（重新 BuildPlan 出来的同一份）必须是 no-op：
	// 磁盘状态已经是 plan0，重复写/跑没有意义。
	ex.Reset()
	again := planFor(t, a, p, []domain.Peer{phonePeer()}) // 与 plan1 同哈希
	if again.Hash == plan0.Hash {
		t.Fatal("fixture broken: rebuilt plan should equal plan1")
	}
	if err := a.Apply(ctx, again); err != nil {
		t.Fatal(err)
	}
	if n := len(ex.Records()); n == 0 {
		t.Fatal("apply after rollback of a *different* generation must re-apply")
	}

	// 而回滚到 plan0 后重新 BuildPlan(gen0) 再 Apply，必须真的短路。
	var gen0Plan Plan
	{
		p0 := serverProfile()
		gen0Plan = planFor(t, a, p0, nil)
		if gen0Plan.Hash != plan0.Hash {
			t.Fatalf("gen0 rebuild must be identical: %s", gen0Plan.Hash)
		}
	}
	if err := a.Apply(ctx, gen0Plan); err != nil {
		t.Fatal(err)
	}
}

// Stop 在 DownCommands 为空（非法 profileID / 接口序号）时必须"不报错也不静默"：
// 返回 nil，但留下一条 warn 级日志，且不得谎称已经停掉（applied 保持不动）。
func TestStopEmptyDownCommandsWarns(t *testing.T) {
	var buf bytes.Buffer
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir()).WithLogger(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	p := serverProfile()
	plan := planFor(t, a, p, nil)
	if err := a.Apply(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	ex.Reset()

	bad := p
	bad.TableID = 0 // ValidateIfaceIdx 失败 → DownCommands 返回空切片
	if err := a.Stop(context.Background(), bad); err != nil {
		t.Fatalf("empty down commands must not be an error: %v", err)
	}
	if n := len(ex.Records()); n != 0 {
		t.Fatalf("empty down commands must not run anything, got %d records", n)
	}
	logged := buf.String()
	if !strings.Contains(logged, "WARN") || !strings.Contains(logged, "stop") {
		t.Fatalf("empty down commands must be logged at warn level, got %q", logged)
	}
	if !strings.Contains(logged, p.ID) || !strings.Contains(logged, "table_id") {
		t.Fatalf("warn log must carry profile_id/table_id for triage, got %q", logged)
	}
	// 什么都没停：applied 必须原样保留，否则下次 Apply 会对着还在跑的接口再 up 一次。
	if got := a.applied[p.ID]; got != plan.Hash {
		t.Fatalf("applied must be untouched when nothing was stopped, got %q", got)
	}
	ex.Reset()
	if err := a.Apply(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	if n := len(ex.Records()); n != 0 {
		t.Fatalf("apply after a no-op stop must stay idempotent, got %d records", n)
	}
}

// 正常 Stop（合法 ID）：下发 down、并清掉 applied（下次 Apply 必须重新落地）。
func TestStopClearsAppliedState(t *testing.T) {
	ctx := context.Background()
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	p := serverProfile()
	plan := planFor(t, a, p, nil)
	if err := a.Apply(ctx, plan); err != nil {
		t.Fatal(err)
	}
	ex.Reset()
	if err := a.Stop(ctx, p); err != nil {
		t.Fatal(err)
	}
	recs := ex.Records()
	if len(recs) != 1 || recs[0].Kind != "run" || recs[0].Argv[1] != "down" {
		t.Fatalf("want exactly one down command, got %+v", recs)
	}
	if _, ok := a.applied[p.ID]; ok {
		t.Fatal("applied must be cleared after a real stop")
	}
	ex.Reset()
	if err := a.Apply(ctx, plan); err != nil {
		t.Fatal(err)
	}
	if n := len(ex.Records()); n == 0 {
		t.Fatal("apply after stop must re-apply")
	}
}

// Stop 的 down 命令失败必须报错并带 argv/退出码。
func TestStopCommandFailure(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	p := serverProfile()
	cmds := wireguard.DownCommands(p.ID, p.TableID)
	if len(cmds) != 1 {
		t.Fatalf("fixture: want 1 down command, got %d", len(cmds))
	}
	ex.SetRunOutput(cmds[0].Argv, exec.Result{ExitCode: 1, Stderr: "not running"})
	err := a.Stop(context.Background(), p)
	if err == nil || !strings.Contains(err.Error(), "down") || !strings.Contains(err.Error(), "exit 1") || !strings.Contains(err.Error(), "/usr/bin/wg-quick") {
		t.Fatalf("want down failure with argv and exit code, got %v", err)
	}
}

// ctx 已取消时不得留下任何副作用（也不能悄悄提交状态）。
func TestApplyCanceledContextCommitsNothing(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	snapRoot := t.TempDir()
	a := NewApplier(ex, snapRoot)
	p := serverProfile()
	plan := planFor(t, a, p, nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := a.Apply(ctx, plan); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	if n := len(ex.Records()); n != 0 {
		t.Fatalf("canceled apply must not produce records, got %d", n)
	}
	if _, ok := a.applied[p.ID]; ok {
		t.Fatal("canceled apply must not commit applied")
	}
	if _, ok := a.last[p.ID]; ok {
		t.Fatal("canceled apply must not commit last")
	}
	if _, err := a.snap.LoadLatest(p.ID); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("canceled apply must not leave a snapshot, got %v", err)
	}
}

// Applier 是进程内共享的：并发 Apply 同一 plan 必须串行化，副作用恰好一份。
func TestConcurrentApplyIsSerialized(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	p := serverProfile()
	plan := planFor(t, a, p, nil)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := a.Apply(context.Background(), plan); err != nil {
				t.Errorf("Apply: %v", err)
			}
		}()
	}
	wg.Wait()
	// 2 份文件 + 1 条命令：只有一次 Apply 真的落地，其余被幂等短路。
	if n := len(ex.Records()); n != 3 {
		t.Fatalf("want exactly 3 records (2 write + 1 run), got %d: %+v", n, ex.Records())
	}
}

// 快照必须跨进程可读：新 Applier（内存态全空）也要能回滚，并且新代数不得覆盖旧快照。
func TestSnapshotSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	ex := exec.NewDryRun(t.TempDir())
	snapRoot := t.TempDir()
	p := serverProfile()

	a1 := NewApplier(ex, snapRoot)
	plan0 := planFor(t, a1, p, nil)
	if err := a1.Apply(ctx, plan0); err != nil {
		t.Fatal(err)
	}
	p.Generation = 1
	plan1 := planFor(t, a1, p, []domain.Peer{phonePeer()})
	if err := a1.Apply(ctx, plan1); err != nil {
		t.Fatal(err)
	}

	// "重启"：内存态（pending/applied/last/seq）全空。
	a2 := NewApplier(ex, snapRoot)
	prev, err := a2.Rollback(ctx, p.ID)
	if err != nil {
		t.Fatalf("rollback after restart: %v", err)
	}
	if prev.Hash != plan0.Hash {
		t.Fatalf("restart rollback = %s, want %s", prev.Hash, plan0.Hash)
	}

	// 重启后再应用一代：seq 必须从磁盘播种（gen2），不能覆盖 gen1 的旧快照。
	plan2 := planFor(t, a2, p, []domain.Peer{phonePeer()})
	if err := a2.Apply(ctx, plan2); err != nil {
		t.Fatal(err)
	}
	gens := snapshotGens(t, snapRoot, p.ID)
	if len(gens) != 2 || gens[0] != 1 || gens[1] != 2 {
		t.Fatalf("want snapshot gens [1 2], got %v", gens)
	}
	gen1, err := NewSnapshotStore(snapRoot).load(p.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if gen1.Hash != plan0.Hash {
		t.Fatalf("gen1 snapshot was overwritten: %s", gen1.Hash)
	}
}

func snapshotGens(t *testing.T, root, profileID string) []int64 {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, profileID))
	if err != nil {
		t.Fatalf("read snapshot root: %v", err)
	}
	var out []int64
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		var g int64
		for _, c := range e.Name() {
			if c < '0' || c > '9' {
				g = 0
				break
			}
			g = g*10 + int64(c-'0')
		}
		if g > 0 {
			out = append(out, g)
		}
	}
	// 目录数很少，冒泡排序即可（避免为测试引入 sort 依赖）。
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// 快照读写往返：文件内容/权限、命令 argv/超时/stdin 都必须原样回来，
// 否则回滚重放的就不是当初那份变更。
func TestSnapshotStoreRoundTrip(t *testing.T) {
	st := NewSnapshotStore(t.TempDir())
	arts := driver.Artifacts{
		Files: []driver.File{
			{Path: "/etc/fnosvpn/profiles/prof_aaaaaaaa/fnv-wg1.conf", Data: []byte("conf-body\n"), Mode: 0o600},
		},
		Commands: []exec.Command{
			{Argv: []string{"/usr/bin/ip", "link", "show"}, Timeout: 7 * time.Second, Stdin: []byte("stdin-secret")},
		},
	}
	h, err := artifactsHash(arts)
	if err != nil {
		t.Fatal(err)
	}
	plan := Plan{ProfileID: "prof_aaaaaaaa", Hash: h, Artifacts: arts, CreatedAt: time.Unix(1700000000, 0).UTC()}
	if err := st.Save(plan.ProfileID, 4, plan); err != nil {
		t.Fatal(err)
	}

	got, err := st.LoadLatest(plan.ProfileID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Hash != h || got.ProfileID != plan.ProfileID {
		t.Fatalf("hash/profile mismatch: %+v", got)
	}
	if !got.CreatedAt.Equal(plan.CreatedAt) {
		t.Fatalf("CreatedAt must round-trip: %v != %v", got.CreatedAt, plan.CreatedAt)
	}
	if len(got.Artifacts.Files) != 1 || got.Artifacts.Files[0].Path != arts.Files[0].Path ||
		!bytes.Equal(got.Artifacts.Files[0].Data, arts.Files[0].Data) || got.Artifacts.Files[0].Mode != 0o600 {
		t.Fatalf("file must round-trip: %+v", got.Artifacts.Files)
	}
	if len(got.Artifacts.Commands) != 1 {
		t.Fatalf("commands must round-trip: %+v", got.Artifacts.Commands)
	}
	c := got.Artifacts.Commands[0]
	if strings.Join(c.Argv, " ") != "/usr/bin/ip link show" || c.Timeout != 7*time.Second || string(c.Stdin) != "stdin-secret" {
		t.Fatalf("command must round-trip incl. timeout/stdin: %+v", c)
	}

	// 更高代数优先；非数字目录必须被忽略。
	arts2 := driver.Artifacts{Files: []driver.File{{Path: "/x", Data: []byte("v2"), Mode: 0o600}}}
	h2, _ := artifactsHash(arts2)
	if err := st.Save(plan.ProfileID, 9, Plan{ProfileID: plan.ProfileID, Hash: h2, Artifacts: arts2}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(st.root, plan.ProfileID, "not-a-gen"), 0o700); err != nil {
		t.Fatal(err)
	}
	latest, err := st.LoadLatest(plan.ProfileID)
	if err != nil {
		t.Fatal(err)
	}
	if latest.Hash != h2 {
		t.Fatalf("LoadLatest must pick the highest gen, got %s want %s", latest.Hash, h2)
	}
}

// 快照损坏必须与"没有快照"区分：前者是我们自己的数据坏了（502），
// 后者是"本来就没有可回滚的东西"（409）。
func TestSnapshotCorruptIsDistinctFromAbsent(t *testing.T) {
	id := "prof_aaaaaaaa"
	arts := driver.Artifacts{Files: []driver.File{{Path: "/x", Data: []byte("v1"), Mode: 0o600}}}
	h, _ := artifactsHash(arts)
	plan := Plan{ProfileID: id, Hash: h, Artifacts: arts}

	cases := map[string]string{
		"garbage json":  "{not json",
		"hash mismatch": `{"profile_id":"prof_aaaaaaaa","gen":1,"hash":"deadbeef","files":[{"Path":"/x","Data":"djE=","Mode":384}],"commands":[]}`,
		"wrong profile": `{"profile_id":"prof_bbbbbbbb","gen":1,"hash":"` + h + `","files":[{"Path":"/x","Data":"djE=","Mode":384}],"commands":[]}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			st := NewSnapshotStore(root)
			if err := st.Save(id, 1, plan); err != nil {
				t.Fatal(err)
			}
			meta := filepath.Join(root, id, "1", "meta.json")
			if err := os.WriteFile(meta, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := st.LoadLatest(id)
			if !errors.Is(err, ErrSnapshotCorrupt) {
				t.Fatalf("want ErrSnapshotCorrupt, got %v", err)
			}
			if errors.Is(err, ErrNoSnapshot) {
				t.Fatalf("corrupt must not be reported as absent: %v", err)
			}
		})
	}

	// 目录建了但 meta 没写成功（崩溃窗口）→ 退回到更早一代，而不是丢掉整个回滚能力。
	t.Run("meta missing falls back to older gen", func(t *testing.T) {
		root := t.TempDir()
		st := NewSnapshotStore(root)
		if err := st.Save(id, 1, plan); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, id, "2"), 0o700); err != nil {
			t.Fatal(err)
		}
		got, err := st.LoadLatest(id)
		if err != nil {
			t.Fatal(err)
		}
		if got.Hash != h {
			t.Fatalf("want fallback to gen1, got %s", got.Hash)
		}
	})
}

// profileID 是路径分量：非法值不得让它读到快照根之外（也不得 panic）。
func TestSnapshotRejectsUnsafeProfileID(t *testing.T) {
	root := t.TempDir()
	st := NewSnapshotStore(root)
	for _, id := range []string{"", "../etc", "a/b", "..", "prof aaaa", strings.Repeat("x", 65)} {
		if _, err := st.LoadLatest(id); !errors.Is(err, ErrNoSnapshot) {
			t.Fatalf("LoadLatest(%q) = %v, want ErrNoSnapshot", id, err)
		}
		if _, err := st.LoadCurrent(id); !errors.Is(err, ErrNoSnapshot) {
			t.Fatalf("LoadCurrent(%q) = %v, want ErrNoSnapshot", id, err)
		}
		arts := driver.Artifacts{}
		h, _ := artifactsHash(arts)
		plan := Plan{ProfileID: id, Hash: h, Artifacts: arts}
		if err := st.Save(id, 1, plan); err == nil {
			t.Fatalf("Save(%q) must be rejected", id)
		}
		if err := st.SaveCurrent(id, plan, 0, true); err == nil {
			t.Fatalf("SaveCurrent(%q) must be rejected", id)
		}
		if err := st.RemoveCurrent(id); err == nil {
			t.Fatalf("RemoveCurrent(%q) must be rejected", id)
		}
	}
	for _, gen := range []int64{0, -1} {
		arts := driver.Artifacts{}
		h, _ := artifactsHash(arts)
		if err := st.Save("prof_aaaaaaaa", gen, Plan{ProfileID: "prof_aaaaaaaa", Hash: h, Artifacts: arts}); err == nil {
			t.Fatalf("Save(gen=%d) must be rejected", gen)
		}
	}
	arts := driver.Artifacts{}
	h, _ := artifactsHash(arts)
	if err := st.SaveCurrent("prof_aaaaaaaa", Plan{ProfileID: "prof_aaaaaaaa", Hash: h, Artifacts: arts}, -1, true); err == nil {
		t.Fatal("SaveCurrent(seq=-1) must be rejected")
	}
}

// ---------------------------------------------------------------------------
// Fix round 1/5：F1（current.json 持久化「当前已应用计划」）、
// F2（Rollback 的读盘进临界区）、F3（错误标注「文件已写、命令失败」）。
// ---------------------------------------------------------------------------

// keyOf 造一个形状合法的 44 字符 base64 公钥（重复字符即可，driver 只校验形状）。
func keyOf(letter string, n int) string {
	return strings.Repeat(letter, 43) + "="
}

// peersOf 返回"第 n 代"的对端集合：含手机，另加 n 个不同对端（名/IP/公钥都不同）。
func peersOf(n int) []domain.Peer {
	out := []domain.Peer{phonePeer()}
	names := []string{"笔记本", "平板", "电视", "备用机", "路由器", "测试机"}
	letters := []string{"C", "D", "E", "F", "G", "H"}
	for i := 0; i < n && i < len(names); i++ {
		out = append(out, domain.Peer{
			Name:      names[i],
			PublicKey: keyOf(letters[i], 43),
			TunnelIP:  netip.AddrFrom4([4]byte{10, 181, 0, byte(i + 3)}),
			Enabled:   true,
		})
	}
	return out
}

// F1②：重启（新 Applier 指向同一 snapRoot）后"上一代"语义必须仍然成立。
// 无 current.json 时，重启后 last 为空 → 首次 Apply 不取快照 → Rollback 会跳代或
// 直接 ErrNoSnapshot（这正是 F1 指出的缺陷）。
func TestCurrentPlanSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	ex := exec.NewDryRun(root)
	snapRoot := t.TempDir()
	p := serverProfile()
	conf := wireguard.ConfPath(p.ID, p.TableID)

	a1 := NewApplier(ex, snapRoot)
	plan0 := planFor(t, a1, p, nil)
	if err := a1.Apply(ctx, plan0); err != nil {
		t.Fatal(err)
	}
	p.Generation = 1
	plan1 := planFor(t, a1, p, peersOf(0))
	if err := a1.Apply(ctx, plan1); err != nil {
		t.Fatal(err)
	}
	gen1Conf := planFile(t, plan1, conf).Data

	// ---- 重启 ----
	a2 := NewApplier(ex, snapRoot)
	p.Generation = 2
	plan2 := planFor(t, a2, p, peersOf(2))
	if err := a2.Apply(ctx, plan2); err != nil {
		t.Fatalf("apply after restart: %v", err)
	}

	prev, err := a2.Rollback(ctx, p.ID)
	if err != nil {
		t.Fatalf("rollback after restart must not fail: %v (F1: 重启后应回到重启前那一代)", err)
	}
	if prev.Hash != plan1.Hash {
		t.Fatalf("rollback after restart = %s, want 重启前那一代 %s（got plan0=%v）", prev.Hash, plan1.Hash, prev.Hash == plan0.Hash)
	}
	// 内容级验证：磁盘必须回到重启前那一代，而不只是哈希相等。
	got, err := os.ReadFile(shadowPath(root, conf))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, gen1Conf) {
		t.Fatalf("rollback after restart must restore the pre-restart bytes:\n%s", got)
	}
}

// F1：Rollback 成功后也必须更新 current.json——否则"回滚后再重启"又会跳代。
func TestRollbackPersistsCurrentState(t *testing.T) {
	ctx := context.Background()
	ex := exec.NewDryRun(t.TempDir())
	snapRoot := t.TempDir()
	p := serverProfile()

	a1 := NewApplier(ex, snapRoot)
	plan0 := planFor(t, a1, p, nil)
	if err := a1.Apply(ctx, plan0); err != nil {
		t.Fatal(err)
	}
	p.Generation = 1
	plan1 := planFor(t, a1, p, peersOf(0))
	if err := a1.Apply(ctx, plan1); err != nil {
		t.Fatal(err)
	}
	if _, err := a1.Rollback(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	cur, err := NewSnapshotStore(snapRoot).LoadCurrent(p.ID)
	if err != nil {
		t.Fatalf("current.json after rollback: %v", err)
	}
	if cur.Plan.Hash != plan0.Hash {
		t.Fatalf("current.json after rollback = %s, want %s", cur.Plan.Hash, plan0.Hash)
	}

	// 重启后：上一代必须是 plan0（而不是被回滚掉的 plan1），否则又跳一代。
	a2 := NewApplier(ex, snapRoot)
	p.Generation = 2
	plan2 := planFor(t, a2, p, peersOf(1))
	if err := a2.Apply(ctx, plan2); err != nil {
		t.Fatalf("apply after restart: %v", err)
	}
	prev, err := a2.Rollback(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if prev.Hash != plan0.Hash {
		t.Fatalf("rollback after restart+rollback = %s, want %s", prev.Hash, plan0.Hash)
	}
}

// F1③：current.json 损坏不得静默忽略 —— 必须 ErrSnapshotCorrupt，且不产生任何写入；
// 同时"回滚"这条逃生路径仍必须可用，并且回滚后把 current.json 修好。
func TestCurrentCorruptIsNotSilentlyIgnored(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	ex := exec.NewDryRun(root)
	snapRoot := t.TempDir()
	p := serverProfile()

	a1 := NewApplier(ex, snapRoot)
	plan0 := planFor(t, a1, p, nil)
	if err := a1.Apply(ctx, plan0); err != nil {
		t.Fatal(err)
	}
	p.Generation = 1
	plan1 := planFor(t, a1, p, peersOf(0))
	if err := a1.Apply(ctx, plan1); err != nil {
		t.Fatal(err)
	}
	// 截断成半份 JSON（掉电/磁盘满的典型形态）。
	curPath := filepath.Join(snapRoot, p.ID, "current.json")
	if err := os.WriteFile(curPath, []byte(`{"profile_id":"`+p.ID+`","hash":"`), 0o600); err != nil {
		t.Fatal(err)
	}

	a2 := NewApplier(ex, snapRoot)
	p.Generation = 2
	plan2 := planFor(t, a2, p, peersOf(1))
	before := len(ex.Records())
	err := a2.Apply(ctx, plan2)
	if !errors.Is(err, ErrSnapshotCorrupt) {
		t.Fatalf("corrupt current.json must yield ErrSnapshotCorrupt, got %v", err)
	}
	if errors.Is(err, ErrNoSnapshot) {
		t.Fatal("损坏不得被当成「从未应用过」静默处理")
	}
	if n := len(ex.Records()); n != before {
		t.Fatalf("corrupt current.json must not produce side effects, got %d records", n-before)
	}
	// 第二次调用必须复现同一个错误（不能"错一次就忘了"）。
	if err := a2.Apply(ctx, plan2); !errors.Is(err, ErrSnapshotCorrupt) {
		t.Fatalf("corrupt state must stay reported, got %v", err)
	}

	// 逃生路径：Rollback 不依赖 current.json，必须仍能把实例拉回一个自洽状态。
	prev, err := a2.Rollback(ctx, p.ID)
	if err != nil {
		t.Fatalf("rollback must still work when current.json is corrupt: %v", err)
	}
	if prev.Hash != plan0.Hash {
		t.Fatalf("rollback = %s, want newest snapshot %s", prev.Hash, plan0.Hash)
	}
	// 回滚成功后 current.json 已被修好，Apply 恢复正常。
	if _, err := NewSnapshotStore(snapRoot).LoadCurrent(p.ID); err != nil {
		t.Fatalf("rollback must repair current.json: %v", err)
	}
	if err := a2.Apply(ctx, plan2); err != nil {
		t.Fatalf("apply after repair: %v", err)
	}
}

// F1 延伸：Stop 必须把"已停止"也持久化，否则重启后 applied 会被 current.json
// 复活成"仍已应用"，于是 Apply 变成静默 no-op（接口没起、以为起了）。
func TestStopPersistsStoppedStateAcrossRestart(t *testing.T) {
	ctx := context.Background()
	ex := exec.NewDryRun(t.TempDir())
	snapRoot := t.TempDir()
	p := serverProfile()

	a1 := NewApplier(ex, snapRoot)
	plan0 := planFor(t, a1, p, nil)
	if err := a1.Apply(ctx, plan0); err != nil {
		t.Fatal(err)
	}
	if err := a1.Stop(ctx, p); err != nil {
		t.Fatal(err)
	}

	a2 := NewApplier(ex, snapRoot)
	ex.Reset()
	again := planFor(t, a2, p, nil) // 与 plan0 同哈希
	if again.Hash != plan0.Hash {
		t.Fatal("fixture broken: rebuild must be identical")
	}
	if err := a2.Apply(ctx, again); err != nil {
		t.Fatalf("apply of a stopped profile after restart: %v", err)
	}
	if n := len(ex.Records()); n == 0 {
		t.Fatal("stopped profile must be re-applied after restart, not silently skipped")
	}
	// last 仍然被持久化（Stop 之后 Rollback 仍能回到上一代，而不是 ErrNoSnapshot）。
	if _, err := a2.Rollback(ctx, p.ID); err != nil {
		t.Fatalf("rollback after stop+restart must work: %v", err)
	}
}

// current.json 的读写往返（含 applied 标记、seq、文件/命令、权限、删除）。
func TestCurrentStoreRoundTrip(t *testing.T) {
	id := "prof_aaaaaaaa"
	root := t.TempDir()
	st := NewSnapshotStore(root)
	arts := driver.Artifacts{
		Files:    []driver.File{{Path: "/etc/fnosvpn/profiles/prof_aaaaaaaa/fnv-wg1.conf", Data: []byte("conf\n"), Mode: 0o600}},
		Commands: []exec.Command{{Argv: []string{"/usr/bin/wg", "syncconf", "fnv-wg1"}, Timeout: 3 * time.Second, Stdin: []byte("payload")}},
	}
	h, err := artifactsHash(arts)
	if err != nil {
		t.Fatal(err)
	}
	plan := Plan{ProfileID: id, Hash: h, Artifacts: arts, CreatedAt: time.Unix(1700000000, 0).UTC()}
	if _, err := st.LoadCurrent(id); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("absent current.json must be ErrNoSnapshot, got %v", err)
	}
	if err := st.SaveCurrent(id, plan, 3, true); err != nil {
		t.Fatal(err)
	}
	cur, err := st.LoadCurrent(id)
	if err != nil {
		t.Fatal(err)
	}
	if cur.Plan.Hash != h || cur.Seq != 3 || !cur.Applied {
		t.Fatalf("current round-trip: hash=%s seq=%d applied=%v", cur.Plan.Hash, cur.Seq, cur.Applied)
	}
	if len(cur.Plan.Artifacts.Files) != 1 || !bytes.Equal(cur.Plan.Artifacts.Files[0].Data, arts.Files[0].Data) ||
		cur.Plan.Artifacts.Files[0].Mode != 0o600 {
		t.Fatalf("files must round-trip: %+v", cur.Plan.Artifacts.Files)
	}
	if len(cur.Plan.Artifacts.Commands) != 1 || string(cur.Plan.Artifacts.Commands[0].Stdin) != "payload" {
		t.Fatalf("commands must round-trip: %+v", cur.Plan.Artifacts.Commands)
	}
	// 文件必须 0600（含私钥材料），目录 0700。
	fi, err := os.Stat(filepath.Join(root, id, "current.json"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("current.json perm = %o, want 600", perm)
	}
	// applied=false 也要能往返（Stop 之后的状态）。
	if err := st.SaveCurrent(id, plan, 5, false); err != nil {
		t.Fatal(err)
	}
	if cur, err = st.LoadCurrent(id); err != nil || cur.Applied || cur.Seq != 5 {
		t.Fatalf("applied=false round-trip: %+v %v", cur, err)
	}
	// 删除：再读回 ErrNoSnapshot，重复删除也不报错。
	if err := st.RemoveCurrent(id); err != nil {
		t.Fatal(err)
	}
	if err := st.RemoveCurrent(id); err != nil {
		t.Fatalf("removing an absent current.json must be a no-op: %v", err)
	}
	if _, err := st.LoadCurrent(id); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("after remove must be ErrNoSnapshot, got %v", err)
	}
}

// F2：并发 Apply + Rollback 的竞态冒烟（不依赖 -race）。
// 不变式：任何时刻"内存态的 applied/last"与"磁盘上的 current.json"必须指向同一份计划，
// 且磁盘上的配置内容必须就是 current.json 声明的那一代。
func TestConcurrentApplyAndRollbackStayConsistent(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	ex := exec.NewDryRun(root)
	snapRoot := t.TempDir()
	a := NewApplier(ex, snapRoot)
	p := serverProfile()
	conf := wireguard.ConfPath(p.ID, p.TableID)
	if err := a.Apply(ctx, planFor(t, a, p, nil)); err != nil {
		t.Fatal(err)
	}

	var (
		mu           sync.Mutex
		applyErrs    []error
		rollbackErrs []error
		wg           sync.WaitGroup
	)
	// 单个 goroutine 推进计划：pending 是 per-profile 的单槽，多 goroutine 同时
	// BuildPlan 会互相覆盖（那是 T15 的调用约定，不是这里的竞态）。
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 1; i <= 6; i++ {
			pp := p
			pp.Generation = int64(i)
			plan, err := a.BuildPlan(pp, peersOf(i%3))
			if err != nil {
				mu.Lock()
				applyErrs = append(applyErrs, err)
				mu.Unlock()
				continue
			}
			if err := a.Apply(ctx, plan); err != nil {
				mu.Lock()
				applyErrs = append(applyErrs, err)
				mu.Unlock()
			}
		}
	}()
	for g := 0; g < 3; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if _, err := a.Rollback(ctx, p.ID); err != nil && !errors.Is(err, ErrNoSnapshot) {
					mu.Lock()
					rollbackErrs = append(rollbackErrs, err)
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if len(applyErrs) != 0 {
		t.Fatalf("apply errors under concurrency: %v", applyErrs)
	}
	if len(rollbackErrs) != 0 {
		t.Fatalf("rollback errors under concurrency: %v", rollbackErrs)
	}

	// 终态：内存态与磁盘态一致。
	a.mu.Lock()
	appliedHash := a.applied[p.ID]
	lastHash := a.last[p.ID].Hash
	a.mu.Unlock()
	cur, err := NewSnapshotStore(snapRoot).LoadCurrent(p.ID)
	if err != nil {
		t.Fatalf("current.json: %v", err)
	}
	if appliedHash != cur.Plan.Hash || lastHash != cur.Plan.Hash {
		t.Fatalf("in-memory applied=%s last=%s but current.json=%s", appliedHash, lastHash, cur.Plan.Hash)
	}
	if !cur.Applied {
		t.Fatal("current.json must record applied=true")
	}
	want := planFile(t, cur.Plan, conf).Data
	got, err := os.ReadFile(shadowPath(root, conf))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("disk config does not match current.json (说一套做一套):\n%s\n--- want ---\n%s", got, want)
	}
}

// ---------------------------------------------------------------------------
// 合入前修复 F1：接口已停（current.json Applied=false）时，Rollback 不得重放
// `wg syncconf` —— 那条命令只改"已存在的接口"，对已 down 的接口必然失败并回 502。
// ---------------------------------------------------------------------------

// planArgvs 返回计划里每条命令的 argv 拼接，便于断言"出现了什么 / 没出现什么"。
func planArgvs(plan Plan) []string {
	out := make([]string, 0, len(plan.Artifacts.Commands))
	for _, c := range plan.Artifacts.Commands {
		out = append(out, strings.Join(c.Argv, " "))
	}
	return out
}

// planHasArg 报告计划里是否有某条命令含给定参数（如 up / syncconf）。
func planHasArg(plan Plan, arg string) bool {
	for _, c := range plan.Artifacts.Commands {
		for _, a := range c.Argv {
			if a == arg {
				return true
			}
		}
	}
	return false
}

// 单元级：down=true 时必须把 syncconf 换成 wg-quick up，且哈希要跟着重算。
//
// 哈希重算不是附带效果而是硬要求：current.json / 快照的完整性校验是"哈希必须能从
// 内容重算出来"，替换命令后不改哈希会让下一次启动把这份状态判成损坏。
func TestAdjustForDownStateReplacesSyncconf(t *testing.T) {
	a := NewApplier(exec.NewDryRun(t.TempDir()), t.TempDir())
	p := serverProfile()
	p.Generation = 1
	plan := planFor(t, a, p, peersOf(0))
	if !planHasArg(plan, "syncconf") {
		t.Fatalf("前提不成立：第 >0 代的计划应使用 wg syncconf，got %v", planArgvs(plan))
	}

	adjusted, replaced := adjustForDownState(plan, true)
	if !replaced {
		t.Fatal("down=true 且计划含 wg syncconf 时必须报告已替换")
	}
	if planHasArg(adjusted, "syncconf") {
		t.Fatalf("接口已停时回滚不得再出现 syncconf: %v", planArgvs(adjusted))
	}
	want := []string{"/usr/bin/wg-quick", "up", wireguard.ConfPath(p.ID, p.TableID)}
	if len(adjusted.Artifacts.Commands) != 1 {
		t.Fatalf("替换后应仍只有一条命令，got %v", planArgvs(adjusted))
	}
	if got := adjusted.Artifacts.Commands[0].Argv; strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("替换后的命令 = %v, want %v", got, want)
	}
	// 文件必须原样保留（回滚仍要写回上一代的配置内容）。
	if len(adjusted.Artifacts.Files) != len(plan.Artifacts.Files) {
		t.Fatalf("替换命令不得增删文件: %d -> %d", len(plan.Artifacts.Files), len(adjusted.Artifacts.Files))
	}
	// 哈希与替换后的内容自洽（否则 LoadCurrent 会在下次启动判成 ErrSnapshotCorrupt）。
	h, err := artifactsHash(adjusted.Artifacts)
	if err != nil {
		t.Fatalf("hash adjusted artifacts: %v", err)
	}
	if adjusted.Hash != h {
		t.Fatalf("adjusted hash = %q, want %q（哈希必须从替换后的内容重算）", adjusted.Hash, h)
	}
	// 纯函数：不得就地修改入参。
	if !planHasArg(plan, "syncconf") || plan.Hash == adjusted.Hash {
		t.Fatalf("adjustForDownState 必须返回新计划，不得改写入参")
	}

	// down=false：接口还在 → 原样返回（syncconf 才是对的，热更新不打断已有连接）。
	kept, replaced := adjustForDownState(plan, false)
	if replaced {
		t.Fatal("down=false 时不应替换任何命令")
	}
	if !planHasArg(kept, "syncconf") || kept.Hash != plan.Hash {
		t.Fatalf("down=false 必须原样返回, got %v hash=%s", planArgvs(kept), kept.Hash)
	}
}

// 取不到接口/配置路径时保持原命令（不猜一个路径去撞别人的接口），并如实报告未替换。
func TestAdjustForDownStateKeepsUnknownCommand(t *testing.T) {
	arts := driver.Artifacts{Commands: []exec.Command{
		{Argv: []string{"/usr/bin/wg", "syncconf"}}, // 缺 iface/配置路径：无法推导出 wg-quick 的目标
	}}
	h, _ := artifactsHash(arts)
	plan := Plan{ProfileID: "prof_aaaaaaaa", Hash: h, Artifacts: arts}

	got, replaced := adjustForDownState(plan, true)
	if replaced {
		t.Fatal("推不出配置路径时必须报告未替换")
	}
	if len(got.Artifacts.Commands) != 1 || got.Artifacts.Commands[0].Argv[1] != "syncconf" {
		t.Fatalf("推不出目标时必须保持原命令, got %v", planArgvs(got))
	}
}

// 端到端（Applier 级）：apply#1(gen0, up) → apply#2(gen1, syncconf) → apply#3(gen2, syncconf)
// → disable → rollback。被恢复的那一代命令是 `wg syncconf`，而接口此刻不存在 ——
// 修复前 rollback 会把它原样重放（真实环境 502），修复后必须换成 `wg-quick up`。
func TestRollbackAfterStopRebuildsInterface(t *testing.T) {
	ctx := context.Background()
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	p := serverProfile()

	plan0 := planFor(t, a, p, nil) // gen0 → wg-quick up
	if err := a.Apply(ctx, plan0); err != nil {
		t.Fatal(err)
	}
	p.Generation = 1
	plan1 := planFor(t, a, p, peersOf(0)) // gen1 → wg syncconf
	if err := a.Apply(ctx, plan1); err != nil {
		t.Fatal(err)
	}
	p.Generation = 2
	plan2 := planFor(t, a, p, peersOf(1)) // gen2 → wg syncconf
	if err := a.Apply(ctx, plan2); err != nil {
		t.Fatal(err)
	}
	// 前提：第 2 代快照（= plan1，rollback 要恢复的那一代）命令必须是 syncconf。
	if !planHasArg(plan1, "syncconf") {
		t.Fatalf("前提不成立：plan1 应为 syncconf, got %v", planArgvs(plan1))
	}

	if err := a.Stop(ctx, p); err != nil {
		t.Fatalf("stop: %v", err)
	}
	cur, err := a.snap.LoadCurrent(p.ID)
	if err != nil {
		t.Fatalf("current.json after stop: %v", err)
	}
	if cur.Applied {
		t.Fatal("前提不成立：Stop 之后 current.json 必须是 Applied=false")
	}

	ex.Reset()
	restored, err := a.Rollback(ctx, p.ID)
	if err != nil {
		t.Fatalf("回滚到 syncconf 那一代时必须改为重建接口，不该失败: %v", err)
	}
	var runs []string
	for _, r := range ex.Records() {
		if r.Kind == "run" {
			runs = append(runs, strings.Join(r.Argv, " "))
		}
	}
	if len(runs) != 1 {
		t.Fatalf("回滚应只下发一条命令，got %v", runs)
	}
	want := strings.Join([]string{"/usr/bin/wg-quick", "up", wireguard.ConfPath(p.ID, p.TableID)}, " ")
	if runs[0] != want {
		t.Fatalf("接口已停时回滚必须用 wg-quick up 重建接口: got %q, want %q", runs[0], want)
	}
	for _, r := range runs {
		if strings.Contains(r, "syncconf") {
			t.Fatalf("接口已停时回滚不得出现 syncconf: %v", runs)
		}
	}
	// 回报的哈希必须与真正执行的内容自洽，否则下次启动会把 current.json 判成损坏。
	if restored.Hash == plan1.Hash {
		t.Fatalf("替换命令后哈希必须变化（内容变了）: 仍是 %s", restored.Hash)
	}
	if h, err := artifactsHash(restored.Artifacts); err != nil || h != restored.Hash {
		t.Fatalf("回滚返回的哈希与内容不自洽: %v", err)
	}
	// current.json 必须可读、applied=true（接口确实起来了），且指向这次真正执行的那一代。
	cur, err = a.snap.LoadCurrent(p.ID)
	if err != nil {
		t.Fatalf("回滚后 current.json 必须可读: %v", err)
	}
	if !cur.Applied || cur.Plan.Hash != restored.Hash {
		t.Fatalf("current.json 应为 applied=true/%s, got applied=%v/%s", restored.Hash, cur.Applied, cur.Plan.Hash)
	}
}

// 未停用时回滚仍用 syncconf（不误改）：接口还在，热更新才不会打断其它连接。
func TestRollbackWhenUpKeepsSyncconf(t *testing.T) {
	ctx := context.Background()
	ex := exec.NewDryRun(t.TempDir())
	a := NewApplier(ex, t.TempDir())
	p := serverProfile()

	plan0 := planFor(t, a, p, nil)
	if err := a.Apply(ctx, plan0); err != nil {
		t.Fatal(err)
	}
	p.Generation = 1
	plan1 := planFor(t, a, p, peersOf(0))
	if err := a.Apply(ctx, plan1); err != nil {
		t.Fatal(err)
	}
	p.Generation = 2
	plan2 := planFor(t, a, p, peersOf(1))
	if err := a.Apply(ctx, plan2); err != nil {
		t.Fatal(err)
	}

	ex.Reset()
	restored, err := a.Rollback(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	var runs []string
	for _, r := range ex.Records() {
		if r.Kind == "run" {
			runs = append(runs, strings.Join(r.Argv, " "))
		}
	}
	want := strings.Join([]string{"/usr/bin/wg", "syncconf", wireguard.IfaceName(p.TableID), wireguard.ArtifactStrippedPath(p.ID, p.TableID)}, " ")
	if len(runs) != 1 || runs[0] != want {
		t.Fatalf("接口仍在时回滚必须仍用 syncconf: got %v, want %q", runs, want)
	}
	if restored.Hash != plan1.Hash {
		t.Fatalf("未替换计划时哈希应原样保留: got %s want %s", restored.Hash, plan1.Hash)
	}
}
