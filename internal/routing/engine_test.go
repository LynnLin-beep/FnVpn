package routing

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/netctl"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
	"github.com/LynnLin-beep/FnVpn/internal/probe"
)

const (
	profA = "prof_aaaaaaaa"
	profB = "prof_bbbbbbbb"
	polID = "pol_a1b2c3d4"
)

// t0 是所有时间断言的基准（时钟注入：引擎与状态机里没有 time.Sleep）。
var t0 = time.Unix(1700000000, 0).UTC()

func testTunnels() []policy.Tunnel {
	mk := func(id, iface string, idx int, src string) policy.Tunnel {
		return policy.Tunnel{
			ProfileID: id, Iface: iface, Idx: idx,
			Mark: policy.TunnelMark(idx), Table: policy.TunnelTable(idx), Prio: policy.TunnelPrio(idx),
			Masquerade: true, Up: true, Source: netip.MustParseAddr(src),
		}
	}
	return []policy.Tunnel{
		mk(profA, "fnv-wg1", 1, "10.181.0.2"),
		mk(profB, "fnv-wg2", 2, "10.182.0.2"),
	}
}

func twoHopPolicy() *policy.Policy {
	return &policy.Policy{
		ID: polID, Name: "all", Enabled: true, Switchback: policy.SwitchbackAuto,
		Match: policy.Classifier{Fallback: true},
		Egress: []policy.EgressHop{
			{Priority: 1, ProfileID: profA},
			{Priority: 2, ProfileID: profB},
		},
		Health: policy.HealthPolicy{Method: "icmp"}, // fail=3 / recover=2 / hold_down=30s
	}
}

// ---------- 假件（单测不许真发包、不许真装载） ----------

type fakeStore struct {
	mu       sync.Mutex
	policies []*policy.Policy
	active   map[string]policy.ActiveHop
	setErr   error
	sets     []string // "policyID=profileID"
}

func newFakeStore(p *policy.Policy) *fakeStore {
	return &fakeStore{policies: []*policy.Policy{p},
		active: map[string]policy.ActiveHop{p.ID: {ProfileID: profA, Since: t0}}}
}

func (s *fakeStore) ListPolicies(context.Context) ([]*policy.Policy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.policies, nil
}

func (s *fakeStore) ActiveHops(context.Context) (map[string]policy.ActiveHop, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]policy.ActiveHop, len(s.active))
	for k, v := range s.active {
		out[k] = v
	}
	return out, nil
}

func (s *fakeStore) SetActiveHop(_ context.Context, policyID, profileID string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.setErr != nil {
		return s.setErr
	}
	s.active[policyID] = policy.ActiveHop{ProfileID: profileID, Since: at}
	s.sets = append(s.sets, policyID+"="+profileID)
	return nil
}

func (s *fakeStore) activeOf(policyID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active[policyID].ProfileID
}

type fakeProber struct {
	mu    sync.Mutex
	ok    map[string]bool
	calls int
	binds []probe.Bind
	err   error // 非 nil 时模拟"我们没法测"（不变量违反，如 mark 没设上）
}

func newFakeProber() *fakeProber {
	return &fakeProber{ok: map[string]bool{"fnv-wg1": true, "fnv-wg2": true}}
}

func (p *fakeProber) set(iface string, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ok[iface] = ok
}

// Probe 是纯内存实现：只回答"这条隧道此刻能不能出网"，不建 socket、不发包。
func (p *fakeProber) Probe(_ context.Context, _ probe.Target, b probe.Bind) (probe.Result, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	p.binds = append(p.binds, b)
	if p.err != nil {
		return probe.Result{}, p.err
	}
	if p.ok[b.Device] {
		return probe.Result{OK: true, RTT: 12 * time.Millisecond}, nil
	}
	return probe.Result{OK: false, Err: "timeout"}, nil
}

// allBinds 返回所有探测的绑定参数（断言 mark 真的传下去了：C1）。
//
// 注意不要用"最近一次"：隧道是**并行**探测的，goroutine 完成顺序不定，
// 断言最后一个会被调度顺序影响（flaky）。
func (p *fakeProber) allBinds() []probe.Bind {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]probe.Bind(nil), p.binds...)
}

// setFatal 让后续探测返回"我们没法测"的错误。
func (p *fakeProber) setFatal(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.err = err
}

func (p *fakeProber) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

// fakeClock 是可注入时钟。step>0 时每次读取都前进（用于把"超预算"变成确定性的）；
// step==0 时是手动时钟，靠 Set 推进（用于回切 hold-down 这类精确时间断言）。
type fakeClock struct {
	mu   sync.Mutex
	now  time.Time
	step time.Duration
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.now
	c.now = c.now.Add(c.step)
	return n
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

func (c *fakeClock) Step(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.step = d
}

// ---------- fixture ----------

type fixture struct {
	t       *testing.T
	eng     *Engine
	store   *fakeStore
	ex      *exec.DryRun
	clock   *fakeClock
	prober  *fakeProber
	runDir  string
	sysRoot string // 注入的 sysfs 根（生产 /sys）：接口计数的唯一来源

	mu     sync.Mutex
	events []string // "kind|policyID|message"
}

func newFixture(t *testing.T, p *policy.Policy) *fixture {
	t.Helper()
	f := newBareFixture(t, p)
	f.injectHappyState()
	return f
}

// newBareFixture 构造**不注入任何伪输出**的 fixture（观测面用例需要"真未观测"的基线）。
func newBareFixture(t *testing.T, p *policy.Policy) *fixture {
	t.Helper()
	root := t.TempDir()
	ex := exec.NewDryRun(root)
	runDir := filepath.Join(root, "run")
	sysRoot := filepath.Join(root, "sys")
	loader := netctl.NewLoader(ex, runDir).WithSnapshotDir(filepath.Join(root, "snap"))
	f := &fixture{t: t, store: newFakeStore(p), ex: ex, clock: &fakeClock{now: t0},
		prober: newFakeProber(), runDir: runDir, sysRoot: sysRoot}
	f.eng = NewEngine(EngineDeps{
		Store:  f.store,
		Exec:   ex,
		Loader: loader,
		Dialer: netctl.NewFakeDialer(),
		Prober: func(policy.HealthPolicy) probe.Prober { return f.prober },
		TunnelSource: func(context.Context) ([]policy.Tunnel, error) {
			return testTunnels(), nil
		},
		Guard:   policy.NewGuard(nil, 0, nil),
		Now:     f.clock.Now,
		SysRoot: sysRoot,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Emit: func(_ context.Context, kind, severity, policyID, message, _ string) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.events = append(f.events, kind+"|"+severity+"|"+policyID+"|"+message)
			return nil
		},
	})
	return f
}

const nftListText = `table inet fnosvpn {
	chain mark_out {
		type route hook output priority mangle; policy accept;
	}
}
`

// injectHappyState 注入"现状可观测 + 自检通过"的全部伪输出（DryRun 只记录命令，
// 不执行；这些输出让 netctl 的 C5 fail-closed 与自检都能走到真实分支）。
func (f *fixture) injectHappyState() {
	f.ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{Stdout: nftListText})
	// 结构化（-j）观测：Risks 为空，可以 apply。
	f.ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "-j", "rule", "show"},
		exec.Result{Stdout: "[]"})
	for _, table := range []string{"1001", "1002"} {
		f.ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "-j", "route", "show", "table", table},
			exec.Result{Stdout: "[]"})
	}
	// 路由自检：mark → 期望接口。
	f.ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
		exec.Result{Stdout: "1.1.1.1 via 10.181.0.1 dev fnv-wg1 table 1001 src 10.181.0.2 mark 0x5601 uid 0\n"})
	f.ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5602"},
		exec.Result{Stdout: "1.1.1.1 via 10.182.0.1 dev fnv-wg2 table 1002 src 10.182.0.2 mark 0x5602 uid 0\n"})
	// 管理面自检（按已上线 mark 逐个查）：必须不是 fnv-*。
	for _, mark := range []string{"0x5601", "0x5602"} {
		f.ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "127.0.0.1", "mark", mark},
			exec.Result{Stdout: "local 127.0.0.1 dev lo table local src 127.0.0.1 mark " + mark + " uid 0\n"})
	}
}

func (f *fixture) rulesetText(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(f.runDir, "ruleset.nft"))
	if err != nil {
		t.Fatalf("read ruleset: %v", err)
	}
	return string(b)
}

func (f *fixture) reloads() int {
	st, err := f.eng.State(context.Background())
	if err != nil {
		f.t.Fatalf("state: %v", err)
	}
	return st.Reloads
}

func (f *fixture) mustReconcile(t *testing.T, reason string) Result {
	t.Helper()
	res, err := f.eng.Reconcile(context.Background(), reason)
	if err != nil {
		t.Fatalf("Reconcile(%s): %v", reason, err)
	}
	if !res.Loaded {
		t.Fatalf("Reconcile(%s) must load: %+v", reason, res)
	}
	return res
}

func (f *fixture) tick(t *testing.T) (Result, time.Duration) {
	t.Helper()
	res, dur, err := f.eng.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	return res, dur
}

func (f *fixture) eventKinds() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.events))
	for _, e := range f.events {
		out = append(out, strings.SplitN(e, "|", 2)[0])
	}
	return out
}

// countRun 统计 argv 前缀匹配的命令条数（DryRun 只记录，不执行）。
func (f *fixture) countRun(prefix ...string) int {
	n := 0
	for _, r := range f.ex.Records() {
		if r.Kind != "run" || len(r.Argv) < len(prefix) {
			continue
		}
		hit := true
		for i := range prefix {
			if r.Argv[i] != prefix[i] {
				hit = false
				break
			}
		}
		if hit {
			n++
		}
	}
	return n
}

// ---------- 主用例 ----------

// 主隧道连续失败 → degraded → 同一次 RunOnce 内完成决策 + 重编译 + 原子装载，
// 且装载的规则集里该策略的 mark 已经变成备用隧道。总耗时 ≤ SwitchBudget。
func TestRunOnceSwitchesToBackupWithinBudget(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	f.mustReconcile(t, "initial")
	if txt := f.rulesetText(t); !strings.Contains(txt, `meta mark set 0x5601 return`) {
		t.Fatalf("initial ruleset must mark via tunnel 1:\n%s", txt)
	}
	if got := f.reloads(); got != 1 {
		t.Fatalf("reloads=%d", got)
	}

	f.prober.set("fnv-wg1", false) // 主隧道出不去（接口还在 —— 这是最常见的故障）

	var switched Result
	var switchDur time.Duration
	for i := 0; i < 3; i++ { // fail_threshold=3 ⇒ 第 3 次探测判定才到 degraded
		res, dur := f.tick(t)
		if i < 2 {
			if res.Loaded {
				t.Fatalf("must not switch before degraded (tick %d)", i+1)
			}
			if dur > SwitchBudget {
				t.Fatalf("no-op tick took %v", dur)
			}
			continue
		}
		if !res.Loaded {
			t.Fatalf("degraded must trigger a switch: %+v", res)
		}
		switched, switchDur = res, dur
	}
	if switchDur > SwitchBudget {
		t.Fatalf("switch took %v > %v", switchDur, SwitchBudget)
	}
	if len(switched.Events) != 1 || switched.Events[0].From != profA || switched.Events[0].To != profB ||
		switched.Events[0].Reason != policy.SwitchReasonFailover {
		t.Fatalf("events: %+v", switched.Events)
	}

	// 装载命令序列必须真的变了：规则集里该策略的 mark 改成备用隧道。
	txt := f.rulesetText(t)
	if !strings.Contains(txt, `meta mark set 0x5602 return`) || strings.Contains(txt, `meta mark set 0x5601 return`) {
		t.Fatalf("ruleset must mark via tunnel 2 only:\n%s", txt)
	}
	if !strings.Contains(txt, polID+":hop2") {
		t.Fatalf("mark rule must attribute to hop2:\n%s", txt)
	}
	if got := f.reloads(); got != 2 { // initial + switch
		t.Fatalf("reloads=%d, want 2", got)
	}
	if got := f.store.activeOf(polID); got != profB {
		t.Fatalf("active hop must be persisted after a successful load: %q", got)
	}
	// C1：每次探测都必须打上**它自己那条隧道**的 mark，否则包走 main 表
	// （真机上 = 全部隧道判死）。隧道是并行探测的，所以按集合断言而不是"最后一次"。
	seenPrimary := false
	for _, b := range f.prober.allBinds() {
		if b.Mark == 0 {
			t.Fatalf("probe bind must carry a non-zero mark: %+v", b)
		}
		switch b.Device {
		case "fnv-wg1":
			seenPrimary = true
			if b.Mark != 0x5601 {
				t.Fatalf("fnv-wg1 must carry 0x5601: %+v", b)
			}
		case "fnv-wg2":
			if b.Mark != 0x5602 {
				t.Fatalf("fnv-wg2 must carry 0x5602: %+v", b)
			}
		default:
			t.Fatalf("unexpected probe device: %+v", b)
		}
	}
	if !seenPrimary {
		t.Fatal("primary tunnel must be probed with its own mark")
	}
	if kinds := f.eventKinds(); !contains(kinds, "policy.switched") {
		t.Fatalf("policy.switched must be emitted: %v", kinds)
	}
	if !contains(f.eventKinds(), "tunnel.degraded") {
		t.Fatalf("tunnel.degraded must be emitted: %v", f.eventKinds())
	}
}

// 回切：首选恢复后必须等 hold_down（默认 30s）—— 早一秒都不切，到点才切。
func TestRunOnceSwitchbackHonoursHoldDown(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	f.mustReconcile(t, "initial")
	f.prober.set("fnv-wg1", false)
	for i := 0; i < 3; i++ {
		f.tick(t)
	}
	if f.store.activeOf(polID) != profB {
		t.Fatalf("precondition: should be on backup")
	}

	// 首选恢复：两次成功才回到 up（recover_threshold=2）。
	f.prober.set("fnv-wg1", true)
	for i := 0; i < 2; i++ {
		res, _ := f.tick(t)
		if res.Loaded {
			t.Fatalf("must not switch back before hold_down (tick %d)", i+1)
		}
	}
	if f.store.activeOf(polID) != profB {
		t.Fatalf("hold-down not elapsed: must stay on backup")
	}

	// hold_down 到期（t0+31s vs UpSince=t0）→ 回切。
	f.clock.Set(t0.Add(31 * time.Second))
	res, _ := f.tick(t)
	if !res.Loaded || len(res.Events) != 1 || res.Events[0].Reason != policy.SwitchReasonSwitchback ||
		res.Events[0].To != profA {
		t.Fatalf("%+v", res)
	}
	if txt := f.rulesetText(t); !strings.Contains(txt, `meta mark set 0x5601 return`) {
		t.Fatalf("switchback must restore tunnel 1:\n%s", txt)
	}
	if got := f.store.activeOf(polID); got != profA {
		t.Fatalf("active hop: %q", got)
	}
}

// 幂等（零抖动）：健康都正常时再 Tick 不得产生任何装载。
func TestTickIsIdempotent(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	f.mustReconcile(t, "initial")
	for i := 0; i < 3; i++ {
		res, _ := f.tick(t)
		if res.Loaded {
			t.Fatalf("tick %d reloaded without any change: %+v", i+1, res)
		}
	}
	if got := f.reloads(); got != 1 {
		t.Fatalf("reloads=%d, want 1", got)
	}
}

// 渲染哈希一致 + 代数未变 ⇒ 跳过（即使 Reconcile 被高频调用）。
func TestReconcileSkipsWhenHashUnchanged(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	f.mustReconcile(t, "initial")
	res, err := f.eng.Reconcile(context.Background(), "again")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Skipped || res.Loaded {
		t.Fatalf("%+v", res)
	}
	if got := f.reloads(); got != 1 {
		t.Fatalf("reloads=%d, want 1", got)
	}
}

// 快照有已知缺口（Risks 非空）⇒ 拒绝 apply：一条装载命令都不许发（fail-closed）。
func TestReconcileRefusesWhenSnapshotHasRisks(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	// 让 ip rule 观测退回到文本路径（-j 不可用）⇒ snapshot.Risks() 非空。
	f.ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "-j", "rule", "show"}, exec.Result{})
	f.ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "rule", "show"},
		exec.Result{Stdout: "0:\tfrom all lookup local\n"})

	res, err := f.eng.Reconcile(context.Background(), "apply")
	if !errors.Is(err, ErrBlockingRisks) {
		t.Fatalf("want ErrBlockingRisks, got %v", err)
	}
	if len(res.Risks) == 0 {
		t.Fatalf("risks must be reported: %+v", res)
	}
	if res.Loaded {
		t.Fatal("must not load when risks are present")
	}
	if n := f.countRun("/usr/sbin/nft", "-c", "-f"); n != 0 {
		t.Fatalf("precheck must not run, got %d", n)
	}
	if n := f.countRun("/usr/sbin/nft", "-f"); n != 0 {
		t.Fatalf("load must not run, got %d", n)
	}
	if got := f.store.activeOf(polID); got != profA {
		t.Fatalf("store must be untouched, got %q", got)
	}
}

// 装载失败 ⇒ netctl 按快照回滚，且引擎**不改库里的状态**（下一次 tick 会重试）。
//
// 两条失败路径分开断言：
//   - 提交（nft -f）失败 → ErrLoadFailed，回滚成功（不是 ErrRollbackFailed）；
//   - 提交成功但路由自检失败 → ErrRouteVerifyFailed，凭证里 RolledBack=true。
func TestReconcileRollsBackAndKeepsStateOnLoadFailure(t *testing.T) {
	t.Run("commit failure", func(t *testing.T) {
		f := newFixture(t, twoHopPolicy())
		ruleset := filepath.Join(f.runDir, "ruleset.nft")
		f.ex.SetRunOutput([]string{"/usr/sbin/nft", "-f", ruleset},
			exec.Result{ExitCode: 1, Stderr: "Error: could not process rule: No such file or directory"})

		res, err := f.eng.Reconcile(context.Background(), "apply")
		if !errors.Is(err, netctl.ErrLoadFailed) {
			t.Fatalf("want ErrLoadFailed, got %v", err)
		}
		if errors.Is(err, netctl.ErrRollbackFailed) {
			t.Fatalf("rollback must succeed here: %v", err)
		}
		if res.Loaded {
			t.Fatal("a rolled-back load must not be reported as loaded")
		}
		if got := f.store.activeOf(polID); got != profA {
			t.Fatalf("store must keep the old active hop, got %q", got)
		}
		if got := f.reloads(); got != 0 {
			t.Fatalf("reloads=%d, want 0", got)
		}
		// 故障消失后重试必须成功（没有留下半应用状态）。
		f.injectHappyState()
		f.ex.SetRunOutput([]string{"/usr/sbin/nft", "-f", ruleset}, exec.Result{})
		if res, err := f.eng.Reconcile(context.Background(), "retry"); err != nil || !res.Loaded {
			t.Fatalf("retry: %+v %v", res, err)
		}
	})

	t.Run("route verify failure", func(t *testing.T) {
		f := newFixture(t, twoHopPolicy())
		// 带 mark 0x5601 的流量走了 fnv-wg2 ⇒ 自检失败 ⇒ 必须回滚。
		f.ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
			exec.Result{Stdout: "1.1.1.1 via 10.182.0.1 dev fnv-wg2 table 1002 src 10.182.0.2 mark 0x5601 uid 0\n"})

		res, err := f.eng.Reconcile(context.Background(), "apply")
		if !errors.Is(err, netctl.ErrRouteVerifyFailed) {
			t.Fatalf("want ErrRouteVerifyFailed, got %v", err)
		}
		if !res.RolledBack {
			t.Fatalf("rollback must be reported: %+v", res)
		}
		if res.Loaded {
			t.Fatal("self-check failure must not be reported as loaded")
		}
		if got := f.store.activeOf(polID); got != profA {
			t.Fatalf("store must keep the old active hop, got %q", got)
		}
		if got := f.reloads(); got != 0 {
			t.Fatalf("reloads=%d, want 0", got)
		}
	})
}

// 超预算 ⇒ ErrBudgetExceeded **且不留半应用状态**：装载前判定，一条命令都不发，
// 库里的 active hop 也不改。放宽预算后同一次切换能正常完成（证明状态没被打坏）。
func TestRunOnceBudgetExceededLeavesNoHalfState(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	f.mustReconcile(t, "initial")
	f.prober.set("fnv-wg1", false)

	// 前两拍只有"失败 1/2 次"，健康仍是 unknown ⇒ 保留当前出口，不切换。
	for i := 0; i < 2; i++ {
		res, _ := f.tick(t)
		if res.Loaded || len(res.Events) != 0 {
			t.Fatalf("tick %d must be a no-op: %+v", i+1, res)
		}
	}
	if f.store.activeOf(polID) != profA {
		t.Fatal("precondition: still on primary")
	}
	loadsBefore := f.countRun("/usr/sbin/nft", "-f")

	// 第三拍会判定为 degraded 并触发切换；但时钟"每读一次前进 2s"⇒ 装载前就超预算。
	f.clock.Step(2 * time.Second)
	res, dur, err := f.eng.RunOnce(context.Background())
	if !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("want ErrBudgetExceeded, got %v (res=%+v dur=%v)", err, res, dur)
	}
	if res.Loaded {
		t.Fatalf("nothing may be applied when the budget is blown before load: %+v", res)
	}
	if dur <= SwitchBudget {
		t.Fatalf("injected clock should have pushed us over the budget, got %v", dur)
	}
	if n := f.countRun("/usr/sbin/nft", "-f"); n != loadsBefore {
		t.Fatalf("load commands must not run, got %d (was %d)", n, loadsBefore)
	}
	if got := f.store.activeOf(polID); got != profA {
		t.Fatalf("store must be untouched, got %q", got)
	}
	if txt := f.rulesetText(t); !strings.Contains(txt, `meta mark set 0x5601 return`) {
		t.Fatalf("kernel-facing ruleset must be untouched:\n%s", txt)
	}

	// 时钟恢复正常 → 同一次切换照常完成（健康表没有被打坏，也没有半应用残留）。
	f.clock.Step(0)
	res, dur, err = f.eng.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if !res.Loaded || dur > SwitchBudget {
		t.Fatalf("retry must load within budget: %+v dur=%v", res, dur)
	}
	if got := f.store.activeOf(polID); got != profB {
		t.Fatalf("active hop: %q", got)
	}
}

// I2：预算口径从**首次失败判定**起算，而不是本轮 tick。这里让检测跨 3 秒、切换本身几乎瞬时，
// Result.Elapsed 必须体现"检测累积"，而返回的 tick 耗时只覆盖本轮工作。
func TestRunOnceBudgetCoversDetectionWindow(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	f.mustReconcile(t, "initial")
	f.prober.set("fnv-wg1", false)

	// 两次失败：健康仍 unknown（首次失败判定记在 t0）。
	for i := 0; i < 2; i++ {
		f.tick(t)
	}
	// 第三次判定前把时钟推到 t0+3s：检测累积 3s 已过，切换本身仍是瞬时的。
	f.clock.Set(t0.Add(3 * time.Second))
	res, dur := f.tick(t)
	if !res.Loaded || len(res.Events) != 1 {
		t.Fatalf("%+v", res)
	}
	if res.Budget != SwitchBudget {
		t.Fatalf("budget=%v", res.Budget)
	}
	if res.Elapsed < 3*time.Second {
		t.Fatalf("elapsed must include the detection window (want ≥3s), got %v", res.Elapsed)
	}
	if res.Elapsed < dur {
		t.Fatalf("elapsed(%v) must not be smaller than this tick(%v)", res.Elapsed, dur)
	}
	if res.Slow {
		t.Fatalf("3s of detection is still within the 5s budget: %+v", res)
	}
}

// C1：探测层报"mark 没设上"时，Engine 必须原样上抛（绝不能折算成"隧道不通"），
// 且不落任何状态。
func TestRunOncePropagatesProbeInvariantError(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	f.mustReconcile(t, "initial")
	f.prober.setFatal(probe.ErrProbeMarkUnset)

	_, _, err := f.eng.RunOnce(context.Background())
	if !errors.Is(err, probe.ErrProbeMarkUnset) {
		t.Fatalf("want ErrProbeMarkUnset, got %v", err)
	}
	if got := f.store.activeOf(polID); got != profA {
		t.Fatalf("store must be untouched, got %q", got)
	}
	if got := f.reloads(); got != 1 {
		t.Fatalf("reloads=%d, want 1 (only the initial load)", got)
	}
	if txt := f.rulesetText(t); !strings.Contains(txt, `meta mark set 0x5601 return`) {
		t.Fatalf("ruleset must be untouched:\n%s", txt)
	}
}

// 环境/权限问题不得计入失败阈值（Commit 0 的核心后果断言）。
//
// 真机场景：NAS 上进程没有 CAP_NET_ADMIN ⇒ setsockopt(SO_BINDTODEVICE) 返回 EPERM。
// 若把它折算成"这条隧道不通"，fail_threshold=3 三次后就 degraded → 决策层切走 →
// 第二条隧道同样 EPERM → 全 down → on_all_down=block ⇒ **整机断网**。
// 正确语义是"我们没法测"，因此不产生任何健康迁移、不动库、不动内核。
func TestRunOncePermissionErrorDoesNotCountAsFailure(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	f.mustReconcile(t, "initial")
	f.prober.setFatal(fmt.Errorf("netctl: SO_BINDTODEVICE fnv-wg1: %w", syscall.EPERM))

	// fail_threshold 归一后是 3：跑 5 轮（>3），任何一轮都不得出现失败累计。
	for round := 0; round < 5; round++ {
		_, _, err := f.eng.RunOnce(context.Background())
		if !errors.Is(err, syscall.EPERM) {
			t.Fatalf("round %d: want EPERM propagated, got %v", round, err)
		}
		if !probe.IsFatal(err) {
			t.Fatalf("round %d: EPERM must be fatal: %v", round, err)
		}
		st, serr := f.eng.State(context.Background())
		if serr != nil {
			t.Fatalf("round %d: state: %v", round, serr)
		}
		if h, ok := st.Health[profA]; ok {
			if h.ConsecFail != 0 || h.State == policy.HealthDegraded || h.State == policy.HealthDown {
				t.Fatalf("round %d: permission error counted as a tunnel failure: %+v", round, h)
			}
		}
		if got := f.store.activeOf(polID); got != profA {
			t.Fatalf("round %d: store must be untouched, got %q", round, got)
		}
	}
	if got := f.reloads(); got != 1 {
		t.Fatalf("reloads=%d, want 1 (only the initial load)", got)
	}
	if txt := f.rulesetText(t); !strings.Contains(txt, `meta mark set 0x5601 return`) {
		t.Fatalf("ruleset must be untouched:\n%s", txt)
	}
}

// M1.2：观测面必须把"阻断"与"直连"分开 —— 两者在活动出口表里都是 ProfileID == ""。
func TestStateExposesHopKinds(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	f.mustReconcile(t, "initial")
	st, err := f.eng.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := st.HopKinds[polID]; got != policy.HopKindTunnel {
		t.Fatalf("want tunnel, got %q", got)
	}

	// 只剩一条候选、全是 down、on_all_down=block ⇒ blocked（不是 direct）。
	blocking := twoHopPolicy()
	blocking.Egress = []policy.EgressHop{{Priority: 1, ProfileID: profA}}
	fb := newFixture(t, blocking)
	fb.prober.set("fnv-wg1", false)
	for i := 0; i < 3; i++ {
		fb.tick(t)
	}
	st, err = fb.eng.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := st.HopKinds[polID]; got != policy.HopKindBlocked {
		t.Fatalf("want blocked, got %q", got)
	}

	// 同一条策略改 on_all_down=direct ⇒ direct。
	directing := twoHopPolicy()
	directing.Egress = []policy.EgressHop{{Priority: 1, ProfileID: profA}}
	directing.OnAllDown = policy.OnAllDownDirect
	fd := newFixture(t, directing)
	fd.prober.set("fnv-wg1", false)
	for i := 0; i < 3; i++ {
		fd.tick(t)
	}
	st, err = fd.eng.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := st.HopKinds[polID]; got != policy.HopKindDirect {
		t.Fatalf("want direct, got %q", got)
	}
}

// R1 的两条路径（端到端）：全候选不可用时 block 会真的写 drop，direct 会真的走直连。
func TestAllDownBlockVsDirect(t *testing.T) {
	for _, tc := range []struct{ mode string }{
		{mode: policy.OnAllDownBlock},
		{mode: policy.OnAllDownDirect},
	} {
		p := twoHopPolicy()
		p.Egress = []policy.EgressHop{{Priority: 1, ProfileID: profA}} // 没有备用，也没有直连候选
		p.OnAllDown = tc.mode
		f := newFixture(t, p)
		f.prober.set("fnv-wg1", false)
		for i := 0; i < 3; i++ {
			f.tick(t)
		}
		txt := f.rulesetText(t)
		evs := f.events
		if len(evs) == 0 {
			t.Fatalf("%s: expected events", tc.mode)
		}
		switch tc.mode {
		case policy.OnAllDownBlock:
			if !strings.Contains(txt, "meta mark set 0x5f00 drop") {
				t.Fatalf("block must render a drop with the reserved mark:\n%s", txt)
			}
			if !strings.Contains(txt, polID+":blocked") {
				t.Fatalf("block rule must be attributed:\n%s", txt)
			}
			if strings.Contains(txt, "0x5601") {
				t.Fatalf("blocked policy must not keep a usable tunnel mark:\n%s", txt)
			}
		case policy.OnAllDownDirect:
			if !strings.Contains(txt, polID+":direct") {
				t.Fatalf("direct must render a return without a mark:\n%s", txt)
			}
			if strings.Contains(txt, "0x5f00") {
				t.Fatalf("direct must not drop:\n%s", txt)
			}
		}
	}
}

// 所有新命令都必须走 Executor 且 argv 里没有 shell 元字符（无 shell 约束）。
func TestAllCommandsAreExecutorArgvWithoutShellMeta(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	f.mustReconcile(t, "initial")
	f.prober.set("fnv-wg1", false)
	for i := 0; i < 3; i++ {
		f.tick(t)
	}
	runs := 0
	for _, r := range f.ex.Records() {
		if r.Kind != "run" {
			continue
		}
		runs++
		if len(r.Argv) == 0 || !strings.HasPrefix(r.Argv[0], "/") {
			t.Fatalf("argv[0] must be an absolute path: %v", r.Argv)
		}
		for _, a := range r.Argv {
			if strings.ContainsAny(a, ";&|`$()<>\n\r\x00") {
				t.Fatalf("argv must not contain shell metacharacters: %q in %v", a, r.Argv)
			}
		}
	}
	if runs == 0 {
		t.Fatal("expected some commands")
	}
}

// 引擎循环：context 取消后 Run 必须立刻返回（不阻塞、不睡）。
func TestRunStopsOnContextCancel(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.eng.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}
