package routing

// 计划（plan_hash）与回滚的测试（Task 15 的引擎侧）。
//
// 这里钉的是全局裁定 R3 的两条硬约束：
//   - apply **必须**校验 plan_hash（不匹配就是 ErrPlanStale，且内核零改动）；
//   - 回滚回到"上一代**真的装载过**的规则集"，并且把库里的生效出口一并带回那一代
//     （否则下一个 tick 会把新一代装回去，回滚等于没做）。

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/netctl"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
)

// Plan 的哈希口径不含代数：装载后代数 +1，但同一个库状态下算出的哈希必须不变，
// 否则"预览 → apply"必然报 PLAN_STALE。
func TestPlanHashStableAfterLoad(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	pv, err := f.eng.Plan(context.Background(), nil)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if pv.PlanHash == "" || pv.Nft == "" || len(pv.Ops) == 0 {
		t.Fatalf("plan must carry hash/nft/ops: %+v", pv)
	}
	if len(pv.Ruleset.MarkOut) == 0 {
		t.Fatalf("plan must compile the policy into mark rules")
	}
	// 装载（用同一份哈希）。
	res, err := f.eng.ApplyPlan(context.Background(), pv.PlanHash)
	if err != nil {
		t.Fatalf("ApplyPlan: %v", err)
	}
	if !res.Loaded || res.Generation != 1 {
		t.Fatalf("apply must load generation 1: %+v", res)
	}
	// 已装载状态下再算一次：哈希必须仍然等于刚才那一份（代数不进哈希）。
	pv2, err := f.eng.Plan(context.Background(), nil)
	if err != nil {
		t.Fatalf("Plan after load: %v", err)
	}
	if pv2.PlanHash != pv.PlanHash {
		t.Fatalf("plan hash must not depend on generation: %q vs %q", pv2.PlanHash, pv.PlanHash)
	}
	// 重复 apply：内容没变 → 零抖动跳过（不重复装载）。
	res2, err := f.eng.ApplyPlan(context.Background(), pv.PlanHash)
	if err != nil {
		t.Fatalf("second ApplyPlan: %v", err)
	}
	if !res2.Skipped || res2.Loaded {
		t.Fatalf("identical plan must be skipped (zero jitter): %+v", res2)
	}
}

// 哈希不匹配必须**一条命令都不发**（内核零改动）：这是"看着 A 实际执行 B"的唯一防线。
func TestApplyPlanRejectsStaleHash(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	before := f.reloads()
	res, err := f.eng.ApplyPlan(context.Background(), "deadbeef")
	if !errors.Is(err, ErrPlanStale) {
		t.Fatalf("want ErrPlanStale, got %v", err)
	}
	if res.Loaded {
		t.Fatalf("stale plan must not load: %+v", res)
	}
	if after := f.reloads(); after != before {
		t.Fatalf("stale plan must not touch the kernel (reloads %d → %d)", before, after)
	}
	if n := f.countRun("/usr/sbin/nft", "-f"); n != 0 {
		t.Fatalf("stale plan must not run nft -f, ran %d times", n)
	}
	// 空哈希同样拒绝（客户端漏传字段不能变成"用最新计划"）。
	if _, err := f.eng.ApplyPlan(context.Background(), ""); !errors.Is(err, ErrPlanStale) {
		t.Fatalf("empty hash must be rejected, got %v", err)
	}
}

// apply 成功后 State 必须能读出"最近一次装载前快照的 risks"（未观测时如实说未观测）。
func TestStateExposesRisks(t *testing.T) {
	f := newBareFixture(t, twoHopPolicy())
	st, err := f.eng.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.RisksObserved {
		t.Fatalf("risks must be unobserved before any load")
	}
	var noted bool
	for _, p := range st.Problems {
		if len(p) > 6 && p[:6] == "risks:" {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("unobserved risks must be reported in problems: %v", st.Problems)
	}
}

// 回滚：内核与库一起回到上一代；没有上一代时是 ErrNoPreviousGeneration（不是"回滚失败"）。
func TestRollbackRestoresPreviousGeneration(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	// 第 1 代：主隧道（active=profA ⇒ mark 0x5601）。
	f.mustReconcile(t, "initial")
	if txt := f.rulesetText(t); !strings.Contains(txt, "meta mark set 0x5601 return") {
		t.Fatalf("generation 1 must mark via tunnel 1:\n%s", txt)
	}

	// 改库里的生效出口 → 第 2 代走备用隧道（0x5602）。
	f.store.mu.Lock()
	f.store.active[polID] = policyActive(profB)
	f.store.mu.Unlock()
	f.mustReconcile(t, "manual-change")
	if txt := f.rulesetText(t); !strings.Contains(txt, "meta mark set 0x5602 return") {
		t.Fatalf("generation 2 must mark via tunnel 2:\n%s", txt)
	}

	// 回滚 → 内核回到第 1 代。
	res, err := f.eng.Rollback(context.Background())
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if !res.Loaded || res.Generation != 3 { // 代数只增（审计序号），内容回到第 1 代
		t.Fatalf("rollback must load a new generation number: %+v", res)
	}
	if txt := f.rulesetText(t); !strings.Contains(txt, "meta mark set 0x5601 return") {
		t.Fatalf("rollback must restore generation 1 ruleset:\n%s", txt)
	}
	// 库里的生效出口也必须回到那一代（否则下一个 tick 会把新一代装回来）。
	if got := f.store.activeOf(polID); got != profA {
		t.Fatalf("rollback must restore the persisted active hop, got %q", got)
	}
	// 只能回退一代：再回滚 → ErrNoPreviousGeneration。
	if _, err := f.eng.Rollback(context.Background()); !errors.Is(err, ErrNoPreviousGeneration) {
		t.Fatalf("second rollback must be refused, got %v", err)
	}
}

// 从未装载过 → 没有上一代可回滚。
func TestRollbackWithoutHistory(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	if _, err := f.eng.Rollback(context.Background()); !errors.Is(err, ErrNoPreviousGeneration) {
		t.Fatalf("want ErrNoPreviousGeneration, got %v", err)
	}
}

// risks 非空时回滚同样被拒绝（fail-closed 对任何装满路径一视同仁）。
func TestRollbackRejectsRisks(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	f.mustReconcile(t, "initial")
	// 造出"上一代"：改一次生效出口并装载（回滚的基线只来自**成功装载过**的那一份）。
	f.store.mu.Lock()
	f.store.active[polID] = policyActive(profB)
	f.store.mu.Unlock()
	f.mustReconcile(t, "second")
	// 让下一次快照出现"已知缺口"：ip rule 退回文本解析（结构化输出不可用）。
	f.injectTextOnlyRules()
	_, err := f.eng.Rollback(context.Background())
	if !errors.Is(err, netctl.ErrRisksPresent) {
		t.Fatalf("want ErrRisksPresent, got %v", err)
	}
	if !errors.Is(err, ErrBlockingRisks) {
		t.Fatalf("want double sentinel ErrBlockingRisks, got %v", err)
	}
}

// LoopStarted 必须如实反映"循环是否在跑"（T16 用它断言 dry-run 不启循环）。
func TestLoopStarted(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	if f.eng.LoopStarted() {
		t.Fatal("loop must not be running before Run")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.eng.Run(ctx) }()
	waitFor(t, func() bool { return f.eng.LoopStarted() })
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run must return context.Canceled, got %v", err)
	}
	waitFor(t, func() bool { return !f.eng.LoopStarted() })
}

// policyActive 造一个"库里的生效出口"记录（回滚要靠它把库一并带回上一代）。
func policyActive(profileID string) policy.ActiveHop {
	return policy.ActiveHop{ProfileID: profileID, Since: t0}
}

// injectTextOnlyRules 让下一次快照走"文本回退"路径：`-j` 不可用 + 文本输出非空。
//
// 这正是 netctl 判为 Risks 的形态（FallbackRisk）：能从文本凑出一份基线，但 uidrange/
// 端口段等属性无法重建 —— 一份凑出来的基线不是回滚依据，所以 apply/rollback 都必须拒绝。
func (f *fixture) injectTextOnlyRules() {
	f.ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "-j", "rule", "show"}, exec.Result{})
	f.ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "rule", "show"},
		exec.Result{Stdout: "10001:\tfrom all fwmark 0x5601/0xffff lookup 1001\n"})
}

// waitFor 轮询最多 2s（真时钟；这里没有可注入的时间源——goroutine 的调度本来就不受控）。
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met within 2s")
}

// F3：并发忙必须可判别（不能当成"内容没变，已装载"）。
//
// Skipped 的语义是"看过了，内容没变"，而 busy 是"根本没看"。把两者混在一起，
// API 会 200 并写"已装载"审计 —— 用户以为改完了，实际什么都没发生。
func TestApplyPlanBusyIsAnError(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	pv, err := f.eng.Plan(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// 占住单飞信号量，模拟"另一个规则变更正在进行"。
	if !f.eng.begin() {
		t.Fatal("test setup: engine must be idle")
	}
	defer f.eng.end()
	if _, err := f.eng.ApplyPlan(context.Background(), pv.PlanHash); !errors.Is(err, ErrBusy) {
		t.Fatalf("busy apply must return ErrBusy, got %v", err)
	}
	if _, err := f.eng.Rollback(context.Background()); !errors.Is(err, ErrBusy) {
		t.Fatalf("busy rollback must return ErrBusy, got %v", err)
	}
	if n := f.countRun("/usr/sbin/nft", "-f"); n != 0 {
		t.Fatalf("busy must not touch the kernel, ran nft -f %d times", n)
	}
}

// F7：risks_observed 只在"真读到现状且 risks 判定完成"时为 true。
//
// 未观测时把 risksObserved 置 true，State 就会报 `risks_observed:true, risks:[]` ——
// 那正好违反"未观测 ≠ 没有风险"：一次读失败会被读成"检查过了，很干净"。
func TestRisksObservedRequiresRealObservation(t *testing.T) {
	f := newBareFixture(t, twoHopPolicy()) // 不注入任何伪输出 = 快照未观测
	pv, err := f.eng.Plan(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.eng.ApplyPlan(context.Background(), pv.PlanHash)
	if !errors.Is(err, netctl.ErrStateUnobserved) {
		t.Fatalf("want ErrStateUnobserved, got %v", err)
	}
	st, err := f.eng.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.RisksObserved {
		t.Fatal("risks_observed must stay false when the snapshot was unobserved (F7)")
	}
	if len(st.Risks) != 0 {
		t.Fatalf("unobserved must not publish risks: %v", st.Risks)
	}
	var noted bool
	for _, p := range st.Problems {
		if strings.HasPrefix(p, "risks:") {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("unobserved risks must be explained in problems: %v", st.Problems)
	}
}

// F5：预览必须能在**内存里**合并一条策略（未保存的改动），并把它算进规则集/哈希。
//
// 旧实现只看库内现状：用户改完点预览，看到的永远是旧规则集与旧哈希，
// `in_ruleset` 恒 false —— 那不是预览，是欺骗。
func TestPlanOverrideIncludesUnsavedPolicy(t *testing.T) {
	f := newFixture(t, twoHopPolicy())
	// 库里这条策略是停用的（编译时会被跳过）。
	f.store.mu.Lock()
	f.store.policies[0].Enabled = false
	f.store.mu.Unlock()
	base, err := f.eng.Plan(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(base.Ruleset.MarkOut) != 1 { // 只剩守卫那一条
		t.Fatalf("disabled policy must not be compiled: %+v", base.Ruleset.MarkOut)
	}
	// 预览里把它启用（未保存）。
	p := *f.store.policies[0]
	p.Enabled = true
	got, err := f.eng.Plan(context.Background(), &p)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Ruleset.MarkOut) <= len(base.Ruleset.MarkOut) {
		t.Fatalf("override must add rules: base %d, with override %d",
			len(base.Ruleset.MarkOut), len(got.Ruleset.MarkOut))
	}
	if got.PlanHash == base.PlanHash {
		t.Fatal("override must change the plan hash")
	}
	var found bool
	for _, r := range got.Ruleset.MarkOut {
		if r.PolicyID == p.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("override policy must appear in the compiled ruleset")
	}
}
