package api

// 路由端点的测试（Task 15 的下半部分）。
//
// 分两类：
//   - 错误码映射：apply/rollback 把引擎的哨兵翻成 T17 能分支的稳定 code
//     （PLAN_STALE / RULE_RISKS_PRESENT / STATE_UNOBSERVED / ROLLBACK_FAILED /
//     ROUTE_VERIFY_FAILED）。这些用 fakeRouting 直接注入错误，测的是**契约**。
//   - route-verify：走真实 netctl.VerifyRoute + DryRun 注入的 `ip route get` 输出，
//     测的是"内核说不通过时信封里必须带 argv/期望/实际"（排障全靠它）。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/auth"
	"github.com/LynnLin-beep/FnVpn/internal/control"
	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/driver"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/netctl"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
	"github.com/LynnLin-beep/FnVpn/internal/routing"
	"github.com/LynnLin-beep/FnVpn/internal/secrets"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// fakeRouting 是 RoutingControl 的测试实现：只回放预设结果/错误。
type fakeRouting struct {
	mu        sync.Mutex
	state     routing.State
	plan      routing.Preview
	planErr   error
	overrides []*policy.Policy

	applyRes routing.Result
	applyErr error
	applied  []string // 收到的 plan_hash（断言"校验用的就是它"）

	rollbackRes routing.Result
	rollbackErr error
}

func (f *fakeRouting) State(context.Context) (routing.State, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state, nil
}

func (f *fakeRouting) Plan(_ context.Context, override *policy.Policy) (routing.Preview, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.overrides = append(f.overrides, override)
	return f.plan, f.planErr
}

// lastOverride 返回最近一次预览时传进来的策略（断言"预览用的是 body 里的改动"）。
func (f *fakeRouting) lastOverride() *policy.Policy {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.overrides) == 0 {
		return nil
	}
	return f.overrides[len(f.overrides)-1]
}

func (f *fakeRouting) ApplyPlan(_ context.Context, planHash string) (routing.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied = append(f.applied, planHash)
	return f.applyRes, f.applyErr
}

func (f *fakeRouting) Rollback(context.Context) (routing.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rollbackRes, f.rollbackErr
}

func (f *fakeRouting) appliedHashes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.applied...)
}

// routingFixture 是路由用例的装配：真实 store/exec/Applier + fake 路由引擎。
type routingFixture struct {
	srv  *Server
	st   *store.Store
	dir  string
	dry  *exec.DryRun
	h    http.Handler
	cook *http.Cookie
	csrf string
	fr   *fakeRouting
	hdr  map[string]string
}

// newRoutingFixture 走与生产同一条装配路径（Sealer/Applier/Executor 都是真的），
// 只把 Routing 换成 fake。
func newRoutingFixture(t *testing.T, fr *fakeRouting) *routingFixture {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	enc, err := auth.HashPassword("pw-123456")
	if err != nil {
		t.Fatal(err)
	}
	key, err := secrets.LoadOrCreateKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := secrets.NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	st.SetSealer(sealer)
	dry := exec.NewDryRun(filepath.Join(dir, "dryroot"))
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if fr == nil {
		fr = &fakeRouting{}
	}
	srv := NewServer(Deps{
		Store: st, Auth: auth.NewManager(st, enc), Exec: dry,
		Applier: control.NewApplier(dry, filepath.Join(dir, "snapshots")).WithLogger(logger),
		Sealer:  sealer, Logger: logger, DryRun: true,
		Routing: fr, GuardPort: 8099,
	})
	h := srv.Handler()
	cook, csrf := loginOK(t, h, "pw-123456")
	return &routingFixture{srv: srv, st: st, dir: dir, dry: dry, h: h, cook: cook, csrf: csrf, fr: fr,
		hdr: authHdr(cook.String(), csrf)}
}

// apply 发一次 apply（带 CSRF）。
func (f *routingFixture) apply(t *testing.T, hash string) *httptest.ResponseRecorder {
	t.Helper()
	return doJSON(t, f.h, "POST", "/api/v1/routing/apply", map[string]string{"plan_hash": hash}, f.hdr)
}

// plan_hash 必须校验（防"看着 A 实际执行 B"）：引擎报 PLAN_STALE → 409 PLAN_STALE。
func TestRoutingApplyRejectsStaleHash(t *testing.T) {
	f := newRoutingFixture(t, &fakeRouting{applyErr: fmt.Errorf("%w: given %q", routing.ErrPlanStale, "deadbeef")})
	rec := f.apply(t, "deadbeef")
	if rec.Code != http.StatusConflict {
		t.Fatalf("want 409, got %d: %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "PLAN_STALE" {
		t.Fatalf("want PLAN_STALE, got %q (%s)", code, rec.Body)
	}
	// 传给引擎的必须是用户看到的那一份哈希（而不是服务端"顺手取最新的"）。
	if got := f.fr.appliedHashes(); len(got) != 1 || got[0] != "deadbeef" {
		t.Fatalf("engine must receive the given plan_hash, got %v", got)
	}
}

// Risks 非空必须拒绝，且 detail 里要有 risks 列表（UI 要逐条列给用户）。
func TestRoutingApplyRejectsRisks(t *testing.T) {
	risk := "ip rule 退回文本解析（uidrange/端口段无法重建）"
	f := newRoutingFixture(t, &fakeRouting{
		applyRes: routing.Result{Risks: []string{risk}},
		applyErr: fmt.Errorf("%w: %s", netctl.ErrRisksPresent, risk),
	})
	rec := f.apply(t, "h1")
	if rec.Code != http.StatusConflict {
		t.Fatalf("want 409, got %d: %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "RULE_RISKS_PRESENT" {
		t.Fatalf("want RULE_RISKS_PRESENT, got %q (%s)", code, rec.Body)
	}
	var body struct {
		Error struct {
			Detail string   `json:"detail"`
			Risks  []string `json:"risks"`
		} `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if len(body.Error.Risks) != 1 || body.Error.Risks[0] != risk {
		t.Fatalf("risks must be structured in the envelope: %s", rec.Body)
	}
	if !strings.Contains(body.Error.Detail, risk) {
		t.Fatalf("detail must carry the risk text: %s", rec.Body)
	}
}

// 读不到现状 → 409 STATE_UNOBSERVED（拒绝在未知基线上叠加变更）。
func TestRoutingApplyRejectsUnobservedState(t *testing.T) {
	f := newRoutingFixture(t, &fakeRouting{applyErr: fmt.Errorf("%w: no output", netctl.ErrStateUnobserved)})
	rec := f.apply(t, "h1")
	if rec.Code != http.StatusConflict || errCode(t, rec) != "STATE_UNOBSERVED" {
		t.Fatalf("want 409 STATE_UNOBSERVED, got %d %s", rec.Code, rec.Body)
	}
}

// 回滚失败 = 内核处于未知状态：必须 502，且不能说"已回滚"。
func TestRoutingApplyMapsRollbackFailed(t *testing.T) {
	f := newRoutingFixture(t, &fakeRouting{applyErr: fmt.Errorf("%w: restore failed", netctl.ErrRollbackFailed)})
	rec := f.apply(t, "h1")
	if rec.Code != http.StatusBadGateway || errCode(t, rec) != "ROLLBACK_FAILED" {
		t.Fatalf("want 502 ROLLBACK_FAILED, got %d %s", rec.Code, rec.Body)
	}
}

// 自检不通过也是 502（规则集装上了但内核决策不符），且 detail 带 argv/期望/实际。
func TestRoutingApplyMapsRouteVerifyFailed(t *testing.T) {
	f := newRoutingFixture(t, &fakeRouting{
		applyErr: fmt.Errorf("%w: probe 1.1.1.1 mark 0x5601 went via %q (want %q)",
			netctl.ErrRouteVerifyFailed, "fnv-wg9", "fnv-wg1"),
	})
	rec := f.apply(t, "h1")
	if rec.Code != http.StatusBadGateway || errCode(t, rec) != "ROUTE_VERIFY_FAILED" {
		t.Fatalf("want 502 ROUTE_VERIFY_FAILED, got %d %s", rec.Code, rec.Body)
	}
}

// 成功路径：回显 hash/generation/ops 与自检结果（UI 的"应用成功"页要用）。
func TestRoutingApplySuccess(t *testing.T) {
	f := newRoutingFixture(t, &fakeRouting{applyRes: routing.Result{
		PlanHash: "h-after", Generation: 3, Loaded: true, Ops: 2,
		VChecks: []netctl.Check{{Probe: netip.MustParseAddr("1.1.1.1"), Mark: 0x5601,
			Iface: "fnv-wg1", Observed: true, OK: true, Checked: 1, Total: 1}},
		Notes: []string{"n"},
	}})
	rec := f.apply(t, "h-after")
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body)
	}
	var body struct {
		PlanHash   string `json:"plan_hash"`
		Generation int64  `json:"generation"`
		Loaded     bool   `json:"loaded"`
		Ops        int    `json:"ops"`
		Checks     []struct {
			OK bool `json:"ok"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("bad apply body: %s", rec.Body)
	}
	if body.PlanHash != "h-after" || body.Generation != 3 || !body.Loaded || body.Ops != 2 || len(body.Checks) != 1 {
		t.Fatalf("apply response must echo the receipt: %s", rec.Body)
	}
}

// apply 是写操作：缺 CSRF 必须 403（且引擎一次都不会被调用）。
func TestRoutingApplyRequiresCSRF(t *testing.T) {
	f := newRoutingFixture(t, nil)
	rec := doJSON(t, f.h, "POST", "/api/v1/routing/apply", map[string]string{"plan_hash": "h1"},
		map[string]string{"Cookie": f.cook.String()})
	if rec.Code != http.StatusForbidden || errCode(t, rec) != "CSRF_INVALID" {
		t.Fatalf("want 403 CSRF_INVALID, got %d %s", rec.Code, rec.Body)
	}
	if got := f.fr.appliedHashes(); len(got) != 0 {
		t.Fatalf("engine must not be called without csrf: %v", got)
	}
}

// 观测面：只读接口只要会话（**不需 CSRF**），且必须逐项给出观测标记与 problems。
//
// 硬约束 1：未观测 ≠ 通过、≠ 不存在。所以响应里 observed/problems/risks_observed
// 是并列的字段，UI 不能只看 observed。
func TestRoutingStateReadableWithoutCSRF(t *testing.T) {
	f := newRoutingFixture(t, &fakeRouting{state: routing.State{
		Observed: true, RulesObserved: true, RisksObserved: false,
		Problems:   []string{"counters: 未观测（`nft -j list table` 没有输出或表不存在）"},
		Generation: 2, Mark: 0x5600,
		Tunnels: []routing.TunnelState{{ProfileID: "prof_aaaaaaaa", Iface: "fnv-wg1", Idx: 1,
			Mark: 0x5601, Table: 1001, Prio: 10001, Health: policy.Health{State: policy.HealthUp}}},
		Routes: []routing.RouteEntry{{Table: 1001, Dst: "default", Dev: "fnv-wg1"}},
		Risks:  nil,
		Guard:  policy.Guard{Port: 8099},
	}})
	rec := doJSON(t, f.h, "GET", "/api/v1/routing/state", nil, map[string]string{"Cookie": f.cook.String()})
	if rec.Code != http.StatusOK {
		t.Fatalf("state must be readable with session only, got %d %s", rec.Code, rec.Body)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("bad state body: %s", rec.Body)
	}
	for _, k := range []string{"observed", "problems", "tunnels", "routes", "risks", "risks_observed",
		"rules", "counters", "checks", "generation", "hop_kinds", "guard"} {
		if _, ok := body[k]; !ok {
			t.Fatalf("state must expose %q: %s", k, rec.Body)
		}
	}
	if obs, _ := body["risks_observed"].(bool); obs {
		t.Fatalf("risks_observed must stay false (未观测 ≠ 没有风险): %s", rec.Body)
	}
}

// rollback：没有上一代 → 409 NO_PREVIOUS_RULESET；成功 → 200 + generation。
func TestRoutingRollbackEnvelope(t *testing.T) {
	f := newRoutingFixture(t, &fakeRouting{rollbackErr: routing.ErrNoPreviousGeneration})
	rec := doJSON(t, f.h, "POST", "/api/v1/routing/rollback", nil, f.hdr)
	if rec.Code != http.StatusConflict || errCode(t, rec) != "NO_PREVIOUS_RULESET" {
		t.Fatalf("want 409 NO_PREVIOUS_RULESET, got %d %s", rec.Code, rec.Body)
	}

	f2 := newRoutingFixture(t, &fakeRouting{rollbackRes: routing.Result{
		PlanHash: "prev", Generation: 4, Loaded: true, Ops: 1,
	}})
	rec = doJSON(t, f2.h, "POST", "/api/v1/routing/rollback", nil, f2.hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("rollback: %d %s", rec.Code, rec.Body)
	}
	var body struct {
		PlanHash   string `json:"plan_hash"`
		Generation int64  `json:"generation"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.PlanHash != "prev" || body.Generation != 4 {
		t.Fatalf("rollback must echo the receipt: %s", rec.Body)
	}
}

// route-verify：不通过时 502 + ROUTE_VERIFY_FAILED，并把期望/实际 dev 一起回显（排障要用）。
//
// 判据来自内核（`ip -4 route get`），不是"规则集里写没写"：规则集写对了但没生效，
// 只有内核能回答。
func TestRouteVerifyFailureEnvelope(t *testing.T) {
	f := newRoutingFixture(t, nil)
	cr := mustCreateProfile(t, f.h, f.hdr, "verify")
	mark := policy.MarkString(domain.MarkFor(cr.TableID))
	// 注入"带该 mark 的探测走了别的隧道"：真实的失败形态（掩码错/表被覆盖）。
	f.dry.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", mark},
		exec.Result{Stdout: "1.1.1.1 dev fnv-wg2 table 1002 src 10.182.0.2 mark " + mark + " uid 0\n"})

	rec := doJSON(t, f.h, "GET", "/api/v1/profiles/"+cr.ID+"/route-verify", nil,
		map[string]string{"Cookie": f.cook.String()})
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("want 502, got %d: %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "ROUTE_VERIFY_FAILED" {
		t.Fatalf("want ROUTE_VERIFY_FAILED, got %q (%s)", code, rec.Body)
	}
	var body struct {
		Error struct {
			Detail string `json:"detail"`
		} `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	for _, want := range []string{"ip -4 route get 1.1.1.1 mark " + mark, "fnv-wg2", cr.Iface} {
		if !strings.Contains(body.Error.Detail, want) {
			t.Fatalf("detail must contain %q, got %q", want, body.Error.Detail)
		}
	}
}

// 通过路径：输出与期望一致 → 200 + observed:true + ok:true。
func TestRouteVerifySuccess(t *testing.T) {
	f := newRoutingFixture(t, nil)
	cr := mustCreateProfile(t, f.h, f.hdr, "verify-ok")
	mark := policy.MarkString(domain.MarkFor(cr.TableID))
	f.dry.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", mark},
		exec.Result{Stdout: "1.1.1.1 dev " + cr.Iface + " table 1001 src 10.181.0.2 mark " + mark + " uid 0\n"})

	rec := doJSON(t, f.h, "GET", "/api/v1/profiles/"+cr.ID+"/route-verify", nil,
		map[string]string{"Cookie": f.cook.String()})
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body)
	}
	var body struct {
		OK       bool   `json:"ok"`
		Observed bool   `json:"observed"`
		Iface    string `json:"actual_iface"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if !body.OK || !body.Observed || body.Iface != cr.Iface {
		t.Fatalf("verify must report observed ok: %s", rec.Body)
	}
}

// 没测成（DryRun 未注入输出）→ 200 + observed:false。绝不能报成"通过"，
// 也不该报成"失败"（那会把每次 dry-run 都判红）。
func TestRouteVerifyUnobservedIsNotSuccess(t *testing.T) {
	f := newRoutingFixture(t, nil)
	cr := mustCreateProfile(t, f.h, f.hdr, "verify-unobs")
	rec := doJSON(t, f.h, "GET", "/api/v1/profiles/"+cr.ID+"/route-verify", nil,
		map[string]string{"Cookie": f.cook.String()})
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200 (未观测不是失败), got %d: %s", rec.Code, rec.Body)
	}
	var body struct {
		OK       bool `json:"ok"`
		Observed bool `json:"observed"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.OK || body.Observed {
		t.Fatalf("unobserved must be ok=false observed=false: %s", rec.Body)
	}
}

// 站点路由的**历史回写**（约束 3）：站点网段撤销依赖 spec.PrevSiteCIDRs。
//
// 场景：两网段 → 改成一网段 → 第二次 apply 必须产出撤销命令。
// 这条链路的价值全在"历史真的落库了"：如果 PrevSiteCIDRs 只活在内存里，删掉一个
// 站点对端之后，上一代铺下的 `route replace <cidr> dev fnv-*` 就永远没人删 ——
// 整个远端网段被吸进一个不再有对端的隧道（黑洞，现象是"远端局域网访问超时"）。
func TestApplyPersistsPrevSiteCIDRsAndRevokesStale(t *testing.T) {
	f := newRoutingFixture(t, nil)
	cr := mustCreateProfile(t, f.h, f.hdr, "s2s")

	// 两个站点对端，各宣告一个远端网段。
	for _, one := range []struct{ name, cidr string }{
		{"site-bj", "192.168.50.0/24"},
		{"site-sh", "192.168.60.0/24"},
	} {
		rec := doJSON(t, f.h, "POST", "/api/v1/profiles/"+cr.ID+"/peers", map[string]any{
			"name": one.name, "kind": "site", "endpoint": "vpn.example.com:51820",
			"allowed_cidrs": []string{one.cidr},
		}, f.hdr)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create peer %s: %d %s", one.name, rec.Code, rec.Body)
		}
	}

	// 第一次 apply：成功后历史 = 两网段。
	if hash, _ := f.plan(t, cr.ID); hash == "" {
		t.Fatal("plan must return a hash")
	} else if rec := doJSON(t, f.h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": hash}, f.hdr); rec.Code != http.StatusOK {
		t.Fatalf("first apply: %d %s", rec.Code, rec.Body)
	}
	prev := f.prevSiteCIDRs(t, cr.ID)
	if len(prev) != 2 || prev[0].String() != "192.168.50.0/24" || prev[1].String() != "192.168.60.0/24" {
		t.Fatalf("PrevSiteCIDRs must persist both site CIDRs, got %v", prev)
	}
	f.dry.Reset()

	// 删掉第二个站点对端 → 本代只剩一个网段。
	peers, err := f.st.ListPeers(context.Background(), cr.ID)
	if err != nil {
		t.Fatal(err)
	}
	victim := ""
	for _, p := range peers {
		if p.Name == "site-sh" {
			victim = p.ID
		}
	}
	if victim == "" {
		t.Fatal("peer site-sh must exist")
	}
	rec := doJSON(t, f.h, "DELETE", "/api/v1/profiles/"+cr.ID+"/peers/"+victim, nil, f.hdr)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete peer: %d %s", rec.Code, rec.Body)
	}

	// 第二次 apply：计划里必须出现"撤销 192.168.60.0/24"的精确 delete 命令
	// （dst + dev + table 全精确，不用 flush —— flush 会连带删掉同 dev 的更具体路由）。
	delArgv := strings.Join([]string{"/usr/sbin/ip", "-4", "route", "del", "192.168.60.0/24",
		"dev", cr.Iface, "table", "main"}, " ")
	hash, cmds := f.plan(t, cr.ID)
	if !containsString(cmds, delArgv) {
		t.Fatalf("second plan must revoke the stale site CIDR, commands: %v", cmds)
	}
	if rec := doJSON(t, f.h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": hash}, f.hdr); rec.Code != http.StatusOK {
		t.Fatalf("second apply: %d %s", rec.Code, rec.Body)
	}
	// 撤销命令真的被执行了（DryRun 只记录，不执行）。
	if !f.ranArgv(delArgv) {
		t.Fatalf("stale site route revoke must actually run, records: %v", f.dry.Records())
	}
	// 历史收敛到本代（一个网段）：下一代不会重复撤销、也不会漏撤。
	if prev := f.prevSiteCIDRs(t, cr.ID); len(prev) != 1 || prev[0].String() != "192.168.50.0/24" {
		t.Fatalf("PrevSiteCIDRs must converge to this generation, got %v", prev)
	}
}

// plan 取一次变更计划，返回 (哈希, 逐条 argv 文本)。
//
// /plan 的回显刻意只有哈希 + argv：正文里有私钥，绝不进响应。
func (f *routingFixture) plan(t *testing.T, profileID string) (string, []string) {
	t.Helper()
	rec := doJSON(t, f.h, "POST", "/api/v1/profiles/"+profileID+"/plan", nil, f.hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("plan: %d %s", rec.Code, rec.Body)
	}
	var view struct {
		Hash     string     `json:"hash"`
		Commands [][]string `json:"commands"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("bad plan body: %s", rec.Body)
	}
	cmds := make([]string, 0, len(view.Commands))
	for _, argv := range view.Commands {
		cmds = append(cmds, strings.Join(argv, " "))
	}
	return view.Hash, cmds
}

// applyPlan 取计划并立即应用（返回哈希与逐条 argv 文本）。
func (f *routingFixture) applyPlan(t *testing.T, profileID string) (string, []string) {
	t.Helper()
	hash, cmds := f.plan(t, profileID)
	rec := doJSON(t, f.h, "POST", "/api/v1/profiles/"+profileID+"/apply",
		map[string]string{"plan_hash": hash}, f.hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("apply %s: %d %s", profileID, rec.Code, rec.Body)
	}
	return hash, cmds
}

// ranArgv 报告 DryRun 是否记录过这条命令。
func (f *routingFixture) ranArgv(want string) bool {
	for _, r := range f.dry.Records() {
		if r.Kind == "run" && strings.Join(r.Argv, " ") == want {
			return true
		}
	}
	return false
}

// containsString 是 []string 的简单成员判断。
func containsString(in []string, want string) bool {
	for _, s := range in {
		if s == want {
			return true
		}
	}
	return false
}

// prevSiteCIDRs 读出库里 profile 的站点网段历史（解封后的 spec 字段）。
func (f *routingFixture) prevSiteCIDRs(t *testing.T, profileID string) []netip.Prefix {
	t.Helper()
	spec, _, err := f.st.LoadProfileSpec(context.Background(), profileID)
	if err != nil {
		t.Fatalf("load spec: %v", err)
	}
	srv, ok := spec.(domain.WGServerSpec)
	if !ok {
		t.Fatalf("spec must be a server spec")
	}
	return srv.PrevSiteCIDRs
}

// F3：并发忙 → 409 ROUTING_BUSY，且**不写**成功审计。
//
// 旧实现把它当 `Skipped:true, nil`：API 回 200 并落 `routing.applied` 审计，
// 用户看到"已装载"，实际这一次什么都没做。
func TestRoutingApplyBusyIsNotSuccess(t *testing.T) {
	f := newRoutingFixture(t, &fakeRouting{applyErr: fmt.Errorf("%w: apply h1", routing.ErrBusy)})
	rec := f.apply(t, "h1")
	if rec.Code != http.StatusConflict {
		t.Fatalf("want 409, got %d: %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "ROUTING_BUSY" {
		t.Fatalf("want ROUTING_BUSY, got %q (%s)", code, rec.Body)
	}
	if evs := f.eventsOfKind(t, "routing.applied"); len(evs) != 0 {
		t.Fatalf("busy must not write an applied audit event: %v", evs)
	}

	f2 := newRoutingFixture(t, &fakeRouting{rollbackErr: fmt.Errorf("%w: rollback", routing.ErrBusy)})
	rec = doJSON(t, f2.h, "POST", "/api/v1/routing/rollback", nil, f2.hdr)
	if rec.Code != http.StatusConflict || errCode(t, rec) != "ROUTING_BUSY" {
		t.Fatalf("busy rollback: want 409 ROUTING_BUSY, got %d %s", rec.Code, rec.Body)
	}
	if evs := f2.eventsOfKind(t, "routing.rolled_back"); len(evs) != 0 {
		t.Fatalf("busy rollback must not write an audit event: %v", evs)
	}
}

// eventsOfKind 取事件表里某类事件的条数（用于"不该写成功审计"的断言）。
func (f *routingFixture) eventsOfKind(t *testing.T, kind string) []string {
	t.Helper()
	evs, err := f.st.ListEvents(context.Background(), 0, 200)
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	var out []string
	for _, e := range evs {
		if e.Kind == kind {
			out = append(out, e.Kind+": "+e.Message)
		}
	}
	return out
}

// F1：回滚必须把"被恢复那一代的站点网段集合"回写为 PrevSiteCIDRs。
//
// 不回写时 prev 比实际状态"新"一代：恢复回来的旧网段永远撤不掉（应撤未撤 = 黑洞），
// 而这正是约束 3 要防的东西。
func TestRollbackRewritesPrevSiteCIDRs(t *testing.T) {
	f := newRoutingFixture(t, nil)
	cr := mustCreateProfile(t, f.h, f.hdr, "s2s-rb")
	for _, one := range []struct{ name, cidr string }{
		{"site-a", "192.168.50.0/24"},
		{"site-b", "192.168.60.0/24"},
	} {
		rec := doJSON(t, f.h, "POST", "/api/v1/profiles/"+cr.ID+"/peers", map[string]any{
			"name": one.name, "kind": "site", "endpoint": "vpn.example.com:51820",
			"allowed_cidrs": []string{one.cidr},
		}, f.hdr)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create peer: %d %s", rec.Code, rec.Body)
		}
	}
	// 第 1 代：两个网段。
	f.applyPlan(t, cr.ID)
	if prev := f.prevSiteCIDRs(t, cr.ID); len(prev) != 2 {
		t.Fatalf("generation 1 must record both CIDRs, got %v", prev)
	}
	// 删掉一个对端 → 第 2 代：一个网段。
	peers, err := f.st.ListPeers(context.Background(), cr.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range peers {
		if p.Name == "site-b" {
			if rec := doJSON(t, f.h, "DELETE", "/api/v1/profiles/"+cr.ID+"/peers/"+p.ID, nil, f.hdr); rec.Code != http.StatusNoContent {
				t.Fatalf("delete peer: %d %s", rec.Code, rec.Body)
			}
		}
	}
	f.applyPlan(t, cr.ID)
	if prev := f.prevSiteCIDRs(t, cr.ID); len(prev) != 1 || prev[0].String() != "192.168.50.0/24" {
		t.Fatalf("generation 2 must record one CIDR, got %v", prev)
	}

	// 回滚：恢复到第 1 代（两个网段重新铺上），历史必须跟着回写。
	rec := doJSON(t, f.h, "POST", "/api/v1/profiles/"+cr.ID+"/rollback", nil, f.hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("rollback: %d %s", rec.Code, rec.Body)
	}
	var rb struct {
		HistoryPersisted bool   `json:"history_persisted"`
		HistoryError     string `json:"history_error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &rb)
	if !rb.HistoryPersisted || rb.HistoryError != "" {
		t.Fatalf("rollback must report history persisted: %s", rec.Body)
	}
	restored := f.prevSiteCIDRs(t, cr.ID)
	if len(restored) != 2 {
		t.Fatalf("rollback must rewrite history to the restored generation's set, got %v", restored)
	}

	// 再 plan：撤销集合必须与"恢复后实际网段"一致（prev − cur = {60}），
	// 既不出现"应撤未撤"（旧网段永远留着），也不出现"撤了仍在用"。
	_, cmds := f.plan(t, cr.ID)
	del60 := strings.Join([]string{"/usr/sbin/ip", "-4", "route", "del", "192.168.60.0/24",
		"dev", cr.Iface, "table", "main"}, " ")
	del50 := strings.Join([]string{"/usr/sbin/ip", "-4", "route", "del", "192.168.50.0/24",
		"dev", cr.Iface, "table", "main"}, " ")
	if !containsString(cmds, del60) {
		t.Fatalf("restored stale CIDR must be revoked, commands: %v", cmds)
	}
	if containsString(cmds, del50) {
		t.Fatalf("in-use CIDR must not be revoked, commands: %v", cmds)
	}
}

// F2：历史必须来自"本次实际装载的 plan"，而不是二次读库。
//
// 这里直接钉住"从 plan argv 反解站点网段"这个机制：替换命令进、删除命令与
// 隧道默认路由不进。回写路径（apply/enable/rollback）都只用它。
func TestSiteCIDRsFromPlan(t *testing.T) {
	mk := func(argv ...string) exec.Command { return exec.Command{Argv: argv} }
	plan := control.Plan{Artifacts: driver.Artifacts{Commands: []exec.Command{
		mk("/usr/bin/wg-quick", "up", "/etc/fnosvpn/profiles/prof_a/wg0.conf"),
		mk("/usr/sbin/ip", "-4", "route", "replace", "192.168.50.0/24", "dev", "fnv-wg1", "table", "main"),
		mk("/usr/sbin/ip", "-4", "route", "replace", "192.168.60.0/24", "dev", "fnv-wg1", "table", "main"),
		// 撤销命令不进"本代集合"（历史记的是本代还在用的）。
		mk("/usr/sbin/ip", "-4", "route", "del", "192.168.70.0/24", "dev", "fnv-wg1", "table", "main"),
		// 别的表 / 别的命令形状都不算站点路由。
		mk("/usr/sbin/ip", "-4", "route", "replace", "10.9.0.0/16", "dev", "fnv-wg1", "table", "1001"),
	}}}
	got := siteCIDRsFromPlan(plan.Artifacts.Commands)
	if len(got) != 2 || got[0].String() != "192.168.50.0/24" || got[1].String() != "192.168.60.0/24" {
		t.Fatalf("site CIDRs must come from the plan's replace commands, got %v", got)
	}
	if empty := siteCIDRsFromPlan(nil); len(empty) != 0 {
		t.Fatalf("no site routes must yield an empty set, got %v", empty)
	}
}

// F4：回写失败必须可判别（HTTP 仍 200，因为业务已经生效），并留下可查的事件。
func TestHistoryPersistFailureIsVisible(t *testing.T) {
	f := newRoutingFixture(t, nil)
	cr := mustCreateProfile(t, f.h, f.hdr, "s2s-f4")
	rec := doJSON(t, f.h, "POST", "/api/v1/profiles/"+cr.ID+"/peers", map[string]any{
		"name": "site-a", "kind": "site", "endpoint": "vpn.example.com:51820",
		"allowed_cidrs": []string{"192.168.50.0/24"},
	}, f.hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create peer: %d %s", rec.Code, rec.Body)
	}

	// 注入一次回写失败（只替换落盘那一步，其余照常）。
	orig := historyWrite
	historyWrite = func(context.Context, *store.Store, string, []byte, int64, int) error {
		return errors.New("injected: database is locked")
	}
	defer func() { historyWrite = orig }()

	hash, _ := f.plan(t, cr.ID)
	rec = doJSON(t, f.h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": hash}, f.hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("业务已生效 → 仍应 200，got %d: %s", rec.Code, rec.Body)
	}
	var body struct {
		HistoryPersisted bool   `json:"history_persisted"`
		HistoryError     string `json:"history_error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.HistoryPersisted {
		t.Fatalf("failed write-back must report history_persisted=false: %s", rec.Body)
	}
	if !strings.Contains(body.HistoryError, "database is locked") {
		t.Fatalf("history_error must carry the cause: %q", body.HistoryError)
	}
	if evs := f.eventsOfKind(t, "router.history_persist_failed"); len(evs) == 0 {
		t.Fatal("write-back failure must leave a router.history_persist_failed event")
	}
}
