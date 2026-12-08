package api

// 六条不变量的**跨层**验证（spec §16.3，T18）+ 全局预览端点的哈希稳定性。
//
// 为什么不再加 `//go:build e2e`（审查 F3）：这些用例全部走 DryRun + 注入伪输出，
// **不需要任何特权**，跑完约 1.5s。把它们藏在构建标签后面，等于让默认门禁
// （`go test ./...`）里没有这六条 —— 而"默认门禁没覆盖的安全断言"在回归时会静默失效，
// 这正是它们最该防的事。现在 `go test ./internal/api -run TestInvariant` 直接跑。
//
// 本机没有 NET_ADMIN、没有 root：所有"特权命令"都经 exec.NewDryRun —— 它**记录 argv、
// 不执行任何东西**，并允许注入伪输出。因此这里验证的是控制面（"会不会发命令、发什么命令、
// 失败后状态有没有漂移"），不是数据面。真数据面见
// docs/superpowers/specs/2026-12-08-fnosvpn-P2-real-machine-checklist.md。
//
// 六条不变量（与本文件六个 TestInvariant* 一一对应）：
//  1. 同一 desired 重复 apply 零命令（零抖动）；
//  2. 管理端口永不被策略命中（API 守卫 + 编译期拒绝两条路径）；
//  3. 规则集装载失败必回滚且状态不变；
//  4. Risks 非空 → 拒绝 apply（fail-closed，一条命令都不发）；
//  5. v6 / 过宽的陈旧站点网段 → 不产生危险命令；
//  6. plan_hash 过期 → 409 且零变更。
//
// 外加 TestRoutingPreviewEndpoint（F1）：全局预览的哈希必须稳定（无变更时两次相同）
// 且随变更而变 —— 它是"列表页在没有 form 时也能重新取 hash"的唯一依据。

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
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/auth"
	"github.com/LynnLin-beep/FnVpn/internal/control"
	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/netctl"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
	"github.com/LynnLin-beep/FnVpn/internal/probe"
	"github.com/LynnLin-beep/FnVpn/internal/routing"
	"github.com/LynnLin-beep/FnVpn/internal/secrets"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// 与 netctl 内部常量保持一致的二进制路径/表名（只用于**注入伪输出**的 key）。
//
// 刻意重复写一遍而不是导出 netctl 的内部常量：注入的 key 必须与真实 argv 逐字一致，
// 一旦 netctl 改了二进制路径，这些用例应当**失败**（提示"注入没生效"），
// 而不是靠导出常量把不一致掩盖过去。
const (
	invIpBin    = "/usr/sbin/ip"
	invNftBin   = "/usr/sbin/nft"
	invTable    = "fnosvpn"
	invMgmtAddr = "192.168.10.10"
)

// invNftList 是注入的"变更前 nft 现状"。
//
// 必须是可重放的脚本形态（首行 `table inet fnosvpn {`）：不可重放的快照会让回滚退化成
// `nft delete table`，那样"回滚后状态不变"的断言就测不到真正的恢复路径。
// 刻意**不含**任何密钥材料 —— 规则集里本来也不该有。
const invNftList = "table inet fnosvpn {\n\tchain mark_out {\n\t\tcounter comment \"guard:management\" return\n\t}\n" +
	"\tchain mark_pre {\n\t\tcounter comment \"guard:management\" return\n\t}\n}\n"

// invRulesJSON 是注入的 `ip -4 -j rule show` 输出（结构化观测 = 无 risks 的正常路径）。
const invRulesJSON = `[{"priority":0,"src":"all","table":"local"},` +
	`{"priority":32766,"src":"all","table":"main"}]`

// invTunnel 是被测隧道的最小描述（注入 route get 与 route show 的 key 要用）。
type invTunnel struct {
	idx   int
	iface string
	table int
	mark  uint32
}

// invFixture 是"真实装配 + DryRun 执行器"的夹具。
//
// 与生产 app.Build 的唯一差别是执行器（DryRun 而非 Live）与测试目录 —— 这正是
// T18 要的"无 NET_ADMIN 也能验证控制面"。装配顺序与 app.newRoutingEngine 保持一致，
// 避免"测试里装的和线上装的是两张图"。
type invFixture struct {
	t      *testing.T
	srv    *Server
	st     *store.Store
	dry    *exec.DryRun
	engine *routing.Engine
	h      http.Handler
	cook   *http.Cookie
	csrf   string
	dir    string
}

func newInvFixture(t *testing.T) *invFixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()

	st, err := store.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pwHash, err := auth.HashPassword("pw-123456")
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

	// 守卫：管理地址用一个真实 LAN 地址（而不是回环），这样管理面自检才会真的
	// 逐 mark 跑 `ip route get 192.168.10.10 mark 0x56N`。
	guard := policy.NewGuard([]netip.Prefix{netip.MustParsePrefix(invMgmtAddr + "/32")}, 8099, nil)
	loader := netctl.NewLoader(dry, filepath.Join(dir, "run"))

	engine := routing.NewEngine(routing.EngineDeps{
		Store:  st,
		Exec:   dry,
		Loader: loader,
		// 探测只在 Run/Reconcile 里用；本文件从不启动循环（与 dry-run 装配一致），
		// 所以这里给一个不会被使用的 Dialer/Prober 组合即可 —— 绝不在单测里真的发包。
		Dialer: netctl.LiveDialer{},
		Prober: func(policy.HealthPolicy) probe.Prober { return probe.NewICMP() },
		ProfileSource: func(ctx context.Context) ([]domain.Profile, error) {
			list, err := st.ListProfiles(ctx)
			if err != nil {
				return nil, err
			}
			out := make([]domain.Profile, 0, len(list))
			for _, p := range list {
				spec, _, err := st.LoadProfileSpec(ctx, p.ID)
				if err != nil || spec == nil {
					continue // 与生产装配一致：规格读不出就不参与编译
				}
				cp := *p
				cp.Spec = spec
				out = append(out, cp)
			}
			return out, nil
		},
		PeerSource: func(ctx context.Context) ([]domain.Peer, error) {
			list, err := st.ListProfiles(ctx)
			if err != nil {
				return nil, err
			}
			var out []domain.Peer
			for _, p := range list {
				peers, err := st.ListPeers(ctx, p.ID)
				if err != nil {
					return nil, err
				}
				for _, e := range peers {
					out = append(out, *e)
				}
			}
			return out, nil
		},
		Guard:  guard,
		Logger: logger,
		Emit: func(ctx context.Context, kind, severity, policyID, message, detail string) error {
			return st.AppendEvent(ctx, store.Event{Kind: kind, Severity: severity,
				PolicyID: policyID, Message: message, Detail: detail})
		},
	})

	srv := NewServer(Deps{
		Store: st, Auth: auth.NewManager(st, pwHash), Exec: dry,
		Applier: control.NewApplier(dry, filepath.Join(dir, "snapshots")).WithLogger(logger),
		Sealer:  sealer, Logger: logger, DryRun: true,
		Routing: engine, GuardAddrs: guard.Prefixes, GuardPort: guard.Port,
	})
	h := srv.Handler()
	cook, csrf := loginOK(t, h, "pw-123456")
	return &invFixture{t: t, srv: srv, st: st, dry: dry, engine: engine, h: h,
		cook: cook, csrf: csrf, dir: dir}
}

func (f *invFixture) hdr() map[string]string { return authHdr(f.cook.String(), f.csrf) }

// tunnelOf 从创建响应算出该实例的隧道三元组（与编译器同一套函数，不另算一份）。
func tunnelOf(cr createResp) invTunnel {
	return invTunnel{
		idx:   cr.TableID,
		iface: policy.IfaceFor(cr.TableID),
		table: policy.TunnelTable(cr.TableID),
		mark:  policy.TunnelMark(cr.TableID),
	}
}

// injectObserved 注入"内核现状可读且健康"的全部伪输出。
//
// 三部分：① nft/rule/route 的快照（观测得到 ⇒ 不会 STATE_UNOBSERVED、risks 为空）；
// ② 每条隧道的 `ip route get <probe> mark`（自检要它说"走了自己的隧道"）；
// ③ 管理面自检：**对所有可能的 mark 都注入**，因为 mgmt 自检会对 plan 里出现的每个
// fwmark（含 on_all_down 的 BlockMark 0x5f00）逐一探测 —— 少注入一个就会让
// "管理面自检"变成 unobserved，而这条断言恰恰是不变量 2 的运行期一半。
func (f *invFixture) injectObserved(tunnels ...invTunnel) {
	f.dry.SetRunOutput([]string{invNftBin, "list", "table", "inet", invTable},
		exec.Result{Stdout: invNftList})
	f.dry.SetRunOutput([]string{invIpBin, "-4", "-j", "rule", "show"},
		exec.Result{Stdout: invRulesJSON})
	for _, tn := range tunnels {
		f.dry.SetRunOutput([]string{invIpBin, "-4", "-j", "route", "show", "table", strconv.Itoa(tn.table)},
			exec.Result{Stdout: "[]"})
		f.dry.SetRunOutput([]string{invIpBin, "-4", "route", "get", "1.1.1.1", "mark", policy.MarkString(tn.mark)},
			exec.Result{Stdout: fmt.Sprintf("1.1.1.1 dev %s table %d src 10.181.0.1 mark %s uid 0\n",
				tn.iface, tn.table, policy.MarkString(tn.mark))})
	}
	for _, m := range invMgmtMarks() {
		f.dry.SetRunOutput([]string{invIpBin, "-4", "route", "get", invMgmtAddr, "mark", policy.MarkString(m)},
			exec.Result{Stdout: fmt.Sprintf("%s dev lo table local src %s mark %s uid 0\n",
				invMgmtAddr, invMgmtAddr, policy.MarkString(m))})
	}
}

// invMgmtMarks 枚举管理面自检可能探测的 mark：隧道窗口 0x5601..0x56fe 与保留的 BlockMark。
func invMgmtMarks() []uint32 {
	out := make([]uint32, 0, 256)
	for i := 0; i < 256; i++ {
		out = append(out, policy.MarkBase+uint32(i))
	}
	out = append(out, policy.BlockMark)
	return out
}

// recordCount 返回 DryRun 记录总数（write + run）。
func (f *invFixture) recordCount() int { return len(f.dry.Records()) }

// countRun 统计 argv 以给定前缀开头的 run 记录条数。
func (f *invFixture) countRun(prefix ...string) int {
	n := 0
	for _, r := range f.dry.Records() {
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

// ranContains 报告是否执行过一条"包含该子串"的命令（危险命令检查用）。
func (f *invFixture) ranContains(sub string) []string {
	var out []string
	for _, r := range f.dry.Records() {
		if r.Kind == "run" && strings.Contains(strings.Join(r.Argv, " "), sub) {
			out = append(out, strings.Join(r.Argv, " "))
		}
	}
	return out
}

// createProfile 建一个服务端实例，并把它置为**启用**。
//
// F1 之后策略路由只投影启用实例（未启用 = 没有应当存在的接口，不得铺路由）。
// POST /profiles 建出来的是 draft（enabled=false），而本文件的用例要的是
// "一条在跑的隧道"，所以这里直接置位 —— 刻意不走 /enable 的 apply 流程：
// 那会真的跑一遍命令，把被测的编译/装载语义掩盖掉。
func (f *invFixture) createProfile(name string) createResp {
	f.t.Helper()
	cr := mustCreateProfile(f.t, f.h, f.hdr(), name)
	if err := f.st.SetProfileEnabled(context.Background(), cr.ID, true); err != nil {
		f.t.Fatalf("enable profile: %v", err)
	}
	return cr
}

// createPolicy 建一条策略，返回 (id, plan_hash)。
func (f *invFixture) createPolicy(body map[string]any) (string, string) {
	f.t.Helper()
	rec := doJSON(f.t, f.h, "POST", "/api/v1/policies", body, f.hdr())
	if rec.Code != http.StatusCreated {
		f.t.Fatalf("create policy: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		ID       string `json:"id"`
		PlanHash string `json:"plan_hash"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		f.t.Fatalf("bad create policy body: %s", rec.Body)
	}
	if out.ID == "" || out.PlanHash == "" {
		f.t.Fatalf("create policy must return id + plan_hash: %s", rec.Body)
	}
	return out.ID, out.PlanHash
}

// apply 发一次 apply，返回原始响应（调用方按状态码分支）。
func (f *invFixture) apply(hash string) *httptest.ResponseRecorder {
	f.t.Helper()
	return doJSON(f.t, f.h, "POST", "/api/v1/routing/apply", map[string]string{"plan_hash": hash}, f.hdr())
}

// mustApply 要求 apply 成功，返回解码后的回执。
func (f *invFixture) mustApply(hash string) routingReceipt {
	f.t.Helper()
	rec := f.apply(hash)
	if rec.Code != http.StatusOK {
		f.t.Fatalf("apply %q: %d %s", hash, rec.Code, rec.Body)
	}
	var out routingReceipt
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		f.t.Fatalf("bad apply body: %s", rec.Body)
	}
	return out
}

// policyHash 读当前库状态下的 plan_hash（GET /policies 顶层字段）。
func (f *invFixture) policyHash() string {
	f.t.Helper()
	rec := doJSON(f.t, f.h, "GET", "/api/v1/policies", nil, map[string]string{"Cookie": f.cook.String()})
	if rec.Code != http.StatusOK {
		f.t.Fatalf("list policies: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		PlanHash string `json:"plan_hash"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out.PlanHash
}

// invState 是 routing/state 的断言子集。
type invState struct {
	Observed      bool     `json:"observed"`
	Generation    int64    `json:"generation"`
	LastHash      string   `json:"last_hash"`
	Risks         []string `json:"risks"`
	RisksObserved bool     `json:"risks_observed"`
	Policies      []struct {
		ID        string `json:"id"`
		ActiveHop string `json:"active_hop"`
	} `json:"policies"`
	Tunnels []struct {
		ProfileID string `json:"profile_id"`
		Mark      string `json:"mark"`
	} `json:"tunnels"`
}

func (f *invFixture) state() invState {
	f.t.Helper()
	rec := doJSON(f.t, f.h, "GET", "/api/v1/routing/state", nil, map[string]string{"Cookie": f.cook.String()})
	if rec.Code != http.StatusOK {
		f.t.Fatalf("routing state: %d %s", rec.Code, rec.Body)
	}
	var st invState
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		f.t.Fatalf("bad state body: %s", rec.Body)
	}
	return st
}

// activeHopOf 取该策略在库/引擎里的生效出口。
func (s invState) activeHopOf(id string) string {
	for _, p := range s.Policies {
		if p.ID == id {
			return p.ActiveHop
		}
	}
	return "（不在 state 里）"
}

// routingReceipt 是 apply 成功回执的断言子集。
type routingReceipt struct {
	PlanHash   string `json:"plan_hash"`
	Generation int64  `json:"generation"`
	Loaded     bool   `json:"loaded"`
	Skipped    bool   `json:"skipped"`
	Ops        int    `json:"ops"`
	RolledBack bool   `json:"rolled_back"`
}

// ---------- 不变量 1：同一 desired 重复 apply = 零命令 ----------

// TestInvariant1RepeatedApplyIsNoop 证明"重复应用同一份 desired 不产生任何命令"。
//
// 为什么重要：故障切换与人工 apply 会反复收敛到同一个 desired。若每次都重装规则集，
// 数据面会周期性抖动（nft 事务 + ip 差量），而"零抖动"正是把切换预算压进 5s 的前提。
func TestInvariant1RepeatedApplyIsNoop(t *testing.T) {
	f := newInvFixture(t)
	cr := f.createProfile("home")
	tn := tunnelOf(cr)
	f.injectObserved(tn)

	_, hash := f.createPolicy(map[string]any{
		"name": "all", "match": map[string]any{"fallback": true},
		"egress": []map[string]any{{"priority": 1, "profile_id": cr.ID}},
	})

	first := f.mustApply(hash)
	if !first.Loaded || first.Skipped {
		t.Fatalf("first apply must load: %+v", first)
	}
	// 真的装了东西：预检 + 提交至少各一次。
	if n := f.countRun(invNftBin, "-c", "-f"); n == 0 {
		t.Fatal("first apply must run `nft -c -f`")
	}
	if n := f.countRun(invNftBin, "-f"); n == 0 {
		t.Fatal("first apply must run `nft -f`")
	}

	before := f.recordCount()
	second := f.mustApply(hash)
	if !second.Skipped || second.Loaded {
		t.Fatalf("second apply must be skipped (loaded=false), got %+v", second)
	}
	if got := f.recordCount(); got != before {
		t.Fatalf("second apply must not write or run anything: records %d → %d", before, got)
	}
	if second.Generation != first.Generation {
		t.Fatalf("skipped apply must keep the generation: %d → %d", first.Generation, second.Generation)
	}
	st := f.state()
	if st.Generation != first.Generation || st.LastHash != hash {
		t.Fatalf("state must stay on the loaded generation: %+v", st)
	}
}

// ---------- 不变量 2：管理端口永不被策略命中 ----------

// TestInvariant2ManagementPortNeverHit 覆盖两条路径：
//
//	① API 守卫：保存时就 400 POLICY_MANAGEMENT_CONFLICT，且**不落库**
//	   （库里躺着一条永远 apply 不了的策略，用户只会以为"应用按钮坏了"）；
//	② 编译期：绕过 API 直接写库（模拟旧版本/脚本写进来的脏数据），编译必须拒绝，
//	   并且**一条命令都不发**。
func TestInvariant2ManagementPortNeverHit(t *testing.T) {
	f := newInvFixture(t)
	cr := f.createProfile("home")
	tn := tunnelOf(cr)
	f.injectObserved(tn)

	// ① API 守卫。
	body := fmt.Sprintf(`{"name":"bad","match":{"ports":[{"proto":"tcp","from":8099,"to":8099}]},"egress":[{"priority":1,"profile_id":%q}]}`, cr.ID)
	rec := doJSON(t, f.h, "POST", "/api/v1/policies", json.RawMessage(body), f.hdr())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("management port policy must be 400, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "POLICY_MANAGEMENT_CONFLICT" {
		t.Fatalf("want POLICY_MANAGEMENT_CONFLICT, got %q (%s)", code, rec.Body)
	}
	if list, err := f.st.ListPolicies(context.Background()); err != nil || len(list) != 0 {
		t.Fatalf("rejected policy must not be stored: %d %v", len(list), err)
	}

	// ② 编译期（纵深防御）：绕过 API 守卫，直接写库 + 直接问引擎。
	//
	// 为什么不是"POST /policies/{id}/preview 期望 422"：预览接口走的是同一条保存校验链
	// （validatePolicyForSave → 守卫），所以脏数据在 API 面就已经被 400 拦下，**到不了**
	// 编译期。编译期那道门保护的是"绕过 API 的写路径"（脚本/旧版本/未来的新入口），
	// 因此这里直接对引擎断言 —— 它才是"库里已有脏数据时会不会被装进内核"的唯一答案。
	dirty := &policy.Policy{
		ID: "pol_dirty00001", Name: "dirty", Enabled: true, SortOrder: 0,
		Match:  policy.Classifier{Ports: []policy.PortRange{{Proto: "tcp", From: 8099, To: 8099}}},
		Egress: []policy.EgressHop{{Priority: 1, ProfileID: cr.ID}},
		Health: policy.HealthPolicy{},
	}
	if err := f.st.CreatePolicy(context.Background(), dirty); err != nil {
		t.Fatalf("store must accept it (that is exactly the point): %v", err)
	}
	before := f.recordCount()
	if _, err := f.engine.Plan(context.Background(), nil); !errors.Is(err, policy.ErrMgmtConflict) {
		t.Fatalf("compile must reject the dirty policy with ErrMgmtConflict, got %v", err)
	} else if !strings.Contains(err.Error(), "management conflict") {
		t.Fatalf("error must name the compile-time guard, got %q", err.Error())
	}
	if got := f.recordCount(); got != before {
		t.Fatalf("a rejected compile must not run any command: %d → %d", before, got)
	}
	// 应用同样会被拦（apply 也走 buildPlan）：哈希对不上是次要的，重点是它不会装载。
	if rec := f.apply("whatever"); rec.Code != http.StatusBadGateway && rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("apply over a dirty policy must fail, got %d %s", rec.Code, rec.Body)
	}
	// 兜底策略本身是允许的，但它**必须在规则集里排在守卫之后**（运行期兜底）。
	if err := f.st.DeletePolicy(context.Background(), dirty.ID); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	_, hash := f.createPolicy(map[string]any{
		"name": "all", "match": map[string]any{"fallback": true},
		"egress": []map[string]any{{"priority": 1, "profile_id": cr.ID}},
	})
	f.mustApply(hash)
	ruleset := f.rulesetText(t)
	out := ruleset[strings.Index(ruleset, "chain mark_out {"):]
	out = out[:strings.Index(out, "chain mark_pre {")]
	gi := strings.Index(out, "guard:management")
	pi := strings.Index(out, `comment "pol_`)
	if gi < 0 || pi < 0 {
		t.Fatalf("ruleset must contain both the guard and the policy rule: %s", out)
	}
	if gi > pi {
		t.Fatalf("guard rule must precede policy rules inside mark_out:\n%s", out)
	}
}

// rulesetText 从 DryRun 影子根读最近一次装载的规则集文本。
func (f *invFixture) rulesetText(t *testing.T) string {
	t.Helper()
	// Loader 的 runDir 是 <dir>/run；DryRun 把它映射到影子根之下同一相对路径。
	p := filepath.Join(f.dir, "dryroot", strings.TrimPrefix(filepath.Join(f.dir, "run", "ruleset.nft"), "/"))
	for _, r := range f.dry.Records() {
		if r.Kind == "write" && strings.HasSuffix(r.Path, "/ruleset.nft") {
			// 记录里的 Path 是"沙盒内绝对路径"，影子根 = dryroot + 同一相对路径。
			p = filepath.Join(f.dir, "dryroot", strings.TrimPrefix(r.Path, "/"))
		}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read ruleset %s: %v", p, err)
	}
	return string(b)
}

// ---------- 不变量 3：装载失败必回滚且状态不变 ----------

// TestInvariant3LoadFailureRollsBackAndKeepsState 覆盖两种装载失败：
//
//	A. 预检失败（`nft -c -f` 非零退出）——内核**未被触碰**，因此不许声称"已回滚"，
//	   也一条变更命令都不该发（除了预检本身）；
//	B. 提交后自检不符（`ip route get <probe> mark` 走了别的接口）——必须按快照回滚
//	   （nft 恢复 + ip 恢复），并且**代际/生效出口/哈希全部不变**：半应用状态比失败更糟。
func TestInvariant3LoadFailureRollsBackAndKeepsState(t *testing.T) {
	t.Run("precheck-fails-nothing-is-touched", func(t *testing.T) {
		f := newInvFixture(t)
		cr := f.createProfile("home")
		tn := tunnelOf(cr)
		f.injectObserved(tn)

		_, hash := f.createPolicy(map[string]any{
			"name": "all", "match": map[string]any{"fallback": true},
			"egress": []map[string]any{{"priority": 1, "profile_id": cr.ID}},
		})
		// 让 `nft -c -f` 失败（语法错误的真实形态）。
		f.dry.SetRunOutput([]string{invNftBin, "-c", "-f", filepath.Join(f.dir, "run", "ruleset.nft")},
			exec.Result{ExitCode: 1, Stderr: "Error: syntax error"})
		rec := f.apply(hash)
		if rec.Code != http.StatusBadGateway || errCode(t, rec) != "RULESET_LOAD_FAILED" {
			t.Fatalf("want 502 RULESET_LOAD_FAILED, got %d %s", rec.Code, rec.Body)
		}
		if n := f.countRun(invNftBin, "-f"); n != 0 {
			t.Fatalf("precheck failure must not commit the ruleset, got %d commits", n)
		}
		// 预检失败只多发一条命令（那次失败的预检），没有 ip 变更、没有回滚。
		if n := f.countRun(invIpBin, "-4", "rule", "add"); n != 0 {
			t.Fatalf("precheck failure must not add ip rules, got %d", n)
		}
		// 快照读取（只读命令）当然会重跑；关键是**没有任何变更命令**。
		if n := f.countRun(invIpBin, "-4", "rule", "del"); n != 0 {
			t.Fatalf("precheck failure must not delete ip rules, got %d", n)
		}
		st := f.state()
		if st.Generation != 0 || st.LastHash != "" {
			t.Fatalf("failed first apply must leave the engine unstarted: %+v", st)
		}
		// 不许把"没开始改"报成"回滚过"。
		var env struct {
			Error struct {
				Detail string `json:"detail"`
			} `json:"error"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &env)
		if strings.Contains(env.Error.Detail, "rolled back") {
			t.Fatalf("nothing was changed: must not claim a rollback, detail=%q", env.Error.Detail)
		}
	})

	t.Run("post-commit-verify-fails-rolls-back", func(t *testing.T) {
		f := newInvFixture(t)
		cr := f.createProfile("home")
		tn := tunnelOf(cr)
		f.injectObserved(tn)

		_, hash1 := f.createPolicy(map[string]any{
			"name": "all", "match": map[string]any{"fallback": true},
			"egress": []map[string]any{{"priority": 1, "profile_id": cr.ID}},
		})
		gen1 := f.mustApply(hash1)
		stBefore := f.state()
		if stBefore.Generation != gen1.Generation || stBefore.LastHash != hash1 {
			t.Fatalf("baseline state: %+v", stBefore)
		}

		// 让规则集变化，再把"带 mark 的探测"指向别的接口：这是提交后自检失败的典型形态
		// （规则集装上了，但内核决策不符 —— 掩码写错 / 表被覆盖 / 规则没生效）。
		polID := ""
		for _, p := range stBefore.Policies {
			polID = p.ID
		}
		rec := doJSON(t, f.h, "PATCH", "/api/v1/policies/"+polID,
			map[string]any{"enabled": false}, f.hdr())
		if rec.Code != http.StatusOK {
			t.Fatalf("patch policy: %d %s", rec.Code, rec.Body)
		}
		hash2 := f.policyHash()
		if hash2 == "" || hash2 == hash1 {
			t.Fatalf("ruleset must change after disabling the policy: %q → %q", hash1, hash2)
		}
		f.dry.SetRunOutput([]string{invIpBin, "-4", "route", "get", "1.1.1.1", "mark", policy.MarkString(tn.mark)},
			exec.Result{Stdout: fmt.Sprintf("1.1.1.1 dev fnv-wg9 table 1009 src 10.181.0.1 mark %s uid 0\n",
				policy.MarkString(tn.mark))})
		commitsBefore := f.countRun(invNftBin, "-f")
		rec = f.apply(hash2)
		if rec.Code != http.StatusBadGateway || errCode(t, rec) != "ROUTE_VERIFY_FAILED" {
			t.Fatalf("want 502 ROUTE_VERIFY_FAILED, got %d %s", rec.Code, rec.Body)
		}
		// 回滚必须真的发生：nft 提交两次（新规则集 + 恢复快照）。
		if n := f.countRun(invNftBin, "-f"); n != commitsBefore+2 {
			t.Fatalf("rollback must restore the snapshot (want %d nft -f), got %d", commitsBefore+2, n)
		}
		var env struct {
			Error struct {
				Detail string `json:"detail"`
			} `json:"error"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &env)
		if !strings.Contains(env.Error.Detail, "rolled back to snapshot") {
			t.Fatalf("detail must say the snapshot was restored, got %q", env.Error.Detail)
		}

		// 状态不变：代际、哈希、生效出口全部停在第一代。
		stAfter := f.state()
		if stAfter.Generation != stBefore.Generation || stAfter.LastHash != stBefore.LastHash {
			t.Fatalf("failed apply must not advance the generation: before=%+v after=%+v", stBefore, stAfter)
		}
		if got, want := stAfter.activeHopOf(polID), stBefore.activeHopOf(polID); got != want {
			t.Fatalf("active hop drifted: %q → %q", want, got)
		}
		if evs := f.eventsOfKind(t, "routing.applied"); len(evs) != 1 {
			t.Fatalf("only the successful apply may be audited, got %v", evs)
		}
	})
}

// eventsOfKind 取事件表里某类事件（用 detail 之外的 message 断言"有没有写成功审计"）。
func (f *invFixture) eventsOfKind(t *testing.T, kind string) []store.Event {
	t.Helper()
	evs, err := f.st.ListEvents(context.Background(), 0, 200)
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	var out []store.Event
	for _, e := range evs {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

// ---------- 不变量 4：Risks 非空 → 拒绝 apply ----------

// TestInvariant4RisksRejectApply 证明"现状快照有已知缺口时一条命令都不发"。
//
// 缺口用最真实的一种制造：`ip -4 -j rule show` 不可用 → netctl 退回文本解析 →
// 快照 Risks 非空。此时的基线"能读但不完整"，拿它当回滚依据会造出一份少条件的规则集。
func TestInvariant4RisksRejectApply(t *testing.T) {
	f := newInvFixture(t)
	cr := f.createProfile("home")
	tn := tunnelOf(cr)
	f.injectObserved(tn)

	_, hash := f.createPolicy(map[string]any{
		"name": "all", "match": map[string]any{"fallback": true},
		"egress": []map[string]any{{"priority": 1, "profile_id": cr.ID}},
	})
	// 结构化观测不可用 + 文本可用 ⇒ 观测到了但"有已知缺口"。
	f.dry.SetRunOutput([]string{invIpBin, "-4", "-j", "rule", "show"}, exec.Result{})
	f.dry.SetRunOutput([]string{invIpBin, "-4", "rule", "show"},
		exec.Result{Stdout: "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n"})

	rec := f.apply(hash)
	if rec.Code != http.StatusConflict || errCode(t, rec) != "RULE_RISKS_PRESENT" {
		t.Fatalf("want 409 RULE_RISKS_PRESENT, got %d %s", rec.Code, rec.Body)
	}
	var env struct {
		Error struct {
			Risks  []string `json:"risks"`
			Detail string   `json:"detail"`
		} `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	if len(env.Error.Risks) == 0 {
		t.Fatalf("risks must be structured in the envelope: %s", rec.Body)
	}
	if !strings.Contains(strings.Join(env.Error.Risks, " "), "ip rules") {
		t.Fatalf("risk text must name the fallback path: %v", env.Error.Risks)
	}
	// 一条变更命令都不许发（快照读取除外）。
	if n := f.countRun(invNftBin, "-c", "-f"); n != 0 {
		t.Fatalf("risks must stop before precheck, got %d", n)
	}
	if n := f.countRun(invNftBin, "-f"); n != 0 {
		t.Fatalf("risks must stop before commit, got %d", n)
	}
	if n := f.countRun(invIpBin, "-4", "rule", "add"); n != 0 {
		t.Fatalf("risks must stop before ip changes, got %d", n)
	}
	// 快照读取本身是只读的（nft list / ip -j rule / ip rule / route show），允许发生；
	// 上面三条已断言"没有任何变更命令"。
	st := f.state()
	if st.Generation != 0 || st.LastHash != "" {
		t.Fatalf("rejected apply must not advance state: %+v", st)
	}
	if st.RisksObserved && len(st.Risks) == 0 {
		t.Fatalf("state must carry the risks it saw (risks_observed=true 但 risks 为空): %+v", st)
	}
}

// ---------- 不变量 5：v6 / 过宽的陈旧站点网段 → 不产生危险命令 ----------

// TestInvariant5StaleSiteCIDRStaysSafe 证明"库里的陈旧站点网段不会变成危险删除命令"。
//
// 场景是真实的：上一代铺过某些 main 表路由，这一代对端变了。若历史里混进了
// 0.0.0.0/0（或 v6），照抄成 `ip -4 route del` 会顺手删掉该接口上的全部路由 ——
// 现象是"整台机器的网突然全断"，且极难归因。判据必须是"拒绝撤销 + 报 issue"。
func TestInvariant5StaleSiteCIDRStaysSafe(t *testing.T) {
	f := newInvFixture(t)
	cr := f.createProfile("s2s")
	hdr := f.hdr()

	rec := doJSON(t, f.h, "POST", "/api/v1/profiles/"+cr.ID+"/peers", map[string]any{
		"name": "site-bj", "kind": "site", "endpoint": "vpn.example.com:51820",
		"allowed_cidrs": []string{"192.168.50.0/24"},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create site peer: %d %s", rec.Code, rec.Body)
	}
	// 第一次 apply：历史 = {192.168.50.0/24}（真实回写路径）。
	hash, _ := f.planProfile(cr.ID)
	if rec := doJSON(t, f.h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": hash}, hdr); rec.Code != http.StatusOK {
		t.Fatalf("first apply: %d %s", rec.Code, rec.Body)
	}
	// 把历史改成"上一代含 v6 与 0.0.0.0/0"（模拟旧版本/脚本写进来的脏数据）。
	f.setPrevSiteCIDRs(cr.ID, []netip.Prefix{
		netip.MustParsePrefix("192.168.50.0/24"), // 本代仍在用 → 不撤
		netip.MustParsePrefix("0.0.0.0/0"),       // 过宽 → 拒绝撤销
		netip.MustParsePrefix("fd00::/64"),       // v6 → 跳过
	})

	hash, cmds := f.planProfile(cr.ID)
	joined := strings.Join(cmds, "\n")
	for _, dangerous := range []string{"0.0.0.0/0", "fd00::", " flush "} {
		if strings.Contains(joined, dangerous) {
			t.Fatalf("plan must not contain %q: \n%s", dangerous, joined)
		}
	}
	if n := countCmd(cmds, " del "); n != 0 {
		t.Fatalf("no route del is legitimate here, got %d:\n%s", n, joined)
	}
	// issue 必须点名两条（否则用户只看到"没撤"，不知道为什么）。
	var wcodes []string
	for _, c := range f.planWarnings(cr.ID) {
		wcodes = append(wcodes, c)
	}
	if !contains(wcodes, "SITE_ROUTE_TOO_BROAD") {
		t.Fatalf("must report SITE_ROUTE_TOO_BROAD, got %v", wcodes)
	}
	if !contains(wcodes, "SITE_CIDR_IPV6_UNSUPPORTED") {
		t.Fatalf("must report SITE_CIDR_IPV6_UNSUPPORTED, got %v", wcodes)
	}

	// 真的 apply 一次，同样不许出现危险命令（计划与执行必须一致）。
	f.dry.Reset()
	if rec := doJSON(t, f.h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": hash}, hdr); rec.Code != http.StatusOK {
		t.Fatalf("second apply: %d %s", rec.Code, rec.Body)
	}
	for _, bad := range f.ranContains("route del") {
		if strings.Contains(bad, "0.0.0.0/0") || strings.Contains(bad, "fd00::") {
			t.Fatalf("dangerous command executed: %s", bad)
		}
	}
	if got := f.ranContains("flush"); len(got) != 0 {
		t.Fatalf("must never flush routes: %v", got)
	}
}

// planProfile 取一次 profile 变更计划，返回 (hash, 逐条 argv 文本)。
func (f *invFixture) planProfile(profileID string) (string, []string) {
	f.t.Helper()
	rec := doJSON(f.t, f.h, "POST", "/api/v1/profiles/"+profileID+"/plan", nil, f.hdr())
	if rec.Code != http.StatusOK {
		f.t.Fatalf("plan: %d %s", rec.Code, rec.Body)
	}
	var view struct {
		Hash     string     `json:"hash"`
		Commands [][]string `json:"commands"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		f.t.Fatalf("bad plan body: %s", rec.Body)
	}
	out := make([]string, 0, len(view.Commands))
	for _, argv := range view.Commands {
		out = append(out, strings.Join(argv, " "))
	}
	return view.Hash, out
}

// planWarnings 取计划里的 issue code（站点网段的两条安全告警就在这里）。
func (f *invFixture) planWarnings(profileID string) []string {
	f.t.Helper()
	rec := doJSON(f.t, f.h, "POST", "/api/v1/profiles/"+profileID+"/plan", nil, f.hdr())
	if rec.Code != http.StatusOK {
		f.t.Fatalf("plan: %d %s", rec.Code, rec.Body)
	}
	var view struct {
		Warnings []struct {
			Code string `json:"code"`
		} `json:"warnings"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &view)
	out := make([]string, 0, len(view.Warnings))
	for _, wn := range view.Warnings {
		out = append(out, wn.Code)
	}
	return out
}

// setPrevSiteCIDRs 直接改写库里的站点网段历史（模拟旧版本/脚本留下的脏数据）。
//
// 走 Sealer 重新封存而不是"绕过加密"：这正是生产回写路径（syncPrevSiteCIDRsFromPlan）
// 的同一条路，因此这里验证的是"历史里出现脏数据时下游是否安全"，而不是加密本身。
func (f *invFixture) setPrevSiteCIDRs(profileID string, prev []netip.Prefix) {
	f.t.Helper()
	ctx := context.Background()
	p, _, meta, err := f.st.GetProfile(ctx, profileID)
	if err != nil {
		f.t.Fatalf("get profile: %v", err)
	}
	spec, _, err := f.st.LoadProfileSpec(ctx, profileID)
	if err != nil {
		f.t.Fatalf("load spec: %v", err)
	}
	srv, ok := spec.(domain.WGServerSpec)
	if !ok {
		f.t.Fatalf("spec must be a server spec")
	}
	srv.PrevSiteCIDRs = prev
	encoded, err := domain.EncodeSpec(p.Protocol, p.Role, srv)
	if err != nil {
		f.t.Fatalf("encode spec: %v", err)
	}
	sealed, err := f.srv.d.Sealer.Seal(encoded)
	if err != nil {
		f.t.Fatalf("seal spec: %v", err)
	}
	if err := f.st.UpdateProfileFields(ctx, p.ID, sealed, meta, p.Generation, "", p.TableID, 0); err != nil {
		f.t.Fatalf("update profile fields: %v", err)
	}
}

// countCmd 统计 argv 文本里包含某子串的条数。
func countCmd(cmds []string, sub string) int {
	n := 0
	for _, c := range cmds {
		if strings.Contains(c, sub) {
			n++
		}
	}
	return n
}

func contains(in []string, want string) bool {
	for _, s := range in {
		if s == want {
			return true
		}
	}
	return false
}

// ---------- 不变量 6：plan_hash 过期 → 409 且零变更 ----------

// TestInvariant6StalePlanHashIsRejected 证明"看到的是 A，执行的必须是 A"。
//
// 库在预览之后被改过（这里用"停用策略"制造一个确定的变化），用户手里的哈希就过期了。
// 此时必须 409 PLAN_STALE，且**一条命令都不发、状态一点都不动** ——
// 静默用最新计划执行会让用户以为"我批准的那份没变"。
func TestInvariant6StalePlanHashIsRejected(t *testing.T) {
	f := newInvFixture(t)
	cr := f.createProfile("home")
	tn := tunnelOf(cr)
	f.injectObserved(tn)

	polID, hash1 := f.createPolicy(map[string]any{
		"name": "all", "match": map[string]any{"fallback": true},
		"egress": []map[string]any{{"priority": 1, "profile_id": cr.ID}},
	})

	// 库变了：停用这条策略 ⇒ 新哈希。
	rec := doJSON(t, f.h, "PATCH", "/api/v1/policies/"+polID, map[string]any{"enabled": false}, f.hdr())
	if rec.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body)
	}
	hash2 := f.policyHash()
	if hash2 == "" || hash2 == hash1 {
		t.Fatalf("hash must change after the patch: %q → %q", hash1, hash2)
	}

	before := f.recordCount()
	rec = f.apply(hash1)
	if rec.Code != http.StatusConflict || errCode(t, rec) != "PLAN_STALE" {
		t.Fatalf("want 409 PLAN_STALE, got %d %s", rec.Code, rec.Body)
	}
	// plan_hash 校验发生在任何副作用之前：Plan 是纯计算，一条命令都不该发。
	if got := f.recordCount(); got != before {
		t.Fatalf("stale apply must be side-effect free: records %d → %d", before, got)
	}
	if n := f.countRun(invNftBin, "-c", "-f"); n != 0 {
		t.Fatalf("stale apply must not even precheck, got %d", n)
	}
	st := f.state()
	if st.Generation != 0 || st.LastHash != "" {
		t.Fatalf("stale apply must not advance state: %+v", st)
	}
	if evs := f.eventsOfKind(t, "routing.applied"); len(evs) != 0 {
		t.Fatalf("stale apply must not write an applied audit event: %v", evs)
	}
	// 拒绝审计必须留痕（否则"我点了应用但什么都没发生"无从追查）。
	if evs := f.eventsOfKind(t, "routing.apply_rejected"); len(evs) == 0 {
		t.Fatal("a rejected apply must be audited as routing.apply_rejected")
	}
	// 用新哈希仍然可以成功装载（过期不等于坏掉）。
	f.mustApply(hash2)
}

// ---------- F1：全局预览端点（POST /routing/preview） ----------

// invPreview 是全局预览响应的断言子集。
type invPreview struct {
	Hash      string   `json:"hash"`
	RuleCount int      `json:"rule_count"`
	Ops       []string `json:"ops"`
	Tunnels   []struct {
		ProfileID string `json:"profile_id"`
		Iface     string `json:"iface"`
		Mark      string `json:"mark"`
		Table     int    `json:"table"`
	} `json:"tunnels"`
	Warnings []struct {
		Code string `json:"code"`
	} `json:"warnings"`
}

// previewRouting 调全局预览（只带会话 Cookie，**不带** CSRF —— 它不写任何东西）。
func (f *invFixture) previewRouting() invPreview {
	f.t.Helper()
	rec := doJSON(f.t, f.h, "POST", "/api/v1/routing/preview", nil,
		map[string]string{"Cookie": f.cook.String()})
	if rec.Code != http.StatusOK {
		f.t.Fatalf("routing preview: %d %s", rec.Code, rec.Body)
	}
	var out invPreview
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		f.t.Fatalf("bad preview body: %s", rec.Body)
	}
	return out
}

// TestRoutingPreviewEndpoint 钉住全局预览（F1）的三条语义。
//
// 为什么需要它：apply 之前的哈希只能来自"一次成功的 preview"。列表页在没有打开编辑器
// （没有 policy id、没有 form）时，此前**没有任何**端点能重新取哈希 ——
// `409 PLAN_STALE` 之后就是死路（提示"手动点预览"，而预览按钮是灰的）。
//
// 三条断言缺一不可：
//   - 200 + 非空 hash（无 CSRF，只读）；
//   - 无变更时两次调用 **hash 相同**（否则"预览 → 应用"必然过期）；
//   - 改库后 hash 变化（否则"重新预览"拿到的还是旧哈希，等于没刷新）。
func TestRoutingPreviewEndpoint(t *testing.T) {
	f := newInvFixture(t)
	cr := f.createProfile("home")
	tn := tunnelOf(cr)
	f.injectObserved(tn)

	polID, savedHash := f.createPolicy(map[string]any{
		"name": "all", "match": map[string]any{"fallback": true},
		"egress": []map[string]any{{"priority": 1, "profile_id": cr.ID}},
	})

	first := f.previewRouting()
	if first.Hash == "" {
		t.Fatal("preview must return a hash (apply 的唯一凭据)")
	}
	// 与保存时返回的 plan_hash 必须是同一份（同一个 Plan 实现，不允许两套算法）。
	if first.Hash != savedHash {
		t.Fatalf("preview hash must equal the one returned at save time: %q vs %q", first.Hash, savedHash)
	}
	if first.RuleCount == 0 {
		t.Fatalf("rule_count must count both chains: %+v", first)
	}
	if len(first.Tunnels) != 1 || first.Tunnels[0].ProfileID != cr.ID || first.Tunnels[0].Mark != policy.MarkString(tn.mark) {
		t.Fatalf("preview must expose the compiled tunnels: %+v", first.Tunnels)
	}

	// 无变更：两次调用哈希一致（幂等）。
	second := f.previewRouting()
	if second.Hash != first.Hash {
		t.Fatalf("preview must be stable while the library is unchanged: %q → %q", first.Hash, second.Hash)
	}

	// 改库（停用策略）→ 哈希必须变。
	if rec := doJSON(t, f.h, "PATCH", "/api/v1/policies/"+polID,
		map[string]any{"enabled": false}, f.hdr()); rec.Code != http.StatusOK {
		t.Fatalf("patch policy: %d %s", rec.Code, rec.Body)
	}
	third := f.previewRouting()
	if third.Hash == first.Hash {
		t.Fatalf("preview hash must change after the library changed (否则 PLAN_STALE 后的刷新等于没做): %q", third.Hash)
	}
	// 新哈希可以直接用于 apply（预览 → 应用）且不会被判过期。
	if rec := f.apply(third.Hash); rec.Code != http.StatusOK {
		t.Fatalf("apply with the freshly previewed hash must succeed: %d %s", rec.Code, rec.Body)
	}
}
