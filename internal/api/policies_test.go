package api

// 策略 CRUD / 预览的测试（Task 15）。
//
// 这些用例钉的是**契约**而不是实现：状态码 + 稳定 code + "不落库"这三件事是 T17
// （Web）唯一能依赖的东西。路由引擎在这里用 fakeRouting（见 routing_test.go）替换，
// 因为本文件关心的是 API 面，引擎的装载/回滚由 internal/routing 的用例负责。

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
	"github.com/LynnLin-beep/FnVpn/internal/routing"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// newPolicyServer 在与既有夹具相同的装配上追加路由引擎（fake）与守卫参数。
//
// GuardPort=8099 是生产默认值：管理面守卫的判定依赖它，测试必须用真实值，
// 否则"命中管理端口"这条不变量根本没被验证。
func newPolicyServer(t *testing.T) (*Server, *storeHandle) {
	t.Helper()
	srv, st, dir := newTestServerWithDir(t, "pw-123456")
	srv.d.Routing = &fakeRouting{plan: routing.Preview{
		PlanHash: "hash-plan-1",
		Ruleset: policy.Ruleset{
			MarkOut: []policy.MarkRule{{Comment: "guard:management"}, {PolicyID: "pol_x", Comment: "pol_x:hop1", Mark: 0x5601}},
			MarkPre: []policy.MarkRule{{Comment: "guard:management"}, {PolicyID: "pol_x", Comment: "pol_x:hop1:fwd", Mark: 0x5601}},
			Tunnels: []policy.Tunnel{{ProfileID: "prof_aaaaaaaa", Iface: "fnv-wg1", Idx: 1, Mark: 0x5601, Table: 1001, Prio: 10001}},
		},
		Nft: "table inet fnosvpn {\n\tchain mark_out {\n\t}\n}\n",
		Ops: []policy.IPOp{{Argv: []string{"/usr/sbin/ip", "-4", "rule", "add", "fwmark", "0x5601", "lookup", "1001"}}},
	}}
	srv.d.GuardPort = 8099
	return srv, &storeHandle{st: st, dir: dir}
}

// storeHandle 只是把测试夹具里常用的东西打包，避免每个用例都解构三个返回值。
type storeHandle struct {
	st  *store.Store
	dir string
}

func (h *storeHandle) mustSetSetting(t *testing.T, k, v string) {
	t.Helper()
	if err := h.st.SetSetting(context.Background(), k, v); err != nil {
		t.Fatalf("set setting %s: %v", k, err)
	}
}

// policyBody 是创建策略的最小合法请求体（兜底策略 + 一个直连候选）。
func policyBody(name string) map[string]any {
	return map[string]any{
		"name":   name,
		"match":  map[string]any{"fallback": true},
		"egress": []map[string]any{{"priority": 1}},
	}
}

// 管理面守卫必须在**落库之前**跑：库里躺一条永远 apply 不了的策略，UI 会显示
// "已配置"而应用永远失败，用户只会以为"应用按钮坏了"。不变量 4 的 API 面。
func TestCreatePolicyRejectsManagementConflict(t *testing.T) {
	srv, h := newPolicyServer(t)
	hh := srv.Handler()
	c, csrf := loginOK(t, hh, "pw-123456")
	hdr := authHdr(c.String(), csrf)

	body := `{"name":"bad","match":{"ports":[{"proto":"tcp","from":8099,"to":8099}]},"egress":[{"priority":1}]}`
	rec := doJSON(t, hh, "POST", "/api/v1/policies", json.RawMessage(body), hdr)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("want 400, got %d: %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "POLICY_MANAGEMENT_CONFLICT" {
		t.Fatalf("want POLICY_MANAGEMENT_CONFLICT, got %q (%s)", code, rec.Body)
	}
	// 不落库：列表必须是空的。
	if list, err := h.st.ListPolicies(context.Background()); err != nil || len(list) != 0 {
		t.Fatalf("rejected policy must not be stored: %d %v", len(list), err)
	}
}

// 写路径的完整回路：创建（返回 plan_hash + pending）→ 列表 → 部分更新 → 删除。
func TestPolicyCRUDRoundTrip(t *testing.T) {
	srv, _ := newPolicyServer(t)
	hh := srv.Handler()
	c, csrf := loginOK(t, hh, "pw-123456")
	hdr := authHdr(c.String(), csrf)

	rec := doJSON(t, hh, "POST", "/api/v1/policies", policyBody("all"), hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var created struct {
		ID       string `json:"id"`
		PlanHash string `json:"plan_hash"`
		Pending  bool   `json:"pending"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("bad create body: %s", rec.Body)
	}
	if created.ID == "" || created.PlanHash == "" || !created.Pending {
		t.Fatalf("create must return id + plan_hash + pending: %+v", created)
	}
	if !strings.HasPrefix(created.ID, "pol_") {
		t.Fatalf("policy id shape: %q", created.ID)
	}

	rec = doJSON(t, hh, "GET", "/api/v1/policies", nil, map[string]string{"Cookie": c.String()})
	if rec.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	var list struct {
		Policies []map[string]any `json:"policies"`
		PlanHash string           `json:"plan_hash"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Policies) != 1 || list.PlanHash == "" {
		t.Fatalf("list must carry the single policy + plan_hash: %s", rec.Body)
	}

	// PATCH 是**部分更新**：只给 name/enabled，egress 必须保持原样。
	rec = doJSON(t, hh, "PATCH", "/api/v1/policies/"+created.ID,
		map[string]any{"name": "renamed", "enabled": false}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body)
	}
	var patched struct {
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
		Egress  []struct {
			Priority int `json:"priority"`
		} `json:"egress"`
		PlanHash string `json:"plan_hash"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &patched)
	if patched.Name != "renamed" || patched.Enabled || len(patched.Egress) != 1 || patched.PlanHash == "" {
		t.Fatalf("patch must merge fields (not replace): %s", rec.Body)
	}

	rec = doJSON(t, hh, "DELETE", "/api/v1/policies/"+created.ID, nil, hdr)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	// 204 没有响应体，新的 plan_hash 走响应头（R3：删完也要知道"待应用的计划是哪一份"）。
	if rec.Header().Get("X-Plan-Hash") == "" {
		t.Fatalf("delete must expose the new plan hash in X-Plan-Hash")
	}
}

// 预览：不落盘，但要给出规则条数、涉及隧道、nft 文本前 N 行与 ip ops。
func TestPolicyPreviewDoesNotPersist(t *testing.T) {
	srv, h := newPolicyServer(t)
	hh := srv.Handler()
	c, csrf := loginOK(t, hh, "pw-123456")
	hdr := authHdr(c.String(), csrf)

	rec := doJSON(t, hh, "POST", "/api/v1/policies/preview", policyBody("pre"), hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("preview: %d %s", rec.Code, rec.Body)
	}
	var pv struct {
		PlanHash string         `json:"plan_hash"`
		Nft      []string       `json:"nft"`
		Ops      []string       `json:"ops"`
		Summary  map[string]any `json:"summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pv); err != nil {
		t.Fatalf("bad preview body: %s", rec.Body)
	}
	if pv.PlanHash == "" || pv.Summary == nil {
		t.Fatalf("preview must carry plan_hash + summary: %s", rec.Body)
	}
	if _, ok := pv.Summary["rules"]; !ok {
		t.Fatalf("summary must report rule counts: %s", rec.Body)
	}
	if _, ok := pv.Summary["tunnels"]; !ok {
		t.Fatalf("summary must report involved tunnels: %s", rec.Body)
	}
	if list, err := h.st.ListPolicies(context.Background()); err != nil || len(list) != 0 {
		t.Fatalf("preview must not persist: %d %v", len(list), err)
	}
}

// 跨 profile 的站点网段冲突在**保存时**就要拒（约束 4）：本机 LAN ⟷ 远端站点网段。
// 这条一旦漏过，apply 会把整个局域网（含管理面）打进站点，现象是"突然全断"。
func TestPolicySaveRejectsSiteConflict(t *testing.T) {
	srv, h := newPolicyServer(t)
	h.mustSetSetting(t, settingLocalCIDRs, "192.168.10.0/24")
	hh := srv.Handler()
	c, csrf := loginOK(t, hh, "pw-123456")
	hdr := authHdr(c.String(), csrf)

	cr := mustCreateProfile(t, hh, hdr, "s2s")
	// 站点对端宣告的远端网段与本机 LAN 重叠。
	rec := doJSON(t, hh, "POST", "/api/v1/profiles/"+cr.ID+"/peers", map[string]any{
		"name": "site-a", "kind": "site", "endpoint": "vpn.example.com:51820",
		"allowed_cidrs": []string{"192.168.10.0/24"},
	}, hdr)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("overlapping site CIDR must be rejected at peer save: %d %s", rec.Code, rec.Body)
	}
	if !bodyHasIssueCode(t, rec, domain.CodeCIDROverlap) {
		t.Fatalf("want CIDR_OVERLAP issue, got %s", rec.Body)
	}

	// 换成不冲突的网段就能存。
	rec = doJSON(t, hh, "POST", "/api/v1/profiles/"+cr.ID+"/peers", map[string]any{
		"name": "site-b", "kind": "site", "endpoint": "vpn.example.com:51820",
		"allowed_cidrs": []string{"192.168.50.0/24"},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("non-overlapping site CIDR must pass: %d %s", rec.Code, rec.Body)
	}

	// 两个 profile 宣告同一远端网段 → 远端⟷远端冲突，同样在保存时拒绝。
	cr2 := mustCreateProfile(t, hh, hdr, "s2s-2")
	rec = doJSON(t, hh, "POST", "/api/v1/profiles/"+cr2.ID+"/peers", map[string]any{
		"name": "site-c", "kind": "site", "endpoint": "vpn2.example.com:51820",
		"allowed_cidrs": []string{"192.168.50.0/24"},
	}, hdr)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("cross-profile duplicate site CIDR must be rejected: %d %s", rec.Code, rec.Body)
	}
	if !bodyHasIssueCode(t, rec, domain.CodeS2SCIDRConflict) {
		t.Fatalf("want S2S_CIDR_CONFLICT issue, got %s", rec.Body)
	}

	// 站点配置本身有冲突时（这里把 site-b 的网段也写进本机 LAN），策略保存同样要被拒：
	// 否则用户会以为"改了策略就能生效"，而 apply 永远会被门禁拦下。
	h.mustSetSetting(t, settingLocalCIDRs, "192.168.10.0/24,192.168.50.0/24")
	rec = doJSON(t, hh, "POST", "/api/v1/policies", policyBody("blocked"), hdr)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("policy save must be blocked while site config conflicts: %d %s", rec.Code, rec.Body)
	}
	if !bodyHasIssueCode(t, rec, domain.CodeCIDROverlap) {
		t.Fatalf("want CIDR_OVERLAP issue, got %s", rec.Body)
	}
	if list, err := h.st.ListPolicies(context.Background()); err != nil || len(list) != 0 {
		t.Fatalf("conflicting policy must not be stored: %d %v", len(list), err)
	}
}

// 未装配路由引擎 → 所有策略/路由端点 503（而不是 404：功能在，只是没装好）。
func TestRoutingEndpointsUnavailableWithoutEngine(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	hh := srv.Handler()
	c, csrf := loginOK(t, hh, "pw-123456")
	hdr := authHdr(c.String(), csrf)

	cases := []struct{ method, path string }{
		{"GET", "/api/v1/policies"},
		{"POST", "/api/v1/policies"},
		{"POST", "/api/v1/policies/preview"},
		{"GET", "/api/v1/routing/state"},
		{"POST", "/api/v1/routing/apply"},
		{"POST", "/api/v1/routing/rollback"},
	}
	for _, tc := range cases {
		rec := doJSON(t, hh, tc.method, tc.path, map[string]any{}, hdr)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s: want 503, got %d %s", tc.method, tc.path, rec.Code, rec.Body)
		}
		if code := errCode(t, rec); code != "ROUTING_UNAVAILABLE" {
			t.Fatalf("%s %s: want ROUTING_UNAVAILABLE, got %q", tc.method, tc.path, code)
		}
	}
}

// bodyHasIssueCode 报告 {"issues":[…]} 里是否有该 code 的条目。
func bodyHasIssueCode(t *testing.T, rec *httptest.ResponseRecorder, code string) bool {
	t.Helper()
	var body struct {
		Issues []domain.Issue `json:"issues"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		return false
	}
	for _, i := range body.Issues {
		if i.Code == code {
			return true
		}
	}
	return false
}

// F5：`POST /policies/{id}/preview` 必须把**请求体里的未保存改动**合并进编译输入。
//
// 旧实现只看库内现状：用户把策略改完点预览，看到的永远是旧规则集/旧哈希、
// `in_ruleset` 恒 false。预览因此不是"你将要应用什么"，而是一句谎话。
func TestPreviewMergesUnsavedPolicy(t *testing.T) {
	f := newRoutingFixture(t, &fakeRouting{plan: routing.Preview{PlanHash: "h-old"}})
	cr := mustCreateProfile(t, f.h, f.hdr, "prev-f5")
	rec := doJSON(t, f.h, "POST", "/api/v1/policies", map[string]any{
		"name": "bypass", "match": map[string]any{"fallback": true},
		"egress": []map[string]any{{"priority": 1, "profile_id": cr.ID}},
	}, f.hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create policy: %d %s", rec.Code, rec.Body)
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	// 库里把它改成停用（这一代编译时会被跳过）。
	rec = doJSON(t, f.h, "PATCH", "/api/v1/policies/"+created.ID, map[string]any{"enabled": false}, f.hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body)
	}

	// 预览时合成"启用"（未保存）：假引擎按 override 回一份含该策略的规则集。
	f.fr.mu.Lock()
	f.fr.plan = routing.Preview{
		PlanHash: "h-with-override",
		Ruleset: policy.Ruleset{
			MarkOut: []policy.MarkRule{{Comment: "guard:management"}, {PolicyID: created.ID, Comment: created.ID + ":hop1", Mark: 0x5601}},
			MarkPre: []policy.MarkRule{{Comment: "guard:management"}, {PolicyID: created.ID, Comment: created.ID + ":hop1:fwd", Mark: 0x5601}},
			Tunnels: []policy.Tunnel{{ProfileID: cr.ID, Iface: cr.Iface, Idx: cr.TableID, Mark: 0x5601, Table: 1000 + cr.TableID}},
		},
	}
	f.fr.mu.Unlock()

	rec = doJSON(t, f.h, "POST", "/api/v1/policies/"+created.ID+"/preview",
		map[string]any{"enabled": true}, map[string]string{"Cookie": f.cook.String()})
	if rec.Code != http.StatusOK {
		t.Fatalf("preview: %d %s", rec.Code, rec.Body)
	}
	var body struct {
		PlanHash string         `json:"plan_hash"`
		Summary  map[string]any `json:"summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("bad preview body: %s", rec.Body)
	}
	if body.PlanHash != "h-with-override" {
		t.Fatalf("preview must return the hash computed **with** the override: %s", rec.Body)
	}
	if in, _ := body.Summary["in_ruleset"].(bool); !in {
		t.Fatalf("preview must merge the unsaved policy (in_ruleset=true): %s", rec.Body)
	}
	if n, _ := body.Summary["rules_out"].(float64); n < 2 {
		t.Fatalf("merged policy must add a rule: %s", rec.Body)
	}
	if got := f.fr.lastOverride(); got == nil || !got.Enabled || got.ID != created.ID {
		t.Fatalf("engine must receive the merged (enabled) policy, got %+v", got)
	}
	// 不落库：库里的那条仍然是停用的。
	stored, err := f.st.GetPolicy(context.Background(), created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Enabled {
		t.Fatal("preview must not persist the override")
	}

	// 空体预览 = 预览库里这一条（停用），不能 400。
	rec = doJSON(t, f.h, "POST", "/api/v1/policies/"+created.ID+"/preview", nil,
		map[string]string{"Cookie": f.cook.String()})
	if rec.Code != http.StatusOK {
		t.Fatalf("preview without body must work: %d %s", rec.Code, rec.Body)
	}
	if got := f.fr.lastOverride(); got == nil || got.Enabled {
		t.Fatalf("empty-body preview must use the stored (disabled) policy, got %+v", got)
	}
}
