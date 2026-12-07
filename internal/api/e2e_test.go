//go:build e2e

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 本文件是"整条用户旅程"的验收：登录 → 体检 → 建 WireGuard 服务端 → 应用
// → 加对端（拿一次性配置）→ 再 plan（必须出现 wg syncconf）→ 应用 → 停 → 回滚
// → 观测状态 → 复读会话元数据。
//
// 它用 e2e tag 隔离：默认 `go test ./...` 不跑，`go test -tags=e2e ./internal/api` 才跑。
// 必须在 DryRun 下跑（本机无 NET_ADMIN / 无 wg / 无 root），因此本测试同时是
// "DryRun 不撒谎"的回归：simulated / unobserved 两个位必须如实置位。

// e2eProfile 是创建实例响应的最小视图（只取本旅程要断言的字段）。
type e2eProfile struct {
	ID    string `json:"id"`
	Iface string `json:"iface"`
	State string `json:"state"`
	Plan  struct {
		Hash string `json:"hash"`
	} `json:"plan"`
}

type e2ePlan struct {
	Hash     string     `json:"hash"`
	Commands [][]string `json:"commands"`
	Files    []struct {
		Path  string `json:"path"`
		Bytes int    `json:"bytes"`
	} `json:"files"`
}

// TestJourneyDryRun 走完整旅程并逐段断言契约。
func TestJourneyDryRun(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	cookie, csrf := loginOK(t, h, "pw-123456")
	hdr := map[string]string{"Cookie": cookie.String(), "X-CSRF-Token": csrf}

	// ---- 0. 会话元数据：DryRun 必须自报，前端据此挂"模拟模式"角标 ----
	rec := doJSON(t, h, "GET", "/api/v1/auth/me", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("me: %d %s", rec.Code, rec.Body)
	}
	var me struct {
		ReadOnly bool `json:"readonly"`
		DryRun   bool `json:"dry_run"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil {
		t.Fatalf("bad me body: %s", rec.Body)
	}
	if !me.DryRun {
		t.Fatalf("me must report dry_run=true: %s", rec.Body)
	}
	if me.ReadOnly {
		t.Fatalf("fresh login must not be readonly: %s", rec.Body)
	}

	// 写操作缺 CSRF 头必须被拦下（前端所有写请求都带 X-CSRF-Token，这里验证后端的强制力）。
	// 放在旅程最前面：此时还没有任何实例，403 只能来自 CSRF 而不是别的状态判定。
	rec = doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "csrf-probe", "protocol": "wireguard", "role": "server",
		"spec": map[string]any{"listen_port": 51821, "address": "10.181.0.1/24", "mtu": 1420},
	}, map[string]string{"Cookie": cookie.String()}) // 刻意不带 X-CSRF-Token
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST without csrf must be 403, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "CSRF_INVALID" {
		t.Fatalf("want CSRF_INVALID, got %q", code)
	}

	// ---- 1. 体检 ----
	rec = doJSON(t, h, "GET", "/api/v1/system/doctor", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("doctor: %d %s", rec.Code, rec.Body)
	}
	var doc struct {
		Overall   string `json:"overall"`
		Simulated bool   `json:"simulated"`
		Checks    []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("bad doctor body: %s", rec.Body)
	}
	if len(doc.Checks) == 0 || !doc.Simulated {
		t.Fatalf("doctor must return checks with simulated=true: %s", rec.Body)
	}

	// ---- 2. 建 WireGuard 服务端（私钥由服务端生成，绝不回显）----
	rec = doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "home", "protocol": "wireguard", "role": "server",
		"spec": map[string]any{"listen_port": 51820, "address": "10.181.0.1/24", "mtu": 1420},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var created e2eProfile
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("bad create body: %s", rec.Body)
	}
	if created.ID == "" || created.Iface == "" || created.Plan.Hash == "" {
		t.Fatalf("create must return id/iface/plan.hash: %s", rec.Body)
	}
	// 硬约束①：响应里不得出现任何密钥字段/密钥形态的串。
	for _, banned := range []string{"private_key", "preshared_key", "PresharedKey", "PrivateKey"} {
		if strings.Contains(rec.Body.String(), banned) {
			t.Fatalf("create response leaks %q: %s", banned, rec.Body)
		}
	}

	// ---- 3. 首次应用：没有任何对端，应当建接口（wg-quick up）----
	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+created.ID+"/plan", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("plan#1: %d %s", rec.Code, rec.Body)
	}
	var plan1 e2ePlan
	if err := json.Unmarshal(rec.Body.Bytes(), &plan1); err != nil {
		t.Fatalf("bad plan#1 body: %s", rec.Body)
	}
	if plan1.Hash != created.Plan.Hash {
		t.Fatalf("plan hash must be stable across create→plan: %q vs %q", created.Plan.Hash, plan1.Hash)
	}
	up := argvWith(plan1.Commands, "up")
	if up == nil {
		t.Fatalf("first plan must bring the interface up: %+v", plan1.Commands)
	}
	// 首次应用时接口还不存在：必须走 wg-quick（它会创建接口 + 地址 + 路由），
	// 而 syncconf 只改一个已存在接口的对端表 —— 用错就是"改了空气"。
	if up[0] != "/usr/bin/wg-quick" {
		t.Fatalf("first plan must use wg-quick, got argv %+v", up)
	}
	if hasArg(plan1.Commands, "syncconf") {
		t.Fatalf("first plan must not use syncconf (interface does not exist yet): %+v", plan1.Commands)
	}
	if len(plan1.Files) == 0 {
		t.Fatalf("plan must write the profile config file: %+v", plan1)
	}

	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+created.ID+"/apply",
		map[string]string{"plan_hash": plan1.Hash}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("apply#1: %d %s", rec.Code, rec.Body)
	}
	var applied1 struct {
		Hash       string `json:"hash"`
		Generation int    `json:"generation"`
		State      string `json:"state"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &applied1); err != nil {
		t.Fatalf("bad apply#1 body: %s", rec.Body)
	}
	if applied1.State != "up" || applied1.Generation != 1 {
		t.Fatalf("apply#1 must move to up/gen1: %s", rec.Body)
	}

	// ---- 4. 加对端：配置与二维码只在这一刻给出 ----
	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+created.ID+"/peers", map[string]any{"name": "手机"}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("peer create: %d %s", rec.Code, rec.Body)
	}
	var peer struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		TunnelIP   string `json:"tunnel_ip"`
		PublicKey  string `json:"public_key"`
		Endpoint   string `json:"endpoint"`
		ConfigText string `json:"config_text"`
		QRPNG      string `json:"qr_png"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &peer); err != nil {
		t.Fatalf("bad peer body: %s", rec.Body)
	}
	if peer.ID == "" || peer.ConfigText == "" || peer.QRPNG == "" {
		t.Fatalf("peer create must return config_text + qr_png: %s", rec.Body)
	}
	if !strings.HasPrefix(peer.QRPNG, "data:image/png;base64,") {
		t.Fatalf("qr_png must be a png data-uri: %.40q", peer.QRPNG)
	}
	// 默认全量模式：客户端把全部流量交给自己（P1 不做分流策略）。
	if !strings.Contains(peer.ConfigText, "AllowedIPs = 0.0.0.0/0") {
		t.Fatalf("peer conf must be full mode (AllowedIPs = 0.0.0.0/0):\n%s", peer.ConfigText)
	}
	if peer.TunnelIP == "" || peer.Endpoint == "" {
		t.Fatalf("peer must have tunnel ip + endpoint: %s", rec.Body)
	}
	for _, want := range []string{"[Interface]", "PrivateKey", "PresharedKey", "[Peer]", "Endpoint = " + peer.Endpoint} {
		if !strings.Contains(peer.ConfigText, want) {
			t.Fatalf("peer conf missing %q:\n%s", want, peer.ConfigText)
		}
	}

	// 列表接口不得回显刚才那份客户端凭据（私钥只属于创建响应）。
	rec = doJSON(t, h, "GET", "/api/v1/profiles/"+created.ID+"/peers", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("peers list: %d %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	for _, banned := range []string{"private_key", "preshared_key", "config_text", "qr_png"} {
		if strings.Contains(body, banned) {
			t.Fatalf("peers list must not expose %q: %s", banned, body)
		}
	}
	if strings.Contains(body, peer.ConfigText) {
		t.Fatalf("peers list must not re-emit the client config: %s", body)
	}

	// /bundle 在 P1 明确 501（不持久化客户端私钥）。
	rec = doJSON(t, h, "GET", "/api/v1/profiles/"+created.ID+"/peers/"+peer.ID+"/bundle", nil, hdr)
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("bundle must be 501 in P1, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "BUNDLE_UNAVAILABLE" {
		t.Fatalf("bundle error code: want BUNDLE_UNAVAILABLE, got %q", code)
	}

	// ---- 5. 再 plan：接口已存在 → 必须走 `wg syncconf` 热更新 ----
	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+created.ID+"/plan", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("plan#2: %d %s", rec.Code, rec.Body)
	}
	var plan2 e2ePlan
	if err := json.Unmarshal(rec.Body.Bytes(), &plan2); err != nil {
		t.Fatalf("bad plan#2 body: %s", rec.Body)
	}
	if plan2.Hash == plan1.Hash {
		t.Fatal("adding a peer must change the plan hash")
	}
	sync := argvWith(plan2.Commands, "syncconf")
	if sync == nil {
		t.Fatalf("plan after peer add must use wg syncconf: %+v", plan2.Commands)
	}
	// 热更新必须由 `wg`（而不是 wg-quick）执行，且第二参数就是 syncconf。
	if sync[0] != "/usr/bin/wg" || len(sync) < 2 || sync[1] != "syncconf" {
		t.Fatalf("syncconf argv must be [/usr/bin/wg syncconf …], got %+v", sync)
	}
	// 计划里的文件路径必须是该实例自己的配置路径（编号隔离，不碰别人的接口）。
	if want := created.Iface + ".conf"; !filePathsContain(plan2, want) {
		t.Fatalf("plan must target %q, got %+v", want, plan2.Files)
	}

	// 应用这一代：这一次会为上一代落一份快照（回滚的来源）。
	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+created.ID+"/apply",
		map[string]string{"plan_hash": plan2.Hash}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("apply#2: %d %s", rec.Code, rec.Body)
	}

	// 过期哈希必须 409 PLAN_STALE（前端据此自动刷新预览）。
	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+created.ID+"/apply",
		map[string]string{"plan_hash": plan1.Hash}, hdr)
	if rec.Code != http.StatusConflict {
		t.Fatalf("stale apply: want 409, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "PLAN_STALE" {
		t.Fatalf("stale apply code: want PLAN_STALE, got %q", code)
	}

	// ---- 6. 停止 → 回滚 ----
	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+created.ID+"/disable", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body)
	}
	if st := stateOf(t, rec); st != "down" {
		t.Fatalf("disable must move to down, got %q", st)
	}
	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+created.ID+"/rollback", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("rollback: %d %s", rec.Code, rec.Body)
	}
	var rb struct {
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rb); err != nil {
		t.Fatalf("bad rollback body: %s", rec.Body)
	}
	if rb.Hash != plan1.Hash {
		t.Fatalf("rollback must restore the previous generation (%s), got %s", plan1.Hash, rb.Hash)
	}

	// ---- 7. 观测状态：DryRun 下必须是 simulated + unobserved，且不得声称"不存在" ----
	rec = doJSON(t, h, "GET", "/api/v1/profiles/"+created.ID+"/status", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("status: %d %s", rec.Code, rec.Body)
	}
	var status struct {
		ProfileID string `json:"profile_id"`
		State     string `json:"state"`
		Probe     struct {
			Iface      string `json:"iface"`
			Present    bool   `json:"present"`
			Unobserved bool   `json:"unobserved"`
			Simulated  bool   `json:"simulated"`
		} `json:"probe"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatalf("bad status body: %s", rec.Body)
	}
	if !status.Probe.Simulated {
		t.Fatalf("dry-run probe must report simulated=true: %s", rec.Body)
	}
	if !status.Probe.Unobserved {
		t.Fatalf("dry-run probe without injected output must report unobserved=true: %s", rec.Body)
	}
	if status.Probe.Present {
		t.Fatalf("unobserved probe must not claim present=true: %s", rec.Body)
	}
	if status.Probe.Iface != created.Iface {
		t.Fatalf("probe iface = %q, want %q", status.Probe.Iface, created.Iface)
	}

	// ---- 8. 收尾：会话元数据仍然是 dry_run ----
	rec = doJSON(t, h, "GET", "/api/v1/auth/me", nil, hdr)
	if !strings.Contains(rec.Body.String(), `"dry_run":true`) {
		t.Fatalf("me must keep reporting dry_run: %s", rec.Body)
	}

	// 事件流里必须留下这次旅程的痕迹（审计面，不含任何密钥）。
	rec = doJSON(t, h, "GET", "/api/v1/events", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("events: %d %s", rec.Code, rec.Body)
	}
	for _, kind := range []string{"profile.created", "peer.added", "profile.disabled", "profile.rolled_back"} {
		if !strings.Contains(rec.Body.String(), kind) {
			t.Fatalf("events missing %q: %s", kind, rec.Body)
		}
	}
}

// argvWith 返回第一条包含给定参数的命令（没有则返回 nil）。
func argvWith(cmds [][]string, arg string) []string {
	for _, c := range cmds {
		for _, a := range c {
			if a == arg {
				return c
			}
		}
	}
	return nil
}

// hasArg 报告某条命令里是否出现过某个参数（如 up / syncconf）。
func hasArg(cmds [][]string, arg string) bool {
	for _, c := range cmds {
		for _, a := range c {
			if a == arg {
				return true
			}
		}
	}
	return false
}

// filePathsContain 报告计划里是否有某条路径以给定后缀收尾。
func filePathsContain(p e2ePlan, suffix string) bool {
	for _, f := range p.Files {
		if strings.HasSuffix(f.Path, suffix) {
			return true
		}
	}
	return false
}

func stateOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		State string `json:"state"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("bad body: %s", rec.Body)
	}
	return body.State
}
