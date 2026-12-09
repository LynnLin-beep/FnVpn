package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/control"
	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/driver/wireguard"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// createResp 是 POST /profiles 的响应外形（id + 计划哈希是硬契约）。
type createResp struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Iface   string `json:"iface"`
	TableID int    `json:"table_id"`
	State   string `json:"state"`
	Plan    struct {
		Hash string `json:"hash"`
	} `json:"plan"`
	Issues []domain.Issue `json:"issues"`
}

func authHdr(cookie, csrf string) map[string]string {
	return map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
}

// serverBody 是创建服务端实例的最小合法请求体。
func serverBody(name string) map[string]any {
	return map[string]any{
		"name": name, "protocol": "wireguard", "role": "server",
		"spec": map[string]any{"listen_port": 51820, "address": "10.181.0.1/24", "mtu": 1420},
	}
}

// mustCreateProfile 建一个服务端实例并返回响应。
func mustCreateProfile(t *testing.T, h http.Handler, hdr map[string]string, name string) createResp {
	t.Helper()
	rec := doJSON(t, h, "POST", "/api/v1/profiles", serverBody(name), hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create profile: %d %s", rec.Code, rec.Body)
	}
	var cr createResp
	if err := json.Unmarshal(rec.Body.Bytes(), &cr); err != nil {
		t.Fatalf("bad create body: %s", rec.Body)
	}
	if cr.ID == "" {
		t.Fatalf("create must return id: %s", rec.Body)
	}
	return cr
}

func TestCreateProfileValidatesAndPlans(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)

	// 预检：不落库、不生成计划，只回 issues（空 spec 也要 200，方便 UI 边填边校验）。
	rec := doJSON(t, h, "POST", "/api/v1/profiles/validate", map[string]string{
		"protocol": "wireguard", "role": "server",
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("validate: %d %s", rec.Code, rec.Body)
	}
	var vres struct {
		Issues []domain.Issue `json:"issues"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &vres); err != nil {
		t.Fatalf("bad validate body: %s", rec.Body)
	}
	if len(vres.Issues) == 0 {
		t.Fatal("空 spec 必须报出 issue，不能假装合法")
	}

	cr := mustCreateProfile(t, h, hdr, "家庭中转")
	if cr.Plan.Hash == "" {
		t.Fatal("创建响应必须带 plan hash，否则 apply 无从校验")
	}
	if cr.State != string(domain.StateDraft) {
		t.Fatalf("新建实例应处于 draft，got %q", cr.State)
	}

	// 正确的 plan_hash → 应用成功，代际推进。
	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply", map[string]string{"plan_hash": cr.Plan.Hash}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	var app struct {
		Hash       string `json:"hash"`
		Generation int64  `json:"generation"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &app); err != nil {
		t.Fatalf("bad apply body: %s", rec.Body)
	}
	if app.Hash != cr.Plan.Hash || app.Generation != 1 {
		t.Fatalf("apply must report same hash and gen=1, got %+v", app)
	}

	// 过期的 plan_hash → 409 PLAN_STALE（绝不"将就着执行"）。
	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply", map[string]string{"plan_hash": "stale"}, hdr)
	if rec.Code != http.StatusConflict {
		t.Fatalf("stale apply must 409, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "PLAN_STALE" {
		t.Fatalf("want PLAN_STALE, got %q", code)
	}

	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/disable", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body)
	}
	var dis struct {
		State string `json:"state"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &dis)
	if dis.State != string(domain.StateDown) {
		t.Fatalf("disable must report down, got %q", dis.State)
	}

	// 从未产生过快照 → 回滚必须 409 NO_SNAPSHOT，而不是假装成功。
	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/rollback", nil, hdr)
	if rec.Code != http.StatusConflict {
		t.Fatalf("rollback without snapshot must 409, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "NO_SNAPSHOT" {
		t.Fatalf("want NO_SNAPSHOT, got %q", code)
	}
}

func TestPlanRouteNeedsNoCSRFButApplyDoes(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "plan-route")

	// /plan 是纯计算（不写盘/不跑命令/不改库），因此只要会话。
	rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/plan", nil, map[string]string{"Cookie": c.String()})
	if rec.Code != http.StatusOK {
		t.Fatalf("plan without csrf must pass, got %d %s", rec.Code, rec.Body)
	}
	var pv struct {
		Hash     string `json:"hash"`
		Files    []any  `json:"files"`
		Commands []any  `json:"commands"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pv); err != nil {
		t.Fatalf("bad plan body: %s", rec.Body)
	}
	if pv.Hash != cr.Plan.Hash {
		t.Fatalf("plan hash must be stable: %q vs %q", pv.Hash, cr.Plan.Hash)
	}
	if len(pv.Files) != 2 || len(pv.Commands) != 1 {
		t.Fatalf("plan must expose 2 files + 1 command, got %d/%d", len(pv.Files), len(pv.Commands))
	}
	// 计划响应里绝不能出现配置正文（正文里就是私钥）。
	if strings.Contains(rec.Body.String(), "PrivateKey") {
		t.Fatalf("plan response leaks config body: %s", rec.Body)
	}

	// /apply 是真写：缺 CSRF 必须 403。
	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": pv.Hash}, map[string]string{"Cookie": c.String()})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("apply without csrf must 403, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "CSRF_INVALID" {
		t.Fatalf("want CSRF_INVALID, got %q", code)
	}
}

func TestReadonlySessionCannotCreateProfile(t *testing.T) {
	srv, st := newTestServer(t, "pw-123456")
	h := srv.Handler()
	tok, err := st.CreateSession(context.Background(), true, "ua", "9.9.9.9")
	if err != nil {
		t.Fatal(err)
	}
	sess, err := st.LookupSession(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	rec := doJSON(t, h, "POST", "/api/v1/profiles", serverBody("ro"), authHdr(sessionCookie+"="+tok, sess.CSRF))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("readonly create must fail, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "READONLY_SESSION" {
		t.Fatalf("want READONLY_SESSION, got %q", code)
	}
}

// 写失败必须真回滚：Apply 报错后调用 Rollback，成功后只写 apply_failed_rolled_back。
func TestApplyFailureRollsBackForReal(t *testing.T) {
	srv, st := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "rollback-home")

	// ① 首次应用成功，产生"上一代"（下次 Apply 前会把它固化成快照）。
	rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply", map[string]string{"plan_hash": cr.Plan.Hash}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("first apply: %d %s", rec.Code, rec.Body)
	}

	// ② 加一个对端让计划变化（否则 Apply 会幂等短路，不会跑命令）。
	prec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/peers", map[string]any{"name": "手机"}, hdr)
	if prec.Code != http.StatusCreated {
		t.Fatalf("peer: %d %s", prec.Code, prec.Body)
	}
	// 读取新计划的哈希（对端变化 ⇒ 哈希变化）。
	prec = doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/plan", nil, hdr)
	var pv struct {
		Hash string `json:"hash"`
	}
	_ = json.Unmarshal(prec.Body.Bytes(), &pv)
	if pv.Hash == "" || pv.Hash == cr.Plan.Hash {
		t.Fatalf("peer change must produce a new plan hash, got %q vs %q", pv.Hash, cr.Plan.Hash)
	}

	// ③ 让第二轮的热同步命令失败（gen>0 走 wg syncconf）。
	dr := srv.d.Exec.(*exec.DryRun)
	iface := wireguard.IfaceName(cr.TableID)
	sync := []string{"/usr/bin/wg", "syncconf", iface, wireguard.ArtifactStrippedPath(cr.ID, cr.TableID)}
	dr.SetRunOutput(sync, exec.Result{ExitCode: 1, Stderr: "wg: unable to modify interface"})

	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply", map[string]string{"plan_hash": pv.Hash}, hdr)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("apply failure with working rollback must 502, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "APPLY_ROLLED_BACK" {
		t.Fatalf("want APPLY_ROLLED_BACK, got %q", code)
	}

	// ④ 事件与状态：必须是"已回滚"而不是"失败待人工"。
	evs, err := st.ListEvents(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var rolledBack, hardFailed bool
	for _, e := range evs {
		switch e.Kind {
		case "profile.apply_failed_rolled_back":
			rolledBack = true
		case "profile.apply_failed":
			hardFailed = true
		}
	}
	if !rolledBack || hardFailed {
		t.Fatalf("want only apply_failed_rolled_back, got rolledBack=%v hardFailed=%v", rolledBack, hardFailed)
	}
	p, _, _, err := st.GetProfile(context.Background(), cr.ID)
	if err != nil {
		t.Fatal(err)
	}
	if p.State != domain.StateDegraded {
		t.Fatalf("after successful rollback state must be degraded, got %q", p.State)
	}
}

// 回滚也失败时必须换 code（503）并把两次错误都带出来，供人工介入。
func TestApplyFailureWithBrokenRollbackReturns503(t *testing.T) {
	srv, st := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "rollback-broken")

	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": cr.Plan.Hash}, hdr); rec.Code != http.StatusOK {
		t.Fatalf("first apply: %d %s", rec.Code, rec.Body)
	}
	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/peers",
		map[string]any{"name": "手机"}, hdr); rec.Code != http.StatusCreated {
		t.Fatalf("peer: %d %s", rec.Code, rec.Body)
	}
	rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/plan", nil, hdr)
	var pv struct {
		Hash string `json:"hash"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pv)

	// 让第二轮同步与回滚重放（wg-quick up）同时失败。
	dr := srv.d.Exec.(*exec.DryRun)
	iface := wireguard.IfaceName(cr.TableID)
	dr.SetRunOutput([]string{"/usr/bin/wg", "syncconf", iface, wireguard.ArtifactStrippedPath(cr.ID, cr.TableID)},
		exec.Result{ExitCode: 1, Stderr: "syncconf boom"})
	dr.SetRunOutput([]string{"/usr/bin/wg-quick", "up", wireguard.ConfPath(cr.ID, cr.TableID)},
		exec.Result{ExitCode: 1, Stderr: "up boom"})

	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply", map[string]string{"plan_hash": pv.Hash}, hdr)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("broken rollback must 503, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "APPLY_ROLLBACK_FAILED" {
		t.Fatalf("want APPLY_ROLLBACK_FAILED, got %q", code)
	}
	// hint 必须同时带两次失败（否则排障只能猜是哪一步烂了）。
	var body struct {
		Error struct {
			Hint string `json:"hint"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("bad body: %s", rec.Body)
	}
	if !strings.Contains(body.Error.Hint, "apply:") || !strings.Contains(body.Error.Hint, "rollback:") {
		t.Fatalf("hint must carry both failures, got %q", body.Error.Hint)
	}

	evs, err := st.ListEvents(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var hardFailed bool
	for _, e := range evs {
		if e.Kind == "profile.apply_failed" {
			hardFailed = true
		}
	}
	if !hardFailed {
		t.Fatalf("broken rollback must be audited as profile.apply_failed")
	}
	p, _, _, err := st.GetProfile(context.Background(), cr.ID)
	if err != nil {
		t.Fatal(err)
	}
	if p.State != domain.StateFailed {
		t.Fatalf("after failed rollback state must be failed, got %q", p.State)
	}
}

// peerView 必须回显 allowed_cidrs 与 kind（T17 的「站点到站点」区块要用它们）。
//
// 站点网段不是密钥材料，可以回显；但少了这个字段，UI 只能把"已配置的站点"
// 显示成"没配"—— 那会让用户去重复添加，而重复添加会撞 CIDR_OVERLAP。
func TestPeerViewExposesKindAndAllowedCIDRs(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "s2s")

	rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/peers", map[string]any{
		"name": "site-bj", "kind": "site", "endpoint": "vpn.example.com:51820",
		"allowed_cidrs": []string{"192.168.50.0/24", "192.168.60.0/24"},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create site peer: %d %s", rec.Code, rec.Body)
	}
	// device 对端：allowed_cidrs 必须是空数组（不是 null，前端直接 for-of）。
	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/peers",
		map[string]any{"name": "手机"}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create device peer: %d %s", rec.Code, rec.Body)
	}

	rec = doJSON(t, h, "GET", "/api/v1/profiles/"+cr.ID+"/peers", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("list peers: %d %s", rec.Code, rec.Body)
	}
	var body struct {
		Peers []struct {
			Name         string   `json:"name"`
			Kind         string   `json:"kind"`
			AllowedCIDRs []string `json:"allowed_cidrs"`
		} `json:"peers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("bad peers body: %s", rec.Body)
	}
	seen := 0
	for _, p := range body.Peers {
		switch p.Name {
		case "site-bj":
			seen++
			if p.Kind != "site" {
				t.Fatalf("site peer kind = %q", p.Kind)
			}
			if len(p.AllowedCIDRs) != 2 || p.AllowedCIDRs[0] != "192.168.50.0/24" || p.AllowedCIDRs[1] != "192.168.60.0/24" {
				t.Fatalf("site peer must echo allowed_cidrs, got %v", p.AllowedCIDRs)
			}
		case "手机":
			seen++
			if p.Kind != "device" {
				t.Fatalf("device peer kind = %q", p.Kind)
			}
			if p.AllowedCIDRs == nil || len(p.AllowedCIDRs) != 0 {
				t.Fatalf("device peer allowed_cidrs must be an empty array, got %v", p.AllowedCIDRs)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("both peers must be listed, seen=%d body=%s", seen, rec.Body)
	}
}

func TestPeerCreateReturnsConfigAndQR(t *testing.T) {
	srv, st := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "home")

	rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/peers", map[string]any{"name": "手机"}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("peer create: %d %s", rec.Code, rec.Body)
	}
	var peer struct {
		ID         string `json:"id"`
		TunnelIP   string `json:"tunnel_ip"`
		PublicKey  string `json:"public_key"`
		Endpoint   string `json:"endpoint"`
		ConfigText string `json:"config_text"`
		QRPNG      string `json:"qr_png"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &peer); err != nil {
		t.Fatal(err)
	}
	if peer.ID == "" || peer.PublicKey == "" {
		t.Fatalf("peer identity missing: %s", rec.Body)
	}
	if !strings.Contains(peer.ConfigText, "PrivateKey = ") || !strings.Contains(peer.ConfigText, "Table = off") {
		t.Fatalf("config must be a usable client conf: %s", peer.ConfigText)
	}
	if strings.Contains(peer.ConfigText, "REPLACE_ME") || strings.Contains(peer.ConfigText, "NAS_IP_OR_DOMAIN") {
		t.Fatalf("config must not carry placeholders: %s", peer.ConfigText)
	}
	if !strings.HasPrefix(peer.TunnelIP, "10.181.0.") {
		t.Fatalf("tunnel ip must be inside server subnet, got %q", peer.TunnelIP)
	}
	if !strings.HasPrefix(peer.QRPNG, "data:image/png;base64,") {
		t.Fatalf("qr must be a png data uri, got %.40q", peer.QRPNG)
	}
	if peer.Endpoint != "example.com:51820" {
		t.Fatalf("endpoint must be derived from Host, got %q", peer.Endpoint)
	}

	// 列表里绝不能出现 PSK 私钥材料。
	rec = doJSON(t, h, "GET", "/api/v1/profiles/"+cr.ID+"/peers", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("list peers: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "preshared_key") || strings.Contains(rec.Body.String(), "PresharedKey") {
		t.Fatalf("peer list leaks preshared key: %s", rec.Body)
	}

	// 服务端配置必须带同一个 PSK，否则握手永远失败（这是真 bug，不是样式问题）。
	p, err := loadProfileForTest(srv, cr.ID)
	if err != nil {
		t.Fatal(err)
	}
	peers, err := srv.peersForPlan(context.Background(), cr.ID)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := srv.d.Applier.BuildPlan(*p, peers)
	if err != nil {
		t.Fatalf("build plan: %v", err)
	}
	var serverConf string
	for _, f := range plan.Artifacts.Files {
		if strings.HasSuffix(f.Path, ".conf") && !strings.HasSuffix(f.Path, ".wg.conf") {
			serverConf = string(f.Data)
		}
	}
	if !strings.Contains(serverConf, "PresharedKey = ") {
		t.Fatalf("server conf must carry the peer PSK: %s", serverConf)
	}
	if !strings.Contains(serverConf, peer.PublicKey) {
		t.Fatalf("server conf must carry the peer public key")
	}
	// 客户端 conf 里那条 PSK 必须与计划里的一致。
	var clientPSK string
	for _, line := range strings.Split(peer.ConfigText, "\n") {
		if v, ok := strings.CutPrefix(line, "PresharedKey = "); ok {
			clientPSK = strings.TrimSpace(v)
		}
	}
	if clientPSK == "" || !strings.Contains(serverConf, clientPSK) {
		t.Fatalf("client and server PSK must match")
	}

	// P1 契约：重复导出不可用（私钥不落库），必须明确 501 而不是假装成功。
	rec = doJSON(t, h, "GET", "/api/v1/profiles/"+cr.ID+"/peers/"+peer.ID+"/bundle", nil, hdr)
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("bundle must be 501 in P1, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "BUNDLE_UNAVAILABLE" {
		t.Fatalf("want BUNDLE_UNAVAILABLE, got %q", code)
	}

	evs, err := st.ListEvents(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var audited bool
	for _, e := range evs {
		if e.Kind == "peer.added" {
			audited = true
		}
	}
	if !audited {
		t.Fatalf("peer creation must be audited; events=%+v", evs)
	}

	// 删除后列表为空，且审计里出现 peer.removed。
	rec = doJSON(t, h, "DELETE", "/api/v1/profiles/"+cr.ID+"/peers/"+peer.ID, nil, hdr)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete peer: %d %s", rec.Code, rec.Body)
	}
	rec = doJSON(t, h, "GET", "/api/v1/profiles/"+cr.ID+"/peers", nil, hdr)
	if strings.Contains(rec.Body.String(), peer.ID) {
		t.Fatalf("deleted peer must disappear from list: %s", rec.Body)
	}
	// 再删一次：实体已不存在 → 404（不静默成功）。
	rec = doJSON(t, h, "DELETE", "/api/v1/profiles/"+cr.ID+"/peers/"+peer.ID, nil, hdr)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("deleting a missing peer must 404, got %d %s", rec.Code, rec.Body)
	}
}

func TestProfileSpecNeverLeaksPrivateKey(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	const priv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

	rec := doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "home", "protocol": "wireguard", "role": "server",
		"spec": map[string]any{"listen_port": 51820, "address": "10.181.0.1/24", "mtu": 1420, "private_key": priv},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var cr createResp
	_ = json.Unmarshal(rec.Body.Bytes(), &cr)
	if strings.Contains(rec.Body.String(), priv) {
		t.Fatalf("create response leaks the private key: %s", rec.Body)
	}

	for _, path := range []string{"/api/v1/profiles/" + cr.ID, "/api/v1/profiles"} {
		rec = doJSON(t, h, "GET", path, nil, hdr)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body)
		}
		body := rec.Body.String()
		if strings.Contains(body, "private_key") || strings.Contains(body, priv) {
			t.Fatalf("private key leaked from %s: %s", path, body)
		}
	}
}

// 库里的规格密文坏了 → 500 SPEC_CORRUPT，且错误码与 404 严格区分。
func TestCorruptSpecReturns500(t *testing.T) {
	srv, st := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "corrupt-me")

	// 直接把 spec_enc 换成一段不可能是密文的字节（长度 < nonce）。
	if err := st.UpdateProfileFields(context.Background(), cr.ID, []byte("boom"), "", 0, "", 0, 0); err != nil {
		t.Fatalf("corrupt spec: %v", err)
	}
	rec := doJSON(t, h, "GET", "/api/v1/profiles/"+cr.ID, nil, hdr)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("corrupt spec must 500, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "SPEC_CORRUPT" {
		t.Fatalf("want SPEC_CORRUPT, got %q", code)
	}
}

func TestNotFoundMappings(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)

	cases := []struct{ method, path string }{
		{"GET", "/api/v1/profiles/prof_doesnotexist"},
		{"GET", "/api/v1/profiles/prof_doesnotexist/peers"},
		{"POST", "/api/v1/profiles/prof_doesnotexist/apply"},
		{"POST", "/api/v1/profiles/prof_doesnotexist/enable"},
		{"POST", "/api/v1/profiles/prof_doesnotexist/disable"},
		{"POST", "/api/v1/profiles/prof_doesnotexist/rollback"},
		{"GET", "/api/v1/profiles/prof_doesnotexist/peers/peer_x/bundle"},
	}
	for _, tc := range cases {
		rec := doJSON(t, h, tc.method, tc.path, nil, hdr)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s: want 404, got %d %s", tc.method, tc.path, rec.Code, rec.Body)
		}
		if code := errCode(t, rec); code != "NOT_FOUND" {
			t.Fatalf("%s %s: want NOT_FOUND, got %q", tc.method, tc.path, code)
		}
	}
}

func TestDuplicateProfileNameReturns409(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	mustCreateProfile(t, h, hdr, "dup")

	rec := doJSON(t, h, "POST", "/api/v1/profiles", serverBody("dup"), hdr)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate name must 409, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "DUPLICATE_NAME" {
		t.Fatalf("want DUPLICATE_NAME, got %q", code)
	}
}

func TestCreateProfileRejectsInvalidSpecWithIssues(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)

	rec := doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "bad", "protocol": "wireguard", "role": "server",
		"spec": map[string]any{"listen_port": 51820, "address": "10.181.0.1/24", "mtu": 100},
	}, hdr)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid mtu must 422, got %d %s", rec.Code, rec.Body)
	}
	var body struct {
		Issues []domain.Issue `json:"issues"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("bad body: %s", rec.Body)
	}
	if len(body.Issues) == 0 || body.Issues[0].Severity != domain.SeverityError {
		t.Fatalf("422 must carry error issues, got %+v", body.Issues)
	}

	// 未知协议同样 422 且带 issue 列表（形状统一，前端只需一套渲染）。
	// 注意：openvpn 自 0.3.0 起已支持，这里用尚未实现的 ikev2 代表"未知协议"。
	rec = doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "ike", "protocol": "ikev2", "role": "server",
	}, hdr)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unsupported protocol must 422, got %d %s", rec.Code, rec.Body)
	}

	// 名字为空 → 400（这是请求形状问题，不是规格问题）。
	rec = doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "   ", "protocol": "wireguard", "role": "server",
	}, hdr)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("blank name must 400, got %d %s", rec.Code, rec.Body)
	}
}

func TestClientRolePeerCreateRejected(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)

	rec := doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "laptop", "protocol": "wireguard", "role": "client",
		"spec": map[string]any{
			"address": "10.181.0.9/24", "mtu": 1420,
			"peer_public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			"endpoint":        "vpn.example.com:51820", "mode": "full", "keepalive": 25,
		},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("client profile create: %d %s", rec.Code, rec.Body)
	}
	var cr createResp
	_ = json.Unmarshal(rec.Body.Bytes(), &cr)

	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/peers", map[string]any{"name": "x"}, hdr)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("peer on client role must 422, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "ROLE_MISMATCH" {
		t.Fatalf("want ROLE_MISMATCH, got %q", code)
	}
}

func TestEventsEndpointAndSSEHeaders(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	mustCreateProfile(t, h, hdr, "events")

	rec := doJSON(t, h, "GET", "/api/v1/events?limit=10", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("events: %d %s", rec.Code, rec.Body)
	}
	var body struct {
		Events []struct {
			Kind string `json:"kind"`
			At   string `json:"at"`
		} `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("bad events body: %s", rec.Body)
	}
	if len(body.Events) == 0 {
		t.Fatalf("want at least one event, got %s", rec.Body)
	}
	// 事件字段必须是 snake_case：直接序列化 store.Event 会吐出 PascalCase，
	// 前端 TS 会被迫写成 e.Kind 这种不像 API 的形状。
	if body.Events[0].Kind == "" || body.Events[0].At == "" {
		t.Fatalf("event fields must be snake_case (kind/at): %s", rec.Body)
	}
	if strings.Contains(rec.Body.String(), `"Kind"`) || strings.Contains(rec.Body.String(), `"Message"`) {
		t.Fatalf("event payload leaks PascalCase keys: %s", rec.Body)
	}

	// 非法查询参数必须 400，而不是静默忽略。
	rec = doJSON(t, h, "GET", "/api/v1/events?since=-1", nil, hdr)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("negative since must 400, got %d %s", rec.Code, rec.Body)
	}

	// SSE：首帧必须立刻发出（否则浏览器看起来像卡住），取消 ctx 后 handler 收尾。
	req := httptest.NewRequest("GET", "/api/v1/events/sse", nil)
	req.Header.Set("Cookie", c.String())
	ctx, cancel := context.WithCancel(req.Context())
	req = req.WithContext(ctx)
	srec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(srec, req)
	}()
	// 会话查库是毫秒级；给足余量再取消，避免与 Lookup 抢跑。
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("sse handler did not stop after context cancel")
	}
	if srec.Code != http.StatusOK {
		t.Fatalf("sse must start 200, got %d", srec.Code)
	}
	if ct := srec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("sse content type must be text/event-stream, got %q", ct)
	}
	if !strings.Contains(srec.Body.String(), "event: snapshot") {
		t.Fatalf("sse must emit an initial frame, got %q", srec.Body.String())
	}
}

func TestEventsRequireSession(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	rec := doJSON(t, srv.Handler(), "GET", "/api/v1/events", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("events without session must 401, got %d", rec.Code)
	}
}

// loadProfileForTest 用伪造的 path value 调用生产用的 loadProfile（保证测的是同一条入口）。
func loadProfileForTest(s *Server, id string) (*domain.Profile, error) {
	req := httptest.NewRequest("GET", "/api/v1/profiles/"+id, nil)
	req.SetPathValue("id", id)
	return s.loadProfile(req)
}

// PATCH 只改规格：私钥必须沿用（换钥会把所有已发出的客户端一次踢下线）。
func TestPatchProfileUpdatesSpecAndKeepsPrivateKey(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	const priv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

	rec := doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "patchme", "protocol": "wireguard", "role": "server",
		"spec": map[string]any{"listen_port": 51820, "address": "10.181.0.1/24", "mtu": 1420, "private_key": priv},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var cr createResp
	_ = json.Unmarshal(rec.Body.Bytes(), &cr)

	rec = doJSON(t, h, "PATCH", "/api/v1/profiles/"+cr.ID, map[string]any{
		"spec": map[string]any{"listen_port": 51821, "address": "10.181.0.1/24", "mtu": 1380},
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body)
	}
	var pr struct {
		State string `json:"state"`
		Plan  struct {
			Hash string `json:"hash"`
		} `json:"plan"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pr); err != nil {
		t.Fatalf("bad patch body: %s", rec.Body)
	}
	if pr.Plan.Hash == "" || pr.Plan.Hash == cr.Plan.Hash {
		t.Fatalf("spec change must produce a new plan hash, got %q vs %q", pr.Plan.Hash, cr.Plan.Hash)
	}
	if strings.Contains(rec.Body.String(), priv) {
		t.Fatalf("patch response leaks the private key: %s", rec.Body)
	}

	// 库里的规格变了、私钥没变。
	p, err := loadProfileForTest(srv, cr.ID)
	if err != nil {
		t.Fatal(err)
	}
	sp, ok := p.Spec.(domain.WGServerSpec)
	if !ok {
		t.Fatalf("spec type changed: %T", p.Spec)
	}
	if sp.ListenPort != 51821 || sp.MTU != 1380 {
		t.Fatalf("spec not updated: %+v", sp)
	}
	if sp.PrivateKey != priv {
		t.Fatal("patch must keep the existing private key (rotating it disconnects every client)")
	}
}

func TestPatchProfileRejectsRenameAndBadSpec(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "keep-name")

	rec := doJSON(t, h, "PATCH", "/api/v1/profiles/"+cr.ID, map[string]any{"name": "new-name"}, hdr)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("rename must 422, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "NAME_IMMUTABLE" {
		t.Fatalf("want NAME_IMMUTABLE, got %q", code)
	}

	rec = doJSON(t, h, "PATCH", "/api/v1/profiles/"+cr.ID, map[string]any{"spec": map[string]any{
		"listen_port": 0, "address": "10.181.0.1/24", "mtu": 1420,
	}}, hdr)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid spec must 422, got %d %s", rec.Code, rec.Body)
	}

	// 同名不算改名（幂等提交），必须放行。
	rec = doJSON(t, h, "PATCH", "/api/v1/profiles/"+cr.ID, map[string]any{
		"name": cr.Name, "spec": map[string]any{"listen_port": 51830, "address": "10.181.0.1/24", "mtu": 1420},
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("same name patch must pass, got %d %s", rec.Code, rec.Body)
	}

	// 缺 CSRF → 403（PATCH 是写操作）。
	rec = doJSON(t, h, "PATCH", "/api/v1/profiles/"+cr.ID, map[string]any{"spec": map[string]any{
		"listen_port": 51831, "address": "10.181.0.1/24", "mtu": 1420,
	}}, map[string]string{"Cookie": c.String()})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("patch without csrf must 403, got %d %s", rec.Code, rec.Body)
	}
}

// 命令失败时 stderr 可能回显配置行（含私钥）。错误串会进响应、事件与 last_error，
// 因此必须在离开 API 层之前打码。
func TestApplyFailureRedactsKeyMaterial(t *testing.T) {
	srv, st := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "redact")

	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": cr.Plan.Hash}, hdr); rec.Code != http.StatusOK {
		t.Fatalf("first apply: %d %s", rec.Code, rec.Body)
	}
	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/peers",
		map[string]any{"name": "手机"}, hdr); rec.Code != http.StatusCreated {
		t.Fatalf("peer: %d %s", rec.Code, rec.Body)
	}
	rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/plan", nil, hdr)
	var pv struct {
		Hash string `json:"hash"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pv)

	fakeKey := strings.Repeat("Q", 43) + "="
	dr := srv.d.Exec.(*exec.DryRun)
	iface := wireguard.IfaceName(cr.TableID)
	dr.SetRunOutput([]string{"/usr/bin/wg", "syncconf", iface, wireguard.ArtifactStrippedPath(cr.ID, cr.TableID)},
		exec.Result{ExitCode: 1, Stderr: "wg: line unrecognized: PrivateKey = " + fakeKey})
	// 回滚也会失败，好让 detail 携带两条错误（两条都要打码）。
	dr.SetRunOutput([]string{"/usr/bin/wg-quick", "up", wireguard.ConfPath(cr.ID, cr.TableID)},
		exec.Result{ExitCode: 1, Stderr: "up failed on PrivateKey = " + fakeKey})

	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply", map[string]string{"plan_hash": pv.Hash}, hdr)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	if strings.Contains(body, fakeKey) {
		t.Fatalf("response leaks key material: %s", body)
	}
	if !strings.Contains(body, "[redacted-key]") {
		t.Fatalf("response must show the redaction marker: %s", body)
	}

	p, _, _, err := st.GetProfile(context.Background(), cr.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(p.LastError, fakeKey) {
		t.Fatalf("last_error leaks key material: %s", p.LastError)
	}
	evs, err := st.ListEvents(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range evs {
		if strings.Contains(e.Detail, fakeKey) || strings.Contains(e.Message, fakeKey) {
			t.Fatalf("event %q leaks key material: %s", e.Kind, e.Detail)
		}
	}
}

// 停用后再启用必须走 wg-quick up（重建接口），而不是 wg syncconf。
//
// Generation 是只增的记账值，Stop 不会归零；若拿它直接选命令，"停用→启用"会对着
// 已经不存在的接口跑 syncconf，真实环境必然失败（dry-run 看不出来，所以要断言 argv）。
func TestEnableAfterDisableRecreatesInterface(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "cycle")

	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": cr.Plan.Hash}, hdr); rec.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/disable", nil, hdr); rec.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body)
	}

	dr := srv.d.Exec.(*exec.DryRun)
	dr.Reset() // 只关心下面的启用会下发哪条命令
	rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/enable", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("enable: %d %s", rec.Code, rec.Body)
	}
	var up, sync bool
	for _, r := range dr.Records() {
		if r.Kind != "run" || len(r.Argv) == 0 {
			continue
		}
		switch r.Argv[0] {
		case "/usr/bin/wg-quick":
			up = true
		case "/usr/bin/wg":
			sync = true
		}
	}
	if !up || sync {
		t.Fatalf("re-enable must rebuild the interface with wg-quick up, got up=%v sync=%v", up, sync)
	}
}

// 对从未应用过的实例点"停用"：没有接口可停，必须幂等地成功，而不是回一个 502。
func TestDisableNeverAppliedProfileIsNoop(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "never-up")

	dr := srv.d.Exec.(*exec.DryRun)
	dr.Reset()
	rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/disable", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable on draft must be a no-op success, got %d %s", rec.Code, rec.Body)
	}
	for _, r := range dr.Records() {
		if r.Kind == "run" {
			t.Fatalf("nothing to stop: no command should run, got %v", r.Argv)
		}
	}
	// 连点两次也必须成功（幂等）。
	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/disable", nil, hdr); rec.Code != http.StatusOK {
		t.Fatalf("second disable must also succeed, got %d %s", rec.Code, rec.Body)
	}
}

// ---- 修复轮 1：C2（PSK 落进服务端配置）---------------------------------------

// clientPSKOf 从客户端 conf 里取出 PresharedKey。
func clientPSKOf(t *testing.T, conf string) string {
	t.Helper()
	for _, line := range strings.Split(conf, "\n") {
		if v, ok := strings.CutPrefix(line, "PresharedKey = "); ok {
			return strings.TrimSpace(v)
		}
	}
	t.Fatal("client conf has no PresharedKey")
	return ""
}

// C2①：服务端 conf **真正写出来的文件**里必须带该对端的 PresharedKey。
//
// 为什么要读影子文件而不是只看 plan 结构：plan 正确但驱动/写入路径丢字段同样是 bug，
// 而且"客户端有 PSK、服务端没有"在 dry-run 下不会报错，只有落盘文本能证明。
func TestServerConfCarriesPeerPSKOnDisk(t *testing.T) {
	srv, _, dir := newTestServerWithDir(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "psk-home")

	prec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/peers", map[string]any{"name": "手机"}, hdr)
	if prec.Code != http.StatusCreated {
		t.Fatalf("peer: %d %s", prec.Code, prec.Body)
	}
	var peer struct {
		PublicKey  string `json:"public_key"`
		ConfigText string `json:"config_text"`
	}
	_ = json.Unmarshal(prec.Body.Bytes(), &peer)
	psk := clientPSKOf(t, peer.ConfigText)

	// 加了对端 ⇒ 计划变了，必须重新取哈希再应用（旧的会 409 PLAN_STALE）。
	prec = doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/plan", nil, hdr)
	if prec.Code != http.StatusOK {
		t.Fatalf("plan: %d %s", prec.Code, prec.Body)
	}
	var plan struct {
		Hash string `json:"hash"`
	}
	_ = json.Unmarshal(prec.Body.Bytes(), &plan)

	// 应用（DryRun 会把文件真的写进影子根）。
	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": plan.Hash}, hdr); rec.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}

	confPath := filepath.Join(dir, "dryroot", wireguard.ConfPath(cr.ID, cr.TableID))
	raw, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("server conf was not written to %s: %v", confPath, err)
	}
	conf := string(raw)
	if !strings.Contains(conf, "PresharedKey = "+psk) {
		t.Fatalf("server conf must carry the peer PSK (else every handshake fails):\n%s", conf)
	}
	if !strings.Contains(conf, peer.PublicKey) {
		t.Fatalf("server conf must carry the peer public key:\n%s", conf)
	}
}

// C2②：PSK 密文坏了必须 500，绝不退化成"没有 PSK 的配置"。
func TestCorruptPeerPSKFailsPlan(t *testing.T) {
	srv, st := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "psk-corrupt")

	prec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/peers", map[string]any{"name": "手机"}, hdr)
	if prec.Code != http.StatusCreated {
		t.Fatalf("peer: %d %s", prec.Code, prec.Body)
	}
	var peer struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(prec.Body.Bytes(), &peer)

	// 把密文换成一段不可能是有效密文的字节（长度 < nonce）。
	p, _, err := st.GetPeer(context.Background(), cr.ID, peer.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdatePeer(context.Background(), p, []byte("boom")); err != nil {
		t.Fatalf("tamper psk: %v", err)
	}

	rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/plan", nil, hdr)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("corrupt psk must 500, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "PEER_SECRET_CORRUPT" {
		t.Fatalf("want PEER_SECRET_CORRUPT, got %q", code)
	}
	// 同理：/apply 也不能给出一份"少了 PSK"的计划。
	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": cr.Plan.Hash}, hdr); rec.Code != http.StatusInternalServerError {
		t.Fatalf("apply with corrupt psk must 500, got %d %s", rec.Code, rec.Body)
	}
}

// ---- 修复轮 1：I1（PATCH 不接受 private_key）--------------------------------

func TestPatchRejectsPrivateKey(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	const origPriv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	const newPriv = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="

	rec := doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "nokey", "protocol": "wireguard", "role": "server",
		"spec": map[string]any{"listen_port": 51820, "address": "10.181.0.1/24", "mtu": 1420, "private_key": origPriv},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var cr createResp
	_ = json.Unmarshal(rec.Body.Bytes(), &cr)

	rec = doJSON(t, h, "PATCH", "/api/v1/profiles/"+cr.ID, map[string]any{
		"spec": map[string]any{"listen_port": 51820, "address": "10.181.0.1/24", "mtu": 1420, "private_key": newPriv},
	}, hdr)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("patch with private_key must 422, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "PRIVATE_KEY_IMMUTABLE" {
		t.Fatalf("want PRIVATE_KEY_IMMUTABLE, got %q", code)
	}
	// 空串也算"出现"，同样拒绝（否则会有"传空 = 不换"的歧义）。
	rec = doJSON(t, h, "PATCH", "/api/v1/profiles/"+cr.ID, map[string]any{
		"spec": map[string]any{"listen_port": 51820, "address": "10.181.0.1/24", "mtu": 1420, "private_key": ""},
	}, hdr)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("patch with empty private_key must 422, got %d %s", rec.Code, rec.Body)
	}

	// 规格一个字都没变。
	p, err := loadProfileForTest(srv, cr.ID)
	if err != nil {
		t.Fatal(err)
	}
	sp := p.Spec.(domain.WGServerSpec)
	if sp.PrivateKey != origPriv || sp.MTU != 1420 {
		t.Fatalf("rejected patch must not modify the spec: %+v", sp)
	}
}

// ---- 修复轮 1：I2（issue 正文统一脱敏）--------------------------------------

func TestIssueRedactionCoversMessageAndHint(t *testing.T) {
	key := strings.Repeat("K", 43) + "="
	iss := []domain.Issue{
		{Field: "spec", Code: "SPEC_INVALID", Severity: domain.SeverityError,
			Message: "解析失败: " + key, Hint: "PrivateKey = " + key},
		{Field: "mtu", Code: "MTU_RANGE", Severity: domain.SeverityError,
			Message: "MTU 必须在 576-1600", Hint: "默认 1420"},
	}
	out := redactIssues(iss)
	if strings.Contains(out[0].Message, key) || strings.Contains(out[0].Hint, key) {
		t.Fatalf("issue text must be redacted: %+v", out[0])
	}
	if !strings.Contains(out[0].Message, "[redacted-key]") || !strings.Contains(out[0].Hint, "[redacted-key]") {
		t.Fatalf("redaction marker missing: %+v", out[0])
	}
	// 稳定契约字段不许被改写。
	if out[0].Code != "SPEC_INVALID" || out[0].Field != "spec" {
		t.Fatalf("code/field are contract, must not change: %+v", out[0])
	}
	// 不含密钥的提示保持原样。
	if out[1].Message != iss[1].Message || out[1].Hint != iss[1].Hint {
		t.Fatalf("clean issue must be untouched: %+v", out[1])
	}
}

// I2 端到端：解析错误会把用户输入原样回显，因此 422 的 issue 正文必须打码。
func TestIssueRedactionEndToEnd(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)

	keyLike := strings.Repeat("Q", 43) + "="
	rec := doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "leaky", "protocol": "wireguard", "role": "client",
		"spec": map[string]any{
			"address": "10.181.0.9/24", "mtu": 1420,
			"peer_public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			"endpoint":        "vpn.example.com:51820", "mode": "split",
			"split_cidrs": []string{keyLike}, // 非法 CIDR，错误串会回显原文
		},
	}, hdr)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad split cidr must 422, got %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), keyLike) {
		t.Fatalf("issue text leaks a key-shaped token: %s", rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "[redacted-key]") {
		t.Fatalf("issue text must show the redaction marker: %s", rec.Body)
	}
}

// ---- 修复轮 1：I3（对端 IP 唯一索引与重试）----------------------------------

// I3①②：迁移可重复执行；同一实例内重复的 tunnel_ip 由唯一索引拦下并归一成 ErrDuplicate。
func TestPeerIPUniqueIndex(t *testing.T) {
	srv, st := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "ip-unique")

	prec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/peers", map[string]any{"name": "手机"}, hdr)
	if prec.Code != http.StatusCreated {
		t.Fatalf("peer: %d %s", prec.Code, prec.Body)
	}
	var peer struct {
		TunnelIP string `json:"tunnel_ip"`
	}
	_ = json.Unmarshal(prec.Body.Bytes(), &peer)
	ip, err := netip.ParseAddr(peer.TunnelIP)
	if err != nil {
		t.Fatal(err)
	}

	// ① 迁移幂等：再跑一次不报错（迁移器按版本跳过，SQL 本身也是 IF NOT EXISTS）。
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("migration must be idempotent: %v", err)
	}

	// ② 直接插入一个占用同一 tunnel_ip 的对端 → ErrDuplicate（不是"静默成功"）。
	dup := &domain.Peer{
		ID: "peer_dupip000001", ProfileID: cr.ID, Name: "另一个", Kind: domain.PeerDevice,
		PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", TunnelIP: ip,
		Enabled: true, CreatedAt: time.Now().UTC(),
	}
	if err := st.CreatePeer(context.Background(), dup, nil); !errors.Is(err, store.ErrDuplicate) {
		t.Fatalf("duplicate tunnel ip must be ErrDuplicate, got %v", err)
	}
	// 不同实例用同一地址不受影响（索引是 (profile_id, tunnel_ip)）。
	other := mustCreateProfile(t, h, hdr, "ip-other")
	ok := &domain.Peer{
		ID: "peer_okip0000001", ProfileID: other.ID, Name: "另一个", Kind: domain.PeerDevice,
		PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", TunnelIP: ip,
		Enabled: true, CreatedAt: time.Now().UTC(),
	}
	if err := st.CreatePeer(context.Background(), ok, nil); err != nil {
		t.Fatalf("same ip in another profile must be allowed: %v", err)
	}
}

// I3③：撞车后换地址重试一次；持续撞车则把 ErrDuplicate 交回上层。
func TestCreatePeerWithIPRetry(t *testing.T) {
	ctx := context.Background()
	first := netip.MustParseAddr("10.181.0.2")
	second := netip.MustParseAddr("10.181.0.3")

	var picks int
	got, err := createPeerWithIPRetry(ctx,
		func(attempt int) (netip.Addr, error) {
			picks++
			if attempt == 0 {
				return first, nil
			}
			return second, nil
		},
		func(ip netip.Addr) error {
			if ip == first {
				return fmt.Errorf("%w: 隧道地址已被占用", store.ErrDuplicate)
			}
			return nil
		})
	if err != nil {
		t.Fatalf("retry must recover: %v", err)
	}
	if got != second || picks != 2 {
		t.Fatalf("want second ip after one retry, got %v (picks=%d)", got, picks)
	}

	// 持续冲突：重试一次后放弃，并把 ErrDuplicate 原样交回（上层映射 409 IP_CONFLICT）。
	picks = 0
	_, err = createPeerWithIPRetry(ctx,
		func(int) (netip.Addr, error) { picks++; return first, nil },
		func(netip.Addr) error { return fmt.Errorf("%w: 冲突", store.ErrDuplicate) })
	if !errors.Is(err, store.ErrDuplicate) {
		t.Fatalf("persistent conflict must surface ErrDuplicate, got %v", err)
	}
	if picks != peerIPAttempts {
		t.Fatalf("want %d attempts, got %d", peerIPAttempts, picks)
	}

	// 非唯一冲突（例如数据库忙）不重试，直接上抛。
	picks = 0
	_, err = createPeerWithIPRetry(ctx,
		func(int) (netip.Addr, error) { picks++; return first, nil },
		func(netip.Addr) error { return store.ErrBusy })
	if !errors.Is(err, store.ErrBusy) || picks != 1 {
		t.Fatalf("non-duplicate errors must not be retried: err=%v picks=%d", err, picks)
	}
}

// ---- 修复轮 1：M1（apply 路径上的快照损坏 → 500）----------------------------

func TestApplyWithCorruptCurrentStateReturns500(t *testing.T) {
	srv, _, dir := newTestServerWithDir(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "corrupt-state")

	// 在第一次 Apply 之前把 current.json 写成垃圾：ensureState 会撞上 ErrSnapshotCorrupt。
	snapDir := filepath.Join(dir, "snapshots", cr.ID)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "current.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": cr.Plan.Hash}, hdr)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("corrupt current state must 500, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "SNAPSHOT_CORRUPT" {
		t.Fatalf("want SNAPSHOT_CORRUPT, got %q", code)
	}
}

// ---------------------------------------------------------------------------
// 合入前修复 F3：字段写入语义（PATCH 不得抹掉接口名；enabled 必须跟着状态走）。
// ---------------------------------------------------------------------------

// profileView 是 GET /profiles/{id} 的最小断言视图。
type profileView struct {
	ID         string `json:"id"`
	Iface      string `json:"iface"`
	TableID    int    `json:"table_id"`
	Enabled    bool   `json:"enabled"`
	State      string `json:"state"`
	Generation int64  `json:"generation"`
}

func getProfileView(t *testing.T, h http.Handler, hdr map[string]string, id string) profileView {
	t.Helper()
	rec := doJSON(t, h, "GET", "/api/v1/profiles/"+id, nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("get profile: %d %s", rec.Code, rec.Body)
	}
	var p profileView
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatalf("bad profile body: %s", rec.Body)
	}
	return p
}

// F3①：PATCH 只改规格 —— 接口名与编号是分配结果，不能被"没给值"清掉。
func TestPatchProfileKeepsIface(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "patch-iface")
	if cr.Iface == "" {
		t.Fatal("前提不成立：创建应分配接口名")
	}

	// 只改 MTU，不提供 iface/private_key。
	rec := doJSON(t, h, "PATCH", "/api/v1/profiles/"+cr.ID, map[string]any{
		"spec": map[string]any{"listen_port": 51820, "address": "10.181.0.1/24", "mtu": 1380},
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body)
	}
	got := getProfileView(t, h, hdr, cr.ID)
	if got.Iface != cr.Iface {
		t.Fatalf("PATCH 之后接口名被改掉了: got %q, want %q", got.Iface, cr.Iface)
	}
	if got.TableID != cr.TableID {
		t.Fatalf("PATCH 不得改编号: got %d want %d", got.TableID, cr.TableID)
	}
}

// F3②：enabled 是对外可见字段，必须随 apply/enable/disable 变化（曾恒为 false）。
func TestEnableDisableTogglesEnabledField(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "enabled-flag")

	if p := getProfileView(t, h, hdr, cr.ID); p.Enabled {
		t.Fatal("新建（draft）实例不应是 enabled=true")
	}
	// 应用成功 = 正在运行 → enabled=true。
	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": cr.Plan.Hash}, hdr); rec.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	if p := getProfileView(t, h, hdr, cr.ID); !p.Enabled {
		t.Fatalf("apply 成功后 enabled 必须为 true（enabled=%v state=%q）", p.Enabled, p.State)
	}

	// 停用 → false。
	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/disable", nil, hdr); rec.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body)
	}
	if p := getProfileView(t, h, hdr, cr.ID); p.Enabled {
		t.Fatalf("disable 之后 enabled 必须为 false（enabled=%v state=%q）", p.Enabled, p.State)
	}

	// 再启用 → true。
	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/enable", nil, hdr); rec.Code != http.StatusOK {
		t.Fatalf("enable: %d %s", rec.Code, rec.Body)
	}
	if p := getProfileView(t, h, hdr, cr.ID); !p.Enabled {
		t.Fatalf("enable 之后 enabled 必须为 true（enabled=%v state=%q）", p.Enabled, p.State)
	}
}

// ---------------------------------------------------------------------------
// 合入前修复 F4：补上实例删除（没有它，建错的实例只能靠手工进库删 —— 死路）。
// ---------------------------------------------------------------------------

// runArgvs 返回 DryRun 记录里所有 run 的 argv 拼接。
func runArgvs(ex *exec.DryRun) []string {
	var out []string
	for _, r := range ex.Records() {
		if r.Kind == "run" {
			out = append(out, strings.Join(r.Argv, " "))
		}
	}
	return out
}

// DELETE /profiles/{id}：运行中的实例必须先停接口 → 删库 → 归还编号 → 留审计；
// 删完再删必须 404；编号不回收（新实例拿不到刚删掉的那个编号）。
func TestDeleteProfileEndpoint(t *testing.T) {
	srv, st := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "deletable")
	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": cr.Plan.Hash}, hdr); rec.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}

	dr := srv.d.Exec.(*exec.DryRun)
	dr.Reset()
	rec := doJSON(t, h, "DELETE", "/api/v1/profiles/"+cr.ID, nil, hdr)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	// 运行中的实例删除前必须先停：库行一删，接口就再没有主人了（配置路径随实例走）。
	runs := runArgvs(dr)
	if len(runs) == 0 || !strings.Contains(runs[0], "down") {
		t.Fatalf("删除运行中的实例必须先下发 down, got %v", runs)
	}

	// 删完即 404（读与写两条路径都要如实 404，而不是"空实例"）。
	if rec := doJSON(t, h, "GET", "/api/v1/profiles/"+cr.ID, nil, hdr); rec.Code != http.StatusNotFound {
		t.Fatalf("after delete GET must 404, got %d %s", rec.Code, rec.Body)
	}
	rec = doJSON(t, h, "DELETE", "/api/v1/profiles/"+cr.ID, nil, hdr)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("second delete must 404, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "NOT_FOUND" {
		t.Fatalf("want NOT_FOUND, got %q", code)
	}

	// 审计：删除是可归因的（谁删的、哪个编号）。
	evs := eventsOf(t, st)
	var deleted bool
	for _, e := range evs {
		if e.Kind == "profile.deleted" && e.ProfileID == cr.ID && e.Actor != "" {
			deleted = true
		}
	}
	if !deleted {
		t.Fatalf("删除必须留 profile.deleted 审计; events=%+v", evs)
	}

	// 编号"不回收"语义不变：刚释放的编号仍占位，新实例必须拿另一个号。
	next := mustCreateProfile(t, h, hdr, "after-delete")
	if next.TableID == cr.TableID {
		t.Fatalf("编号不回收：新实例不得复用刚删除的 table_id=%d", cr.TableID)
	}
}

// 从未应用过的实例（draft）没有接口可停：删除不得下发任何命令，但仍要成功。
func TestDeleteDraftProfileRunsNoCommand(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "draft-delete")

	dr := srv.d.Exec.(*exec.DryRun)
	dr.Reset()
	if rec := doJSON(t, h, "DELETE", "/api/v1/profiles/"+cr.ID, nil, hdr); rec.Code != http.StatusNoContent {
		t.Fatalf("delete draft: %d %s", rec.Code, rec.Body)
	}
	if runs := runArgvs(dr); len(runs) != 0 {
		t.Fatalf("draft 实例没有接口可停，不该下发命令: %v", runs)
	}
}

// 规格密文损坏的实例必须仍然可删：删除是"坏实例的逃生路径"，
// 走 loadProfile（要解密规格）会把这条路堵死 —— 那才是真正的死路。
func TestDeleteProfileWorksWithCorruptSpec(t *testing.T) {
	srv, st := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "corrupt-delete")

	// 把 spec_enc 换成不可能是密文的字节（长度 < nonce）。
	if err := st.UpdateProfileFields(context.Background(), cr.ID, []byte("boom"), "", 0, "", 0, 0); err != nil {
		t.Fatalf("corrupt spec: %v", err)
	}
	if rec := doJSON(t, h, "GET", "/api/v1/profiles/"+cr.ID, nil, hdr); rec.Code != http.StatusInternalServerError {
		t.Fatalf("前提不成立：坏规格读详情应 500, got %d", rec.Code)
	}
	if rec := doJSON(t, h, "DELETE", "/api/v1/profiles/"+cr.ID, nil, hdr); rec.Code != http.StatusNoContent {
		t.Fatalf("坏规格实例必须仍可删除，否则只能手工进库: %d %s", rec.Code, rec.Body)
	}
}

// 回滚把接口带回 up → enabled 必须同步回 true。
// 否则会出现 state=up 而 enabled=false 的自相矛盾（正是 F3② 要根治的那类漂移）。
func TestRollbackSyncsEnabledField(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "rollback-enabled")

	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": cr.Plan.Hash}, hdr); rec.Code != http.StatusOK {
		t.Fatalf("apply#1: %d %s", rec.Code, rec.Body)
	}
	// 加一个对端 → 计划变化 → apply#2 会为上一代留快照（回滚的来源）。
	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/peers", map[string]any{"name": "手机"}, hdr); rec.Code != http.StatusCreated {
		t.Fatalf("peer create: %d %s", rec.Code, rec.Body)
	}
	rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/plan", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("plan#2: %d %s", rec.Code, rec.Body)
	}
	var plan2 struct {
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &plan2); err != nil {
		t.Fatalf("bad plan body: %s", rec.Body)
	}
	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": plan2.Hash}, hdr); rec.Code != http.StatusOK {
		t.Fatalf("apply#2: %d %s", rec.Code, rec.Body)
	}

	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/disable", nil, hdr); rec.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body)
	}
	if p := getProfileView(t, h, hdr, cr.ID); p.Enabled {
		t.Fatalf("disable 之后 enabled 必须为 false")
	}
	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/rollback", nil, hdr); rec.Code != http.StatusOK {
		t.Fatalf("rollback: %d %s", rec.Code, rec.Body)
	}
	p := getProfileView(t, h, hdr, cr.ID)
	if p.State != string(domain.StateUp) || !p.Enabled {
		t.Fatalf("回滚后 state=up 且 enabled=true，got state=%q enabled=%v", p.State, p.Enabled)
	}
}

// ---------------------------------------------------------------------------
// 第二轮拍板：删除实例时清理孤儿快照（含 0600 私钥配置，不该长期滞留）。
// ---------------------------------------------------------------------------

// failingRemoveExec 让 RemovePath 硬失败，其余能力透传给内层 Executor。
// 用途：验证"快照清理失败不阻断删除，但要留 warning 事件"这条契约
// （不去依赖文件系统权限 —— 那在 root 下会静默通过，测试就成了空转）。
type failingRemoveExec struct{ exec.Executor }

func (f failingRemoveExec) RemovePath(ctx context.Context, path string, recursive bool) (exec.Change, error) {
	return exec.Change{}, errors.New("cleanup refused (injected)")
}

// snapshotDirOf 返回该实例的快照目录（与 Applier 暴露的那一份同源）。
func snapshotDirOf(t *testing.T, srv *Server, profileID string) string {
	t.Helper()
	dir, err := srv.d.Applier.SnapshotDir(profileID)
	if err != nil {
		t.Fatalf("SnapshotDir: %v", err)
	}
	return dir
}

// ① 删除后 <snapRoot>/<profileID> 必须不存在：快照里是上一代配置（含私钥）。
func TestDeleteProfilePurgesSnapshots(t *testing.T) {
	srv, _, dir := newTestServerWithDir(t, "pw-123456")
	// 把快照根放到 DryRun 影子根**内部**：DryRun 只把 root 之外的路径重定向进影子树，
	// root 内的路径是真实删除。这样下面"目录不存在"的断言测的是真清理，而不是模拟。
	srv.d.Applier = control.NewApplier(srv.d.Exec, filepath.Join(dir, "dryroot", "snapshots"))
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "purge-snap")
	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": cr.Plan.Hash}, hdr); rec.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	snapDir := snapshotDirOf(t, srv, cr.ID)
	if fi, err := os.Stat(snapDir); err != nil || !fi.IsDir() {
		t.Fatalf("前提不成立：apply 之后应存在快照目录 %s: %v", snapDir, err)
	}

	if rec := doJSON(t, h, "DELETE", "/api/v1/profiles/"+cr.ID, nil, hdr); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if _, err := os.Stat(snapDir); !os.IsNotExist(err) {
		t.Fatalf("删除后快照目录必须被清理（含私钥配置不得滞留）: %s err=%v", snapDir, err)
	}
}

// ② 清理失败不阻断删除：仍然 204，但必须留 warning 事件（可归因、可排查）。
func TestDeleteProfileSnapshotCleanupFailureIsWarned(t *testing.T) {
	srv, st, _ := newTestServerWithDir(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "purge-fail")
	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": cr.Plan.Hash}, hdr); rec.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	snapDir := snapshotDirOf(t, srv, cr.ID)
	// 从这一刻起 RemovePath 一律失败（只影响删除路径，apply/stop 已跑完）。
	srv.d.Exec = failingRemoveExec{Executor: srv.d.Exec}

	rec := doJSON(t, h, "DELETE", "/api/v1/profiles/"+cr.ID, nil, hdr)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("快照清理失败不得阻断删除，want 204 got %d %s", rec.Code, rec.Body)
	}
	// 实例确实没了（删除真的生效），快照目录因为清理失败还在 —— 两者都要如实反映。
	if rec := doJSON(t, h, "GET", "/api/v1/profiles/"+cr.ID, nil, hdr); rec.Code != http.StatusNotFound {
		t.Fatalf("profile must be gone, got %d %s", rec.Code, rec.Body)
	}
	if _, err := os.Stat(snapDir); err != nil {
		t.Fatalf("前提不成立：注入失败后快照目录应仍在: %v", err)
	}

	evs := eventsOf(t, st)
	var warn *store.Event
	for i := range evs {
		if evs[i].Kind == "profile.snapshot_cleanup_failed" {
			warn = &evs[i]
		}
	}
	if warn == nil {
		t.Fatalf("清理失败必须留 profile.snapshot_cleanup_failed 事件; events=%+v", evs)
	}
	if warn.Severity != "warning" {
		t.Fatalf("清理失败事件 severity 必须是 warning, got %q", warn.Severity)
	}
	if warn.ProfileID != cr.ID || warn.Actor == "" {
		t.Fatalf("清理失败事件必须可归因（profile_id + 来源）: %+v", warn)
	}
	if !strings.Contains(warn.Detail, snapDir) {
		t.Fatalf("清理失败事件必须指出哪个目录没清掉: %q", warn.Detail)
	}
	// 删除本身仍要留一条正式审计。
	var deleted bool
	for _, e := range evs {
		if e.Kind == "profile.deleted" && e.ProfileID == cr.ID {
			deleted = true
		}
	}
	if !deleted {
		t.Fatalf("删除事件缺失; events=%+v", evs)
	}
}

// Applier.SnapshotDir 必须与快照真实落盘位置同源（API 层不得自己拼路径）。
func TestApplierSnapshotDirMatchesRealLayout(t *testing.T) {
	srv, _, _ := newTestServerWithDir(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "snap-layout")
	if rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/apply",
		map[string]string{"plan_hash": cr.Plan.Hash}, hdr); rec.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	dir := snapshotDirOf(t, srv, cr.ID)
	// current.json 是"当前已应用计划"的唯一落盘物；它必须就在这个目录里。
	if _, err := os.Stat(filepath.Join(dir, "current.json")); err != nil {
		t.Fatalf("SnapshotDir 与真实布局不一致（找不到 current.json）: %s: %v", dir, err)
	}
	// 不安全路径分量必须拒绝（不能把 ../ 拼进删除目标）。
	if _, err := srv.d.Applier.SnapshotDir("../etc"); err == nil {
		t.Fatal("非法 profile id 必须被 SnapshotDir 拒绝")
	}
}
