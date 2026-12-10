package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/auth"
	"github.com/LynnLin-beep/FnVpn/internal/control"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/secrets"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

func newTestServer(t *testing.T, password string) (*Server, *store.Store) {
	t.Helper()
	srv, st, _ := newTestServerWithDir(t, password)
	return srv, st
}

// newTestServerWithDir 额外返回装配用的临时目录：需要检查"真正落盘的文件/快照"
// （DryRun 的影子根、control 的快照根都在它下面）的测试用这个。
func newTestServerWithDir(t *testing.T, password string) (*Server, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	enc, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	// 与生产同一条装配路径：主密钥 → Sealer → 注入 store；Executor → Applier。
	key, err := secrets.LoadOrCreateKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := secrets.NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	st.SetSealer(sealer)
	ex := exec.NewDryRun(filepath.Join(dir, "dryroot"))
	// 日志丢弃：测试输出里不出现任何请求行（口令/会话材料一律不进日志）。
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := NewServer(Deps{
		Store: st, Auth: auth.NewManager(st, enc), Exec: ex,
		Applier: control.NewApplier(ex, filepath.Join(dir, "snapshots")).WithLogger(logger),
		Sealer:  sealer,
		Logger:  logger, DryRun: true,
	})
	return srv, st, dir
}

func doJSON(t *testing.T, h http.Handler, method, path string, body any, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestLoginMeLogout(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()

	rec := doJSON(t, h, "POST", "/api/v1/auth/login", map[string]string{"password": "wrong"}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d %s", rec.Code, rec.Body)
	}

	rec = doJSON(t, h, "POST", "/api/v1/auth/login", map[string]string{"password": "pw-123456"}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d %s", rec.Code, rec.Body)
	}
	var login struct {
		CSRF string `json:"csrf"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &login); err != nil || login.CSRF == "" {
		t.Fatalf("bad login body: %s", rec.Body)
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("missing session cookie")
	}

	rec = doJSON(t, h, "GET", "/api/v1/auth/me", nil, map[string]string{"Cookie": cookie.String()})
	if rec.Code != http.StatusOK {
		t.Fatalf("me: %d %s", rec.Code, rec.Body)
	}

	rec = doJSON(t, h, "GET", "/api/v1/auth/me", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("me without cookie: %d", rec.Code)
	}

	rec = doJSON(t, h, "POST", "/api/v1/auth/logout", nil, map[string]string{"Cookie": cookie.String(), auth.CSRFHeader: login.CSRF})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("logout: %d %s", rec.Code, rec.Body)
	}
}

func TestCSRFRequiredForWrites(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	rec := doJSON(t, h, "POST", "/api/v1/auth/login", map[string]string{"password": "pw-123456"}, nil)
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			cookie = c
		}
	}
	rec = doJSON(t, h, "POST", "/api/v1/auth/logout", nil, map[string]string{"Cookie": cookie.String()})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("want 403 without csrf, got %d", rec.Code)
	}
}

// loginOK 完成一次登录，返回会话 Cookie 与 CSRF token。
func loginOK(t *testing.T, h http.Handler, password string) (*http.Cookie, string) {
	t.Helper()
	rec := doJSON(t, h, "POST", "/api/v1/auth/login", map[string]string{"password": password}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	var body struct {
		CSRF string `json:"csrf"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.CSRF == "" {
		t.Fatalf("bad login body: %s", rec.Body)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			return c, body.CSRF
		}
	}
	t.Fatal("missing session cookie")
	return nil, ""
}

func errCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			TraceID string `json:"trace_id"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("bad error body: %s", rec.Body)
	}
	return body.Error.Code
}

// 同一条测试里两半都断言：CSRF 对 GET（安全方法）不生效，对 POST（写方法）生效。
func TestCSRFOnlyAppliesToUnsafeMethods(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	cookie, csrf := loginOK(t, h, "pw-123456")
	withCookie := map[string]string{"Cookie": cookie.String()}

	// ① GET 带会话但不带 CSRF 头 → 放行（否则每次打开页面都要额外发一次 token）。
	rec := doJSON(t, h, "GET", "/api/v1/auth/me", nil, withCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET without csrf must pass, got %d %s", rec.Code, rec.Body)
	}

	// ② POST 带会话但不带 CSRF 头 → 403 CSRF_INVALID。
	rec = doJSON(t, h, "POST", "/api/v1/auth/logout", nil, withCookie)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST without csrf must fail, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "CSRF_INVALID" {
		t.Fatalf("want CSRF_INVALID, got %q", code)
	}

	// ③ 同一 POST 带上正确 CSRF 头 → 通过（证明 ② 的红来自 CSRF，而不是别的拦截）。
	rec = doJSON(t, h, "POST", "/api/v1/auth/logout", nil,
		map[string]string{"Cookie": cookie.String(), auth.CSRFHeader: csrf})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("POST with csrf must pass, got %d %s", rec.Code, rec.Body)
	}
}

// 直接对 requireCSRF 本身断言：GET 分支放行，POST 分支拦截。
// （上面的端到端用例证明的是路由契约；这里证明中间件自身的方法判定。）
func TestRequireCSRFMethodBypass(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	probe := srv.requireCSRF(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })

	rec := doJSON(t, probe, "GET", "/probe", nil, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("GET through requireCSRF must pass, got %d %s", rec.Code, rec.Body)
	}
	rec = doJSON(t, probe, "HEAD", "/probe", nil, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("HEAD through requireCSRF must pass, got %d %s", rec.Code, rec.Body)
	}
	rec = doJSON(t, probe, "POST", "/probe", nil, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST through requireCSRF must fail, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "CSRF_INVALID" {
		t.Fatalf("want CSRF_INVALID, got %q", code)
	}
}

func TestPanicRecoveredAs500WithoutLeak(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	const marker = "PANIC_SECRET_MARKER_9f3"
	srv.mux.HandleFunc("GET /api/v1/_panic", func(w http.ResponseWriter, r *http.Request) {
		panic(marker)
	})
	h := srv.Handler()

	rec := doJSON(t, h, "GET", "/api/v1/_panic", nil, nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("want 500, got %d %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	if strings.Contains(body, marker) {
		t.Fatalf("body leaks panic value: %s", body)
	}
	low := strings.ToLower(body)
	for _, bad := range []string{"goroutine", "stack", ".go:"} {
		if strings.Contains(low, bad) {
			t.Fatalf("body leaks stack trace (%q): %s", bad, body)
		}
	}
	if code := errCode(t, rec); code != "INTERNAL" {
		t.Fatalf("want INTERNAL, got %q", code)
	}
	if rec.Header().Get("X-Trace-Id") == "" {
		t.Fatal("trace id header missing")
	}
}

// 日志中间件包了一层 ResponseWriter，必须把 http.Flusher 能力透传下去
// （后续 SSE 状态推送用 w.(http.Flusher) 判定可用性）。
func TestMiddlewareKeepsFlusher(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	var gotFlusher bool
	srv.mux.HandleFunc("GET /api/v1/_sse", func(w http.ResponseWriter, r *http.Request) {
		_, gotFlusher = w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
	})
	rec := doJSON(t, srv.Handler(), "GET", "/api/v1/_sse", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("probe: %d", rec.Code)
	}
	if !gotFlusher {
		t.Fatal("handler lost http.Flusher through middleware chain")
	}
}

func TestReadonlySessionCannotWrite(t *testing.T) {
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
	cookie := sessionCookie + "=" + tok

	// 只读会话读得到（GET 不受只读拦截影响）。
	rec := doJSON(t, h, "GET", "/api/v1/auth/me", nil, map[string]string{"Cookie": cookie})
	if rec.Code != http.StatusOK {
		t.Fatalf("readonly GET must pass, got %d %s", rec.Code, rec.Body)
	}
	var me struct {
		ReadOnly bool `json:"readonly"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil || !me.ReadOnly {
		t.Fatalf("me must report readonly=true: %s", rec.Body)
	}

	// 写操作：CSRF 正确也一样被只读拦截（403 READONLY_SESSION，而不是 CSRF_INVALID）。
	// 这里用"创建实例"当写操作样本：它既写库又推进状态机，是纯粹的写路径。
	rec = doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "home", "protocol": "wireguard", "role": "server",
		"spec": map[string]any{"listen_port": 51820, "address": "10.181.0.1/24", "mtu": 1420},
	}, map[string]string{"Cookie": cookie, auth.CSRFHeader: sess.CSRF})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("readonly POST must fail, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "READONLY_SESSION" {
		t.Fatalf("want READONLY_SESSION, got %q", code)
	}

	// 登出不是业务写操作：只读会话必须能退出（否则用户被永久困在只读界面）。
	// 这条与上面构成一对：写业务数据 → 403；销毁自己的会话 → 放行。
	rec = doJSON(t, h, "POST", "/api/v1/auth/logout", nil,
		map[string]string{"Cookie": cookie, auth.CSRFHeader: sess.CSRF})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("readonly logout must be allowed (204), got %d %s", rec.Code, rec.Body)
	}
	// 而且要真的生效：同一个 Cookie 再取会话必须 401。
	rec = doJSON(t, h, "GET", "/api/v1/auth/me", nil, map[string]string{"Cookie": cookie})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("session must be gone after logout, got %d %s", rec.Code, rec.Body)
	}
}

// 内嵌的 SPA 必须真的能通过 embed 提供出去（否则路由只是编译通过、运行 404）。
//
// 断言的是**用户可见事实**：HTTP 200 + HTML Content-Type + SPA 挂载点 <div id="app">。
// 因果链：删掉 internal/web/dist/index.html → go:embed all:dist 里没有可服务的 index
// → 根路径不再回退到 SPA（404/目录列表）→ 本测试红。所以这条测试不会"空转"。
func TestStaticSPAServed(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	rec := doJSON(t, srv.Handler(), "GET", "/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200 for SPA index, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("index must be served as HTML, got Content-Type %q", ct)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `<div id="app">`) {
		t.Fatalf("SPA mount point <div id=\"app\"> missing: %s", body)
	}
	// 页面必须**自包含**：JS/CSS 已内联（data-inlined），不再依赖 ./assets 相对路径。
	// 依赖外部资源的页面在任何子路径挂载下都可能 404 白屏 —— 这是 0.1.7 的真机现象。
	if !strings.Contains(body, `data-inlined="1"`) {
		t.Fatalf("SPA index 必须自带内联资源（跑 make web 生成）: %s", body[:400])
	}
	if strings.Contains(body, `src="./assets`) || strings.Contains(body, `href="./assets`) {
		t.Fatalf("SPA index 不应再引用外部 assets: %s", body[:400])
	}
}

// 网关子路径：fnOS 可能以 /app/<name>/... 反代到本服务。此时
//   - 页面必须能在该前缀下正常返回（否则白屏）；
//   - /app/<name>/assets/x 必须命中静态资源；
//   - /app/<name>/api/v1/... 必须命中 API（而不是被静态处理器兜成 HTML）。
func TestServedUnderGatewayPrefix(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()

	for _, p := range []string{"/app/fnosvpn/", "/app/fnosvpn", "/app/fnosvpn/index.html"} {
		rec := doJSON(t, h, "GET", p, nil, nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("%s 应返回 SPA HTML，实际 %d %q", p, rec.Code, rec.Header().Get("Content-Type"))
		}
	}

	// API 必须穿过前缀剥离开关：未登录 → 401 JSON，而不是 HTML。
	rec := doJSON(t, h, "GET", "/app/fnosvpn/api/v1/auth/me", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("前缀下的 API 应命中鉴权（401），实际 %d，body=%s", rec.Code, rec.Body.String())
	}

	// 健康探针也必须在前缀下可达（用于区分"网关没通"与"页面没渲染"）。
	rec = doJSON(t, h, "GET", "/app/fnosvpn/healthz", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("前缀下 /healthz 应 200 JSON，实际 %d %s", rec.Code, rec.Body.String())
	}
}

func TestDoctorRequiresAuth(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	rec := doJSON(t, h, "GET", "/api/v1/system/doctor", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", rec.Code)
	}
}

// 有会话时 doctor 必须返回真实检查集，且 dry-run 下 simulated=true。
func TestDoctorReturnsReportForSession(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	cookie, _ := loginOK(t, h, "pw-123456")

	rec := doJSON(t, h, "GET", "/api/v1/system/doctor", nil, map[string]string{"Cookie": cookie.String()})
	if rec.Code != http.StatusOK {
		t.Fatalf("doctor: %d %s", rec.Code, rec.Body)
	}
	var rep struct {
		Checks []struct {
			ID     string `json:"id"`
			Title  string `json:"title"`
			Status string `json:"status"`
			Detail string `json:"detail"`
		} `json:"checks"`
		Overall     string `json:"overall"`
		GeneratedAt string `json:"generated_at"`
		Simulated   bool   `json:"simulated"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("bad doctor body: %s", rec.Body)
	}
	if len(rep.Checks) < 8 {
		t.Fatalf("want all checks, got %d", len(rep.Checks))
	}
	for _, c := range rep.Checks {
		if c.ID == "" || c.Title == "" || c.Status == "" {
			t.Fatalf("incomplete check: %+v", c)
		}
	}
	switch rep.Overall {
	case "ok", "warn", "fail":
	default:
		t.Fatalf("unexpected overall %q", rep.Overall)
	}
	if !rep.Simulated {
		t.Fatal("dry-run deps must produce simulated=true")
	}
	if rep.GeneratedAt == "" {
		t.Fatal("generated_at missing")
	}
}

// newCaptureServer 返回一个把日志写进 buffer 的 server（用于断言 panic 日志包含堆栈）。
// 必须在调用 Handler() 之前替换 logr：recoverPanic 在 Handler() 里捕获日志方法值。
func newCaptureServer(t *testing.T, password string) (*Server, *store.Store, *bytes.Buffer) {
	t.Helper()
	srv, st := newTestServer(t, password)
	buf := &bytes.Buffer{}
	srv.logr = slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return srv, st, buf
}

func requestWith(t *testing.T, method, path, remoteAddr string, hdr map[string]string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = remoteAddr
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return req
}

// C2①：默认不信任 X-Forwarded-For —— 直连客户端改 header 不能换身份。
func TestClientIPIgnoresXFFByDefault(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	req := requestWith(t, "POST", "/api/v1/auth/login", "10.1.2.3:5555", map[string]string{
		"X-Forwarded-For": "9.9.9.9",
	})
	if got := srv.clientIP(req); got != "10.1.2.3" {
		t.Fatalf("with TrustProxy=false want remote addr, got %q", got)
	}
	// RemoteAddr 没有端口时原样返回。
	req = requestWith(t, "POST", "/", "10.1.2.3", nil)
	if got := srv.clientIP(req); got != "10.1.2.3" {
		t.Fatalf("bare remote addr: got %q", got)
	}
}

// C2②③：开启 TrustProxy 才解析 XFF（只取最左一跳），非法值回退 RemoteAddr。
func TestClientIPParsesXFFOnlyWhenTrusted(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	srv.d.TrustProxy = true

	cases := []struct{ name, xff, want string }{
		{"single hop", "9.9.9.9", "9.9.9.9"},
		{"leftmost only", "9.9.9.9, 10.1.1.1, 10.2.2.2", "9.9.9.9"},
		{"spaces", "  9.9.9.9  ", "9.9.9.9"},
		{"empty header", "", "10.1.2.3"},
		{"blank header", "   ", "10.1.2.3"},
		{"not an ip", "not-an-ip", "10.1.2.3"},
		{"host:port", "1.2.3.4:8080", "10.1.2.3"},
		{"garbage parens", "(((", "10.1.2.3"},
		{"leading comma", ",9.9.9.9", "10.1.2.3"},
		{"ipv6", "2001:db8::1", "2001:db8::1"},
	}
	for _, tc := range cases {
		req := requestWith(t, "POST", "/api/v1/auth/login", "10.1.2.3:5555", nil)
		if tc.xff != "" {
			req.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := srv.clientIP(req); got != tc.want {
			t.Fatalf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// C2 端到端：伪造 XFF 不能绕过"5 次失败锁定"（TrustProxy=false）。
// 顺带断言 AUTH_LOCKED 的 hint 用的是实际锁定窗口（M2）。
func TestLockoutNotBypassedByForgedXFF(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()

	for i := 0; i < 5; i++ {
		rec := doJSON(t, h, "POST", "/api/v1/auth/login", map[string]string{"password": "bad"},
			map[string]string{"X-Forwarded-For": "203.0.113." + strconv.Itoa(i+1)})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: want 401, got %d %s", i, rec.Code, rec.Body)
		}
	}
	rec := doJSON(t, h, "POST", "/api/v1/auth/login", map[string]string{"password": "pw-123456"},
		map[string]string{"X-Forwarded-For": "203.0.113.200"})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("forged XFF must not bypass lockout: got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "AUTH_LOCKED" {
		t.Fatalf("want AUTH_LOCKED, got %q", code)
	}
	var body struct {
		Error struct {
			Hint string `json:"hint"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("bad body: %s", rec.Body)
	}
	if !strings.Contains(body.Error.Hint, "分钟") || !strings.Contains(body.Error.Hint, "解锁") {
		t.Fatalf("hint 必须由实际 lockFor 渲染，got %q", body.Error.Hint)
	}
}

// C2 端到端：TrustProxy=true 时锁定键就是 XFF 里的客户端地址（另一个 XFF 不受影响）。
func TestTrustProxyUsesXFFAsLockKey(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	srv.d.TrustProxy = true
	h := srv.Handler()
	attempt := func(xff, pw string) *httptest.ResponseRecorder {
		return doJSON(t, h, "POST", "/api/v1/auth/login", map[string]string{"password": pw},
			map[string]string{"X-Forwarded-For": xff})
	}
	for i := 0; i < 5; i++ {
		if rec := attempt("1.1.1.1", "bad"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: want 401, got %d %s", i, rec.Code, rec.Body)
		}
	}
	if rec := attempt("1.1.1.1", "pw-123456"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("want locked for 1.1.1.1, got %d %s", rec.Code, rec.Body)
	}
	if rec := attempt("2.2.2.2", "bad"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("other client must not be locked, got %d %s", rec.Code, rec.Body)
	}
}

func TestLockHintRendersActualDuration(t *testing.T) {
	if got := lockHint(15 * time.Minute); got != "15 分钟后自动解锁" {
		t.Fatalf("got %q", got)
	}
	if got := lockHint(20 * time.Millisecond); got != "20ms 后自动解锁" {
		t.Fatalf("got %q", got)
	}
}

// I1：限流表必须有上界，且过期键要被清掉。
func TestRateLimiterIsBoundedAndDropsExpired(t *testing.T) {
	rl := newRateLimiter(20, time.Minute)
	for i := 0; i < 5000; i++ {
		rl.allow("10.0." + strconv.Itoa(i/256%256) + "." + strconv.Itoa(i%256))
	}
	rl.mu.Lock()
	n := len(rl.hits)
	rl.mu.Unlock()
	if n > rateLimiterMaxKeys {
		t.Fatalf("rate limiter unbounded: %d keys", n)
	}

	short := newRateLimiter(2, 5*time.Millisecond)
	short.allow("a")
	time.Sleep(10 * time.Millisecond)
	short.allow("b") // 任一次访问都应顺带清掉过期键
	short.mu.Lock()
	_, exists := short.hits["a"]
	short.mu.Unlock()
	if exists {
		t.Fatal("expired rate-limit key must be dropped")
	}
}

// I2①：panic 在未写响应头时 → 500 信封、响应体干净，日志含堆栈。
func TestRecoverPanicLogsStackAndKeepsBodyClean(t *testing.T) {
	srv, _, logBuf := newCaptureServer(t, "pw-123456")
	const marker = "PANIC_BEFORE_WRITE_77"
	srv.mux.HandleFunc("GET /api/v1/_panic", func(w http.ResponseWriter, r *http.Request) { panic(marker) })
	h := srv.Handler()

	rec := doJSON(t, h, "GET", "/api/v1/_panic", nil, nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("want 500, got %d", rec.Code)
	}
	if code := errCode(t, rec); code != "INTERNAL" {
		t.Fatalf("want INTERNAL, got %q", code)
	}
	assertNoLeak(t, rec.Body.String(), marker)
	logs := logBuf.String()
	if !strings.Contains(logs, marker) {
		t.Fatalf("panic value must be logged, logs=%q", logs)
	}
	if !strings.Contains(logs, "goroutine") || !strings.Contains(logs, "debug.Stack") && !strings.Contains(logs, ".go:") {
		t.Fatalf("stack must be logged, logs=%q", logs)
	}
}

// I2②：panic 在已写响应头之后 → 状态码与正文保持原样（HTTP 协议所限），
// 不得把 JSON 信封拼进残 body；日志同样要含堆栈。
func TestRecoverAfterHeaderWrittenKeepsBodyIntact(t *testing.T) {
	srv, _, logBuf := newCaptureServer(t, "pw-123456")
	const marker = "PANIC_AFTER_WRITE_88"
	srv.mux.HandleFunc("GET /api/v1/_panic_after", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial-body"))
		panic(marker)
	})
	h := srv.Handler()

	rec := doJSON(t, h, "GET", "/api/v1/_panic_after", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status must stay 200 once written, got %d", rec.Code)
	}
	if got := rec.Body.String(); got != "partial-body" {
		t.Fatalf("body must stay untouched, got %q", got)
	}
	assertNoLeak(t, rec.Body.String(), marker)
	logs := logBuf.String()
	if !strings.Contains(logs, marker) {
		t.Fatalf("panic value must be logged, logs=%q", logs)
	}
	if !strings.Contains(logs, ".go:") {
		t.Fatalf("stack must be logged, logs=%q", logs)
	}
}

func assertNoLeak(t *testing.T, body, marker string) {
	t.Helper()
	if strings.Contains(body, marker) {
		t.Fatalf("body leaks panic value: %q", body)
	}
	low := strings.ToLower(body)
	for _, bad := range []string{"goroutine", "stack", ".go:"} {
		if strings.Contains(low, bad) {
			t.Fatalf("body leaks stack trace (%q): %q", bad, body)
		}
	}
}

// M1：Cookie 属性回归断言。
func TestLoginCookieAttributes(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	rec := doJSON(t, h, "POST", "/api/v1/auth/login", map[string]string{"password": "pw-123456"}, nil)
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("missing session cookie")
	}
	if !cookie.HttpOnly {
		t.Error("cookie must be HttpOnly")
	}
	if cookie.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie must be SameSite=Strict, got %v", cookie.SameSite)
	}
	if cookie.Path != "/" {
		t.Errorf("cookie Path must be /, got %q", cookie.Path)
	}
	if cookie.Value == "" {
		t.Error("cookie value must carry the session token")
	}
	if cookie.Secure {
		t.Error("cookie must not claim Secure on plain HTTP management plane (would never be sent)")
	}
}

// 回环来源（fnOS 统一网关的形态）采信 XFF：否则所有用户共享同一个失败计数，
// 别人输错 5 次会把管理员一起锁掉，审计里也看不出是谁。
func TestClientIPTrustsXFFFromLoopback(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456") // TrustProxy=false
	for _, remote := range []string{"127.0.0.1:5555", "[::1]:5555"} {
		req := requestWith(t, "POST", "/api/v1/auth/login", remote, map[string]string{
			"X-Forwarded-For": "9.9.9.9",
		})
		if got := srv.clientIP(req); got != "9.9.9.9" {
			t.Fatalf("%s：回环来源应采信 XFF，得到 %q", remote, got)
		}
	}
	// 非回环仍然不采信（直连场景 XFF 是客户端可控的头）。
	req := requestWith(t, "POST", "/api/v1/auth/login", "192.168.1.50:5555", map[string]string{
		"X-Forwarded-For": "9.9.9.9",
	})
	if got := srv.clientIP(req); got != "192.168.1.50" {
		t.Fatalf("非回环不得采信 XFF，得到 %q", got)
	}
}

// 过期 Cookie 不能顶掉有效的 Bearer 令牌。
//
// 真机现象：登录成功（返回 200 + 新令牌），下一次请求却 401 AUTH_REQUIRED。
// 原因是浏览器里还留着一个 12 小时 TTL 的旧 Cookie，旧实现"读到 Cookie 就用"，
// 不合法即拒绝，根本没看那个刚拿到的 Bearer 令牌。
func TestStaleCookieDoesNotShadowValidBearer(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()

	rec := doJSON(t, h, "POST", "/api/v1/auth/login", map[string]string{"password": "pw-123456"}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Token == "" {
		t.Fatalf("登录必须回传令牌: %s", rec.Body.String())
	}

	// 旧 Cookie（无效）+ 新 Bearer → 必须 200。
	me := doJSON(t, h, "GET", "/api/v1/auth/me", nil, map[string]string{
		"Cookie":        "fnv_session=stale-token-from-old-build",
		"Authorization": "Bearer " + body.Token,
	})
	if me.Code != http.StatusOK {
		t.Fatalf("旧 Cookie 不得顶掉有效 Bearer，实际 %d %s", me.Code, me.Body.String())
	}

	// 两个都无效 → 仍然 401（不能因为"有多候选"就放行）。
	bad := doJSON(t, h, "GET", "/api/v1/auth/me", nil, map[string]string{
		"Cookie":        "fnv_session=nope",
		"Authorization": "Bearer nope-too",
	})
	if bad.Code != http.StatusUnauthorized {
		t.Fatalf("全无效必须 401，实际 %d", bad.Code)
	}

	// 只有有效 Cookie（老客户端）仍然要能工作。
	var ck string
	for _, c := range rec.Result().Cookies() {
		if c.Name == "fnv_session" {
			ck = c.Value
		}
	}
	if ck == "" {
		t.Fatal("登录必须同时下发 Cookie（同源直连场景）")
	}
	onlyCookie := doJSON(t, h, "GET", "/api/v1/auth/me", nil, map[string]string{"Cookie": "fnv_session=" + ck})
	if onlyCookie.Code != http.StatusOK {
		t.Fatalf("仅 Cookie 也应通过，实际 %d %s", onlyCookie.Code, onlyCookie.Body.String())
	}
}
