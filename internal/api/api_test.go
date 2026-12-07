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
	"strings"
	"testing"

	"github.com/fnosvpn/fnosvpn/internal/auth"
	"github.com/fnosvpn/fnosvpn/internal/exec"
	"github.com/fnosvpn/fnosvpn/internal/store"
)

func newTestServer(t *testing.T, password string) (*Server, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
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
	// 日志丢弃：测试输出里不出现任何请求行（口令/会话材料一律不进日志）。
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := NewServer(Deps{Store: st, Auth: auth.NewManager(st, enc), Exec: exec.NewDryRun(t.TempDir()), Logger: logger, DryRun: true})
	return srv, st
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
	rec = doJSON(t, h, "POST", "/api/v1/auth/logout", nil,
		map[string]string{"Cookie": cookie, auth.CSRFHeader: sess.CSRF})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("readonly POST must fail, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "READONLY_SESSION" {
		t.Fatalf("want READONLY_SESSION, got %q", code)
	}
}

// 占位页必须真的能通过 embed 提供出去（否则 T6 的路由只是编译通过、运行 404）。
func TestStaticPlaceholderServed(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	rec := doJSON(t, srv.Handler(), "GET", "/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200 for placeholder, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "UI 未构建（运行 make web）") {
		t.Fatalf("placeholder text missing: %s", rec.Body)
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
