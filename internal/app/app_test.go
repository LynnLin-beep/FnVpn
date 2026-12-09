package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/auth"
	"github.com/LynnLin-beep/FnVpn/internal/config"
	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// testConfig 返回一份指向临时目录、可安全反复装配的配置（dry-run，不碰真实系统）。
func testConfig(t *testing.T) config.Config {
	t.Helper()
	dir := t.TempDir()
	return config.Config{
		Listen:        "127.0.0.1:8099",
		DataDir:       dir,
		ExecMode:      "dry-run",
		ExecRoot:      filepath.Join(dir, "dryroot"),
		LogLevel:      "error",
		MasterKeyPath: filepath.Join(dir, "master.key"),
	}
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// doJSON 是装配层用的小工具（登录/取 me 只需要这一个形状）。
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

// loginPassword 尝试用给定口令登录，返回状态码（不校验响应体）。
func loginPassword(t *testing.T, h http.Handler, pw string) int {
	t.Helper()
	return doJSON(t, h, "POST", "/api/v1/auth/login", map[string]string{"password": pw}, nil).Code
}

// ① Build 之后 Handler 必须能真正处理请求（而不是一个空壳）。
func TestBuildHandlerServesAuthMe(t *testing.T) {
	cfg := testConfig(t)
	cfg.DevAdminPassword = "pw-123456"
	var stderr bytes.Buffer
	a, err := build(context.Background(), cfg, quietLogger(), &stderr)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	defer func() { _ = a.Close() }()
	if a.Handler == nil {
		t.Fatal("handler must be wired")
	}

	// 未登录 → 401（证明路由 + 会话中间件都接上了）。
	rec := doJSON(t, a.Handler, "GET", "/api/v1/auth/me", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("me without session must 401, got %d %s", rec.Code, rec.Body)
	}

	// 给了 DevAdminPassword → 不打印口令，且这个口令真的能登录。
	if strings.Contains(stderr.String(), "pw-123456") {
		t.Fatalf("dev password must never be printed: %s", stderr.String())
	}
	if code := loginPassword(t, a.Handler, "pw-123456"); code != http.StatusOK {
		t.Fatalf("dev password must be usable, got %d", code)
	}

	// doctor 走真实依赖（没有会话取不到，用登录后的 Cookie 再取一次）。
	rec = doJSON(t, a.Handler, "POST", "/api/v1/auth/login", map[string]string{"password": "pw-123456"}, nil)
	var cookie string
	for _, c := range rec.Result().Cookies() {
		if c.Name == "fnv_session" {
			cookie = c.String()
		}
	}
	if cookie == "" {
		t.Fatal("login must set the session cookie")
	}
	rec = doJSON(t, a.Handler, "GET", "/api/v1/system/doctor", nil, map[string]string{"Cookie": cookie})
	if rec.Code != http.StatusOK {
		t.Fatalf("doctor: %d %s", rec.Code, rec.Body)
	}
}

// ②a 已有哈希时绝不覆盖、也绝不打印口令。
func TestBootstrapKeepsExistingPassword(t *testing.T) {
	cfg := testConfig(t)
	cfg.DevAdminPassword = "pw-123456"
	first, err := build(context.Background(), cfg, quietLogger(), io.Discard)
	if err != nil {
		t.Fatalf("first build: %v", err)
	}
	before, err := first.Store.GetSetting(context.Background(), settingAdminPasswordHash)
	if err != nil {
		t.Fatalf("hash must be stored: %v", err)
	}
	_ = first.Close()

	// 第二次启动改给另一个口令：库里已有哈希 ⇒ 既不覆盖也不打印。
	cfg.DevAdminPassword = "pw-other-9999"
	var stderr bytes.Buffer
	second, err := build(context.Background(), cfg, quietLogger(), &stderr)
	if err != nil {
		t.Fatalf("second build: %v", err)
	}
	defer func() { _ = second.Close() }()

	after, err := second.Store.GetSetting(context.Background(), settingAdminPasswordHash)
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatal("existing password hash must not be overwritten")
	}
	if strings.Contains(stderr.String(), "只显示一次") || strings.Contains(stderr.String(), "pw-other-9999") {
		t.Fatalf("bootstrap must print nothing when a hash already exists: %q", stderr.String())
	}
	if code := loginPassword(t, second.Handler, "pw-123456"); code != http.StatusOK {
		t.Fatalf("original password must keep working, got %d", code)
	}
	if code := loginPassword(t, second.Handler, "pw-other-9999"); code != http.StatusUnauthorized {
		t.Fatalf("new dev password must NOT take effect, got %d", code)
	}
}

// ②b 没给 DevAdminPassword 时启用**默认口令 111**（开箱即用），并打上"仍为默认"标记。
//
// 产品决定：家用 NAS 首次打开就要能登进去，所以默认口令固定 111；
// 安全兜底是界面常驻警示 + 登录失败锁定。这里验证：
// 库里是 argon2id 哈希、111 能登录、state 报告 default_password=true、
// 改口令后旧口令失效且标记被清除。
func TestBootstrapUsesDefaultPassword111(t *testing.T) {
	cfg := testConfig(t) // DevAdminPassword 空
	var stderr bytes.Buffer
	a, err := build(context.Background(), cfg, quietLogger(), &stderr)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	defer func() { _ = a.Close() }()

	hash, err := a.Store.GetSetting(context.Background(), settingAdminPasswordHash)
	if err != nil || !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("默认口令必须以 argon2id 哈希落库: %v %q", err, hash)
	}
	if !strings.Contains(stderr.String(), "默认管理员口令") {
		t.Fatalf("stderr 必须说明启用了默认口令: %q", stderr.String())
	}
	if code := loginPassword(t, a.Handler, "111"); code != http.StatusOK {
		t.Fatalf("默认口令 111 必须能登录，实际 %d", code)
	}

	rec := doJSON(t, a.Handler, "GET", "/api/v1/auth/state", nil, nil)
	body := rec.Body.String()
	if !strings.Contains(body, `"default_password":true`) || strings.Contains(body, `"needs_setup":true`) {
		t.Fatalf("state 应报告 default_password=true 且 needs_setup=false: %s", body)
	}

	// 改口令：必须带会话 + CSRF，且要先验证当前口令。
	login := doJSON(t, a.Handler, "POST", "/api/v1/auth/login", map[string]string{"password": "111"}, nil)
	if login.Code != http.StatusOK {
		t.Fatalf("login: %d %s", login.Code, login.Body.String())
	}
	var lr struct {
		CSRF string `json:"csrf"`
	}
	if err := json.Unmarshal(login.Body.Bytes(), &lr); err != nil {
		t.Fatalf("login body: %v", err)
	}
	var ck string
	for _, c := range login.Result().Cookies() {
		if c.Name == "fnv_session" {
			ck = c.Value
		}
	}
	hdr := map[string]string{"Cookie": "fnv_session=" + ck, "X-CSRF-Token": lr.CSRF}

	// 当前口令错 → 401，且新口令不生效。
	rec = doJSON(t, a.Handler, "POST", "/api/v1/auth/password",
		map[string]string{"current": "wrong", "new": "newpass-9"}, hdr)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("当前口令错误必须 401，实际 %d", rec.Code)
	}
	// 新口令过短 → 400。
	rec = doJSON(t, a.Handler, "POST", "/api/v1/auth/password",
		map[string]string{"current": "111", "new": "x"}, hdr)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("过短新口令必须 400，实际 %d", rec.Code)
	}
	// 正常修改。
	rec = doJSON(t, a.Handler, "POST", "/api/v1/auth/password",
		map[string]string{"current": "111", "new": "newpass-9"}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("改口令失败: %d %s", rec.Code, rec.Body.String())
	}
	if code := loginPassword(t, a.Handler, "111"); code != http.StatusUnauthorized {
		t.Fatalf("旧口令必须失效，实际 %d", code)
	}
	if code := loginPassword(t, a.Handler, "newpass-9"); code != http.StatusOK {
		t.Fatalf("新口令必须可用，实际 %d", code)
	}
	rec = doJSON(t, a.Handler, "GET", "/api/v1/auth/state", nil, nil)
	if strings.Contains(rec.Body.String(), `"default_password":true`) {
		t.Fatalf("改口令后不应再报告默认口令: %s", rec.Body.String())
	}
}

// ③ 用户设置的口令也不得进日志（logger 会被采集，stderr 才是当场可见的那一屏）。
func TestSetupPasswordNeverReachesLogger(t *testing.T) {
	cfg := testConfig(t)
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	a, err := build(context.Background(), cfg, logger, io.Discard)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	defer func() { _ = a.Close() }()

	const pw = "logger-must-not-see-1"
	login := doJSON(t, a.Handler, "POST", "/api/v1/auth/login",
		map[string]string{"password": auth.DefaultAdminPassword}, nil)
	if login.Code != http.StatusOK {
		t.Fatalf("login: %d %s", login.Code, login.Body.String())
	}
	var lr struct {
		CSRF string `json:"csrf"`
	}
	if err := json.Unmarshal(login.Body.Bytes(), &lr); err != nil {
		t.Fatalf("login body: %v", err)
	}
	var ck string
	for _, c := range login.Result().Cookies() {
		if c.Name == "fnv_session" {
			ck = c.Value
		}
	}
	rec := doJSON(t, a.Handler, "POST", "/api/v1/auth/password",
		map[string]string{"current": auth.DefaultAdminPassword, "new": pw},
		map[string]string{"Cookie": "fnv_session=" + ck, "X-CSRF-Token": lr.CSRF})
	if rec.Code != http.StatusOK {
		t.Fatalf("change password: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(logBuf.String(), pw) {
		t.Fatal("管理员口令泄露进了 logger")
	}
	// 不要用 "111" 这种短串去搜日志：trace id / 耗时里出现 "111" 纯属巧合，
	// 断言会变成随机失败。默认口令是否被打印由 stderr 那条测试负责，
	// 这里只钉"用户设置的口令绝不出现在 logger 里"。
	if strings.Contains(logBuf.String(), "默认管理员口令") {
		t.Fatal("引导提示不应写进 logger（它属于 stderr 那一屏）")
	}
}

// 装配必须真的把 Storage/Sealer/Applier/Executor 串起来：
// 一次"建实例 → 取计划 → 应用"就能证明整条链路可用（而不是只编译通过）。
func TestBuildWiresWholeDependencyGraph(t *testing.T) {
	cfg := testConfig(t)
	cfg.DevAdminPassword = "pw-123456"
	a, err := build(context.Background(), cfg, quietLogger(), io.Discard)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	defer func() { _ = a.Close() }()

	// 主密钥真的落盘且恰好 32 字节（否则重启后所有 spec_enc 都解不开）。
	fi, err := os.Stat(cfg.MasterKeyPath)
	if err != nil {
		t.Fatalf("master key must exist: %v", err)
	}
	if fi.Size() != 32 {
		t.Fatalf("master key must be 32 bytes, got %d", fi.Size())
	}
	if _, err := os.Stat(filepath.Join(cfg.DataDir, "state.db")); err != nil {
		t.Fatalf("state.db must exist: %v", err)
	}

	rec := doJSON(t, a.Handler, "POST", "/api/v1/auth/login", map[string]string{"password": "pw-123456"}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	var login struct {
		CSRF string `json:"csrf"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &login)
	cookie := ""
	for _, c := range rec.Result().Cookies() {
		if c.Name == "fnv_session" {
			cookie = c.String()
		}
	}
	hdr := map[string]string{"Cookie": cookie, "X-CSRF-Token": login.CSRF}

	rec = doJSON(t, a.Handler, "POST", "/api/v1/profiles", map[string]any{
		"name": "home", "protocol": "wireguard", "role": "server",
		"spec": map[string]any{"listen_port": 51820, "address": "10.181.0.1/24", "mtu": 1420},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create profile: %d %s", rec.Code, rec.Body)
	}
	var created struct {
		ID   string `json:"id"`
		Plan struct {
			Hash string `json:"hash"`
		} `json:"plan"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if created.ID == "" || created.Plan.Hash == "" {
		t.Fatalf("create must return id + plan hash: %s", rec.Body)
	}

	rec = doJSON(t, a.Handler, "POST", "/api/v1/profiles/"+created.ID+"/apply",
		map[string]string{"plan_hash": created.Plan.Hash}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("apply (dry-run): %d %s", rec.Code, rec.Body)
	}
}

// Build 的失败必须是可读的错误，而不是半装配后 panic。
func TestBuildRejectsBadConfig(t *testing.T) {
	cfg := testConfig(t)
	cfg.ExecMode = "nonsense"
	if _, err := build(context.Background(), cfg, quietLogger(), io.Discard); err == nil {
		t.Fatal("unknown exec mode must fail")
	}

	cfg = testConfig(t)
	cfg.ExecMode = "dry-run"
	cfg.ExecRoot = ""
	if _, err := build(context.Background(), cfg, quietLogger(), io.Discard); err == nil {
		t.Fatal("dry-run without exec root must fail")
	}

	cfg = testConfig(t)
	cfg.DataDir = ""
	if _, err := build(context.Background(), cfg, quietLogger(), io.Discard); err == nil {
		t.Fatal("empty data dir must fail")
	}
}

func TestDoctorEnvDerivedFromConfig(t *testing.T) {
	cases := []struct{ listen, wantPort string }{
		{"127.0.0.1:8099", "8099"},
		{"0.0.0.0:9123", "9123"},
		{":8099", "8099"},
		{"[::1]:7000", "7000"},
		{"", ""},
		{"127.0.0.1", ""},
	}
	for _, tc := range cases {
		env := DoctorEnv(config.Config{Listen: tc.listen, DataDir: "/data/x"})
		if env.ManagePort != tc.wantPort {
			t.Fatalf("listen=%q: want port %q, got %q", tc.listen, tc.wantPort, env.ManagePort)
		}
		if env.DataDir != "/data/x" {
			t.Fatalf("data dir must be carried through, got %q", env.DataDir)
		}
	}
}

// extractPrintedPassword 从引导输出里取出打印的那一行口令。
func extractPrintedPassword(t *testing.T, out string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		idx := strings.Index(line, "：")
		if idx < 0 || !strings.Contains(line, "已生成管理员口令") {
			continue
		}
		return strings.TrimSpace(line[idx+len("："):])
	}
	return ""
}

// TrustProxy 必须真的接到 API 层：开启后 X-Forwarded-For 才成为限流/锁定的键。
//
// 判据是"换了 XFF 就换了身份"：同一个伪造 XFF 连续失败 5 次会被锁；
// 换一个 XFF 用正确口令能登录。若 cfg.TrustProxy 没传下去，两次都会以
// RemoteAddr 为键 —— 第二个请求就会收到 429。
func TestBuildWiresTrustProxyToAPI(t *testing.T) {
	cfg := testConfig(t)
	cfg.DevAdminPassword = "pw-123456"
	cfg.TrustProxy = true
	a, err := build(context.Background(), cfg, quietLogger(), io.Discard)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	defer func() { _ = a.Close() }()

	attempt := func(xff, pw string) int {
		return doJSON(t, a.Handler, "POST", "/api/v1/auth/login",
			map[string]string{"password": pw}, map[string]string{"X-Forwarded-For": xff}).Code
	}
	for i := 0; i < 5; i++ {
		if code := attempt("9.9.9.9", "bad"); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: want 401, got %d", i, code)
		}
	}
	if code := attempt("9.9.9.9", "pw-123456"); code != http.StatusTooManyRequests {
		t.Fatalf("lock key must be the XFF address, got %d", code)
	}
	if code := attempt("8.8.8.8", "pw-123456"); code != http.StatusOK {
		t.Fatalf("another XFF must not be locked (TrustProxy not wired?), got %d", code)
	}
}

// 并发首启（空 DevAdminPassword）都必须成功，且库里最终只有一份默认口令。
func TestConcurrentBuildsShareDefaultPassword(t *testing.T) {
	cfg := testConfig(t)
	dbPath := filepath.Join(cfg.DataDir, "state.db")

	seed, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("seed open: %v", err)
	}
	if err := seed.Migrate(context.Background()); err != nil {
		t.Fatalf("seed migrate: %v", err)
	}
	_ = seed.Close()

	const racers = 2
	type result struct {
		app    *App
		stderr string
		err    error
	}
	results := make(chan result, racers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var buf bytes.Buffer
			<-start
			a, err := build(context.Background(), cfg, quietLogger(), &buf)
			results <- result{app: a, stderr: buf.String(), err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	var first *App
	for r := range results {
		if r.err != nil {
			t.Fatalf("build: %v", r.err)
		}
		if r.app != nil {
			defer func(a *App) { _ = a.Close() }(r.app)
			if first == nil {
				first = r.app
			}
		}
	}
	if first == nil {
		t.Fatal("至少应有一个实例")
	}
	h1, err := first.Store.GetSetting(context.Background(), settingAdminPasswordHash)
	if err != nil || h1 == "" {
		t.Fatalf("默认口令哈希必须落库: %v", err)
	}
	// 无论谁先写，最终生效的口令都必须是 111。
	if code := loginPassword(t, first.Handler, auth.DefaultAdminPassword); code != http.StatusOK {
		t.Fatalf("默认口令必须可登录，实际 %d", code)
	}
}

// DryRun 下必须能装配出 API，且**不启动**健康循环。
//
// 为什么这是硬约束：循环会每秒做一次探测 + 决策（DryRun 下全部是"未观测"），
// 除了把事件表刷满、让测试挂在那里不死之外没有任何产出；更糟的是它会掩盖
// "apply 没被调用"这类缺陷 —— 用户看到状态在变，以为是自己操作的结果。
func TestBuildDryRunDoesNotStartHealthLoop(t *testing.T) {
	cfg := testConfig(t)
	cfg.DevAdminPassword = "pw-123456"
	a, err := build(context.Background(), cfg, quietLogger(), io.Discard)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	defer func() { _ = a.Close() }()
	if a.Handler == nil {
		t.Fatal("handler must be built")
	}
	if a.Engine == nil {
		t.Fatal("routing engine must be wired even in dry-run (api 的 apply 要能手动触发)")
	}
	if a.Engine.LoopStarted() {
		t.Fatal("health loop must not run in dry-run")
	}
	// 装配必须把路由端点接上（nil 引擎会回 503，那是"没装好"，不是"功能不存在"）。
	rec := doJSON(t, a.Handler, "GET", "/api/v1/routing/state", nil, nil)
	if rec.Code == http.StatusServiceUnavailable {
		t.Fatalf("routing endpoints must be wired: %d %s", rec.Code, rec.Body)
	}
}

// 端到端：建实例 → 建策略 → 取 plan_hash → apply。
//
// DryRun 下 apply **必须** fail-closed（STATE_UNOBSERVED）：本机没有真观测
// （nft/ip 都在影子根里返回空输出），而 netctl 拒绝在未知基线上叠加变更。
// 这条用例同时证明：装配把 policies/路由端点接上了、plan_hash 走得通、
// 且"装不出来"没有被粉饰成成功 —— DryRun 里最危险的事就是让 apply 假装成功。
func TestRoutingApplyFailsClosedInDryRun(t *testing.T) {
	cfg := testConfig(t)
	cfg.DevAdminPassword = "pw-123456"
	a, err := build(context.Background(), cfg, quietLogger(), io.Discard)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	defer func() { _ = a.Close() }()

	rec := doJSON(t, a.Handler, "POST", "/api/v1/auth/login", map[string]string{"password": "pw-123456"}, nil)
	var login struct {
		CSRF string `json:"csrf"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &login)
	cookie := ""
	for _, c := range rec.Result().Cookies() {
		if c.Name == "fnv_session" {
			cookie = c.String()
		}
	}
	hdr := map[string]string{"Cookie": cookie, "X-CSRF-Token": login.CSRF}

	rec = doJSON(t, a.Handler, "POST", "/api/v1/profiles", map[string]any{
		"name": "home", "protocol": "wireguard", "role": "server",
		"spec": map[string]any{"listen_port": 51820, "address": "10.181.0.1/24", "mtu": 1420},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create profile: %d %s", rec.Code, rec.Body)
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	rec = doJSON(t, a.Handler, "POST", "/api/v1/policies", map[string]any{
		"name": "bypass", "match": map[string]any{"fallback": true},
		"egress": []map[string]any{{"priority": 1, "profile_id": created.ID}},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create policy: %d %s", rec.Code, rec.Body)
	}
	var pol struct {
		PlanHash string `json:"plan_hash"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pol)
	if pol.PlanHash == "" {
		t.Fatalf("policy create must return plan_hash: %s", rec.Body)
	}

	rec = doJSON(t, a.Handler, "POST", "/api/v1/routing/apply",
		map[string]string{"plan_hash": pol.PlanHash}, hdr)
	if rec.Code != http.StatusConflict {
		t.Fatalf("dry-run apply must fail closed, got %d %s", rec.Code, rec.Body)
	}
	var env struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	if env.Error.Code != "STATE_UNOBSERVED" {
		t.Fatalf("want STATE_UNOBSERVED, got %q (%s)", env.Error.Code, rec.Body)
	}
	// 失败不能留下"已装载"的假象：观测面必须如实说没有装载过。
	rec = doJSON(t, a.Handler, "GET", "/api/v1/routing/state", nil, map[string]string{"Cookie": cookie})
	if rec.Code != http.StatusOK {
		t.Fatalf("state: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), `"generation":1`) {
		t.Fatalf("failed apply must not advance generation: %s", rec.Body)
	}
}

// loginHeaders 登录并返回可直接喂给 doJSON 的请求头（Cookie + CSRF）。
func loginHeaders(t *testing.T, h http.Handler, pw string) map[string]string {
	t.Helper()
	rec := doJSON(t, h, "POST", "/api/v1/auth/login", map[string]string{"password": pw}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	var login struct {
		CSRF string `json:"csrf"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &login)
	cookie := ""
	for _, c := range rec.Result().Cookies() {
		if c.Name == "fnv_session" {
			cookie = c.String()
		}
	}
	if cookie == "" || login.CSRF == "" {
		t.Fatalf("login must yield session + csrf: %s", rec.Body)
	}
	return map[string]string{"Cookie": cookie, "X-CSRF-Token": login.CSRF}
}

// TestBuildFeedsGuardPortAndSitePeers 钉住装配层的两条"必须同源"（审查 F4）。
//
// 为什么必须在这里测：`internal/api` 的跨层夹具是**镜像**装配 —— `internal/app` import
// `internal/api`，反向 import 会成环，所以夹具只能照抄一遍 `newRoutingEngine`。
// "照抄的那一份是否与真实装配一致"在本包里才能证：
//
//	① `/routing/state` 的 `guard.port` 必须等于**配置的监听端口**，且监听地址必须在
//	   守卫前缀里。否则守卫豁免的端口/地址与实际管理面不是同一个 —— 编译期放行、
//	   运行期不豁免 = 把用户锁在门外（本项目的最高危失败模式）。
//	② 站点对端的 `allowed_cidrs` 必须真的进到变更计划的 ops 里（`route replace … table main`）。
//	   否则"站点到站点"只在库里存在，主表路由永远不会铺 —— 现象是"远端 LAN 永远不通"。
func TestBuildFeedsGuardPortAndSitePeers(t *testing.T) {
	cfg := testConfig(t)
	cfg.Listen = "192.168.10.10:8099"
	cfg.DevAdminPassword = "pw-123456"
	a, err := build(context.Background(), cfg, quietLogger(), io.Discard)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	defer func() { _ = a.Close() }()
	hdr := loginHeaders(t, a.Handler, "pw-123456")

	t.Run("guard-port-follows-listen", func(t *testing.T) {
		rec := doJSON(t, a.Handler, "GET", "/api/v1/routing/state", nil,
			map[string]string{"Cookie": hdr["Cookie"]})
		if rec.Code != http.StatusOK {
			t.Fatalf("state: %d %s", rec.Code, rec.Body)
		}
		var st struct {
			Guard struct {
				Port     uint16   `json:"port"`
				Prefixes []string `json:"prefixes"`
			} `json:"guard"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
			t.Fatalf("bad state body: %s", rec.Body)
		}
		if want := guardPortOf(cfg.Listen); st.Guard.Port != want {
			t.Fatalf("state guard port = %d, want %d（= 配置的监听端口）", st.Guard.Port, want)
		}
		// 监听地址本身必须在守卫前缀里（managementPrefixes 的职责）。
		want := "192.168.10.10/32"
		found := false
		for _, p := range st.Guard.Prefixes {
			if p == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("listen address must be inside the guard prefixes, got %v (want %s)", st.Guard.Prefixes, want)
		}
	})

	t.Run("site-peers-reach-plan", func(t *testing.T) {
		rec := doJSON(t, a.Handler, "POST", "/api/v1/profiles", map[string]any{
			"name": "s2s", "protocol": "wireguard", "role": "server",
			"spec": map[string]any{"listen_port": 51820, "address": "10.181.0.1/24", "mtu": 1420},
		}, hdr)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create profile: %d %s", rec.Code, rec.Body)
		}
		var prof struct {
			ID      string `json:"id"`
			Iface   string `json:"iface"`
			TableID int    `json:"table_id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &prof); err != nil || prof.ID == "" {
			t.Fatalf("bad create body: %s", rec.Body)
		}
		rec = doJSON(t, a.Handler, "POST", "/api/v1/profiles/"+prof.ID+"/peers", map[string]any{
			"name": "site-bj", "kind": "site", "endpoint": "vpn.example.com:51820",
			"allowed_cidrs": []string{"192.168.50.0/24"},
		}, hdr)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create site peer: %d %s", rec.Code, rec.Body)
		}

		rec = doJSON(t, a.Handler, "POST", "/api/v1/profiles/"+prof.ID+"/plan", nil, hdr)
		if rec.Code != http.StatusOK {
			t.Fatalf("plan: %d %s", rec.Code, rec.Body)
		}
		var plan struct {
			Commands [][]string `json:"commands"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &plan); err != nil {
			t.Fatalf("bad plan body: %s", rec.Body)
		}
		var joined []string
		for _, argv := range plan.Commands {
			joined = append(joined, strings.Join(argv, " "))
		}
		// 判据用"三个成分都在同一条命令里"，而不是整串相等：接口名/表名由装配决定，
		// 断言它们等于自己算出来的值反而会把"装配对了但格式变了"误判成失败。
		ok := false
		for _, c := range joined {
			if strings.Contains(c, "route replace 192.168.50.0/24") &&
				strings.Contains(c, "dev "+prof.Iface) && strings.Contains(c, "table main") {
				ok = true
			}
		}
		if !ok {
			t.Fatalf("site CIDR must reach the profile plan as a main-table route (iface=%s):\n%s",
				prof.Iface, strings.Join(joined, "\n"))
		}
	})
}

// ①F1 tunnelUpProbe 必须 fail-closed：没观测到/命令失败/输出里没有该接口 = down。
//
// 这条函数是"接口是否在"的唯一判据，写错的两个方向代价极不对称：
// 乐观（把没观测当在）→ 停用实例也铺默认路由 → apply 必失败并整表回滚；
// 保守（把在当不在）→ 这一轮少铺几条路由，下一轮还能恢复。
func TestTunnelUpProbeFailsClosed(t *testing.T) {
	argv := []string{"/usr/sbin/ip", "-br", "link", "show", "fnv-wg1"}
	p := domain.Profile{ID: "prof_aaaaaaaa", Iface: "fnv-wg1", TableID: 1, Enabled: true}

	t.Run("unobserved-is-down", func(t *testing.T) {
		dry := exec.NewDryRun(t.TempDir())
		if tunnelUpProbe(dry)(p) {
			t.Fatal("空输出（未观测）必须判 down")
		}
	})

	t.Run("non-zero-exit-is-down", func(t *testing.T) {
		dry := exec.NewDryRun(t.TempDir())
		dry.SetRunOutput(argv, exec.Result{ExitCode: 1, Stderr: "Device \"fnv-wg1\" does not exist."})
		if tunnelUpProbe(dry)(p) {
			t.Fatal("ip link show 非零退出必须判 down")
		}
	})

	t.Run("other-iface-in-output-is-down", func(t *testing.T) {
		dry := exec.NewDryRun(t.TempDir())
		// 整字段比较：查 fnv-wg1 不能被 fnv-wg10 的输出现"命中"。
		dry.SetRunOutput(argv, exec.Result{Stdout: "fnv-wg10 UP  aa:bb:cc:dd:ee:ff <BROADCAST,MULTICAST,UP>\n"})
		if tunnelUpProbe(dry)(p) {
			t.Fatal("输出里只有 fnv-wg10 时必须判 down（不能按子串匹配）")
		}
	})

	t.Run("present-is-up", func(t *testing.T) {
		dry := exec.NewDryRun(t.TempDir())
		dry.SetRunOutput(argv, exec.Result{Stdout: "fnv-wg1 UP aa:bb:cc:dd:ee:ff <POINTOPOINT,UP>\n"})
		up := tunnelUpProbe(dry)
		if !up(p) {
			t.Fatal("接口在输出里（第一列精确匹配）必须判 up")
		}
		// 断言的 argv 是**绝对路径 + 数组**（不经 shell，且在 exec 白名单内）。
		var saw bool
		for _, r := range dry.Records() {
			if r.Kind == "run" && strings.Join(r.Argv, " ") == strings.Join(argv, " ") {
				saw = true
			}
		}
		if !saw {
			t.Fatalf("必须用 %v 探测接口存在性，实际记录：%+v", argv, dry.Records())
		}
	})

	t.Run("run-error-is-down", func(t *testing.T) {
		// 命令根本没跑起来（二进制不存在/超时）：绝不能乐观当成在。
		if tunnelUpProbe(errExecutor{})(p) {
			t.Fatal("Exec.Run 返回 error 时必须判 down")
		}
	})

	t.Run("iface-from-idx", func(t *testing.T) {
		dry := exec.NewDryRun(t.TempDir())
		dry.SetRunOutput(argv, exec.Result{Stdout: "fnv-wg1 UP aa:bb:cc:dd:ee:ff <POINTOPOINT,UP>\n"})
		// 老数据可能没有 iface 列：按 idx 投影（接口名格式的唯一实现是 policy.IfaceFor）。
		noIface := domain.Profile{ID: "prof_aaaaaaaa", TableID: 1, Enabled: true}
		if !tunnelUpProbe(dry)(noIface) {
			t.Fatal("缺 iface 时应按 idx 投影出 fnv-wg1")
		}
		if tunnelUpProbe(dry)(domain.Profile{TableID: 999}) {
			t.Fatal("idx 越界必须判 down（不猜接口名）")
		}
	})
}

// errExecutor 模拟"命令根本跑不起来"（!= 非零退出）。
type errExecutor struct{}

func (errExecutor) Mode() exec.Mode { return exec.ModeDryRun }
func (errExecutor) WriteFile(context.Context, string, []byte, os.FileMode) (exec.Change, error) {
	return exec.Change{}, errors.New("boom")
}
func (errExecutor) RemovePath(context.Context, string, bool) (exec.Change, error) {
	return exec.Change{}, errors.New("boom")
}
func (errExecutor) Run(context.Context, exec.Command) (exec.Result, error) {
	return exec.Result{}, errors.New("cannot start")
}

// ②F1 端到端：draft/停用实例不作为路由输入；启用且接口在时才铺路由。
//
// 这是 F1 的**生产路径**：装配（build）→ ProjectTunnels → Compile → RuleOps。
// 断言的是"plan 里有没有那条命令"，而不是某个函数的返回值 —— 因为线上的事故
// 正是"plan 里有 route replace default dev fnv-wgN，而接口不存在"。
func TestRoutingPlanSkipsDisabledProfilesAndHonoursLinkProbe(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig(t)
	cfg.DevAdminPassword = "pw-123456"
	a, err := build(ctx, cfg, quietLogger(), io.Discard)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	defer func() { _ = a.Close() }()
	hdr := loginHeaders(t, a.Handler, "pw-123456")
	dry, ok := a.ex.(*exec.DryRun)
	if !ok {
		t.Fatalf("dry-run build must use exec.DryRun, got %T", a.ex)
	}

	rec := doJSON(t, a.Handler, "POST", "/api/v1/profiles", map[string]any{
		"name": "home", "protocol": "wireguard", "role": "server",
		"spec": map[string]any{"listen_port": 51820, "address": "10.181.0.1/24", "mtu": 1420},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create profile: %d %s", rec.Code, rec.Body)
	}
	var prof struct {
		ID    string `json:"id"`
		Iface string `json:"iface"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &prof); err != nil || prof.ID == "" || prof.Iface == "" {
		t.Fatalf("bad create body: %s", rec.Body)
	}
	argv := []string{"/usr/sbin/ip", "-br", "link", "show", prof.Iface}

	preview := func() (ops []string, ifaces []string) {
		t.Helper()
		rec := doJSON(t, a.Handler, "POST", "/api/v1/routing/preview", nil,
			map[string]string{"Cookie": hdr["Cookie"]})
		if rec.Code != http.StatusOK {
			t.Fatalf("routing preview: %d %s", rec.Code, rec.Body)
		}
		var pv struct {
			Ops     []string `json:"ops"`
			Tunnels []struct {
				ProfileID string `json:"profile_id"`
				Iface     string `json:"iface"`
			} `json:"tunnels"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &pv); err != nil {
			t.Fatalf("bad preview body: %s", rec.Body)
		}
		for _, tn := range pv.Tunnels {
			ifaces = append(ifaces, tn.Iface)
		}
		return pv.Ops, ifaces
	}
	hasRoute := func(ops []string, iface string) bool {
		for _, op := range ops {
			if strings.Contains(op, "route replace default dev "+iface) {
				return true
			}
		}
		return false
	}

	// ① 新建的实例 = draft 且 enabled=false：**不产出任何路由输入**（接口不存在）。
	//    这条断言直接钉住"未启用实例也铺路由 → live 下每次 apply 都回滚"的缺陷。
	ops, ifaces := preview()
	if hasRoute(ops, prof.Iface) {
		t.Fatalf("draft/停用实例不得铺默认路由（iface=%s）：\n%s", prof.Iface, strings.Join(ops, "\n"))
	}
	if len(ifaces) != 0 {
		t.Fatalf("draft/停用实例不得出现在编译产物的 tunnels 里：%v", ifaces)
	}

	// ② 启用，但 `ip link show` 非零退出（接口仍不在）→ 依然不铺路由（fail-closed）。
	if err := a.Store.SetProfileEnabled(ctx, prof.ID, true); err != nil {
		t.Fatalf("enable profile: %v", err)
	}
	dry.SetRunOutput(argv, exec.Result{ExitCode: 1, Stderr: `Device "` + prof.Iface + `" does not exist.`})
	ops, _ = preview()
	if hasRoute(ops, prof.Iface) {
		t.Fatalf("接口不在时不得铺路由（ip link show 非零退出）：\n%s", strings.Join(ops, "\n"))
	}

	// ③ 启用 + 接口存在 → 正常铺（默认路由 + fwmark 规则）。
	dry.SetRunOutput(argv, exec.Result{Stdout: prof.Iface + " UP aa:bb:cc:dd:ee:ff <POINTOPOINT,UP>\n"})
	ops, ifaces = preview()
	if !hasRoute(ops, prof.Iface) {
		t.Fatalf("启用且接口存在时必须铺默认路由（iface=%s）：\n%s", prof.Iface, strings.Join(ops, "\n"))
	}
	if len(ifaces) != 1 || ifaces[0] != prof.Iface {
		t.Fatalf("启用且接口存在时必须出现在 tunnels 里，got %v", ifaces)
	}
	hasMarkRule := false
	for _, op := range ops {
		if strings.Contains(op, "rule add fwmark") && strings.Contains(op, "lookup") {
			hasMarkRule = true
		}
	}
	if !hasMarkRule {
		t.Fatalf("铺默认路由的同时必须装 fwmark 规则（否则打标后查不到表）：\n%s", strings.Join(ops, "\n"))
	}
}
