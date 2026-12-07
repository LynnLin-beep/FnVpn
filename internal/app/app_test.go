package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/fnosvpn/fnosvpn/internal/auth"
	"github.com/fnosvpn/fnosvpn/internal/config"
	"github.com/fnosvpn/fnosvpn/internal/store"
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

// ②b 没给 DevAdminPassword 时生成随机口令：库里有哈希、stderr 打印且明确"一次"，
// 而且打印出来的那串明文确实能登录（否则用户拿到的是一句谎话）。
func TestBootstrapGeneratesPasswordOnce(t *testing.T) {
	cfg := testConfig(t) // DevAdminPassword 空
	var stderr bytes.Buffer
	a, err := build(context.Background(), cfg, quietLogger(), &stderr)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	defer func() { _ = a.Close() }()

	hash, err := a.Store.GetSetting(context.Background(), settingAdminPasswordHash)
	if err != nil || hash == "" {
		t.Fatalf("generated hash must be stored: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("stored value must be an argon2id hash, got %q", hash)
	}
	out := stderr.String()
	if !strings.Contains(out, "只显示一次") {
		t.Fatalf("stderr must say the password is shown once: %q", out)
	}
	pw := extractPrintedPassword(t, out)
	if len(pw) != randomPasswordLen {
		t.Fatalf("generated password must be %d chars, got %d", randomPasswordLen, len(pw))
	}
	if code := loginPassword(t, a.Handler, pw); code != http.StatusOK {
		t.Fatalf("printed password must be the one that was stored, got %d", code)
	}
}

// ③ 口令明文绝不进日志：logger 里不能出现口令（stderr 是唯一出口）。
func TestGeneratedPasswordNeverReachesLogger(t *testing.T) {
	cfg := testConfig(t)
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	var stderr bytes.Buffer
	a, err := build(context.Background(), cfg, logger, &stderr)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	defer func() { _ = a.Close() }()
	pw := extractPrintedPassword(t, stderr.String())
	if pw == "" {
		t.Fatal("expected a generated password on stderr")
	}
	if strings.Contains(logBuf.String(), pw) {
		t.Fatal("generated password leaked into the logger")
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

// 修复轮 1：I4 —— 并发首启只能有一个赢家。
//
// 两个进程同时首启时，若"先查后写"，双方都会生成并打印各自的口令，而库里只留一份：
// 用户记下的那串很可能登不进去（库里只有哈希，无从找回）。这里用
// PutSettingIfAbsent 的 INSERT ... ON CONFLICT DO NOTHING 仲裁，只有抢赢的一方打印。
func TestBootstrapRaceHasSingleWinner(t *testing.T) {
	cfg := testConfig(t) // DevAdminPassword 为空 ⇒ 走"生成随机口令"这条分支
	dbPath := filepath.Join(cfg.DataDir, "state.db")

	// 先把 schema 建好：并发 Migrate 会争 schema_migrations 的写入，那不是本测试的目标。
	seed, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("seed open: %v", err)
	}
	if err := seed.Migrate(context.Background()); err != nil {
		t.Fatalf("seed migrate: %v", err)
	}
	_ = seed.Close()

	type result struct {
		app    *App
		stderr string
		err    error
	}
	const racers = 2
	results := make(chan result, racers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var buf bytes.Buffer
			<-start // 尽量让两个 Build 同时进入引导
			a, err := build(context.Background(), cfg, quietLogger(), &buf)
			results <- result{app: a, stderr: buf.String(), err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	all := make([]result, 0, racers)
	for r := range results {
		all = append(all, r)
	}
	var winners []result
	for _, r := range all {
		if r.err != nil {
			t.Fatalf("build: %v", r.err)
		}
		if r.app != nil {
			defer func(a *App) { _ = a.Close() }(r.app)
		}
		if strings.Contains(r.stderr, "只显示一次") {
			winners = append(winners, r)
		}
	}
	if len(winners) != 1 {
		t.Fatalf("exactly one process may print a generated password, got %d", len(winners))
	}

	// 库里只有一条 hash，且打印出来的口令**确实**是它。
	pw := extractPrintedPassword(t, winners[0].stderr)
	if pw == "" {
		t.Fatal("winner must print the password")
	}
	hash, err := winners[0].app.Store.GetSetting(context.Background(), settingAdminPasswordHash)
	if err != nil || hash == "" {
		t.Fatalf("hash must be stored: %v", err)
	}
	ok, err := auth.VerifyPassword(hash, pw)
	if err != nil || !ok {
		t.Fatalf("printed password must match the stored hash: ok=%v err=%v", ok, err)
	}
	if code := loginPassword(t, winners[0].app.Handler, pw); code != http.StatusOK {
		t.Fatalf("printed password must log in, got %d", code)
	}
	// 输家的 stderr 里不能有任何口令提示（它那份既没进库，也不该被用户看到）。
	for _, r := range all {
		if strings.Contains(r.stderr, "管理员口令") && !strings.Contains(r.stderr, "只显示一次") {
			t.Fatalf("loser must stay silent, got %q", r.stderr)
		}
		if len(r.stderr) > 0 && !strings.Contains(r.stderr, "只显示一次") {
			t.Fatalf("loser wrote unexpected bootstrap output: %q", r.stderr)
		}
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
