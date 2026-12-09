package api

import (
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/auth"
	"github.com/LynnLin-beep/FnVpn/internal/control"
	"github.com/LynnLin-beep/FnVpn/internal/doctor"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/secrets"
	"github.com/LynnLin-beep/FnVpn/internal/store"
	"github.com/LynnLin-beep/FnVpn/internal/web"
)

// Deps 是 API 层的依赖集合。
//
// Applier 是控制面（渲染→落盘→命令→快照/回滚），Sealer 是规格与 PSK 的解封入口。
// 两者都由 cmd 层在启动时一次性注入：API 层自己绝不构造它们（否则会绕过
// 「私钥只经 Sealer」与「副作用只经 Executor」这两条边界）。
type Deps struct {
	Store   *store.Store
	Auth    *auth.Manager
	Exec    exec.Executor
	Applier *control.Applier
	Sealer  *secrets.Sealer
	Logger  *slog.Logger
	Version string
	DryRun  bool
	// TrustProxy 表示是否信任 X-Forwarded-For（仅在部署于可信反向代理之后时开启）。
	// 默认 false：直连场景下采信 XFF 等于让客户端随意伪造源 IP，绕过锁定与限流。
	TrustProxy bool
	// Now 是时间源（测试可注入固定时钟）。
	Now func() time.Time
	// DoctorEnv 是 doctor 检查所需的环境参数（管理端口、数据目录等），
	// 由 app.Build 按配置派生。零值表示"未注入"，此时退回 doctor.DefaultEnv()。
	DoctorEnv doctor.Env
	// Routing 是策略路由的控制面（观测 / 预览 / 装载 / 回滚）。
	//
	// nil = **路由功能未装配**：此时 `/policies*`、`/routing/*`、
	// `/profiles/{id}/route-verify` 一律回 503 ROUTING_UNAVAILABLE（见 handlers_routing.go）。
	// 用 nil 而不是"空实现"：空实现会让"没装好"表现成"操作成功但没有效果"，
	// 那是本项目最不能接受的一种谎报。
	Routing RoutingControl
	// GuardAddrs / GuardPort 是管理面守卫的输入（策略保存时做编译期硬保护）。
	//
	// 必须在**落库前**判：一条命中管理端口的策略一旦进库，UI 会显示"已配置"，
	// 而它永远 apply 不上去（编译期 ErrMgmtConflict），用户会以为是"应用按钮坏了"。
	GuardAddrs []netip.Prefix
	GuardPort  uint16
}

type Server struct {
	d    Deps
	mux  *http.ServeMux
	rl   *rateLimiter
	logr *slog.Logger
}

func NewServer(d Deps) *Server {
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	s := &Server{d: d, mux: http.NewServeMux(), rl: newRateLimiter(20, time.Minute), logr: d.Logger}
	s.routes()
	return s
}

// Handler 组装中间件链，顺序固定：
// requestID → recover → 访问日志 →（路由内）会话 → CSRF → 只读拦截。
func (s *Server) Handler() http.Handler {
	var h http.Handler = mountAgnostic(s.mux)
	h = s.logRequests(h)
	h = recoverPanic(s.logr.Error)(h)
	h = requestID(h)
	return h
}

// mountAgnostic 让路由对"应用被网关挂在子路径下"保持透明。
//
// 场景：fnOS 统一网关把应用以 /app/<name>/... 反代到本服务（index.html 也会在该前缀下
// 被访问）。前端按相对基址发出的 /app/<name>/assets/x.js、/app/<name>/api/v1/... 若
// 不剥前缀，就会全部落到静态处理器 → 404 → 页面白屏（0.1.3 真机现象）。
//
// 规则：只认三种"已知前缀"（/、/api/、/assets/）。其余路径逐段剥离，最多 3 段；
// 剥完仍不认识就当作 SPA 路由回退到 /（本应用是单页、无客户端路由，回退安全）。
func mountAgnostic(next http.Handler) http.Handler {
	known := func(p string) bool {
		return p == "/" || p == "/healthz" || strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/assets/")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if known(p) {
			next.ServeHTTP(w, r)
			return
		}
		trimmed := p
		for i := 0; i < 3; i++ {
			idx := strings.Index(trimmed[1:], "/")
			if idx < 0 {
				break
			}
			trimmed = trimmed[idx+1:]
			if known(trimmed) {
				r2 := r.Clone(r.Context())
				r2.URL.Path = trimmed
				next.ServeHTTP(w, r2)
				return
			}
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/"
		next.ServeHTTP(w, r2)
	})
}

func (s *Server) routes() {
	// 公开
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	// 首次引导：state 告诉前端"要登录还是先设口令"，setup 只允许在**尚未设置**时调用。
	// 两者都不需要会话（用户还没有口令可登录），因此必须自带限流与一次性约束。
	s.mux.HandleFunc("GET /api/v1/auth/state", s.handleAuthState)
	s.mux.HandleFunc("POST /api/v1/auth/setup", s.handleSetup)
	// 需会话；写方法再经 CSRF 与只读拦截（顺序：会话 → CSRF → 只读）
	// 登出刻意**不**经 requireWritable：它不写任何业务数据，只销毁自己的会话。
	// 若按写操作拦截，只读会话的用户就永远退不出去（只能手动清 Cookie）。
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.requireSession(s.requireCSRF(s.handleLogout)))
	s.mux.HandleFunc("GET /api/v1/auth/me", s.requireSession(s.handleMe))
	// 修改口令：需要会话 + CSRF（这是写操作，且能改变登录凭据本身）。
	s.mux.HandleFunc("POST /api/v1/auth/password", s.requireSession(s.requireCSRF(s.handleChangePassword)))
	// 系统
	s.mux.HandleFunc("GET /api/v1/system/doctor", s.requireSession(s.handleDoctor))
	// 实例（读操作只要会话；写操作再经 CSRF 与只读拦截）
	//
	// /plan 刻意**不套** CSRF/只读：它只做纯计算并把结果记进内存里的 pending，
	// 不写盘、不跑命令、不改库（真正的写是 /apply，它全程有 CSRF + 只读拦截）。
	s.mux.HandleFunc("GET /api/v1/profiles", s.requireSession(s.handleListProfiles))
	s.mux.HandleFunc("POST /api/v1/profiles/validate", s.requireSession(s.requireCSRF(s.requireWritable(s.handleValidateProfile))))
	s.mux.HandleFunc("POST /api/v1/profiles", s.requireSession(s.requireCSRF(s.requireWritable(s.handleCreateProfile))))
	s.mux.HandleFunc("GET /api/v1/profiles/{id}", s.requireSession(s.handleGetProfile))
	s.mux.HandleFunc("PATCH /api/v1/profiles/{id}", s.requireSession(s.requireCSRF(s.requireWritable(s.handleUpdateProfile))))
	// 删除：写操作（CSRF + 只读拦截）；先停接口再删库，见 handleDeleteProfile。
	s.mux.HandleFunc("DELETE /api/v1/profiles/{id}", s.requireSession(s.requireCSRF(s.requireWritable(s.handleDeleteProfile))))
	s.mux.HandleFunc("GET /api/v1/profiles/{id}/status", s.requireSession(s.handleProfileStatus))
	s.mux.HandleFunc("POST /api/v1/profiles/{id}/plan", s.requireSession(s.handlePlanProfile))
	s.mux.HandleFunc("POST /api/v1/profiles/{id}/apply", s.requireSession(s.requireCSRF(s.requireWritable(s.handleApplyProfile))))
	s.mux.HandleFunc("POST /api/v1/profiles/{id}/enable", s.requireSession(s.requireCSRF(s.requireWritable(s.handleEnableProfile))))
	s.mux.HandleFunc("POST /api/v1/profiles/{id}/disable", s.requireSession(s.requireCSRF(s.requireWritable(s.handleDisableProfile))))
	s.mux.HandleFunc("POST /api/v1/profiles/{id}/rollback", s.requireSession(s.requireCSRF(s.requireWritable(s.handleRollbackProfile))))
	// 对端
	s.mux.HandleFunc("GET /api/v1/profiles/{id}/peers", s.requireSession(s.handleListPeers))
	s.mux.HandleFunc("POST /api/v1/profiles/{id}/peers", s.requireSession(s.requireCSRF(s.requireWritable(s.handleCreatePeer))))
	s.mux.HandleFunc("DELETE /api/v1/profiles/{id}/peers/{pid}", s.requireSession(s.requireCSRF(s.requireWritable(s.handleDeletePeer))))
	s.mux.HandleFunc("GET /api/v1/profiles/{id}/peers/{pid}/bundle", s.requireSession(s.handlePeerBundle))
	// 单独导出 .ovpn（text/plain 附件）：OpenVPN 的证书是保存下来的，可反复导出。
	s.mux.HandleFunc("GET /api/v1/profiles/{id}/peers/{pid}/ovpn", s.requireSession(s.handlePeerBundle))
	// 策略路由（P2）。写方法一律 会话 → CSRF → 只读；预览/观测/自检只经会话。
	//
	// 这里**没有**"逐策略 apply"：规则集是全局单一产物（R3），所以变更分两步 ——
	// 写接口只改库并返回 plan_hash（pending），`POST /routing/apply {plan_hash}`
	// 一次性装载全量规则集。plan_hash 防 TOCTOU：用户看到的是 A，执行的必须是 A。
	s.mux.HandleFunc("GET /api/v1/policies", s.requireSession(s.handleListPolicies))
	s.mux.HandleFunc("POST /api/v1/policies", s.requireSession(s.requireCSRF(s.requireWritable(s.handleCreatePolicy))))
	// 预览刻意不套 CSRF/只读：与 /profiles/{id}/plan 同理，它只做纯计算
	// （不写盘、不跑命令、不改库），真正的写是随后的 apply。
	s.mux.HandleFunc("POST /api/v1/policies/preview", s.requireSession(s.handlePreviewNewPolicy))
	s.mux.HandleFunc("PATCH /api/v1/policies/{id}", s.requireSession(s.requireCSRF(s.requireWritable(s.handleUpdatePolicy))))
	s.mux.HandleFunc("DELETE /api/v1/policies/{id}", s.requireSession(s.requireCSRF(s.requireWritable(s.handleDeletePolicy))))
	s.mux.HandleFunc("POST /api/v1/policies/{id}/preview", s.requireSession(s.handlePreviewPolicy))
	// 观测面：只读接口只需会话（排障时只读账号最需要它）。观测 ≠ 通过，见 handlers_routing.go。
	s.mux.HandleFunc("GET /api/v1/routing/state", s.requireSession(s.handleRoutingState))
	// 全局预览：算"当前库状态下会装载什么"并给出可应用的 hash。
	// 与 /policies/{id}/preview 同理**不套** CSRF/只读：它不写盘、不跑命令、不改库；
	// 真正的写是随后的 /routing/apply。没有它，PLAN_STALE 之后无 form 的页面无法重新取哈希。
	s.mux.HandleFunc("POST /api/v1/routing/preview", s.requireSession(s.handleRoutingPreview))
	s.mux.HandleFunc("POST /api/v1/routing/apply", s.requireSession(s.requireCSRF(s.requireWritable(s.handleRoutingApply))))
	s.mux.HandleFunc("POST /api/v1/routing/rollback", s.requireSession(s.requireCSRF(s.requireWritable(s.handleRoutingRollback))))
	s.mux.HandleFunc("GET /api/v1/profiles/{id}/route-verify", s.requireSession(s.handleRouteVerify))
	// 事件
	s.mux.HandleFunc("GET /api/v1/events", s.requireSession(s.handleEvents))
	s.mux.HandleFunc("GET /api/v1/events/sse", s.requireSession(s.handleSSE))
	// 健康探针：不鉴权，供"网关是否通到本进程"这类排查使用（不含任何敏感信息）。
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	// 依赖安装：写操作（会话 + CSRF + 非只读），包名走白名单。
	s.mux.HandleFunc("POST /api/v1/system/deps/install",
		s.requireSession(s.requireCSRF(s.requireWritable(s.handleInstallDeps))))
	// 静态资源
	s.mux.Handle("/", web.Handler())
}
