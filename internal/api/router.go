package api

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/auth"
	"github.com/fnosvpn/fnosvpn/internal/control"
	"github.com/fnosvpn/fnosvpn/internal/doctor"
	"github.com/fnosvpn/fnosvpn/internal/exec"
	"github.com/fnosvpn/fnosvpn/internal/secrets"
	"github.com/fnosvpn/fnosvpn/internal/store"
	"github.com/fnosvpn/fnosvpn/internal/web"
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
	var h http.Handler = s.mux
	h = s.logRequests(h)
	h = recoverPanic(s.logr.Error)(h)
	h = requestID(h)
	return h
}

func (s *Server) routes() {
	// 公开
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	// 需会话；写方法再经 CSRF 与只读拦截（顺序：会话 → CSRF → 只读）
	// 登出刻意**不**经 requireWritable：它不写任何业务数据，只销毁自己的会话。
	// 若按写操作拦截，只读会话的用户就永远退不出去（只能手动清 Cookie）。
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.requireSession(s.requireCSRF(s.handleLogout)))
	s.mux.HandleFunc("GET /api/v1/auth/me", s.requireSession(s.handleMe))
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
	// 事件
	s.mux.HandleFunc("GET /api/v1/events", s.requireSession(s.handleEvents))
	s.mux.HandleFunc("GET /api/v1/events/sse", s.requireSession(s.handleSSE))
	// 静态资源
	s.mux.Handle("/", web.Handler())
}
