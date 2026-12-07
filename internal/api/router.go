package api

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/auth"
	"github.com/fnosvpn/fnosvpn/internal/exec"
	"github.com/fnosvpn/fnosvpn/internal/store"
	"github.com/fnosvpn/fnosvpn/internal/web"
)

// Deps 是 API 层的依赖集合。
//
// Applier（T15 的控制面）与 Sealer（T15 的封存访问）在后续任务追加；
// 本任务不引入尚不存在的包，避免为编译而造假接口。
type Deps struct {
	Store   *store.Store
	Auth    *auth.Manager
	Exec    exec.Executor
	Logger  *slog.Logger
	Version string
	DryRun  bool
	// TrustProxy 表示是否信任 X-Forwarded-For（仅在部署于可信反向代理之后时开启）。
	// 默认 false：直连场景下采信 XFF 等于让客户端随意伪造源 IP，绕过锁定与限流。
	TrustProxy bool
	// Now 是时间源（测试可注入固定时钟）。
	Now func() time.Time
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
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.requireSession(s.requireCSRF(s.requireWritable(s.handleLogout))))
	s.mux.HandleFunc("GET /api/v1/auth/me", s.requireSession(s.handleMe))
	// 系统
	s.mux.HandleFunc("GET /api/v1/system/doctor", s.requireSession(s.handleDoctor))
	// 静态资源
	s.mux.Handle("/", web.Handler())
}
