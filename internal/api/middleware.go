package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/auth"
	"github.com/fnosvpn/fnosvpn/internal/store"
)

const sessionCookie = "fnv_session"

type ctxKey string

const (
	ctxSession ctxKey = "session"
	ctxTraceID ctxKey = "trace"
)

func traceID(w http.ResponseWriter) string {
	if v, ok := w.Header()["X-Trace-Id"]; ok && len(v) > 0 {
		return v[0]
	}
	return ""
}

func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		id := hex.EncodeToString(b)
		w.Header().Set("X-Trace-Id", id)
		next.ServeHTTP(w, r)
	})
}

func recoverPanic(logf func(string, ...any)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					logf("panic: %v", rec)
					WriteErr(w, http.StatusInternalServerError, "INTERNAL", "服务器内部错误", "")
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// statusRecorder 只为访问日志记状态码，其余行为全部委托给底层 ResponseWriter。
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// Flush 转发到底层 writer。必须显式转发：包一层会让 http.Flusher 类型断言失败，
// 而后续的 SSE 状态推送（`w.(http.Flusher)`）依赖它——包装器不能悄悄阉掉底层能力。
func (r *statusRecorder) Flush() {
	if fl, ok := r.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

// logRequests 是访问日志：方法/路径/状态/耗时/追踪号。
// 只记录路由与状态，绝不记录请求体或 Cookie —— 口令与会话材料不得进日志。
func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		start := time.Now()
		next.ServeHTTP(rec, r)
		s.logr.Info("http",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"dur_ms", time.Since(start).Milliseconds(),
			"trace_id", traceID(rec),
		)
	})
}

type rateLimiter struct {
	mu    sync.Mutex
	hits  map[string][]time.Time
	limit int
	win   time.Duration
}

func newRateLimiter(limit int, win time.Duration) *rateLimiter {
	return &rateLimiter{hits: map[string][]time.Time{}, limit: limit, win: win}
}

func (rl *rateLimiter) allow(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	cut := now.Add(-rl.win)
	kept := rl.hits[key][:0]
	for _, t := range rl.hits[key] {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= rl.limit {
		rl.hits[key] = kept
		return false
	}
	rl.hits[key] = append(kept, now)
	return true
}

func clientIP(r *http.Request) string {
	if h := r.Header.Get("X-Forwarded-For"); h != "" {
		return strings.TrimSpace(strings.Split(h, ",")[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// requireSession 解析会话；缺失/过期返回 401。
func (s *Server) requireSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			WriteErr(w, http.StatusUnauthorized, "AUTH_REQUIRED", "请先登录", "")
			return
		}
		sess, err := s.d.Auth.Lookup(r.Context(), c.Value)
		if err != nil {
			WriteErr(w, http.StatusUnauthorized, "AUTH_REQUIRED", "会话已失效，请重新登录", "")
			return
		}
		ctx := context.WithValue(r.Context(), ctxSession, sess)
		next(w, r.WithContext(ctx))
	}
}

func sessionFrom(r *http.Request) *store.Session {
	s, _ := r.Context().Value(ctxSession).(*store.Session)
	return s
}

// requireCSRF 对所有非 GET/HEAD 生效（登录接口不套本中间件）。
func (s *Server) requireCSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next(w, r)
			return
		}
		sess := sessionFrom(r)
		if !auth.CheckCSRF(sess, r.Header.Get(auth.CSRFHeader)) {
			WriteErr(w, http.StatusForbidden, "CSRF_INVALID", "CSRF 校验失败，请刷新页面重试", "")
			return
		}
		next(w, r)
	}
}

func (s *Server) requireWritable(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next(w, r)
			return
		}
		if sess := sessionFrom(r); sess != nil && sess.ReadOnly {
			WriteErr(w, http.StatusForbidden, "READONLY_SESSION", "当前为只读会话", "")
			return
		}
		next(w, r)
	}
}
