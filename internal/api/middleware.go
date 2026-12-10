package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/auth"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

const sessionCookie = "fnv_session"

type ctxKey string

const ctxSession ctxKey = "session"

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

// responseRecorder 只做一件事：记住"响应头是否已经发出"。
//
// 为什么要这个接缝：一旦 handler 写了 200 + 部分正文再 panic，HTTP 状态码已经无法更改，
// 强行再写 500 信封只会把 JSON 拼进残 body，变成更难排查的乱码。此时只能记日志。
type responseRecorder struct {
	http.ResponseWriter
	wroteHeader bool
}

func (r *responseRecorder) WriteHeader(code int) {
	if !r.wroteHeader {
		r.wroteHeader = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *responseRecorder) Write(b []byte) (int, error) {
	r.wroteHeader = true
	return r.ResponseWriter.Write(b)
}

// Flush 转发到底层 writer：包装一层会让 http.Flusher 断言失败，而 SSE 依赖它。
func (r *responseRecorder) Flush() {
	if fl, ok := r.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

// recoverPanic 把 panic 转成 500 信封，但**堆栈只进日志、绝不进响应**。
// 如果响应头已经发出，就不再写任何东西（否则会污染残 body）。
func recoverPanic(logf func(string, ...any)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := &responseRecorder{ResponseWriter: w}
			defer func() {
				if v := recover(); v != nil {
					logf("panic: %v\n%s", v, debug.Stack())
					if !rec.wroteHeader {
						WriteErr(rec, http.StatusInternalServerError, "INTERNAL", "服务器内部错误", "")
					}
				}
			}()
			next.ServeHTTP(rec, r)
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

// Flush 同样要显式转发：这一层包装不能把底层的流式能力阉掉（SSE 依赖它）。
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

// rateLimiterMaxKeys 是限流表的容量上限：键是客户端 IP，不可信输入会让表无界增长。
const rateLimiterMaxKeys = 1024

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

	// 每次访问顺带清掉所有过期时间戳（连空条目一起删）。
	// 登录是低频路径，O(keys) 相对 argon2 可忽略；不做这一步表就只增不删。
	for k, ts := range rl.hits {
		kept := ts[:0]
		for _, t := range ts {
			if t.After(cut) {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(rl.hits, k)
			continue
		}
		rl.hits[k] = kept
	}

	if _, tracked := rl.hits[key]; !tracked && len(rl.hits) >= rateLimiterMaxKeys {
		rl.evictOldestLocked()
	}

	kept := rl.hits[key]
	if len(kept) >= rl.limit {
		rl.hits[key] = kept
		return false
	}
	rl.hits[key] = append(kept, now)
	return true
}

// evictOldestLocked 淘汰"最早一次命中"的键（容量兜底，精度损失可接受）。
func (rl *rateLimiter) evictOldestLocked() {
	oldestKey := ""
	var oldest time.Time
	for k, ts := range rl.hits {
		if len(ts) == 0 {
			delete(rl.hits, k)
			continue
		}
		if oldest.IsZero() || ts[0].Before(oldest) {
			oldestKey, oldest = k, ts[0]
		}
	}
	if oldestKey != "" {
		delete(rl.hits, oldestKey)
	}
}

// clientIP 解析客户端地址。
//
// 默认只认 TCP 对端地址（RemoteAddr）：X-Forwarded-For 是**客户端完全可控**的 header，
// 无条件采信等于让攻击者每次请求换一个"IP"，5 次失败锁定与 20 次/分钟限流全部失效。
// 只有显式配置了 TrustProxy（部署在自己信任的反向代理之后）才解析 XFF，
// 且只取最左一跳；任何不合法的值一律退回 RemoteAddr。
// clientIP 返回用于限流/锁定的客户端身份。
//
// 三条规则，顺序不能换：
//  1. 显式 TrustProxy（部署在自己的反代之后）→ 采信 X-Forwarded-For 第一段；
//  2. 请求来自**本机回环**（fnOS 统一网关就是这种形态）→ 也采信 XFF。
//     不这样就出大问题：网关转发过来时 RemoteAddr 恒为 127.0.0.1，
//     所有人共享一个失败计数 —— 一个陌生人在别的设备上输错 5 次，
//     管理员本人也会被锁 15 分钟，而且审计里根本看不出是谁。
//  3. 其余一律用 TCP 层地址（XFF 是客户端完全可控的头，直连时采信等于给攻击者换源）。
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	viaLoopback := host == "127.0.0.1" || host == "::1"
	if s.d.TrustProxy || viaLoopback {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			left := strings.TrimSpace(strings.Split(xff, ",")[0])
			if net.ParseIP(left) != nil {
				return left
			}
		}
	}
	return host
}

// requireSession 解析会话；缺失/过期返回 401。
// sessionToken 从请求里取会话令牌，支持两种通道：
//
//  1. Cookie（同源直连/反向代理场景，HttpOnly、SameSite=Lax）
//  2. Authorization: Bearer <token>（前端 sessionStorage）
//
// 为什么必须两者都有：fnOS 桌面用 iframe 打开控制台，而浏览器对第三方 Cookie、
// SameSite=Strict 的处理会让 Cookie"静默丢失"——登录成功、下一次请求就 401。
// Bearer 通道不吃任何 Cookie 策略，也不要求 HTTPS（http 部署同样可用）。
func sessionTokens(r *http.Request) []string {
	var out []string
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		out = append(out, c.Value)
	}
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		if tok := strings.TrimSpace(strings.TrimPrefix(h, "Bearer ")); tok != "" && (len(out) == 0 || out[0] != tok) {
			out = append(out, tok)
		}
	}
	return out
}

func (s *Server) requireSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		toks := sessionTokens(r)
		if len(toks) == 0 {
			WriteErr(w, http.StatusUnauthorized, "AUTH_REQUIRED", "请先登录", "")
			return
		}
		// **逐个候选令牌尝试**，任一有效即通过。
		//
		// 为什么不能"Cookie 优先、读到就用"：浏览器里可能同时存在一个**过期的旧 Cookie**
		// （12 小时 TTL、路径 /）和一个刚拿到的新 Bearer 令牌。旧实现读到 Cookie 就直接
		// Lookup，失败即 401 —— 于是"登录成功、下一次请求立刻 401"，而用户手里的令牌
		// 明明有效。这类故障在换了登录方式/升级过版本之后特别容易复现。
		var sess *store.Session
		for _, tok := range toks {
			got, err := s.d.Auth.Lookup(r.Context(), tok)
			if err == nil && got != nil {
				sess = got
				break
			}
		}
		if sess == nil {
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
