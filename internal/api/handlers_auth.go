package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/auth"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// lockHint 用实际锁定窗口渲染提示：文案写死"15 分钟"会在调窗口（或测试注入短窗口）后误导用户。
func lockHint(d time.Duration) string {
	if d >= time.Minute && d%time.Minute == 0 {
		return fmt.Sprintf("%d 分钟后自动解锁", int(d/time.Minute))
	}
	return fmt.Sprintf("%s 后自动解锁", d)
}

type loginReq struct {
	Password string `json:"password"`
}

type loginResp struct {
	// Token 与 Cookie 里的是同一份会话令牌，供前端存进 sessionStorage 并以
	// Authorization: Bearer 发送 —— 绕开 iframe/第三方 Cookie 导致"登录后立刻 401"。
	// 它只出现在**登录成功的响应体**里，不在任何其它接口回显。
	Token    string `json:"token"`
	CSRF     string `json:"csrf"`
	ReadOnly bool   `json:"readonly"`
	Version  string `json:"version"`
	DryRun   bool   `json:"dry_run"`
}

// auditLogin 写一条登录审计（kind=audit、severity=audit）。
//
// 只记 IP 与**原因**（bad_credentials / locked / internal），绝不记口令：
// events.detail 是长期留存且可被读取的表面，口令一旦进去就被永久保存。
func (s *Server) auditLogin(ctx context.Context, ip string, ok bool, reason string) {
	ev := store.Event{Kind: "audit", Severity: "audit", Message: "login failed", Actor: ip,
		Detail: "ip=" + ip + " reason=" + reason}
	if ok {
		ev.Message = "login ok"
		ev.Detail = "ip=" + ip + " reason=ok"
	}
	if err := s.d.Store.AppendEvent(ctx, ev); err != nil {
		// 审计失败不拖垮登录，但也绝不静默：否则"没有 audit 记录"会被误读成"没发生过"。
		s.logr.Warn("audit: append login event failed", "message", ev.Message, "error", err.Error())
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if !s.rl.allow(ip) {
		// 限流拒绝不是"认证结论"（它可能是任何一个请求），因此不进审计表：
		// 被洪水打的时候每个请求写一条事件，等于用审计表放大攻击。
		// 真正该审计的是口令错误与锁定 —— 见下面两条路径。
		WriteErr(w, http.StatusTooManyRequests, "RATE_LIMITED", "请求过于频繁，请稍后再试", "")
		return
	}
	var req loginReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return
	}
	sess, err := s.d.Auth.Login(r.Context(), req.Password, r.UserAgent(), ip)
	if err != nil {
		reason := "bad_credentials"
		switch {
		case errors.Is(err, auth.ErrLocked):
			reason = "locked"
			WriteErr(w, http.StatusTooManyRequests, "AUTH_LOCKED", "尝试次数过多，已临时锁定", lockHint(s.d.Auth.LockFor()))
		case errors.Is(err, auth.ErrBadCredentials):
			WriteErr(w, http.StatusUnauthorized, "AUTH_BAD_CREDENTIALS", "口令不正确", "")
		default:
			// 其它错误（如会话落库失败）也是"没登进来"，但原因不能伪装成口令错误。
			reason = "internal"
			WriteErr(w, http.StatusUnauthorized, "AUTH_BAD_CREDENTIALS", "口令不正确", "")
		}
		s.auditLogin(r.Context(), ip, false, reason)
		return
	}
	// 成功也记：审计要能回答"谁在哪台机器上登进来过"，只有失败记录是不完整的。
	s.auditLogin(r.Context(), ip, true, "")
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: sess.Token, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Expires: sess.Expires,
	})
	WriteJSON(w, http.StatusOK, loginResp{Token: sess.Token, CSRF: sess.CSRF, ReadOnly: sess.ReadOnly, Version: s.d.Version, DryRun: s.d.DryRun})
}

// authState 是登录页/引导页的入口状态。
//
// 只暴露"是否需要设置口令"这一个布尔值与版本信息：不泄露是否有人正在登录、
// 失败计数、口令长度之类可用于侦察的细节。
type authState struct {
	NeedsSetup bool `json:"needs_setup"`
	// DefaultPassword 表示仍在使用默认口令（111）：界面必须常驻警示。
	DefaultPassword bool   `json:"default_password"`
	MinLen          int    `json:"min_password_len"`
	Version         string `json:"version"`
	DryRun          bool   `json:"dry_run"`
}

func (s *Server) handleAuthState(w http.ResponseWriter, r *http.Request) {
	WriteJSON(w, http.StatusOK, authState{
		NeedsSetup:      s.d.Auth.NeedsSetup(r.Context()),
		DefaultPassword: s.d.Auth.IsUsingDefaultPassword(r.Context()),
		MinLen:          auth.MinPasswordLen,
		Version:         s.d.Version,
		DryRun:          s.d.DryRun,
	})
}

type setupReq struct {
	Password string `json:"password"`
	Confirm  string `json:"confirm"`
}

// handleSetup 完成"首次进入时设置管理员口令"。
//
// 安全边界（三条都不能少）：
//  1. **只在尚未设置时可用**：库里有哈希一律 409 —— 否则这个公开接口就成了
//     "任何人都能改管理员口令"的后门。
//  2. 限流：与登录共用同一个按 IP 的限流器，避免被用来做口令探测/资源消耗。
//  3. 长度下限由 auth.MinPasswordLen 统一裁定（前后端同源提示）。
//
// 设置成功后直接建立会话并下发 Cookie：用户刚亲手输入了口令，再让他登录一次
// 只会制造"我是不是设错了"的疑虑。
func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if !s.rl.allow(ip) {
		WriteErr(w, http.StatusTooManyRequests, "RATE_LIMITED", "请求过于频繁，请稍后再试", "")
		return
	}
	if !s.d.Auth.NeedsSetup(r.Context()) {
		WriteErr(w, http.StatusConflict, "ALREADY_SETUP", "管理员口令已设置，请直接登录", "")
		return
	}
	var req setupReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return
	}
	if req.Confirm != "" && req.Confirm != req.Password {
		WriteErr(w, http.StatusBadRequest, "PASSWORD_MISMATCH", "两次输入的口令不一致", "")
		return
	}
	if err := s.d.Auth.SetPassword(r.Context(), req.Password); err != nil {
		if errors.Is(err, auth.ErrPasswordTooShort) {
			WriteErr(w, http.StatusBadRequest, "PASSWORD_TOO_SHORT",
				fmt.Sprintf("口令至少 %d 位", auth.MinPasswordLen), "")
			return
		}
		s.logr.Warn("setup: set password failed", "error", err.Error())
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "设置口令失败", "")
		return
	}
	sess, err := s.d.Auth.Login(r.Context(), req.Password, r.UserAgent(), ip)
	if err != nil {
		// 口令已经落库，登录却失败只可能是内部错误；此时不要假装成功。
		s.logr.Warn("setup: login after set failed", "error", err.Error())
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "口令已设置，请重新登录", "")
		return
	}
	s.auditLogin(r.Context(), ip, true, "setup")
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: sess.Token, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Expires: sess.Expires,
	})
	s.logr.Info("setup: admin password configured", "ip", ip)
	WriteJSON(w, http.StatusOK, loginResp{Token: sess.Token, CSRF: sess.CSRF, ReadOnly: sess.ReadOnly, Version: s.d.Version, DryRun: s.d.DryRun})
}

type changePasswordReq struct {
	Current string `json:"current"`
	New     string `json:"new"`
}

// handleChangePassword 修改管理员口令。
//
// 安全边界：
//   - 必须带会话 + CSRF（写操作，且改的是登录凭据本身）；
//   - 必须先验证**当前口令**：仅有会话是不够的 —— 会话可能被遗留在共享设备上；
//   - 新口令长度走 auth.MinPasswordLen；改成功后清除"默认口令"标记，
//     界面上的警示条随之消失。
func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if !s.rl.allow(ip) {
		WriteErr(w, http.StatusTooManyRequests, "RATE_LIMITED", "请求过于频繁，请稍后再试", "")
		return
	}
	var req changePasswordReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return
	}
	// 只校验当前口令，**不建会话**：改口令前用它既能防"在线撞库"（同样计入失败与锁定），
	// 又不会在 sessions 表里留下一条永远不会被使用的记录。
	if err := s.d.Auth.VerifyPassword(r.Context(), req.Current, ip); err != nil {
		s.auditLogin(r.Context(), ip, false, "change_password_bad_current")
		WriteErr(w, http.StatusUnauthorized, "AUTH_BAD_CREDENTIALS", "当前口令不正确", "")
		return
	}
	if err := s.d.Auth.SetPassword(r.Context(), req.New); err != nil {
		if errors.Is(err, auth.ErrPasswordTooShort) {
			WriteErr(w, http.StatusBadRequest, "PASSWORD_TOO_SHORT",
				fmt.Sprintf("口令至少 %d 位", auth.MinPasswordLen), "")
			return
		}
		s.logr.Warn("change password: set failed", "error", err.Error())
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "修改口令失败", "")
		return
	}
	s.logr.Info("password changed", "ip", ip)
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "default_password": false})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if sess != nil {
		_ = s.d.Auth.Logout(r.Context(), sess.Token)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	WriteJSON(w, http.StatusOK, map[string]any{
		"readonly": sess.ReadOnly,
		"csrf":     sess.CSRF,
		"expires":  sess.Expires.UTC().Format(time.RFC3339),
		"version":  s.d.Version,
		"dry_run":  s.d.DryRun,
	})
}
