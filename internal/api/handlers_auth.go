package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/auth"
)

type loginReq struct {
	Password string `json:"password"`
}

type loginResp struct {
	CSRF     string `json:"csrf"`
	ReadOnly bool   `json:"readonly"`
	Version  string `json:"version"`
	DryRun   bool   `json:"dry_run"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.rl.allow(ip) {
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
		switch {
		case errors.Is(err, auth.ErrLocked):
			WriteErr(w, http.StatusTooManyRequests, "AUTH_LOCKED", "尝试次数过多，已临时锁定", "15 分钟后自动解锁")
		default:
			WriteErr(w, http.StatusUnauthorized, "AUTH_BAD_CREDENTIALS", "口令不正确", "")
		}
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: sess.Token, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Expires: sess.Expires,
	})
	WriteJSON(w, http.StatusOK, loginResp{CSRF: sess.CSRF, ReadOnly: sess.ReadOnly, Version: s.d.Version, DryRun: s.d.DryRun})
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
