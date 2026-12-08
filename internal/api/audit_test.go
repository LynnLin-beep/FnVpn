package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// eventsOf 按 id 倒序取出事件表里的全部记录（审计断言用的唯一入口）。
func eventsOf(t *testing.T, st *store.Store) []store.Event {
	t.Helper()
	evs, err := st.ListEvents(context.Background(), 0, 500)
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	return evs
}

// auditKinds 把事件按 "kind/message" 归类计数，便于断言"三种都在且可区分"。
func auditCount(evs []store.Event, kind, message string) int {
	n := 0
	for _, e := range evs {
		if e.Kind == kind && e.Message == message {
			n++
		}
	}
	return n
}

// F2（spec §12 明列）：登录成功/失败都必须留审计，且失败明细里有 IP 与原因、绝无口令。
//
// 三种事实各自可判读：
//   - 成功 → kind=audit / message=login ok；
//   - 口令错 → kind=audit / message=login failed / detail 带 ip 与原因；
//   - 已锁定（含第 5 次失败后的锁定窗口）→ 同样记一条 failed，原因是 locked。
func TestLoginAttemptsAreAudited(t *testing.T) {
	srv, st := newTestServer(t, "pw-123456")
	h := srv.Handler()

	// ① 成功登录。
	if rec := doJSON(t, h, "POST", "/api/v1/auth/login", map[string]string{"password": "pw-123456"}, nil); rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}

	// ② 连续失败 5 次：第 5 次触发锁定（auth 层的 5 次阈值）。
	for i := 0; i < 5; i++ {
		rec := doJSON(t, h, "POST", "/api/v1/auth/login", map[string]string{"password": "wrong-" + strings.Repeat("x", i)}, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: want 401, got %d %s", i, rec.Code, rec.Body)
		}
	}
	// ③ 锁定窗口内的第 6 次（口令正确也一样）→ 429 AUTH_LOCKED。
	rec := doJSON(t, h, "POST", "/api/v1/auth/login", map[string]string{"password": "pw-123456"}, nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("locked attempt: want 429, got %d %s", rec.Code, rec.Body)
	}
	if code := errCode(t, rec); code != "AUTH_LOCKED" {
		t.Fatalf("want AUTH_LOCKED, got %q", code)
	}

	evs := eventsOf(t, st)
	if n := auditCount(evs, "audit", "login ok"); n != 1 {
		t.Fatalf("成功登录必须恰好留一条 audit/login ok，got %d（events=%+v）", n, evs)
	}
	if n := auditCount(evs, "audit", "login failed"); n != 6 {
		t.Fatalf("5 次口令错误 + 1 次锁定必须各留一条 audit/login failed，got %d", n)
	}
	// 严重级别必须是 audit（前端/审计导出按 severity 分类，落成 info 就等于丢失审计语义）。
	var okEv, failEv, lockedEv *store.Event
	var reasons []string
	for i := range evs {
		e := &evs[i]
		if e.Kind != "audit" {
			continue
		}
		switch e.Message {
		case "login ok":
			okEv = e
		case "login failed":
			if failEv == nil {
				failEv = e
			}
			if strings.Contains(e.Detail, "locked") {
				lockedEv = e
			}
			reasons = append(reasons, e.Detail)
		}
	}
	if okEv == nil || failEv == nil {
		t.Fatalf("audit 事件缺失: ok=%v fail=%v", okEv, failEv)
	}
	for _, e := range []*store.Event{okEv, failEv} {
		if e.Severity != "audit" {
			t.Fatalf("审计事件 severity 必须是 audit: %q (%s)", e.Severity, e.Message)
		}
		if e.Actor == "" {
			t.Fatalf("审计事件必须记录来源 IP（actor）: %+v", e)
		}
	}
	// 失败明细：IP + 原因，且**不含口令**（口令一旦进 events 就是永久留存的可读泄露）。
	for _, d := range reasons {
		if !strings.Contains(d, "192.0.2.1") {
			t.Fatalf("失败明细必须含来源 IP: %q", d)
		}
		if !strings.Contains(d, "reason=") {
			t.Fatalf("失败明细必须含原因: %q", d)
		}
		for _, bad := range []string{"pw-123456", "wrong-"} {
			if strings.Contains(d, bad) {
				t.Fatalf("失败明细泄露了口令: %q", d)
			}
		}
	}
	if lockedEv == nil {
		t.Fatalf("锁定必须留下可判读的失败原因（reason=locked）: %+v", reasons)
	}
}

// F2②：一次性导出客户端凭据（config_text/qr_png）必须留审计 —— 密钥材料出了控制面。
func TestPeerKeyExportIsAudited(t *testing.T) {
	srv, st := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)
	cr := mustCreateProfile(t, h, hdr, "audit-peer")

	rec := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/peers", map[string]any{"name": "手机"}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("peer create: %d %s", rec.Code, rec.Body)
	}
	var peer struct {
		ID         string `json:"id"`
		ConfigText string `json:"config_text"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &peer); err != nil || peer.ID == "" {
		t.Fatalf("bad peer body: %s", rec.Body)
	}

	evs := eventsOf(t, st)
	var found *store.Event
	for i := range evs {
		if evs[i].Kind == "peer.key_exported" {
			found = &evs[i]
		}
	}
	if found == nil {
		t.Fatalf("导出客户端凭据必须留 peer.key_exported 审计; events=%+v", evs)
	}
	if found.Severity != "audit" {
		t.Fatalf("peer.key_exported severity 必须是 audit, got %q", found.Severity)
	}
	if found.ProfileID != cr.ID || found.PeerID != peer.ID {
		t.Fatalf("审计事件必须关联实例与对端: %+v", found)
	}
	if found.Actor == "" {
		t.Fatalf("审计事件必须记录来源: %+v", found)
	}
	// 审计里不得出现任何客户端凭据内容（事件是长期可读表面）。
	for _, bad := range []string{"PrivateKey", "PresharedKey", peer.ConfigText} {
		if bad == "" {
			continue
		}
		if strings.Contains(found.Detail, bad) || strings.Contains(found.Message, bad) {
			t.Fatalf("审计事件泄露了客户端配置: %+v", found)
		}
	}
}
