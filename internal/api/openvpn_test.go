package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

// OpenVPN 实例必须能"一步建成"：创建时自动生成 CA/服务端证书/tls-crypt，
// 计划里必须已经有 server.conf 与四件材料 —— 否则用户点了创建却拿到空壳。
func TestCreateOpenVPNProfileGeneratesPKIAndPlan(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)

	rec := doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "办公室 OpenVPN", "protocol": "openvpn", "role": "server",
		"spec": map[string]any{"listen_port": 1194, "network": "10.9.0.0/24"},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create openvpn: %d %s", rec.Code, rec.Body.String())
	}
	// 创建响应是扁平的：id/name/state/issues 都在最外层。
	var cr struct {
		ID     string         `json:"id"`
		Iface  string         `json:"iface"`
		Issues []domain.Issue `json:"issues"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cr); err != nil {
		t.Fatalf("body: %s", rec.Body.String())
	}
	if cr.ID == "" {
		t.Fatalf("创建失败: %s", rec.Body.String())
	}
	for _, iss := range cr.Issues {
		if iss.Code == "PLAN_FAILED" {
			t.Fatalf("创建后应能生成计划（驱动必须已注册）: %s", iss.Message)
		}
	}

	plan := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/plan", nil, hdr)
	if plan.Code != http.StatusOK {
		t.Fatalf("plan: %d %s", plan.Code, plan.Body.String())
	}
	body := plan.Body.String()
	for _, want := range []string{"server.conf", "ca.crt", "server.crt", "server.key", "tls-crypt.key", "openvpn", "--daemon"} {
		if !strings.Contains(body, want) {
			t.Fatalf("计划缺少 %q: %s", want, body)
		}
	}

	// 再次取计划必须完全一致：证书材料随 spec 固化，不能每次重生成
	// （否则每取一次计划，已发出去的 .ovpn 就全部失效）。
	again := doJSON(t, h, "POST", "/api/v1/profiles/"+cr.ID+"/plan", nil, hdr)
	if again.Body.String() != body {
		t.Fatal("两次取计划必须字节一致（证书不得重生成）")
	}
}

// 没装 openvpn 二进制时，创建仍应成功（配置可以先备好），
// 但 doctor 必须报出来并给出安装命令 —— "不可用但可诊断"的边界。
func TestOpenVPNDoctorReportsMissingBinary(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	rec := doJSON(t, h, "GET", "/api/v1/system/doctor", nil, authHdr(c.String(), csrf))
	if rec.Code != http.StatusOK {
		t.Fatalf("doctor: %d %s", rec.Code, rec.Body.String())
	}
	var rep struct {
		Checks []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
			Hint   string `json:"hint"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("body: %s", rec.Body.String())
	}
	var found bool
	for _, ck := range rep.Checks {
		if ck.ID != "openvpn-binary" {
			continue
		}
		found = true
		if ck.Status != "ok" && !strings.Contains(ck.Hint, "apt install openvpn") {
			t.Fatalf("未安装时必须给出安装命令，实际 hint=%q", ck.Hint)
		}
	}
	if !found {
		t.Fatal("doctor 必须包含 openvpn-binary 检查")
	}
}
