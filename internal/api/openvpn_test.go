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

// Bearer 通道：只要带上 Authorization: Bearer <token>，**不带 Cookie** 也能通过鉴权。
//
// 这是 iframe/第三方 Cookie 场景下"登录成功却立刻 401"的修复点：
// 前端把令牌存 sessionStorage 并以 Bearer 发送，完全绕开 Cookie 策略，http 部署同样可用。
func TestBearerTokenAuthenticatesWithoutCookie(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()

	rec := doJSON(t, h, "POST", "/api/v1/auth/login",
		map[string]string{"password": "pw-123456"}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Token string `json:"token"`
		CSRF  string `json:"csrf"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body: %s", rec.Body.String())
	}
	if body.Token == "" {
		t.Fatal("登录响应必须回传会话令牌（前端要用它走 Bearer）")
	}

	// 只带 Bearer，不带 Cookie。
	me := doJSON(t, h, "GET", "/api/v1/auth/me", nil, map[string]string{"Authorization": "Bearer " + body.Token})
	if me.Code != http.StatusOK {
		t.Fatalf("Bearer 必须能通过鉴权，实际 %d %s", me.Code, me.Body.String())
	}

	// 写操作同样可用（CSRF 仍需带：Bearer 不替代 CSRF）。
	w := doJSON(t, h, "POST", "/api/v1/auth/password",
		map[string]string{"current": "pw-123456", "new": "newpass-9"},
		map[string]string{"Authorization": "Bearer " + body.Token, "X-CSRF-Token": body.CSRF})
	if w.Code != http.StatusOK {
		t.Fatalf("Bearer + CSRF 写操作应成功，实际 %d %s", w.Code, w.Body.String())
	}

	// 坏令牌必须 401（不能因为"有 Bearer 头"就放行）。
	bad := doJSON(t, h, "GET", "/api/v1/auth/me", nil, map[string]string{"Authorization": "Bearer nope"})
	if bad.Code != http.StatusUnauthorized {
		t.Fatalf("坏令牌必须 401，实际 %d", bad.Code)
	}
}

// OpenVPN 对端：创建即签发客户端证书 + 分配隧道地址 + 返回自包含 .ovpn 与二维码。
func TestCreateOpenVPNPeerIssuesCertAndOvpn(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)

	rec := doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "家里 OpenVPN", "protocol": "openvpn", "role": "server",
		"spec": map[string]any{"listen_port": 1194, "network": "10.9.0.0/24"},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create profile: %d %s", rec.Code, rec.Body.String())
	}
	var prof struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &prof); err != nil || prof.ID == "" {
		t.Fatalf("bad profile body: %s", rec.Body.String())
	}

	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+prof.ID+"/peers",
		map[string]string{"name": "我的手机", "endpoint": "vpn.example.com:1194"}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create peer: %d %s", rec.Code, rec.Body.String())
	}
	var peer struct {
		ID         string `json:"id"`
		TunnelIP   string `json:"tunnel_ip"`
		CertSerial string `json:"cert_serial"`
		ConfigText string `json:"config_text"`
		QRPNG      string `json:"qr_png"`
		QRNote     string `json:"qr_note"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &peer); err != nil {
		t.Fatalf("body: %s", rec.Body.String())
	}
	if peer.TunnelIP == "" || !strings.HasPrefix(peer.TunnelIP, "10.9.0.") {
		t.Fatalf("隧道地址应在实例网段内，实际 %q", peer.TunnelIP)
	}
	if peer.TunnelIP == "10.9.0.1" {
		t.Fatal("不能把服务端地址分给客户端")
	}
	if peer.CertSerial == "" {
		t.Fatal("必须返回证书序列号（吊销/审计要用）")
	}
	for _, want := range []string{"<ca>", "<cert>", "<key>", "<tls-crypt>", "remote vpn.example.com 1194"} {
		if !strings.Contains(peer.ConfigText, want) {
			t.Fatalf(".ovpn 缺少 %q", want)
		}
	}
	// 内联证书的 .ovpn 通常超过二维码容量：要么给二维码，要么给明确的原因，
	// 绝不能静默返回空串（否则用户以为手机扫不出来）。
	if peer.QRPNG == "" && peer.QRNote == "" {
		t.Fatal("没有二维码时必须给出原因（qr_note）")
	}
	if peer.QRPNG != "" && !strings.HasPrefix(peer.QRPNG, "data:image/png;base64,") {
		t.Fatalf("二维码格式不对: %.32s", peer.QRPNG)
	}

	// 对端列表里该对端应带 cert_serial（说明凭据真的落库了）。
	rec = doJSON(t, h, "GET", "/api/v1/profiles/"+prof.ID+"/peers", nil, hdr)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), peer.CertSerial) {
		t.Fatalf("对端列表应包含证书序列号: %d %s", rec.Code, rec.Body.String())
	}
}

// .ovpn 可以**反复导出**（证书已存库）：换机/丢配置时不必删了重建。
func TestReExportOpenVPNPeerOvpn(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)

	rec := doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "导出测试", "protocol": "openvpn", "role": "server",
		"spec": map[string]any{"listen_port": 1194, "network": "10.11.0.0/24"},
	}, hdr)
	var prof struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &prof)
	if prof.ID == "" {
		t.Fatalf("profile: %s", rec.Body.String())
	}
	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+prof.ID+"/peers",
		map[string]string{"name": "笔电", "endpoint": "vpn.example.com:1194"}, hdr)
	var peer struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &peer)
	if peer.ID == "" {
		t.Fatalf("peer: %s", rec.Body.String())
	}

	rec = doJSON(t, h, "GET", "/api/v1/profiles/"+prof.ID+"/peers/"+peer.ID+"/ovpn", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("export ovpn: %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"<ca>", "<cert>", "<key>", "remote vpn.example.com 1194"} {
		if !strings.Contains(body, want) {
			t.Fatalf("导出的 .ovpn 缺少 %q", want)
		}
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "openvpn") {
		t.Fatalf("Content-Type 应是 openvpn profile，实际 %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Fatalf("应作为附件下载，实际 %q", cd)
	}
}

// IKEv2：创建实例 + 对端，对端返回 identity 与 PSK，服务端配置里能查到该 identity。
func TestCreateIKEv2ServerAndPeer(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)

	rec := doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "IKEv2 办公", "protocol": "ikev2", "role": "server",
		"spec": map[string]any{
			"local_id": "vpn.example.com", "pool_cidr": "10.20.0.0/24",
			"local_networks": []string{"192.168.1.0/24"},
		},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create ikev2: %d %s", rec.Code, rec.Body.String())
	}
	var prof struct {
		ID     string         `json:"id"`
		Issues []domain.Issue `json:"issues"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &prof); err != nil || prof.ID == "" {
		t.Fatalf("body: %s", rec.Body.String())
	}
	for _, iss := range prof.Issues {
		if iss.Code == "PLAN_FAILED" {
			t.Fatalf("IKEv2 计划应能生成: %s", iss.Message)
		}
	}

	rec = doJSON(t, h, "POST", "/api/v1/profiles/"+prof.ID+"/peers",
		map[string]string{"name": "我的 iPhone"}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create peer: %d %s", rec.Code, rec.Body.String())
	}
	var peer struct {
		ID         string `json:"id"`
		Identity   string `json:"identity"`
		ConfigText string `json:"config_text"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &peer); err != nil {
		t.Fatalf("peer body: %s", rec.Body.String())
	}
	if peer.Identity == "" || peer.Identity != peer.ID {
		t.Fatalf("identity 应等于对端 ID，实际 %q vs %q", peer.Identity, peer.ID)
	}
	for _, want := range []string{"服务器地址", "用户名/ID", "预共享密钥", "vpn.example.com"} {
		if !strings.Contains(peer.ConfigText, want) {
			t.Fatalf("接入信息缺少 %q:\n%s", want, peer.ConfigText)
		}
	}

	// 计划里必须包含该 identity 的 secret（服务端据此认证这台设备）。
	// 计划响应只回文件路径/大小/哈希（内容不外泄），因此这里断言产物存在与命令正确；
	// swanctl.conf 里是否真的写入了该 identity 由 driver 的渲染测试负责。
	plan := doJSON(t, h, "POST", "/api/v1/profiles/"+prof.ID+"/plan", nil, hdr)
	if plan.Code != http.StatusOK {
		t.Fatalf("plan: %d %s", plan.Code, plan.Body.String())
	}
	if !strings.Contains(plan.Body.String(), "--load-creds") {
		t.Fatalf("必须包含 swanctl 装载命令: %s", plan.Body.String())
	}
	if !strings.Contains(plan.Body.String(), "swanctl.conf") {
		t.Fatalf("IKEv2 计划必须产出 swanctl.conf: %s", plan.Body.String())
	}
}

// OpenVPN 客户端角色：粘贴 .ovpn 即可创建实例（解析 remote 与内联证书）。
func TestImportOpenVPNClientProfile(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)

	ovpn := `client
proto udp
remote vpn.example.org 1194
remote-cert-tls server
<ca>
-----BEGIN CERTIFICATE-----
CA
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
CERT
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
KEY
-----END PRIVATE KEY-----
</key>
`
	rec := doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "连公司", "protocol": "openvpn", "role": "client",
		"spec": map[string]any{"ovpn_text": ovpn},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("import client: %d %s", rec.Code, rec.Body.String())
	}
	var prof struct {
		ID     string         `json:"id"`
		Issues []domain.Issue `json:"issues"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &prof)
	for _, iss := range prof.Issues {
		if iss.Code == "PLAN_FAILED" {
			t.Fatalf("导入后应能生成计划: %s", iss.Message)
		}
	}
	plan := doJSON(t, h, "POST", "/api/v1/profiles/"+prof.ID+"/plan", nil, hdr)
	if plan.Code != http.StatusOK || !strings.Contains(plan.Body.String(), "client.conf") {
		t.Fatalf("客户端计划应产出 client.conf: %s", plan.Body.String())
	}

	// 缺内联证书必须 422 且把具体 issue 透出来（不是笼统 SPEC_INVALID）。
	rec = doJSON(t, h, "POST", "/api/v1/profiles", map[string]any{
		"name": "坏的", "protocol": "openvpn", "role": "client",
		"spec": map[string]any{"ovpn_text": "client\nremote a.example 1194\n"},
	}, hdr)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("缺证书必须 422，实际 %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "INLINE_MISSING") {
		t.Fatalf("应给出 INLINE_MISSING 具体原因: %s", rec.Body.String())
	}
}

// 依赖安装：白名单外一律拒绝；dry-run 模式拒绝（模拟模式不该改宿主机）。
func TestInstallDepsGuards(t *testing.T) {
	srv, _ := newTestServer(t, "pw-123456")
	h := srv.Handler()
	c, csrf := loginOK(t, h, "pw-123456")
	hdr := authHdr(c.String(), csrf)

	// 测试服务器是 dry-run：必须 409。
	rec := doJSON(t, h, "POST", "/api/v1/system/deps/install",
		map[string]any{"packages": []string{"openvpn"}}, hdr)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "DRY_RUN") {
		t.Fatalf("dry-run 必须拒绝安装，实际 %d %s", rec.Code, rec.Body.String())
	}
	// 白名单外（即使 dry-run 也要先挡包名，避免"换个包名试试"产生噪声）。
	rec = doJSON(t, h, "POST", "/api/v1/system/deps/install",
		map[string]any{"packages": []string{"curl"}}, hdr)
	if rec.Code != http.StatusConflict && rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("非白名单包必须被拒，实际 %d %s", rec.Code, rec.Body.String())
	}
}
