package openvpn

import (
	"strings"
	"testing"
)

const sampleOvpn = `client
dev tun
proto tcp
remote vpn.example.org 443
resolv-retry infinite
nobind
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
<tls-crypt>
-----BEGIN OpenVPN Static key V1-----
abab
-----END OpenVPN Static key V1-----
</tls-crypt>
`

func TestParseClientOvpnHappyPath(t *testing.T) {
	sp, iss, err := ParseClientOvpn(sampleOvpn)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(iss) != 0 {
		t.Fatalf("不应有 issue: %+v", iss)
	}
	if sp.RemoteHost != "vpn.example.org" || sp.RemotePort != 443 || sp.Proto != "tcp" {
		t.Fatalf("连接参数解析错: %+v", sp)
	}
	if !sp.RemoteCertTLS {
		t.Fatal("remote-cert-tls server 必须被识别")
	}
	for name, v := range map[string]string{"ca": sp.CACertPEM, "cert": sp.ClientCertPEM, "key": sp.ClientKeyPEM, "tls": sp.TLSCryptKey} {
		if strings.TrimSpace(v) == "" {
			t.Fatalf("缺少 %s", name)
		}
	}
}

// 引用外部文件（无内联块）的配置必须被拒绝：那台机器上没有那些文件。
func TestParseRejectsExternalFiles(t *testing.T) {
	text := "client\nremote a.example.com 1194\nca /etc/openvpn/ca.crt\ncert /etc/openvpn/client.crt\nkey /etc/openvpn/client.key\n"
	_, iss, _ := ParseClientOvpn(text)
	if len(iss) == 0 {
		t.Fatal("缺内联证书必须报 issue")
	}
	codes := map[string]bool{}
	for _, i := range iss {
		codes[i.Code] = true
	}
	if !codes["INLINE_MISSING"] {
		t.Fatalf("应报 INLINE_MISSING，实际 %+v", iss)
	}
}

// 危险指令（script-security/up/plugin）绝不能被带进渲染结果。
func TestParseIgnoresDangerousDirectives(t *testing.T) {
	text := sampleOvpn + "script-security 2\nup /tmp/evil.sh\nplugin /tmp/evil.so\n"
	sp, iss, _ := ParseClientOvpn(text)
	if len(iss) != 0 {
		t.Fatalf("不应有 issue: %+v", iss)
	}
	out, err := RenderClientOvpn(sp)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	for _, bad := range []string{"script-security", "evil.sh", "evil.so", "/tmp/evil"} {
		if strings.Contains(out, bad) {
			t.Fatalf("渲染结果不得包含 %q:\n%s", bad, out)
		}
	}
}

// 缺 remote 必须报错（否则会生成一份不知道连哪里的配置）。
func TestParseRequiresRemote(t *testing.T) {
	text := strings.ReplaceAll(sampleOvpn, "remote vpn.example.org 443\n", "")
	_, iss, _ := ParseClientOvpn(text)
	if len(iss) == 0 {
		t.Fatal("缺 remote 必须报 issue")
	}
}
