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

// 非 ASCII 内容（中文注释、全角字符）出现在内联块之前时，切片不得错位。
//
// 这是 strings.ToLower 的经典坑：某些字符折叠后字节数变化，用它算出的下标
// 去切原串会截断/错位证书——表现为"能导入、永远握手失败"。
func TestParseWithNonASCIIBeforeBlocks(t *testing.T) {
	text := "# 中文注释：İstanbul 测试\nİ\n" + sampleOvpn
	sp, iss, err := ParseClientOvpn(text)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(iss) != 0 {
		t.Fatalf("不应有 issue: %+v", iss)
	}
	if !strings.Contains(sp.CACertPEM, "BEGIN CERTIFICATE") || !strings.HasSuffix(strings.TrimSpace(sp.CACertPEM), "-----END CERTIFICATE-----") {
		t.Fatalf("CA 段被错位截断:\n%s", sp.CACertPEM)
	}
	if !strings.Contains(sp.ClientKeyPEM, "BEGIN PRIVATE KEY") {
		t.Fatalf("私钥段被错位截断:\n%s", sp.ClientKeyPEM)
	}
}

// 缺块报错的顺序必须稳定（否则界面上同一次错误的提示顺序随机）。
func TestParseIssueOrderIsStable(t *testing.T) {
	text := "client\nremote a.example 1194\n"
	var first []string
	for i := 0; i < 5; i++ {
		_, iss, _ := ParseClientOvpn(text)
		var codes []string
		for _, x := range iss {
			codes = append(codes, x.Message)
		}
		if i == 0 {
			first = codes
			continue
		}
		if strings.Join(codes, "|") != strings.Join(first, "|") {
			t.Fatalf("报错顺序不稳定:\n%v\n%v", first, codes)
		}
	}
}
