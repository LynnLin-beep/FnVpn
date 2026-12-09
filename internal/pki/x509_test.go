package pki

import (
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"testing"
	"time"
)

// 签发链必须真的能验证：CA → 服务端证书（带 SAN）→ 客户端证书。
// 这是 OpenVPN 的唯一信任根，链路错了 tunnel 连不上，且报错信息对用户毫无帮助
// （"TLS handshake failed"），所以这里把三条硬要求钉死。
func TestIssueChainVerifies(t *testing.T) {
	ca, err := NewCA("FnVPN Test CA", 10*365*24*time.Hour)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM) {
		t.Fatal("CA PEM 必须能被 x509 解析")
	}

	srvCert, srvKey, err := ca.Issue(IssueOptions{
		CommonName: "server.example",
		Server:     true,
		DNS:        []string{"vpn.local"},
		IPs:        []netip.Addr{netip.MustParseAddr("10.8.0.1")},
		Validity:   365 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Issue server: %v", err)
	}
	if len(srvKey) == 0 {
		t.Fatal("必须返回私钥 PEM")
	}
	leaf := parseCert(t, srvCert)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: pool, DNSName: "vpn.local",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("服务端证书链验证失败: %v", err)
	}
	if len(leaf.IPAddresses) != 1 || leaf.IPAddresses[0].String() != "10.8.0.1" {
		t.Fatalf("服务端证书必须带 IP SAN，实际 %v", leaf.IPAddresses)
	}

	cliCert, _, err := ca.Issue(IssueOptions{CommonName: "peer-1", Validity: 365 * 24 * time.Hour})
	if err != nil {
		t.Fatalf("Issue client: %v", err)
	}
	cli := parseCert(t, cliCert)
	if _, err := cli.Verify(x509.VerifyOptions{
		Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("客户端证书链验证失败: %v", err)
	}
	// 客户端证书不得具备签发能力：否则任意对端都能给自己签证书。
	if cli.IsCA {
		t.Fatal("客户端证书不得是 CA")
	}
}

// 同一 CN 两次签发的序列号必须不同（否则吊销列表无法区分它们）。
func TestIssueSerialIsUnique(t *testing.T) {
	ca, err := NewCA("FnVPN Test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	a, _, err := ca.Issue(IssueOptions{CommonName: "dup", Validity: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := ca.Issue(IssueOptions{CommonName: "dup", Validity: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if parseCert(t, a).SerialNumber.Cmp(parseCert(t, b).SerialNumber) == 0 {
		t.Fatal("序列号必须唯一")
	}
}

// TLS-Crypt 密钥必须是 256 字节（OpenVPN tls-crypt 的硬要求）。
func TestNewTLSCryptKeyLength(t *testing.T) {
	k, err := NewTLSCryptKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(k) != TLSCryptKeyLen {
		t.Fatalf("tls-crypt 密钥必须 %d 字节，实际 %d", TLSCryptKeyLen, len(k))
	}
}

func parseCert(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		t.Fatal("证书不是合法 PEM")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("解析证书失败: %v", err)
	}
	return c
}

// 从 PEM 恢复的 CA 必须能继续签发（否则"实例建好后再加对端"这条路就断了）。
func TestLoadCAStillSigns(t *testing.T) {
	ca, err := NewCA("FnVPN Test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadCA(ca.CertPEM, ca.KeyPEM)
	if err != nil {
		t.Fatalf("LoadCA: %v", err)
	}
	certPEM, keyPEM, err := loaded.Issue(IssueOptions{CommonName: "peer-x", Validity: time.Hour})
	if err != nil {
		t.Fatalf("Issue with loaded CA: %v", err)
	}
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		t.Fatal("必须返回证书与私钥")
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.CertPEM)
	if _, err := parseCert(t, certPEM).Verify(x509.VerifyOptions{
		Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("恢复的 CA 签出的证书必须能验链: %v", err)
	}
	// 坏的 CA 私钥必须报错，而不是悄悄生成新 CA。
	if _, err := LoadCA(ca.CertPEM, []byte("bogus")); err == nil {
		t.Fatal("非法 CA 私钥必须报错")
	}
}
