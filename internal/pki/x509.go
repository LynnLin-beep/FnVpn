package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"time"
)

// TLSCryptKeyLen 是 OpenVPN tls-crypt 密钥的固定长度（协议规定 256 字节）。
const TLSCryptKeyLen = 256

// NewTLSCryptKey 生成 tls-crypt 密钥（随机 256 字节）。
//
// 它等价于 OpenVPN 的 `openvpn --genkey tls-crypt-v2-server` 产物，
// 但我们自己生成可以避免"Plan 阶段跑命令"（Plan 必须是纯函数）。
func NewTLSCryptKey() ([]byte, error) {
	k := make([]byte, TLSCryptKeyLen)
	if _, err := rand.Read(k); err != nil {
		return nil, fmt.Errorf("pki: 生成 tls-crypt 密钥失败: %w", err)
	}
	return k, nil
}

// CA 是一份可用的证书颁发机构（自签根证书 + 私钥）。
//
// 为什么用 ECDSA P-256 而不是 RSA：证书小、握手快，且 OpenVPN 2.4+ 配合
// OpenSSL 1.1 都支持（配合 `dh none` + `ecdh-curve prime256v1` 用）。
// 不用 Ed25519 是因为部分老客户端/固件 OpenSSL 版本还不支持。
type CA struct {
	Cert    *x509.Certificate
	Key     *ecdsa.PrivateKey
	CertPEM []byte
	KeyPEM  []byte
}

// NewCA 生成自签根证书。
func NewCA(commonName string, validity time.Duration) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pki: 生成 CA 私钥失败: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{commonName}},
		NotBefore:             now.Add(-time.Hour), // 允许轻微时钟漂移
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("pki: 签发 CA 证书失败: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("pki: 解析 CA 证书失败: %w", err)
	}
	keyPEM, err := encodeECKey(key)
	if err != nil {
		return nil, err
	}
	return &CA{
		Cert:    cert,
		Key:     key,
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  keyPEM,
	}, nil
}

// IssueOptions 描述一张叶子证书。
type IssueOptions struct {
	CommonName string
	// Server=true 签发 serverAuth（服务端证书）；false 签发 clientAuth（对端证书）。
	Server bool
	DNS    []string
	IPs    []netip.Addr
	// Validity 有效期；<=0 时默认 365 天。
	Validity time.Duration
}

// Issue 签发一张叶子证书，返回证书与私钥的 PEM。
//
// 私钥只经返回值交给调用方（由上层用 secrets.Sealer 加密入库），
// 本函数不打印、不落盘、不进日志。
func (ca *CA) Issue(o IssueOptions) (certPEM, keyPEM []byte, err error) {
	if o.CommonName == "" {
		return nil, nil, errors.New("pki: 证书 CommonName 不能为空")
	}
	validity := o.Validity
	if validity <= 0 {
		validity = 365 * 24 * time.Hour
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: 生成叶子私钥失败: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	usage := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if o.Server {
		usage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: o.CommonName, Organization: []string{"FnVPN"}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  usage,
		DNSNames:     o.DNS,
	}
	for _, ip := range o.IPs {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip.AsSlice())
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: 签发叶子证书失败: %w", err)
	}
	keyPEM, err = encodeECKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM, nil
}

func encodeECKey(k *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, fmt.Errorf("pki: 编码私钥失败: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("pki: 生成序列号失败: %w", err)
	}
	return n, nil
}

// LoadCA 从 PEM 恢复 CA（用于"创建实例时生成一次、之后每次签发对端证书"）。
//
// 私钥只接受 EC PRIVATE KEY（与 NewCA 的产物一致）；解析失败一律报错，
// 绝不退回"自签一张新 CA"——那会让已发出的客户端证书全部失效且毫无提示。
func LoadCA(certPEM, keyPEM []byte) (*CA, error) {
	cb, _ := pem.Decode(certPEM)
	if cb == nil {
		return nil, errors.New("pki: CA 证书不是合法 PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pki: 解析 CA 证书失败: %w", err)
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, errors.New("pki: CA 私钥不是合法 PEM")
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pki: 解析 CA 私钥失败: %w", err)
	}
	return &CA{Cert: cert, Key: key, CertPEM: certPEM, KeyPEM: keyPEM}, nil
}
