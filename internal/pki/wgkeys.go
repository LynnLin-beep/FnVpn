// Package pki 生成 WireGuard 所需的 curve25519 密钥材料。
//
// 边界：本包只产生**字符串形式的密钥**，不落盘、不读环境、不决定权限位；
// 私钥写进 0600 配置文件的动作属于 exec.Executor 的职责。任何返回/接受的
// 密钥都不应被本包打印——错误里只描述"形状不对"，不回显内容。
package pki

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"

	"golang.org/x/crypto/curve25519"
)

// KeyLen 是 WireGuard 密钥的原始字节数（curve25519 标量/点与 PSK 都是 32 字节）。
const KeyLen = 32

var errKeyLength = errors.New("key must decode to 32 bytes")

func encode(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// decode 做标准 base64 解码并要求恰好 32 字节。
//
// WireGuard 的 base64 带 `=` 填充（44 字符），clamp 由 wg 侧处理；
// 本包只保证 32 字节往返，因此这里既不校验熵、也不改写字节。
func decode(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != KeyLen {
		return nil, errKeyLength
	}
	return b, nil
}

// GenerateKeyPair 生成一对可用的 WireGuard 密钥（已 clamp 的私钥 + 对应公钥）。
func GenerateKeyPair() (string, string, error) {
	priv := make([]byte, KeyLen)
	if _, err := io.ReadFull(rand.Reader, priv); err != nil {
		return "", "", err
	}
	// 与 `wg genkey` 完全一致的 clamp：否则同一 32 字节在本地派生出的公钥
	// 会与 wg 侧派生的不同，导致配置对不上。
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return encode(priv), encode(pub), nil
}

// PublicFromPrivate 从私钥派生公钥。
func PublicFromPrivate(privB64 string) (string, error) {
	priv, err := decode(privB64)
	if err != nil {
		return "", err
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return encode(pub), nil
}

// GeneratePresharedKey 生成 32 字节预共享密钥（不做 clamp：PSK 是纯对称密钥）。
func GeneratePresharedKey() (string, error) {
	b := make([]byte, KeyLen)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return encode(b), nil
}

// ValidateKey 校验字符串形状：能按标准 base64 解码且恰好 32 字节。
// 不校验熵（全零 32 字节也算形状合法），与 domain.keyShapeOK 的判据一致。
func ValidateKey(k string) error {
	_, err := decode(k)
	return err
}
