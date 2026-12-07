// Package secrets 负责主密钥的落盘与 AES-256-GCM 封存。
//
// 边界：所有私钥、预共享密钥、EAP 口令在进入 SQLite 之前**必须**经 Sealer.Seal，
// 读取时经 Sealer.Open。本包不负责日志脱敏 —— 调用方不得把明文传给日志/API 响应
// （见 internal/domain 的 Spec 注释）。
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// KeySize 是主密钥的字节数（AES-256）。
const KeySize = 32

// ErrCiphertextTooShort 表示输入短于 nonce 长度（被截断或根本不是 Seal 的产物）。
var ErrCiphertextTooShort = errors.New("secrets: ciphertext too short")

// Sealer 是 AES-256-GCM 的封存器。零值不可用，必须经 NewSealer 构造。
//
// 密文布局：nonce || ciphertext || tag（tag 由 GCM 追加在密文尾部）。
// 每次 Seal 都从 crypto/rand 取新 nonce，因此同一明文两次封存得到不同密文
// （随机化是掉电安全语义的一部分：密文不可预测、不可比对）。
type Sealer struct {
	aead cipher.AEAD
}

func NewSealer(key []byte) (*Sealer, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("secrets: master key must be %d bytes, got %d", KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead}, nil
}

// Seal 加密 plain。返回的 blob 不含明文任何片段（GCM 是流式加密 + 认证标签）。
func (s *Sealer) Seal(plain []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, plain, nil), nil
}

// Open 解密 Seal 的产物。密文被篡改（任意一位）、密钥不符、长度不足一律返回错误。
func (s *Sealer) Open(blob []byte) ([]byte, error) {
	ns := s.aead.NonceSize()
	if len(blob) < ns {
		return nil, ErrCiphertextTooShort
	}
	return s.aead.Open(nil, blob[:ns], blob[ns:], nil)
}

// LoadOrCreateKey 读取 32 字节主密钥；不存在则生成并以 0600 落盘（目录 0700）。
//
// 已存在的文件必须恰好 32 字节：长度不对一律报错，**不**静默重建 —— 静默换密钥
// 会让库里所有 spec_enc 变成永久无法解密的垃圾。
func LoadOrCreateKey(path string) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil {
		if len(b) != KeySize {
			return nil, fmt.Errorf("secrets: %s: expected %d bytes, got %d", path, KeySize, len(b))
		}
		return b, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	key := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// O_EXCL：并发首启用时只有一个赢家，另一个拿到 EEXIST 而不是覆盖别人的密钥。
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.Write(key); err != nil {
		return nil, err
	}
	return key, nil
}
