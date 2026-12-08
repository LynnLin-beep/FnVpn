package secrets

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestSealerRoundTripAndTamper(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	s, err := NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte(`{"private_key":"secret"}`)
	blob, err := s.Seal(plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, plain) {
		t.Fatal("ciphertext must not contain plaintext")
	}
	got, err := s.Open(blob)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("roundtrip failed: %v", err)
	}
	blob[len(blob)-1] ^= 0xff
	if _, err := s.Open(blob); err == nil {
		t.Fatal("tampered blob must fail")
	}
}

func TestLoadOrCreateKeyIsStable(t *testing.T) {
	p := filepath.Join(t.TempDir(), "master.key")
	k1, err := LoadOrCreateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadOrCreateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k1, k2) || len(k1) != 32 {
		t.Fatalf("key must be 32 bytes and stable")
	}
}

// TestSealUsesFreshNonce 证明"同一明文两次 Seal 得到不同密文"（随机 nonce）。
// 这是掉电语义的一部分：密文不能是可预测的确定性结果，否则等同明文落盘。
func TestSealUsesFreshNonce(t *testing.T) {
	s, err := NewSealer(bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte(`{"preshared_key":"0123456789abcdef0123456789abcdef"}`)
	a, err := s.Seal(plain)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Seal(plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two seals of the same plaintext must differ (nonce reuse)")
	}
	for _, blob := range [][]byte{a, b} {
		if bytes.Contains(blob, plain) {
			t.Fatal("ciphertext must not contain plaintext")
		}
		got, err := s.Open(blob)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("roundtrip failed: %v", err)
		}
	}
}

// TestSealerRejectsWrongKeyLength 主密钥长度是硬契约（32 字节 = AES-256）。
func TestSealerRejectsWrongKeyLength(t *testing.T) {
	for _, n := range []int{0, 16, 24, 31, 33} {
		if _, err := NewSealer(make([]byte, n)); err == nil {
			t.Fatalf("NewSealer(len=%d) must fail", n)
		}
	}
	if _, err := NewSealer(nil); err == nil {
		t.Fatal("NewSealer(nil) must fail")
	}
}

// TestSealerOpenRejectsShortBlob 截断到 nonce 长度以下的输入必须报错，不得 panic。
func TestSealerOpenRejectsShortBlob(t *testing.T) {
	s, err := NewSealer(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, blob := range [][]byte{nil, {}, {1}, bytes.Repeat([]byte{2}, s.aead.NonceSize()-1)} {
		if _, err := s.Open(blob); err == nil {
			t.Fatalf("Open(len=%d) must fail", len(blob))
		}
	}
}

// TestSealerDifferentKeyCannotOpen 换密钥必须开不开（证明密文与主密钥绑定）。
func TestSealerDifferentKeyCannotOpen(t *testing.T) {
	a, err := NewSealer(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewSealer(bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	blob, err := a.Seal([]byte("top-secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(blob); err == nil {
		t.Fatal("a different master key must not decrypt")
	}
}
