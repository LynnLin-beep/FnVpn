package pki

import "testing"

func TestGenerateAndDerive(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateKey(priv); err != nil {
		t.Fatalf("priv invalid: %v", err)
	}
	if err := ValidateKey(pub); err != nil {
		t.Fatalf("pub invalid: %v", err)
	}
	derived, err := PublicFromPrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	if derived != pub {
		t.Fatal("derive mismatch: PublicFromPrivate(priv) != generated public key")
	}
	psk, err := GeneratePresharedKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateKey(psk); err != nil {
		t.Fatalf("psk invalid: %v", err)
	}
	other, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if other == priv {
		t.Fatal("keys must be unique")
	}
}

func TestValidateKeyRejectsGarbage(t *testing.T) {
	for _, bad := range []string{"", "abc", "!!!", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="} {
		if err := ValidateKey(bad); err == nil {
			t.Fatalf("want error for %q", bad)
		}
	}
}

// TestPublicFromPrivateRejectsShortKey 锁定"必须解码成 32 字节"这条边界：
// 只有长度正确才可能算出对端可用的公钥，短密钥必须在派生入口就拒绝。
func TestPublicFromPrivateRejectsShortKey(t *testing.T) {
	short := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" // 31 字节
	if _, err := PublicFromPrivate(short); err == nil {
		t.Fatal("short key must not derive")
	}
}

// TestPrivateKeyIsClamped 确认生成的私钥满足 X25519 clamp 约束：
// 这是 `wg genkey` 的既有行为，本包必须一致，否则同一私钥在 wg 侧与本地派生出的公钥不同。
func TestPrivateKeyIsClamped(t *testing.T) {
	priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := decode(priv)
	if err != nil {
		t.Fatal(err)
	}
	if raw[0]&7 != 0 {
		t.Fatalf("priv[0] low bits not cleared: %x", raw[0])
	}
	if raw[31]&128 != 0 {
		t.Fatalf("priv[31] high bit not cleared: %x", raw[31])
	}
	if raw[31]&64 == 0 {
		t.Fatalf("priv[31] second-high bit not set: %x", raw[31])
	}
}
