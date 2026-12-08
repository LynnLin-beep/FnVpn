package auth

import (
	"context"
	"encoding/base64"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/store"
)

func TestPasswordHashVerify(t *testing.T) {
	enc, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if enc == "correct horse battery staple" {
		t.Fatal("must not store plaintext")
	}
	ok, err := VerifyPassword(enc, "correct horse battery staple")
	if err != nil || !ok {
		t.Fatalf("verify: %v %v", ok, err)
	}
	ok, err = VerifyPassword(enc, "wrong")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("wrong password must not verify")
	}
}

func TestManagerLoginLockout(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	enc, _ := HashPassword("pw-123456")
	m := NewManager(st, enc)
	m.lockFor = 20 * time.Millisecond

	for i := 0; i < 5; i++ {
		if _, err := m.Login(context.Background(), "bad", "ua", "1.2.3.4"); err != ErrBadCredentials {
			t.Fatalf("iter %d: want ErrBadCredentials, got %v", i, err)
		}
	}
	if _, err := m.Login(context.Background(), "pw-123456", "ua", "1.2.3.4"); err != ErrLocked {
		t.Fatalf("want locked, got %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	sess, err := m.Login(context.Background(), "pw-123456", "ua", "1.2.3.4")
	if err != nil {
		t.Fatalf("after lock expiry: %v", err)
	}
	if sess.CSRF == "" {
		t.Fatal("session must carry csrf")
	}
}

func TestCSRF(t *testing.T) {
	sess := &store.Session{CSRF: "abc"}
	if !CheckCSRF(sess, "abc") {
		t.Fatal("same token must pass")
	}
	if CheckCSRF(sess, "abd") {
		t.Fatal("different token must fail")
	}
	if CheckCSRF(sess, "") {
		t.Fatal("empty token must fail")
	}
}

// 畸形 hash 必须"不 panic 且返回 false"：空 key 段会让 ConstantTimeCompare(nil, nil) 恒真，
// 等于任意口令通过；t=0/p=0 会让 argon2 panic；p>255 会被 uint8 静默截断。
func TestVerifyPasswordRejectsMalformedHashes(t *testing.T) {
	valid, err := HashPassword("pw-123456")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(valid, "$")
	if len(parts) != 6 {
		t.Fatalf("unexpected encoding shape: %d parts", len(parts))
	}
	mk := func(mut func([]string)) string {
		p := append([]string(nil), parts...)
		mut(p)
		return strings.Join(p, "$")
	}
	short := func(n int) string { return base64.RawStdEncoding.EncodeToString(make([]byte, n)) }

	cases := []struct{ name, encoded string }{
		{"empty key segment", mk(func(p []string) { p[5] = "" })},
		{"short key", mk(func(p []string) { p[5] = short(8) })},
		{"short salt", mk(func(p []string) { p[4] = short(4) })},
		{"t=0", mk(func(p []string) { p[3] = "m=65536,t=0,p=2" })},
		{"p=0", mk(func(p []string) { p[3] = "m=65536,t=3,p=0" })},
		{"p=300", mk(func(p []string) { p[3] = "m=65536,t=3,p=300" })},
		{"m too small", mk(func(p []string) { p[3] = "m=1024,t=3,p=2" })},
		{"m too large", mk(func(p []string) { p[3] = "m=2097152,t=3,p=2" })},
		{"t too large", mk(func(p []string) { p[3] = "m=65536,t=11,p=2" })},
		{"not argon2id", mk(func(p []string) { p[1] = "argon2i" })},
		{"truncated encoding", "$argon2id$v=19$m=65536,t=3,p=2$" + parts[4]},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ok, err := VerifyPassword(tc.encoded, "pw-123456")
			if ok {
				t.Fatalf("malformed hash must not verify (%s)", tc.name)
			}
			if err == nil {
				t.Fatalf("malformed hash must return error (%s)", tc.name)
			}
		})
	}

	// ⑥ 格式完全合法、仅口令错 → false + 无错误。
	ok, err := VerifyPassword(valid, "not-the-password")
	if err != nil {
		t.Fatalf("valid hash with wrong password must not error: %v", err)
	}
	if ok {
		t.Fatal("wrong password must not verify")
	}
}

func TestManagerTrackingIsBounded(t *testing.T) {
	m := NewManager(nil, "")
	// 5000 个不同 IP 各失败 5 次：失败表与锁定表都必须有上界。
	for i := 0; i < 5000; i++ {
		ip := "10." + strconv.Itoa(i/65536%256) + "." + strconv.Itoa(i/256%256) + "." + strconv.Itoa(i%256)
		for j := 0; j < 5; j++ {
			m.noteFailure(ip)
		}
	}
	m.mu.Lock()
	f, l := len(m.failures), len(m.lockUntil)
	m.mu.Unlock()
	if f+l > maxTrackedIPs {
		t.Fatalf("tracking tables unbounded: failures=%d lockUntil=%d", f, l)
	}

	// 另一半：只失败一次（永不锁定）时，失败表本身也必须被淘汰。
	m2 := NewManager(nil, "")
	for i := 0; i < 5000; i++ {
		m2.noteFailure("172.16." + strconv.Itoa(i/256%256) + "." + strconv.Itoa(i%256))
	}
	m2.mu.Lock()
	f2 := len(m2.failures)
	m2.mu.Unlock()
	if f2 > maxTrackedIPs {
		t.Fatalf("failure table unbounded: %d entries", f2)
	}
}

func TestManagerDropsExpiredLockEntries(t *testing.T) {
	m := NewManager(nil, "")
	m.lockFor = 5 * time.Millisecond
	for i := 0; i < 5; i++ {
		m.noteFailure("1.1.1.1")
	}
	if !m.checkLocked("1.1.1.1") {
		t.Fatal("must be locked right after 5 failures")
	}
	time.Sleep(10 * time.Millisecond)
	if m.checkLocked("1.1.1.1") {
		t.Fatal("expired lock must not hold")
	}
	m.mu.Lock()
	_, still := m.lockUntil["1.1.1.1"]
	m.mu.Unlock()
	if still {
		t.Fatal("expired lock entry must be deleted (no permanent residue)")
	}
}

func TestLockForDefault(t *testing.T) {
	if got := NewManager(nil, "").LockFor(); got != 15*time.Minute {
		t.Fatalf("want 15m default lockFor, got %s", got)
	}
}
