package auth

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/store"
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
