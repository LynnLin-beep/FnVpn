package app

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/auth"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// ResetAdminPassword 是"安装期把一次性口令交给用户"的唯一入口：
// 必须真的覆盖库里的哈希（否则用户拿到的口令登不进去），且返回 16 位。
func TestResetAdminPasswordOverwritesHashAndWorks(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}

	oldHash, err := auth.HashPassword("old-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(ctx, settingAdminPasswordHash, oldHash); err != nil {
		t.Fatal(err)
	}

	pw, err := ResetAdminPassword(ctx, st)
	if err != nil {
		t.Fatalf("reset: %v", err)
	}
	if len(pw) != randomPasswordLen {
		t.Fatalf("口令长度应为 %d，实际 %d", randomPasswordLen, len(pw))
	}

	got, err := st.GetSetting(ctx, settingAdminPasswordHash)
	if err != nil {
		t.Fatal(err)
	}
	if got == oldHash {
		t.Fatal("哈希必须被覆盖，否则安装期打印的新口令无法登录")
	}
	ok, err := auth.VerifyPassword(got, pw)
	if err != nil || !ok {
		t.Fatalf("新口令必须能通过库里的哈希校验: ok=%v err=%v", ok, err)
	}
	ok, _ = auth.VerifyPassword(got, "old-password-123")
	if ok {
		t.Fatal("旧口令必须失效")
	}
}

// 两次重置必须得到不同口令（crypto/rand），避免"重置后还是老口令"这种假修复。
func TestResetAdminPasswordIsRandom(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	a, err := ResetAdminPassword(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ResetAdminPassword(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("两次重置不应产生相同口令")
	}
}
