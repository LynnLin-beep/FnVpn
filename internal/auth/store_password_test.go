package auth

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/store"
)

func openAuthTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return st
}

// 口令哈希以库为准：另一个进程（CLI reset-password）改了口令后，
// **正在运行的服务**必须立刻认新口令，不需要重启。
func TestLoginReadsHashFromStore(t *testing.T) {
	ctx := context.Background()
	st := openAuthTestStore(t)
	m := NewManager(st, "") // 构造时缓存为空：模拟"服务先起、口令后设"

	if _, err := m.Login(ctx, "brand-new-pass", "ua", "1.1.1.1"); err == nil {
		t.Fatal("库里没有口令时不应登录成功")
	}
	hash, err := HashPassword("brand-new-pass")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(ctx, SettingAdminPasswordHash, hash); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Login(ctx, "brand-new-pass", "ua", "1.1.1.1"); err != nil {
		t.Fatalf("库里的新口令必须立即生效（否则重置口令后要重启服务）: %v", err)
	}
}

// VerifyPassword 只校验、不建会话：连校验三次后 sessions 表不能增长。
func TestVerifyPasswordCreatesNoSession(t *testing.T) {
	ctx := context.Background()
	st := openAuthTestStore(t)
	hash, _ := HashPassword("verify-pass-1")
	if err := st.SetSetting(ctx, SettingAdminPasswordHash, hash); err != nil {
		t.Fatal(err)
	}
	m := NewManager(st, hash)

	count := func() int {
		n, err := st.CountSessions(ctx)
		if err != nil {
			t.Fatalf("count sessions: %v", err)
		}
		return n
	}
	before := count()
	for i := 0; i < 3; i++ {
		if err := m.VerifyPassword(ctx, "verify-pass-1", "1.1.1.1"); err != nil {
			t.Fatalf("校验应成功: %v", err)
		}
	}
	if after := count(); after != before {
		t.Fatalf("VerifyPassword 不应创建会话：%d → %d", before, after)
	}
	if err := m.VerifyPassword(ctx, "wrong", "1.1.1.1"); err == nil {
		t.Fatal("错口令必须失败")
	}
}
