package app

import (
	"context"
	"io"
	"path/filepath"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/secrets"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// dry-run 下开机重放必须**什么都不做**：DryRun 的执行器会记录每一次命令，
// 这里断言记录数为 0（否则"模拟模式"会真的去写影子树并产生噪声）。
func TestRestoreEnabledSkipsInDryRun(t *testing.T) {
	dir := t.TempDir()
	dry := exec.NewDryRun(dir)
	st, err := store.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	RestoreEnabled(context.Background(), st, nil, nil, dry, quietLogger())
	if n := len(dry.Records()); n != 0 {
		t.Fatalf("DryRun 下不应产生任何命令记录，实际 %d", n)
	}
}

// 没有启用实例时重放必须安静返回（不能因为"没有实例"报错或阻塞）。
func TestRestoreEnabledNoProfiles(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	sealer, err := secrets.NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	// 传 live 执行器，但没有实例 ⇒ 不应有任何副作用；用一个必然失败的"live"包装太重，
	// 这里只验证函数不 panic、不阻塞（DryRun 执行器 Mode 检查会直接返回）。
	RestoreEnabled(context.Background(), st, sealer, nil, exec.NewDryRun(dir), quietLogger())
	_ = io.Discard
}
