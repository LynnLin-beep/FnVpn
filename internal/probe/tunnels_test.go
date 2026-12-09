package probe

import (
	"os"
	"path/filepath"
	"testing"
)

// pidfile 指向活进程 → running；文件缺失/内容非法/进程不存在 → 明确 unknown 而不是"未运行"。
func TestCollectOpenVPN(t *testing.T) {
	dir := t.TempDir()
	pidPath := filepath.Join(dir, "x.pid")
	statusPath := filepath.Join(dir, "status.log")

	// 缺失
	if st := CollectOpenVPN(pidPath, statusPath); st.Running || st.Observed {
		t.Fatalf("pidfile 缺失时应 unknown: %+v", st)
	}
	// 指向自己（活进程）+ 状态文件里两个客户端
	if err := os.WriteFile(pidPath, []byte("1\n"), 0o600); err != nil { // pid 1 一定存在
		t.Fatal(err)
	}
	if err := os.WriteFile(statusPath, []byte("TITLE,OpenVPN\nCLIENT_LIST,a,1.2.3.4\nCLIENT_LIST,b,5.6.7.8\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := CollectOpenVPN(pidPath, statusPath)
	if !st.Running || !st.Observed || st.Clients != 2 {
		t.Fatalf("应识别到运行中且 2 个客户端: %+v", st)
	}
	// 指向不存在的 pid
	if err := os.WriteFile(pidPath, []byte("999999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := CollectOpenVPN(pidPath, statusPath); st.Running {
		t.Fatalf("进程不存在时不应报 running: %+v", st)
	}
}
