package exec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestDryRunRecordsWithoutExecuting(t *testing.T) {
	root := t.TempDir()
	ex := NewDryRun(root)
	ctx := context.Background()

	ch, err := ex.WriteFile(ctx, filepath.Join(root, "a.conf"), []byte("x"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if ch.SHA256 == "" || ch.Bytes != 1 {
		t.Fatalf("bad change %+v", ch)
	}
	got, err := os.ReadFile(filepath.Join(root, "a.conf"))
	if err != nil || string(got) != "x" {
		t.Fatalf("dry-run must materialize file: %v %q", err, got)
	}
	_, err = ex.Run(ctx, Command{Argv: []string{"/usr/bin/ip", "link", "show"}})
	if err != nil {
		t.Fatal(err)
	}
	recs := ex.Records()
	if len(recs) != 2 {
		t.Fatalf("want 2 records, got %d", len(recs))
	}
	if recs[1].Kind != "run" || recs[1].Argv[0] != "/usr/bin/ip" {
		t.Fatalf("bad record %+v", recs[1])
	}
}

func TestAllowlistRejectsShellAndRelative(t *testing.T) {
	ex := NewDryRun(t.TempDir())
	_, err := ex.Run(context.Background(), Command{Argv: []string{"sh", "-c", "id"}})
	if err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("want not allowed, got %v", err)
	}
	_, err = ex.Run(context.Background(), Command{Argv: []string{"/bin/sh", "-c", "id"}})
	if err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("shell must be rejected, got %v", err)
	}
	_, err = ex.Run(context.Background(), Command{Argv: []string{}})
	if err == nil {
		t.Fatal("empty argv must fail")
	}
}

func TestDryRunProbeReportsSimulated(t *testing.T) {
	ex := NewDryRun(t.TempDir())
	if ex.Mode() != ModeDryRun {
		t.Fatal("mode must be dry-run")
	}
}

// 白名单校验必须挡住所有"看起来无害"的绕过：元字符、路径穿越、非白名单绝对路径。
func TestAllowlistRejectsMetacharsAndTraversal(t *testing.T) {
	ex := NewDryRun(t.TempDir())
	ctx := context.Background()
	bad := [][]string{
		{"/usr/bin/ip", "link", "show; rm -rf /"},
		{"/usr/bin/ip", "link", "show|cat"},
		{"/usr/bin/ip", "addr", "add", "$(id)"},
		{"/usr/bin/ip", "addr", "add", "`id`"},
		{"/usr/bin/ip", "link", "show\n/usr/bin/ip"},
		{"/usr/bin/ip", "link", "show&"},
		{"/usr/bin/ip", "link", "show>out"},
		{"/usr/bin/ip", "link", "show(x)"},
		{"/usr/bin/../bin/sh", "-c", "id"}, // 穿越到 shell，base 仍是 sh
		{"/usr/local/bin/mytool", "run"},   // 绝对路径但不在白名单
		{"ip", "link", "show"},             // 相对路径
	}
	for _, argv := range bad {
		if _, err := ex.Run(ctx, Command{Argv: argv}); !errors.Is(err, ErrNotAllowed) {
			t.Fatalf("argv %q 必须被拒绝，got %v", argv, err)
		}
	}
	// 反面：合法 argv 必须通过（DryRun 不真正执行）。
	if _, err := ex.Run(ctx, Command{Argv: []string{"/usr/bin/ip", "link", "show"}}); err != nil {
		t.Fatalf("合法命令被误拒: %v", err)
	}
}

// DryRun.Run 必须记录 stdin 与注入的伪输出，且 Reset 清空记录。
func TestDryRunRunRecordsStdinAndInjectedOutput(t *testing.T) {
	ex := NewDryRun(t.TempDir())
	argv := []string{"/usr/bin/wg", "show", "wg0", "dump"}
	ex.SetRunOutput(argv, Result{Stdout: "privkey\tpubkey\t51820\toff\n", ExitCode: 0})

	res, err := ex.Run(context.Background(), Command{Argv: argv, Stdin: []byte("secret")})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Stdout, "51820") {
		t.Fatalf("注入输出未生效: %+v", res)
	}
	recs := ex.Records()
	if len(recs) != 1 || recs[0].Kind != "run" || recs[0].Stdin != "secret" {
		t.Fatalf("bad records %+v", recs)
	}
	ex.Reset()
	if n := len(ex.Records()); n != 0 {
		t.Fatalf("Reset 后应无记录，got %d", n)
	}
}

// Live.WriteFile 不得跟随符号链接写入：路径安全必须是可验证的，不是口号。
// 语义固定为"拒绝"（fail-closed），而不是"静默替换链接"——后者会让攻击面隐形。
func TestLiveWriteFileRejectsSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(dir, "outside.conf")
	if err := os.WriteFile(outside, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.conf")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}

	ex := NewLive()
	if _, err := ex.WriteFile(context.Background(), link, []byte("pwned"), 0o600); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("写入符号链接目标必须被拒绝，got %v", err)
	}
	if got, err := os.ReadFile(outside); err != nil || string(got) != "original" {
		t.Fatalf("链接目标被改写: %v %q", err, got)
	}
	fi, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("符号链接被替换成了普通文件")
	}
	// 已存在的普通文件可以正常覆盖（原子替换）。
	plain := filepath.Join(dir, "plain.conf")
	if _, err := ex.WriteFile(context.Background(), plain, []byte("v1"), 0o600); err != nil {
		t.Fatalf("普通文件写入失败: %v", err)
	}
	if _, err := ex.WriteFile(context.Background(), plain, []byte("v2"), 0o600); err != nil {
		t.Fatalf("普通文件覆盖失败: %v", err)
	}
	if got, err := os.ReadFile(plain); err != nil || string(got) != "v2" {
		t.Fatalf("覆盖结果不对: %v %q", err, got)
	}

	// 语义固定：只保护路径的最后一段；父目录按 POSIX 跟随软链接
	// （NAS 上 data_dir 常被软链到数据盘，拒绝父目录软链会让合法部署不可用）。
	linkDir := filepath.Join(dir, "linkdir")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := ex.WriteFile(context.Background(), filepath.Join(linkDir, "b.conf"), []byte("y"), 0o600); err != nil {
		t.Fatalf("父目录为软链接时应按 POSIX 跟随: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "b.conf")); err != nil || string(got) != "y" {
		t.Fatalf("写入未落到软链目标目录: %v %q", err, got)
	}
}

// Live 只接受绝对路径：相对路径会随进程 cwd 漂移，是"唯一副作用通道"的漏洞。
func TestLiveWriteFileRejectsRelativePath(t *testing.T) {
	ex := NewLive()
	if _, err := ex.WriteFile(context.Background(), "rel.conf", []byte("x"), 0o600); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("相对路径必须被拒绝，got %v", err)
	}
}

// DryRun 的 shadow 映射必须做目录逃逸防护：../ 规范化后不得跑到 root 之外。
func TestDryRunShadowCannotEscapeRoot(t *testing.T) {
	root := t.TempDir()
	ex := NewDryRun(root)

	// 常规映射：沙盒内绝对路径落在 root 之下。
	got, err := ex.shadow("/etc/fnosvpn/fnosvpn.conf")
	if err != nil {
		t.Fatalf("合法路径被拒: %v", err)
	}
	if want := filepath.Join(root, "etc/fnosvpn/fnosvpn.conf"); got != want {
		t.Fatalf("shadow = %q, want %q", got, want)
	}

	for _, in := range []string{
		"../../etc/passwd",
		"/../../etc/passwd",
		"../x",
		"..",
		"a/../../../../b",
		"/etc/../../../../etc/shadow",
		"....//....//etc/passwd",
	} {
		out, err := ex.shadow(in)
		if err != nil {
			continue // 直接拒绝也是合法语义
		}
		if !within(root, out) {
			t.Fatalf("%q 逃逸出 root: %q", in, out)
		}
	}

	// 端到端：写 "../../pwned.conf" 不得在 root 之外留下文件。
	if _, err := ex.WriteFile(context.Background(), "../../pwned.conf", []byte("x"), 0o600); err != nil {
		t.Fatalf("折叠进 root 的写入不应报错: %v", err)
	}
	outsideCandidate := filepath.Join(filepath.Dir(root), "pwned.conf")
	if _, err := os.Stat(outsideCandidate); err == nil {
		t.Fatalf("写到了 root 之外: %s", outsideCandidate)
	}
	if _, err := os.Stat(filepath.Join(root, "pwned.conf")); err != nil {
		t.Fatalf("应折叠进 root: %v", err)
	}
}

// Live.Run 语义：命令返回非零退出码不是 Go error（err=nil、Result.ExitCode!=0），
// 只有启动失败/超时才返回 err。后续 control 层据此判定"命令失败"。
func TestLiveRunNonZeroExitIsNotError(t *testing.T) {
	const killBin = "/usr/bin/kill"
	if _, err := os.Stat(killBin); err != nil {
		t.Skipf("%s 不存在，跳过退出码语义测试", killBin)
	}
	ex := NewLive()
	// 对不存在的 PID 发信号 0：kill 以非零退出码结束。
	res, err := ex.Run(context.Background(), Command{Argv: []string{killBin, "-0", "2147483647"}})
	if err != nil {
		t.Fatalf("非零退出码不得返回 error，got %v", err)
	}
	if res.ExitCode == 0 {
		t.Fatalf("期望非零退出码，got %+v", res)
	}
	if res.Stderr == "" {
		t.Fatalf("期望 stderr 有内容，got %+v", res)
	}
	// 注：不在这里验证"启动失败返回 err"分支——那需要一条白名单内但磁盘上不存在的
	// 绝对路径，而本机/CI 无法稳定构造，且任何真实白名单二进制都不该在测试里被执行。
}

// DryRun 会被 serve 的多个 goroutine 共享：记录/注入输出必须并发安全。
// 本机无 C 编译器，-race 跑不了，因此这条测试用并发压测兜底（配 mutex 设计）。
func TestDryRunConcurrentAccessIsSafe(t *testing.T) {
	ex := NewDryRun(t.TempDir())
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			path := filepath.Join("etc/fnosvpn", fmt.Sprintf("f%d.conf", i))
			if _, err := ex.WriteFile(ctx, path, []byte("x"), 0o600); err != nil {
				t.Errorf("WriteFile: %v", err)
				return
			}
			if _, err := ex.Run(ctx, Command{Argv: []string{"/usr/bin/ip", "link", "show"}}); err != nil {
				t.Errorf("Run: %v", err)
			}
			_ = ex.Records()
			ex.SetRunOutput([]string{"/usr/bin/ip", fmt.Sprint(i)}, Result{Stdout: "ok"})
		}(i)
	}
	wg.Wait()
	if n := len(ex.Records()); n != 16 {
		t.Fatalf("want 16 records (8 write + 8 run), got %d", n)
	}
}

// within 报告 target 是否位于 root 之内（含 root 本身）。
func within(root, target string) bool {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	targetAbs, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	if targetAbs == rootAbs {
		return true
	}
	return strings.HasPrefix(targetAbs, rootAbs+string(filepath.Separator))
}
