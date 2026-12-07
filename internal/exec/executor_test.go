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

// Live 只接受绝对路径；DryRun 必须同契约——否则 e2e 会"dry-run 绿、live 红"。
// 两个实现各跑一遍，证明契约一致。
func TestPathContractParity(t *testing.T) {
	ctx := context.Background()
	impls := map[string]Executor{
		"live":   NewLive(),
		"dryrun": NewDryRun(t.TempDir()),
	}
	for name, ex := range impls {
		for _, p := range []string{"rel.conf", "a/b.conf", ".", ".."} {
			if _, err := ex.WriteFile(ctx, p, []byte("x"), 0o600); !errors.Is(err, ErrUnsafePath) {
				t.Fatalf("%s: WriteFile(%q) 必须 ErrUnsafePath，got %v", name, p, err)
			}
			if _, err := ex.RemovePath(ctx, p, false); !errors.Is(err, ErrUnsafePath) {
				t.Fatalf("%s: RemovePath(%q) 必须 ErrUnsafePath，got %v", name, p, err)
			}
		}
	}
}

// M1：mode.Perm() 只取权限位——否则 fs.ModeSetuid|0o755 会静默产出 setuid-root 文件。
// 两个实现都要覆盖：DryRun 若与 Live 不同，e2e 就测不出这类差异。
func TestWriteFileStripsSpecialModeBits(t *testing.T) {
	ctx := context.Background()
	dry := NewDryRun(t.TempDir())
	dryPath := "/etc/fnosvpn/dry.conf"
	if _, err := dry.WriteFile(ctx, dryPath, []byte("x"), os.ModeSetuid|os.ModeSetgid|0o755); err != nil {
		t.Fatalf("dry-run 写入失败: %v", err)
	}
	dryReal, err := dry.shadow(dryPath)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSpecialBits(t, "dryrun", dryReal)

	live := NewLive()
	livePath := filepath.Join(t.TempDir(), "live.conf")
	if _, err := live.WriteFile(ctx, livePath, []byte("x"), os.ModeSetuid|os.ModeSetgid|0o755); err != nil {
		t.Fatalf("live 写入失败: %v", err)
	}
	assertNoSpecialBits(t, "live", livePath)
}

func assertNoSpecialBits(t *testing.T, name, path string) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		t.Fatalf("%s: 特殊权限位未被剥离: %v", name, fi.Mode())
	}
	if perm := fi.Mode().Perm(); perm != 0o755 {
		t.Fatalf("%s: 权限应为 0755，got %o", name, perm)
	}
}

// DryRun 的 shadow 映射必须做目录逃逸防护：
// 绝对路径里的 .. 规范化后不得跑到 root 之外。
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
		"/../../etc/passwd",
		"/etc/../../../../etc/shadow",
		"/../../../../../../etc/shadow",
		"/a/b/../../../../../../c",
		"/..",
		"/../..",
		"/....//....//etc/passwd",
	} {
		out, err := ex.shadow(in)
		if err != nil {
			continue // 直接拒绝也是合法语义
		}
		if !within(root, out) {
			t.Fatalf("%q 逃逸出 root: %q", in, out)
		}
	}

	// 端到端：绝对路径 + .. 不得在 root 之外留下文件。
	// 构造一条"若未收敛就会落到 root 同级目录"的路径，避免真的往 / 下写东西。
	outside := filepath.Join(filepath.Dir(root), "pwned.conf")
	escape := "/../../" + strings.TrimPrefix(outside, string(filepath.Separator))
	if _, err := ex.WriteFile(context.Background(), escape, []byte("x"), 0o600); err != nil {
		t.Fatalf("收敛进 root 的写入不应报错: %v", err)
	}
	if _, err := os.Stat(outside); err == nil {
		t.Fatalf("写到了 root 之外: %s", outside)
	}
	want := filepath.Join(root, strings.TrimPrefix(filepath.Clean(escape), string(filepath.Separator)))
	if _, err := os.Stat(want); err != nil {
		t.Fatalf("应收敛进 root（%s）: %v", want, err)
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

// buildEnv 是纯函数：固定基线不可被覆盖，注入类键一律丢弃。
func TestBuildEnvDropsInjectionAndKeepsFixedPATH(t *testing.T) {
	got := buildEnv(baseEnv, []string{
		"LD_PRELOAD=/tmp/x.so",
		"ld_preload=/tmp/y.so",
		"DYLD_INSERT_LIBRARIES=/tmp/z.dylib",
		"PATH=/evil",
		"HOME=/tmp",
		"TMPDIR=/var/tmp",
		"LANG=en_US.UTF-8",
		"IFS=,",
		"BASH_ENV=/tmp/b.sh",
		"ENV=/tmp/e.sh",
		"CDPATH=/tmp",
		"SHELL=/bin/sh",
		"GLOBIGNORE=*",
		"SSH_AUTH_SOCK=/tmp/agent",
		"TZ=UTC",
		"LC_ALL=C",
		"FOO=bar",
		"NOEQUALS",
		"=broken",
		"",
	})
	joined := strings.Join(got, "\n")

	// 1) 注入类键与未知键都不得出现（大小写不敏感地不出现）。
	for _, banned := range []string{
		"LD_PRELOAD", "ld_preload", "DYLD_", "IFS=", "BASH_ENV", "ENV=",
		"CDPATH", "SHELL=", "GLOBIGNORE", "SSH_AUTH_SOCK", "FOO=", "NOEQUALS",
	} {
		if strings.Contains(joined, banned) {
			t.Fatalf("环境里不应含 %q：%v", banned, got)
		}
	}

	// 2) 基线四项必须原样保留，且 PATH 只有一条（固定值优先，PATH=/evil 被丢）。
	for _, want := range baseEnv {
		if !containsString(got, want) {
			t.Fatalf("基线 %q 丢失：%v", want, got)
		}
	}
	if n := strings.Count(joined, "PATH="); n != 1 {
		t.Fatalf("PATH 必须恰好一条，got %d：%v", n, got)
	}
	if strings.Contains(joined, "/evil") {
		t.Fatalf("PATH 被改写：%v", got)
	}

	// 3) 白名单内、基线未定义的键可以补充。
	if !containsString(got, "TZ=UTC") || !containsString(got, "LC_ALL=C") {
		t.Fatalf("TZ/LC_ALL 应被接受：%v", got)
	}
	// 4) 无重复键。
	seen := map[string]bool{}
	for _, kv := range got {
		k, _, _ := strings.Cut(kv, "=")
		if seen[k] {
			t.Fatalf("重复键 %q：%v", k, got)
		}
		seen[k] = true
	}
	// 5) 空 base 也不报错、不 panic。
	if out := buildEnv(nil, []string{"LD_PRELOAD=/x"}); len(out) != 0 {
		t.Fatalf("空 base 下不得凭空产生条目：%v", out)
	}
}

// 命令环境不得继承 fnosvpn 自身环境（LD_PRELOAD 会以 root 加载任意代码）。
func TestRunDoesNotInheritParentEnv(t *testing.T) {
	t.Setenv("LD_PRELOAD", "/tmp/inherited.so")
	t.Setenv("FNOS_LEAK", "1")
	t.Setenv("PATH", "/evil-inherited")

	ex := NewDryRun(t.TempDir())
	argv := []string{"/usr/bin/ip", "link", "show"}
	if _, err := ex.Run(context.Background(), Command{
		Argv: argv,
		Env:  []string{"LD_PRELOAD=/tmp/injected.so", "PATH=/evil", "TZ=UTC"},
	}); err != nil {
		t.Fatal(err)
	}
	rec := ex.Records()[0]
	joined := strings.Join(rec.Env, "\n")
	for _, banned := range []string{"LD_PRELOAD", "inherited.so", "injected.so", "FNOS_LEAK", "/evil"} {
		if strings.Contains(joined, banned) {
			t.Fatalf("父环境/注入泄漏了 %q：%v", banned, rec.Env)
		}
	}
	if !containsString(rec.Env, baseEnv[0]) {
		t.Fatalf("PATH 必须是固定值：%v", rec.Env)
	}
	if !containsString(rec.Env, "TZ=UTC") {
		t.Fatalf("TZ 应被接受：%v", rec.Env)
	}
}

// newCmd 是"最终进程配置"的可测接缝：无 gcc 环境造不出"父进程 spawn 子进程并持有
// stdout"的真实场景，因此这里断言配置本身——WaitDelay 已设（防管道泄漏永久阻塞）、
// Setpgid 已设（取消时能整组杀掉，不留孤儿）、Cancel 在 Process==nil 时安全返回。
func TestNewCmdSetsWaitDelayAndProcessGroup(t *testing.T) {
	ec, cctx, cancel := newCmd(context.Background(), Command{
		Argv: []string{"/usr/bin/ip", "link", "show"},
		Env:  []string{"LD_PRELOAD=/tmp/x.so", "PATH=/evil"},
	})
	defer cancel()

	if ec.WaitDelay != cmdWaitDelay {
		t.Fatalf("WaitDelay = %v, want %v", ec.WaitDelay, cmdWaitDelay)
	}
	if ec.SysProcAttr == nil || !ec.SysProcAttr.Setpgid {
		t.Fatalf("必须设置独立进程组：%+v", ec.SysProcAttr)
	}
	if ec.Cancel == nil {
		t.Fatal("必须自定义 Cancel（整组 SIGKILL）")
	}
	// 环境：不继承、注入被丢、PATH 固定。
	joined := strings.Join(ec.Env, "\n")
	if strings.Contains(joined, "LD_PRELOAD") || strings.Contains(joined, "/evil") {
		t.Fatalf("环境未净化：%v", ec.Env)
	}
	if !containsString(ec.Env, baseEnv[0]) {
		t.Fatalf("PATH 必须是固定值：%v", ec.Env)
	}
	// 超时上下文已建立（ctx 可取消）。
	if cctx == nil || cctx.Err() != nil {
		t.Fatalf("ctx 应处于未结束状态：%v", cctx)
	}
	// Process 尚未启动 → Cancel 必须返回 os.ErrProcessDone 而不是 panic。
	if err := ec.Cancel(); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("未启动时 Cancel 应返回 os.ErrProcessDone，got %v", err)
	}
}

// DryRun 会被 serve 的多个 goroutine 共享：记录/注入输出必须并发安全。
// 本机无 C 编译器，-race 跑不了，因此这条测试用并发压测兜底（配 mutex 设计）。
func TestDryRunConcurrentAccessIsSafe(t *testing.T) {
	root := t.TempDir()
	ex := NewDryRun(root)
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			path := filepath.Join(root, "etc", "fnosvpn", fmt.Sprintf("f%d.conf", i))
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

func containsString(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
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

// N5：`Command.AcceptExitCodes` + `AcceptStderr` 是"幂等删除"的唯一通道。
//
// 两条必须同时成立才放过：退出码在名单里、且 stderr 命中 AcceptStderr。
// 为什么不能只看退出码：iproute2 把 ESRCH（本来就没有）与 EPERM（没权限）都映射成 2，
// 只按码放过会把"没删掉"当成"删过了"——残留路由继续把流量引进死隧道。
func TestAcceptExitCodesRequiresMatchingStderr(t *testing.T) {
	root := t.TempDir()
	ex := NewDryRun(root)
	cmd := Command{
		Argv:            []string{"/usr/sbin/ip", "-4", "route", "del", "192.168.50.0/24", "dev", "fnv-wg1", "table", "main"},
		AcceptExitCodes: []int{2},
		AcceptStderr:    []string{"No such", "Cannot find"},
	}

	// ① 已消失：rc=2 + "No such process" ⇒ 被接受（ExitCode 归一 0，真码留档）。
	ex.SetRunOutput(cmd.Argv, Result{ExitCode: 2, Stderr: "RTNETLINK answers: No such process"})
	res, err := ex.Run(context.Background(), cmd)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Tolerated || res.ExitCode != 0 || res.RawExitCode != 2 {
		t.Fatalf("absent route must be tolerated: %+v", res)
	}

	// ② 没权限：同码 2 但 stderr 不同 ⇒ **不许**被接受。
	ex.SetRunOutput(cmd.Argv, Result{ExitCode: 2, Stderr: "RTNETLINK answers: Operation not permitted"})
	res, err = ex.Run(context.Background(), cmd)
	if err != nil {
		t.Fatal(err)
	}
	if res.Tolerated || res.ExitCode != 2 {
		t.Fatalf("permission error must stay a failure: %+v", res)
	}

	// ③ 码不在名单（例如 1）⇒ 不接受，即使 stderr 命中。
	ex.SetRunOutput(cmd.Argv, Result{ExitCode: 1, Stderr: "Cannot find device"})
	if res, _ = ex.Run(context.Background(), cmd); res.Tolerated || res.ExitCode != 1 {
		t.Fatalf("unlisted exit code must stay a failure: %+v", res)
	}

	// ④ 没有容错配置的普通命令：rc=2 一律失败（默认行为不变）。
	plain := Command{Argv: []string{"/usr/sbin/ip", "-4", "route", "replace", "192.168.50.0/24", "dev", "fnv-wg1", "table", "main"}}
	ex.SetRunOutput(plain.Argv, Result{ExitCode: 2, Stderr: "RTNETLINK answers: No such process"})
	if res, _ = ex.Run(context.Background(), plain); res.Tolerated || res.ExitCode != 2 {
		t.Fatalf("commands without AcceptExitCodes must not tolerate failures: %+v", res)
	}
}
