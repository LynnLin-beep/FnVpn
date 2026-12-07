package netctl

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fnosvpn/fnosvpn/internal/exec"
)

const sample = "table inet fnosvpn {\n\tchain mark_out {\n\t}\n}\n"

// 测试用的固定 runDir：argv 里的路径必须稳定，黄金文件才能逐行比对。
const testRunDir = "/var/lib/fnosvpn/run"

const (
	sampleNftList = "table inet fnosvpn {\n\tchain mark_out {\n\t}\n}\n"
	sampleIPRules = "0:\tfrom all lookup local\n9900:\tfrom all to 127.0.0.0/8 lookup main\n32766:\tfrom all lookup main\n"
	sampleRoute   = "default dev fnv-wg0 table 1001\n"
)

// loader 构造一个快照目录落在 DryRun 影子根之内的装载器：
// 影子根里的绝对路径不再被重定向，测试可以直接把落盘文件读回来逐字节比对。
func loader(t *testing.T) (*Loader, *exec.DryRun, string) {
	t.Helper()
	root := t.TempDir()
	ex := exec.NewDryRun(root)
	return NewLoader(ex, testRunDir).WithSnapshotDir(filepath.Join(root, "snap")), ex, root
}

// runLines 返回本次测试里真正下发的命令（按执行顺序）。
func runLines(ex *exec.DryRun) []string {
	var got []string
	for _, r := range ex.Records() {
		if r.Kind == "run" {
			got = append(got, strings.Join(r.Argv, " "))
		}
	}
	return got
}

func goldenText(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "golden", name))
	if err != nil {
		t.Fatalf("golden %s: %v", name, err)
	}
	return string(b)
}

// assertSequence 逐行比对命令序列（顺序即语义，不能排序后再比）。
func assertSequence(t *testing.T, ex *exec.DryRun, golden string) {
	t.Helper()
	got := strings.Join(runLines(ex), "\n") + "\n"
	want := goldenText(t, golden)
	if got != want {
		t.Fatalf("--- got ---\n%s--- want ---\n%s", got, want)
	}
}

// 装载必须恰好三条命令：快照(list) → 预检(-c -f) → 装载(-f)，且顺序固定。
func TestLoadOrderAndAtomicy(t *testing.T) {
	l, ex, root := loader(t)
	// 第一次 list 表示「表不存在」。
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{ExitCode: 1, Stderr: "No such file or directory"})
	if _, err := l.Load(context.Background(), sample); err != nil {
		t.Fatal(err)
	}
	assertSequence(t, ex, "apply_sequence_nft_ok.txt")
	// 规则集文本落盘在影子根下（DryRun），且内容逐字节一致。
	var written bool
	for _, r := range ex.Records() {
		if r.Kind == "write" && r.Path == RulesetPath(testRunDir) {
			written = true
		}
	}
	if !written {
		t.Fatalf("ruleset not written; root=%s records=%d", root, len(ex.Records()))
	}
}

// 成功路径不得产生多余命令（黄金文件已经覆盖三种，这里是"零多余"的直接断言）：
// 一次装载 = list + check + commit，没有 rollback、没有 ip 操作。
func TestLoadSuccessHasNoExtraCommands(t *testing.T) {
	l, ex, _ := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{Stdout: sampleNftList})
	rct, err := l.Load(context.Background(), sample)
	if err != nil {
		t.Fatal(err)
	}
	if !rct.Checked || rct.Path != RulesetPath(testRunDir) {
		t.Fatalf("receipt: %+v", rct)
	}
	if !rct.Before.Existed {
		t.Fatalf("snapshot must record the existing table: %+v", rct.Before)
	}
	if got := len(runLines(ex)); got != 3 {
		t.Fatalf("want exactly 3 commands, got %d: %v", got, runLines(ex))
	}
	for _, line := range runLines(ex) {
		if strings.Contains(line, ".rollback") {
			t.Fatalf("success path must not issue rollback: %v", runLines(ex))
		}
	}
}

// 规则集内容必须逐字节落到 ruleset.nft（DropRun 的影子路径 = root + 原绝对路径）。
func TestLoadWritesRulesetBytes(t *testing.T) {
	l, ex, root := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{ExitCode: 1, Stderr: "No such file or directory"})
	if _, err := l.Load(context.Background(), sample); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(root, "var", "lib", "fnosvpn", "run", "ruleset.nft"))
	if err != nil {
		t.Fatalf("ruleset.nft: %v", err)
	}
	if string(b) != sample {
		t.Fatalf("ruleset bytes differ:\n got %q\nwant %q", b, sample)
	}
}

// 预检失败 → 不装载；表本来不存在 ⇒ 没有可回滚的东西（错误串必须说清，不谎称已回滚）。
func TestLoadStopsWhenCheckFails(t *testing.T) {
	l, ex, _ := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{ExitCode: 1, Stderr: "No such file or directory"})
	ex.SetRunOutput([]string{"/usr/sbin/nft", "-c", "-f", RulesetPath(testRunDir)},
		exec.Result{ExitCode: 1, Stderr: "syntax error"})
	_, err := l.Load(context.Background(), sample)
	if !errors.Is(err, ErrLoadFailed) {
		t.Fatalf("want ErrLoadFailed, got %v", err)
	}
	if !strings.Contains(err.Error(), "syntax error") {
		t.Fatalf("check stderr must be carried verbatim: %v", err)
	}
	if !strings.Contains(err.Error(), "no rollback") {
		t.Fatalf("error must state that nothing was rolled back: %v", err)
	}
	if errors.Is(err, ErrRollbackFailed) {
		t.Fatalf("must not claim a failed rollback: %v", err)
	}
	assertSequence(t, ex, "apply_sequence_nft_check_fail_absent.txt")
}

// 预检失败但这个表**原本存在** ⇒ 依然按快照回滚（契约：任何一步失败都按快照恢复）。
func TestLoadRollsBackAfterCheckFailureWhenTableExisted(t *testing.T) {
	l, ex, _ := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{Stdout: sampleNftList})
	ex.SetRunOutput([]string{"/usr/sbin/nft", "-c", "-f", RulesetPath(testRunDir)},
		exec.Result{ExitCode: 1, Stderr: "syntax error"})
	_, err := l.Load(context.Background(), sample)
	if !errors.Is(err, ErrLoadFailed) {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(err.Error(), "rolled back to snapshot") {
		t.Fatalf("error must say it rolled back: %v", err)
	}
	assertSequence(t, ex, "apply_sequence_nft_check_fail_rollback.txt")
}

// 装载失败 → 用快照文本回滚（`nft -f` 一份恢复文件，绝不重装那份坏文件）。
func TestLoadRollsBackWithSnapshot(t *testing.T) {
	l, ex, _ := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{Stdout: sampleNftList})
	ex.SetRunOutput([]string{"/usr/sbin/nft", "-f", RulesetPath(testRunDir)},
		exec.Result{ExitCode: 1, Stderr: "boom"})
	if _, err := l.Load(context.Background(), sample); !errors.Is(err, ErrLoadFailed) {
		t.Fatalf("got %v", err)
	}
	assertSequence(t, ex, "apply_sequence_nft_load_fail_rollback.txt")
}

// 回滚失败必须**单独标记**（ErrRollbackFailed 同时成立），绝不谎称已回滚。
func TestLoadRollbackFailureIsMarked(t *testing.T) {
	l, ex, _ := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{Stdout: sampleNftList})
	ex.SetRunOutput([]string{"/usr/sbin/nft", "-f", RulesetPath(testRunDir)},
		exec.Result{ExitCode: 1, Stderr: "boom"})
	ex.SetRunOutput([]string{"/usr/sbin/nft", "-f", rulesetRollbackPath()},
		exec.Result{ExitCode: 1, Stderr: "restore blew up"})
	_, err := l.Load(context.Background(), sample)
	if !errors.Is(err, ErrLoadFailed) {
		t.Fatalf("original error must stay detectable: %v", err)
	}
	if !errors.Is(err, ErrRollbackFailed) {
		t.Fatalf("rollback failure must be marked with ErrRollbackFailed: %v", err)
	}
	if !strings.Contains(err.Error(), "restore blew up") {
		t.Fatalf("rollback cause must be carried: %v", err)
	}
	if strings.Contains(err.Error(), "rolled back to snapshot") {
		t.Fatalf("must not claim a successful rollback: %v", err)
	}
}

func rulesetRollbackPath() string { return RulesetPath(testRunDir) + ".rollback" }

// DryRun 未注入输出 ⇒ 快照状态是「未观测」，不得当成「表不存在」。
func TestSnapshotUnobservedInDryRun(t *testing.T) {
	l, ex, _ := loader(t)
	snap, err := l.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap.Existed {
		t.Fatal("unobserved snapshot must not claim the table exists")
	}
	if !snap.Unobserved {
		t.Fatal("snapshot must be marked unobserved")
	}
	_ = ex
}

// 权限不足（EPERM）同样是「未观测」，不能读成「表不存在」——否则回滚会跳过恢复。
func TestSnapshotPermissionDeniedIsUnobserved(t *testing.T) {
	l, ex, _ := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{ExitCode: 1, Stderr: "Error: Could not process rule: Operation not permitted"})
	snap, err := l.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap.Existed || !snap.Unobserved {
		t.Fatalf("permission failure must be unobserved: %+v", snap)
	}
}

// 未观测的快照 ⇒ Restore 什么都不做（硬猜一个状态再覆盖会抹掉用户的规则）。
func TestRestoreSkipsUnobservedSnapshot(t *testing.T) {
	l, ex, _ := loader(t)
	if err := l.Restore(context.Background(), Snapshot{Unobserved: true}); err != nil {
		t.Fatal(err)
	}
	if got := runLines(ex); len(got) != 0 {
		t.Fatalf("restore of an unobserved snapshot must issue nothing: %v", got)
	}
}

// 快照状态：nft 文本 + ip 规则 + 我方路由表，三样都要落盘到**注入的**目录。
func TestSnapshotStateWritesInjectedDir(t *testing.T) {
	l, ex, root := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{Stdout: sampleNftList})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "rule", "show"}, exec.Result{Stdout: sampleIPRules})
	for _, table := range []string{"1001", "1002"} {
		ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "show", "table", table},
			exec.Result{Stdout: strings.ReplaceAll(sampleRoute, "1001", table)})
	}
	// 表号乱序 + 重复，验证归一（升序去重）后命令顺序稳定。
	snap, err := l.SnapshotState(context.Background(), []int{1002, 1001, 1001})
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Observed() {
		t.Fatalf("all inputs injected, state must be observed: %+v", snap)
	}
	if !snap.Nft.Existed || !snap.Rules.Observed {
		t.Fatalf("snapshot: %+v", snap)
	}
	if n := len(snap.Rules.Rules); n == 0 {
		t.Fatalf("ip rules must be parsed: %+v", snap.Rules)
	}
	assertSequence(t, ex, "apply_sequence_snapshot_ok.txt")

	dir := filepath.Join(root, "snap")
	for name, want := range map[string]string{
		"nft.txt":        sampleNftList,
		"iprule.txt":     sampleIPRules,
		"route-1001.txt": "default dev fnv-wg0 table 1001\n",
		"route-1002.txt": "default dev fnv-wg0 table 1002\n",
	} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("snapshot file %s: %v", name, err)
		}
		if string(b) != want {
			t.Fatalf("%s: got %q want %q", name, b, want)
		}
	}
}

// 未观测时**不落盘**（空文件会让后来者把「未知」读成「空规则集」）。
func TestSnapshotStateUnobservedWritesNothing(t *testing.T) {
	l, ex, root := loader(t)
	snap, err := l.SnapshotState(context.Background(), []int{1001})
	if err != nil {
		t.Fatal(err)
	}
	if snap.Observed() {
		t.Fatalf("dry-run without injection must be unobserved: %+v", snap)
	}
	entries, err := os.ReadDir(filepath.Join(root, "snap"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("unobserved snapshot must not write files, dir has %d entries", len(entries))
	}
	for _, r := range ex.Records() {
		if r.Kind == "write" {
			t.Fatalf("unobserved snapshot must not write: %+v", r)
		}
	}
}

// ip rule show 非零退出（且不是「不存在」）⇒ fail-closed：读不到现状就不许继续变更。
func TestSnapshotStateFailsClosedWhenRuleShowFails(t *testing.T) {
	l, ex, _ := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "rule", "show"},
		exec.Result{ExitCode: 2, Stderr: "RTNETLINK answers: Operation not permitted"})
	if _, err := l.SnapshotState(context.Background(), nil); !errors.Is(err, ErrLoadFailed) {
		t.Fatalf("want ErrLoadFailed, got %v", err)
	}
}
