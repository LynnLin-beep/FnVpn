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
	// sampleNftList 是 `nft list table inet fnosvpn` 的真实输出形态（也正是可重放脚本的主体）。
	sampleNftList = "table inet fnosvpn {\n\tchain mark_out {\n\t}\n}\n"

	// 变更前的 ip 规则（JSON 形态）：只有系统条目，没有我方的守卫/打标规则。
	sampleRulesJSON = `[{"priority":0,"src":"all","table":"local"},` +
		`{"priority":32766,"src":"all","table":"main"}]`

	// 变更前我方表 1001 的路由（JSON 形态，带 via/prefsrc/metric —— 回滚必须逐字段还原）。
	sampleRoutesJSON = `[{"dst":"default","gateway":"10.0.0.1","dev":"fnv-wg0",` +
		`"prefsrc":"10.181.0.2","metric":100,"table":1001}]`

	sampleRouteGetOK     = "1.1.1.1 dev fnv-wg1 table 1001 src 10.181.0.2 mark 0x5601 uid 0"
	sampleRouteGetMgmtOK = "local 192.168.10.133 dev lo table local src 192.168.10.133 uid 0"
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

// firstExecutableLine 返回脚本里第一条非注释、非空行（nft 会跳过 # 注释与空行）。
func firstExecutableLine(script string) string {
	for _, ln := range strings.Split(script, "\n") {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		return t
	}
	return ""
}

// 装载必须恰好三条命令：快照(list) → 预检(-c -f) → 装载(-f)，且顺序固定。
func TestLoadOrderAndAtomicy(t *testing.T) {
	l, ex, root := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{ExitCode: 1, Stderr: "No such file or directory"})
	if _, err := l.Load(context.Background(), sample); err != nil {
		t.Fatal(err)
	}
	assertSequence(t, ex, "apply_sequence_nft_ok.txt")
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

// 成功路径不得产生多余命令：一次装载 = list + check + commit，没有 rollback、没有 delete。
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
		if strings.Contains(line, ".rollback") || strings.Contains(line, "delete table") {
			t.Fatalf("success path must not issue rollback/delete: %v", runLines(ex))
		}
	}
}

// 规则集内容必须逐字节落到 ruleset.nft（DryRun 的影子路径 = root + 原绝对路径）。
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

// 预检失败 → 不回滚、不提交；错误串带 `precheck failed` 前缀与完整 stderr（C3）。
func TestLoadPrecheckFailureDoesNotRollBack(t *testing.T) {
	l, ex, _ := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{ExitCode: 1, Stderr: "No such file or directory"})
	ex.SetRunOutput([]string{"/usr/sbin/nft", "-c", "-f", RulesetPath(testRunDir)},
		exec.Result{ExitCode: 1, Stderr: "syntax error\n  line 3: unexpected '}'"})
	_, err := l.Load(context.Background(), sample)
	if !errors.Is(err, ErrLoadFailed) {
		t.Fatalf("want ErrLoadFailed, got %v", err)
	}
	if !strings.Contains(err.Error(), "precheck failed") {
		t.Fatalf("error must be prefixed with `precheck failed`: %v", err)
	}
	if !strings.Contains(err.Error(), "line 3: unexpected") {
		t.Fatalf("check stderr must be carried verbatim (no truncation): %v", err)
	}
	if errors.Is(err, ErrRollbackFailed) {
		t.Fatalf("a failed precheck must not report a rollback: %v", err)
	}
	assertSequence(t, ex, "apply_sequence_nft_check_fail_absent.txt")
}

// 预检失败即使表**原本存在**也不回滚：内核从未被触碰（C3，覆盖旧行为）。
func TestLoadPrecheckFailureNeverRollsBackEvenIfTableExisted(t *testing.T) {
	l, ex, _ := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{Stdout: sampleNftList})
	ex.SetRunOutput([]string{"/usr/sbin/nft", "-c", "-f", RulesetPath(testRunDir)},
		exec.Result{ExitCode: 1, Stderr: "syntax error"})
	if _, err := l.Load(context.Background(), sample); !errors.Is(err, ErrLoadFailed) {
		t.Fatalf("got %v", err)
	}
	assertSequence(t, ex, "apply_sequence_nft_check_fail_absent.txt")
}

// 提交失败 → 先 `nft delete table` 再 `nft -f <快照脚本>`（C1：两步，都走 Executor）。
func TestLoadRollsBackWithSnapshot(t *testing.T) {
	l, ex, _ := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{Stdout: sampleNftList})
	ex.SetRunOutput([]string{"/usr/sbin/nft", "-f", RulesetPath(testRunDir)},
		exec.Result{ExitCode: 1, Stderr: "boom"})
	_, err := l.Load(context.Background(), sample)
	if !errors.Is(err, ErrLoadFailed) {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(err.Error(), "rolled back to snapshot") {
		t.Fatalf("error must say it rolled back: %v", err)
	}
	assertSequence(t, ex, "apply_sequence_nft_load_fail_rollback.txt")
}

// 快照脚本必须能在「表已存在」时重放：先 delete 再 load，缺一不可（C1）。
func TestRollbackScriptIsReplayableAfterDelete(t *testing.T) {
	l, ex, root := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{Stdout: sampleNftList})
	ex.SetRunOutput([]string{"/usr/sbin/nft", "-f", RulesetPath(testRunDir)},
		exec.Result{ExitCode: 1, Stderr: "boom"})
	if _, err := l.Load(context.Background(), sample); !errors.Is(err, ErrLoadFailed) {
		t.Fatal(err)
	}
	// 回滚脚本：首个有效行就是表声明（不是 `add`/空片段），且带来源注释头。
	b, err := os.ReadFile(filepath.Join(root, "var", "lib", "fnosvpn", "run", "ruleset.nft.rollback"))
	if err != nil {
		t.Fatalf("rollback script: %v", err)
	}
	script := string(b)
	if !strings.HasPrefix(script, "# fnosvpn rollback snapshot") {
		t.Fatalf("rollback script must carry a provenance header:\n%s", script)
	}
	if got := firstExecutableLine(script); got != "table inet fnosvpn {" {
		t.Fatalf("first executable line = %q, want %q:\n%s", got, "table inet fnosvpn {", script)
	}
	// 注释头里的 replay 说明会提到 delete table；这里只校验**可执行行**不含 delete。
	for _, ln := range strings.Split(script, "\n") {
		tok := strings.TrimSpace(ln)
		if tok == "" || strings.HasPrefix(tok, "#") {
			continue
		}
		if strings.HasPrefix(tok, "delete ") {
			t.Fatalf("snapshot script must not delete (delete is step 1, separately):\n%s", script)
		}
	}
}

// 快照「此前没有我们的表」时，回滚只执行 delete table（ExpectAbsent），不喂空文件（C1③）。
func TestRestoreDeletesTableWhenSnapshotAbsent(t *testing.T) {
	l, ex, root := loader(t)
	if err := l.Restore(context.Background(), Snapshot{Existed: false}); err != nil {
		t.Fatal(err)
	}
	assertSequence(t, ex, "apply_sequence_restore_absent.txt")
	for _, r := range ex.Records() {
		if r.Kind == "write" {
			t.Fatalf("absent snapshot must not write a replay file: %+v", r)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "var", "lib", "fnosvpn", "run", "ruleset.nft.rollback")); err == nil {
		t.Fatal("absent snapshot must not produce a replay file")
	}
}

// delete table 的 ExpectAbsent 同样必须匹配 stderr：权限类失败不许当「已删除」。
func TestRestoreDeleteTablePermissionDeniedFails(t *testing.T) {
	l, ex, _ := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "delete", "table", "inet", "fnosvpn"},
		exec.Result{ExitCode: 1, Stderr: "Error: Could not process rule: Operation not permitted"})
	if err := l.Restore(context.Background(), Snapshot{Existed: false}); err == nil {
		t.Fatal("EPERM on delete table must be an error, not a silent success")
	}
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

// 输出拿到但拼不出可重放脚本（首行不是我们的表声明）⇒ 未观测（C1：不可重放不是基线）。
func TestSnapshotNonReplayableOutputIsUnobserved(t *testing.T) {
	l, ex, _ := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{Stdout: "No, this is not a ruleset\n"})
	snap, err := l.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap.Existed || !snap.Unobserved {
		t.Fatalf("non-replayable output must be unobserved: %+v", snap)
	}
	// 原始输出仍要留存（审计/排障用），但它**不能**被当成可重放脚本。
	if snap.Raw != "No, this is not a ruleset\n" || snap.Text != "" {
		t.Fatalf("raw text must be kept for audit, Text must stay empty: %+v", snap)
	}
}

// 未观测的快照 ⇒ Restore 什么都不做（盲删表是危险操作）。
func TestRestoreSkipsUnobservedSnapshot(t *testing.T) {
	l, ex, _ := loader(t)
	if err := l.Restore(context.Background(), Snapshot{Unobserved: true}); err != nil {
		t.Fatal(err)
	}
	if got := runLines(ex); len(got) != 0 {
		t.Fatalf("restore of an unobserved snapshot must issue nothing: %v", got)
	}
}

// 快照状态：nft 脚本 + ip 规则（结构化 JSON）+ 我方路由表，三样都要落盘到**注入的**目录。
func TestSnapshotStateWritesInjectedDir(t *testing.T) {
	l, ex, root := loader(t)
	injectSnapshotReads(t, ex)
	// 表号乱序 + 重复，验证归一（升序去重）后命令顺序稳定。
	snap, err := l.SnapshotState(context.Background(), []int{1002, 1001, 1001})
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Observed() {
		t.Fatalf("all inputs injected, state must be observed: %+v", snap)
	}
	if !snap.Nft.Existed || !snap.Rules.Observed || !snap.Rules.JSON {
		t.Fatalf("snapshot: %+v", snap)
	}
	if len(snap.Rules.Rules) != 2 {
		t.Fatalf("ip rules must be parsed: %+v", snap.Rules.Rules)
	}
	assertSequence(t, ex, "apply_sequence_snapshot_ok.txt")

	dir := filepath.Join(root, "snap")
	nft, err := os.ReadFile(filepath.Join(dir, "nft.txt"))
	if err != nil {
		t.Fatalf("nft.txt: %v", err)
	}
	// 快照落盘的是**可重放脚本**：首个有效行是表声明，原样输出不会被直接喂给 nft。
	if got := firstExecutableLine(string(nft)); got != "table inet fnosvpn {" {
		t.Fatalf("nft.txt first executable line = %q", got)
	}
	if got := readFile(t, RulesSnapFileJSON(dir)); got != sampleRulesJSON {
		t.Fatalf("rules.json = %q", got)
	}
	if got := readFile(t, RouteSnapFileJSON(dir, 1001)); got != `[{"dst":"default","dev":"fnv-wg0","table":1001}]` {
		t.Fatalf("routes-1001.json = %q", got)
	}
	if _, err := os.Stat(RouteSnapFileJSON(dir, 1002)); err != nil {
		t.Fatalf("routes-1002.json: %v", err)
	}
	// 结构化路径不该留下文本快照（否则会让人以为走了回退）。
	if _, err := os.Stat(RulesSnapFileText(dir)); err == nil {
		t.Fatal("JSON path must not also write rules.txt")
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return string(b)
}

// injectSnapshotReads 注入「变更前」的三项观测（全部走 `-j` 结构化路径）。
func injectSnapshotReads(t *testing.T, ex *exec.DryRun) {
	t.Helper()
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{Stdout: sampleNftList})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "-j", "rule", "show"},
		exec.Result{Stdout: sampleRulesJSON})
	for _, table := range []string{"1001", "1002"} {
		ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "-j", "route", "show", "table", table},
			exec.Result{Stdout: `[{"dst":"default","dev":"fnv-wg0","table":` + table + `}]`})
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
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "-j", "rule", "show"},
		exec.Result{ExitCode: 2, Stderr: "Option \"-j\" is unknown"})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "rule", "show"},
		exec.Result{ExitCode: 2, Stderr: "RTNETLINK answers: Operation not permitted"})
	if _, err := l.SnapshotState(context.Background(), nil); !errors.Is(err, ErrLoadFailed) {
		t.Fatalf("want ErrLoadFailed, got %v", err)
	}
}

// `-j` 不可用 ⇒ 回退文本解析，并在快照上标注 Fallback（字段可能不全，不许静默）。
func TestRulesTextFallbackIsMarked(t *testing.T) {
	l, ex, root := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{ExitCode: 1, Stderr: "No such file or directory"})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "-j", "rule", "show"},
		exec.Result{ExitCode: 2, Stderr: `Option "-j" is unknown`})
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "rule", "show"},
		exec.Result{Stdout: "10001:\tfrom 192.168.10.0/24 fwmark 0x5601/0xffff lookup 1001\n"})
	snap, err := l.SnapshotState(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Rules.Observed || !snap.Rules.Fallback || snap.Rules.JSON {
		t.Fatalf("fallback must be marked: %+v", snap.Rules)
	}
	if len(snap.Rules.Rules) != 1 || snap.Rules.Rules[0].From != "192.168.10.0/24" {
		t.Fatalf("text fallback must keep `from`: %+v", snap.Rules.Rules)
	}
	if _, err := os.Stat(RulesSnapFileText(filepath.Join(root, "snap"))); err != nil {
		t.Fatalf("fallback snapshot must be written as rules.txt: %v", err)
	}
	// 回退路径的风险必须能被上层看见（不许静默降级）。
	risks := snap.Risks()
	if len(risks) != 1 || !strings.Contains(risks[0], "ip -j unavailable") {
		t.Fatalf("fallback risk must be reported: %v", risks)
	}
}
