package netctl

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/exec"
	"github.com/fnosvpn/fnosvpn/internal/policy"
)

// 快照文件的命名是**调用方可以读的契约**（排障/审计/事后取证都靠它），改动需同步文档。
const (
	nftSnapFile   = "nft.txt"
	rulesSnapFile = "iprule.txt"
)

// RouteSnapFile 返回某张路由表的快照文件路径。
//
// 表名进文件名（而不是一个合并的大文件）：回滚时按表逐条恢复，单表解析失败不应该
// 让其它表的恢复一起失效。
func RouteSnapFile(dir string, table int) string {
	return path.Join(dir, "route-"+strconv.Itoa(table)+".txt")
}

// RuleSnapshot 是 `ip -4 rule show` 的观测结果。
//
// Observed=false 表示**没有拿到真实观测**（DryRun 未注入 / 命令异常）。它与「一条规则
// 都没有」是两件事：前者不能据此删规则，后者可以。
type RuleSnapshot struct {
	Text     string
	Rules    []policy.ExistingRule
	Observed bool
}

// TableRouteSnapshot 是 `ip -4 route show table <n>` 的观测结果。
//
// 观测语义（与 RuleSnapshot 同构，但有一处必要的补充）：
//
//	Live 模式：rc=0 即 observed（空输出 = 该表确实没有路由）；
//	DryRun  ：rc=0 **且** stdout 非空才算 observed —— DryRun 未注入时也是 rc=0 + 空输出，
//	          若不区分，我们会把「什么都没看到」读成「表是空的」，回滚随即删掉用户的路由。
type TableRouteSnapshot struct {
	Table    int
	Text     string
	Observed bool
}

// StateSnapshot 是「一次变更前」的完整现状：nft 表文本 + ip 规则 + 我方路由表文本。
//
// 为什么三样都要：回滚的目标是「规则集、ip rule、ip route 都回到变更前」。
// 只存 nft 文本，ip 规则留在新状态 ⇒ mark 仍指向我们的表，而表已被换回旧内容，
// 数据面会走进一条旧表里不存在的路由（黑洞）。
type StateSnapshot struct {
	Nft         Snapshot
	Rules       RuleSnapshot
	Routes      []TableRouteSnapshot
	Dir         string
	CollectedAt time.Time
}

// Observed 报告这份状态是否全部拿到了真实观测。
//
// 用途：上层在「未观测」时不得声称「已收敛/无残留」（见 spec §17「状态语义不撒谎」）。
func (s StateSnapshot) Observed() bool {
	if s.Nft.Unobserved {
		return false
	}
	if !s.Rules.Observed {
		return false
	}
	for _, r := range s.Routes {
		if !r.Observed {
			return false
		}
	}
	return true
}

// SnapshotState 取「变更前」的完整现状，并把观测到的文本落盘到注入的快照目录。
//
// 顺序：nft 表 → ip 规则 → 每张我方路由表（表号升序、去重）。顺序固定是为了让命令
// 序列可被黄金文件逐行比对（黄金文件是本包唯一的「顺序回归测试」）。
//
// 落盘策略：**只写观测到的**文本。未观测时写一个空文件会让后来的人/工具把「未知」
// 读成「空规则集」，那正是最危险的一种谎报。文件名见 nftSnapFile / rulesSnapFile /
// RouteSnapFile。
//
// 失败语义（fail-closed）：快照是回滚的唯一依据，读不到就**不许继续**变更。
// 因此 `ip rule show` / `ip route show table N` 的非零退出码是错误 —— 只有
// 「该表本来就没有」这一种（stderr 命中 absentMarkers）被当作「观测到的空」。
func (l *Loader) SnapshotState(ctx context.Context, tables []int) (StateSnapshot, error) {
	nft, err := l.Snapshot(ctx)
	if err != nil {
		return StateSnapshot{}, err
	}
	st := StateSnapshot{Nft: nft, Dir: l.snapDir, CollectedAt: time.Now().UTC()}
	if nft.Existed {
		if _, err := l.ex.WriteFile(ctx, path.Join(l.snapDir, nftSnapFile), []byte(nft.Text), 0o600); err != nil {
			return StateSnapshot{}, fmt.Errorf("%w: write nft snapshot: %v", ErrLoadFailed, err)
		}
	}

	rules, err := l.readRules(ctx)
	if err != nil {
		return StateSnapshot{}, err
	}
	st.Rules = rules
	if rules.Observed {
		if _, err := l.ex.WriteFile(ctx, path.Join(l.snapDir, rulesSnapFile), []byte(rules.Text), 0o600); err != nil {
			return StateSnapshot{}, fmt.Errorf("%w: write ip rule snapshot: %v", ErrLoadFailed, err)
		}
	}

	for _, t := range normTables(tables) {
		rt, err := l.readRouteTable(ctx, t)
		if err != nil {
			return StateSnapshot{}, err
		}
		st.Routes = append(st.Routes, rt)
		if rt.Observed {
			if _, err := l.ex.WriteFile(ctx, RouteSnapFile(l.snapDir, t), []byte(rt.Text), 0o600); err != nil {
				return StateSnapshot{}, fmt.Errorf("%w: write route snapshot table %d: %v", ErrLoadFailed, t, err)
			}
		}
	}
	return st, nil
}

// readRules 读 `ip -4 rule show`。
//
// 非零退出码在本函数里是**错误**（fail-closed）：快照读不到就不该继续变更。
// 但空输出（rc=0）只意味着「未观测」，不是错误 —— DryRun 未注入就是这种形态。
func (l *Loader) readRules(ctx context.Context) (RuleSnapshot, error) {
	res, err := l.runRaw(ctx, []string{ipBin, "-4", "rule", "show"}, ipTimeout)
	if err != nil {
		return RuleSnapshot{}, fmt.Errorf("%w: ip rule show: %v", ErrLoadFailed, err)
	}
	if res.ExitCode != 0 {
		return RuleSnapshot{}, fmt.Errorf("%w: ip rule show: exit %d: stderr: %s",
			ErrLoadFailed, res.ExitCode, stderrOrNone(res.Stderr))
	}
	out := RuleSnapshot{Text: res.Stdout}
	if strings.TrimSpace(res.Stdout) == "" {
		return out, nil // 未观测（DryRun 未注入）
	}
	out.Observed = true
	out.Rules = policy.ParseIPRules(res.Stdout)
	return out, nil
}

// readRouteTable 读 `ip -4 route show table <n>`。
//
// 「表不存在」被当作「观测到的空」：iproute2 在不同版本上对不存在的表可能是 rc=0 空输出，
// 也可能是 rc!=0 + "No such"/"Table not found"。两种都等价于「这张表没有路由」，
// 而回滚需要恢复的正是「没有路由」这个事实。
func (l *Loader) readRouteTable(ctx context.Context, table int) (TableRouteSnapshot, error) {
	argv := []string{ipBin, "-4", "route", "show", "table", strconv.Itoa(table)}
	res, err := l.runRaw(ctx, argv, ipTimeout)
	if err != nil {
		return TableRouteSnapshot{}, fmt.Errorf("%w: %v: %v", ErrLoadFailed, argv, err)
	}
	rt := TableRouteSnapshot{Table: table, Text: res.Stdout}
	if res.ExitCode != 0 {
		if absentStderr(res.Stderr) {
			return rt, nil // 观测到的空（表不存在 == 没有路由）
		}
		return TableRouteSnapshot{}, fmt.Errorf("%w: %v: exit %d: stderr: %s",
			ErrLoadFailed, argv, res.ExitCode, stderrOrNone(res.Stderr))
	}
	// Live 下空输出是有效观测；DryRun 下无法与「未注入」区分 —— 保守判未观测。
	if strings.TrimSpace(res.Stdout) == "" && l.ex.Mode() != exec.ModeLive {
		return rt, nil
	}
	rt.Observed = true
	return rt, nil
}

// normTables 去重并升序：命令顺序必须确定，否则黄金文件与审计日志会随机漂移。
func normTables(tables []int) []int {
	if len(tables) == 0 {
		return nil
	}
	seen := make(map[int]bool, len(tables))
	out := make([]int, 0, len(tables))
	for _, t := range tables {
		if t <= 0 || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	sort.Ints(out)
	return out
}
