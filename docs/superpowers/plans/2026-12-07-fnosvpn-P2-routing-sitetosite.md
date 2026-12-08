# fnosvpn P2 实现计划（策略路由引擎 + 站点到站点）

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在 P0+P1 的控制面上补出「软路由」语义：把多条隧道编译成一套 fwmark + 多路由表 + 自有 nft 表的**纯函数产物**，原子装载、健康探测、故障切换/回切、路由自检、管理面硬保护，并让 WireGuard 服务端具备站点到站点（对端带子网、不 masquerade、双向网段冲突检查）。

**Architecture:** 编译与渲染全是纯函数（`internal/policy`），I/O 全经 `internal/netctl` 落到 `exec.Executor`，因此整链可在 `exec.NewDryRun` + 黄金文件下自证。故障切换只改 nft 里那条 rule 的 mark 常量（路由表与 `ip rule` 在隧道生命周期内稳定），切换 = 一次整表事务。一次规则集装载 = 一个可回滚事务：快照 → `nft -c -f` 预检 → `nft -f` 原子装载 → `ip route get` 自检 → 失败回滚。

**Tech Stack:** Go 1.22+（`net/netip`、`encoding/json`）、`golang.org/x/sys/unix`（`SO_BINDTODEVICE`、ICMP raw socket；从间接依赖转直接，**不新增第三方模块**）；系统工具 `/usr/sbin/nft`、`/usr/sbin/ip`、`/usr/sbin/sysctl`（均已在白名单）；前端 Vite + Preact + TypeScript。

**Spec:** `docs/superpowers/specs/2026-12-07-fnos-multi-vpn-platform-design.md`（§7.2 §8 §9 §11 §13 §16.3 §17）。与 spec 的偏差就地标注并汇总于文末。

## Global Constraints

### 全局裁定 R1–R3（2026-12-07，**优先于各任务正文**；实现以本节为准）

**R1 全候选不可用时默认"阻断"，而非直连。**
- `Policy` 增加字段 `OnAllDown string`，取值 `"block"`（默认）/`"direct"`；入库为同名列（Task 3 负责加列与读写）。
- `"block"`：该策略不产生任何 mark（流量走系统默认路由以外的"丢弃"语义）——具体做法：编译时把该策略的 mark 规则**移除**，同时在该策略的 guard 位置写 `meta mark set 0x5f00 count`（保留一个不可路由的保留 mark，`0x5f00` 不映射到任何 table），使流量因"有 mark 但无路由表"被内核拒绝。
- `"direct"`：该策略的流量**不标记**（走系统默认路由），并写一条 `severity=warning` 事件 `policy.all_down_direct`。
- 理由：NAS 上"静默回明文出口"对隐私类流量（BT/PT）是致命失败；连通性需求可用 `direct` 显式选择。
- 影响：Task 5 `pickHop`/编译、Task 11 no-candidate 决策、Task 15 API（PATCH 可改该字段）、Task 17 UI（单选：全断时"阻断（推荐）/直连"）。

**R2 删除 spec §6.2 的 `exec.Command.BindTo`，探测改为进程内 socket。**
- `SO_BINDTODEVICE` 是 socket 选项，无法施加于子进程；不要用 `LD_PRELOAD` 之类的注入绕过（与本项目"无 shell、无注入"冲突）。
- 健康探测在 Go 进程内实现：ICMP 用 `golang.org/x/net/icmp` + `net.ListenPacket("ip4:icmp", ...)` 后对 `*net.IPConn` 调 `SyscallConn` 设置 `SO_BINDTODEVICE`；TCP 用 `net.Dialer{LocalAddr: 绑定源地址, Control: 设置 SO_BINDTODEVICE}`。需要 CAP_NET_RAW（服务以 root 运行时具备）。
- 该改动只影响 spec 与 Task 10；Task 2 Step 1 要**同时**删 spec 里的 `BindTo` 字段与"探测用子进程"的描述。

**R3 策略变更走两步：`PATCH` → `POST /api/v1/routing/apply`，带 `plan_hash`。**
- 规则集是全局单一产物，逐策略 apply 会造成不一致中间态；两步 + 预览与 D6 一致。
- `apply` 必须校验 `plan_hash`（不匹配 409 `PLAN_STALE`）；`rollback` 回到上一代规则集快照。
- 影响：Task 15 的 API 形状、Task 17 的"应用"按钮（先 preview 再 apply）。

以下为 spec 的项目级硬约束（逐字来自 §6/§8/§12/§16.3/§17），**每个任务都隐含包含**：

- **fwmark**：`mark = 0x5600 | idx`，`idx ∈ [1,254]`；**匹配必须用全掩码 `0x560N/0xffff`**。
  > 修正（P2-T6 审查 C1）：早期版本写 `0x5600/0xff00` 是**错的**——`ip rule` 语义为 `(mark & mask) == (value & mask)`，高字节掩码会让每条规则匹配全部 `0x56xx`，prio 最小者吃掉所有打标流量（所有隧道都进 table 1001）。掩码只用于「判断某 mark 是否属于我方区间」这类纯计算场景（`MarkMatches`）。
- **路由表**：`table = 1000 + idx`（1001–1254），**避开系统默认 255/254/253**。
- **`ip rule` 优先级**：`10000 + idx`（10001 起）；管理面守卫规则用 `9900+i`，**必须严格小于 10001**。
- **接口名**：`fnv-<proto><idx>`，≤15 字符；P2 只处理 `fnv-wg<idx>`。
- **nft 表**：`inet fnosvpn`（唯一、自有）；set：`fnv_dst_<policyID>`、`fnv_src_<policyID>`、`fnv_mgmt`，全部 `flags interval`。
- **不 flush 他人表**：只碰 `table inet fnosvpn`；`flush ruleset`、`table ip nat`、任何他表都禁止。
- **原子装载**：整表写临时文件 → `nft -c -f` 预检 → `nft -f` 一次装载（单事务）；**绝不逐条 `nft add`**。
- **管理端口（默认 `127.0.0.1:8099`）永不被任何策略命中**：显式命中的策略编译期返回 `POLICY_MANAGEMENT_CONFLICT` 并拒绝应用；兜底覆盖由 nft guard 规则 + 高优先级 `ip rule`（`to <mgmt> lookup main priority 990x`）双重保护。
- **无 shell**：一切子进程 argv 数组，`Argv[0]` 绝对路径且在白名单内；禁止 `sh -c`/管道/重定向；argv 不得含 `;&|`$()<>\n\r\x00`。
- **所有副作用必须经 `exec.Executor`**：`internal/policy`、`internal/netctl` 不得直接 `os/exec`。读 `/proc`、`/sys`（只读观测）例外，必须注释并 fail-closed。
- **WireGuard 配置永远 `Table = off`**，路由权归策略引擎。
- **私钥/PSK 永不出现在**规则集、日志、事件、错误串；规则集只含 iface/mark/table/CIDR/端口。
- **状态语义不撒谎**：DryRun 下未拿到真实观测一律 `unobserved: true`，**不得**读成「通过」或「不存在」。
- **不阻塞开机**：本计划不实现 boot_guard 调度（P5），但每次 apply 必须 60s 内收敛或回滚，**不得**引入 systemd 强依赖。
- **每次装载前取快照，失败自动回滚**；回滚失败必须连原因一起报，不允许静默。
- 每个任务结束必须 `go build ./...`、`go vet ./...`、`go test -race ./...` 全绿，并单独提交。

### 白名单核对结果（已核实，无需扩展）

`internal/exec/allowlist.go:13-32` 已含全部所需二进制：`/usr/sbin/nft`（`-c -f`/`-f`/`list`/`-j list`）、`/usr/sbin/ip`（`-4 rule|route|route get`）、`/usr/sbin/sysctl`（`-w net.ipv4.ip_forward`）。**本计划不修改白名单**，只在 `allowlist.go` 顶部补一行注释说明 nft/ip 的这三种用法（Task 15）。

**必须修正的既有事实：** `exec.Command`（`internal/exec/executor.go:29-34`）**没有** spec §6.2 列的 `BindTo` 字段。`SO_BINDTODEVICE` 是 socket 选项，无法给子进程设置 → 绑定落在 `internal/netctl/dial.go`（Task 10）。Task 2 先改 spec（§18 要求「先改 spec、再改代码」）。

## File Structure（本计划全部文件，先锁边界）

**新增**

```
internal/policy/{model,space,prefix,guard,compile,render_nft,render_ip,health,failover,engine}.go
internal/netctl/{nft,route,dial,verify}.go   装载器/Dialer/自检
internal/probe/{icmp,icmp_linux,tcp}.go      探测实现
internal/store/policies.go + migrations/0003_policy_runtime.sql
internal/api/{handlers_policies,handlers_routing}.go
internal/doctor/checks_routing.go
web/src/pages/{policies,routing}.tsx
testdata/golden/{ruleset_basic.nft,ruleset_guard_only.nft,ruleset_s2s.nft,
                route_ops_basic.txt,route_ops_after_restart.txt,iprule_show.txt,
                nft_json_counters.json,route_get_ok.txt,route_get_wrong_dev.txt,
                wg_server_s2s.conf}
```

**修改**：`internal/driver/wireguard/{render,spec}.go`（S2S 黄金分支与主表路由）、`internal/domain/wireguard.go`（`NoMasquerade` 启用、`Peer.AllowedCIDRs` 校验）、`internal/control/applier.go`（导出 `HashArtifacts`）、`internal/api/{router,handlers_profiles,handlers_peers}.go`、`internal/app/app.go`（装配 Engine）、`internal/doctor/checks.go`、`internal/exec/allowlist.go`（仅注释）、`web/src/{api.ts,app.tsx,pages/profile.tsx}`、spec §6.2 §8.2。

`policies`/`policy_hops` P1 已建（`0001_init.sql:50-60`），只需 0003 一张运行时表。

---

### Task 1: 标识空间与编号整理

**前置任务：** 无
**Files:** Create `internal/policy/space.go`; Test `internal/policy/space_test.go`; Modify `internal/store/profiles.go`
**Interfaces:**
- Produces: `policy.TunnelMark/TunnelTable/TunnelPrio(idx int)`、`policy.GuardPrio(i int)`、`policy.MarkString(uint32) string`、`policy.MarkSelector(uint32) string`、`policy.MarkMatches(uint32) bool`、`policy.ValidateIdx(int) error`、`policy.ErrIdxRange`、`store.Store.CompactIdx(ctx, dryRun bool) (CompactReport, error)`

- [ ] **Step 1: 写失败测试** `internal/policy/space_test.go`

```go
package policy

import "testing"

func TestTunnelSpaceArithmetic(t *testing.T) {
	for _, c := range []struct{ idx int; mark uint32; table, prio int; sel string }{
		{1, 0x5601, 1001, 10001, "0x5601/0xffff"},
		{2, 0x5602, 1002, 10002, "0x5602/0xffff"},
		{254, 0x56fe, 1254, 10254, "0x56fe/0xffff"},
	} {
		if TunnelMark(c.idx) != c.mark || TunnelTable(c.idx) != c.table || TunnelPrio(c.idx) != c.prio ||
			MarkSelector(TunnelMark(c.idx)) != c.sel {
			t.Fatalf("idx=%d mark=%#x table=%d prio=%d sel=%q", c.idx, TunnelMark(c.idx),
				TunnelTable(c.idx), TunnelPrio(c.idx), MarkSelector(TunnelMark(c.idx)))
		}
	}
}

// 判区间用高字节掩码（MarkMatches）；装规则必须全掩码，否则首条规则吃掉全部 0x56xx。
func TestMarkMaskCoversAllIdxs(t *testing.T) {
	for idx := 1; idx <= 254; idx++ {
		if m := TunnelMark(idx); !MarkMatches(m) || m&MarkMask != MarkBase { t.Fatalf("idx=%d mark=%#x", idx, m) }
	}
	for _, m := range []uint32{0, 1, 0x1234, 0x5700, 0xff00} {
		if MarkMatches(m) { t.Fatalf("mark %#x must not match", m) }
	}
}

// 守卫优先级必须严格小于最小 mark 规则优先级，且不撞内核保留值。
func TestGuardPriority(t *testing.T) {
	if GuardPrio(0) >= TunnelPrio(1) { t.Fatalf("%d >= %d", GuardPrio(0), TunnelPrio(1)) }
	for i := 0; i < 16; i++ {
		switch GuardPrio(i) { case 0, 32766, 32767: t.Fatalf("collides: %d", GuardPrio(i)) }
	}
}

func TestValidateIdxRange(t *testing.T) {
	for _, bad := range []int{-1, 0, 255} { if ValidateIdx(bad) == nil { t.Fatalf("idx %d accepted", bad) } }
	for _, ok := range []int{1, 127, 254} { if err := ValidateIdx(ok); err != nil { t.Fatal(err) } }
}

func TestTablesAvoidSystemTables(t *testing.T) {
	for idx := 1; idx <= 254; idx++ {
		switch TunnelTable(idx) { case 255, 254, 253: t.Fatalf("idx=%d hits system table", idx) }
	}
}
```

- [ ] **Step 2: 运行确认失败** — `go test ./internal/policy -v` → FAIL（包不存在）。

- [ ] **Step 3: 实现** `internal/policy/space.go`

```go
// Package policy 是策略路由引擎的纯计算层：标识空间、分类器、规则集编译、渲染、
// 健康与切换决策。本包不做任何 I/O —— 副作用全部由 internal/netctl 经 exec.Executor 落地。
package policy

import "fmt"

// 标识空间是 spec §8.1 的硬约定，本文件是它在仓库里的唯一来源。
// 任何地方再写一遍 0x5600 / 1000 / 10000 都是缺陷（漂移后规则互相踩）。
const (
	MarkBase  uint32 = 0x5600 // 我方 mark 高字节
	MarkMask  uint32 = 0xff00 // 只比高字节
	TableBase int    = 1000   // 自有路由表 1001..1254
	RuleBase  int    = 10000  // ip rule 优先级 10001..
	// GuardPrioBase：管理面守卫规则起点。必须 < RuleBase+1（ip rule 升序求值），
	// 且避开内核保留优先级 0（local）/32766（main）/32767（default）。
	GuardPrioBase = 9900
	MinIdx        = 1
	MaxIdx        = 254
)

var ErrIdxRange = fmt.Errorf("policy: idx must be in %d..%d", MinIdx, MaxIdx)

func TunnelMark(idx int) uint32 { return MarkBase | uint32(idx) }
func TunnelTable(idx int) int   { return TableBase + idx }
func TunnelPrio(idx int) int    { return RuleBase + idx }
func GuardPrio(i int) int       { return GuardPrioBase + i }

// MarkString 输出 nft 与 ip 都吃的十六进制形态（固定 4 位，便于黄金文件比对）。
func MarkString(m uint32) string { return fmt.Sprintf("0x%04x", m) }

// MarkSelector 输出 `ip rule fwmark` 的选择器形态。
func MarkSelector(m uint32) string { return fmt.Sprintf("0x%04x/0x%04x", m, MarkMask) }

// MarkMatches 判定 mark 是否落在我方空间（清理残留规则时用）。
func MarkMatches(m uint32) bool { return m&MarkMask == MarkBase }

func ValidateIdx(idx int) error {
	if idx < MinIdx || idx > MaxIdx { return fmt.Errorf("%w: got %d", ErrIdxRange, idx) }
	return nil
}
```

`internal/store/profiles.go` 追加（`AllocateIdx` 从不复用，用满 254 后必须能显式回收）：

```go
// CompactReport 是一次编号整理的结果。
type CompactReport struct{ Reclaimed []int `json:"reclaimed"` }

// CompactIdx 回收「已释放且无任何 profile 引用」的编号行。必须是显式动作
// （不随 apply 自动跑）：它会让旧日志/旧快照里的 idx 指向新实例。
func (s *Store) CompactIdx(ctx context.Context, dryRun bool) (CompactReport, error) {
	rep := CompactReport{}
	rows, err := s.db.QueryContext(ctx, `
SELECT a.idx FROM idx_alloc a LEFT JOIN profiles p ON p.table_id = a.idx
WHERE a.released=1 AND p.id IS NULL ORDER BY a.idx`)
	if err != nil { return rep, classifyErr(err) }
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var idx int
		if err := rows.Scan(&idx); err != nil { return rep, classifyErr(err) }
		rep.Reclaimed = append(rep.Reclaimed, idx)
	}
	if err := rows.Err(); err != nil { return rep, classifyErr(err) }
	if dryRun || len(rep.Reclaimed) == 0 { return rep, nil }
	for _, idx := range rep.Reclaimed {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM idx_alloc WHERE idx=? AND released=1`, idx); err != nil {
			return rep, classifyErr(err)
		}
	}
	return rep, nil
}
```

- [ ] **Step 4: 运行确认通过** — `go build ./... && go vet ./... && go test ./internal/policy ./internal/store -run 'TestTunnelSpace|TestMark|TestGuard|TestValidateIdx|TestTables|TestAllocateIdx' -v` → PASS（既有 `TestAllocateIdxNeverReuses` 必须仍绿）

- [ ] **Step 5: 提交** — `git add internal/policy/space.go internal/policy/space_test.go internal/store/profiles.go && git commit -m "feat(policy): 标识空间（mark 0x5600|idx / table 1000+idx / rule 10000+idx）与显式编号整理"`

---

### Task 2: spec 先行修正 + 前缀归并

**前置任务：** 无（须第一个提交，其余任务依赖 `MergePrefixes`）
**Files:** Create `internal/policy/prefix.go`; Test `internal/policy/prefix_test.go`; Modify spec §6.2 §8.2
**Interfaces:** Produces `policy.MergePrefixes([]netip.Prefix) []netip.Prefix`（去包含+并兄弟+排序，永不返回 nil）、`policy.PrefixStrings([]netip.Prefix) []string`、`policy.Overlaps(a, b netip.Prefix) bool`、`policy.CIDRConflicts(a, b []netip.Prefix) (netip.Prefix, netip.Prefix, bool)`

- [ ] **Step 1: 改 spec（§18 要求「先改 spec、再改代码」）**

§6.2 的 `Command` 结构体删掉 `BindTo`，其后追加：

```markdown
- `BindTo` 曾计划放在 `Command` 里，**已移除**（2026-12-07，P2 实现期发现与事实冲突）：
  `SO_BINDTODEVICE` 是 **socket 选项**而非进程属性，无法给子进程设置。健康探测的接口
  绑定落在 `internal/netctl.Dialer`（socket 层）；探测不经过 `Executor`，因为它只读观测。
```

§8.2 的 `socket cgroupv2 level 3 "system.slice/qbittorrent.service"` 之后追加：

```markdown
> `level` 必须等于 cgroup 路径的**分量数**（示例 2 段 → 正确写法 `level 2`）；且
> `socket cgroupv2` 只在 `output` 钩子可用，转发链（prerouting）无法按进程匹配。
```

- [ ] **Step 2: 写失败测试** `internal/policy/prefix_test.go`

```go
package policy

import (
	"net/netip"
	"reflect"
	"testing"
)

func mustP(t *testing.T, ss ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss { out = append(out, netip.MustParsePrefix(s)) }
	return out
}

// nft interval set 拒绝重叠元素（"interval ... conflicts"）→ 归并是装载前提。
func TestMergePrefixes(t *testing.T) {
	cases := []struct{ in, want []string }{
		{[]string{"10.0.0.0/8", "10.1.0.0/16"}, []string{"10.0.0.0/8"}},
		{[]string{"192.168.0.0/24", "192.168.1.0/24"}, []string{"192.168.0.0/23"}},
		{[]string{"192.168.0.0/24", "192.168.1.0/24", "192.168.2.0/24", "192.168.3.0/24"}, []string{"192.168.0.0/22"}},
		{[]string{"10.1.2.3/8", "192.168.50.0/24"}, []string{"10.0.0.0/8", "192.168.50.0/24"}},
		{[]string{"0.0.0.0/0"}, []string{"0.0.0.0/0"}},
	}
	for _, c := range cases {
		if got, want := MergePrefixes(mustP(t, c.in...)), mustP(t, c.want...); !reflect.DeepEqual(got, want) {
			t.Fatalf("in=%v got %v want %v", c.in, got, want)
		}
	}
	if MergePrefixes(nil) == nil { t.Fatal("must not return nil (JSON null)") }
}

func TestOverlapsAndCIDRConflicts(t *testing.T) {
	if !Overlaps(netip.MustParsePrefix("192.168.10.0/24"), netip.MustParsePrefix("192.168.0.0/16")) { t.Fatal("nested must overlap") }
	if Overlaps(netip.MustParsePrefix("192.168.10.0/24"), netip.MustParsePrefix("192.168.20.0/24")) { t.Fatal("disjoint") }
	a, b, ok := CIDRConflicts(mustP(t, "10.181.0.0/24"), mustP(t, "192.168.10.0/24", "10.181.0.0/24"))
	if !ok || a.String() != "10.181.0.0/24" || b.String() != "10.181.0.0/24" { t.Fatalf("%v %v %v", a, b, ok) }
	if _, _, ok := CIDRConflicts(mustP(t, "10.0.0.0/8"), mustP(t, "192.168.0.0/16")); ok { t.Fatal("disjoint sets") }
}
```

- [ ] **Step 3: 运行确认失败** — `go test ./internal/policy -run 'TestMerge|TestOverlaps' -v` → FAIL。

- [ ] **Step 4: 实现** `internal/policy/prefix.go`

```go
package policy

import (
	"net/netip"
	"sort"
)

// MergePrefixes 归并成 nft interval set 接受的形态：去包含、并相邻兄弟、排序
// （IPv4 优先 → 地址 → 位数）。用户同时填 10.0.0.0/8 与 10.1.0.0/16 是正常行为，
// 不能让它在 apply 期变成 "interval conflicts"。确定性 ⇒ 可进黄金文件。
func MergePrefixes(in []netip.Prefix) []netip.Prefix {
	ps := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if p.IsValid() { ps = append(ps, p.Masked()) } // 10.1.2.3/8 → 10.0.0.0/8
	}
	sortPrefixes(ps)
	ps = dropContained(ps)
	// 反复合并直到稳定：一次合并会造出新的兄弟对（/24 ×4 → /23 ×2 → /22）。
	for changed := true; changed; {
		changed = false
		for i := 0; i < len(ps) && !changed; i++ {
			for j := i + 1; j < len(ps); j++ {
				parent, ok := mergeSiblings(ps[i], ps[j])
				if !ok { continue }
				ps[i] = parent
				ps = append(ps[:j], ps[j+1:]...)
				sortPrefixes(ps)
				ps = dropContained(ps)
				changed = true
				break
			}
		}
	}
	if ps == nil { return []netip.Prefix{} } // 永不返回 nil：JSON 必须是 [] 而非 null
	return ps
}

func sortPrefixes(ps []netip.Prefix) {
	sort.Slice(ps, func(i, j int) bool {
		ai, aj := ps[i].Addr(), ps[j].Addr()
		if ai.Is4() != aj.Is4() { return ai.Is4() }
		if c := ai.Compare(aj); c != 0 { return c < 0 }
		return ps[i].Bits() < ps[j].Bits()
	})
}

// dropContained 丢掉被集合中任一其它前缀完全包含的前缀（输入已排序）。
func dropContained(ps []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		covered := false
		for _, q := range out {
			if q.Addr().Is4() == p.Addr().Is4() && q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
				covered = true
				break
			}
		}
		if !covered { out = append(out, p) }
	}
	return out
}

// mergeSiblings：同位数 + 同一父 = 兄弟，返回父前缀。
func mergeSiblings(a, b netip.Prefix) (netip.Prefix, bool) {
	if a.Bits() == 0 || a.Bits() != b.Bits() || a.Addr().Is4() != b.Addr().Is4() { return netip.Prefix{}, false }
	parent, err := a.Addr().Prefix(a.Bits() - 1)
	if err != nil { return netip.Prefix{}, false }
	if parent.Contains(b.Addr()) { return parent, true }
	return netip.Prefix{}, false
}

// PrefixStrings 输出归并后的字符串列表（nft 元素与 API 响应共用）。
func PrefixStrings(in []netip.Prefix) []string {
	merged := MergePrefixes(in)
	out := make([]string, 0, len(merged))
	for _, p := range merged { out = append(out, p.String()) }
	return out
}

// Overlaps 报告两前缀是否相交（互为包含即相交）。
func Overlaps(a, b netip.Prefix) bool {
	if !a.IsValid() || !b.IsValid() || a.Addr().Is4() != b.Addr().Is4() { return false }
	return a.Contains(b.Addr()) || b.Contains(a.Addr())
}

// CIDRConflicts 找两组前缀里的第一处冲突（站点到站点双向网段检查用）。
func CIDRConflicts(a, b []netip.Prefix) (netip.Prefix, netip.Prefix, bool) {
	for _, x := range a {
		for _, y := range b {
			if Overlaps(x, y) { return x, y, true }
		}
	}
	return netip.Prefix{}, netip.Prefix{}, false
}
```

- [ ] **Step 5: 运行确认通过并提交** — `go test ./internal/policy -v` → PASS；`git add internal/policy/prefix*.go docs/superpowers/specs/ && git commit -m "feat(policy): CIDR 归并；先改 spec：移除 Command.BindTo、修正 cgroupv2 level 语义"`

---

### Task 3: 策略模型 + store 层

**前置任务：** Task 1、2
**Files:** Create `internal/policy/model.go`、`internal/store/policies.go`、`internal/store/migrations/0003_policy_runtime.sql`; Test `internal/policy/model_test.go`、`internal/store/policies_test.go`
**Interfaces:** Produces `policy.PortRange{Proto string; From, To uint16}`、`policy.Classifier{SrcCIDRs, DstCIDRs []netip.Prefix; Ports []PortRange; Cgroups []string; Fallback bool}`、`policy.EgressHop{Priority int; ProfileID string}`（空=直连）、`policy.HealthPolicy` + `.Normalize()/.Validate(field)`、`policy.SwitchbackMode`、`policy.Policy` + `.Validate()/.HopsSorted()`、`policy.ValidateCgroupPath(string) error`、`policy.CgroupLevel(string) int`、`policy.ActiveHop{ProfileID string; Since time.Time}`、`store.Store.{CreatePolicy,GetPolicy,ListPolicies,UpdatePolicy,DeletePolicy,SetActiveHop,ActiveHops}`

- [ ] **Step 1: 写迁移** `internal/store/migrations/0003_policy_runtime.sql`

```sql
-- 0003_policy_runtime: 策略的运行时活动出口。落库原因：switchback=auto 的 hold-down
-- 需要「该出口从何时起生效」，进程重启后若丢失会立刻回切、产生规则抖动。
-- 健康状态本身不落库（重启重新探测，unknown→up 更诚实）。
CREATE TABLE policy_runtime (
  policy_id TEXT PRIMARY KEY REFERENCES policies(id) ON DELETE CASCADE,
  profile_id TEXT NOT NULL DEFAULT '',   -- '' = 直连
  since INTEGER NOT NULL DEFAULT 0
);
```

- [ ] **Step 2: 写失败测试** `internal/policy/model_test.go`

```go
package policy

import (
	"net/netip"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

func validPolicy() Policy {
	return Policy{ID: "pol_a1b2c3d4", Name: "全部出网", Enabled: true, Match: Classifier{Fallback: true},
		Egress: []EgressHop{{Priority: 2, ProfileID: "prof_bbbbbbbb"}, {Priority: 1, ProfileID: "prof_aaaaaaaa"}},
		Health: HealthPolicy{Method: "icmp"}, Switchback: SwitchbackAuto}
}

func hasErr(iss []domain.Issue, code string) bool {
	for _, i := range iss { if i.Code == code && i.Severity == domain.SeverityError { return true } }
	return false
}

func TestPolicyValidateOKAndHopOrder(t *testing.T) {
	if iss := validPolicy().Validate(); domain.HasErrors(iss) { t.Fatalf("%v", iss) }
	if h := validPolicy().HopsSorted(); h[0].Priority != 1 || h[1].Priority != 2 { t.Fatalf("%v", h) }
}

// 优先级是「有序候选」的唯一表达：必须唯一且从 1 连续。
func TestPolicyHopPriorityRules(t *testing.T) {
	p := validPolicy(); p.Egress[0].Priority = 1
	if iss := p.Validate(); !hasErr(iss, "HOP_PRIORITY_INVALID") { t.Fatalf("dup: %v", iss) }
	p = validPolicy(); p.Egress = []EgressHop{{Priority: 2, ProfileID: "prof_aaaaaaaa"}}
	if iss := p.Validate(); !hasErr(iss, "HOP_PRIORITY_INVALID") { t.Fatalf("gap: %v", iss) }
	p = validPolicy(); p.Egress = nil
	if iss := p.Validate(); !hasErr(iss, "EGRESS_EMPTY") { t.Fatalf("empty: %v", iss) }
}

// cgroup 路径会逐字进规则集文本 → 形状必须严格。
func TestClassifierValidates(t *testing.T) {
	if iss := (Classifier{Ports: []PortRange{{Proto: "sctp", From: 1, To: 2}}}).Validate("match"); !hasErr(iss, "PORT_PROTO_INVALID") { t.Fatalf("%v", iss) }
	if iss := (Classifier{Ports: []PortRange{{Proto: "tcp", From: 100, To: 99}}}).Validate("match"); !hasErr(iss, "PORT_RANGE_INVALID") { t.Fatalf("%v", iss) }
	for _, bad := range []string{"/a/b", "a/../b", "a//b", "a\nb", "", "a b", `a"b`} {
		if iss := (Classifier{Cgroups: []string{bad}}).Validate("match"); !hasErr(iss, "CGROUP_PATH_INVALID") { t.Fatalf("cgroup %q accepted", bad) }
	}
	if CgroupLevel("system.slice/qbittorrent.service") != 2 { t.Fatal("level = component count") }
}

func TestHealthDefaultsAndValidation(t *testing.T) {
	h := HealthPolicy{}.Normalize()
	if h.Method != "icmp" || h.IntervalMS != 1000 || h.TimeoutMS != 700 || h.FailThreshold != 3 ||
		h.RecoverThreshold != 2 || h.HoldDownS != 30 || len(h.Targets) != 2 { t.Fatalf("%+v", h) }
	if (HealthPolicy{Method: "tcp"}).Normalize().Port != 443 { t.Fatal("tcp default port 443") }
	bad := HealthPolicy{Method: "http", IntervalMS: 1000, TimeoutMS: 700, FailThreshold: 3,
		RecoverThreshold: 2, Targets: []netip.Addr{netip.MustParseAddr("1.1.1.1")}}
	if iss := bad.Validate("health"); !hasErr(iss, "PROBE_METHOD_INVALID") { t.Fatalf("%v", iss) }
	bad.Method, bad.TimeoutMS = "icmp", 2000 // 超时 ≥ 间隔
	if iss := bad.Validate("health"); !hasErr(iss, "PROBE_TIMEOUT_INVALID") { t.Fatalf("%v", iss) }
}
```

`internal/store/policies_test.go`（复用既有 `newTestStore`）：

```go
func TestPolicyCRUDAndHopsReplace(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	p := &policy.Policy{ID: "pol_a1b2c3d4", Name: "全部出网", Enabled: true,
		Match:  policy.Classifier{Fallback: true},
		Egress: []policy.EgressHop{{Priority: 1, ProfileID: "prof_aaaaaaaa"}, {Priority: 2, ProfileID: "prof_bbbbbbbb"}},
		Health: policy.HealthPolicy{Method: "icmp"}, Switchback: policy.SwitchbackAuto}
	if err := s.CreatePolicy(ctx, p); err != nil { t.Fatal(err) }
	if got, _ := s.GetPolicy(ctx, p.ID); len(got.Egress) != 2 || got.Egress[0].Priority != 1 { t.Fatalf("%+v", got.Egress) }
	// 候选整体替换：旧序不能残留。
	p.Egress = []policy.EgressHop{{Priority: 1, ProfileID: "prof_cccccccc"}}
	if err := s.UpdatePolicy(ctx, p); err != nil { t.Fatal(err) }
	if got, _ := s.GetPolicy(ctx, p.ID); len(got.Egress) != 1 || got.Egress[0].ProfileID != "prof_cccccccc" { t.Fatalf("%+v", got.Egress) }
	if list, err := s.ListPolicies(ctx); err != nil || len(list) != 1 { t.Fatalf("%v %v", list, err) }
	if err := s.SetActiveHop(ctx, p.ID, "prof_cccccccc", time.Unix(1700000000, 0).UTC()); err != nil { t.Fatal(err) }
	if hops, err := s.ActiveHops(ctx); err != nil || hops[p.ID].ProfileID != "prof_cccccccc" { t.Fatalf("%v %v", hops, err) }
	if err := s.DeletePolicy(ctx, p.ID); err != nil { t.Fatal(err) }
	if _, err := s.GetPolicy(ctx, p.ID); err == nil { t.Fatal("deleted policy must be gone") }
}
```

- [ ] **Step 3: 运行确认失败** — `go test ./internal/policy -run 'TestPolicy|TestClassifier|TestHealth' -v` → FAIL。

- [ ] **Step 4: 实现** `internal/policy/model.go`

```go
package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

type PortRange struct {
	Proto string `json:"proto"` // tcp|udp
	From  uint16 `json:"from"`
	To    uint16 `json:"to"`
}

// Classifier 是五维分类条件，各维度之间是 **AND**。
// Cgroups 只在 nft 的 output 钩子可用（转发流量没有 socket）→ 带 Cgroups 的策略只对
// 本机进程生效，编译器不会把它放进 mark_pre 链。
type Classifier struct {
	SrcCIDRs []netip.Prefix `json:"src_cidrs,omitempty"`
	DstCIDRs []netip.Prefix `json:"dst_cidrs,omitempty"`
	Ports    []PortRange    `json:"ports,omitempty"`
	Cgroups  []string       `json:"cgroups,omitempty"`
	Fallback bool           `json:"fallback,omitempty"`
}

// EgressHop 是候选出口；ProfileID 为空表示直连（不打标，走 main 表）。
type EgressHop struct {
	Priority  int    `json:"priority"` // 1 = 首选，唯一且从 1 连续
	ProfileID string `json:"profile_id,omitempty"`
}

type SwitchbackMode string

const (
	SwitchbackAuto   SwitchbackMode = "auto"
	SwitchbackManual SwitchbackMode = "manual"
	SwitchbackNever  SwitchbackMode = "never"
)

// HealthPolicy：间隔取 1000ms（spec 正文写 5s）——S2 要求 ≤5s 完成切换，
// 检测耗时 ≈ interval × fail_threshold = 1s×3 = 3s，才留得下装载与自检余量。
type HealthPolicy struct {
	Method           string       `json:"method"`
	Targets          []netip.Addr `json:"targets"`
	Port             uint16       `json:"port,omitempty"`
	IntervalMS       int          `json:"interval_ms"`
	TimeoutMS        int          `json:"timeout_ms"`
	FailThreshold    int          `json:"fail_threshold"`
	RecoverThreshold int          `json:"recover_threshold"`
	HoldDownS        int          `json:"hold_down_s"`
}

func (h HealthPolicy) Normalize() HealthPolicy {
	if h.Method == "" { h.Method = "icmp" }
	if len(h.Targets) == 0 {
		h.Targets = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("223.5.5.5")}
	}
	if h.Method == "tcp" && h.Port == 0 { h.Port = 443 }
	if h.IntervalMS <= 0 { h.IntervalMS = 1000 }
	if h.TimeoutMS <= 0 { h.TimeoutMS = 700 }
	if h.FailThreshold <= 0 { h.FailThreshold = 3 }
	if h.RecoverThreshold <= 0 { h.RecoverThreshold = 2 }
	if h.HoldDownS <= 0 { h.HoldDownS = 30 }
	return h
}

// Validate 是纯函数；默认值必须自身合法。
func (h HealthPolicy) Validate(field string) []domain.Issue {
	var iss []domain.Issue
	n := h.Normalize()
	if n.Method != "icmp" && n.Method != "tcp" {
		iss = append(iss, issue(field+".method", "PROBE_METHOD_INVALID", "探测方式必须是 icmp 或 tcp", "默认 icmp"))
	}
	if len(n.Targets) < 1 || len(n.Targets) > 4 {
		iss = append(iss, issue(field+".targets", "PROBE_TARGET_INVALID", "探测目标必须是 1-4 个 IP", "默认 1.1.1.1 与 223.5.5.5"))
	}
	for _, a := range n.Targets {
		if !a.IsValid() || !a.Is4() || a.IsUnspecified() {
			iss = append(iss, issue(field+".targets", "PROBE_TARGET_INVALID", "探测目标必须是合法 IPv4", "例如 1.1.1.1"))
		}
	}
	if n.IntervalMS < 200 || n.IntervalMS > 60000 {
		iss = append(iss, issue(field+".interval_ms", "PROBE_INTERVAL_INVALID", "探测间隔 200-60000 ms", "要 ≤5s 切换建议 1000"))
	}
	if n.TimeoutMS < 100 || n.TimeoutMS >= n.IntervalMS {
		iss = append(iss, issue(field+".timeout_ms", "PROBE_TIMEOUT_INVALID", "单次超时 ≥100ms 且小于间隔", "建议 700"))
	}
	if n.FailThreshold < 1 || n.FailThreshold > 20 || n.RecoverThreshold < 1 || n.RecoverThreshold > 20 {
		iss = append(iss, issue(field+".fail_threshold", "PROBE_THRESHOLD_INVALID", "失败/恢复阈值 1-20", "默认 3 / 2"))
	}
	if n.HoldDownS < 0 || n.HoldDownS > 3600 {
		iss = append(iss, issue(field+".hold_down_s", "PROBE_HOLDDOWN_INVALID", "回切延迟 0-3600 秒", "默认 30"))
	}
	return iss
}

func issue(field, code, msg, hint string) domain.Issue {
	return domain.Issue{Field: field, Code: code, Severity: domain.SeverityError, Message: msg, Hint: hint}
}

func (c Classifier) Validate(field string) []domain.Issue {
	var iss []domain.Issue
	for _, p := range append(append([]netip.Prefix{}, c.SrcCIDRs...), c.DstCIDRs...) {
		if !p.IsValid() || !p.Addr().Is4() {
			iss = append(iss, issue(field, "PREFIX_INVALID", "分类条件只支持 IPv4 网段", "例如 0.0.0.0/0"))
			break
		}
	}
	for _, pr := range c.Ports {
		if pr.Proto != "tcp" && pr.Proto != "udp" {
			iss = append(iss, issue(field+".ports", "PORT_PROTO_INVALID", "端口协议必须是 tcp 或 udp", ""))
		}
		if pr.From == 0 || pr.From > pr.To {
			iss = append(iss, issue(field+".ports", "PORT_RANGE_INVALID", "端口段非法（起始 ≥1 且 ≤结束）", "例如 51413-51413"))
		}
	}
	for _, cg := range c.Cgroups {
		if err := ValidateCgroupPath(cg); err != nil {
			iss = append(iss, issue(field+".cgroups", "CGROUP_PATH_INVALID", err.Error(),
				"填 cgroup v2 相对路径，如 system.slice/qbittorrent.service"))
		}
	}
	if c.Fallback && (len(c.SrcCIDRs)+len(c.DstCIDRs)+len(c.Ports)+len(c.Cgroups)) > 0 {
		iss = append(iss, domain.Issue{Field: field + ".fallback", Code: "FALLBACK_NOT_EXCLUSIVE",
			Severity: domain.SeverityWarning, Message: "兜底策略同时带了条件，条件会被忽略"})
	}
	return iss
}

// ValidateCgroupPath 校验会逐字进规则集文本的 cgroup 路径。
func ValidateCgroupPath(p string) error {
	if p == "" { return fmt.Errorf("cgroup 路径不能为空") }
	if strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") { return fmt.Errorf("cgroup 路径不能以 / 开头或结尾: %q", p) }
	if strings.Contains(p, "..") || strings.Contains(p, "//") { return fmt.Errorf("cgroup 路径不能包含 .. 或 //: %q", p) }
	if strings.ContainsAny(p, "\"'\\\n\r\t ;|&$`()<>") { return fmt.Errorf("cgroup 路径包含非法字符: %q", p) }
	return nil
}

// CgroupLevel 返回 nft `socket cgroupv2 level N` 的 N（= 路径分量数）。
func CgroupLevel(p string) int { return len(strings.Split(p, "/")) }

type Policy struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Enabled    bool           `json:"enabled"`
	SortOrder  int            `json:"sort_order"`
	Match      Classifier     `json:"match"`
	Egress     []EgressHop    `json:"egress"`
	Health     HealthPolicy   `json:"health"`
	Switchback SwitchbackMode `json:"switchback"`
}

// HopsSorted 返回按优先级升序的副本（不改动入参）。
func (p Policy) HopsSorted() []EgressHop {
	out := append([]EgressHop(nil), p.Egress...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Priority < out[j].Priority })
	return out
}

// Validate 是纯函数。
func (p Policy) Validate() []domain.Issue {
	var iss []domain.Issue
	if p.Name == "" { iss = append(iss, issue("name", "NAME_REQUIRED", "策略名不能为空", "")) }
	iss = append(iss, p.Match.Validate("match")...)
	iss = append(iss, p.Health.Validate("health")...)
	switch p.Switchback {
	case "", SwitchbackAuto, SwitchbackManual, SwitchbackNever:
	default:
		iss = append(iss, issue("switchback", "SWITCHBACK_INVALID", "回切策略只能是 auto|manual|never", ""))
	}
	if len(p.Egress) == 0 {
		iss = append(iss, issue("egress", "EGRESS_EMPTY", "至少需要一个候选出口", "可以选「直连」作为兜底候选"))
	}
	seen, maxPrio := map[int]bool{}, 0
	for _, h := range p.Egress {
		if h.Priority < 1 {
			iss = append(iss, issue("egress.priority", "HOP_PRIORITY_INVALID", "候选优先级必须 ≥1", ""))
			continue
		}
		if seen[h.Priority] { iss = append(iss, issue("egress.priority", "HOP_PRIORITY_INVALID", "候选优先级必须唯一", "")) }
		seen[h.Priority] = true
		if h.Priority > maxPrio { maxPrio = h.Priority }
	}
	for i := 1; i <= maxPrio; i++ {
		if !seen[i] {
			iss = append(iss, issue("egress.priority", "HOP_PRIORITY_INVALID", "候选优先级必须从 1 连续编号", "删掉空档或补一个候选"))
			break
		}
	}
	return iss
}

// ActiveHop 是策略当前生效的出口（ProfileID 为 "" 表示直连）。
type ActiveHop struct {
	ProfileID string    `json:"profile_id"`
	Since     time.Time `json:"since"`
}

// Marshal/Unmarshal 让「库里的 JSON」与「API 契约」共用同一形状。
func MarshalClassifier(c Classifier) (string, error) { b, err := json.Marshal(c); return string(b), err }
func MarshalHealth(h HealthPolicy) (string, error)   { b, err := json.Marshal(h); return string(b), err }

func UnmarshalClassifier(s string) (Classifier, error) {
	var c Classifier
	if strings.TrimSpace(s) == "" { return c, nil }
	return c, json.Unmarshal([]byte(s), &c)
}

func UnmarshalHealth(s string) (HealthPolicy, error) {
	var h HealthPolicy
	if strings.TrimSpace(s) == "" { return h.Normalize(), nil }
	if err := json.Unmarshal([]byte(s), &h); err != nil { return h, err }
	return h.Normalize(), nil
}
```

`internal/store/policies.go`（结构与 `peers.go` 一致，复用 `boolInt`/`classifyErr`/`requireRow`/`nullIfEmptyStr`）：`CreatePolicy`、`UpdatePolicy` 都在**单事务**里写 `policies` 行 + `replaceHops`（先 `DELETE FROM policy_hops` 再按优先级插入，因为候选是整体有序语义）；`ListPolicies`/`GetPolicy` 读回后走 `UnmarshalClassifier/UnmarshalHealth` 并补 `hopsOf`；`DeletePolicy` 靠外键级联清 `policy_hops`/`policy_runtime`；`SetActiveHop` 用 `INSERT … ON CONFLICT(policy_id) DO UPDATE`；`ActiveHops` 返回 `map[string]policy.ActiveHop`。

- [ ] **Step 5: 运行确认通过并提交** — `go build ./... && go vet ./... && go test -race ./internal/policy ./internal/store -v` → PASS；`git commit -m "feat(policy): 策略领域模型 + store（policies/policy_hops/policy_runtime）"`

---

### Task 4: 管理面守卫（编译期 `POLICY_MANAGEMENT_CONFLICT`）

**前置任务：** Task 3
**Files:** Create `internal/policy/guard.go`; Test `internal/policy/guard_test.go`
**Interfaces:** Produces `policy.Guard{Prefixes, LocalCIDRs []netip.Prefix; Port uint16}`、`policy.NewGuard(mgmtAddrs []netip.Prefix, port uint16, localCIDRs []netip.Prefix) Guard`、`(Guard).CheckClassifier(Classifier) []domain.Issue`

- [ ] **Step 1: 写失败测试** `internal/policy/guard_test.go`

```go
package policy

import (
	"net/netip"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

func guard() Guard { return NewGuard([]netip.Prefix{netip.MustParsePrefix("192.168.10.133/32")}, 8099, nil) }

func hasCode(iss []domain.Issue, code string, sev domain.Severity) bool {
	for _, i := range iss { if i.Code == code && i.Severity == sev { return true } }
	return false
}

// 必须被拒①：显式点名管理面地址。
func TestGuardRejectsExplicitDst(t *testing.T) {
	for _, dst := range []string{"192.168.10.133/32", "127.0.0.1/32", "127.0.0.0/8", "192.168.10.0/24"} {
		c := Classifier{DstCIDRs: []netip.Prefix{netip.MustParsePrefix(dst)}}
		if !hasCode(guard().CheckClassifier(c), "POLICY_MANAGEMENT_CONFLICT", domain.SeverityError) {
			t.Fatalf("dst %s must be rejected", dst)
		}
	}
}

// 必须被拒②：无目标限制 + 命中管理端口（纯粹的自我锁定意图）。
func TestGuardRejectsMgmtPortWithCatchAllDst(t *testing.T) {
	for _, c := range []Classifier{
		{Ports: []PortRange{{Proto: "tcp", From: 8000, To: 9000}}},
		{Fallback: true, Ports: []PortRange{{Proto: "tcp", From: 8099, To: 8099}}},
	} {
		if !hasCode(guard().CheckClassifier(c), "POLICY_MANAGEMENT_CONFLICT", domain.SeverityError) {
			t.Fatalf("%+v must be rejected", c)
		}
	}
}

// 全量策略（fallback / 0.0.0.0/0）是主用例（双线冗余、全部出网），不能拒：只给 warning。
func TestGuardAllowsUniversalWithWarning(t *testing.T) {
	for _, c := range []Classifier{{Fallback: true}, {DstCIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}} {
		iss := guard().CheckClassifier(c)
		if hasCode(iss, "POLICY_MANAGEMENT_CONFLICT", domain.SeverityError) { t.Fatalf("universal rejected: %v", iss) }
		if !hasCode(iss, "POLICY_MANAGEMENT_COVERED", domain.SeverityWarning) { t.Fatalf("want warning: %v", iss) }
	}
}

// 只命中管理端口的「外部」策略合法（到不了 127.0.0.1 或 NAS 管理地址）。
func TestGuardAllowsPortWithExternalDst(t *testing.T) {
	c := Classifier{DstCIDRs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		Ports: []PortRange{{Proto: "tcp", From: 8099, To: 8099}}}
	if hasCode(guard().CheckClassifier(c), "POLICY_MANAGEMENT_CONFLICT", domain.SeverityError) { t.Fatal("legal policy rejected") }
}

func TestNewGuardDefaults(t *testing.T) {
	g := NewGuard(nil, 0, nil)
	if g.Port != 8099 { t.Fatalf("default port %d", g.Port) }
	found := false
	for _, p := range g.Prefixes { if p.String() == "127.0.0.0/8" { found = true } }
	if !found { t.Fatalf("loopback must always be guarded: %v", g.Prefixes) }
}
```

- [ ] **Step 2: 运行确认失败** — `go test ./internal/policy -run TestGuard -v` → FAIL。

- [ ] **Step 3: 实现** `internal/policy/guard.go`

```go
package policy

import (
	"net/netip"
	"strconv"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

// Guard 描述「管理面」在路由维度上的身份：一组目的地前缀 + 管理端口。
//
// 两层保护，缺一不可：
//  1. 编译期拒绝**显式**命中（本文件）——用户明确写了「到 192.168.10.133 走 VPN」时
//     不能默默纠正，必须报错；
//  2. 运行期兜底（compile.go 的 guard 规则 + render_ip.go 的高优先级 ip rule）——
//     「全部出网」这类合法策略必然覆盖管理面，靠规则豁免而不是拒绝。
//
// 只做 1 会让「双线冗余」主用例不可用；只做 2 则丢掉不变量 4 的编译期保证。
type Guard struct {
	Prefixes   []netip.Prefix // 管理面目的地（含 127.0.0.0/8）
	Port       uint16
	LocalCIDRs []netip.Prefix // NAS 所在 LAN（站点到站点冲突源）
}

// NewGuard 构造守卫。127.0.0.0/8 恒定在内：管理面默认监听 127.0.0.1:8099，
// 本机自连是 boot_guard 的检查项之一，回环必须永远受保护。
func NewGuard(mgmtAddrs []netip.Prefix, port uint16, localCIDRs []netip.Prefix) Guard {
	all := append([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, mgmtAddrs...)
	if port == 0 { port = 8099 }
	return Guard{Prefixes: MergePrefixes(all), Port: port, LocalCIDRs: MergePrefixes(localCIDRs)}
}

// CheckClassifier 判定一条分类条件是否会命中管理面。
//
// 判据刻意不对称（漏报=把用户锁在门外；误报=一条可读的错误信息）：
//   - 目标前缀与管理面前缀相交且**不是 0.0.0.0/0** → error；
//   - 端口覆盖管理端口，且（fallback 或没有任何目标限制）→ error（"所有目标的管理端口"）；
//   - 仅被 0.0.0.0/0 或 fallback 覆盖 → warning（由运行期兜底保护）。
func (g Guard) CheckClassifier(c Classifier) []domain.Issue {
	var iss []domain.Issue
	for _, dst := range c.DstCIDRs {
		if isUniversal(dst) { continue }
		for _, gp := range g.Prefixes {
			if Overlaps(dst, gp) {
				iss = append(iss, managementConflict("match.dst_cidrs",
					"策略目标网段 "+dst.String()+" 覆盖了管理面 "+gp.String()+"，会把管理流量送进隧道",
					"把目标收窄到不包含管理地址，或去掉目标改用兜底策略（兜底由守卫规则保护）"))
				break
			}
		}
	}
	if portsCover(c.Ports, g.Port) && (c.Fallback || len(c.DstCIDRs) == 0) {
		iss = append(iss, managementConflict("match.ports",
			"策略命中端口 "+strconv.Itoa(int(g.Port))+" 且不限制目标，会连管理端口一起打标",
			"给策略加上目标网段，或去掉该端口段"))
	}
	if c.Fallback || anyUniversal(c.DstCIDRs) {
		iss = append(iss, domain.Issue{Field: "match", Code: "POLICY_MANAGEMENT_COVERED",
			Severity: domain.SeverityWarning,
			Message:  "该策略覆盖了管理流量；已由 guard 规则与高优先级 ip rule 豁免（管理面不受影响）"})
	}
	return iss
}

func managementConflict(field, msg, hint string) domain.Issue {
	return domain.Issue{Field: field, Code: "POLICY_MANAGEMENT_CONFLICT", Severity: domain.SeverityError, Message: msg, Hint: hint}
}

func isUniversal(p netip.Prefix) bool { return p.IsValid() && p.Bits() == 0 && p.Addr().IsUnspecified() }

func anyUniversal(ps []netip.Prefix) bool {
	for _, p := range ps { if isUniversal(p) { return true } }
	return false
}

func portsCover(ports []PortRange, port uint16) bool {
	for _, p := range ports { if p.From <= port && port <= p.To { return true } }
	return false
}
```

- [ ] **Step 4: 运行确认通过** — `go build ./... && go vet ./... && go test ./internal/policy -run TestGuard -v` → PASS

- [ ] **Step 5: 提交** — `git add internal/policy/guard.go internal/policy/guard_test.go && git commit -m "feat(policy): 管理面守卫——显式命中编译期拒绝，全量覆盖降级为告警"`

### Task 5: 规则集编译（纯函数 `Ruleset`）

**前置任务：** Task 3、4
**Files:** Create `internal/policy/compile.go`; Test `internal/policy/compile_test.go`
**Interfaces:**
- Consumes: `Classifier`、`Policy.HopsSorted()`、`Guard.CheckClassifier`、`MergePrefixes`
- Produces: `policy.Tunnel{ProfileID, Iface string; Idx int; Mark uint32; Table, Prio int; Masquerade, Up bool}`、`policy.Set{Name string; Elements []netip.Prefix}`、`policy.Match{DstSet, SrcSet string; Ports []PortRange; Cgroup string}`、`policy.MarkRule{Comment, PolicyID string; HopPriority int; Mark uint32; Direct bool; Match Match}`、`policy.Ruleset{Generation int64; Guard Guard; Sets []Set; Tunnels []Tunnel; MarkOut, MarkPre []MarkRule; NoMasqIfaces, ForwardIfaces []string; Warnings []domain.Issue}`、`policy.CompileInput{Policies []Policy; Tunnels []Tunnel; Active map[string]string; Guard Guard; Generation int64}`、`func Compile(in CompileInput) (Ruleset, error)`、错误 `policy.ErrMgmtConflict`/`policy.ErrNoTunnel`

- [ ] **Step 1: 写失败测试** `internal/policy/compile_test.go`

```go
package policy

import (
	"errors"
	"net/netip"
	"strconv"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

func tun(id string, idx int, up bool) Tunnel {
	return Tunnel{ProfileID: id, Iface: "fnv-wg" + strconv.Itoa(idx), Idx: idx, Mark: TunnelMark(idx),
		Table: TunnelTable(idx), Prio: TunnelPrio(idx), Masquerade: true, Up: up}
}

func input() CompileInput {
	return CompileInput{
		Policies: []Policy{
			{ID: "pol_e5f6a7b8", Name: "qb", Enabled: true, SortOrder: 0,
				Match:  Classifier{DstCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}, Cgroups: []string{"system.slice/qbittorrent.service"}},
				Egress: []EgressHop{{Priority: 1, ProfileID: "prof_bbbbbbbb"}}},
			{ID: "pol_a1b2c3d4", Name: "all", Enabled: true, SortOrder: 1,
				Match:  Classifier{SrcCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}, Fallback: true},
				Egress: []EgressHop{{Priority: 1, ProfileID: "prof_aaaaaaaa"}, {Priority: 2, ProfileID: "prof_bbbbbbbb"}}},
			{ID: "pol_off00000", Name: "off", Enabled: false, Egress: []EgressHop{{Priority: 1}}},
		},
		Tunnels: []Tunnel{tun("prof_aaaaaaaa", 1, true), tun("prof_bbbbbbbb", 2, true)},
		Active:  map[string]string{"pol_e5f6a7b8": "prof_bbbbbbbb", "pol_a1b2c3d4": "prof_aaaaaaaa"},
		Guard:   NewGuard([]netip.Prefix{netip.MustParsePrefix("192.168.10.133/32")}, 8099, nil),
	}
}

func hasWarn(iss []domain.Issue, code string) bool {
	for _, i := range iss { if i.Code == code { return true } }
	return false
}

func TestCompileOrderingAndMarks(t *testing.T) {
	rs, err := Compile(input())
	if err != nil { t.Fatal(err) }
	if len(rs.MarkOut) != 3 || rs.MarkOut[0].Comment != "guard:management" { t.Fatalf("%+v", rs.MarkOut) }
	if rs.MarkOut[1].Mark != 0x5602 || rs.MarkOut[2].Mark != 0x5601 { t.Fatalf("marks %+v", rs.MarkOut) }
	if !rs.MarkOut[2].Match.fallback { t.Fatal("fallback policy must be last") }
	for _, r := range rs.MarkOut { if r.PolicyID == "pol_off00000" { t.Fatal("disabled policy compiled") } }
}

// cgroup 只在 output 钩子可用：带 cgroups 的策略不得进 mark_pre（否则误伤全部转发流量）。
func TestCompileCgroupNotForwarded(t *testing.T) {
	rs, err := Compile(input())
	if err != nil { t.Fatal(err) }
	if len(rs.MarkPre) != 2 { t.Fatalf("%+v", rs.MarkPre) }
	for _, r := range rs.MarkPre { if r.PolicyID == "pol_e5f6a7b8" { t.Fatal("cgroup policy leaked into mark_pre") } }
	if !hasWarn(rs.Warnings, "CLASSIFIER_CGROUP_LOCAL_ONLY") { t.Fatalf("%v", rs.Warnings) }
}

// 故障切换的真实语义：只改 active → 同一条规则的 mark 变，集合与顺序不动。
func TestCompileSwitchOnlyChangesMark(t *testing.T) {
	in := input()
	in.Active["pol_a1b2c3d4"] = "prof_bbbbbbbb"
	rs, err := Compile(in)
	if err != nil { t.Fatal(err) }
	if rs.MarkOut[2].Mark != 0x5602 || len(rs.Sets) != 2 { t.Fatalf("%+v %v", rs.MarkOut[2], rs.Sets) }
}

// 所有候选都不可用 → 直连（不打标）+ 告警；不得保留一个 down 的出口。
func TestCompileAllHopsDownDegradesToDirect(t *testing.T) {
	in := input()
	in.Tunnels = []Tunnel{tun("prof_aaaaaaaa", 1, false), tun("prof_bbbbbbbb", 2, false)}
	rs, err := Compile(in)
	if err != nil { t.Fatal(err) }
	if !rs.MarkOut[2].Direct || !hasWarn(rs.Warnings, "POLICY_ALL_EGRESS_DOWN") { t.Fatalf("%+v %v", rs.MarkOut[2], rs.Warnings) }
}

// 显式命中管理面 → 编译失败（不变量 4 的落点）。
func TestCompileRejectsManagementConflict(t *testing.T) {
	in := input()
	in.Policies = []Policy{{ID: "pol_badbad12", Name: "bad", Enabled: true,
		Match:  Classifier{Ports: []PortRange{{Proto: "tcp", From: 8099, To: 8099}}},
		Egress: []EgressHop{{Priority: 1, ProfileID: "prof_aaaaaaaa"}}}}
	if _, err := Compile(in); !errors.Is(err, ErrMgmtConflict) { t.Fatalf("want ErrMgmtConflict, got %v", err) }
}

// 引用了不存在的隧道 → 拒绝（不能编出指向幻影接口的规则）。
func TestCompileRejectsUnknownTunnel(t *testing.T) {
	in := input()
	in.Active["pol_a1b2c3d4"] = "prof_missing0"
	if _, err := Compile(in); !errors.Is(err, ErrNoTunnel) { t.Fatalf("want ErrNoTunnel, got %v", err) }
}
```

- [ ] **Step 2: 运行确认失败** — `go test ./internal/policy -run TestCompile -v` → FAIL。

- [ ] **Step 3: 实现** `internal/policy/compile.go`

```go
package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

var (
	ErrMgmtConflict = errors.New("policy: management conflict")
	ErrNoTunnel     = errors.New("policy: policy references an unknown tunnel")
)

// Tunnel 是编译期看到的隧道视图（engine 从 profiles 表投影而来）。
type Tunnel struct {
	ProfileID  string
	Iface      string
	Idx        int
	Mark       uint32
	Table      int
	Prio       int
	Masquerade bool // false = site-to-site 的 no_masquerade
	Up         bool
	// Source 是本隧道用来出网的源地址（探测时绑定它，否则回包路由不对）。
	// 由 app.tunnelsFromStore 从 spec 的 Address 投影而来。
	Source netip.Addr
}

type Set struct{ Name string; Elements []netip.Prefix }

// Match 是一条 nft 规则的匹配部分（空字段 = 不匹配该维度）。
type Match struct {
	DstSet, SrcSet string
	Ports          []PortRange
	Cgroup         string // 空 = 不按进程匹配
	fallback       bool
}

type MarkRule struct {
	Comment     string
	PolicyID    string
	HopPriority int
	Mark        uint32
	Direct      bool
	Match       Match
}

// Ruleset 是一次编译的完整产物：纯数据，可 JSON 化、可 diff、可落黄金文件。
type Ruleset struct {
	Generation    int64
	Guard         Guard
	Sets          []Set
	Tunnels       []Tunnel
	MarkOut       []MarkRule
	MarkPre       []MarkRule
	NoMasqIfaces  []string
	ForwardIfaces []string
	Warnings      []domain.Issue
}

type CompileInput struct {
	Policies   []Policy
	Tunnels    []Tunnel
	Active     map[string]string // policyID → 当前生效 profileID（"" = 直连）
	Guard      Guard
	Generation int64
}

// hopChoice 是编译期的出口选择结果（Mark 由隧道决定，不进持久化模型）。
type hopChoice struct{ Priority int; ProfileID string; Mark uint32 }

// Compile 把策略集合编译成规则集。**纯函数**：不读环境、不跑命令、不看时钟。
//
// 顺序规则（决定语义，不可调）：
//  1. 只编启用的策略；
//  2. 非兜底策略按 SortOrder 在前，兜底一律最后（否则吞掉后面所有策略）；
//  3. 每条策略产出一条 mark_out 规则；带 cgroups 的策略不进 mark_pre。
func Compile(in CompileInput) (Ruleset, error) {
	rs := Ruleset{Generation: in.Generation, Guard: in.Guard}
	tuns := map[string]Tunnel{}
	for _, t := range in.Tunnels {
		if err := ValidateIdx(t.Idx); err != nil { return Ruleset{}, err }
		if t.Mark != TunnelMark(t.Idx) || t.Table != TunnelTable(t.Idx) || t.Prio != TunnelPrio(t.Idx) {
			return Ruleset{}, fmt.Errorf("policy: tunnel %s has inconsistent id space", t.ProfileID)
		}
		tuns[t.ProfileID] = t
	}
	// Active 里指向不存在的隧道 → 立刻失败。不能"查不到就当直连"：那会把一条
	// 本该走 VPN 的策略静默变成直连（等于泄露），而用户看到的是"一切正常"。
	for pid, profileID := range in.Active {
		if profileID == "" { continue }
		if _, ok := tuns[profileID]; !ok {
			return Ruleset{}, fmt.Errorf("%w: policy %s active hop %q", ErrNoTunnel, pid, profileID)
		}
	}
	rs.Tunnels = append(rs.Tunnels, in.Tunnels...)
	sort.Slice(rs.Tunnels, func(i, j int) bool { return rs.Tunnels[i].Idx < rs.Tunnels[j].Idx })
	for _, t := range rs.Tunnels {
		rs.ForwardIfaces = append(rs.ForwardIfaces, t.Iface)
		if !t.Masquerade { rs.NoMasqIfaces = append(rs.NoMasqIfaces, t.Iface) }
	}

	policies := make([]Policy, 0, len(in.Policies))
	for _, p := range in.Policies { if p.Enabled { policies = append(policies, p) } }
	sort.SliceStable(policies, func(i, j int) bool {
		if fi, fj := policies[i].Match.Fallback, policies[j].Match.Fallback; fi != fj { return !fi }
		return policies[i].SortOrder < policies[j].SortOrder
	})

	var errs error
	rs.MarkOut = append(rs.MarkOut, MarkRule{Comment: "guard:management"})
	rs.MarkPre = append(rs.MarkPre, MarkRule{Comment: "guard:management"})

	for _, p := range policies {
		for _, i := range append(p.Match.Validate("match"), in.Guard.CheckClassifier(p.Match)...) {
			if i.Severity == domain.SeverityError {
				errs = errors.Join(errs, fmt.Errorf("%w: policy %s %s: %s", ErrMgmtConflict, p.ID, i.Field, i.Message))
			} else {
				rs.Warnings = append(rs.Warnings, i)
			}
		}
		hop, direct, ok := pickHop(p, in.Active[p.ID], tuns)
		if !ok {
			direct = true
			rs.Warnings = append(rs.Warnings, domain.Issue{Field: "egress", Code: "POLICY_ALL_EGRESS_DOWN",
				Severity: domain.SeverityWarning,
				Message:  "策略 " + p.Name + " 的所有候选隧道当前都不可用，已临时改为直连"})
		}
		m, sets := buildMatch(p)
		rs.Sets = append(rs.Sets, sets...)
		rule := MarkRule{PolicyID: p.ID, HopPriority: hop.Priority, Direct: direct, Match: m}
		if direct {
			// 直连 = 不打标（留在 main 表），但仍 return：避免被后面的兜底策略抢走。
			rule.Comment = p.ID + ":direct"
		} else {
			rule.Mark, rule.Comment = hop.Mark, p.ID+":hop"+strconv.Itoa(hop.Priority)
		}
		rs.MarkOut = append(rs.MarkOut, rule)
		if len(p.Match.Cgroups) > 0 {
			rs.Warnings = append(rs.Warnings, domain.Issue{Field: "match.cgroups", Code: "CLASSIFIER_CGROUP_LOCAL_ONLY",
				Severity: domain.SeverityWarning,
				Message:  "策略 " + p.Name + " 按进程分类，只对本机进程生效（转发流量无法按进程匹配）"})
			continue
		}
		pre := rule
		pre.Match.Cgroup, pre.Comment = "", rule.Comment+":fwd"
		rs.MarkPre = append(rs.MarkPre, pre)
	}
	if errs != nil { return Ruleset{}, errs }
	sort.Slice(rs.Sets, func(i, j int) bool { return rs.Sets[i].Name < rs.Sets[j].Name })
	return rs, nil
}

// pickHop 按优先级挑第一个「隧道存在且 up」的候选；active 优先（它是健康决策的结果），
// 只有它确实不可用时才顺延。都不行 → ok=false（调用方降级直连并告警）。
func pickHop(p Policy, activeID string, tuns map[string]Tunnel) (hopChoice, bool, bool) {
	hops := p.HopsSorted()
	for _, h := range hops {
		if h.ProfileID == "" { return hopChoice{Priority: h.Priority}, true, true }
		if activeID != "" && h.ProfileID != activeID { continue }
		if t, ok := tuns[h.ProfileID]; ok && t.Up {
			return hopChoice{Priority: h.Priority, ProfileID: t.ProfileID, Mark: t.Mark}, false, true
		}
	}
	// active 不可用时按优先级重挑一次（不含 active 约束）。
	if activeID != "" {
		for _, h := range hops {
			if h.ProfileID == "" { return hopChoice{Priority: h.Priority}, true, true }
			if t, ok := tuns[h.ProfileID]; ok && t.Up {
				return hopChoice{Priority: h.Priority, ProfileID: t.ProfileID, Mark: t.Mark}, false, true
			}
		}
	}
	return hopChoice{}, false, false
}

// buildMatch 把分类条件转成「引用命名集合」的匹配描述并产出集合。
// 引用集合而不是内联列表：改 CIDR 时集合整体替换，规则文本不变（diff 一眼可读）。
func buildMatch(p Policy) (Match, []Set) {
	var m Match
	var sets []Set
	if len(p.Match.DstCIDRs) > 0 {
		m.DstSet = "fnv_dst_" + p.ID
		sets = append(sets, Set{Name: m.DstSet, Elements: MergePrefixes(p.Match.DstCIDRs)})
	}
	if len(p.Match.SrcCIDRs) > 0 {
		m.SrcSet = "fnv_src_" + p.ID
		sets = append(sets, Set{Name: m.SrcSet, Elements: MergePrefixes(p.Match.SrcCIDRs)})
	}
	m.Ports, m.fallback = p.Match.Ports, p.Match.Fallback
	if len(p.Match.Cgroups) > 0 { m.Cgroup = p.Match.Cgroups[0] }
	return m, sets
}
```


- [ ] **Step 4: 运行确认通过** — `go build ./... && go vet ./... && go test ./internal/policy -run TestCompile -v` → PASS

- [ ] **Step 5: 提交** — `git add internal/policy/compile.go internal/policy/compile_test.go && git commit -m "feat(policy): 规则集编译（有序候选/兜底在后/cgroup 只进 output/全候选不可用降级直连）"`

---

### Task 6: nft 规则集渲染（黄金文件逐字节）

**前置任务：** Task 5
**Files:** Create `internal/policy/render_nft.go`; Test `internal/policy/render_nft_test.go`; Golden `testdata/golden/ruleset_basic.nft`、`ruleset_guard_only.nft`
**Interfaces:** Produces `policy.RenderNft(rs Ruleset) (string, error)`（确定性文本，末尾恰好一个 `\n`）

- [ ] **Step 1: 写失败测试** `internal/policy/render_nft_test.go`

```go
package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func golden(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "golden", name))
	if err != nil { t.Fatalf("golden %s: %v", name, err) }
	return string(b)
}

// 逐字节比对：规则集会被 nft 逐行解析，多一个空行/少一个空格都是回归。
func TestRenderNftBasicsGolden(t *testing.T) {
	rs, err := Compile(input())
	if err != nil { t.Fatal(err) }
	rs.Generation = 7
	got, err := RenderNft(rs)
	if err != nil { t.Fatal(err) }
	if want := golden(t, "ruleset_basic.nft"); got != want {
		t.Fatalf("--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestRenderNftGuardOnlyGolden(t *testing.T) {
	rs, err := Compile(CompileInput{Guard: NewGuard(nil, 8099, nil), Generation: 1})
	if err != nil { t.Fatal(err) }
	got, err := RenderNft(rs)
	if err != nil { t.Fatal(err) }
	if want := golden(t, "ruleset_guard_only.nft"); got != want {
		t.Fatalf("--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

// 不变式：永不出现 flush ruleset / 他表名 / 明文密钥；只声明自有表。
func TestRenderNftTouchesOnlyOwnTable(t *testing.T) {
	rs, err := Compile(input())
	if err != nil { t.Fatal(err) }
	got, err := RenderNft(rs)
	if err != nil { t.Fatal(err) }
	for _, forbidden := range []string{"flush ruleset", "table ip ", "table inet filter", "iptables", "PrivateKey"} {
		if strings.Contains(got, forbidden) { t.Fatalf("ruleset contains %q", forbidden) }
	}
	if !strings.Contains(got, "table inet fnosvpn") { t.Fatal("must declare own table") }
}
```

- [ ] **Step 2: 运行确认失败** — `go test ./internal/policy -run TestRenderNft -v` → FAIL。

- [ ] **Step 3: 实现** `internal/policy/render_nft.go`

```go
package policy

import (
	"fmt"
	"strings"
)

// RenderNft 把 Ruleset 渲染成一份可 `nft -f` 的完整规则集文本。
//
// 三段式前导（table / delete table / table { … }）是「原子替换单表」的标准写法：
//   - 第一行 `table inet fnosvpn` 在表缺失时创建（存在时是无副作用的 add）；
//   - `delete table` 保证重复装载不残留旧链/旧集合；
//   - 三行在**同一个 netlink 事务**里提交，中间态对数据面不可见。
//
// 绝不 flush 他人表：本函数输出里不会出现除 fnosvpn 之外的任何表名。
func RenderNft(rs Ruleset) (string, error) {
	var b strings.Builder
	b.WriteString("# fnosvpn ruleset — generated by internal/policy; DO NOT EDIT\n")
	fmt.Fprintf(&b, "# generation: %d\n", rs.Generation)
	b.WriteString("table inet fnosvpn\n")
	b.WriteString("delete table inet fnosvpn\n")
	b.WriteString("table inet fnosvpn {\n")

	// 管理面集合恒定存在（即便没有任何策略）：guard 规则要靠它。
	fmt.Fprintf(&b, "\tset fnv_mgmt {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { %s }\n\t}\n",
		strings.Join(PrefixStrings(rs.Guard.Prefixes), ", "))
	for _, s := range rs.Sets {
		if len(s.Elements) == 0 { continue }
		fmt.Fprintf(&b, "\tset %s {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { %s }\n\t}\n",
			s.Name, strings.Join(PrefixStrings(s.Elements), ", "))
	}

	b.WriteString("\n\tchain mark_out {\n\t\ttype route hook output priority mangle; policy accept;\n")
	b.WriteString(guardRuleLine())
	for _, r := range rs.MarkOut[1:] {
		line, err := markRuleLine(r, true)
		if err != nil { return "", err }
		b.WriteString(line)
	}
	b.WriteString("\t}\n")

	b.WriteString("\n\tchain mark_pre {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n")
	b.WriteString(guardRuleLine())
	for _, r := range rs.MarkPre[1:] {
		line, err := markRuleLine(r, false)
		if err != nil { return "", err }
		b.WriteString(line)
	}
	b.WriteString("\t}\n")

	b.WriteString("\n\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
	for _, t := range rs.Tunnels {
		if !t.Masquerade {
			// site-to-site：对端自己知道回程路由，masquerade 会抹掉源地址、破坏对端策略。
			fmt.Fprintf(&b, "\t\t# no_masquerade: %s\n", t.Iface)
			continue
		}
		fmt.Fprintf(&b, "\t\toifname %q masquerade comment %q\n", t.Iface, "tun:"+t.Iface)
	}
	b.WriteString("\t}\n")

	// 转发放行 + MSS clamp：服务端要转发站点间流量，且必须夹 MSS 免得 PMTU 黑洞。
	b.WriteString("\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n")
	for _, iface := range rs.ForwardIfaces {
		fmt.Fprintf(&b, "\t\tiifname %q accept comment %q\n", iface, "fwd:"+iface+":in")
		fmt.Fprintf(&b, "\t\toifname %q accept comment %q\n", iface, "fwd:"+iface+":out")
		fmt.Fprintf(&b, "\t\tiifname %q tcp flags syn tcp option maxseg size set rt mtu\n", iface)
		fmt.Fprintf(&b, "\t\toifname %q tcp flags syn tcp option maxseg size set rt mtu\n", iface)
	}
	b.WriteString("\t}\n}\n")
	return b.String(), nil
}

// guardRuleLine 是两条链的第一条规则：管理面直接放过，永不被打标。
func guardRuleLine() string {
	return "\t\tip daddr @fnv_mgmt counter return comment \"guard:management\"\n"
}

// markRuleLine 渲染一条打标规则。匹配维度全部 AND。
// `counter` 放在 `meta mark set` 之前：统计的是「命中策略的包数」，与是否切换无关。
func markRuleLine(r MarkRule, withCgroup bool) (string, error) {
	var parts []string
	if r.Match.SrcSet != "" { parts = append(parts, "ip saddr @"+r.Match.SrcSet) }
	if r.Match.DstSet != "" { parts = append(parts, "ip daddr @"+r.Match.DstSet) }
	if len(r.Match.Ports) > 0 {
		byProto := map[string][]string{}
		for _, p := range r.Match.Ports {
			if p.From == p.To {
				byProto[p.Proto] = append(byProto[p.Proto], fmt.Sprint(p.From))
			} else {
				byProto[p.Proto] = append(byProto[p.Proto], fmt.Sprintf("%d-%d", p.From, p.To))
			}
		}
		for _, proto := range []string{"tcp", "udp"} { // 固定顺序 ⇒ 确定性输出
			if v, ok := byProto[proto]; ok {
				parts = append(parts, proto+" dport { "+strings.Join(v, ", ")+" }")
			}
		}
	}
	if withCgroup && r.Match.Cgroup != "" {
		if err := ValidateCgroupPath(r.Match.Cgroup); err != nil { return "", err }
		parts = append(parts, fmt.Sprintf("socket cgroupv2 level %d %q", CgroupLevel(r.Match.Cgroup), r.Match.Cgroup))
	}
	prefix := ""
	if len(parts) > 0 { prefix = strings.Join(parts, " ") + " " }
	action := "counter return"
	if !r.Direct { action = "counter meta mark set " + MarkString(r.Mark) + " return" }
	return fmt.Sprintf("\t\t%s%s comment %q\n", prefix, action, r.Comment), nil
}
```

- [ ] **Step 4: 写出黄金文件**（内容 = 上面代码对 `input()` / guard-only 的实际输出）

`testdata/golden/ruleset_basic.nft`：

```
# fnosvpn ruleset — generated by internal/policy; DO NOT EDIT
# generation: 7
table inet fnosvpn
delete table inet fnosvpn
table inet fnosvpn {
	set fnv_mgmt {
		type ipv4_addr
		flags interval
		elements = { 127.0.0.0/8, 192.168.10.133/32 }
	}
	set fnv_dst_pol_e5f6a7b8 {
		type ipv4_addr
		flags interval
		elements = { 192.168.50.0/24 }
	}
	set fnv_src_pol_a1b2c3d4 {
		type ipv4_addr
		flags interval
		elements = { 192.168.10.0/24 }
	}

	chain mark_out {
		type route hook output priority mangle; policy accept;
		ip daddr @fnv_mgmt counter return comment "guard:management"
		ip daddr @fnv_dst_pol_e5f6a7b8 socket cgroupv2 level 2 "system.slice/qbittorrent.service" counter meta mark set 0x5602 return comment "pol_e5f6a7b8:hop1"
		ip saddr @fnv_src_pol_a1b2c3d4 counter meta mark set 0x5601 return comment "pol_a1b2c3d4:hop1"
	}

	chain mark_pre {
		type filter hook prerouting priority mangle; policy accept;
		ip daddr @fnv_mgmt counter return comment "guard:management"
		ip saddr @fnv_src_pol_a1b2c3d4 counter meta mark set 0x5601 return comment "pol_a1b2c3d4:hop1:fwd"
	}

	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "fnv-wg1" masquerade comment "tun:fnv-wg1"
		oifname "fnv-wg2" masquerade comment "tun:fnv-wg2"
	}

	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname "fnv-wg1" accept comment "fwd:fnv-wg1:in"
		oifname "fnv-wg1" accept comment "fwd:fnv-wg1:out"
		iifname "fnv-wg1" tcp flags syn tcp option maxseg size set rt mtu
		oifname "fnv-wg1" tcp flags syn tcp option maxseg size set rt mtu
		iifname "fnv-wg2" accept comment "fwd:fnv-wg2:in"
		oifname "fnv-wg2" accept comment "fwd:fnv-wg2:out"
		iifname "fnv-wg2" tcp flags syn tcp option maxseg size set rt mtu
		oifname "fnv-wg2" tcp flags syn tcp option maxseg size set rt mtu
	}
}
```

`testdata/golden/ruleset_guard_only.nft`（无策略、无隧道；两个后置链为空）：

```
# fnosvpn ruleset — generated by internal/policy; DO NOT EDIT
# generation: 1
table inet fnosvpn
delete table inet fnosvpn
table inet fnosvpn {
	set fnv_mgmt {
		type ipv4_addr
		flags interval
		elements = { 127.0.0.0/8 }
	}

	chain mark_out {
		type route hook output priority mangle; policy accept;
		ip daddr @fnv_mgmt counter return comment "guard:management"
	}

	chain mark_pre {
		type filter hook prerouting priority mangle; policy accept;
		ip daddr @fnv_mgmt counter return comment "guard:management"
	}

	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
	}

	chain forward {
		type filter hook forward priority filter; policy accept;
	}
}
```

- [ ] **Step 5: 运行确认通过并提交** — `go build ./... && go vet ./... && go test ./internal/policy -run TestRenderNft -v` → PASS。
  **需真机确认（不并入自动测试）**：`/usr/sbin/nft -c -f testdata/golden/ruleset_basic.nft` 退出 0（`-c` 只校验不装载，是本机唯一可做的真机侧验证）；三行前导重复装载两次不报错。
  `git add internal/policy/render_nft*.go testdata/golden/ruleset_*.nft && git commit -m "feat(policy): nft 规则集渲染（原子替换单表、guard、counter、MSS clamp）+ 黄金文件"`

---

### Task 7: `ip rule` / `ip route` argv 与差量

**前置任务：** Task 5
**Files:** Create `internal/policy/render_ip.go`; Test `internal/policy/render_ip_test.go`; Golden `route_ops_basic.txt`、`route_ops_after_restart.txt`、`iprule_show.txt`
**Interfaces:** Produces `policy.IPOp{Kind string; Argv []string; Timeout time.Duration}`（Kind ∈ `guard-rule-add|rule-add|rule-del|route-replace|route-del`）、`policy.RuleOps(Ruleset) []IPOp`、`policy.ExistingRule{Prio int; HasMark bool; Mark uint32; Table int; To netip.Prefix; HasTo bool}`、`policy.ParseIPRules(string) []ExistingRule`、`policy.DiffRuleOps(desired []IPOp, existing []ExistingRule) []IPOp`、`policy.RenderOpsText([]IPOp) string`

- [ ] **Step 1: 写失败测试** `internal/policy/render_ip_test.go`

```go
package policy

import "testing"

func TestRuleOpsGolden(t *testing.T) {
	rs, err := Compile(input())
	if err != nil { t.Fatal(err) }
	if got, want := RenderOpsText(RuleOps(rs)), golden(t, "route_ops_basic.txt"); got != want {
		t.Fatalf("--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

// 守卫规则必须排在最前（优先级 9900/9901）且 lookup main。
func TestRuleOpsGuardFirst(t *testing.T) {
	rs, _ := Compile(input())
	ops := RuleOps(rs)
	for i, want := range []struct{ cidr, prio string }{{"127.0.0.0/8", "9900"}, {"192.168.10.133/32", "9901"}} {
		argv := ops[i].Argv
		if ops[i].Kind != "guard-rule-add" || argv[3] != "add" || argv[4] != "to" || argv[5] != want.cidr ||
			argv[6] != "lookup" || argv[7] != "main" || argv[9] != want.prio {
			t.Fatalf("guard op %d: %v", i, argv)
		}
	}
}

// 每隧道一条 route（table 1000+idx）+ 一条 fwmark rule（priority 10000+idx）。
func TestRuleOpsPerTunnel(t *testing.T) {
	rs, _ := Compile(input())
	var routes, rules int
	for _, o := range RuleOps(rs) {
		switch o.Kind {
		case "route-replace":
			routes++
			if o.Argv[2] != "route" || o.Argv[3] != "replace" || o.Argv[4] != "default" || o.Argv[5] != "dev" {
				t.Fatalf("%v", o.Argv)
			}
		case "rule-add":
			rules++
			if o.Argv[4] != "fwmark" || (o.Argv[5] != MarkSelector(0x5601) && o.Argv[5] != MarkSelector(0x5602)) {
				t.Fatalf("%v", o.Argv)
			}
		}
	}
	if routes != 2 || rules != 2 { t.Fatalf("routes=%d rules=%d", routes, rules) }
}

// 差量：只删我方规则，且所有 del 在 add 之前（先加后删会出现两条抢流的中间态）。
func TestDiffRuleOpsGoldenAndSafety(t *testing.T) {
	rs, _ := Compile(input())
	got := DiffRuleOps(RuleOps(rs), ParseIPRules(golden(t, "iprule_show.txt")))
	if text, want := RenderOpsText(got), golden(t, "route_ops_after_restart.txt"); text != want {
		t.Fatalf("--- got ---\n%s\n--- want ---\n%s", text, want)
	}
	seenAdd := false
	for _, o := range got {
		switch o.Kind {
		case "rule-add", "route-replace", "guard-rule-add":
			seenAdd = true
		case "rule-del", "route-del":
			if seenAdd { t.Fatalf("del after add: %v", o.Argv) }
			if !isOurPrio(parsePrioFromDel(o.Argv)) && !MarkMatches(parseMarkFromDel(o.Argv)) {
				t.Fatalf("deleting foreign rule: %v", o.Argv)
			}
		}
	}
}

func TestParseIPRules(t *testing.T) {
	got := ParseIPRules(golden(t, "iprule_show.txt"))
	if len(got) != 4 { t.Fatalf("want 4, got %d: %+v", len(got), got) }
	if got[0].Prio != 0 || got[0].Table != 255 { t.Fatalf("%+v", got[0]) }
	if !got[2].HasMark || got[2].Mark != 0x5603 || got[2].Table != 1003 { t.Fatalf("%+v", got[2]) }
}
```

- [ ] **Step 2: 运行确认失败** — `go test ./internal/policy -run 'TestRuleOps|TestDiffRuleOps|TestParseIPRules' -v` → FAIL。

- [ ] **Step 3: 实现** `internal/policy/render_ip.go`

```go
package policy

import (
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	opGuardRule    = "guard-rule-add"
	opRuleAdd      = "rule-add"
	opRuleDel      = "rule-del"
	opRouteReplace = "route-replace"
	opRouteDel     = "route-del"

	// ipBin 是白名单里的绝对路径（allowlist.go 已含 /usr/sbin/ip）。
	ipBin = "/usr/sbin/ip"
	// opTimeout：ip 是本地 netlink 调用，5s 已非常宽松；超时说明内核异常。
	opTimeout = 5 * time.Second
)

// IPOp 是一条 ip 命令。Kind 只用于排序与日志，执行只看 Argv。
type IPOp struct {
	Kind    string
	Argv    []string
	Timeout time.Duration
}

// RuleOps 生成期望状态的完整命令序列。
//
// 顺序有语义：守卫必须在 mark 规则之前生效 →
//  1. 守卫（priority 9900+i，lookup main）
//  2. 每隧道默认路由（table 1000+idx）
//  3. 每隧道 fwmark → 该表（priority 10000+idx）
func RuleOps(rs Ruleset) []IPOp {
	var ops []IPOp
	for i, p := range rs.Guard.Prefixes {
		ops = append(ops, IPOp{Kind: opGuardRule, Timeout: opTimeout, Argv: []string{
			ipBin, "-4", "rule", "add", "to", p.String(), "lookup", "main", "priority", strconv.Itoa(GuardPrio(i))}})
	}
	for _, t := range rs.Tunnels {
		ops = append(ops, IPOp{Kind: opRouteReplace, Timeout: opTimeout, Argv: []string{
			ipBin, "-4", "route", "replace", "default", "dev", t.Iface, "table", strconv.Itoa(t.Table)}})
	}
	for _, t := range rs.Tunnels {
		ops = append(ops, IPOp{Kind: opRuleAdd, Timeout: opTimeout, Argv: []string{
			ipBin, "-4", "rule", "add", "fwmark", MarkSelector(t.Mark), "lookup", strconv.Itoa(t.Table),
			"priority", strconv.Itoa(t.Prio)}})
	}
	return ops
}

// ExistingRule 是 `ip -4 rule show` 里的一条。
type ExistingRule struct {
	Prio    int
	HasMark bool
	Mark    uint32
	Table   int
	To      netip.Prefix
	HasTo   bool
}

// ParseIPRules 解析 `ip -4 rule show`。样本（含 fnOS 自己的规则）：
//
//	0:	from all lookup local
//	9900:	from all to 127.0.0.0/8 lookup main
//	10003:	from all fwmark 0x5603 lookup 1003
//	32766:	from all lookup main
//
// 解析不了的行忽略而不是报错：它是外部输出，一行坏掉不该让整次收敛失败。
func ParseIPRules(out string) []ExistingRule {
	var rs []ExistingRule
	for _, line := range strings.Split(out, "\n") {
		prioStr, rest, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok { continue }
		prio, err := strconv.Atoi(strings.TrimSpace(prioStr))
		if err != nil { continue }
		r := ExistingRule{Prio: prio}
		f := strings.Fields(rest)
		for i := 0; i < len(f); i++ {
			switch f[i] {
			case "fwmark":
				if i+1 < len(f) {
					raw := strings.SplitN(f[i+1], "/", 2)[0]
					if m, err := strconv.ParseUint(strings.TrimPrefix(raw, "0x"), 16, 32); err == nil {
						r.Mark, r.HasMark = uint32(m), true
					}
					i++
				}
			case "to":
				if i+1 < len(f) {
					if p, err := netip.ParsePrefix(f[i+1]); err == nil {
						r.To, r.HasTo = p, true
					} else if a, err := netip.ParseAddr(f[i+1]); err == nil {
						r.To, r.HasTo = netip.PrefixFrom(a, 32), true
					}
					i++
				}
			case "lookup", "table":
				if i+1 < len(f) {
					if t, err := strconv.Atoi(f[i+1]); err == nil { r.Table = t }
					i++
				}
			}
		}
		rs = append(rs, r)
	}
	return rs
}

// DiffRuleOps 返回「删掉我们自己的旧规则 + 期望状态」的最终序列。
//
// 为什么要先删：`ip rule add` 重复添加返回 EEXIST（退出码 2），会让整次收敛失败，
// 而 `ip rule` 没有 replace。只删「我方」规则（mark 落在我方空间，或优先级落在
// 10001..10254 / 9900..9915），他人的规则一条都不碰。
func DiffRuleOps(desired []IPOp, existing []ExistingRule) []IPOp {
	var dels []IPOp
	for _, r := range existing {
		if r.HasMark && MarkMatches(r.Mark) {
			dels = append(dels, IPOp{Kind: opRuleDel, Timeout: opTimeout, Argv: []string{
				ipBin, "-4", "rule", "del", "fwmark", MarkSelector(r.Mark), "lookup", strconv.Itoa(r.Table),
				"priority", strconv.Itoa(r.Prio)}})
			continue
		}
		if isOurPrio(r.Prio) && r.HasTo {
			dels = append(dels, IPOp{Kind: opRuleDel, Timeout: opTimeout, Argv: []string{
				ipBin, "-4", "rule", "del", "to", r.To.String(), "lookup", "main", "priority", strconv.Itoa(r.Prio)}})
		}
	}
	// 幂等的代价是「删 + 加」两条命令，收益是「不需要记住上次装了什么」。
	return append(dels, desired...)
}

// isOurPrio 判定优先级是否落在我们的两个区间。
func isOurPrio(p int) bool {
	if p >= RuleBase+MinIdx && p <= RuleBase+MaxIdx { return true } // 10001..10254
	return p >= GuardPrioBase && p < GuardPrioBase+16                // 9900..9915
}

// RenderOpsText 渲染成黄金文件形态（每行一条 argv，空格分隔）。
func RenderOpsText(ops []IPOp) string {
	var b strings.Builder
	for _, o := range ops { b.WriteString(strings.Join(o.Argv, " ")); b.WriteString("\n") }
	return b.String()
}

func parseMarkFromDel(argv []string) uint32 {
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] == "fwmark" {
			m, _ := strconv.ParseUint(strings.TrimPrefix(strings.SplitN(argv[i+1], "/", 2)[0], "0x"), 16, 32)
			return uint32(m)
		}
	}
	return 0
}

func parsePrioFromDel(argv []string) int {
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] == "priority" { n, _ := strconv.Atoi(argv[i+1]); return n }
	}
	return 0
}
```

- [ ] **Step 4: 写黄金文件**

`testdata/golden/route_ops_basic.txt`：

```
/usr/sbin/ip -4 rule add to 127.0.0.0/8 lookup main priority 9900
/usr/sbin/ip -4 rule add to 192.168.10.133/32 lookup main priority 9901
/usr/sbin/ip -4 route replace default dev fnv-wg1 table 1001
/usr/sbin/ip -4 route replace default dev fnv-wg2 table 1002
/usr/sbin/ip -4 rule add fwmark 0x5601/0xff00 lookup 1001 priority 10001
/usr/sbin/ip -4 rule add fwmark 0x5602/0xff00 lookup 1002 priority 10002
```

`testdata/golden/iprule_show.txt`（fixture：含 fnOS 自己的 local/main 与一条**别人的**残留我方 mark=0x5603）：

```
0:	from all lookup local
9900:	from all to 127.0.0.0/8 lookup main
10003:	from all fwmark 0x5603 lookup 1003
32766:	from all lookup main
```

`testdata/golden/route_ops_after_restart.txt`（= `route_ops_basic.txt` 前插入一条删 0x5603 的 del）：

```
/usr/sbin/ip -4 rule del fwmark 0x5603/0xff00 lookup 1003 priority 10003
/usr/sbin/ip -4 rule del to 127.0.0.0/8 lookup main priority 9900
/usr/sbin/ip -4 rule add to 127.0.0.0/8 lookup main priority 9900
/usr/sbin/ip -4 rule add to 192.168.10.133/32 lookup main priority 9901
/usr/sbin/ip -4 route replace default dev fnv-wg1 table 1001
/usr/sbin/ip -4 route replace default dev fnv-wg2 table 1002
/usr/sbin/ip -4 rule add fwmark 0x5601/0xff00 lookup 1001 priority 10001
/usr/sbin/ip -4 rule add fwmark 0x5602/0xff00 lookup 1002 priority 10002
```

- [ ] **Step 5: 运行确认通过并提交** — `go build ./... && go vet ./... && go test ./internal/policy -run 'TestRuleOps|TestDiffRuleOps|TestParseIPRules' -v` → PASS；`git commit -m "feat(policy): ip rule/route argv 与差量（守卫在前、只删我方、先删后加）"`

---

### Task 8: 规则集原子装载 + 快照 + 失败回滚

**前置任务：** Task 6、7
**Files:** Create `internal/netctl/nft.go`; Test `internal/netctl/nft_test.go`
**Interfaces:**
- Consumes: `exec.Executor`、`policy.Ruleset`/`RenderNft`
- Produces:
  - `netctl.NewLoader(ex exec.Executor, runDir string) *Loader`
  - `(*Loader).Snapshot(ctx) (Snapshot, error)`、`netctl.Snapshot{Existed bool; Text string; CollectedAt time.Time}`
  - `(*Loader).Load(ctx, text string) (Receipt, error)`、`netctl.Receipt{Before Snapshot; Path string; Checked bool}`
  - `(*Loader).Restore(ctx, snap Snapshot) error`
  - 哨兵：`netctl.ErrLoadFailed`、`netctl.ErrRollbackFailed`
  - 常量 `netctl.RulesetPath(runDir string) string` = `<runDir>/ruleset.nft`

- [ ] **Step 1: 写失败测试** `internal/netctl/nft_test.go`

```go
package netctl

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

const sample = "table inet fnosvpn {\n\tchain mark_out {\n\t}\n}\n"

func loader(t *testing.T) (*Loader, *exec.DryRun, string) {
	t.Helper()
	root := t.TempDir()
	ex := exec.NewDryRun(root)
	return NewLoader(ex, "/var/lib/fnosvpn/run"), ex, root
}

// 装载必须恰好三条命令：快照(list) → 预检(-c -f) → 装载(-f)，且顺序固定。
func TestLoadOrderAndAtomicy(t *testing.T) {
	l, ex, root := loader(t)
	// 第一次 list 表示「表不存在」。
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{ExitCode: 1, Stderr: "No such file or directory"})
	if _, err := l.Load(context.Background(), sample); err != nil { t.Fatal(err) }
	var got []string
	for _, r := range ex.Records() {
		if r.Kind == "run" { got = append(got, strings.Join(r.Argv, " ")) }
	}
	want := []string{
		"/usr/sbin/nft list table inet fnosvpn",
		"/usr/sbin/nft -c -f " + RulesetPath("/var/lib/fnosvpn/run"),
		"/usr/sbin/nft -f " + RulesetPath("/var/lib/fnosvpn/run"),
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") { t.Fatalf("--- got ---\n%s\n--- want ---\n%s", strings.Join(got, "\n"), strings.Join(want, "\n")) }
	// 规则集文本落盘在影子根下（DryRun），且内容逐字节一致。
	var written bool
	for _, r := range ex.Records() {
		if r.Kind == "write" && r.Path == RulesetPath("/var/lib/fnosvpn/run") { written = true }
	}
	if !written { t.Fatalf("ruleset not written; root=%s records=%d", root, len(ex.Records())) }
}

// 预检失败 → 不装载，并回滚到快照（此例表不存在 ⇒ 回滚无动作），错误可判定。
func TestLoadStopsWhenCheckFails(t *testing.T) {
	l, ex, _ := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"}, exec.Result{ExitCode: 1})
	ex.SetRunOutput([]string{"/usr/sbin/nft", "-c", "-f", RulesetPath("/var/lib/fnosvpn/run")},
		exec.Result{ExitCode: 1, Stderr: "syntax error"})
	_, err := l.Load(context.Background(), sample)
	if !errors.Is(err, ErrLoadFailed) { t.Fatalf("want ErrLoadFailed, got %v", err) }
	for _, r := range ex.Records() {
		if r.Kind == "run" && strings.Contains(strings.Join(r.Argv, " "), "-f "+RulesetPath("/var/lib/fnosvpn/run")) &&
			!strings.Contains(strings.Join(r.Argv, " "), "-c -f") {
			t.Fatalf("must not commit after failed check: %v", r.Argv)
		}
	}
}

// 装载失败 → 用快照文本回滚（`nft -f` 一份恢复文件）。
func TestLoadRollsBackWithSnapshot(t *testing.T) {
	l, ex, _ := loader(t)
	ex.SetRunOutput([]string{"/usr/sbin/nft", "list", "table", "inet", "fnosvpn"},
		exec.Result{Stdout: "table inet fnosvpn { }"})
	ex.SetRunOutput([]string{"/usr/sbin/nft", "-f", RulesetPath("/var/lib/fnosvpn/run")},
		exec.Result{ExitCode: 1, Stderr: "boom"})
	if _, err := l.Load(context.Background(), sample); !errors.Is(err, ErrLoadFailed) { t.Fatalf("got %v", err) }
	found := false
	for _, r := range ex.Records() {
		if r.Kind == "run" && strings.Contains(strings.Join(r.Argv, " "), RulesetPath("/var/lib/fnosvpn/run")+".rollback") {
			found = true
		}
	}
	if !found { t.Fatal("rollback load must be issued") }
}

// DryRun 未注入输出 ⇒ 快照状态是「未观测」，不得当成「表不存在」。
func TestSnapshotUnobservedInDryRun(t *testing.T) {
	l, ex, _ := loader(t)
	snap, err := l.Snapshot(context.Background())
	if err != nil { t.Fatal(err) }
	if snap.Existed { t.Fatal("unobserved snapshot must not claim the table exists") }
	if !snap.Unobserved { t.Fatal("snapshot must be marked unobserved") }
	_ = ex
}
```

- [ ] **Step 2: 运行确认失败** — `go test ./internal/netctl -v` → FAIL（包不存在）。

- [ ] **Step 3: 实现** `internal/netctl/nft.go`

```go
// Package netctl 是策略路由的 I/O 层：规则集装载、ip rule/route 执行、探测 socket、
// 路由自检。所有副作用都经 exec.Executor；本包只做「把纯函数的产物落地」与「读回现状」。
package netctl

import (
	"context"
	"errors"
	"fmt"
	"path"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

const (
	// nftBin 是白名单里的绝对路径（allowlist.go 已含 /usr/sbin/nft）。
	nftBin = "/usr/sbin/nft"
	// tableName 是我们唯一拥有的表名。
	tableName = "fnosvpn"
	// nftTimeout：装载是本地 netlink 事务，10s 已很宽松。
	nftTimeout = 10 * time.Second
)

var (
	ErrLoadFailed     = errors.New("netctl: ruleset load failed")
	ErrRollbackFailed = errors.New("netctl: ruleset rollback failed")
)

// RulesetPath 是规则集临时文件的落点（在 run 目录，不进 /etc：它是可重建的产物）。
func RulesetPath(runDir string) string { return path.Join(runDir, "ruleset.nft") }

// Snapshot 是一次 `nft list table` 的结果。
//
// Unobserved 与「表不存在」必须分开：DryRun 下没注入输出时拿不到真实观测，
// 谎称「不存在」会让回滚路径跳过恢复（把用户的规则弄丢）。
type Snapshot struct {
	Existed     bool
	Unobserved  bool
	Text        string
	CollectedAt time.Time
}

type Receipt struct {
	Before  Snapshot
	Path    string
	Checked bool
}

type Loader struct {
	ex     exec.Executor
	runDir string
}

func NewLoader(ex exec.Executor, runDir string) *Loader { return &Loader{ex: ex, runDir: runDir} }

// Snapshot 取当前 `table inet fnosvpn` 的文本。
//
// 退出码非零有两种含义：表不存在（预期，首次装载）或 nft 不可用/无权限（异常）。
// 用 stderr 内容区分：含 "No such file" / "does not exist" 判为不存在，其余按未观测。
// DryRun 下未注入输出（空 stdout + exit 0）同样判为未观测。
func (l *Loader) Snapshot(ctx context.Context) (Snapshot, error) {
	res, err := l.ex.Run(ctx, exec.Command{
		Argv:    []string{nftBin, "list", "table", "inet", tableName},
		Timeout: nftTimeout,
	})
	if err != nil { return Snapshot{}, fmt.Errorf("%w: snapshot: %v", ErrLoadFailed, err) }
	snap := Snapshot{CollectedAt: time.Now().UTC()}
	switch {
	case res.ExitCode == 0 && res.Stdout != "":
		snap.Existed, snap.Text = true, res.Stdout
	case res.ExitCode == 0:
		snap.Unobserved = true // DryRun 未注入：既不能说存在，也不能说不存在
	case notExistMsg(res.Stderr):
		snap.Existed = false
	default:
		snap.Unobserved = true
	}
	return snap, nil
}

func notExistMsg(stderr string) bool {
	for _, s := range []string{"No such file or directory", "does not exist", "No such file"} {
		if len(stderr) >= len(s) && containsFold(stderr, s) { return true }
	}
	return false
}

// Load 原子装载一份规则集文本。顺序不可换：
//
//	1. 快照（失败也要能回滚）
//	2. 写临时文件（WriteFile，0600）
//	3. `nft -c -f` 预检（语法/语义错误在这里暴露，绝不带病装载）
//	4. `nft -f` 一次装载（单事务原子替换）
//	5. 失败 → 用快照文本 `nft -f` 恢复；无快照 → 什么都不做（表本来就不存在）
func (l *Loader) Load(ctx context.Context, text string) (Receipt, error) {
	snap, err := l.Snapshot(ctx)
	if err != nil { return Receipt{}, err }
	path := RulesetPath(l.runDir)
	if _, err := l.ex.WriteFile(ctx, path, []byte(text), 0o600); err != nil {
		return Receipt{}, fmt.Errorf("%w: write ruleset: %v", ErrLoadFailed, err)
	}
	if err := l.run(ctx, []string{nftBin, "-c", "-f", path}); err != nil {
		return Receipt{}, fmt.Errorf("%w: check failed: %v", ErrLoadFailed, err)
	}
	if err := l.run(ctx, []string{nftBin, "-f", path}); err != nil {
		if rbErr := l.Restore(ctx, snap); rbErr != nil {
			return Receipt{}, fmt.Errorf("%w: %v (rollback failed: %v)", ErrLoadFailed, err, rbErr)
		}
		return Receipt{}, fmt.Errorf("%w: %v (rolled back)", ErrLoadFailed, err)
	}
	return Receipt{Before: snap, Path: path, Checked: true}, nil
}

// Restore 把快照文本装回去。快照「未观测」时**不做任何事**并返回 nil：
// 硬猜一个状态再覆盖，可能把用户手工加的规则抹掉。调用方据 Receipt.Before 汇报。
func (l *Loader) Restore(ctx context.Context, snap Snapshot) error {
	if !snap.Existed || snap.Text == "" { return nil }
	path := RulesetPath(l.runDir) + ".rollback"
	if _, err := l.ex.WriteFile(ctx, path, []byte(snap.Text), 0o600); err != nil {
		return fmt.Errorf("%w: write snapshot: %v", ErrRollbackFailed, err)
	}
	if err := l.run(ctx, []string{nftBin, "-f", path}); err != nil {
		return fmt.Errorf("%w: %v", ErrRollbackFailed, err)
	}
	return nil
}

// run 执行一条 nft 命令并把非零退出码翻译成错误（回显 stderr，便于排障）。
func (l *Loader) run(ctx context.Context, argv []string) error {
	res, err := l.ex.Run(ctx, exec.Command{Argv: argv, Timeout: nftTimeout})
	if err != nil { return fmt.Errorf("run %v: %w", argv, err) }
	if res.ExitCode != 0 {
		return fmt.Errorf("run %v: exit %d: %s", argv, res.ExitCode, trimStderr(res.Stderr))
	}
	return nil
}

func trimStderr(s string) string {
	if len(s) > 200 { return s[:200] + "…" }
	if s == "" { return "<no stderr>" }
	return s
}

func containsFold(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if equalFoldASCII(s[i:i+len(sub)], sub) { return true }
	}
	return false
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) { return false }
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' { ca += 32 }
		if 'A' <= cb && cb <= 'Z' { cb += 32 }
		if ca != cb { return false }
	}
	return true
}
```

- [ ] **Step 4: 运行确认通过** — `go build ./... && go vet ./... && go test -race ./internal/netctl -v` → PASS

- [ ] **Step 5: 提交** — `git add internal/netctl/nft.go internal/netctl/nft_test.go && git commit -m "feat(netctl): 规则集原子装载（快照→nft -c 预检→nft -f→失败回滚）"`

### Task 9: ip rule/route 收敛执行 + 路由自检（`ROUTE_VERIFY_FAILED`）

**前置任务：** Task 7、8
**Files:** Create `internal/netctl/route.go`、`internal/netctl/verify.go`; Test `internal/netctl/route_test.go`、`internal/netctl/verify_test.go`; Golden `route_get_ok.txt`、`route_get_wrong_dev.txt`
**Interfaces:**
- Produces:
  - `netctl.(*Loader)` 同包新增 `ListRules(ctx) ([]policy.ExistingRule, bool, error)`（bool = observed）
  - `netctl.ApplyOps(ctx, ex exec.Executor, ops []policy.IPOp) error` —— 逐条执行，非零退出码即错误（含 argv 与 stderr）
  - `netctl.VerifyRoute(ctx context.Context, ex exec.Executor, probe netip.Addr, mark uint32, wantIface string) (Check, error)`；`netctl.Check{Probe netip.Addr; Mark uint32; Iface string; Table int; Observed bool; OK bool; Raw string}`
  - `netctl.VerifyManagement(ctx, ex, mgmt netip.Addr) (Check, error)` —— 断言 dev 不是 `fnv-*`
  - 哨兵 `netctl.ErrRouteVerifyFailed`（API 映射成 `ROUTE_VERIFY_FAILED`）

- [ ] **Step 1: 写失败测试** `internal/netctl/verify_test.go`

```go
package netctl

import (
	"context"
	"net/netip"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

func TestVerifyRouteParsesDev(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
		exec.Result{Stdout: "1.1.1.1 dev fnv-wg1 table 1001 src 10.181.0.2 mark 0x5601 uid 0\n"})
	chk, err := VerifyRoute(context.Background(), ex, netip.MustParseAddr("1.1.1.1"), 0x5601, "fnv-wg1")
	if err != nil { t.Fatal(err) }
	if !chk.Observed || !chk.OK || chk.Iface != "fnv-wg1" || chk.Table != 1001 { t.Fatalf("%+v", chk) }
}

func TestVerifyRouteReportsMismatch(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "1.1.1.1", "mark", "0x5601"},
		exec.Result{Stdout: "1.1.1.1 dev fnv-wg2 table 1002 src 10.182.0.2 mark 0x5601 uid 0\n"})
	chk, err := VerifyRoute(context.Background(), ex, netip.MustParseAddr("1.1.1.1"), 0x5601, "fnv-wg1")
	if err == nil { t.Fatal("mismatch must be an error") }
	if chk.OK || chk.Iface != "fnv-wg2" { t.Fatalf("%+v", chk) }
}

// DryRun 未注入输出 ⇒ unobserved，绝不能算通过（否则「自检」变成假绿）。
func TestVerifyRouteUnobservedIsNotPass(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	chk, err := VerifyRoute(context.Background(), ex, netip.MustParseAddr("1.1.1.1"), 0x5601, "fnv-wg1")
	if err != nil { t.Fatal(err) }
	if chk.Observed || chk.OK { t.Fatalf("unobserved must not pass: %+v", chk) }
}

// 管理面自检：`ip route get <mgmt>` 命中任何 fnv-* 都算失败。
func TestVerifyManagementRejectsTunnelDev(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "192.168.10.133"},
		exec.Result{Stdout: "192.168.10.133 dev fnv-wg1 src 10.181.0.2 uid 0\n"})
	if _, err := VerifyManagement(context.Background(), ex, netip.MustParseAddr("192.168.10.133")); err == nil {
		t.Fatal("management hit a tunnel dev — must fail")
	}
	ex.SetRunOutput([]string{"/usr/sbin/ip", "-4", "route", "get", "192.168.10.133"},
		exec.Result{Stdout: "192.168.10.133 dev eth0 src 192.168.10.133 uid 0\n"})
	if chk, err := VerifyManagement(context.Background(), ex, netip.MustParseAddr("192.168.10.133")); err != nil || !chk.OK {
		t.Fatalf("%+v %v", chk, err)
	}
}
```

- [ ] **Step 2: 运行确认失败** — `go test ./internal/netctl -run 'TestVerify' -v` → FAIL。

- [ ] **Step 3: 实现** `internal/netctl/verify.go`

```go
package netctl

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

// ErrRouteVerifyFailed 是「路由自检不通过」的哨兵（API 映射 ROUTE_VERIFY_FAILED）。
var ErrRouteVerifyFailed = errors.New("netctl: route verification failed")

// ipTimeout：ip 是本地 netlink 调用，5s 已非常宽松；超时说明内核/netlink 异常。
// （policy 包有同名含义的常量，但那是「生成命令时写的 Timeout 字段」；执行侧的超时
// 属于本包，刻意各写一份，避免两个包互相引用。）
const ipTimeout = 5 * time.Second

// Check 是一次自检结果。
//
// Observed=false 表示「没有拿到真实观测」（DryRun 未注入输出）——它**不同于失败**，
// 但也**不算通过**：上层必须把 unobserved 原样透出（与 probe 的语义一致）。
type Check struct {
	Probe    netip.Addr
	Mark     uint32
	Iface    string
	Table    int
	Observed bool
	OK       bool
	Raw      string
}

// VerifyRoute 断言「带该 mark 的探测流量走预期接口」。
//
// 这是 spec §6.3 第 5 步的最终一致性校验：规则集是否真的生效，只有内核的路由决策
// 说了算。用 `ip route get` 而不是看 nft 计数，是因为前者直接回答「这个包会从哪出去」。
func VerifyRoute(ctx context.Context, ex exec.Executor, probe netip.Addr, mark uint32, wantIface string) (Check, error) {
	if !probe.IsValid() || !probe.Is4() { return Check{}, fmt.Errorf("verify: probe must be IPv4") }
	argv := []string{"/usr/sbin/ip", "-4", "route", "get", probe.String(), "mark", policyMarkString(mark)}
	res, err := ex.Run(ctx, exec.Command{Argv: argv, Timeout: ipTimeout})
	if err != nil { return Check{}, fmt.Errorf("verify: run %v: %w", argv, err) }
	chk := Check{Probe: probe, Mark: mark, Raw: strings.TrimSpace(res.Stdout)}
	if res.ExitCode != 0 {
		return chk, fmt.Errorf("%w: %v exit %d", ErrRouteVerifyFailed, argv, res.ExitCode)
	}
	if chk.Raw == "" { return chk, nil } // DryRun 未注入：Observed=false
	chk.Iface, chk.Table, chk.Observed = parseRouteGet(chk.Raw)
	chk.OK = chk.Observed && chk.Iface == wantIface
	if !chk.OK {
		return chk, fmt.Errorf("%w: probe %s mark %s went via %q (want %q)",
			ErrRouteVerifyFailed, probe, policyMarkString(mark), chk.Iface, wantIface)
	}
	return chk, nil
}

// VerifyManagement 断言管理面**不进任何隧道**（防「开了 VPN 把自己锁在门外」）。
func VerifyManagement(ctx context.Context, ex exec.Executor, mgmt netip.Addr) (Check, error) {
	argv := []string{"/usr/sbin/ip", "-4", "route", "get", mgmt.String()}
	res, err := ex.Run(ctx, exec.Command{Argv: argv, Timeout: ipTimeout})
	if err != nil { return Check{}, fmt.Errorf("verify: run %v: %w", argv, err) }
	chk := Check{Probe: mgmt, Raw: strings.TrimSpace(res.Stdout)}
	if res.ExitCode != 0 {
		return chk, fmt.Errorf("%w: management route lookup failed: exit %d", ErrRouteVerifyFailed, res.ExitCode)
	}
	if chk.Raw == "" { return chk, nil }
	chk.Iface, chk.Table, chk.Observed = parseRouteGet(chk.Raw)
	if chk.Observed && strings.HasPrefix(chk.Iface, "fnv-") {
		return chk, fmt.Errorf("%w: management %s would leave via tunnel %q", ErrRouteVerifyFailed, mgmt, chk.Iface)
	}
	chk.OK = chk.Observed
	return chk, nil
}

// parseRouteGet 从一行 `ip route get` 输出里取 dev 与 table。
// 形态：`1.1.1.1 dev fnv-wg1 table 1001 src 10.181.0.2 mark 0x5601 uid 0`
// table 缺省时表示 main（254）。
func parseRouteGet(out string) (iface string, table int, ok bool) {
	table = 254
	f := strings.Fields(out)
	for i := 0; i < len(f); i++ {
		switch f[i] {
		case "dev":
			if i+1 < len(f) { iface, ok = f[i+1], true }
		case "table":
			if i+1 < len(f) {
				if t, err := strconv.Atoi(f[i+1]); err == nil { table = t }
			}
		}
	}
	return iface, table, ok
}

func policyMarkString(m uint32) string { return fmt.Sprintf("0x%04x", m) }
```

`internal/netctl/route.go`：`ApplyOps` 逐条执行（非零退出码 → `fmt.Errorf("run %v: exit %d: %s")`，与 `Applier.writeAndRun` 的错误形态一致）；`ListRules` 跑 `/usr/sbin/ip -4 rule show`，ExitCode==0 且 stdout 非空才算 observed，然后交给 `policy.ParseIPRules`。

- [ ] **Step 4: 运行确认通过** — `go build ./... && go vet ./... && go test -race ./internal/netctl -v` → PASS

- [ ] **Step 5: 提交**

```bash
git add internal/netctl/route.go internal/netctl/verify.go internal/netctl/route_test.go internal/netctl/verify_test.go
git commit -m "feat(netctl): ip rule/route 执行 + 路由自检（ip route get / 管理面自检 / unobserved 不算通过）"
```

---

### Task 10: 接口绑定探测（`SO_BINDTODEVICE` + ICMP/TCP）

**前置任务：** Task 3
**Files:** Create `internal/netctl/dial.go`、`internal/probe/icmp.go`、`internal/probe/icmp_linux.go`、`internal/probe/tcp.go`; Test `internal/netctl/dial_test.go`、`internal/probe/icmp_test.go`、`internal/probe/tcp_test.go`
**Interfaces:**
- Produces:
  - `netctl.DialOptions{BindToDevice string; Source netip.Addr}`
  - `netctl.Dialer`（`DialContext(ctx, network, address string, opt DialOptions) (net.Conn, error)`）、`netctl.LiveDialer{Timeout time.Duration}`、`netctl.FakeDialer`（测试用，可编程结果）
  - `netctl.ValidateBindDevice(string) error`（`^fnv-(wg|ovpn|ike)[0-9]{1,3}$`）
  - `probe.Result{OK bool; RTT time.Duration; Err string}`
  - `probe.Prober`（`Probe(ctx, target Target, bind Bind) (Result, error)`）、`probe.Target{Addr netip.Addr; Port uint16}`、`probe.Bind{Device string; Source netip.Addr}`
  - `probe.NewTCP(d netctl.Dialer) Prober`、`probe.NewICMP() Prober`
  - 纯函数：`probe.BuildEcho(id, seq uint16, payload []byte) []byte`、`probe.Checksum(b []byte) uint16`、`probe.ParseEchoReply(b []byte, id, seq uint16) bool`

- [ ] **Step 1: 写失败测试** `internal/netctl/dial_test.go`

```go
package netctl

import "testing"

func TestValidateBindDevice(t *testing.T) {
	for _, ok := range []string{"fnv-wg1", "fnv-ovpn12", "fnv-ike254"} {
		if err := ValidateBindDevice(ok); err != nil { t.Fatalf("%s: %v", ok, err) }
	}
	for _, bad := range []string{"", "eth0", "fnv-wg", "fnv-wg1;reboot", "fnv-wg1 ", "../etc", "fnv-xyz1"} {
		if err := ValidateBindDevice(bad); err == nil { t.Fatalf("%q must be rejected", bad) }
	}
}
```

`internal/probe/icmp_test.go`：

```go
package probe

import "testing"

// 校验和必须是 internet checksum：全 0 输入得 0xffff（RFC 1071 的补码和特例）。
func TestChecksum(t *testing.T) {
	if got := Checksum(make([]byte, 20)); got != 0xffff { t.Fatalf("zero block: %#x", got) }
	// 报文自身（含校验和字段）再算一次必须为 0——这是「校验和正确」的定义。
	pkt := BuildEcho(0x1234, 7, []byte("fnosvpn"))
	if Checksum(pkt) != 0 { t.Fatalf("packet checksum must verify: %#x", Checksum(pkt)) }
}

func TestParseEchoReply(t *testing.T) {
	pkt := BuildEcho(0x1234, 7, []byte("x"))
	if !ParseEchoReply(append([]byte{0x45, 0, 0, 0, 0, 0, 0, 0, 64, 1, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2}, pkt...), 0x1234, 7) {
		t.Fatal("valid reply must parse (with IPv4 header)")
	}
	if ParseEchoReply(pkt, 0x1234, 8) { t.Fatal("wrong seq must not parse") }
	if ParseEchoReply(pkt, 0x9999, 7) { t.Fatal("wrong id must not parse") }
	if ParseEchoReply(pkt[:8], 0x1234, 7) { t.Fatal("truncated must not parse") }
}
```

`internal/probe/tcp_test.go`：

```go
package probe

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/netctl"
)

func TestTCPProbeUsesBindOptions(t *testing.T) {
	fd := netctl.NewFakeDialer()
	fd.Result("1.1.1.1:443", nil, errors.New("no route"))
	p := NewTCP(fd)
	res, err := p.Probe(context.Background(), Target{Addr: netip.MustParseAddr("1.1.1.1"), Port: 443},
		Bind{Device: "fnv-wg1", Source: netip.MustParseAddr("10.181.0.2")})
	if err != nil { t.Fatal(err) }
	if res.OK || res.Err == "" { t.Fatalf("%+v", res) }
	got := fd.LastOptions()
	if got.BindToDevice != "fnv-wg1" || got.Source.String() != "10.181.0.2" {
		t.Fatalf("bind options not propagated: %+v", got)
	}
}
```

- [ ] **Step 2: 运行确认失败** — `go test ./internal/netctl ./internal/probe -run 'TestValidateBindDevice|TestChecksum|TestParseEchoReply|TestTCPProbe' -v` → FAIL。

- [ ] **Step 3: 实现** `internal/netctl/dial.go`（**关键：`SO_BINDTODEVICE`**）

```go
package netctl

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// 绑定设备名只接受我们自己的接口命名（spec §8.1）。这既是一层注入防护
// （设备名会被塞进 setsockopt，虽然不经过 shell 仍要收窄），也保证「探测的是隧道」
// 而不是用户随手填的 eth0。
var bindDeviceRe = regexp.MustCompile(`^fnv-(wg|ovpn|ike)[0-9]{1,3}$`)

func ValidateBindDevice(dev string) error {
	if !bindDeviceRe.MatchString(dev) {
		return fmt.Errorf("netctl: bind device %q must match ^fnv-(wg|ovpn|ike)[0-9]{1,3}$", dev)
	}
	return nil
}

// DialOptions 是一次探测的绑定约束。
//
// 两者同时给才是「真实验证这条隧道能不能出网」：
//   - BindToDevice 让包**只能**从这个接口出去（内核强制）；
//   - Source 让隧道另一端的回包路由是对的（否则源地址是主表选出来的，出不去）。
type DialOptions struct {
	BindToDevice string
	Source       netip.Addr
}

type Dialer interface {
	DialContext(ctx context.Context, network, address string, opt DialOptions) (net.Conn, error)
}

type LiveDialer struct{ Timeout time.Duration }

// DialContext 建立一条绑定到指定接口/源地址的连接。
//
// `SO_BINDTODEVICE` 必须**在 connect 之前**通过 Control 钩子设置（那是自定义 fd 的
// 唯一时机）。它需要 CAP_NET_RAW —— systemd unit 的 CapabilityBoundingSet 已含。
func (d LiveDialer) DialContext(ctx context.Context, network, address string, opt DialOptions) (net.Conn, error) {
	nd := net.Dialer{Timeout: d.Timeout}
	if opt.BindToDevice != "" {
		if err := ValidateBindDevice(opt.BindToDevice); err != nil { return nil, err }
	}
	if opt.Source.IsValid() {
		switch network {
		case "tcp", "tcp4":
			nd.LocalAddr = &net.TCPAddr{IP: opt.Source.AsSlice()}
		case "udp", "udp4":
			nd.LocalAddr = &net.UDPAddr{IP: opt.Source.AsSlice()}
		}
	}
	dev := opt.BindToDevice
	nd.Control = func(_, _ string, c syscall.RawConn) error {
		if dev == "" { return nil }
		var serr error
		if err := c.Control(func(fd uintptr) {
			// SO_BINDTODEVICE 需要 CAP_NET_RAW；权限不足时这里返回 EPERM，
			// 上层据此报 PRIVILEGE_MISSING 而不是「隧道不通」。
			serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, dev)
		}); err != nil {
			return err
		}
		return serr
	}
	return nd.DialContext(ctx, network, address)
}

// FakeDialer 是可编程的假 Dialer（单测用，不需要任何特权）。
type FakeDialer struct {
	mu     sync.Mutex
	conns  map[string]error
	last   DialOptions
	called int
}

func NewFakeDialer() *FakeDialer { return &FakeDialer{conns: map[string]error{}} }

// Result 预设某个 address 的拨号结果（err=nil 表示成功建一条空连接）。
func (f *FakeDialer) Result(addr string, _ net.Conn, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.conns[addr] = err
}

func (f *FakeDialer) LastOptions() DialOptions {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.last
}

func (f *FakeDialer) DialContext(_ context.Context, _, address string, opt DialOptions) (net.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last, f.called = opt, f.called+1
	if err, ok := f.conns[address]; ok { return nil, err }
	return &nopConn{}, nil
}

// nopConn 是最小 net.Conn：TCP 探测只关心「连上了没有」，随即 Close。
type nopConn struct{}

func (nopConn) Read([]byte) (int, error)         { return 0, fmt.Errorf("netctl: nop conn") }
func (nopConn) Write(b []byte) (int, error)      { return len(b), nil }
func (nopConn) Close() error                     { return nil }
func (nopConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (nopConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (nopConn) SetDeadline(time.Time) error      { return nil }
func (nopConn) SetReadDeadline(time.Time) error  { return nil }
func (nopConn) SetWriteDeadline(time.Time) error { return nil }
```

`internal/probe/icmp.go`（纯函数部分，全部可单测）：

```go
package probe

import (
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/netctl"
)

type Target struct {
	Addr netip.Addr
	Port uint16 // 仅 tcp 用
}

// Bind 把「探测哪条隧道」带进探测实现。
type Bind struct {
	Device string
	Source netip.Addr
}

// Result 是一次探测的结果。Err 是给人看的原因（超时/拒绝/权限）。
type Result struct {
	OK  bool
	RTT time.Duration
	Err string
}

type Prober interface {
	Probe(ctx context.Context, t Target, b Bind) (Result, error)
}

// BuildEcho 构造 ICMP echo request（含正确校验和）。
func BuildEcho(id, seq uint16, payload []byte) []byte {
	pkt := make([]byte, 8+len(payload))
	pkt[0] = 8 // type: echo request
	pkt[1] = 0 // code
	binary.BigEndian.PutUint16(pkt[4:], id)
	binary.BigEndian.PutUint16(pkt[6:], seq)
	copy(pkt[8:], payload)
	binary.BigEndian.PutUint16(pkt[2:], Checksum(pkt))
	return pkt
}

// Checksum 是 RFC 1071 的 internet checksum（对含校验和字段的报文调用结果为 0）。
func Checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 { sum += uint32(b[i])<<8 | uint32(b[i+1]) }
	if len(b)%2 == 1 { sum += uint32(b[len(b)-1]) << 8 }
	for sum>>16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
	return ^uint16(sum)
}

// ParseEchoReply 判定一段字节是否是「匹配 id/seq 的 echo reply」。
// 同时接受裸 ICMP 与带 IPv4 头两种形态（SOCK_RAW 与 SOCK_DGRAM 的差异）。
func ParseEchoReply(b []byte, id, seq uint16) bool {
	// 剥掉 IPv4 头：IHL 以 4 字节为单位。
	if len(b) >= 20 && b[0]>>4 == 4 {
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || ihl > len(b) { return false }
		b = b[ihl:]
	}
	if len(b) < 8 || b[0] != 0 { return false } // type 0 = echo reply
	if binary.BigEndian.Uint16(b[4:]) != id || binary.BigEndian.Uint16(b[6:]) != seq { return false }
	return true
}

// NewICMP 返回 ICMP 探测器（实现见 icmp_linux.go）。
func NewICMP() Prober { return icmpProber{} }
```

`internal/probe/icmp_linux.go`：

```go
//go:build linux

package probe

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"

	"github.com/LynnLin-beep/FnVpn/internal/netctl"
)

// icmpProber 用 raw socket 发 ICMP echo。
//
// 为什么不用 x/net/icmp：那条路拿不到底层 fd，**无法设置 SO_BINDTODEVICE**，
// 而「绑定到隧道接口」正是这个探测存在的理由（否则测的是「本机有没有网」）。
type icmpProber struct{}

func (icmpProber) Probe(ctx context.Context, t Target, b Bind) (Result, error) {
	if !t.Addr.Is4() { return Result{Err: "target must be IPv4"}, nil }
	if b.Device != "" {
		if err := netctl.ValidateBindDevice(b.Device); err != nil { return Result{Err: err.Error()}, nil }
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
	if err != nil { return Result{}, fmt.Errorf("probe: socket: %w", err) }
	defer func() { _ = unix.Close(fd) }()
	if b.Device != "" {
		if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, b.Device); err != nil {
			// EPERM 时是权限问题，不是「隧道不通」——必须分开报。
			return Result{Err: "SO_BINDTODEVICE: " + err.Error()}, nil
		}
	}
	id, seq := uint16(unix.Getpid()&0xffff), 1
	pkt := BuildEcho(id, seq, []byte("fnosvpn-probe"))
	sa := &unix.SockaddrInet4{}
	a4 := t.Addr.As4()
	sa.Addr = a4
	start := time.Now()
	if err := unix.Sendto(fd, pkt, 0, sa); err != nil {
		return Result{Err: "sendto: " + err.Error()}, nil
	}
	tv := unix.NsecToTimeval(time.Second.Nanoseconds()) // 单次收紧到 1s，由上层 timeout 决定更短
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	buf := make([]byte, 1500)
	for {
		if err := ctx.Err(); err != nil { return Result{Err: "canceled"}, nil }
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil { return Result{Err: "recvfrom: " + err.Error()}, nil }
		if ParseEchoReply(buf[:n], id, seq) {
			return Result{OK: true, RTT: time.Since(start)}, nil
		}
	}
}
```

`internal/probe/tcp.go`：

```go
package probe

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/netctl"
)

type tcpProber struct{ d netctl.Dialer }

// NewTCP 返回 TCP 探测器（Dialer 注入 ⇒ 单测无需特权）。
func NewTCP(d netctl.Dialer) Prober { return tcpProber{d: d} }

func (p tcpProber) Probe(ctx context.Context, t Target, b Bind) (Result, error) {
	port := t.Port
	if port == 0 { port = 443 }
	addr := net.JoinHostPort(t.Addr.String(), fmt.Sprint(port))
	start := time.Now()
	conn, err := p.d.DialContext(ctx, "tcp", addr, netctl.DialOptions{BindToDevice: b.Device, Source: b.Source})
	if err != nil {
		// 拨号失败**不是** Go error：它是「这条隧道此刻出不去」这个观测结果。
		return Result{OK: false, Err: err.Error()}, nil
	}
	defer func() { _ = conn.Close() }()
	return Result{OK: true, RTT: time.Since(start)}, nil
}

var _ = netip.Addr{}
```

- [ ] **Step 4: 运行确认通过** — `go build ./... && go vet ./... && go test -race ./internal/netctl ./internal/probe -v` → PASS
  （`golang.org/x/sys` 需从间接转直接：`go get golang.org/x/sys@v0.30.0`，与既有版本一致，不引入新模块。）
  **需真机确认（不并入自动测试）**：`SO_BINDTODEVICE` 实际生效、raw socket 需要 `CAP_NET_RAW`、`icmpProber` 对 1.1.1.1 的收发与 RTT。

- [ ] **Step 5: 提交** — `git add internal/netctl/dial*.go internal/probe/*.go go.mod go.sum && git commit -m "feat(probe): 接口绑定探测（SO_BINDTODEVICE + 源地址）+ ICMP/TCP 两种实现"`

### Task 11: 健康状态机 + 故障切换/回切决策（纯函数）

**前置任务：** Task 3
**Files:** Create `internal/policy/health.go`、`internal/policy/failover.go`; Test `internal/policy/health_test.go`、`internal/policy/failover_test.go`
**Interfaces:**
- Produces:
  - `policy.HealthState`（`unknown|up|degraded|down`）、`policy.Health{State HealthState; ConsecFail, ConsecOK int; UpSince, LastChange, LastOK time.Time; LastRTT time.Duration}`
  - `(Health).Observe(ok bool, at time.Time, h HealthPolicy) Health` —— 纯函数
  - `policy.Decide(in DecideInput) ([]SwitchEvent, map[string]ActiveHop)`
  - `policy.DecideInput{Now time.Time; Policies []Policy; Tunnels []string; Health map[string]Health; Active map[string]ActiveHop}`
  - `policy.SwitchEvent{PolicyID, From, To string; Reason string; At time.Time}`

- [ ] **Step 1: 写失败测试** `internal/policy/health_test.go`

```go
package policy

import (
	"testing"
	"time"
)

var t0 = time.Unix(1700000000, 0).UTC()

func TestHealthThresholdsAndDegradedWindow(t *testing.T) {
	h := HealthPolicy{FailThreshold: 3, RecoverThreshold: 2, IntervalMS: 1000, TimeoutMS: 700,
		Targets: nil}.Normalize()
	hst := Health{}
	// unknown → up 需要 recover_threshold 次成功（先证明它活着）。
	hst = hst.Observe(true, t0, h)
	if hst.State != HealthUnknown { t.Fatalf("one success must not be up yet: %+v", hst) }
	hst = hst.Observe(true, t0.Add(time.Second), h)
	if hst.State != HealthUp || !hst.UpSince.Equal(t0.Add(time.Second)) { t.Fatalf("%+v", hst) }
	// 连续 fail_threshold 次 → degraded（不是立刻 down：这是「活着但出不去」的可观测窗口）。
	for i := 0; i < 3; i++ { hst = hst.Observe(false, t0.Add(time.Duration(i+2)*time.Second), h) }
	if hst.State != HealthDegraded { t.Fatalf("want degraded, got %s", hst.State) }
	// 再来 fail_threshold 次 → down。
	for i := 0; i < 3; i++ { hst = hst.Observe(false, t0.Add(time.Duration(i+5)*time.Second), h) }
	if hst.State != HealthDown { t.Fatalf("want down, got %s", hst.State) }
	// 恢复需 recover_threshold 次。
	hst = hst.Observe(true, t0.Add(20*time.Second), h)
	if hst.State != HealthDown { t.Fatalf("single success must not recover: %s", hst.State) }
	hst = hst.Observe(true, t0.Add(21*time.Second), h)
	if hst.State != HealthUp { t.Fatalf("want up, got %s", hst.State) }
}

// 抖动不能把计数带过去：成功一次要清掉 ConsecFail，反之亦然。
func TestHealthCounterReset(t *testing.T) {
	h := HealthPolicy{FailThreshold: 3, RecoverThreshold: 2}.Normalize()
	hst := Health{}
	hst = hst.Observe(false, t0, h)
	hst = hst.Observe(true, t0.Add(time.Second), h)
	if hst.ConsecFail != 0 || hst.ConsecOK != 1 { t.Fatalf("%+v", hst) }
}
```

`internal/policy/failover_test.go`：

```go
func TestDecideSwitchesOnFailureAndFailsBackAfterHoldDown(t *testing.T) {
	p := Policy{ID: "pol_a1b2c3d4", Name: "all", Enabled: true, Switchback: SwitchbackAuto,
		Match:  Classifier{Fallback: true},
		Egress: []EgressHop{{Priority: 1, ProfileID: "prof_aaaaaaaa"}, {Priority: 2, ProfileID: "prof_bbbbbbbb"}},
		Health: HealthPolicy{Method: "icmp"}}
	health := map[string]Health{
		"prof_aaaaaaaa": {State: HealthDown},
		"prof_bbbbbbbb": {State: HealthUp},
	}
	ev, act := Decide(DecideInput{Now: t0, Policies: []Policy{p}, Tunnels: []string{"prof_aaaaaaaa", "prof_bbbbbbbb"},
		Health: health, Active: map[string]ActiveHop{p.ID: {ProfileID: "prof_aaaaaaaa", Since: t0}}})
	if len(ev) != 1 || ev[0].From != "prof_aaaaaaaa" || ev[0].To != "prof_bbbbbbbb" { t.Fatalf("%+v", ev) }
	if act[p.ID].ProfileID != "prof_bbbbbbbb" { t.Fatalf("%+v", act) }

	// 首选恢复但 hold-down 未到（< 30s）→ 不回切。
	health["prof_aaaaaaaa"] = Health{State: HealthUp, UpSince: t0.Add(10 * time.Second)}
	ev, act = Decide(DecideInput{Now: t0.Add(20 * time.Second), Policies: []Policy{p},
		Tunnels: []string{"prof_aaaaaaaa"}, Health: health, Active: act})
	if len(ev) != 0 || act[p.ID].ProfileID != "prof_bbbbbbbb" { t.Fatalf("must stay: %+v %+v", ev, act) }

	// hold-down 到期 → 回切。
	ev, act = Decide(DecideInput{Now: t0.Add(45 * time.Second), Policies: []Policy{p},
		Tunnels: []string{"prof_aaaaaaaa"}, Health: health, Active: act})
	if len(ev) != 1 || ev[0].To != "prof_aaaaaaaa" || ev[0].Reason != "switchback" { t.Fatalf("%+v", ev) }
}

func TestDecideHonoursManualAndNever(t *testing.T) {
	for _, mode := range []SwitchbackMode{SwitchbackManual, SwitchbackNever} {
		p := Policy{ID: "pol_a1b2c3d4", Enabled: true, Switchback: mode, Match: Classifier{Fallback: true},
			Egress: []EgressHop{{Priority: 1, ProfileID: "prof_aaaaaaaa"}, {Priority: 2, ProfileID: "prof_bbbbbbbb"}},
			Health: HealthPolicy{Method: "icmp"}}
		health := map[string]Health{
			"prof_aaaaaaaa": {State: HealthUp, UpSince: t0},
			"prof_bbbbbbbb": {State: HealthUp},
		}
		_, act := Decide(DecideInput{Now: t0.Add(time.Hour), Policies: []Policy{p},
			Tunnels: []string{"prof_aaaaaaaa", "prof_bbbbbbbb"}, Health: health,
			Active: map[string]ActiveHop{p.ID: {ProfileID: "prof_bbbbbbbb", Since: t0}}})
		if act[p.ID].ProfileID != "prof_bbbbbbbb" { t.Fatalf("%s must not switch back", mode) }
	}
}
```

- [ ] **Step 2: 运行确认失败** — `go test ./internal/policy -run 'TestHealth|TestDecide' -v` → FAIL。

- [ ] **Step 3: 实现** `internal/policy/health.go`

```go
package policy

import "time"

type HealthState string

const (
	HealthUnknown  HealthState = "unknown"
	HealthUp       HealthState = "up"
	HealthDegraded HealthState = "degraded" // 活着但出不去：软路由最常见的真实态
	HealthDown     HealthState = "down"
)

// Health 是单隧道的健康状态。纯数据 + 纯转换，便于把「阈值逻辑」与「时间」解耦。
type Health struct {
	State      HealthState
	ConsecFail int
	ConsecOK   int
	UpSince    time.Time
	LastChange time.Time
	LastOK     time.Time
	LastRTT    time.Duration
}

// Observe 吸收一次探测结果并返回新状态（值语义，调用方负责保存）。
//
// 状态机（spec §8.4 + degraded 显式建模 §9.1）：
//
//	unknown --ok×R--> up --fail×F--> degraded --fail×F--> down --ok×R--> up
//	                 ^                                     |
//	                 +------------- ok×R ------------------+
//
// 「先 degraded 再 down」是刻意的：把「隧道在但出不去」单独暴露一拍，
// 让 UI 与事件能区分「网卡没了」与「网卡在但断网」。
func (h Health) Observe(ok bool, at time.Time, cfg HealthPolicy) Health {
	cfg = cfg.Normalize()
	out := h
	if ok {
		out.ConsecOK, out.ConsecFail = h.ConsecOK+1, 0
		out.LastOK, out.LastRTT = at, 0 // RTT 由调用方在成功时覆盖
		if h.State != HealthUp && out.ConsecOK >= cfg.RecoverThreshold {
			if h.State != HealthUp { out.UpSince = at }
			out.State = HealthUp
		}
	} else {
		out.ConsecFail, out.ConsecOK = h.ConsecFail+1, 0
		switch {
		case h.State == HealthUp && out.ConsecFail >= cfg.FailThreshold:
			out.State = HealthDegraded
		case h.State == HealthDegraded && out.ConsecFail >= 2*cfg.FailThreshold:
			out.State = HealthDown
		}
	}
	if out.State != h.State { out.LastChange = at }
	return out
}

// Selectable 报告该状态能否作为出口（只有 up 可以；degraded/down/unknown 都不行）。
func (h Health) Selectable() bool { return h.State == HealthUp }
```

`internal/policy/failover.go`：

```go
package policy

import "time"

type SwitchEvent struct {
	PolicyID string
	From     string
	To       string
	Reason   string // failover | switchback | manual | no-candidate
	At       time.Time
}

type DecideInput struct {
	Now      time.Time
	Policies []Policy
	Tunnels  []string // 可用（profile 处于 up 且有 iface）的隧道池
	Health   map[string]Health
	Active   map[string]ActiveHop
}

// Decide 计算每条策略应该生效的出口，返回变更事件与新活动表。**纯函数**。
//
// 规则：
//  1. 直连候选（ProfileID == ""）永远可用；
//  2. 只挑 Health.Selectable()（= up）的隧道；
//  3. 当前出口仍可用且没有更优候选 ⇒ 不动（零抖动）；
//  4. 更优候选（= 更小 Priority）已 up 且持续 ≥ hold_down ⇒ 回切（auto）；
//     manual/never ⇒ 永不自动回切；
//  5. 一个候选都不可用 ⇒ 出口置为直连（""）并记 no-candidate 事件。
func Decide(in DecideInput) ([]SwitchEvent, map[string]ActiveHop) {
	out := map[string]ActiveHop{}
	var events []SwitchEvent
	for _, p := range in.Policies {
		if !p.Enabled { continue }
		cfg := p.Health.Normalize()
		cur := in.Active[p.ID]
		best, bestPrio := "", 0
		found := false
		for _, h := range p.HopsSorted() {
			if h.ProfileID == "" { // 直连
				if !found { best, bestPrio, found = "", h.Priority, true }
				break
			}
			if !containsStr(in.Tunnels, h.ProfileID) { continue }
			if !in.Health[h.ProfileID].Selectable() { continue }
			best, bestPrio, found = h.ProfileID, h.Priority, true
			break
		}
		switch {
		case !found:
			if cur.ProfileID != "" {
				events = append(events, SwitchEvent{p.ID, cur.ProfileID, "", "no-candidate", in.Now})
			}
			out[p.ID] = ActiveHop{ProfileID: "", Since: cur.Since}
		case cur.ProfileID == "" && cur.Since.IsZero():
			out[p.ID] = ActiveHop{ProfileID: best, Since: in.Now}
		case best == cur.ProfileID:
			out[p.ID] = cur
		case cur.ProfileID == "":
			// 从直连回到隧道永远是改进，不需要 hold-down。
			events = append(events, SwitchEvent{p.ID, "", best, "failover", in.Now})
			out[p.ID] = ActiveHop{ProfileID: best, Since: in.Now}
		default:
			curPrio := hopPriority(p, cur.ProfileID)
			if bestPrio < curPrio && p.Switchback == SwitchbackAuto &&
				in.Now.Sub(in.Health[best].UpSince) >= time.Duration(cfg.HoldDownS)*time.Second {
				events = append(events, SwitchEvent{p.ID, cur.ProfileID, best, "switchback", in.Now})
				out[p.ID] = ActiveHop{ProfileID: best, Since: in.Now}
				continue
			}
			if bestPrio < curPrio || best != cur.ProfileID {
				// 当前出口不可用、候选更差但可用 ⇒ 立刻切换（故障切换不等 hold-down）。
				if !in.Health[cur.ProfileID].Selectable() {
					events = append(events, SwitchEvent{p.ID, cur.ProfileID, best, "failover", in.Now})
					out[p.ID] = ActiveHop{ProfileID: best, Since: in.Now}
					continue
				}
			}
			out[p.ID] = cur
		}
	}
	return events, out
}

func hopPriority(p Policy, profileID string) int {
	for _, h := range p.Egress { if h.ProfileID == profileID { return h.Priority } }
	return 1 << 30
}

func containsStr(ss []string, s string) bool {
	for _, x := range ss { if x == s { return true } }
	return false
}
```

- [ ] **Step 4: 运行确认通过** — `go test ./internal/policy -run 'TestHealth|TestDecide' -v` → PASS

- [ ] **Step 5: 提交**

```bash
git add internal/policy/health.go internal/policy/failover.go internal/policy/health_test.go internal/policy/failover_test.go
git commit -m "feat(policy): 健康状态机（degraded 窗口）与切换/回切决策（hold-down、manual/never）"
```

---

### Task 12: Engine（切换后重编译并原子装载，目标 ≤5s）

**前置任务：** Task 6、8、9、10、11
**Files:** Create `internal/policy/engine.go`; Test `internal/policy/engine_test.go`
**Interfaces:**
- Consumes: `store.Store`（策略/活动 hop）、`netctl.Loader`、`netctl.Dialer`、`probe.Prober`、`exec.Executor`
- Produces:
  - `policy.NewEngine(EngineDeps) *Engine`；`policy.EngineDeps{Store *store.Store; Exec exec.Executor; Loader *netctl.Loader; Dialer netctl.Dialer; Prober func(HealthPolicy) probe.Prober; TunnelSource func(ctx) ([]Tunnel, error); Guard Guard; Now func() time.Time; Logger *slog.Logger}`
  - `(*Engine).Run(ctx) `（阻塞循环，DryRun 下由 app 不启动）
  - `(*Engine).Reconcile(ctx, reason string) (Result, error)` —— 一次性收敛（API 的 apply/rollback 直接调它）
  - `policy.Result{Generation int64; Loaded bool; Skipped bool; ChangedPolicies []string; VChecks []netctl.Check; Warnings []domain.Issue}`
  - `(*Engine).Tick(ctx) ([]SwitchEvent, error)` —— 单次探测+决策+必要时重编译（循环体，单测直接调）
  - `(*Engine).State(ctx) (State, error)`（Task 13 用）
  - `policy.SwitchBudget = 5 * time.Second`（S2 的硬预算，超标只记事件不改行为）

- [ ] **Step 1: 写失败测试** `internal/policy/engine_test.go`

```go
func TestTickSwitchesAndReloadsWithinBudget(t *testing.T) {
	f := newEngineFixture(t) // 见下：store + DryRun + 假 prober
	// 主隧道两次失败三次 → down；备用 up。
	f.setProbe("prof_aaaaaaaa", false)
	f.setProbe("prof_bbbbbbbb", true)
	f.mustReconcile(t, "initial")

	start := time.Now()
	evs, err := f.engine.Tick(context.Background())
	if err != nil { t.Fatal(err) }
	if len(evs) == 0 { t.Fatal("expected a switch event after primary went down") }
	if time.Since(start) > SwitchBudget { t.Fatalf("switch took %v > %v", time.Since(start), SwitchBudget) }
	// 切换后必须发生一次装载，且规则集里该策略的 mark 已变成备用隧道的 mark。
	f.assertReloadCount(2)         // initial + switch
	f.assertMarkOfPolicy("pol_a1b2c3d4", 0x5602)
	// 事件必须落库（policy.switched）。
	if kinds := f.eventKinds(); !containsStr(kinds, "policy.switched") { t.Fatalf("%v", kinds) }
}

// 幂等：同一 desired 再 Tick 一次不产生任何装载（零抖动，spec §9.2）。
func TestTickIsIdempotent(t *testing.T) {
	f := newEngineFixture(t)
	f.setProbe("prof_aaaaaaaa", true)
	f.setProbe("prof_bbbbbbbb", true)
	f.mustReconcile(t, "initial")
	f.assertReloadCount(1)
	if _, err := f.engine.Tick(context.Background()); err != nil { t.Fatal(err) }
	f.assertReloadCount(1)
}

// 渲染哈希一致 + generation 未变 ⇒ 跳过（即使 Tick 被高频调用）。
func TestReconcileSkipsWhenHashUnchanged(t *testing.T) {
	f := newEngineFixture(t)
	f.mustReconcile(t, "initial")
	res, err := f.engine.Reconcile(context.Background(), "again")
	if err != nil { t.Fatal(err) }
	if !res.Skipped { t.Fatalf("%+v", res) }
}
```

- [ ] **Step 2: 运行确认失败** — `go test ./internal/policy -run 'TestTick|TestReconcile' -v` → FAIL。

- [ ] **Step 3: 实现** `internal/policy/engine.go`

```go
package policy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/netctl"
)

// SwitchBudget 是 S2 的硬预算：一次故障切换（探测判定 + 重编译 + 原子装载 + 自检）
// 必须在 5s 内完成。超标不改变行为，但会记 alert 事件 —— 静默超标比超标更糟。
const SwitchBudget = 5 * time.Second

type EngineDeps struct {
	Store        PolicyStore
	Exec         exec.Executor
	Loader       *netctl.Loader
	Dialer       netctl.Dialer
	Prober       func(HealthPolicy) Prober
	TunnelSource func(ctx context.Context) ([]Tunnel, error)
	Guard        Guard
	Now          func() time.Time
	Logger       *slog.Logger
	// Emit 写一条事件（policy.switched / policy.switch_slow）。
	//
	// 刻意用函数而不是 store.Event：store 包 import 了 policy（策略 CRUD 用 policy.Policy），
	// policy 再 import store 就是**循环依赖**。函数字段让依赖方向保持 policy → 无。
	Emit func(ctx context.Context, kind, severity, policyID, message, detail string) error
}

// PolicyStore 是 Engine 需要的存储子集（接口而非具体类型：单测不需要 SQLite）。
type PolicyStore interface {
	ListPolicies(ctx context.Context) ([]*Policy, error)
	ActiveHops(ctx context.Context) (map[string]ActiveHop, error)
	SetActiveHop(ctx context.Context, policyID, profileID string, at time.Time) error
}

type Engine struct {
	d        EngineDeps
	mu       chan struct{} // 单飞：容量 1 的信号量，保证同一时刻只有一个收敛任务
	health   map[string]Health
	lastHash string
	gen      int64
	reloads  int
}

func NewEngine(d EngineDeps) *Engine {
	if d.Now == nil { d.Now = time.Now }
	if d.Logger == nil { d.Logger = slog.Default() }
	return &Engine{d: d, mu: make(chan struct{}, 1), health: map[string]Health{}}
}

// Tick 是一次「探测 → 决策 → 必要时重编译装载」。
//
// 为什么切换只重编译规则集、不碰 ip rule/route：mark 决定「用哪张表」，而每张表的
// 默认路由在隧道生命周期内是稳定的。因此切换 = 改一条 nft 规则的 mark 常量，
// 一次整表事务即可，这也是 ≤5s 能成立的原因。
func (e *Engine) Tick(ctx context.Context) ([]SwitchEvent, error) {
	select {
	case e.mu <- struct{}{}:
		defer func() { <-e.mu }()
	default:
		return nil, nil // 单飞：已有收敛在跑，本次合并
	}
	policies, err := e.d.Store.ListPolicies(ctx)
	if err != nil { return nil, err }
	tuns, err := e.d.TunnelSource(ctx)
	if err != nil { return nil, err }
	start := e.d.Now()
	e.probeAll(ctx, policies, tuns)
	active, err := e.d.Store.ActiveHops(ctx)
	if err != nil { return nil, err }
	ids := make([]string, 0, len(tuns))
	for _, t := range tuns { if t.Up { ids = append(ids, t.ProfileID) } }
	events, next := Decide(DecideInput{Now: start, Policies: deref(policies), Tunnels: ids,
		Health: e.health, Active: active})
	for _, ev := range events {
		if err := e.d.Store.SetActiveHop(ctx, ev.PolicyID, ev.To, ev.At); err != nil { return events, err }
		_ = e.d.Emit(ctx, "policy.switched", "info", ev.PolicyID, ev.Reason,
			fmt.Sprintf(`{"from":%q,"to":%q,"reason":%q}`, ev.From, ev.To, ev.Reason))
	}
	if len(events) == 0 { return nil, nil }
	if _, err := e.Reconcile(ctx, "switch"); err != nil { return events, err }
	if d := e.d.Now().Sub(start); d > SwitchBudget {
		_ = e.d.Emit(ctx, "policy.switch_slow", "warn", "", fmt.Sprintf("切换耗时 %s 超过预算 %s", d, SwitchBudget), "")
	}
	return events, nil
}

// Reconcile 计算期望规则集并（必要时）原子装载 + 自检。幂等：哈希一致即跳过。
func (e *Engine) Reconcile(ctx context.Context, reason string) (Result, error) {
	select {
	case e.mu <- struct{}{}:
		defer func() { <-e.mu }()
	default:
		return Result{Skipped: true}, nil
	}
	policies, err := e.d.Store.ListPolicies(ctx)
	if err != nil { return Result{}, err }
	tuns, err := e.d.TunnelSource(ctx)
	if err != nil { return Result{}, err }
	active, err := e.d.Store.ActiveHops(ctx)
	if err != nil { return Result{}, err }
	rs, err := Compile(CompileInput{Policies: deref(policies), Tunnels: tuns, Active: flatActive(active),
		Guard: e.d.Guard, Generation: e.gen})
	if err != nil { return Result{Warnings: nil}, err } // 编译错误原样上抛（含 POLICY_MANAGEMENT_CONFLICT）
	text, err := RenderNft(rs)
	if err != nil { return Result{}, err }
	hash := hashOf(text)
	res := Result{Generation: e.gen, Warnings: rs.Warnings}
	if hash == e.lastHash {
		res.Skipped = true
		return res, nil
	}
	if _, err := e.d.Loader.Load(ctx, text); err != nil { return res, err }
	// ip rule/route 只能**差量**下发：`ip rule add` 重复添加返回 EEXIST（退出码 2），
	// 直接 ApplyOps(RuleOps(...)) 会让第二次收敛必然失败。观测不到现状时（DryRun 未注入）
	// 退化为"只加不删"，并把这一事实记进 Result（不谎称已收敛到精确状态）。
	ops := RuleOps(rs)
	rules, observed, err := e.d.Loader.ListRules(ctx)
	if err != nil { return res, err }
	if observed {
		ops = DiffRuleOps(ops, rules)
	} else {
		res.Warnings = append(res.Warnings, domain.Issue{Field: "routing", Code: "RULE_STATE_UNOBSERVED",
			Severity: domain.SeverityWarning, Message: "未观测到现有 ip rule，本次只做增量下发（可能残留旧规则）"})
	}
	if err := netctl.ApplyOps(ctx, e.d.Exec, ops); err != nil { return res, err }
	// 自检：每个隧道用它的探测目标验证「带该 mark 的流量真的从该接口出去」。
	for _, tun := range rs.Tunnels {
		probe := netip.MustParseAddr("1.1.1.1")
		chk, verr := netctl.VerifyRoute(ctx, e.d.Exec, probe, tun.Mark, tun.Iface)
		res.VChecks = append(res.VChecks, chk)
		if verr != nil && !errors.Is(verr, netctl.ErrRouteVerifyFailed) { return res, verr }
		if verr != nil && chk.Observed { return res, verr } // 观测到了且不符 ⇒ 真失败
	}
	// 管理面自检：任一守卫前缀都不许走隧道。
	for _, p := range e.d.Guard.Prefixes {
		if chk, verr := netctl.VerifyManagement(ctx, e.d.Exec, p.Addr()); verr != nil && chk.Observed {
			return res, fmt.Errorf("%w: %v", ErrMgmtConflict, verr)
		}
	}
	e.lastHash, e.reloads = hash, e.reloads+1
	e.gen++
	res.Loaded, res.Generation = true, e.gen
	e.d.Logger.Info("policy: ruleset loaded", "reason", reason, "generation", e.gen, "tunnels", len(rs.Tunnels))
	return res, nil
}

// probeAll 对每条被引用的隧道做一次探测并更新内存健康表。
func (e *Engine) probeAll(ctx context.Context, policies []*Policy, tuns []Tunnel) {
	seen := map[string]bool{}
	for _, p := range policies {
		if !p.Enabled { continue }
		h := p.Health.Normalize()
		pr := e.d.Prober(h)
		for _, hop := range p.Egress {
			if hop.ProfileID == "" || seen[hop.ProfileID] { continue }
			seen[hop.ProfileID] = true
			t := tunByID(tuns, hop.ProfileID)
			if t == nil { continue }
			bind := probe.Bind{Device: t.Iface, Source: tunnelSource(t)}
			ok := false
			for _, tgt := range h.Targets {
				res, err := pr.Probe(ctx, probe.Target{Addr: tgt, Port: h.Port}, bind)
				if err == nil && res.OK { ok = true; break }
			}
			e.health[hop.ProfileID] = e.health[hop.ProfileID].Observe(ok, e.d.Now(), h)
		}
	}
}

func deref(ps []*Policy) []Policy {
	out := make([]Policy, 0, len(ps))
	for _, p := range ps { if p != nil { out = append(out, *p) } }
	return out
}

func flatActive(in map[string]ActiveHop) map[string]string {
	out := map[string]string{}
	for k, v := range in { out[k] = v.ProfileID }
	return out
}
```

```go
// 下面三个小工具补齐 Engine 的依赖，别处不需要它们。

// hashOf 是规则集文本的内容指纹（幂等判断：哈希一致即跳过装载，spec §9.2「零抖动」）。
func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// tunByID 在隧道池里查一条（查不到返回 nil，调用方据此跳过探测）。
func tunByID(ts []Tunnel, id string) *Tunnel {
	for i := range ts {
		if ts[i].ProfileID == id { return &ts[i] }
	}
	return nil
}

// tunnelSource 取「本隧道用来出网的源地址」：隧道网段里的第一个可用地址
// （服务端是 .1，客户端是自身地址）。探测必须带它，否则回包路由不正确。
func tunnelSource(t *Tunnel) netip.Addr { return t.Source }
```

`Tunnel.Source` 已在 Task 5 的结构体里定义（`app.tunnelsFromStore` 从 spec 的
`Address.Addr()` 投影）。`engine.go` 的 import 为
`context, crypto/sha256, encoding/hex, errors, fmt, log/slog, net/netip, time` +
`internal/{domain,exec,netctl,probe}`。

- [ ] **Step 4: 运行确认通过** — `go build ./... && go vet ./... && go test -race ./internal/policy -run 'TestTick|TestReconcile' -v` → PASS（fixture 用 `exec.NewDryRun` + 假 prober + `netctl.NewLoader`，`SetRunOutput` 注入 `ip` 输出）
  **需真机确认（不并入自动测试）**：真实切换耗时（`policy.switch_slow` 事件的 detail）、`kill` 主隧道后 ≤5s 切换（spec §16.4 第 5 项）。

- [ ] **Step 5: 提交** — `git add internal/policy/engine.go internal/policy/engine_test.go && git commit -m "feat(policy): Engine 收敛循环（探测→决策→重编译→原子装载→自检，切换预算 5s）"`

---

### Task 13: 观测采集（nft 计数器 + 接口计数）与 `State`

**前置任务：** Task 8、12
**Files:** Create `internal/netctl/counters.go`; Modify `internal/policy/engine.go`（`State`）; Test `internal/netctl/counters_test.go`、`internal/policy/state_test.go`; Golden `nft_json_counters.json`
**Interfaces:**
- Produces:
  - `netctl.RuleCounter{Chain string; Handle int; Comment string; Packets, Bytes int64}`
  - `netctl.ParseNftJSONCounters([]byte) ([]RuleCounter, error)` —— 解析 `nft -j list table inet fnosvpn`
  - `netctl.(*Loader).Counters(ctx) ([]RuleCounter, bool, error)`（bool = observed）
  - `netctl.IfaceCounters{RxBytes, TxBytes int64; Observed bool}`、`netctl.ReadIfaceCounters(root, iface string) IfaceCounters`（读 `/sys/class/net/<iface>/statistics`）
  - `policy.State{Mark int64; Generation int64; Guard Guard; Tunnels []TunnelState; Policies []PolicyState; Rules []netctl.ExistingRule; Routes []RouteEntry; Counters []netctl.RuleCounter; Iface map[string]netctl.IfaceCounters; Checks []netctl.Check; Observed bool}`
  - `policy.RouteEntry{Table int; Dst string; Dev string}`、`policy.TunnelState{ProfileID, Iface string; Idx int; Mark uint32; Table, Prio int; Health Health; Active bool}`
  - `policy.PolicyState{ID, Name, ActiveHop string; Hops []EgressHop; Enabled bool; Switchback SwitchbackMode}`
  - `(*Engine).State(ctx) (State, error)`

- [ ] **Step 1: 写失败测试** `internal/netctl/counters_test.go`

```go
func TestParseNftJSONCounters(t *testing.T) {
	got, err := ParseNftJSONCounters([]byte(goldenJSON(t, "nft_json_counters.json")))
	if err != nil { t.Fatal(err) }
	// 只关心带 comment 的 rule（我们给每条规则都写了 comment，见 render_nft.go）。
	if len(got) != 3 { t.Fatalf("want 3 commented rules, got %d: %+v", len(got), got) }
	if got[0].Comment != "guard:management" || got[0].Packets != 12345 || got[0].Bytes != 9876543 { t.Fatalf("%+v", got[0]) }
	if got[1].Comment != "pol_a1b2c3d4:hop1" || got[1].Chain != "mark_out" { t.Fatalf("%+v", got[1]) }
	// 没有 counter 的规则不应出现在结果里（counter 是我们主动加的，缺了就说明渲染漏了）。
	for _, c := range got { if c.Packets == 0 && c.Bytes == 0 && c.Comment == "" { t.Fatalf("%+v", c) } }
}

func TestReadIfaceCounters(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "class", "net", "fnv-wg1", "statistics")
	if err := os.MkdirAll(dir, 0o755); err != nil { t.Fatal(err) }
	os.WriteFile(filepath.Join(dir, "rx_bytes"), []byte("1048576\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "tx_bytes"), []byte("2048\n"), 0o644)
	got := ReadIfaceCounters(root, "fnv-wg1")
	if !got.Observed || got.RxBytes != 1048576 || got.TxBytes != 2048 { t.Fatalf("%+v", got) }
	// 接口不存在 ⇒ Observed=false（不得读成「零流量」）。
	if miss := ReadIfaceCounters(root, "fnv-wg9"); miss.Observed { t.Fatalf("%+v", miss) }
}
```

`testdata/golden/nft_json_counters.json`（`nft -j` 的真实形状的最小样本）：

```json
{"nftables":[
 {"metainfo":{"version":"1.0.6","release_name":"Lester Gooch","json_schema_version":1}},
 {"table":{"family":"inet","name":"fnosvpn","handle":1}},
 {"chain":{"family":"inet","table":"fnosvpn","name":"mark_out","handle":1,"type":"route","hook":"output","prio":-150,"policy":"accept"}},
 {"rule":{"family":"inet","table":"fnosvpn","chain":"mark_out","handle":2,
   "comment":"guard:management","expr":[{"counter":{"packets":12345,"bytes":9876543}},{"return":null}]}},
 {"rule":{"family":"inet","table":"fnosvpn","chain":"mark_out","handle":3,
   "comment":"pol_a1b2c3d4:hop1","expr":[{"counter":{"packets":42,"bytes":4200}},
   {"mangle":{"key":{"meta":{"key":"mark"}},"value":22017}},{"return":null}]}},
 {"rule":{"family":"inet","table":"fnosvpn","chain":"mark_pre","handle":4,
   "comment":"pol_a1b2c3d4:hop1:fwd","expr":[{"counter":{"packets":7,"bytes":700}},{"return":null}]}}
]}
```

- [ ] **Step 2: 运行确认失败** — `go test ./internal/netctl -run 'TestParseNftJSONCounters|TestReadIfaceCounters' -v` → FAIL。

- [ ] **Step 3: 实现** `internal/netctl/counters.go`

```go
package netctl

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

type RuleCounter struct {
	Chain   string
	Handle  int
	Comment string
	Packets int64
	Bytes   int64
}

// nftJSON 是 `nft -j list table` 的最小形状。只取我们需要的那几个键：
// 多取会让解析随 nft 版本漂移（-j 的 schema 有增加字段的历史）。
type nftJSON struct {
	Nftables []struct {
		Rule *struct {
			Family  string `json:"family"`
			Table   string `json:"table"`
			Chain   string `json:"chain"`
			Handle  int    `json:"handle"`
			Comment string `json:"comment"`
			Expr    []struct {
				Counter *struct {
					Packets int64 `json:"packets"`
					Bytes   int64 `json:"bytes"`
				} `json:"counter"`
			} `json:"expr"`
		} `json:"rule"`
	} `json:"nftables"`
}

// ParseNftJSONCounters 从 `nft -j list table inet fnosvpn` 提取每条规则的计数器。
//
// 只返回带 comment 的规则：我们自己渲染的每条规则都有 comment（`pol:<id>:hop<N>`、
// `guard:management`、`tun:<iface>`），它是「计数器 → 策略」的唯一映射键。
// 缺 comment 的规则说明是别人手加的，不纳观测面（也不去动它）。
func ParseNftJSONCounters(raw []byte) ([]RuleCounter, error) {
	var doc nftJSON
	if err := json.Unmarshal(raw, &doc); err != nil { return nil, fmt.Errorf("netctl: parse nft json: %w", err) }
	var out []RuleCounter
	for _, item := range doc.Nftables {
		if item.Rule == nil || item.Rule.Comment == "" { continue }
		rc := RuleCounter{Chain: item.Rule.Chain, Handle: item.Rule.Handle, Comment: item.Rule.Comment}
		for _, e := range item.Rule.Expr {
			if e.Counter != nil { rc.Packets, rc.Bytes = e.Counter.Packets, e.Counter.Bytes }
		}
		out = append(out, rc)
	}
	return out, nil
}

// Counters 采集当前规则集计数器。bool = observed（DryRun 未注入输出时为 false）。
func (l *Loader) Counters(ctx context.Context) ([]RuleCounter, bool, error) {
	res, err := l.ex.Run(ctx, exec.Command{
		Argv:    []string{nftBin, "-j", "list", "table", "inet", tableName},
		Timeout: nftTimeout,
	})
	if err != nil { return nil, false, err }
	if res.ExitCode != 0 { return nil, false, nil } // 表还不存在：不是错误
	if strings.TrimSpace(res.Stdout) == "" { return nil, false, nil }
	got, err := ParseNftJSONCounters([]byte(res.Stdout))
	return got, err == nil, err
}

// IfaceCounters 是接口累计字节数。
type IfaceCounters struct {
	RxBytes, TxBytes int64
	Observed         bool
}

// ReadIfaceCounters 直接读 sysfs（不跑命令、不需要特权、DryRun 下也能读真机）。
//
// root 参数是为了单测能指向临时目录；生产传 "/sys"。
// 读不到 ⇒ Observed=false —— 绝不能读成「零流量」（那是很不一样的结论）。
func ReadIfaceCounters(root, iface string) IfaceCounters {
	if iface == "" { return IfaceCounters{} }
	dir := filepath.Join(root, "class", "net", iface, "statistics")
	rx, err1 := readInt(filepath.Join(dir, "rx_bytes"))
	tx, err2 := readInt(filepath.Join(dir, "tx_bytes"))
	if err1 != nil || err2 != nil { return IfaceCounters{} }
	return IfaceCounters{RxBytes: rx, TxBytes: tx, Observed: true}
}

func readInt(path string) (int64, error) {
	b, err := os.ReadFile(path)
	if err != nil { return 0, err }
	return strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
}
```

`(*Engine).State`：`ListPolicies` + `ActiveHops` + `TunnelSource` + `health` → 组装 `State`；再补 `Loader.ListRules`、`Loader.Counters`、每个隧道的 `ReadIfaceCounters("/sys", iface)`，以及 `RuleOps` 里每条 `route-replace` 对应的 `RouteEntry{Table, Dst "default", Dev}`。`Observed` 聚合规则：只要**任一**来源 observed 即 true，逐项带自己的 observed 标记（不合并成一句）。

- [ ] **Step 4: 运行确认通过** — `go test -race ./internal/netctl ./internal/policy -run 'TestParseNft|TestReadIface|TestState' -v` → PASS

- [ ] **Step 5: 提交**

```bash
git add internal/netctl/counters.go internal/netctl/counters_test.go internal/policy/engine.go \
        internal/policy/state_test.go testdata/golden/nft_json_counters.json
git commit -m "feat: 观测采集（nft 计数器 + sysfs 接口计数）与 routing State 组装"
```

---

### Task 14: 站点到站点（对端带子网 / 不 masquerade / 主表路由 / 双向冲突）

**前置任务：** Task 2、5、6
**Files:** Modify `internal/domain/wireguard.go`、`internal/driver/wireguard/spec.go`、`internal/driver/wireguard/render.go`、`internal/netctl/route.go`; Test `internal/domain/wireguard_s2s_test.go`、`internal/driver/wireguard/s2s_test.go`; Golden `testdata/golden/wg_server_s2s.conf`、`testdata/golden/ruleset_s2s.nft`
**Interfaces:**
- Produces:
  - `domain.SiteConflict(localCIDRs []netip.Prefix, peers []domain.Peer) []domain.Issue` —— 返回 `CIDR_OVERLAP`（含冲突双方）
  - `wireguard.SiteRoutes(peers []domain.Peer, iface string) []exec.Command` —— 每个非 /32 的 `AllowedCIDRs` 一条 `ip -4 route replace <cidr> dev <iface>`
  - `wireguard.SiteAllowedIPs(peers []domain.Peer) []string`（Planner 与渲染共用同一计算）
  - `(domain.WGServerSpec).Validate()` 增补 `NoMasquerade` 与站点对端的一致性检查

- [ ] **Step 1: 写失败测试** `internal/domain/wireguard_s2s_test.go`

```go
// 站点到站点的第一类事故：对端子网撞上 NAS 自己的 LAN（会把整个局域网打进隧道）。
func TestSiteConflictDetectsLocalLANCollision(t *testing.T) {
	local := []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}
	peers := []domain.Peer{{Name: "bj", Kind: domain.PeerSite,
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("10.181.0.0/24"), netip.MustParsePrefix("192.168.10.0/24")}}}
	iss := domain.SiteConflict(local, peers)
	if !domain.HasErrors(iss) || iss[0].Code != "CIDR_OVERLAP" { t.Fatalf("%+v", iss) }
	if !strings.Contains(iss[0].Message, "192.168.10.0/24") { t.Fatalf("%+v", iss[0]) }
}

// 第二类：两个站点对端抢同一网段（先到的能通，后到的黑洞）。
func TestSiteConflictDetectsPeerPeerCollision(t *testing.T) {
	peers := []domain.Peer{
		{Name: "bj", Kind: domain.PeerSite, AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}},
		{Name: "sh", Kind: domain.PeerSite, AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.50.128/25")}}}
	if iss := domain.SiteConflict(nil, peers); !domain.HasErrors(iss) || iss[0].Code != "CIDR_OVERLAP" { t.Fatalf("%+v", iss) }
}

// 隧道网段（10.181.0.0/24）与站点网段不冲突时必须放行。
func TestSiteConflictAllowsDisjoint(t *testing.T) {
	peers := []domain.Peer{{Name: "bj", Kind: domain.PeerSite,
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("10.181.0.9/32"), netip.MustParsePrefix("192.168.60.0/24")}}}
	if iss := domain.SiteConflict([]netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}, peers); domain.HasErrors(iss) {
		t.Fatalf("%+v", iss)
	}
}
```

`internal/driver/wireguard/s2s_test.go`：

```go
// 服务端渲染：站点对端的 AllowedIPs 必须带子网（不是 /32）。
func TestRenderServerSiteToSiteGolden(t *testing.T) {
	spec := serverSpec()
	spec.NoMasquerade = true
	peers := []domain.Peer{{
		Name: "bj-office", Kind: domain.PeerSite, PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		TunnelIP: netip.MustParseAddr("10.181.0.9"), Enabled: true,
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("10.181.0.9/32"), netip.MustParsePrefix("192.168.50.0/24")}}}
	got, err := RenderServer(spec, peers, "fnv-wg1")
	if err != nil { t.Fatal(err) }
	if want := readGolden(t, "wg_server_s2s.conf"); got != want { t.Fatalf("--- got ---\n%s\n--- want ---\n%s", got, want) }
	// Table = off 仍然必须在（站点到站点也不交给 wg-quick 写路由）。
	if !strings.Contains(got, "Table = off") { t.Fatal("Table = off is mandatory") }
}

// 主表路由：每个非 /32 的子网一条 route replace（幂等），/32 不产生路由。
func TestSiteRoutes(t *testing.T) {
	peers := []domain.Peer{{Kind: domain.PeerSite, Enabled: true, AllowedCIDRs: []netip.Prefix{
		netip.MustParsePrefix("10.181.0.9/32"), netip.MustParsePrefix("192.168.50.0/24"),
		netip.MustParsePrefix("192.168.50.128/25")}}}
	cmds := SiteRoutes(peers, "fnv-wg1")
	if len(cmds) != 1 { t.Fatalf("want 1 merged route, got %d: %v", len(cmds), cmds) }
	want := "/usr/sbin/ip -4 route replace 192.168.50.0/24 dev fnv-wg1"
	if strings.Join(cmds[0].Argv, " ") != want { t.Fatalf("%v", cmds[0].Argv) }
}
```

- [ ] **Step 2: 运行确认失败** — `go test ./internal/domain ./internal/driver/wireguard -run 'TestSite|TestRenderServerSite' -v` → FAIL。

- [ ] **Step 3: 实现**

`internal/domain/wireguard.go` 追加：

```go
// SiteConflict 做站点到站点的**双向**网段冲突检查：本地 LAN ⟷ 对端子网、对端 ⟷ 对端。
//
// 为什么必须在 apply 前拦：主表路由一旦把 192.168.10.0/24 指向隧道，整个局域网
// （含管理面）会被打进站点，且现象是「突然全断」而不是「这条不通」—— 事后极难归因。
func SiteConflict(localCIDRs []netip.Prefix, peers []Peer) []Issue {
	var iss []Issue
	type claim struct{ name string; p netip.Prefix }
	var claims []claim
	for _, p := range peers {
		if !p.Enabled || p.RevokedAt != nil { continue }
		for _, c := range p.AllowedCIDRs { claims = append(claims, claim{p.Name, c}) }
	}
	for _, c := range claims {
		for _, l := range localCIDRs {
			if prefixesOverlap(l, c.p) {
				iss = append(iss, Issue{Field: "peers.allowed_cidrs", Code: "CIDR_OVERLAP", Severity: SeverityError,
					Message: "站点 " + c.name + " 的子网 " + c.p.String() + " 与本机 LAN " + l.String() + " 冲突，会切断局域网访问",
					Hint:    "把该站点远端网段改成不重叠的地址段，或先调整本机 LAN"})
			}
		}
	}
	for i := 0; i < len(claims); i++ {
		for j := i + 1; j < len(claims); j++ {
			if claims[i].name == claims[j].name { continue }
			if prefixesOverlap(claims[i].p, claims[j].p) {
				iss = append(iss, Issue{Field: "peers.allowed_cidrs", Code: "CIDR_OVERLAP", Severity: SeverityError,
					Message: "站点 " + claims[i].name + " 的 " + claims[i].p.String() + " 与 " + claims[j].name + " 的 " + claims[j].p.String() + " 重叠",
					Hint:    "两个站点的远端网段必须互不重叠"})
			}
		}
	}
	return iss
}

func prefixesOverlap(a, b netip.Prefix) bool {
	if !a.IsValid() || !b.IsValid() || a.Addr().Is4() != b.Addr().Is4() { return false }
	return a.Contains(b.Addr()) || b.Contains(a.Addr())
}
```

`NoMasquerade` 从「仅存储」变成「参与校验」，但它需要 peers（`Validate()` 的签名没有 peers），
因此判定放在 `driver/wireguard.Plan` 里，紧接 `spec.Validate()` 之后：

```go
	// no_masquerade 的语义是「让对端自己知道回程路由」，它只有在对端带了远端网段时
	// 才成立。开着它却没有任何站点对端 = 对端会把 NAS 的私网地址当源地址收到，
	// 回程无路由 —— 配置 100% 不通，且现象是「握手成功但访问不了」，必须提前拒。
	if spec.NoMasquerade && !anySitePeer(peers) {
		return arts, fmt.Errorf("wireguard: no_masquerade 需要至少一个带远端网段（非 /32）的站点对端")
	}

// anySitePeer 判定是否存在「站点类型且带非 /32 网段」的启用对端。
func anySitePeer(peers []domain.Peer) bool {
	for _, p := range peers {
		if !p.Enabled || p.RevokedAt != nil || p.Kind != domain.PeerSite { continue }
		for _, c := range p.AllowedCIDRs { if c.Bits() < 32 { return true } }
	}
	return false
}
```

`internal/driver/wireguard/render.go` 的 `RenderServer` 增加一段（站点对端的注释与 AllowedIPs 已由 `allowedForPeer` 正确处理，这里只补可读性）：

```go
// 站点对端在配置里标出来：排障时一眼能区分「设备接入」与「站点互联」。
if p.Kind == domain.PeerSite {
    fmt.Fprintf(&b, "# kind: site\n")
}
```

`internal/driver/wireguard/spec.go` 的 `Plan` 在命令序列**末尾**追加主表路由（必须在 `wg-quick up` 之后：接口不存在时 `ip route` 会失败）：

```go
// 站点到站点的主表路由：远端子网必须能在 main 表里找到隧道，否则 LAN 客户端与
// 其它对端的流量无处可去（它们没有 mark）。/32 不产生路由（那是隧道内地址）。
arts.Commands = append(arts.Commands, SiteRoutes(peers, iface)...)
```

`SiteRoutes` 实现：

```go
// SiteRoutes 为每个非 /32 的对端子网生成一条幂等的主表路由。
//
// 归并后再下发：两个对端声明 192.168.50.0/24 与 .128/25 时，只应有一条 route
// （否则第二条会覆盖第一条的部分前缀，回滚也无法逐条撤销）。
func SiteRoutes(peers []domain.Peer, iface string) []exec.Command {
	var cidrs []netip.Prefix
	for _, p := range peers {
		if !p.Enabled || p.RevokedAt != nil { continue }
		for _, c := range p.AllowedCIDRs {
			if c.Bits() < 32 { cidrs = append(cidrs, c) }
		}
	}
	merged := policy.MergePrefixes(cidrs) // 复用归并（不重复实现一遍）
	out := make([]exec.Command, 0, len(merged))
	for _, c := range merged {
		out = append(out, exec.Command{Argv: []string{"/usr/sbin/ip", "-4", "route", "replace",
			c.String(), "dev", iface}, Timeout: 5 * time.Second})
	}
	return out
}
```

`testdata/golden/wg_server_s2s.conf`：

```
[Interface]
Address = 10.181.0.1/24
ListenPort = 51820
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
MTU = 1420
Table = off

[Peer]
# name: bj-office
# kind: site
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 10.181.0.9/32, 192.168.50.0/24
```

- [ ] **Step 4: 运行确认通过** — `go build ./... && go vet ./... && go test ./internal/domain ./internal/driver/wireguard ./internal/policy -v` → PASS
  **需真机确认**：两台 NAS 各带一个 LAN 的真实互通（`ip route replace` 生效、`no_masquerade` 下对端能看到原始源地址）。

- [ ] **Step 5: 提交** — `git add internal/domain internal/driver/wireguard testdata/golden/wg_server_s2s.conf && git commit -m "feat(wireguard): 站点到站点（AllowedIPs 带子网、主表路由、no_masquerade、双向网段冲突检查）"`

---

### Task 15: API（policies / routing / route-verify）

**前置任务：** Task 13
**Files:** Create `internal/api/handlers_policies.go`、`internal/api/handlers_routing.go`; Modify `internal/api/router.go`; Test `internal/api/policies_test.go`、`internal/api/routing_test.go`
**Interfaces:**
- Consumes: `Deps.Store`、`Deps.Routing`（新字段，接口见下）
- Produces:
  - `api.RoutingControl` 接口：`State(ctx) (policy.State, error)`、`Preview(ctx) (policy.Ruleset, string, error)`、`Apply(ctx, planHash string) (policy.Result, error)`、`Rollback(ctx) (policy.Result, error)`、`VerifyProfile(ctx, profileID string) (netctl.Check, error)`
  - `Deps.Routing RoutingControl`（nil = 路由功能未装配，端点回 503 `ROUTING_UNAVAILABLE`）
  - 路由注册（**相对 spec §11 的调整，理由见下**）：
    `GET/POST /api/v1/policies`、`PATCH/DELETE /api/v1/policies/{id}`、`POST /api/v1/policies/{id}/preview`、`POST /api/v1/policies/preview`、`GET /api/v1/routing/state`、`POST /api/v1/routing/apply`、`POST /api/v1/routing/rollback`、`GET /api/v1/profiles/{id}/route-verify`

> **设计调整与理由**：spec §11 只列了 `POST /policies` 与 `preview`，没有「策略怎么生效」。
> 规则集是**全局单一产物**（一张 `inet fnosvpn` 表覆盖所有策略），逐条策略 apply 会制造
> 不一致中间态；因此 P2 引入 `POST /routing/apply {plan_hash}`（一次性装载全量规则集）
> 与 `POST /routing/rollback`。`PATCH/DELETE` 只改库并返回新的 `plan_hash`（`pending: true`），
> 与既有 profile 的 `plan → apply(plan_hash)` 语义一致，`plan_hash` 仍防 TOCTOU。

- [ ] **Step 1: 写失败测试** `internal/api/policies_test.go`

```go
// 故意写一条命中管理端口的策略 → 400 + POLICY_MANAGEMENT_CONFLICT（不变量 4 的 API 面）。
func TestCreatePolicyRejectsManagementConflict(t *testing.T) {
	srv, _ := newTestServer(t) // 复用既有 api 测试夹具（登录 + CSRF）
	body := `{"name":"bad","match":{"ports":[{"proto":"tcp","from":8099,"to":8099}]},"egress":[{"priority":1,"profile_id":"prof_aaaaaaaa"}]}`
	rec := srv.do(t, "POST", "/api/v1/policies", body)
	if rec.Code != 400 { t.Fatalf("want 400, got %d: %s", rec.Code, rec.Body) }
	env := decodeErr(t, rec)
	if env.Error.Code != "POLICY_MANAGEMENT_CONFLICT" { t.Fatalf("%+v", env.Error) }
}

func TestPolicyCRUDRoundTrip(t *testing.T) {
	srv, _ := newTestServer(t)
	rec := srv.do(t, "POST", "/api/v1/policies", `{"name":"all","match":{"fallback":true},"egress":[{"priority":1,"profile_id":"prof_aaaaaaaa"}]}`)
	if rec.Code != 201 { t.Fatalf("%d %s", rec.Code, rec.Body) }
	var created struct{ ID, PlanHash string; Pending bool }
	decode(t, rec, &created)
	if created.ID == "" || created.PlanHash == "" || !created.Pending { t.Fatalf("%+v", created) }
	if rec := srv.do(t, "GET", "/api/v1/policies", ""); rec.Code != 200 { t.Fatalf("%d", rec.Code) }
	if rec := srv.do(t, "PATCH", "/api/v1/policies/"+created.ID, `{"name":"renamed","enabled":false}`); rec.Code != 200 { t.Fatalf("%d %s", rec.Code, rec.Body) }
	if rec := srv.do(t, "DELETE", "/api/v1/policies/"+created.ID, ""); rec.Code != 204 { t.Fatalf("%d", rec.Code) }
}

// routing/apply 的 plan_hash 必须校验（防"看着 A 实际执行 B"）。
func TestRoutingApplyRejectsStaleHash(t *testing.T) {
	srv, _ := newTestServer(t)
	rec := srv.do(t, "POST", "/api/v1/routing/apply", `{"plan_hash":"deadbeef"}`)
	if rec.Code != 409 { t.Fatalf("want 409, got %d: %s", rec.Code, rec.Body) }
	if decodeErr(t, rec).Error.Code != "PLAN_STALE" { t.Fatalf("%s", rec.Body) }
}

// route-verify：不通过时 502 + ROUTE_VERIFY_FAILED，并把 dev 一起回显（排障要用）。
func TestRouteVerifyFailureEnvelope(t *testing.T) {
	srv, f := newTestServer(t)
	f.injectRouteGet("1.1.1.1", "1.1.1.1 dev fnv-wg2 table 1002 src 10.182.0.2 mark 0x5601 uid 0")
	rec := srv.do(t, "GET", "/api/v1/profiles/prof_aaaaaaaa/route-verify", "")
	if rec.Code != 502 { t.Fatalf("want 502, got %d: %s", rec.Code, rec.Body) }
	if decodeErr(t, rec).Error.Code != "ROUTE_VERIFY_FAILED" { t.Fatalf("%s", rec.Body) }
}
```

- [ ] **Step 2: 运行确认失败** — `go test ./internal/api -run 'TestCreatePolicy|TestPolicyCRUD|TestRoutingApply|TestRouteVerify' -v` → FAIL（404）。

- [ ] **Step 3: 实现** `internal/api/handlers_policies.go`（要点，全部经 `WriteErr`/`WriteJSON`）

```go
// 策略 ID 与 profile ID 同一形状（同一条正则），因为 nft 集合名要拼它。
func newPolicyID() (string, error) { return "pol_" + randHex(8), nil }

type policyReq struct {
	Name       string            `json:"name"`
	Enabled    *bool             `json:"enabled"`
	SortOrder  int               `json:"sort_order"`
	Match      policy.Classifier `json:"match"`
	Egress     []policy.EgressHop `json:"egress"`
	Health     policy.HealthPolicy `json:"health"`
	Switchback string            `json:"switchback"`
}

// handleCreatePolicy：校验 → 落库 → 立即预览（返回 plan_hash + pending）。
//
// 为什么创建时就预览：规则集是全局产物，用户改完一条策略最想知道的是
// 「这次会动哪些规则」；把预览做成创建响应的一部分，UI 就不必再点一次。
func (s *Server) handleCreatePolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.decodePolicy(w, r, "")
	if !ok { return }
	// 管理面守卫必须在**落库前**跑（否则库里躺着一条永远 apply 不了的策略）。
	guard := policy.NewGuard(s.d.GuardAddrs, s.d.GuardPort, nil)
	if iss := append(p.Match.Validate("match"), guard.CheckClassifier(p.Match)...); domain.HasErrors(iss) {
		writeIssues(w, http.StatusBadRequest, iss) // error 级 issue → 400 + 稳定 code
		return
	}
	if err := s.d.Store.CreatePolicy(r.Context(), p); err != nil {
		writeMappedErr(w, err, 500, "STORE_ERROR", "保存策略失败")
		return
	}
	_ = s.d.Store.AppendEvent(r.Context(), store.Event{Kind: "policy.created", Severity: "audit",
		PolicyID: p.ID, Message: p.Name})
	s.previewOrWarn(w, r, p.ID, http.StatusCreated)
}
```

其余端点同构：`handleListPolicies`（`{"policies":[…]}`）、`handleUpdatePolicy`（覆盖式，返回 `plan_hash`）、`handleDeletePolicy`（204 + 审计 `policy.deleted`）、`handlePreviewPolicy`（`{"nft": "<文本>", "ops": ["<argv 逐行>"], "warnings": […], "plan_hash": …}`，正文含规则集文本便于 UI 做 diff）。`router.go` 里按第二节的路径注册，写方法一律 `requireSession(requireCSRF(requireWritable(...)))`，`preview`/`state`/`route-verify` 只经 `requireSession`。

- [ ] **Step 4: 运行确认通过** — `go build ./... && go vet ./... && go test -race ./internal/api -v` → PASS（既有 profile 测试必须仍绿：`Deps.Routing=nil` 时新端点回 503，不影响旧路径）

- [ ] **Step 5: 提交**

```bash
git add internal/api/handlers_policies.go internal/api/handlers_routing.go internal/api/router.go \
        internal/api/policies_test.go internal/api/routing_test.go
git commit -m "feat(api): policies CRUD/preview + routing apply/rollback/state + route-verify（plan_hash 防 TOCTOU）"
```

---

### Task 16: 装配（app）+ Doctor 路由检查 + 白名单注释

**前置任务：** Task 12、13、15
**Files:** Modify `internal/app/app.go`、`internal/doctor/checks.go`、`internal/exec/allowlist.go`; Create `internal/doctor/checks_routing.go`; Test `internal/app/app_test.go`、`internal/doctor/checks_routing_test.go`
**Interfaces:** `app.Build` 内新增装配：`netctl.NewLoader(ex, filepath.Join(cfg.DataDir,"run"))`、`netctl.LiveDialer{}`、`loader`→`Engine`；`api.Deps` 增加 `Routing`、`GuardAddrs`、`GuardPort`

- [ ] **Step 1: 写失败测试** `internal/app/app_test.go`

```go
// DryRun 下必须能装配出 API，且**不启动**健康循环（否则测试会挂着不死）。
func TestBuildDryRunDoesNotStartHealthLoop(t *testing.T) {
	a, err := Build(context.Background(), testConfig(t, "dry-run"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil { t.Fatal(err) }
	defer func() { _ = a.Close() }()
	if a.Handler == nil { t.Fatal("handler must be built") }
	if a.Engine != nil && a.Engine.LoopStarted() { t.Fatal("health loop must not run in dry-run") }
}
```

`internal/doctor/checks_routing_test.go`：

```go
// 路由类检查在 DryRun 下必须是 skip（"未探测"），不能报 ok。
func TestRoutingChecksAreSkippedInDryRun(t *testing.T) {
	ex := exec.NewDryRun(t.TempDir())
	rep := doctor.Run(context.Background(), ex, doctor.Env{})
	var seen int
	for _, c := range rep.Checks {
		if strings.HasPrefix(c.ID, "routing-") {
			seen++
			if c.Status != doctor.StatusSkip { t.Fatalf("%s: %+v", c.ID, c) }
		}
	}
	if seen < 2 { t.Fatalf("want >=2 routing checks, got %d", seen) }
}
```

- [ ] **Step 2: 运行确认失败** — `go test ./internal/app ./internal/doctor -run 'TestBuildDryRun|TestRoutingChecks' -v` → FAIL。

- [ ] **Step 3: 实现**

`internal/app/app.go` 在 `applier` 之后、`api.NewServer` 之前插入：

```go
	// 路由引擎：装载器 + 探测 + 编译。DryRun 下**不启动**健康循环（Run 只在 live 起）。
	loader := netctl.NewLoader(ex, filepath.Join(cfg.DataDir, "run"))
	engine := policy.NewEngine(policy.EngineDeps{
		Store:  st,
		Exec:   ex,
		Loader: loader,
		Dialer: netctl.LiveDialer{Timeout: 1200 * time.Millisecond},
		Prober: func(h policy.HealthPolicy) probe.Prober {
			if h.Normalize().Method == "tcp" { return probe.NewTCP(netctl.LiveDialer{}) }
			return probe.NewICMP()
		},
		TunnelSource: func(ctx context.Context) ([]policy.Tunnel, error) { return tunnelsFromStore(ctx, st) },
		Guard:        guardFromConfig(cfg, st),
		Logger:       logger,
	})
	if ex.Mode() == exec.ModeLive {
		go engine.Run(ctx) // 只有 live 才有探测的意义；DryRun 的调用方按需 Tick()
	}
```

`guardFromConfig` 只读配置与 settings（`routing.management_cidrs`、`routing.local_cidrs`），不读网卡（保持 `policy` 纯函数；网卡地址由 `ip -4 addr` 在 Live 时补进 settings 或配置）。

`internal/doctor/checks_routing.go` 三个检查项（风格对齐 `checks.go`，DryRun 下统一 `commandUnprobed`）：
- `routing-own-table`：`nft list table inet fnosvpn` —— 存在则 ok 并给出规则数，不存在则 warn「尚无规则集（尚未应用任何策略）」。
- `routing-rules`：`ip -4 rule show` 解析后报告我方规则条数与残留（编号已释放但规则还在 → warn）。
- `routing-forward`：读 `/proc/sys/net/ipv4/ip_forward`（与既有 `checkIPForward` 互补：这里只说「站点到站点的前置条件是否满足」）。

`internal/exec/allowlist.go` 顶部补一行注释（不改逻辑）：

```go
// nft 的三种用法（-c -f 预检 / -f 装载 / -j list 取计数器）与 ip 的
// rule/route/route get 都走这里；探测 socket（SO_BINDTODEVICE）不经 Executor。
```

- [ ] **Step 4: 运行确认通过** — `go build ./... && go vet ./... && go test -race ./internal/app ./internal/doctor -v` → PASS

- [ ] **Step 5: 提交**

```bash
git add internal/app/app.go internal/app/app_test.go internal/doctor/checks.go \
        internal/doctor/checks_routing.go internal/doctor/checks_routing_test.go internal/exec/allowlist.go
git commit -m "feat(app): 装配路由引擎（DryRun 不启循环）+ Doctor 路由检查"
```

---

### Task 17: Web（策略编辑器 + 路由自检视图）

**前置任务：** Task 15
**Files:** Create `web/src/pages/policies.tsx`、`web/src/pages/policies.logic.ts`、`web/src/pages/routing.tsx`; Modify `web/src/api.ts`、`web/src/app.tsx`、`web/src/pages/profile.tsx`、`web/src/styles.css`
**Interfaces:**
- Consumes: `GET/POST/PATCH/DELETE /api/v1/policies`、`/api/v1/routing/{state,apply,rollback}`、`/api/v1/profiles/{id}/route-verify`
- Produces: `api.listPolicies/createPolicy/updatePolicy/deletePolicy/previewPolicy/applyRouting/rollbackRouting/routingState/routeVerify` + 类型 `Policy`、`RoutingState`、`RouteCheck`

- [ ] **Step 1: 写失败测试** `web/src/pages/policies.test.ts`（Vite 侧用 `node:test` + `@testing-library/preact` 已有配置；若无则用下面的纯函数测试）

```ts
// 拖拽排序的纯函数必须「按下标移动并重排 priority」，否则后端 HOP_PRIORITY_INVALID。
import { moveHop, toReq, validateLocally } from "./policies.logic";
import assert from "node:assert/strict";
import { test } from "node:test";

test("moveHop reorders and renumbers priority from 1", () => {
  const hops = [{ priority: 1, profile_id: "a" }, { priority: 2, profile_id: "b" }, { priority: 3, profile_id: "c" }];
  const moved = moveHop(hops, 2, 0); // 把第 3 个拖到第 1 位
  assert.deepEqual(moved.map((h) => h.profile_id), ["c", "a", "b"]);
  assert.deepEqual(moved.map((h) => h.priority), [1, 2, 3]); // 必须连续从 1 开始
});

test("validateLocally flags 8099 before the request", () => {
  const errs = validateLocally({ ports: [{ proto: "tcp", from: 8099, to: 8099 }], fallback: false, dst: [] });
  assert.equal(errs.length, 1);
  assert.match(errs[0], /管理端口/);
});
```

- [ ] **Step 2: 运行确认失败** — `cd web && npm run test -- policies` → FAIL（模块不存在）。

- [ ] **Step 3: 实现**

`web/src/pages/policies.logic.ts`（纯函数，单独文件便于测试）：

```ts
import type { EgressHop, Classifier } from "../api";

// moveHop 把 from 下标的候选移到 to，并把 priority 重排成 1..n。
// 后端要求「唯一且从 1 连续」，因此重排在**前端**做，用户永远不需要手填优先级。
export function moveHop(hops: EgressHop[], from: number, to: number): EgressHop[] {
  if (from === to || from < 0 || to < 0 || from >= hops.length || to >= hops.length) return hops;
  const out = hops.slice();
  const [moved] = out.splice(from, 1);
  out.splice(to, 0, moved);
  return out.map((h, i) => ({ ...h, priority: i + 1 }));
}

// validateLocally 复刻后端的「显式命中管理面」判据（端口 + 无目标限制），
// 让用户在提交前就看到错误；后端仍是权威（这里漏判不会导致错误应用）。
export function validateLocally(c: { ports: { proto: string; from: number; to: number }[]; fallback: boolean; dst: string[] }): string[] {
  const errs: string[] = [];
  const hits8099 = c.ports.some((p) => p.from <= 8099 && 8099 <= p.to);
  if (hits8099 && (c.fallback || c.dst.length === 0)) errs.push("端口段包含管理端口 8099 且未限制目标网段");
  return errs;
}
```

`web/src/pages/policies.tsx`：列表（名称/启用/当前出口/候选数/最近切换）+ 编辑器（源/目标 CIDR 文本 → `string[]`、端口段表格、cgroup 输入、候选拖拽 `onDragStart/onDrop` 调 `moveHop`、探测参数四项 + 回切三选一）。页面底部固定「预览」→ 展示 `preview` 返回的 `nft` 文本与 `ops` 逐行，确认后才 `POST /routing/apply {plan_hash}`；只读会话下 `Action` 组件自动禁用（复用 `ui.tsx`）。

`web/src/pages/routing.tsx`：三块只读视图 —— ① 隧道表（`iface/idx/mark/table/prio/health/active`）；② 规则与路由（`rules[]` 逐条 `prio/mark/table` + `routes[]`）；③ 自检（每个 tunnel 一行 `probe/mark → dev`，`observed=false` 显示「未观测」，失败显示 `ROUTE_VERIFY_FAILED` + dev 值）。顶部一个「重新自检」按钮（走 `GET /routing/state`）+ `rollback` 按钮（写操作，CSRF）。

`web/src/app.tsx` 导航加两项（`#/policies`、`#/routing`），`profile.tsx` 的服务端详情里加「站点到站点」区块：`no_masquerade` 开关 + 对端子网多行输入（提交 `allowed_cidrs`），冲突时把 `CIDR_OVERLAP` 的 message 直接显示在字段下方。

- [ ] **Step 4: 运行确认通过并提交** — `cd web && npm run test && npm run build`，然后 `make web`（把 `web/dist` 同步进 `internal/web/dist`）；`go build ./... && go test ./...` → PASS
  **需真机确认**：真实浏览器里的拖拽与 1200/800 三档断点（`styles.css` 已有栅格）。

- [ ] **Step 5: 提交** — `git add web/src internal/web/dist && git commit -m "feat(web): 策略编辑器（候选拖拽 + 探测参数 + 预览 apply）与路由自检视图"`

---

### Task 18: 端到端不变量 + 交付清单

**前置任务：** 全部
**Files:** Create `internal/api/e2e_routing_test.go`、`docs/superpowers/plans/2026-12-07-fnosvpn-P2-真机验收清单.md`（清单正文见下）
**Interfaces:** Consumes 全部；Produces 无（只验证）

- [ ] **Step 1: 写失败测试** `internal/api/e2e_routing_test.go`（用 `exec.NewDryRun` + 完整 `app.Build`，走真实 HTTP）

```go
// spec §16.3 的六条不变量，全部在无 NET_ADMIN 的机器上可验证。
func TestInvariant1ApplyFailureLeavesStateConsistent(t *testing.T) {
	f := newRoutingFixture(t)
	before := f.snapshotFiles()          // 文件哈希 + ruleset 文本（DryRun 影子根）
	f.failNextNftLoad("syntax error")    // 让 -f 失败
	if _, err := f.apply(); err == nil { t.Fatal("expected apply failure") }
	if diff := f.diffFiles(before); diff != "" { t.Fatalf("state drifted after failure: %s", diff) }
}

func TestInvariant2RepeatedApplyIsNoop(t *testing.T) {
	f := newRoutingFixture(t)
	f.mustApply()
	n := f.execRecordCount()
	f.mustApply()
	if f.execRecordCount() != n { t.Fatal("second apply must not write or run anything") }
}

func TestInvariant3NoSecretsInAnyArtifact(t *testing.T) {
	f := newRoutingFixture(t)
	f.mustApply()
	for _, r := range f.records() {
		if r.Kind == "write" {
			assertNoSecrets(t, r.Path, string(f.fileContent(r.Path)))
		}
		if r.Kind == "run" {
			assertNoSecrets(t, strings.Join(r.Argv, " "), "")
		}
	}
	// API 响应面：state/preview/route-verify 的 JSON 也不得含密钥。
	for _, path := range []string{"/api/v1/routing/state", "/api/v1/policies"} {
		assertNoSecrets(t, path, f.get(path))
	}
}

// 不变量 4：故意写一条命中 8099 的策略 → 被拒（编译期 + API 双层）。
func TestInvariant4ManagementNeverHit(t *testing.T) {
	f := newRoutingFixture(t)
	if rec := f.post("/api/v1/policies", `{"name":"bad","match":{"ports":[{"proto":"tcp","from":8099,"to":8099}]},"egress":[{"priority":1}]}`); rec.Code != 400 {
		t.Fatalf("%d", rec.Code)
	}
	// 兜底策略允许，但规则集里必须有 guard 规则排在最前。
	f.post("/api/v1/policies", `{"name":"all","match":{"fallback":true},"egress":[{"priority":1,"profile_id":"prof_aaaaaaaa"}]}`)
	f.mustApply()
	text := f.currentRuleset()
	if !strings.Contains(text, `comment "guard:management"`) { t.Fatal("guard rule missing") }
	// 只能在 mark_out 链内部比顺序：集合定义里也会出现 policy id（fnv_dst_pol_…），
	// 拿全局 Index 比会把「集合在链之前」误判成「策略在 guard 之前」。
	out := text[strings.Index(text, "chain mark_out {"):]
	out = out[:strings.Index(out, "chain mark_pre {")]
	if strings.Index(out, "guard:management") > strings.Index(out, `comment "pol_`) {
		t.Fatal("guard must precede policy rules inside mark_out")
	}
}

// 不变量 5：mark/table 分配全生命周期唯一，删除后不复用。
func TestInvariant5IdxNeverReused(t *testing.T) {
	f := newRoutingFixture(t)
	idxA := f.createProfile("a").TableID
	f.deleteProfile("a")
	idxB := f.createProfile("b").TableID
	if idxA == idxB { t.Fatalf("idx %d reused", idxA) }
	if rep, err := f.store.CompactIdx(context.Background(), false); err != nil || len(rep.Reclaimed) == 0 {
		t.Fatalf("compact must reclaim after delete: %+v %v", rep, err)
	}
}

// 不变量 6：DryRun 下所有需要特权的命令都被记录且未执行。
func TestInvariant6DryRunRecordsButNeverExecutes(t *testing.T) {
	f := newRoutingFixture(t)
	f.mustApply()
	var nft, ip int
	for _, r := range f.records() {
		if r.Kind != "run" { continue }
		switch r.Argv[0] {
		case "/usr/sbin/nft": nft++
		case "/usr/sbin/ip": ip++
		}
	}
	if nft == 0 || ip == 0 { t.Fatalf("nft=%d ip=%d", nft, ip) }
	if f.liveSideEffects() != 0 { t.Fatal("dry-run must not touch the host") }
}
```

- [ ] **Step 2: 运行确认失败** — `go test ./internal/api -run 'TestInvariant' -v` → FAIL（fixture 未实现/端点缺失时天然失败）。

- [ ] **Step 3: 补实现缺口直到全绿**

按失败顺序修：① `newRoutingFixture` 里的 `app.Build` 需要 `Deps.Routing` 非 nil；② `preview` 必须返回 `plan_hash` 且与 `apply` 校验一致；③ `routing/state` 必须带 `counters`/`iface`/`checks`；④ `currentRuleset()` 从 DryRun 影子根读 `<data>/run/ruleset.nft`。

- [ ] **Step 4: 运行确认通过 + 写交付清单**

`go build ./... && go vet ./... && go test -race ./...` → 全绿。

`docs/superpowers/plans/2026-12-07-fnosvpn-P2-真机验收清单.md`（**本计划不声称这些项已通过**）：

```markdown
# P2 真机验收清单（需 fnOS 设备或带 NET_ADMIN 的 VM）

自动测试只覆盖控制面（L1–L3）。以下每一项都**没有**在本开发机验证过，必须真机确认后勾选。

- [ ] `nft -c -f` 对 ruleset_basic.nft / ruleset_guard_only.nft / ruleset_s2s.nft 均退出 0
- [ ] 同一条规则集**重复装载两次**不报错（三段式前导的幂等性）
- [ ] `nft list table inet fnosvpn` 的计数器随流量增长；`policy.switched` 事件里能看到从/到
- [ ] `ip rule` 出现 priority 9900/9901（守卫）与 10001..（mark），顺序符合预期
- [ ] `ip route get <管理地址>` 的 dev **不是** fnv-*（`route-verify` 全绿）
- [ ] 带 mark 的探针真的从隧道出去（`SO_BINDTODEVICE` + 源地址在真内核上生效）
- [ ] kill 主隧道进程 → ≤5 秒切到备用（`policy.switch_slow` 未触发）
- [ ] 首选隧道恢复 → hold_down(30s) 后自动回切；`manual`/`never` 不自动回切
- [ ] 双 NAS 站点互访：两端 LAN 互通、`no_masquerade` 下对端看到原始源地址
- [ ] 站点子网与本机 LAN 冲突时**拒绝应用**（`CIDR_OVERLAP`）
- [ ] 故意把管理端口写进策略 → 400 `POLICY_MANAGEMENT_CONFLICT`，且库里没有脏数据
- [ ] 三个 fnv-* 接口并存时 `ip rule` / `nft` 互不覆盖（与 fnOS 自带防火墙共存）
- [ ] 重启后规则集能被重新装载（`idempotent reload`），不留孤儿规则
```

- [ ] **Step 5: 提交** — `git add internal/api/e2e_routing_test.go docs/superpowers/plans/2026-12-07-fnosvpn-P2-真机验收清单.md && git commit -m "test(p2): 六条不变量端到端 + 真机验收清单（不并入自动测试）"`

---

## 与 spec 的偏差（实现期确认，需同步回 spec）

| # | spec 处 | 偏差 | 理由 | 落点 |
|---|---|---|---|---|
| D1 | §6.2 `Command.BindTo` | 删除该字段，绑定落在 socket 层 | `SO_BINDTODEVICE` 是 socket 选项，无法给子进程设置 | Task 2 Step 1 |
| D2 | §8.2 `socket cgroupv2 level 3`（路径 2 段） | `level` = 路径分量数 | 原示例自相矛盾，照抄会装载失败 | Task 2 Step 1 |
| D3 | §8.4「探测周期默认 5s」 | 默认 1000ms（可配 200–60000） | ≤5s 切换目标需要 interval×fail_threshold < 5s | Task 3 `Normalize` |
| D4 | §11 无「策略如何生效」 | 新增 `POST /routing/apply|rollback` | 规则集是全局单一产物，逐策略 apply 会产生不一致中间态 | Task 15 |
| D5 | §8.4 未定义「候选全不可用」 | 降级直连 + 告警 | 保连通性；见文末「需人类拍板」第 1 项 | Task 5 |
| D6 | §8.3 `Fallback`「每策略至多一条」 | 允许多条兜底策略，按 SortOrder 排在最后 | 多出口场景需要多条兜底（不同源网段） | Task 5 `Compile` |

## 交付后自检（写进 PR 描述）

```bash
go build ./... && go vet ./... && go test -race ./...
grep -rn "0x5600\|1000 + idx\|10000 + idx" internal/ --include=*.go | grep -v internal/policy/space.go
#   期望：无输出（标识空间只有一处定义）
grep -rn "os/exec\|exec.Command(" internal/policy internal/netctl --include=*.go
#   期望：无输出（副作用只经 exec.Executor）
grep -rn "flush ruleset" internal/ --include=*.go
#   期望：仅出现在注释与测试里
```

## 已知缺口（本计划范围内，必须如实告知使用者）

1. **无 NET_ADMIN 无法验证真隧道**：L1–L3 只证明控制面正确；切换延迟、`SO_BINDTODEVICE` 实际生效、nft 三段式幂等性、双站点互通全部在真机清单里。
2. **cgroup v2 匹配只在 output 钩子可用**：按进程分流只对本机进程生效；转发流量（LAN 客户端）无法按进程匹配（与 §8.5.3 同一类结论）。带 cgroups 的策略不产生 mark_pre 规则，并给 `CLASSIFIER_CGROUP_LOCAL_ONLY` 告警。
3. **DNS 不随策略走**：本计划不实现 §8.5 的任何一档（属 P5）；若流量走隧道而 DNS 走直连，Doctor 的 `DNS_LEAK_RISK`（P5）尚未落地，P2 期间需人工注意。
4. **编号整理是显式动作**：`CompactIdx` 会让旧日志里的 idx 指向新实例，因此不随 apply 自动运行。
5. **接口指标只到 sysfs 累计值**：不做采样聚合（属 P5 的 `metrics`），`routing/state` 里给的是当前累计计数。

## 需人类拍板（开工前确认，避免返工）

1. **所有候选隧道都 down 时的行为**：本计划选择「降级直连 + 告警」（保连通性，但等于流量回到明文出口）。另一个选项是「黑洞保安全」（全部丢弃）。这是产品判断，不是技术判断 —— 需要明确选一个（Task 5 `pickHop` + Task 11 `Decide` 的 `no-candidate` 分支都受影响）。
2. **`exec.Command.BindTo` 的删除**：spec §6.2 明列该字段，本计划要求删掉并改走 socket 层。若不同意，需要 spec 与实现另想办法（在 Linux 上给子进程设 socket 选项只有 LD_PRELOAD 一类手段，与本项目「无 shell、无注入」的硬约束冲突）。
3. **策略改动是否允许绕过 `plan_hash` 直接生效**：本计划要求 `PATCH + routing/apply(plan_hash)` 两步；若产品上认为「改一条策略不该两步」，则需要接受「UI 看到的是 A、实际执行是 B」的窗口期（spec D6 明确反对）。
