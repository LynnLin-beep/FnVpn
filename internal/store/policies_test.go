package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
)

func TestPolicyCRUDAndHopsReplace(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	for _, id := range []string{"prof_aaaaaaaa", "prof_bbbbbbbb", "prof_cccccccc"} {
		createProfile(t, s, id, "实例-"+id)
	}
	p := &policy.Policy{ID: "pol_a1b2c3d4", Name: "全部出网", Enabled: true,
		Match:  policy.Classifier{Fallback: true},
		Egress: []policy.EgressHop{{Priority: 1, ProfileID: "prof_aaaaaaaa"}, {Priority: 2, ProfileID: "prof_bbbbbbbb"}},
		Health: policy.HealthPolicy{Method: "icmp"}, Switchback: policy.SwitchbackAuto}
	if err := s.CreatePolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetPolicy(ctx, p.ID); len(got.Egress) != 2 || got.Egress[0].Priority != 1 {
		t.Fatalf("%+v", got.Egress)
	}
	// 候选整体替换：旧序不能残留。
	p.Egress = []policy.EgressHop{{Priority: 1, ProfileID: "prof_cccccccc"}}
	if err := s.UpdatePolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetPolicy(ctx, p.ID); len(got.Egress) != 1 || got.Egress[0].ProfileID != "prof_cccccccc" {
		t.Fatalf("%+v", got.Egress)
	}
	if list, err := s.ListPolicies(ctx); err != nil || len(list) != 1 {
		t.Fatalf("%v %v", list, err)
	}
	if err := s.SetActiveHop(ctx, p.ID, "prof_cccccccc", time.Unix(1700000000, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	if hops, err := s.ActiveHops(ctx); err != nil || hops[p.ID].ProfileID != "prof_cccccccc" {
		t.Fatalf("%v %v", hops, err)
	}
	if err := s.DeletePolicy(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetPolicy(ctx, p.ID); err == nil {
		t.Fatal("deleted policy must be gone")
	}
}

// R1：on_all_down 必须落库（同名列，默认 block），否则重启后会退回"静默直连"。
func TestPolicyOnAllDownPersisted(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	block := &policy.Policy{ID: "pol_00000001", Name: "默认阻断", Enabled: true,
		Match: policy.Classifier{Fallback: true}, Egress: []policy.EgressHop{{Priority: 1}},
		Health: policy.HealthPolicy{Method: "icmp"}}
	if err := s.CreatePolicy(ctx, block); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetPolicy(ctx, block.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.OnAllDown != policy.OnAllDownBlock {
		t.Fatalf("空值必须落成 block，得 %q", got.OnAllDown)
	}
	direct := &policy.Policy{ID: "pol_00000002", Name: "显式直连", Enabled: true, OnAllDown: policy.OnAllDownDirect,
		Match: policy.Classifier{Fallback: true}, Egress: []policy.EgressHop{{Priority: 1}},
		Health: policy.HealthPolicy{Method: "icmp"}}
	if err := s.CreatePolicy(ctx, direct); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetPolicy(ctx, direct.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.OnAllDown != policy.OnAllDownDirect {
		t.Fatalf("direct 未被保存：%q", got.OnAllDown)
	}
	// 改回默认值也要真的写回 'block'，不能靠"留空 = 默认"糊过去。
	direct.OnAllDown = ""
	if err := s.UpdatePolicy(ctx, direct); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.GetPolicy(ctx, direct.ID); got.OnAllDown != policy.OnAllDownBlock {
		t.Fatalf("更新后未归一：%q", got.OnAllDown)
	}
}

// 直连候选（ProfileID=""）必须原样往返：写成 NULL 再读出空串，而不是丢行。
func TestPolicyDirectHopRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createProfile(t, s, "prof_aaaaaaaa", "实例-direct")
	p := &policy.Policy{ID: "pol_00000003", Name: "直连兜底", Enabled: true,
		Match:  policy.Classifier{},
		Egress: []policy.EgressHop{{Priority: 1, ProfileID: "prof_aaaaaaaa"}, {Priority: 2}},
		Health: policy.HealthPolicy{Method: "tcp"}}
	if err := s.CreatePolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetPolicy(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	h := got.HopsSorted()
	if len(h) != 2 || h[1].ProfileID != "" {
		t.Fatalf("%+v", h)
	}
}

// 不存在的策略：所有写路径都必须 ErrNotFound（不能"改成功但什么都没改"）。
func TestPolicyNotFoundPaths(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	if _, err := s.GetPolicy(ctx, "pol_missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get: %v", err)
	}
	if err := s.SetActiveHop(ctx, "pol_missing", "", time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("active hop: %v", err)
	}
	if err := s.UpdatePolicy(ctx, &policy.Policy{ID: "pol_missing", Name: "x",
		Egress: []policy.EgressHop{{Priority: 1}}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update: %v", err)
	}
	if err := s.DeletePolicy(ctx, "pol_missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete: %v", err)
	}
	// 删除必须级联清掉 hops 与 runtime：留下孤儿行会让下一轮编译读到不存在的策略。
	if err := s.CreatePolicy(ctx, &policy.Policy{ID: "pol_00000004", Name: "级联", Enabled: true,
		Egress: []policy.EgressHop{{Priority: 1}}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetActiveHop(ctx, "pol_00000004", "", time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePolicy(ctx, "pol_00000004"); err != nil {
		t.Fatal(err)
	}
	var hops, runtime int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM policy_hops WHERE policy_id=?`, "pol_00000004").Scan(&hops); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM policy_runtime WHERE policy_id=?`, "pol_00000004").Scan(&runtime); err != nil {
		t.Fatal(err)
	}
	if hops != 0 || runtime != 0 {
		t.Fatalf("级联未生效：hops=%d runtime=%d", hops, runtime)
	}
}

// 0003 必须能升级**已存在的库**（P1 上线的库停在 v2，policies 表里可能已有行）。
// ADD COLUMN + NOT NULL DEFAULT 在 SQLite 上允许，但"允许"不等于"已有行拿到默认值"——
// 这里逐字验证一次：老行必须在迁移后读到 'block'。
func TestMigration0003UpgradesExistingPolicies(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"0001_init.sql", "0002_peer_ip_unique.sql"} {
		body, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		ver, err := migrationVersion(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.applyMigration(ctx, ver, string(body)); err != nil {
			t.Fatal(err)
		}
	}
	// 老库里的策略行：on_all_down 列此时还不存在。
	if _, err := s.db.ExecContext(ctx, `INSERT INTO policies (id,name,enabled,classifier,health,switchback,sort_order,created_at)
 VALUES ('pol_legacy01','老策略',1,'{"fallback":true}','{}','auto',0,1700000000)`); err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}
	var onAllDown string
	if err := s.db.QueryRowContext(ctx, `SELECT on_all_down FROM policies WHERE id='pol_legacy01'`).Scan(&onAllDown); err != nil {
		t.Fatal(err)
	}
	if onAllDown != policy.OnAllDownBlock {
		t.Fatalf("老行必须回填 block，得 %q", onAllDown)
	}
	// 升级后的库必须能正常读写（列序/默认值都对齐）。
	if got, err := s.GetPolicy(ctx, "pol_legacy01"); err != nil || got.OnAllDown != policy.OnAllDownBlock {
		t.Fatalf("%+v %v", got, err)
	}
	if err := s.SetActiveHop(ctx, "pol_legacy01", "", time.Unix(1700000001, 0)); err != nil {
		t.Fatal(err)
	}
}

// policyErrCode 取出结构化错误码（非 PolicyError 返回 ""）。
func policyErrCode(err error) string {
	var pe *PolicyError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

// T1：优先级空档/0/重复必须在写入前被拒，且**不能**被报成"名称已存在"。
func TestPolicyWriteRejectsInvalidHopPriorities(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	cases := map[string][]policy.EgressHop{
		"重复":   {{Priority: 1}, {Priority: 1}},
		"空档":   {{Priority: 2}},
		"零值":   {{Priority: 0}},
		"负值":   {{Priority: -1}},
		"不从1起": {{Priority: 1}, {Priority: 3}},
	}
	for name, hops := range cases {
		p := &policy.Policy{ID: "pol_" + name, Name: "策略-" + name, Enabled: true,
			Egress: hops, Health: policy.HealthPolicy{Method: "icmp"}}
		err := s.CreatePolicy(ctx, p)
		if err == nil {
			t.Fatalf("%s 必须被拒", name)
		}
		if got := policyErrCode(err); got != "HOPS_PRIORITY_CONFLICT" {
			t.Fatalf("%s 的错误码 = %q，want HOPS_PRIORITY_CONFLICT (%v)", name, got, err)
		}
		// 关键回归：曾经撞 PK 被 classifyErr 翻成 ErrDuplicate「名称已存在」，是错码。
		if errors.Is(err, ErrDuplicate) {
			t.Fatalf("%s 不得被报成名称重复", name)
		}
		if errors.Is(err, ErrNotFound) {
			t.Fatalf("%s 与「实例不存在」无关", name)
		}
		// 事务必须回滚：一条都不许落库。
		if _, err := s.GetPolicy(ctx, p.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s 写入了半成品: %v", name, err)
		}
	}
}

// T1：模型校验必须真的被调用（空名字、非法 cgroup、非法端口段都不许入库）。
func TestPolicyWriteValidatesModel(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	cases := map[string]*policy.Policy{
		"空名字": {ID: "pol_v1", Name: "", Egress: []policy.EgressHop{{Priority: 1}},
			Health: policy.HealthPolicy{Method: "icmp"}},
		"非法cgroup": {ID: "pol_v2", Name: "cgroup", Egress: []policy.EgressHop{{Priority: 1}},
			Match:  policy.Classifier{Cgroups: []string{"a/../b"}},
			Health: policy.HealthPolicy{Method: "icmp"}},
		"非法端口段": {ID: "pol_v3", Name: "端口", Egress: []policy.EgressHop{{Priority: 1}},
			Match:  policy.Classifier{Ports: []policy.PortRange{{Proto: "tcp", From: 100, To: 99}}},
			Health: policy.HealthPolicy{Method: "icmp"}},
	}
	for name, p := range cases {
		err := s.CreatePolicy(ctx, p)
		if err == nil {
			t.Fatalf("%s 必须被拒", name)
		}
		if got := policyErrCode(err); got != "POLICY_INVALID" {
			t.Fatalf("%s 的错误码 = %q (%v)", name, got, err)
		}
		var pe *PolicyError
		if !errors.As(err, &pe) || len(pe.Issues) == 0 || !domain.HasErrors(pe.Issues) {
			t.Fatalf("%s 必须带 error 级 issues: %v", name, err)
		}
		if _, err := s.GetPolicy(ctx, p.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s 写入了半成品", name)
		}
	}
	// R1：on_all_down 归一后仍要校验，非法值不许入库。
	bad := &policy.Policy{ID: "pol_v4", Name: "全断", Egress: []policy.EgressHop{{Priority: 1}},
		OnAllDown: "drop", Health: policy.HealthPolicy{Method: "icmp"}}
	err := s.CreatePolicy(ctx, bad)
	if err == nil {
		t.Fatal("on_all_down=drop 必须被拒")
	}
	var pe *PolicyError
	if !errors.As(err, &pe) || !hasIssueCode(pe.Issues, "ON_ALL_DOWN_INVALID") {
		t.Fatalf("want ON_ALL_DOWN_INVALID issue: %v", err)
	}
	if _, err := s.GetPolicy(ctx, bad.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("非法 on_all_down 写入了")
	}
}

// T2：policy_hops.profile_id 没有外键 → 写入时校验实例存在；空 = 直连，永远合法。
func TestPolicyHopProfileMustExist(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createProfile(t, s, "prof_real0001", "真实实例")

	// 不存在 → HOPS_PROFILE_MISSING，且 errors.Is(ErrNotFound)。
	p := &policy.Policy{ID: "pol_h1", Name: "悬空", Enabled: true,
		Egress: []policy.EgressHop{{Priority: 1, ProfileID: "prof_ghost"}},
		Health: policy.HealthPolicy{Method: "icmp"}}
	err := s.CreatePolicy(ctx, p)
	if err == nil {
		t.Fatal("悬空 profile 必须被拒")
	}
	if got := policyErrCode(err); got != "HOPS_PROFILE_MISSING" {
		t.Fatalf("错误码 = %q (%v)", got, err)
	}
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("必须包装 ErrNotFound: %v", err)
	}
	if _, err := s.GetPolicy(ctx, p.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("悬空候选写入了")
	}
	// Update 路径同样要查。
	ok := &policy.Policy{ID: "pol_h2", Name: "正常", Enabled: true,
		Egress: []policy.EgressHop{{Priority: 1, ProfileID: "prof_real0001"}},
		Health: policy.HealthPolicy{Method: "icmp"}}
	if err := s.CreatePolicy(ctx, ok); err != nil {
		t.Fatal(err)
	}
	ok.Egress = []policy.EgressHop{{Priority: 1, ProfileID: "prof_ghost"}}
	if got := policyErrCode(s.UpdatePolicy(ctx, ok)); got != "HOPS_PROFILE_MISSING" {
		t.Fatalf("update 未校验: %v", got)
	}
	// 更新失败后原候选必须保持不变（同事务回滚）。
	if got, _ := s.GetPolicy(ctx, ok.ID); len(got.Egress) != 1 || got.Egress[0].ProfileID != "prof_real0001" {
		t.Fatalf("失败更新污染了候选: %+v", got.Egress)
	}
	// 空 ProfileID（直连）合法。
	direct := &policy.Policy{ID: "pol_h3", Name: "直连", Enabled: true,
		Egress: []policy.EgressHop{{Priority: 1}, {Priority: 2, ProfileID: "prof_real0001"}},
		Health: policy.HealthPolicy{Method: "icmp"}}
	if err := s.CreatePolicy(ctx, direct); err != nil {
		t.Fatal(err)
	}
}
