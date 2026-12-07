package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/policy"
)

func TestPolicyCRUDAndHopsReplace(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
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
