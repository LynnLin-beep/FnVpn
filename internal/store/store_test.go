package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/domain"
	"github.com/fnosvpn/fnosvpn/internal/secrets"
)

// testSealerKey 是固定的测试主密钥：确定性、非生产、仅用于单测。
var testSealerKey = bytes.Repeat([]byte{9}, 32)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	sl, err := secrets.NewSealer(testSealerKey)
	if err != nil {
		t.Fatal(err)
	}
	s.SetSealer(sl)
	return s
}

// testSpec 是合法的服务端规格；私钥是固定假值，不可用于真实链路。
func testSpec() domain.WGServerSpec {
	// 32 字节 base64（44 字符），满足 keyShapeOK，但熵为 0。
	priv := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x2a}, 32))
	return domain.WGServerSpec{
		ListenPort: 51820,
		Address:    netip.MustParsePrefix("10.181.0.1/24"),
		MTU:        1420,
		PrivateKey: priv,
	}
}

// sealSpec 走生产同款路径：EncodeSpec → Sealer.Seal。
func sealSpec(t *testing.T, s *Store, spec domain.Spec) []byte {
	t.Helper()
	blob, err := domain.EncodeSpec(domain.ProtoWireGuard, domain.RoleServer, spec)
	if err != nil {
		t.Fatalf("encode spec: %v", err)
	}
	sealed, err := s.sealer.Seal(blob)
	if err != nil {
		t.Fatalf("seal spec: %v", err)
	}
	return sealed
}

func TestProfileCRUD(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	p := &domain.Profile{
		ID: "prof_aaaaaaaa", Name: "家庭中转", Protocol: domain.ProtoWireGuard,
		Role: domain.RoleServer, State: domain.StateDraft,
		CreatedAt: time.Now().UTC().Truncate(time.Second),
		UpdatedAt: time.Now().UTC().Truncate(time.Second),
	}
	if err := s.CreateProfile(ctx, p, []byte("sealed"), `{"iface":"fnv-wg1"}`); err != nil {
		t.Fatal(err)
	}
	got, sealed, meta, err := s.GetProfile(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != p.Name || string(sealed) != "sealed" || meta == "" {
		t.Fatalf("roundtrip mismatch: %+v %q %q", got, sealed, meta)
	}
	if err := s.UpdateProfileState(ctx, p.ID, domain.StateUp, "", ""); err != nil {
		t.Fatal(err)
	}
	got2, _, _, _ := s.GetProfile(ctx, p.ID)
	if got2.State != domain.StateUp {
		t.Fatalf("state not updated: %s", got2.State)
	}
	list, err := s.ListProfiles(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v %d", err, len(list))
	}
	if err := s.DeleteProfile(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.GetProfile(ctx, p.ID); err == nil {
		t.Fatal("expected not found after delete")
	}
}

func TestAllocateIdxNeverReuses(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	a, err := s.AllocateIdx(ctx, "prof_aaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.AllocateIdx(ctx, "prof_bbbbbbbb")
	if err != nil {
		t.Fatal(err)
	}
	if a == b || a < 1 || b < 1 {
		t.Fatalf("idx must differ and be >=1: %d %d", a, b)
	}
	if err := s.ReleaseIdx(ctx, "prof_aaaaaaaa"); err != nil {
		t.Fatal(err)
	}
	c, err := s.AllocateIdx(ctx, "prof_cccccccc")
	if err != nil {
		t.Fatal(err)
	}
	if c == a {
		t.Fatalf("released idx %d must not be reused immediately", a)
	}
}

// TestAllocateIdxIsStableForSameProfile 同一 profile 重复分配必须拿到同一个编号（幂等）。
func TestAllocateIdxIsStableForSameProfile(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	a, err := s.AllocateIdx(ctx, "prof_aaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.AllocateIdx(ctx, "prof_aaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	if a != again {
		t.Fatalf("same profile re-allocated %d -> %d", a, again)
	}
}

// TestAllocateIdxFillsSmallestFreeAndExhausts 钉死"编号语义"：
//   - 填满 1..254，且依次取最小空闲号；
//   - 释放（released=1）的行仍算占用，不会被再次分配；
//   - 254 用尽后返回 ErrIdxExhausted，且错误文案可直接给 UI 显示。
func TestAllocateIdxFillsSmallestFreeAndExhausts(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	const max = 254
	seen := make(map[int]bool, max)
	for i := 0; i < max; i++ {
		id := fmt.Sprintf("prof_%08d", i)
		idx, err := s.AllocateIdx(ctx, id)
		if err != nil {
			t.Fatalf("allocate #%d: %v", i, err)
		}
		if idx != i+1 {
			t.Fatalf("allocate #%d = %d, want %d (smallest free)", i, idx, i+1)
		}
		if seen[idx] {
			t.Fatalf("idx %d allocated twice", idx)
		}
		seen[idx] = true
	}

	_, err := s.AllocateIdx(ctx, "prof_overflow")
	if !errors.Is(err, ErrIdxExhausted) {
		t.Fatalf("want ErrIdxExhausted, got %v", err)
	}
	if !strings.Contains(err.Error(), "编号已用尽") {
		t.Fatalf("exhaustion message must be UI-usable, got %q", err.Error())
	}

	// 释放一个编号后仍然用尽：released=1 视为永久占用（P1 不回收）。
	if err := s.ReleaseIdx(ctx, "prof_00000010"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AllocateIdx(ctx, "prof_after_release"); !errors.Is(err, ErrIdxExhausted) {
		t.Fatalf("released idx must stay occupied; got err %v", err)
	}
}

func TestEventsAndSessions(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	if err := s.AppendEvent(ctx, Event{Kind: "profile.created", Severity: "info", Message: "x"}); err != nil {
		t.Fatal(err)
	}
	evs, err := s.ListEvents(ctx, 0, 10)
	if err != nil || len(evs) != 1 {
		t.Fatalf("events: %v %d", err, len(evs))
	}
	tok, err := s.CreateSession(ctx, false, "ua", "127.0.0.1")
	if err != nil || tok == "" {
		t.Fatalf("session: %v", err)
	}
	sess, err := s.LookupSession(ctx, tok)
	if err != nil || sess.ReadOnly {
		t.Fatalf("lookup: %v %+v", err, sess)
	}
}

// TestMigrateIsIdempotent 连续两次 Migrate 不报错，schema_migrations 恰好 N 行（N = 迁移文件数）。
func TestMigrateIsIdempotent(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("first migrate: %v", err)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("second migrate must be a no-op: %v", err)
	}

	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}
	want := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".sql") {
			want++
		}
	}
	if want == 0 {
		t.Fatal("no migration files embedded")
	}

	var got int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&got); err != nil {
		t.Fatalf("count schema_migrations: %v", err)
	}
	if got != want {
		t.Fatalf("schema_migrations has %d rows, want %d", got, want)
	}

	// 幂等还要求每张表都在（迁移不是"只写了版本号"）。
	for _, table := range []string{"profiles", "peers", "policies", "policy_hops", "events", "sessions", "idx_alloc", "settings"} {
		var n int
		err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n)
		if err != nil {
			t.Fatalf("check table %s: %v", table, err)
		}
		if n != 1 {
			t.Fatalf("table %s missing after migrate", table)
		}
	}
}

// TestMigrateFailureLeavesNoHalfState 一条迁移在事务内失败时必须回滚：不留半张表，也不写版本号。
func TestMigrateFailureLeavesNoHalfState(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}

	// 直接走 applyMigration 的失败路径：坏 SQL 必须整体回滚。
	bad := `CREATE TABLE halfapplied (id INTEGER PRIMARY KEY); THIS IS NOT SQL;`
	if err := s.applyMigration(ctx, 9999, bad); err == nil {
		t.Fatal("bad migration must fail")
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='halfapplied'`).Scan(&n); err != nil {
		t.Fatalf("check halfapplied: %v", err)
	}
	if n != 0 {
		t.Fatal("failed migration left a half-applied table")
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version=9999`).Scan(&n); err != nil {
		t.Fatalf("check version row: %v", err)
	}
	if n != 0 {
		t.Fatal("failed migration recorded a version row")
	}
}

// TestUpdateProfileFieldsKeepsSealedSpec 防事故：sealed 为 nil/空时不得把 spec_enc 清空。
func TestUpdateProfileFieldsKeepsSealedSpec(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	sealed := sealSpec(t, s, testSpec())
	p := &domain.Profile{
		ID: "prof_aaaaaaaa", Name: "家庭中转", Protocol: domain.ProtoWireGuard,
		Role: domain.RoleServer, State: domain.StateDraft,
		CreatedAt: time.Now().UTC().Truncate(time.Second), UpdatedAt: time.Now().UTC().Truncate(time.Second),
	}
	if err := s.CreateProfile(ctx, p, sealed, `{"iface":""}`); err != nil {
		t.Fatal(err)
	}

	for _, empty := range [][]byte{nil, {}} {
		if err := s.UpdateProfileFields(ctx, p.ID, empty, "", 3, "fnv-wg7", 7, 7); err != nil {
			t.Fatalf("update fields: %v", err)
		}
		_, gotSealed, gotMeta, err := s.GetProfile(ctx, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotSealed, sealed) {
			t.Fatalf("spec_enc was clobbered by empty sealed (%d bytes, want %d)", len(gotSealed), len(sealed))
		}
		if gotMeta != `{"iface":""}` {
			t.Fatalf("spec_meta was clobbered by empty meta: %q", gotMeta)
		}
	}

	// 非空 sealed 必须真正生效。
	replaced := sealSpec(t, s, testSpec())
	if err := s.UpdateProfileFields(ctx, p.ID, replaced, `{"iface":"fnv-wg7"}`, 4, "fnv-wg7", 7, 7); err != nil {
		t.Fatal(err)
	}
	got, gotSealed, gotMeta, err := s.GetProfile(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotSealed, replaced) {
		t.Fatal("non-empty sealed was not applied")
	}
	if gotMeta != `{"iface":"fnv-wg7"}` {
		t.Fatalf("meta = %q", gotMeta)
	}
	if got.Generation != 4 || got.Iface != "fnv-wg7" || got.TableID != 7 {
		t.Fatalf("fields mismatch: gen=%d iface=%q table=%d", got.Generation, got.Iface, got.TableID)
	}
	if got.Mark != uint32(0x5600|7) {
		t.Fatalf("mark = %#x, want %#x", got.Mark, uint32(0x5600|7))
	}
}

// TestBumpGenerationOnly 生成代推进不得触碰 spec_enc / iface / mark。
func TestBumpGenerationOnly(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	sealed := sealSpec(t, s, testSpec())
	p := &domain.Profile{
		ID: "prof_aaaaaaaa", Name: "家庭中转", Protocol: domain.ProtoWireGuard,
		Role: domain.RoleServer, State: domain.StateDraft, Iface: "fnv-wg1", TableID: 1,
		CreatedAt: time.Now().UTC().Truncate(time.Second), UpdatedAt: time.Now().UTC().Truncate(time.Second),
	}
	if err := s.CreateProfile(ctx, p, sealed, `{}`); err != nil {
		t.Fatal(err)
	}
	if err := s.BumpGeneration(ctx, p.ID, 9); err != nil {
		t.Fatal(err)
	}
	got, gotSealed, _, err := s.GetProfile(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Generation != 9 {
		t.Fatalf("generation = %d", got.Generation)
	}
	if !bytes.Equal(gotSealed, sealed) {
		t.Fatal("BumpGeneration must not touch spec_enc")
	}
	if got.Iface != "fnv-wg1" || got.TableID != 1 {
		t.Fatal("BumpGeneration must not touch iface/table_id")
	}
}

// peerFixture 构造一个合法的 device 对端。
func peerFixture(profileID, id, name string) *domain.Peer {
	return &domain.Peer{
		ID: id, ProfileID: profileID, Name: name, Kind: domain.PeerDevice,
		PublicKey:    "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=",
		TunnelIP:     netip.MustParseAddr("10.181.0.2"),
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")},
		Enabled:      true,
		CreatedAt:    time.Now().UTC().Truncate(time.Second),
	}
}

func createProfile(t *testing.T, s *Store, id, name string) {
	t.Helper()
	p := &domain.Profile{
		ID: id, Name: name, Protocol: domain.ProtoWireGuard, Role: domain.RoleServer,
		State: domain.StateDraft, CreatedAt: time.Now().UTC().Truncate(time.Second),
		UpdatedAt: time.Now().UTC().Truncate(time.Second),
	}
	if err := s.CreateProfile(context.Background(), p, []byte("sealed"), `{}`); err != nil {
		t.Fatalf("create profile %s: %v", id, err)
	}
}

func TestPeerCRUDAndUniqueName(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createProfile(t, s, "prof_aaaaaaaa", "家庭中转")

	psk := []byte("sealed-psk")
	if err := s.CreatePeer(ctx, peerFixture("prof_aaaaaaaa", "peer_00000001", "iPhone"), psk); err != nil {
		t.Fatalf("create peer: %v", err)
	}

	// 同一 profile 内重名必须失败（唯一性在同一事务内判定）。
	if err := s.CreatePeer(ctx, peerFixture("prof_aaaaaaaa", "peer_00000002", "iPhone"), psk); err == nil {
		t.Fatal("duplicate (profile_id,name) must fail")
	}

	list, err := s.ListPeers(ctx, "prof_aaaaaaaa")
	if err != nil {
		t.Fatalf("list peers: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("list peers = %d, want 1 (failed insert must not land)", len(list))
	}
	if list[0].Kind != domain.PeerDevice || !list[0].Enabled || list[0].TunnelIP.String() != "10.181.0.2" {
		t.Fatalf("peer roundtrip mismatch: %+v", list[0])
	}
	if len(list[0].AllowedCIDRs) != 1 || list[0].AllowedCIDRs[0].String() != "192.168.50.0/24" {
		t.Fatalf("allowed_cidrs mismatch: %v", list[0].AllowedCIDRs)
	}

	got, gotPSK, err := s.GetPeer(ctx, "prof_aaaaaaaa", "peer_00000001")
	if err != nil {
		t.Fatalf("get peer: %v", err)
	}
	if got.Name != "iPhone" || !bytes.Equal(gotPSK, psk) {
		t.Fatal("get peer must return name and sealed psk verbatim")
	}
	if _, _, err := s.GetPeer(ctx, "prof_bbbbbbbb", "peer_00000001"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-profile get must be ErrNotFound, got %v", err)
	}

	// 更新：不传 psk（nil）必须保留原 PSK，并更新名称/IP/配额。
	if err := s.UpdatePeer(ctx, &domain.Peer{
		ID: "peer_00000001", ProfileID: "prof_aaaaaaaa", Name: "iPhone-2",
		Kind: domain.PeerDevice, PublicKey: got.PublicKey,
		TunnelIP:     netip.MustParseAddr("10.181.0.3"),
		AllowedCIDRs: nil,
		QuotaBytes:   12345, Enabled: false,
	}, nil); err != nil {
		t.Fatalf("update peer: %v", err)
	}
	got2, gotPSK2, err := s.GetPeer(ctx, "prof_aaaaaaaa", "peer_00000001")
	if err != nil {
		t.Fatal(err)
	}
	if got2.Name != "iPhone-2" || got2.TunnelIP.String() != "10.181.0.3" || got2.QuotaBytes != 12345 || got2.Enabled {
		t.Fatalf("update mismatch: %+v", got2)
	}
	if !bytes.Equal(gotPSK2, psk) {
		t.Fatal("UpdatePeer with nil psk must keep the sealed psk")
	}

	if err := s.MarkPeerRevoked(ctx, "prof_aaaaaaaa", "peer_00000001"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	got3, _, err := s.GetPeer(ctx, "prof_aaaaaaaa", "peer_00000001")
	if err != nil {
		t.Fatal(err)
	}
	if got3.RevokedAt == nil || got3.Enabled {
		t.Fatalf("revoke mismatch: revoked_at=%v enabled=%v", got3.RevokedAt, got3.Enabled)
	}

	if err := s.DeletePeer(ctx, "prof_aaaaaaaa", "peer_00000001"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.GetPeer(ctx, "prof_aaaaaaaa", "peer_00000001"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

// TestPeerNameReusableAcrossProfiles 同名只禁止"同一 profile 内"，跨 profile 允许。
func TestPeerNameReusableAcrossProfiles(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createProfile(t, s, "prof_aaaaaaaa", "A")
	createProfile(t, s, "prof_bbbbbbbb", "B")
	if err := s.CreatePeer(ctx, peerFixture("prof_aaaaaaaa", "peer_00000001", "iPhone"), nil); err != nil {
		t.Fatal(err)
	}
	if err := s.CreatePeer(ctx, peerFixture("prof_bbbbbbbb", "peer_00000002", "iPhone"), nil); err != nil {
		t.Fatalf("same name in another profile must be allowed: %v", err)
	}
}

// TestDeleteProfileCascadesPeers 删除实例必须级联删除对端（依赖 foreign_keys=ON）。
func TestDeleteProfileCascadesPeers(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createProfile(t, s, "prof_aaaaaaaa", "A")
	if err := s.CreatePeer(ctx, peerFixture("prof_aaaaaaaa", "peer_00000001", "iPhone"), nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteProfile(ctx, "prof_aaaaaaaa"); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListPeers(ctx, "prof_aaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("peers must be cascade-deleted, got %d", len(list))
	}
}

// TestLoadProfileSpec 覆盖三条出口：正常解密+校验、密文被篡改、明文合法但校验不过。
func TestLoadProfileSpec(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	spec := testSpec()
	sealed := sealSpec(t, s, spec)
	p := &domain.Profile{
		ID: "prof_aaaaaaaa", Name: "家庭中转", Protocol: domain.ProtoWireGuard,
		Role: domain.RoleServer, State: domain.StateDraft,
		CreatedAt: time.Now().UTC().Truncate(time.Second), UpdatedAt: time.Now().UTC().Truncate(time.Second),
	}
	if err := s.CreateProfile(ctx, p, sealed, `{}`); err != nil {
		t.Fatal(err)
	}

	got, iss, err := s.LoadProfileSpec(ctx, p.ID)
	if err != nil {
		t.Fatalf("load spec: %v", err)
	}
	if got == nil || len(iss) != 0 {
		t.Fatalf("want spec and no issues, got %T / %d issues", got, len(iss))
	}
	srv, ok := got.(domain.WGServerSpec)
	if !ok {
		t.Fatalf("decoded type = %T", got)
	}
	if srv.ListenPort != spec.ListenPort || srv.Address != spec.Address || srv.MTU != spec.MTU {
		t.Fatalf("spec mismatch: port=%d addr=%v mtu=%d", srv.ListenPort, srv.Address, srv.MTU)
	}

	t.Run("missing profile", func(t *testing.T) {
		if _, _, err := s.LoadProfileSpec(ctx, "prof_missing0"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("want ErrNotFound, got %v", err)
		}
	})

	t.Run("tampered ciphertext", func(t *testing.T) {
		tampered := append([]byte(nil), sealed...)
		tampered[len(tampered)-1] ^= 0xff
		if _, err := s.db.ExecContext(ctx, `UPDATE profiles SET spec_enc=? WHERE id=?`, tampered, p.ID); err != nil {
			t.Fatal(err)
		}
		got, iss, err := s.LoadProfileSpec(ctx, p.ID)
		if err == nil {
			t.Fatal("tampered spec_enc must return an error")
		}
		if got != nil || iss != nil {
			t.Fatalf("tampered spec_enc must not yield a value: %T / %d issues", got, len(iss))
		}
		// 失败信息不得带出明文（这里只断言不含私钥片段）。
		if strings.Contains(err.Error(), spec.PrivateKey) {
			t.Fatal("error must not leak plaintext key material")
		}
	})

	t.Run("valid envelope but invalid spec", func(t *testing.T) {
		bad := domain.WGServerSpec{ListenPort: 0, MTU: 100} // 无地址、无密钥
		badSealed := sealSpec(t, s, bad)
		if _, err := s.db.ExecContext(ctx, `UPDATE profiles SET spec_enc=? WHERE id=?`, badSealed, p.ID); err != nil {
			t.Fatal(err)
		}
		got, iss, err := s.LoadProfileSpec(ctx, p.ID)
		if err != nil {
			t.Fatalf("structurally valid blob must not error: %v", err)
		}
		if got != nil {
			t.Fatalf("must not hand out an invalid spec, got %T", got)
		}
		if !domain.HasErrors(iss) {
			t.Fatalf("want error-level issues, got %d issues", len(iss))
		}
	})
}

// TestLoadProfileSpecWithoutSealer 未配置 Sealer 时必须是明确错误，不得 panic 也不得返回零值。
func TestLoadProfileSpecWithoutSealer(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createProfile(t, s, "prof_aaaaaaaa", "A")
	s.SetSealer(nil)
	got, iss, err := s.LoadProfileSpec(ctx, "prof_aaaaaaaa")
	if !errors.Is(err, ErrNoSealer) {
		t.Fatalf("want ErrNoSealer, got %v", err)
	}
	if got != nil || iss != nil {
		t.Fatalf("want nil/nil, got %T / %d issues", got, len(iss))
	}
}

// TestSettings 设置项存取（P2 会用来放全局开关）。
func TestSettings(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	if _, err := s.GetSetting(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	if err := s.SetSetting(ctx, "k", "v1"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting(ctx, "k", "v2"); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	got, err := s.GetSetting(ctx, "k")
	if err != nil || got != "v2" {
		t.Fatalf("setting = %q, %v", got, err)
	}
}

// TestSessionLifecycle 会话哈希落库、过期即失效、删除后查不到。
func TestSessionLifecycle(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	tok, err := s.CreateSession(ctx, true, "ua", "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	// 库里存的必须是哈希，不是明文 token。
	var stored string
	if err := s.db.QueryRowContext(ctx, `SELECT token_hash FROM sessions`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == tok || !strings.HasPrefix(stored, hashToken(tok)) {
		t.Fatal("session token must be stored hashed")
	}
	sess, err := s.LookupSession(ctx, tok)
	if err != nil || !sess.ReadOnly || sess.CSRF == "" {
		t.Fatalf("lookup: %v %+v", err, sess)
	}

	// 手工把过期时间推到过去 → 必须失效并被清掉。
	if _, err := s.db.ExecContext(ctx, `UPDATE sessions SET expires_at=? WHERE token_hash=?`, time.Now().Add(-time.Hour).Unix(), hashToken(tok)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupSession(ctx, tok); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired session must be ErrNotFound, got %v", err)
	}

	tok2, err := s.CreateSession(ctx, false, "ua", "10.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSession(ctx, tok2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupSession(ctx, tok2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted session must be ErrNotFound, got %v", err)
	}
}

// TestListEventsOrderAndLimit 事件按 id 倒序、since 过滤、limit 上限。
func TestListEventsOrderAndLimit(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	for i := 0; i < 5; i++ {
		if err := s.AppendEvent(ctx, Event{Kind: "profile.created", Message: fmt.Sprintf("ev-%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	evs, err := s.ListEvents(ctx, 0, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 3 {
		t.Fatalf("limit: got %d", len(evs))
	}
	if evs[0].Message != "ev-4" || evs[2].Message != "ev-2" {
		t.Fatalf("order: %q %q", evs[0].Message, evs[2].Message)
	}
	if evs[0].Severity != "info" || evs[0].At.IsZero() {
		t.Fatalf("defaults not applied: %+v", evs[0])
	}
	evs2, err := s.ListEvents(ctx, evs[0].ID, 10)
	if err != nil || len(evs2) != 0 {
		t.Fatalf("since filter: %v %d", err, len(evs2))
	}
}

// TestSecretsNeverLandOnDisk 端到端证明"落盘即密文"：把库文件（含 WAL）按字节扫一遍，
// 私钥（spec JSON 里的 base64）与 PSK 明文都不得出现；同时证明重启后仍能解出来。
func TestSecretsNeverLandOnDisk(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "state.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	sl, err := secrets.NewSealer(testSealerKey)
	if err != nil {
		t.Fatal(err)
	}
	s.SetSealer(sl)

	spec := testSpec()
	sealed := sealSpec(t, s, spec)
	p := &domain.Profile{
		ID: "prof_aaaaaaaa", Name: "家庭中转", Protocol: domain.ProtoWireGuard,
		Role: domain.RoleServer, State: domain.StateDraft,
		CreatedAt: time.Now().UTC().Truncate(time.Second), UpdatedAt: time.Now().UTC().Truncate(time.Second),
	}
	if err := s.CreateProfile(ctx, p, sealed, `{}`); err != nil {
		t.Fatal(err)
	}

	pskPlain := []byte("psk-plaintext-marker-0123456789abcdef")
	sealedPSK, err := sl.Seal(pskPlain)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreatePeer(ctx, peerFixture(p.ID, "peer_00000001", "iPhone"), sealedPSK); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	var disk []byte
	for _, f := range []string{path, path + "-wal"} {
		b, err := os.ReadFile(f)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatalf("read %s: %v", f, err)
		}
		disk = append(disk, b...)
	}
	if len(disk) == 0 {
		t.Fatal("no db bytes read")
	}
	if bytes.Contains(disk, []byte(spec.PrivateKey)) {
		t.Fatal("private key plaintext found in db file")
	}
	if bytes.Contains(disk, pskPlain) {
		t.Fatal("psk plaintext found in db file")
	}

	// 重启：重新打开同一路径，迁移幂等、Sealer 相同即可解出原规格与 PSK。
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s2.Close() })
	if err := s2.Migrate(ctx); err != nil {
		t.Fatalf("re-migrate after restart: %v", err)
	}
	s2.SetSealer(sl)

	got, iss, err := s2.LoadProfileSpec(ctx, p.ID)
	if err != nil {
		t.Fatalf("load spec after restart: %v", err)
	}
	if got == nil || len(iss) != 0 {
		t.Fatalf("want spec/no issues, got %T / %d", got, len(iss))
	}
	if srv, ok := got.(domain.WGServerSpec); !ok || srv.ListenPort != spec.ListenPort || srv.PrivateKey != spec.PrivateKey {
		t.Fatalf("spec not identical after restart: %T", got)
	}
	_, gotPSK, err := s2.GetPeer(ctx, p.ID, "peer_00000001")
	if err != nil {
		t.Fatal(err)
	}
	open, err := sl.Open(gotPSK)
	if err != nil {
		t.Fatalf("open psk: %v", err)
	}
	if !bytes.Equal(open, pskPlain) {
		t.Fatal("psk mismatch after restart")
	}
}
