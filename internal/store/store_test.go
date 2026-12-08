package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/secrets"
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
	sealed, err := s.sealerRef().Seal(blob)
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

// ---------- 修复轮 1：F1 并发写冲突 ----------

// TestBuildDSN 钉死连接参数：延迟事务在 WAL 下会撞 SQLITE_BUSY_SNAPSHOT，
// 因此写事务必须 _txlock=immediate；busy_timeout/WAL/外键同样不能漏。
func TestBuildDSN(t *testing.T) {
	dsn := buildDSN("/tmp/x/state.db")
	for _, want := range []string{
		"_pragma=busy_timeout(5000)",
		"_pragma=journal_mode(WAL)",
		"_pragma=foreign_keys(1)",
		"_txlock=immediate",
	} {
		if !strings.Contains(dsn, want) {
			t.Fatalf("dsn %q missing %q", dsn, want)
		}
	}
	if !strings.HasPrefix(dsn, "/tmp/x/state.db?") {
		t.Fatalf("dsn must keep the plain path prefix, got %q", dsn)
	}
}

// TestOpenAppliesPragmas 证明 DSN 参数真的生效（不是只写了字符串）。
func TestOpenAppliesPragmas(t *testing.T) {
	s := newTestStore(t)
	var journal string
	if err := s.db.QueryRow(`PRAGMA journal_mode`).Scan(&journal); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(journal, "wal") {
		t.Fatalf("journal_mode = %q, want wal", journal)
	}
	var busy int
	if err := s.db.QueryRow(`PRAGMA busy_timeout`).Scan(&busy); err != nil {
		t.Fatal(err)
	}
	if busy != 5000 {
		t.Fatalf("busy_timeout = %d, want 5000", busy)
	}
	var fk int
	if err := s.db.QueryRow(`PRAGMA foreign_keys`).Scan(&fk); err != nil {
		t.Fatal(err)
	}
	if fk != 1 {
		t.Fatalf("foreign_keys = %d, want 1", fk)
	}
}

// fakeCoder 伪造 modernc.org/sqlite 的 *Error（它只有 Code() int，字段不导出）。
// 517 = SQLITE_BUSY_SNAPSHOT：只在真实并发快照下出现，不值得为测一行判别去制造竞态。
type fakeCoder struct{ code int }

func (f fakeCoder) Error() string { return "fake sqlite error" }
func (f fakeCoder) Code() int     { return f.code }

// TestClassifyErrBusy 覆盖 ErrBusy 判别：真实 BUSY(5)、伪造 SNAPSHOT(517)、字符串兜底、无关错误原样返回。
func TestClassifyErrBusy(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "busy.db")

	// owner：建表并占住写锁（_txlock=immediate 让 BEGIN 直接拿写锁）。
	owner, err := sql.Open("sqlite", buildDSN(path))
	if err != nil {
		t.Fatal(err)
	}
	owner.SetMaxOpenConns(1)
	t.Cleanup(func() { owner.Close() })
	if _, err := owner.ExecContext(ctx, `CREATE TABLE t(x INTEGER)`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	tx, err := owner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin immediate: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO t VALUES(1)`); err != nil {
		t.Fatalf("hold write lock: %v", err)
	}

	// loser：busy_timeout(0)，写同一张表 → 立刻 SQLITE_BUSY(5)。
	loser, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(0)&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	loser.SetMaxOpenConns(1)
	t.Cleanup(func() { loser.Close() })
	_, werr := loser.ExecContext(ctx, `INSERT INTO t VALUES(2)`)
	if werr == nil {
		t.Fatal("expected SQLITE_BUSY from the blocked writer")
	}
	var c coder
	if !errors.As(werr, &c) {
		t.Fatalf("driver error must expose Code(): %T", werr)
	}
	if c.Code()&0xff != 5 {
		t.Fatalf("error code = %d, want SQLITE_BUSY(5)", c.Code())
	}
	if !errors.Is(classifyErr(werr), ErrBusy) {
		t.Fatalf("classifyErr(%v) must yield ErrBusy", werr)
	}
	if !errors.Is(classifyErr(werr), ErrBusy) || errors.Is(classifyErr(werr), ErrDuplicate) {
		t.Fatal("busy must not be mistaken for duplicate")
	}

	t.Run("snapshot code 517", func(t *testing.T) {
		if !errors.Is(classifyErr(fakeCoder{code: 517}), ErrBusy) {
			t.Fatal("517 (SQLITE_BUSY_SNAPSHOT) must classify as ErrBusy")
		}
	})
	t.Run("locked code 6", func(t *testing.T) {
		if !errors.Is(classifyErr(fakeCoder{code: 262}), ErrBusy) {
			t.Fatal("262 (SQLITE_LOCKED_SHAREDCACHE) must classify as ErrBusy")
		}
	})
	t.Run("string fallback", func(t *testing.T) {
		if !errors.Is(classifyErr(errors.New("database is locked")), ErrBusy) {
			t.Fatal(`"database is locked" must classify as ErrBusy`)
		}
	})
	t.Run("unrelated error untouched", func(t *testing.T) {
		other := errors.New("disk I/O error")
		got := classifyErr(other)
		if !errors.Is(got, other) || errors.Is(got, ErrBusy) {
			t.Fatalf("unrelated error must pass through, got %v", got)
		}
		if classifyErr(nil) != nil {
			t.Fatal("classifyErr(nil) must be nil")
		}
	})
}

// TestConcurrentAllocateIdxDistinct 两个 goroutine 并发分配：绝不拿到同一个 idx，
// 失败方只能拿到 ErrBusy/ErrDuplicate（可判别），不得是裸驱动错误。
func TestConcurrentAllocateIdxDistinct(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	type alloc struct {
		profileID string
		idx       int
		err       error
	}
	const workers, perWorker = 2, 8
	ch := make(chan alloc, workers*perWorker)

	var wg sync.WaitGroup
	for g := 0; g < workers; g++ {
		for i := 0; i < perWorker; i++ {
			wg.Add(1)
			go func(g, i int) {
				defer wg.Done()
				id := fmt.Sprintf("prof_%d_%02d", g, i)
				idx, err := s.AllocateIdx(ctx, id)
				ch <- alloc{profileID: id, idx: idx, err: err}
			}(g, i)
		}
	}
	wg.Wait()
	close(ch)

	owner := make(map[int]string, workers*perWorker)
	okCount, busyCount := 0, 0
	for a := range ch {
		if a.err != nil {
			if !errors.Is(a.err, ErrBusy) && !errors.Is(a.err, ErrDuplicate) {
				t.Fatalf("allocate %s returned a bare error: %v", a.profileID, a.err)
			}
			busyCount++
			continue
		}
		if prev, dup := owner[a.idx]; dup {
			t.Fatalf("idx %d assigned to both %s and %s", a.idx, prev, a.profileID)
		}
		owner[a.idx] = a.profileID
		okCount++
	}
	if okCount == 0 {
		t.Fatalf("no allocation succeeded (%d busy)", busyCount)
	}
	// 写事务是串行的、单次只要毫秒级，5s busy_timeout 足够，这里要求全成功；
	// 若真的出现 busy 说明并发路径有退化，宁可红也不放松。
	if okCount != workers*perWorker {
		t.Fatalf("%d/%d allocations succeeded, %d hit busy", okCount, workers*perWorker, busyCount)
	}
	if len(owner) != workers*perWorker {
		t.Fatalf("distinct idx count = %d, want %d", len(owner), workers*perWorker)
	}
}

// TestSetSealerConcurrentSmoke SetSealer 与 LoadProfileSpec 并发调用不得 panic / 读到 nil Sealer。
// （本机无 gcc，跑不了 -race；这条是可见性冒烟，并发正确性由 RWMutex 保证。）
func TestSetSealerConcurrentSmoke(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	sealed := sealSpec(t, s, testSpec())
	p := &domain.Profile{
		ID: "prof_aaaaaaaa", Name: "家庭中转", Protocol: domain.ProtoWireGuard, Role: domain.RoleServer,
		State: domain.StateDraft, CreatedAt: time.Now().UTC().Truncate(time.Second),
		UpdatedAt: time.Now().UTC().Truncate(time.Second),
	}
	if err := s.CreateProfile(ctx, p, sealed, `{}`); err != nil {
		t.Fatal(err)
	}
	sl, err := secrets.NewSealer(testSealerKey)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 100)
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				s.SetSealer(sl)
				return
			}
			spec, iss, err := s.LoadProfileSpec(ctx, p.ID)
			if err != nil {
				errs <- err
				return
			}
			if spec == nil || len(iss) != 0 {
				errs <- fmt.Errorf("bad load: %T / %d issues", spec, len(iss))
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent SetSealer/LoadProfileSpec: %v", err)
	}
}

// ---------- 修复轮 1：F2 写操作 404 契约 ----------

// TestWritesOnMissingProfileReturnNotFound 四个写方法在 id 不存在时必须 ErrNotFound，
// 不能被上层当成"保存成功"。
func TestWritesOnMissingProfileReturnNotFound(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	const missing = "prof_missing0"
	sealed := sealSpec(t, s, testSpec())

	tests := []struct {
		name string
		call func() error
	}{
		{"UpdateProfileState", func() error {
			return s.UpdateProfileState(ctx, missing, domain.StateUp, "r", "e")
		}},
		{"UpdateProfileFields", func() error {
			return s.UpdateProfileFields(ctx, missing, sealed, `{}`, 1, "fnv-wg1", 1, 1)
		}},
		{"UpdateProfileFields(empty sealed, idx=0)", func() error {
			return s.UpdateProfileFields(ctx, missing, nil, "", 0, "", 0, 0)
		}},
		{"BumpGeneration", func() error {
			return s.BumpGeneration(ctx, missing, 2)
		}},
		{"DeleteProfile", func() error {
			return s.DeleteProfile(ctx, missing)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			if !errors.Is(err, ErrNotFound) {
				t.Fatalf("want ErrNotFound, got %v", err)
			}
			if !strings.HasPrefix(err.Error(), ErrNotFound.Error()+": profile") {
				t.Fatalf("error must wrap as %q, got %q", ErrNotFound.Error()+": profile <id>", err.Error())
			}
			if strings.Contains(err.Error(), missing) == false {
				t.Fatalf("error must carry the id, got %q", err.Error())
			}
		})
	}
}

// TestDeleteProfileTwice 删除不存在返回 ErrNotFound（**不**是幂等 nil）：
// 是否把 404 视为成功由 API 层决定，store 层如实报告。
func TestDeleteProfileTwice(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createProfile(t, s, "prof_aaaaaaaa", "A")
	if err := s.DeleteProfile(ctx, "prof_aaaaaaaa"); err != nil {
		t.Fatalf("first delete: %v", err)
	}
	if err := s.DeleteProfile(ctx, "prof_aaaaaaaa"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete must be ErrNotFound, got %v", err)
	}
}

// ---------- 修复轮 1：F3 idx=0 不写 mark ----------

func TestUpdateProfileFieldsZeroIdxKeepsMark(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	p := &domain.Profile{
		ID: "prof_aaaaaaaa", Name: "家庭中转", Protocol: domain.ProtoWireGuard, Role: domain.RoleServer,
		State: domain.StateDraft, Mark: 0x5600 | 5, TableID: 5, Iface: "fnv-wg5",
		CreatedAt: time.Now().UTC().Truncate(time.Second), UpdatedAt: time.Now().UTC().Truncate(time.Second),
	}
	if err := s.CreateProfile(ctx, p, sealSpec(t, s, testSpec()), `{}`); err != nil {
		t.Fatal(err)
	}

	// idx<=0：保留原 mark（绝不出 0x5600 这种形似合法规则号的中间值）。
	for _, idx := range []int{0, -1} {
		if err := s.UpdateProfileFields(ctx, p.ID, nil, "", 2, "fnv-wg5", 5, idx); err != nil {
			t.Fatalf("update with idx=%d: %v", idx, err)
		}
		got, _, _, err := s.GetProfile(ctx, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Mark != 0x5600|5 {
			t.Fatalf("idx=%d changed mark to %#x, want %#x", idx, got.Mark, uint32(0x5600|5))
		}
		if got.Generation != 2 {
			t.Fatalf("idx=%d: generation must still update, got %d", idx, got.Generation)
		}
	}

	// idx>0：正常写入 fwmarkBase|idx。
	if err := s.UpdateProfileFields(ctx, p.ID, nil, "", 3, "fnv-wg9", 9, 9); err != nil {
		t.Fatal(err)
	}
	got, _, _, err := s.GetProfile(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Mark != 0x5600|9 || got.TableID != 9 || got.Iface != "fnv-wg9" {
		t.Fatalf("idx=9 update mismatch: mark=%#x table=%d iface=%q", got.Mark, got.TableID, got.Iface)
	}
}

// TestCreateProfileMarkZeroStaysZero 未分配编号时 mark 保持 0（不被 update 顺手写成 0x5600）。
func TestCreateProfileMarkZeroStaysZero(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	p := &domain.Profile{
		ID: "prof_aaaaaaaa", Name: "A", Protocol: domain.ProtoWireGuard, Role: domain.RoleServer,
		State: domain.StateDraft, CreatedAt: time.Now().UTC().Truncate(time.Second),
		UpdatedAt: time.Now().UTC().Truncate(time.Second),
	}
	if err := s.CreateProfile(ctx, p, sealSpec(t, s, testSpec()), `{}`); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateProfileFields(ctx, p.ID, nil, "", 1, "", 0, 0); err != nil {
		t.Fatal(err)
	}
	got, _, _, err := s.GetProfile(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Mark != 0 {
		t.Fatalf("mark = %#x, want 0 (idx never allocated)", got.Mark)
	}
}

// TestOpenTxLockIsImmediate 行为级证据：Open 出来的库，其事务在 **BEGIN 处** 就要拿到写锁。
// 延迟事务（deferred）要等到第一条写语句才升级锁，那时下面的外部写者会成功 —— 因此
// 这条测试同时守住了"Open 确实用了 buildDSN"，而不只是 buildDSN 自己返回得对。
func TestOpenTxLockIsImmediate(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback() }()

	outsider, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(0)&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	outsider.SetMaxOpenConns(1)
	t.Cleanup(func() { outsider.Close() })

	_, werr := outsider.ExecContext(ctx, `INSERT INTO settings(k,v) VALUES('probe','1')`)
	if werr == nil {
		t.Fatal("outsider write succeeded: 事务在 BEGIN 处没有持有写锁（_txlock 未生效）")
	}
	if !errors.Is(classifyErr(werr), ErrBusy) {
		t.Fatalf("outsider write error must classify as ErrBusy, got %v", werr)
	}
}

// ---------------------------------------------------------------------------
// 合入前修复 F3：两处字段写入语义。
// ---------------------------------------------------------------------------

// F3①：接口名是"分配结果"，只允许被**非空**值覆盖。
//
// 事故场景：PATCH /profiles/{id} 只改规格，调用 UpdateProfileFields 时 iface 传空串；
// 若无条件写，一次改 MTU 就会把接口名抹成空串，配置路径与观测目标随之全部失去指向。
func TestUpdateProfileFieldsKeepsIfaceWhenEmpty(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	sealed := sealSpec(t, s, testSpec())
	p := &domain.Profile{
		ID: "prof_aaaaaaaa", Name: "家庭中转", Protocol: domain.ProtoWireGuard,
		Role: domain.RoleServer, State: domain.StateDraft, Iface: "fnv-wg3", TableID: 3,
		CreatedAt: time.Now().UTC().Truncate(time.Second), UpdatedAt: time.Now().UTC().Truncate(time.Second),
	}
	if err := s.CreateProfile(ctx, p, sealed, `{"iface":"fnv-wg3"}`); err != nil {
		t.Fatal(err)
	}

	// 空 iface = "这次不改接口名"（与 spec_enc / mark 的保护性语义同一条规矩）。
	if err := s.UpdateProfileFields(ctx, p.ID, nil, "", p.Generation, "", p.TableID, 0); err != nil {
		t.Fatal(err)
	}
	got, _, _, err := s.GetProfile(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Iface != "fnv-wg3" {
		t.Fatalf("空的 iface 不得覆盖已有接口名: got %q, want fnv-wg3", got.Iface)
	}

	// 非空 iface 必须真正生效（否则重新分配编号后就永远改不动接口名了）。
	if err := s.UpdateProfileFields(ctx, p.ID, nil, "", p.Generation, "fnv-wg9", 9, 9); err != nil {
		t.Fatal(err)
	}
	got, _, _, err = s.GetProfile(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Iface != "fnv-wg9" || got.TableID != 9 {
		t.Fatalf("非空 iface 必须写入: iface=%q table=%d", got.Iface, got.TableID)
	}
}

// F3②：profiles.enabled 必须随 enable/disable 变化（它对外可见，不能恒为 false）。
func TestSetProfileEnabled(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createProfile(t, s, "prof_aaaaaaaa", "家庭中转")

	enabledOf := func() bool {
		t.Helper()
		p, _, _, err := s.GetProfile(ctx, "prof_aaaaaaaa")
		if err != nil {
			t.Fatal(err)
		}
		return p.Enabled
	}
	if enabledOf() {
		t.Fatal("新建实例默认 enabled=false（draft），否则本测试失去意义")
	}
	if err := s.SetProfileEnabled(ctx, "prof_aaaaaaaa", true); err != nil {
		t.Fatal(err)
	}
	if !enabledOf() {
		t.Fatal("SetProfileEnabled(true) 之后必须是 enabled=true")
	}
	if err := s.SetProfileEnabled(ctx, "prof_aaaaaaaa", false); err != nil {
		t.Fatal(err)
	}
	if enabledOf() {
		t.Fatal("SetProfileEnabled(false) 之后必须是 enabled=false")
	}

	// 不存在的实例必须 ErrNotFound（不静默成功）。
	if err := s.SetProfileEnabled(ctx, "prof_zzzzzzzz", true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

// TestCompactIdxReclaimsOnlyUnreferenced 锁定显式编号整理的两条硬边界：
//  1. 只回收「已释放（released=1）且无任何 profile 引用（table_id）」的编号 ——
//     整理后必须保证被回收的 idx 不与任何现存 profile 冲突；
//  2. dryRun 只报告不删行；重复整理幂等（第二次回收为空）。
//
// 「永不回收」的既有语义不受影响：CompactIdx 是用户显式动作，绝不随 apply/allocate 自动跑。
func TestCompactIdxReclaimsOnlyUnreferenced(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	now := time.Now().UTC().Truncate(time.Second)
	// 四个实例各占一个编号，分别覆盖「释放/未释放 × profile 行已删/仍在」四种组合。
	ids := []string{"prof_aaaaaaaa", "prof_bbbbbbbb", "prof_cccccccc", "prof_dddddddd"}
	idxOf := map[string]int{}
	for _, id := range ids {
		idx, err := s.AllocateIdx(ctx, id)
		if err != nil {
			t.Fatalf("allocate %s: %v", id, err)
		}
		idxOf[id] = idx
		p := &domain.Profile{
			ID: id, Name: id, Protocol: domain.ProtoWireGuard,
			Role: domain.RoleServer, State: domain.StateDraft,
			TableID: idx, Mark: domain.MarkFor(idx),
			CreatedAt: now, UpdatedAt: now,
		}
		if err := s.CreateProfile(ctx, p, sealSpec(t, s, testSpec()), "{}"); err != nil {
			t.Fatalf("create %s: %v", id, err)
		}
	}

	// A：已释放且 profile 行已删 → 唯一可回收者。
	if err := s.ReleaseIdx(ctx, ids[0]); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteProfile(ctx, ids[0]); err != nil {
		t.Fatal(err)
	}
	// B：已释放但 profile 行仍在 → 不得回收（否则在跑实例的编号会被别人拿走）。
	if err := s.ReleaseIdx(ctx, ids[1]); err != nil {
		t.Fatal(err)
	}
	// C：持有中（released=0）且 profile 行仍在 → 不得回收。
	// D：**未释放**（released=0）但 profile 行已删 → 不得回收：
	//    「编号永不回收」的既有语义要求必须显式 ReleaseIdx，删实例不等于回收编号。
	//    这条必须真删 profile 行才成立 —— 否则 D 与 C 同构，把 released=1 判据去掉
	//    测试也不会红（恒真用例，2026-12-07 评审 F1）。
	if err := s.DeleteProfile(ctx, ids[3]); err != nil {
		t.Fatal(err)
	}
	if held, err := s.idxAllocRow(ctx, idxOf[ids[3]]); err != nil || held.released != 0 {
		t.Fatalf("D 必须仍是 released=0 且行存在: %+v err=%v", held, err)
	}

	dry, err := s.CompactIdx(ctx, true)
	if err != nil {
		t.Fatalf("compact dryRun: %v", err)
	}
	if len(dry.Reclaimed) != 1 || dry.Reclaimed[0] != idxOf[ids[0]] {
		t.Fatalf("dryRun reclaimed = %v, want [%d]", dry.Reclaimed, idxOf[ids[0]])
	}
	// dryRun 不得删行：此时 1..4 都还占着，新分配必然拿到 5。
	if got, err := s.AllocateIdx(ctx, "prof_eeeeeeee"); err != nil || got != idxOf[ids[3]]+1 {
		t.Fatalf("dryRun must not delete rows: got idx=%d err=%v", got, err)
	}

	real, err := s.CompactIdx(ctx, false)
	if err != nil {
		t.Fatalf("compact: %v", err)
	}
	if len(real.Reclaimed) != 1 || real.Reclaimed[0] != idxOf[ids[0]] {
		t.Fatalf("reclaimed = %v, want [%d]", real.Reclaimed, idxOf[ids[0]])
	}
	// 回收后该编号可被新实例复用（显式整理的意义所在）。
	if got, err := s.AllocateIdx(ctx, "prof_ffffffff"); err != nil || got != idxOf[ids[0]] {
		t.Fatalf("after compact want idx=%d, got %d err=%v", idxOf[ids[0]], got, err)
	}
	// 幂等：再整理一次什么也回收不到。
	again, err := s.CompactIdx(ctx, false)
	if err != nil {
		t.Fatalf("compact again: %v", err)
	}
	if len(again.Reclaimed) != 0 {
		t.Fatalf("second compact reclaimed %v, want empty", again.Reclaimed)
	}
}

// allocRow 是一行 idx_alloc 的观测结果（测试用）。
type allocRow struct {
	exists   bool
	released int
}

// idxAllocRow 直接读 idx_alloc，用来断言"这一行到底还在不在"。
func (s *Store) idxAllocRow(ctx context.Context, idx int) (allocRow, error) {
	var released int
	err := s.db.QueryRowContext(ctx, `SELECT released FROM idx_alloc WHERE idx=?`, idx).Scan(&released)
	if err == sql.ErrNoRows {
		return allocRow{}, nil
	}
	if err != nil {
		return allocRow{}, err
	}
	return allocRow{exists: true, released: released}, nil
}

// TestReclaimIdxGuardRejectsReferencedIdx 直击 DELETE 自身的守卫（评审 F2）。
//
// 为什么必须测这一层：CompactIdx 的 SELECT 只是快照，「已释放」不足以证明可以删 ——
// 若将来出现绕过 AllocateIdx 直写 profiles.table_id 的路径，仅凭 released=1 就会把
// **在跑实例**的编号回收再分配（两条隧道抢同一个 mark/table）。因此 DELETE 自己也要
// 要求"没有任何 profile 的 table_id 指向这一行"。
func TestReclaimIdxGuardRejectsReferencedIdx(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)

	newProfile := func(id string, idx int) *domain.Profile {
		return &domain.Profile{
			ID: id, Name: id, Protocol: domain.ProtoWireGuard,
			Role: domain.RoleServer, State: domain.StateDraft,
			TableID: idx, Mark: domain.MarkFor(idx),
			CreatedAt: now, UpdatedAt: now,
		}
	}

	// 情形 1：released=1 但 profiles.table_id 仍指向它 → DELETE 必须 0 行。
	// 现实路径：disable 时先 ReleaseIdx、profile 行保留待重新启用。
	idxA, err := s.AllocateIdx(ctx, "prof_aaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateProfile(ctx, newProfile("prof_aaaaaaaa", idxA), sealSpec(t, s, testSpec()), "{}"); err != nil {
		t.Fatal(err)
	}
	if err := s.ReleaseIdx(ctx, "prof_aaaaaaaa"); err != nil {
		t.Fatal(err)
	}
	n, err := s.reclaimIdx(ctx, idxA)
	if err != nil {
		t.Fatalf("reclaimIdx: %v", err)
	}
	if n != 0 {
		t.Fatalf("被 profile 引用的编号删掉了 %d 行，必须 0 行", n)
	}
	if row, err := s.idxAllocRow(ctx, idxA); err != nil || !row.exists {
		t.Fatalf("被 profile 引用的编号行不得删除: %+v err=%v", row, err)
	}

	// 情形 2：profile 行删掉之后，同一行才可以被删（恰好 1 行）。
	if err := s.DeleteProfile(ctx, "prof_aaaaaaaa"); err != nil {
		t.Fatal(err)
	}
	n, err = s.reclaimIdx(ctx, idxA)
	if err != nil {
		t.Fatalf("reclaimIdx: %v", err)
	}
	if n != 1 {
		t.Fatalf("无引用且已释放的行必须删除 1 行，got %d", n)
	}
	if row, err := s.idxAllocRow(ctx, idxA); err != nil || row.exists {
		t.Fatalf("行应已删除: %+v err=%v", row, err)
	}

	// 情形 3：released=0 且 profile 已删 → DELETE 仍必须 0 行（编号永不回收）。
	idxB, err := s.AllocateIdx(ctx, "prof_bbbbbbbb")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateProfile(ctx, newProfile("prof_bbbbbbbb", idxB), sealSpec(t, s, testSpec()), "{}"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteProfile(ctx, "prof_bbbbbbbb"); err != nil {
		t.Fatal(err)
	}
	n, err = s.reclaimIdx(ctx, idxB)
	if err != nil {
		t.Fatalf("reclaimIdx: %v", err)
	}
	if n != 0 {
		t.Fatalf("未释放的编号删掉了 %d 行，必须 0 行（永不回收）", n)
	}
	if row, err := s.idxAllocRow(ctx, idxB); err != nil || !row.exists || row.released != 0 {
		t.Fatalf("未释放的编号行必须原样保留: %+v err=%v", row, err)
	}
}

// TestStoreIdentitySpaceComesFromDomain 断言 store 不再自带 mark/上限常量：
// 上限是 spec 的 254（= domain.MaxIdx），落库的 mark 逐位等于 domain.MarkFor(idx)。
func TestStoreIdentitySpaceComesFromDomain(t *testing.T) {
	if MaxIdx != 254 {
		t.Fatalf("store.MaxIdx=%d, spec §8.1 要求 254", MaxIdx)
	}
	if MaxIdx != domain.MaxIdx {
		t.Fatalf("store.MaxIdx=%d 必须引用 domain.MaxIdx=%d", MaxIdx, domain.MaxIdx)
	}
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	p := &domain.Profile{
		ID: "prof_aaaaaaaa", Name: "A", Protocol: domain.ProtoWireGuard,
		Role: domain.RoleServer, State: domain.StateDraft,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := s.CreateProfile(ctx, p, sealSpec(t, s, testSpec()), "{}"); err != nil {
		t.Fatal(err)
	}
	for _, idx := range []int{1, 15, 254} {
		if err := s.UpdateProfileFields(ctx, p.ID, nil, "", 1, "fnv-wg-test", idx, idx); err != nil {
			t.Fatalf("update idx=%d: %v", idx, err)
		}
		got, _, _, err := s.GetProfile(ctx, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Mark != domain.MarkFor(idx) {
			t.Fatalf("idx=%d: mark=%#x, want domain.MarkFor=%#x", idx, got.Mark, domain.MarkFor(idx))
		}
	}
}
