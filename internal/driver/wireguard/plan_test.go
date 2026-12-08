package wireguard

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

func testProfileServer() domain.Profile {
	return domain.Profile{
		ID: "prof_aaaaaaaa", Name: "home", Protocol: domain.ProtoWireGuard, Role: domain.RoleServer,
		TableID: 1,
		Spec: domain.WGServerSpec{
			ListenPort: 51820,
			Address:    netip.MustParsePrefix("10.181.0.1/24"),
			MTU:        1420,
			PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		},
	}
}

func TestPlanServerArtifacts(t *testing.T) {
	d := New()
	p := testProfileServer()
	peers := []domain.Peer{{
		Name: "手机", PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		TunnelIP: netip.MustParseAddr("10.181.0.2"), Enabled: true,
	}}
	arts, err := d.Plan(p, peers)
	if err != nil {
		t.Fatal(err)
	}
	if len(arts.Files) < 2 {
		t.Fatalf("want >=2 files (conf + stripped), got %d", len(arts.Files))
	}
	var conf *string
	for _, f := range arts.Files {
		if strings.HasSuffix(f.Path, ".conf") && !strings.HasSuffix(f.Path, ".wg.conf") {
			s := string(f.Data)
			conf = &s
		}
	}
	if conf == nil {
		t.Fatal("missing rendered conf")
	}
	if !strings.Contains(*conf, "Table = off") {
		t.Fatal("conf must force Table = off")
	}
	if len(arts.Commands) == 0 {
		t.Fatal("must plan up command")
	}
	first := arts.Commands[0]
	if first.Argv[0] != "/usr/bin/wg-quick" || first.Argv[1] != "up" {
		t.Fatalf("unexpected command: %v", first.Argv)
	}
	if !strings.HasPrefix(first.Argv[2], "/etc/fnosvpn/profiles/prof_aaaaaaaa/") {
		t.Fatalf("conf path must be under profile dir: %v", first.Argv)
	}
}

func TestPlanClientArtifacts(t *testing.T) {
	d := New()
	p := domain.Profile{
		ID: "prof_bbbbbbbb", Name: "office", Protocol: domain.ProtoWireGuard, Role: domain.RoleClient,
		TableID: 2,
		Spec: domain.WGClientSpec{
			Address:       netip.MustParsePrefix("10.181.0.2/24"),
			MTU:           1420,
			PrivateKey:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			PeerPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
			Endpoint:      "vpn.example.com:51820",
			Keepalive:     25,
			Mode:          domain.WGFull,
		},
	}
	arts, err := d.Plan(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(arts.Files) == 0 {
		t.Fatal("no files")
	}
	if len(arts.Commands) == 0 || arts.Commands[0].Argv[1] != "up" {
		t.Fatal("client must plan up")
	}
}

func TestPlanRejectsInvalidSpec(t *testing.T) {
	d := New()
	p := domain.Profile{ID: "prof_cccccccc", Protocol: domain.ProtoWireGuard, Role: domain.RoleServer,
		TableID: 3, Spec: domain.WGServerSpec{}}
	if _, err := d.Plan(p, nil); err == nil {
		t.Fatal("invalid spec must not plan")
	}
}

// TestPlanRejectsUnallocatedTableID：TableID 未分配时不得渲染。
//
// 接口名与配置文件路径都由 TableID 派生（fnv-wg<idx>），0 会生成 "fnv-wg0"——
// 一个所有人共用的接口名。宁可报错，也不能让两个实例映射到同一个接口。
func TestPlanRejectsUnallocatedTableID(t *testing.T) {
	d := New()
	p := testProfileServer()
	p.TableID = 0
	arts, err := d.Plan(p, nil)
	if err == nil {
		t.Fatal("table_id=0 must not plan")
	}
	if !strings.Contains(err.Error(), "table_id") {
		t.Fatalf("error must name the cause, got %q", err.Error())
	}
	if len(arts.Files) != 0 || len(arts.Commands) != 0 {
		t.Fatal("rejected plan must not carry artifacts")
	}
}

func TestPlanServerWithPeerProducesSync(t *testing.T) {
	d := New()
	p := testProfileServer()
	p.Generation = 3 // 已有代际 → 需要热同步
	arts, err := d.Plan(p, []domain.Peer{{
		Name: "新手机", PublicKey: "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=",
		TunnelIP: netip.MustParseAddr("10.181.0.9"), Enabled: true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	var hasSync bool
	for _, c := range arts.Commands {
		if c.Argv[0] == "/usr/bin/wg" && len(c.Argv) > 1 && c.Argv[1] == "syncconf" {
			hasSync = true
		}
	}
	if !hasSync {
		t.Fatalf("expected wg syncconf for hot peer add, got %+v", arts.Commands)
	}
}

// TestPlanFirstApplyUsesWgQuickUp 锁定两条分支的另一半：
// Generation 0（首次）必须用 wg-quick up 建接口，而不是 syncconf。
func TestPlanFirstApplyUsesWgQuickUp(t *testing.T) {
	d := New()
	p := testProfileServer()
	if p.Generation != 0 {
		t.Fatal("fixture must start at generation 0")
	}
	arts, err := d.Plan(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(arts.Commands) != 1 {
		t.Fatalf("want exactly 1 command, got %d: %+v", len(arts.Commands), arts.Commands)
	}
	if got := strings.Join(arts.Commands[0].Argv, " "); !strings.HasPrefix(got, "/usr/bin/wg-quick up ") {
		t.Fatalf("first apply must be wg-quick up, got %q", got)
	}
	for _, c := range arts.Commands {
		if strings.Contains(strings.Join(c.Argv, " "), "syncconf") {
			t.Fatalf("first apply must not syncconf: %v", c.Argv)
		}
	}
}

// TestPlanIsPureAndDeterministic：同一输入两次 Plan 必须逐字节一致
// （control 层用产物哈希做幂等与回滚，任何随机性都会导致永远"计划过期"）。
func TestPlanIsPureAndDeterministic(t *testing.T) {
	d := New()
	p := testProfileServer()
	peers := []domain.Peer{{
		Name: "手机", PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		TunnelIP: netip.MustParseAddr("10.181.0.2"), Enabled: true,
	}}
	a1, err := d.Plan(p, peers)
	if err != nil {
		t.Fatal(err)
	}
	a2, err := d.Plan(p, peers)
	if err != nil {
		t.Fatal(err)
	}
	if len(a1.Files) != len(a2.Files) || len(a1.Commands) != len(a2.Commands) {
		t.Fatal("plan shape must be stable")
	}
	for i := range a1.Files {
		if a1.Files[i].Path != a2.Files[i].Path || string(a1.Files[i].Data) != string(a2.Files[i].Data) {
			t.Fatalf("file %d differs between two plans", i)
		}
	}
	for i := range a1.Commands {
		if strings.Join(a1.Commands[i].Argv, "\x00") != strings.Join(a2.Commands[i].Argv, "\x00") {
			t.Fatalf("command %d differs between two plans", i)
		}
	}
}

// TestPlanKeepsSecretsOutOfCommands：私钥只能出现在文件内容里（0600），
// 绝不能出现在命令 argv/Env 或 Warnings 里——那些会被审计日志记录。
func TestPlanKeepsSecretsOutOfCommands(t *testing.T) {
	d := New()
	p := testProfileServer()
	arts, err := d.Plan(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(arts.Files) == 0 {
		t.Fatal("expected files")
	}
	for _, f := range arts.Files {
		if f.Mode != 0o600 {
			t.Fatalf("%s must be 0600, got %v", f.Path, f.Mode)
		}
	}
	if strings.Contains(arts.Files[0].Path, "/etc/wireguard/") {
		t.Fatal("configs must not be written under /etc/wireguard")
	}
	// 私钥必须真的在文件里（否则配置不可用）：用 fixture 值断言，不用真实密钥。
	var found bool
	for _, f := range arts.Files {
		if strings.Contains(string(f.Data), "PrivateKey = ") {
			found = true
		}
	}
	if !found {
		t.Fatal("private key must be rendered into the config file")
	}
	for _, c := range arts.Commands {
		for _, a := range c.Argv {
			if strings.Contains(a, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=") {
				t.Fatalf("secret leaked into command argv: %v", c.Argv)
			}
		}
		if strings.Contains(strings.Join(c.Env, " "), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=") {
			t.Fatalf("secret leaked into command env: %v", c.Env)
		}
	}
}

// TestStripToWGNative 独立测试：wg syncconf 只认 wg 原生键，
// 喂给它 wg-quick 专属键（Address/DNS/MTU/Table）会直接报 unknown key。
func TestStripToWGNative(t *testing.T) {
	in := `[Interface]
Address = 10.181.0.1/24
ListenPort = 51820
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
MTU = 1420
DNS = 10.181.0.1
Table = off
PostUp = rm -rf /
FwMark = 0x1234

[Peer]
# name: 手机
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 10.181.0.2/32
`
	out, err := StripToWGNative(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, drop := range []string{"Address", "DNS", "MTU", "Table", "PostUp", "rm -rf"} {
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), drop+" =") {
				t.Fatalf("wg-native conf must not keep wg-quick key %q:\n%s", drop, out)
			}
		}
	}
	for _, keep := range []string{"PrivateKey = ", "ListenPort = 51820", "FwMark = 0x1234", "[Peer]", "PublicKey = ", "AllowedIPs = 10.181.0.2/32"} {
		if !strings.Contains(out, keep) {
			t.Fatalf("wg-native conf lost %q:\n%s", keep, out)
		}
	}
	if strings.Count(out, "[Interface]") != 1 {
		t.Fatalf("exactly one [Interface]:\n%s", out)
	}
}

// TestStripIsIdempotent：syncconf 文件已经是原生格式时再剥一次必须不变。
func TestStripIsIdempotent(t *testing.T) {
	once, err := StripToWGNative("[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nListenPort = 51820\n\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nAllowedIPs = 10.181.0.2/32\n")
	if err != nil {
		t.Fatal(err)
	}
	twice, err := StripToWGNative(once)
	if err != nil {
		t.Fatal(err)
	}
	if once != twice {
		t.Fatalf("strip must be idempotent:\n--- once ---\n%s\n--- twice ---\n%s", once, twice)
	}
}

// TestAdvancedKeysCoveredByStrip：往 wg-quick 专属键表里加新键时，
// 只要它不属于原生面，就必须被剥掉。
func TestAdvancedKeysCoveredByStrip(t *testing.T) {
	in := "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nListenPort = 51820\nAddress = 10.0.0.1/24\nTable = 1234\n"
	out, err := StripToWGNative(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "Table") || strings.Contains(out, "Address") {
		t.Fatalf("strip must drop wg-quick-only keys:\n%s", out)
	}
}

// TestPlanStrippedFileIsSyncconfSource：syncconf 命令里的路径必须指向
// 剥过键的文件（.wg.conf），而不是 wg-quick 的 .conf。
func TestPlanStrippedFileIsSyncconfSource(t *testing.T) {
	d := New()
	p := testProfileServer()
	p.Generation = 2
	arts, err := d.Plan(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(arts.Commands) != 1 {
		t.Fatalf("want 1 command, got %+v", arts.Commands)
	}
	argv := arts.Commands[0].Argv
	if argv[0] != "/usr/bin/wg" || argv[1] != "syncconf" || len(argv) != 4 {
		t.Fatalf("want wg syncconf <iface> <path>, got %v", argv)
	}
	if argv[2] != IfaceName(p.TableID) {
		t.Fatalf("syncconf iface = %q, want %q", argv[2], IfaceName(p.TableID))
	}
	if want := ArtifactStrippedPath(p.ID, p.TableID); argv[3] != want {
		t.Fatalf("syncconf path = %q, want %q", argv[3], want)
	}
	var stripped []byte
	for _, f := range arts.Files {
		if f.Path == argv[3] {
			stripped = f.Data
		}
	}
	if stripped == nil {
		t.Fatal("syncconf target file must be part of the artifacts")
	}
	if strings.Contains(string(stripped), "Table = off") {
		t.Fatal("syncconf file must not contain wg-quick keys")
	}
}

// TestDownCommands：Stop 用 wg-quick down <conf>，路径同样是绝对路径 + profile 目录。
func TestDownCommands(t *testing.T) {
	cmds := DownCommands("prof_aaaaaaaa", 1)
	if len(cmds) != 1 {
		t.Fatalf("want 1 down command, got %d", len(cmds))
	}
	want := []string{"/usr/bin/wg-quick", "down", "/etc/fnosvpn/profiles/prof_aaaaaaaa/fnv-wg1.conf"}
	if strings.Join(cmds[0].Argv, " ") != strings.Join(want, " ") {
		t.Fatalf("down argv = %v, want %v", cmds[0].Argv, want)
	}
	if cmds[0].Timeout <= 0 {
		t.Fatal("down command needs a timeout")
	}
}

// TestPlanRejectsNilOrMismatchedSpec：spec 为 nil 或与角色不符时必须报错，
// 而不是渲染出一份"不知道是什么"的配置。
func TestPlanRejectsNilOrMismatchedSpec(t *testing.T) {
	d := New()
	base := testProfileServer()

	noSpec := base
	noSpec.Spec = nil
	if _, err := d.Plan(noSpec, nil); err == nil {
		t.Fatal("nil spec must not plan")
	}

	clientSpecOnServerRole := base
	clientSpecOnServerRole.Spec = domain.WGClientSpec{
		Address:       netip.MustParsePrefix("10.181.0.2/24"),
		MTU:           1420,
		PrivateKey:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		PeerPublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		Endpoint:      "vpn.example.com:51820",
		Mode:          domain.WGFull,
	}
	if _, err := d.Plan(clientSpecOnServerRole, nil); err == nil {
		t.Fatal("role/spec mismatch must not plan")
	}
}

// goldenStripInput 是 wg_stripped.conf 的**输入**（逐行可复现）。
// 它刻意覆盖每个必须被剥掉的面：wg-quick 专属键（Address/DNS/MTU/Table/PostUp）、
// 原生面要保留的键（PrivateKey/ListenPort/FwMark）、注释行、两个 [Peer] 段。
const goldenStripInput = `[Interface]
Address = 10.181.0.1/24
ListenPort = 51820
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
MTU = 1420
DNS = 10.181.0.1
Table = off
PostUp = rm -rf /
FwMark = 0x1234

# 注释行：wg 原生面会忽略，剥键时一并丢弃
[Peer]
# name: 手机
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
PresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
AllowedIPs = 10.181.0.2/32
PersistentKeepalive = 25

[Peer]
# name: 笔记本
PublicKey = DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=
AllowedIPs = 10.181.0.3/32
`

// TestStripGolden 逐字节比对剥键结果。黄金文件内容 = StripToWGNative(goldenStripInput)。
func TestStripGolden(t *testing.T) {
	got, err := StripToWGNative(goldenStripInput)
	if err != nil {
		t.Fatal(err)
	}
	if want := readGolden(t, "wg_stripped.conf"); got != want {
		t.Fatalf("golden mismatch (byte-exact):\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

// TestValidateProfileID：ID 是路径分量，必须挡住穿越、绝对路径、空格与长度越界。
func TestValidateProfileID(t *testing.T) {
	bad := []string{
		"",
		"../etc",
		"../../etc",
		"/etc/passwd",
		"prof aaaa",
		"aaaaaaa",               // 7 字符
		strings.Repeat("a", 33), // 33 字符
		"Prof_AAAAAAA",          // 大写
		"prof.aaaa",             // 含点
		"prof/aaaa",             // 含斜杠
		"prof_aaaa\n",           // 控制字符
	}
	for _, id := range bad {
		if err := ValidateProfileID(id); err == nil {
			t.Fatalf("id %q must be rejected", id)
		}
	}
	good := []string{"prof_aaaaaaaa", strings.Repeat("a", 8), strings.Repeat("a", 32), "a-b_c-123"}
	for _, id := range good {
		if err := ValidateProfileID(id); err != nil {
			t.Fatalf("id %q must be accepted: %v", id, err)
		}
	}
}

// TestValidateIfaceIdx：1..254 合法；0（未分配）与 255（越界）必须拒绝。
func TestValidateIfaceIdx(t *testing.T) {
	for _, idx := range []int{-1, 0, 255, 1000} {
		if err := ValidateIfaceIdx(idx); err == nil {
			t.Fatalf("idx %d must be rejected", idx)
		}
	}
	for _, idx := range []int{1, 2, 254} {
		if err := ValidateIfaceIdx(idx); err != nil {
			t.Fatalf("idx %d must be accepted: %v", idx, err)
		}
	}
	if len(IfaceName(254)) > 15 {
		t.Fatal("iface name must fit IFNAMSIZ for every valid idx")
	}
}

// TestPlanRejectsPathTraversalProfileID：`../etc` 这类 ID 不得拼出配置路径。
func TestPlanRejectsPathTraversalProfileID(t *testing.T) {
	d := New()
	for _, id := range []string{"../etc", "../../etc", "/etc/passwd", "prof aaaa"} {
		p := testProfileServer()
		p.ID = id
		arts, err := d.Plan(p, nil)
		if err == nil {
			t.Fatalf("id %q must not plan", id)
		}
		if len(arts.Files) != 0 || len(arts.Commands) != 0 {
			t.Fatalf("id %q must produce no artifacts", id)
		}
		if strings.Contains(err.Error(), "profiles/") {
			t.Fatalf("rejection must not echo a constructed path: %q", err.Error())
		}
	}
}

// TestPlanRejectsIfaceIdxOutOfRange：254 是上界，255 必须拒绝。
func TestPlanRejectsIfaceIdxOutOfRange(t *testing.T) {
	d := New()
	p := testProfileServer()
	p.TableID = 255
	arts, err := d.Plan(p, nil)
	if err == nil {
		t.Fatal("table_id 255 must not plan")
	}
	if len(arts.Files) != 0 {
		t.Fatal("rejected plan must not carry files")
	}

	ok := testProfileServer()
	ok.TableID = 254
	if _, err := d.Plan(ok, nil); err != nil {
		t.Fatalf("table_id 254 must plan: %v", err)
	}
}

// TestDownCommandsRejectsInvalidID：非法 ID/idx 不产生命令（fail-safe no-op），
// 否则 `wg-quick down ../../x.conf` 会撞到 profile 目录之外的路径。
func TestDownCommandsRejectsInvalidID(t *testing.T) {
	if got := DownCommands("../etc", 1); len(got) != 0 {
		t.Fatalf("invalid id must yield no down command, got %v", got)
	}
	if got := DownCommands("prof_aaaaaaaa", 0); len(got) != 0 {
		t.Fatalf("idx 0 must yield no down command, got %v", got)
	}
	if got := DownCommands("prof_aaaaaaaa", 255); len(got) != 0 {
		t.Fatalf("idx 255 must yield no down command, got %v", got)
	}
	if got := DownCommands("prof_aaaaaaaa", 1); len(got) != 1 {
		t.Fatalf("valid id must yield one down command, got %v", got)
	}
}
