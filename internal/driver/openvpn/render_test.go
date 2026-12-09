package openvpn

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

func serverSpec() domain.OpenVPNServerSpec {
	return domain.OpenVPNServerSpec{
		ListenPort:    1194,
		Proto:         "udp",
		Network:       domain.OpenVPNDefaultNetwork(),
		ServerAddr:    domain.OpenVPNDefaultServerAddr(),
		MTU:           1500,
		DNS:           []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		PushRoutes:    []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		CAKeyPEM:      "-----BEGIN EC PRIVATE KEY-----\nCAKEY\n-----END EC PRIVATE KEY-----\n",
		CACertPEM:     "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n",
		ServerCertPEM: "-----BEGIN CERTIFICATE-----\nSRV\n-----END CERTIFICATE-----\n",
		ServerKeyPEM:  "-----BEGIN EC PRIVATE KEY-----\nKEY\n-----END EC PRIVATE KEY-----\n",
		TLSCryptKey:   strings.Repeat("ab", 256),
	}
}

func profileWith(spec domain.Spec) domain.Profile {
	return domain.Profile{ID: "ovpn-test01", Name: "t", Protocol: domain.ProtoOpenVPN,
		Role: domain.RoleServer, TableID: 3, Spec: spec}
}

// Plan 必须是纯函数：同输入两次渲染必须字节一致（否则计划哈希与幂等判断全失效）。
func TestPlanIsPure(t *testing.T) {
	p := profileWith(serverSpec())
	a1, err := New().Plan(p, nil)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	a2, err := New().Plan(p, nil)
	if err != nil {
		t.Fatalf("plan2: %v", err)
	}
	if len(a1.Files) != len(a2.Files) {
		t.Fatalf("文件数不一致: %d vs %d", len(a1.Files), len(a2.Files))
	}
	for i := range a1.Files {
		h1 := sha256.Sum256(a1.Files[i].Data)
		h2 := sha256.Sum256(a2.Files[i].Data)
		if hex.EncodeToString(h1[:]) != hex.EncodeToString(h2[:]) {
			t.Fatalf("文件 %s 两次渲染不一致", a1.Files[i].Path)
		}
	}
}

// 服务端配置的关键指令必须齐全：少了任何一条，客户端要么连不上、要么连上后访问不了内网。
func TestServerConfHasRequiredDirectives(t *testing.T) {
	p := profileWith(serverSpec())
	arts, err := New().Plan(p, nil)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	var conf string
	for _, f := range arts.Files {
		if strings.HasSuffix(f.Path, "server.conf") {
			conf = string(f.Data)
			if f.Mode != 0o600 {
				t.Fatalf("server.conf 必须 0600（含私钥路径信息），实际 %o", f.Mode)
			}
		}
	}
	if conf == "" {
		t.Fatal("缺少 server.conf")
	}
	for _, want := range []string{
		"port 1194", "proto udp", "dev fnv-ovpn3", "topology subnet",
		"server 10.8.0.0 255.255.255.0", "dh none", "ecdh-curve prime256v1",
		"tls-crypt ", "ca ", "cert ", "key ", "data-ciphers AES-256-GCM",
		"user nobody", "persist-key", "status ", "explicit-exit-notify",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("server.conf 缺少 %q:\n%s", want, conf)
		}
	}
}

// 停止必须用 pidfile 限定范围（pkill -F），且接受"没有实例"的退出码 1。
func TestRestartCommandsAreScopedAndTolerant(t *testing.T) {
	p := profileWith(serverSpec())
	arts, err := New().Plan(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(arts.Commands) != 2 {
		t.Fatalf("应有 2 条命令（停 + 起），实际 %d", len(arts.Commands))
	}
	stop := arts.Commands[0]
	joinedStop := strings.Join(stop.Argv, " ")
	// 按唯一配置路径匹配，绝不按进程名/pidfile（后者会误杀同机其它实例或复用 pid 的进程）。
	if stop.Argv[0] != pkillBin || !strings.Contains(joinedStop, "-f") ||
		!strings.Contains(joinedStop, "--config "+ServerConfPath(p.ID)) {
		t.Fatalf("停止命令必须按配置路径匹配：%v", stop.Argv)
	}
	if strings.Contains(joinedStop, " -F ") {
		t.Fatalf("不得再用 pidfile 停止（pid 复用会误杀）：%v", stop.Argv)
	}
	if len(stop.AcceptExitCodes) != 1 || stop.AcceptExitCodes[0] != 1 {
		t.Fatalf("必须接受退出码 1（没有实例）：%v", stop.AcceptExitCodes)
	}
	start := arts.Commands[1]
	if start.Argv[0] != openvpnBin || !strings.Contains(strings.Join(start.Argv, " "), "--daemon") {
		t.Fatalf("启动命令不对：%v", start.Argv)
	}
}

// 非法 profileID 必须在拼路径之前被拒绝（防目录穿越）。
func TestRejectsBadProfileID(t *testing.T) {
	p := profileWith(serverSpec())
	p.ID = "../../etc/passwd"
	if _, err := New().Plan(p, nil); err == nil {
		t.Fatal("非法 profileID 必须报错")
	}
	// 未分配 idx 也必须拒绝：否则会与其它实例抢同一个 tun 名。
	p = profileWith(serverSpec())
	p.TableID = 0
	if _, err := New().Plan(p, nil); err == nil {
		t.Fatal("未分配 idx 必须报错")
	}
}

// 缺证书的规格必须被 Validate 拦住（不能渲染出半份配置）。
func TestMissingCertRejected(t *testing.T) {
	s := serverSpec()
	s.CACertPEM = ""
	p := profileWith(s)
	if _, err := New().Plan(p, nil); err == nil {
		t.Fatal("缺 CA 证书必须报错")
	}
}

// 客户端配置里的 remote 值若含换行，必须被清理（否则等于往配置里插指令）。
func TestClientHostSanitized(t *testing.T) {
	s := domain.OpenVPNClientSpec{
		RemoteHost: "evil\nscript-security 2",
		RemotePort: 1194, Proto: "udp",
		CACertPEM: "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n",
	}
	p := domain.Profile{ID: "ovpn-cli001", Protocol: domain.ProtoOpenVPN, Role: domain.RoleClient, TableID: 4, Spec: s}
	arts, err := New().Plan(p, nil)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	for _, f := range arts.Files {
		if strings.HasSuffix(f.Path, "client.conf") {
			if strings.Contains(string(f.Data), "\nscript-security") {
				t.Fatalf("remote 里的换行必须被清理:\n%s", f.Data)
			}
		}
	}
}

// tls-crypt 必须是 OpenVPN 认的 armor 格式，且 16 行 × 32 字符。
func TestTLSCryptFormat(t *testing.T) {
	out := formatTLSCryptKey(strings.Repeat("cd", 256))
	if !strings.Contains(out, "BEGIN OpenVPN Static key V1") || !strings.Contains(out, "END OpenVPN Static key V1") {
		t.Fatalf("tls-crypt 缺 armor:\n%s", out)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	hexLines := 0
	for _, l := range lines {
		if len(l) == 32 && !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, "-") {
			hexLines++
		}
	}
	if hexLines != 16 {
		t.Fatalf("应有 16 行十六进制，实际 %d", hexLines)
	}
}

// DownCommands 对非法 ID 返回空切片（Stop 据此判定"没有可停的东西"）。
func TestDownCommandsRejectsBadID(t *testing.T) {
	d := &ovpnDriver{}
	if got := d.DownCommands(domain.Profile{ID: "x"}); got != nil {
		t.Fatalf("非法 ID 应返回 nil，实际 %v", got)
	}
}

// .ovpn 必须自包含：ca/cert/key/tls-crypt 全部内联，导入即用。
func TestRenderClientOvpnIsSelfContained(t *testing.T) {
	s := domain.OpenVPNClientSpec{
		RemoteHost: "vpn.example.com", RemotePort: 1194, Proto: "udp",
		CACertPEM:     "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n",
		ClientCertPEM: "-----BEGIN CERTIFICATE-----\nCLI\n-----END CERTIFICATE-----\n",
		ClientKeyPEM:  "-----BEGIN EC PRIVATE KEY-----\nKEY\n-----END EC PRIVATE KEY-----\n",
		TLSCryptKey:   strings.Repeat("ef", 256),
		RemoteCertTLS: true,
	}
	out, err := RenderClientOvpn(s)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	for _, want := range []string{"<ca>", "</ca>", "<cert>", "<key>", "<tls-crypt>",
		"remote vpn.example.com 1194", "remote-cert-tls server", "proto udp"} {
		if !strings.Contains(out, want) {
			t.Fatalf(".ovpn 缺少 %q:\n%s", want, out)
		}
	}
	// 校验阶段必须拦住缺 CA 的规格（否则导出的是一份连不上的配置）。
	if _, err := RenderClientOvpn(domain.OpenVPNClientSpec{RemoteHost: "x", RemotePort: 1, Proto: "udp"}); err == nil {
		t.Fatal("缺 CA 必须报错")
	}
}

// 策略路由：客户端配置必须带上实例自己的 fwmark，否则隧道外层包会被 ip rule 吸回（自环）。
func TestClientConfCarriesMark(t *testing.T) {
	sp := domain.OpenVPNClientSpec{
		RemoteHost: "vpn.example.com", RemotePort: 1194, Proto: "udp",
		CACertPEM:     "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n",
		ClientCertPEM: "-----BEGIN CERTIFICATE-----\nC\n-----END CERTIFICATE-----\n",
		ClientKeyPEM:  "-----BEGIN EC PRIVATE KEY-----\nK\n-----END EC PRIVATE KEY-----\n",
	}
	p := domain.Profile{ID: "ovpn-cli002", Protocol: domain.ProtoOpenVPN, Role: domain.RoleClient,
		TableID: 7, Mark: 0x5607, Spec: sp}
	arts, err := New().Plan(p, nil)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	var conf string
	for _, f := range arts.Files {
		if strings.HasSuffix(f.Path, "client.conf") {
			conf = string(f.Data)
		}
	}
	if !strings.Contains(conf, "mark 22023") { // 0x5607 = 22023
		t.Fatalf("client.conf 必须带 fwmark:\n%s", conf)
	}
}
