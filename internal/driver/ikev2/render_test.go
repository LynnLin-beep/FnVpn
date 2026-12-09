package ikev2

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

func serverSpec() domain.IKEv2ServerSpec {
	return domain.IKEv2ServerSpec{
		LocalID:       "vpn.example.com",
		PoolCIDR:      netip.MustParsePrefix("10.20.0.0/24"),
		LocalNetworks: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		PSK:           "server-default-secret",
	}
}

func TestPlanRendersConnectionsPoolsSecrets(t *testing.T) {
	p := domain.Profile{ID: "ikev2-test01", Protocol: domain.ProtoIKEv2, Role: domain.RoleServer, TableID: 5, Spec: serverSpec()}
	peers := []domain.Peer{
		{ID: "peer_aaa111", Name: "手机", PresharedKey: "peer-secret-1"},
		{ID: "peer_bbb222", Name: "笔电", PresharedKey: ""}, // 缺 PSK → 跳过并警告
	}
	arts, err := New().Plan(p, peers)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if len(arts.Files) != 1 || !strings.HasSuffix(arts.Files[0].Path, "swanctl.conf") {
		t.Fatalf("应只产出 swanctl.conf，实际 %+v", arts.Files)
	}
	if arts.Files[0].Mode != 0o600 {
		t.Fatalf("swanctl.conf 必须 0600（含 PSK），实际 %o", arts.Files[0].Mode)
	}
	conf := string(arts.Files[0].Data)
	for _, want := range []string{
		"connections {", "local_addrs = %any", "proposals = aes256-sha256-modp2048",
		"id = \"vpn.example.com\"", "pools = fnvpool-ikev2-test01",
		"local_ts = 192.168.1.0/24", "remote_ts = dynamic", "dpd_action = clear",
		"pools {", "addrs = 10.20.0.0/24",
		"secrets {", "secret = \"server-default-secret\"",
		"id = \"peer_aaa111\"", "secret = \"peer-secret-1\"",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("配置缺少 %q:\n%s", want, conf)
		}
	}
	// 缺 PSK 的对端必须被跳过且给出 warning（写空 secret 等于允许空密钥登录）。
	if strings.Contains(conf, "peer_bbb222") {
		t.Fatalf("缺 PSK 的对端不应出现在 secrets 里:\n%s", conf)
	}
	if len(arts.Warnings) != 1 || arts.Warnings[0].Code != "PEER_PSK_MISSING" {
		t.Fatalf("必须给出 PEER_PSK_MISSING 警告，实际 %+v", arts.Warnings)
	}
	// 装载命令：conns 与 creds 各一条。
	if len(arts.Commands) != 2 ||
		!strings.Contains(strings.Join(arts.Commands[0].Argv, " "), "--load-conns") ||
		!strings.Contains(strings.Join(arts.Commands[1].Argv, " "), "--load-creds") {
		t.Fatalf("装载命令不对: %+v", arts.Commands)
	}
}

// 引号/换行必须被清掉：swanctl.conf 由 root 进程读取，注入等于执行面扩大。
func TestRenderStripsInjection(t *testing.T) {
	s := serverSpec()
	s.LocalID = "evil\"\nconnections { hacked { local_addrs = %any } }"
	p := domain.Profile{ID: "ikev2-test02", Protocol: domain.ProtoIKEv2, Role: domain.RoleServer, TableID: 6, Spec: s}
	arts, err := New().Plan(p, nil)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	conf := string(arts.Files[0].Data)
	// 结构检查：真正生效的块只有一行恰好是 "connections {"。
	// 注入的文本被压进引号值里，只会出现在 `id = "..."` 这一行内，不开新块。
	blocks := 0
	for _, line := range strings.Split(conf, "\n") {
		if strings.TrimSpace(line) == "connections {" {
			blocks++
		}
		if strings.Contains(line, "hacked") && !strings.HasPrefix(strings.TrimSpace(line), "id = \"") {
			t.Fatalf("注入内容跑到了引号外: %q", line)
		}
	}
	if blocks != 1 {
		t.Fatalf("只能有一个 connections 块，实际 %d:\n%s", blocks, conf)
	}
}

// 停止命令只用连接名，且接受"没有活动 SA"的退出码。
func TestDownCommands(t *testing.T) {
	d := &ikev2Driver{}
	cmds := d.DownCommands(domain.Profile{ID: "ikev2-test03"})
	if len(cmds) != 1 || !strings.Contains(strings.Join(cmds[0].Argv, " "), "--terminate") {
		t.Fatalf("停止命令不对: %+v", cmds)
	}
	if len(cmds[0].AcceptExitCodes) != 1 || cmds[0].AcceptExitCodes[0] != 1 {
		t.Fatalf("必须接受退出码 1: %+v", cmds[0].AcceptExitCodes)
	}
	if d.DownCommands(domain.Profile{ID: "x"}) != nil {
		t.Fatal("非法 ID 应返回 nil")
	}
}
