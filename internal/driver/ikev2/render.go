// Package ikev2 把 IKEv2（strongSwan）规格渲染成 swanctl 配置与命令。
//
// 与另外两个驱动同样的边界：Plan 是纯函数；证书/密钥都在 spec 或 peer 的密文里；
// 本包只产出"写哪些文件、跑哪些命令"。
//
// 为什么整份配置一次渲染全量对端：strongSwan 用**一份** swanctl.conf 同时描述
// 连接、IP 池与所有 secrets；per-peer 文件反而要在服务端做 include，故障面更大。
package ikev2

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/driver"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

const (
	swanctlBin = "/usr/sbin/swanctl"
	loadTO     = 20 * time.Second
)

// defaultProposal 是 IKE 与 CHILD 的默认套件。
//
// 选 aes256-sha256-modp2048：几乎全部客户端（iOS/Android/Windows/macOS）都支持，
// 且不依赖自定义 DH 组。要更强的可以改 spec.Proposal，但**两端必须一致**。
const defaultProposal = "aes256-sha256-modp2048"

func ProfileDir(id string) string { return "/etc/fnosvpn/profiles/" + id }

// SwanctlPath 是该实例的 swanctl 配置（含全部对端的 secrets，权限 0600）。
func SwanctlPath(id string) string { return filepath.Join(ProfileDir(id), "ikev2", "swanctl.conf") }

// ConnName / PoolName 是 swanctl 里的连接名与池名（稳定可预测，便于诊断）。
func ConnName(id string) string { return "fnv-" + id }
func PoolName(id string) string { return "fnvpool-" + id }

type ikev2Driver struct{}

func New() driver.Driver { return &ikev2Driver{} }

func init() { driver.Register(New()) }

func (d *ikev2Driver) Protocol() domain.Protocol { return domain.ProtoIKEv2 }

// Plan 渲染服务端配置。peers 提供每台客户端的 identity 与 PSK。
func (d *ikev2Driver) Plan(p domain.Profile, peers []domain.Peer) (driver.Artifacts, error) {
	var arts driver.Artifacts
	if err := ValidateProfileID(p.ID); err != nil {
		return arts, err
	}
	if p.Protocol != "" && p.Protocol != domain.ProtoIKEv2 {
		return arts, fmt.Errorf("ikev2: profile protocol %q is not ikev2", p.Protocol)
	}
	spec, ok := p.Spec.(domain.IKEv2ServerSpec)
	if !ok {
		return arts, fmt.Errorf("ikev2: 暂只支持服务端规格（客户端可用系统自带客户端连接）")
	}
	if iss := spec.Validate(); domain.HasErrors(iss) {
		return arts, fmt.Errorf("ikev2: invalid server spec: %s", firstIssue(iss))
	}

	conf, warnings := renderSwanctl(p, spec, peers)
	arts.Files = []driver.File{{Path: SwanctlPath(p.ID), Data: []byte(conf), Mode: 0o600}}
	arts.Warnings = warnings
	// 装载：conns 与 creds 分两条（swanctl 的 --load-conns/--load-creds 各自语义清晰，
	// 失败时能指出是"连接定义坏了"还是"密钥坏了"）。
	arts.Commands = []exec.Command{
		{Argv: []string{swanctlBin, "--load-conns", "--file", SwanctlPath(p.ID)}, Timeout: loadTO},
		{Argv: []string{swanctlBin, "--load-creds", "--file", SwanctlPath(p.ID)}, Timeout: loadTO},
	}
	return arts, nil
}

// DownCommands 终止该连接的全部 IKE SA（对端随之断开）。
//
// 不用 `swanctl --unload-conns`：它会把配置整份卸载，而我们只是"停这个实例"。
// 没有活动 SA 时 swanctl 返回非零，这里接受（幂等）。
func (d *ikev2Driver) DownCommands(p domain.Profile) []exec.Command {
	if ValidateProfileID(p.ID) != nil {
		return nil
	}
	return []exec.Command{{
		Argv:            []string{swanctlBin, "--terminate", "--ike", ConnName(p.ID)},
		Timeout:         loadTO,
		AcceptExitCodes: []int{1},
	}}
}

// renderSwanctl 生成 swanctl.conf。
//
// 安全要点：
//   - 所有出现在引号里的用户输入（identity / PSK）都要去掉控制字符与引号，
//     否则可以闭合字符串注入额外指令（swanctl.conf 是 root 进程读的配置）；
//   - 没有 PSK 的对端会被跳过并给出 warning，而不是写一条空 secret（那会让
//     该 identity 用空密钥认证成功）。
func renderSwanctl(p domain.Profile, s domain.IKEv2ServerSpec, peers []domain.Peer) (string, []domain.Issue) {
	var b strings.Builder
	var warns []domain.Issue
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	proposal := s.Proposal
	if strings.TrimSpace(proposal) == "" {
		proposal = defaultProposal
	}

	w("# 由 FnVPN 生成；改动会在下次 apply 时被覆盖")
	w("connections {")
	w("  %s {", ConnName(p.ID))
	w("    local_addrs = %%any")
	w("    proposals = %s", proposal)
	w("    local {")
	w("      auth = psk")
	w("      id = %s", quote(s.LocalID))
	w("    }")
	w("    remote {")
	w("      auth = psk")
	w("    }")
	w("    pools = %s", PoolName(p.ID))
	w("    children {")
	w("      %s-child {", ConnName(p.ID))
	if len(s.LocalNetworks) > 0 {
		var ts []string
		for _, n := range s.LocalNetworks {
			if n.IsValid() {
				ts = append(ts, n.Masked().String())
			}
		}
		if len(ts) > 0 {
			w("        local_ts = %s", strings.Join(ts, ", "))
		}
	}
	w("        remote_ts = dynamic")
	w("        esp_proposals = %s", proposal)
	w("        dpd_action = clear")
	w("      }")
	w("    }")
	w("  }")
	w("}")
	w("")
	w("pools {")
	w("  %s {", PoolName(p.ID))
	w("    addrs = %s", s.PoolCIDR.Masked().String())
	w("  }")
	w("}")
	w("")
	w("secrets {")
	if strings.TrimSpace(s.PSK) != "" {
		w("  ike-server-%s {", p.ID)
		w("    id = %s", quote(s.LocalID))
		w("    secret = %s", quote(s.PSK))
		w("  }")
	}
	for _, peer := range peers {
		secret := strings.TrimSpace(peer.PresharedKey)
		if secret == "" {
			warns = append(warns, domain.Issue{
				Field: "peers", Code: "PEER_PSK_MISSING", Severity: domain.SeverityWarning,
				Message: "对端 " + peer.Name + " 没有预共享密钥，已跳过（该客户端将无法连接）",
				Hint:    "删除该对端后重建，或在客户端配置里补上密钥",
			})
			continue
		}
		// identity 用对端 ID（全局唯一、创建后不变）：它既写进服务端 secrets，
		// 也是客户端配置里的"用户名"。
		w("  ike-peer-%s {", sanitizeIdent(peer.ID))
		w("    id = %s", quote(peer.ID))
		w("    secret = %s", quote(secret))
		w("  }")
	}
	w("}")
	return b.String(), warns
}

// sanitizeIdent 把对端 ID 变成安全标识符（用于 secrets 段的名字）。
func sanitizeIdent(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "peer"
	}
	return out
}

// quote 给 swanctl 的字符串值加引号，并清掉可能闭合引号/换行的字符。
func quote(s string) string {
	clean := strings.Map(func(r rune) rune {
		switch r {
		case '"', '\n', '\r', '\t':
			return -1
		default:
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}
	}, s)
	return "\"" + clean + "\""
}

func firstIssue(iss []domain.Issue) string {
	for _, i := range iss {
		if i.Severity == domain.SeverityError {
			return i.Code + ": " + i.Message
		}
	}
	return "unknown issue"
}

var _ = netip.Prefix{} // 保持 netip 依赖显式（后续 local_ts 归并会用）
