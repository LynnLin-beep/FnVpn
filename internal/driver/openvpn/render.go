// Package openvpn 把一份 OpenVPN 规格渲染成"要写哪些文件、要跑哪些命令"。
//
// 与 wireguard 驱动同一套边界：
//   - Plan 是纯函数：不读环境、不读时钟、不写盘、不跑命令（证书在创建实例时生成
//     并随 spec 加密入库，这里只做渲染）；
//   - 只描述副作用，执行交给 exec.Executor；
//   - 私钥只出现在 File.Data 里（0600），不进日志。
package openvpn

import (
	"encoding/hex"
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
	openvpnBin   = "/usr/sbin/openvpn"
	pkillBin     = "/usr/bin/pkill"
	startTimeout = 10 * time.Second
	stopTimeout  = 10 * time.Second
)

// ProfileDir 是该实例的配置目录（与 wireguard 约定一致：/etc/fnosvpn/profiles/<id>）。
func ProfileDir(profileID string) string { return "/etc/fnosvpn/profiles/" + profileID }

func openvpnDir(profileID string) string { return filepath.Join(ProfileDir(profileID), "openvpn") }

// ServerConfPath 是服务端配置文件路径。
func ServerConfPath(profileID string) string {
	return filepath.Join(openvpnDir(profileID), "server.conf")
}

func caPath(id string) string         { return filepath.Join(openvpnDir(id), "ca.crt") }
func serverCertPath(id string) string { return filepath.Join(openvpnDir(id), "server.crt") }
func serverKeyPath(id string) string  { return filepath.Join(openvpnDir(id), "server.key") }
func tlsCryptPath(id string) string   { return filepath.Join(openvpnDir(id), "tls-crypt.key") }

// PidPath 是 openvpn 的 pidfile（--writepid）。
//
// 放在 profile 目录里，而不是 /run：**/run/fnosvpn 没有任何代码负责创建**，
// 用 --writepid 指向一个不存在的目录会让 openvpn 启动即失败（ENOENT），
// 而且报错信息只说"cannot write pid file"，很难归因。
//
// pid 复用问题不靠"放 /run"解决，而靠停止时**按配置路径匹配**（见 DownCommands）：
// 即使 pidfile 过期、pid 被别的进程复用，也不会误杀。
func PidPath(profileID string) string { return filepath.Join(openvpnDir(profileID), "openvpn.pid") }

// StatusPath 是 openvpn 状态文件（--status），供观测面读取在线客户端。
//
// openvpn 在启动时以 root 打开该文件并保持 fd，之后才降权到 nobody，
// 因此后续 30s 一次的写入不受目录 0700 影响。
func StatusPath(profileID string) string { return filepath.Join(openvpnDir(profileID), "status.log") }

// stopPattern 返回"精确匹配本实例 openvpn 进程"的 pkill -f 模式。
//
// 用 `--config <唯一配置路径>` 而不是 pidfile：pidfile 过期 + pid 复用会误杀
// 无关进程（那是一个比"没停掉"严重得多的事故）；配置路径每个实例独一份，不会撞。
func stopPattern(profileID string) string {
	return "--config " + ServerConfPath(profileID)
}

type ovpnDriver struct{}

// New 返回 OpenVPN 驱动实例。
func New() driver.Driver { return &ovpnDriver{} }

func init() { driver.Register(New()) }

func (d *ovpnDriver) Protocol() domain.Protocol { return domain.ProtoOpenVPN }

// Plan 渲染服务端/客户端两种角色的产物。
func (d *ovpnDriver) Plan(p domain.Profile, _ []domain.Peer) (driver.Artifacts, error) {
	var arts driver.Artifacts
	if err := ValidateProfileID(p.ID); err != nil {
		return arts, err
	}
	if p.Protocol != "" && p.Protocol != domain.ProtoOpenVPN {
		return arts, fmt.Errorf("openvpn: profile protocol %q is not openvpn", p.Protocol)
	}
	if err := ValidateIfaceIdx(p.TableID); err != nil {
		return arts, err
	}

	switch spec := p.Spec.(type) {
	case domain.OpenVPNServerSpec:
		if p.Role != "" && p.Role != domain.RoleServer {
			return arts, fmt.Errorf("openvpn: server spec with role %q", p.Role)
		}
		if iss := spec.Validate(); domain.HasErrors(iss) {
			return arts, fmt.Errorf("openvpn: invalid server spec: %s", firstIssue(iss))
		}
		return planServer(p, spec), nil
	case domain.OpenVPNClientSpec:
		if p.Role != "" && p.Role != domain.RoleClient {
			return arts, fmt.Errorf("openvpn: client spec with role %q", p.Role)
		}
		if iss := spec.Validate(); domain.HasErrors(iss) {
			return arts, fmt.Errorf("openvpn: invalid client spec: %s", firstIssue(iss))
		}
		return planClient(p, spec), nil
	default:
		return arts, fmt.Errorf("openvpn: unexpected spec type %T", p.Spec)
	}
}

// restartCommands 是"先停后起"的命令序列。
//
// OpenVPN 没有 wg syncconf 那种热更新：改配置只能重启。pkill 在没有实例时返回 1，
// 这里接受该退出码（与 `ip route del <已消失的路由>` 的幂等语义一致）。
func restartCommands(profileID, confPath string) []exec.Command {
	return []exec.Command{
		{Argv: []string{pkillBin, "-TERM", "-f", "--", stopPattern(profileID)}, Timeout: stopTimeout, AcceptExitCodes: []int{1}},
		{Argv: []string{openvpnBin, "--config", confPath,
			"--daemon", "fnosvpn-" + profileID, "--writepid", PidPath(profileID)}, Timeout: startTimeout},
	}
}

func planServer(p domain.Profile, s domain.OpenVPNServerSpec) driver.Artifacts {
	arts := driver.Artifacts{
		Files: []driver.File{
			{Path: caPath(p.ID), Data: []byte(s.CACertPEM), Mode: 0o644},
			{Path: serverCertPath(p.ID), Data: []byte(s.ServerCertPEM), Mode: 0o644},
			{Path: serverKeyPath(p.ID), Data: []byte(s.ServerKeyPEM), Mode: 0o600},
			{Path: tlsCryptPath(p.ID), Data: []byte(formatTLSCryptKey(s.TLSCryptKey)), Mode: 0o600},
			{Path: ServerConfPath(p.ID), Data: []byte(serverConf(p, s)), Mode: 0o600},
		},
	}
	arts.Commands = restartCommands(p.ID, ServerConfPath(p.ID))
	return arts
}

func planClient(p domain.Profile, s domain.OpenVPNClientSpec) driver.Artifacts {
	dir := openvpnDir(p.ID)
	confPath := filepath.Join(dir, "client.conf")
	arts := driver.Artifacts{
		Files: []driver.File{
			{Path: filepath.Join(dir, "ca.crt"), Data: []byte(s.CACertPEM), Mode: 0o644},
			{Path: filepath.Join(dir, "client.crt"), Data: []byte(s.ClientCertPEM), Mode: 0o644},
			{Path: filepath.Join(dir, "client.key"), Data: []byte(s.ClientKeyPEM), Mode: 0o600},
			{Path: confPath, Data: []byte(clientConf(p, s, dir)), Mode: 0o600},
		},
	}
	arts.Commands = restartCommands(p.ID, confPath)
	return arts
}

// serverConf 渲染服务端配置。
//
// 用户可控字符串全部过 sanitize：配置里出现换行等于往 root 权限的进程里插指令；
// 网段走 netip 渲染，天然不含控制字符。
func serverConf(p domain.Profile, s domain.OpenVPNServerSpec) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	w("# 由 FnVPN 生成；改动会在下次 apply 时被覆盖")
	w("port %d", s.ListenPort)
	w("proto %s", s.Proto)
	w("dev %s", IfaceName(p.TableID))
	w("dev-type tun")
	w("topology subnet")
	w("server %s %s", s.Network.Masked().Addr().String(), netmask(s.Network))
	if s.MTU > 0 {
		w("tun-mtu %d", s.MTU)
	}
	for _, r := range s.PushRoutes {
		if r.IsValid() && r.Addr().Is4() {
			w("push \"route %s %s\"", r.Masked().Addr().String(), netmask(r))
		}
	}
	for _, d := range s.DNS {
		if d.IsValid() {
			w("push \"dhcp-option DNS %s\"", d.String())
		}
	}
	if s.RedirectGateway {
		w("push \"redirect-gateway def1 bypass-dhcp\"")
	}
	keepalive := s.Keepalive
	if keepalive <= 0 {
		keepalive = 10
	}
	w("keepalive %d %d", keepalive, keepalive*6)
	w("dh none")
	w("ecdh-curve prime256v1")
	w("tls-crypt %s", tlsCryptPath(p.ID))
	w("ca %s", caPath(p.ID))
	w("cert %s", serverCertPath(p.ID))
	w("key %s", serverKeyPath(p.ID))
	cipher := s.Cipher
	if cipher == "" {
		cipher = "AES-256-GCM"
	}
	w("data-ciphers %s", cipher)
	w("auth SHA256")
	// 降权：握手完成后以 nobody 运行，缩小被攻破后的影响面。
	w("user nobody")
	w("group nogroup")
	w("persist-key")
	w("persist-tun")
	w("status %s 30", StatusPath(p.ID))
	w("verb 3")
	if s.Proto == "udp" {
		w("explicit-exit-notify 3")
	}
	return b.String()
}

func clientConf(p domain.Profile, s domain.OpenVPNClientSpec, dir string) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	w("# 由 FnVPN 生成（客户端角色）；改动会在下次 apply 时被覆盖")
	w("client")
	w("dev %s", IfaceName(p.TableID))
	w("dev-type tun")
	w("proto %s", s.Proto)
	w("remote %s %d", sanitizeHost(s.RemoteHost), s.RemotePort)
	w("nobind")
	w("persist-key")
	w("persist-tun")
	// 策略路由：客户端发出的隧道外层包必须带上自己的 fwmark，否则会被
	// 我们自己的 ip rule 再吸回隧道（自环）。mark 值与 P2 的 mark 体系同源。
	if p.Mark != 0 {
		w("mark %d", p.Mark)
	}
	if s.MTU > 0 {
		w("tun-mtu %d", s.MTU)
	}
	w("ca %s", filepath.Join(dir, "ca.crt"))
	w("cert %s", filepath.Join(dir, "client.crt"))
	w("key %s", filepath.Join(dir, "client.key"))
	if s.RemoteCertTLS {
		w("remote-cert-tls server")
	}
	for _, d := range s.DNS {
		if d.IsValid() {
			w("dhcp-option DNS %s", d.String())
		}
	}
	w("auth SHA256")
	w("verb 3")
	return b.String()
}

// netmask 把前缀转成点分掩码（OpenVPN 的 server/route 指令要掩码而非前缀长度）。
func netmask(p netip.Prefix) string {
	if !p.IsValid() || !p.Addr().Is4() {
		return "255.255.255.0"
	}
	bits := p.Bits()
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << (32 - bits)
	}
	return fmt.Sprintf("%d.%d.%d.%d", byte(mask>>24), byte(mask>>16), byte(mask>>8), byte(mask))
}

// formatTLSCryptKey 把 256 字节密钥包成 OpenVPN 认可的文件格式。
//
// 自己格式化而不是调 `openvpn --genkey`：Plan 必须是纯函数，渲染阶段不能跑命令。
// 格式固定：16 行 × 32 个十六进制字符 = 256 字节。
func formatTLSCryptKey(k string) string {
	key := strings.TrimSpace(k)
	if strings.Contains(key, "BEGIN OpenVPN Static key") {
		return key + "\n"
	}
	raw, err := hex.DecodeString(key)
	if err != nil || len(raw) != 256 {
		return "# invalid tls-crypt key: expected 512 hex chars\n"
	}
	var b strings.Builder
	b.WriteString("#\n# 2048 bit OpenVPN static key\n#\n")
	b.WriteString("-----BEGIN OpenVPN Static key V1-----\n")
	h := hex.EncodeToString(raw)
	for i := 0; i < len(h); i += 32 {
		b.WriteString(h[i : i+32])
		b.WriteString("\n")
	}
	b.WriteString("-----END OpenVPN Static key V1-----\n")
	return b.String()
}

func sanitizeHost(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func firstIssue(iss []domain.Issue) string {
	for _, i := range iss {
		if i.Severity == domain.SeverityError {
			return i.Code + ": " + i.Message
		}
	}
	return "unknown issue"
}

// DownCommands 实现 driver.Stopper：按 pidfile 停掉本实例的 openvpn。
//
// 按**本实例唯一的配置路径**匹配（pkill -f -- "--config <conf>"），而不是按进程名：
//   按名字（pkill openvpn）会把同机其它实例一起杀掉；
//   按 pidfile（pkill -F）在重启后 pid 被复用时会误杀无关进程。
// 没有匹配进程时 pkill 返回 1，接受它（幂等停止）。
func (d *ovpnDriver) DownCommands(p domain.Profile) []exec.Command {
	if ValidateProfileID(p.ID) != nil {
		return nil
	}
	return []exec.Command{
		{Argv: []string{pkillBin, "-TERM", "-f", "--", stopPattern(p.ID)}, Timeout: stopTimeout, AcceptExitCodes: []int{1}},
	}
}

// RenderClientOvpn 生成可直接导入的 .ovpn 客户端配置（证书与密钥**内联**）。
//
// 为什么内联而不是像服务端那样给路径：客户端要的是"一个文件拖进 OpenVPN 客户端
// 就能用"，路径引用在别人机器上必然不存在。内联块也被 QR 码承载，省一次文件传输。
func RenderClientOvpn(s domain.OpenVPNClientSpec) (string, error) {
	if iss := s.Validate(); domain.HasErrors(iss) {
		return "", fmt.Errorf("openvpn: invalid client spec: %s", firstIssue(iss))
	}
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	w("# 由 FnVPN 生成；导入后即可使用")
	w("client")
	w("dev tun")
	w("proto %s", s.Proto)
	w("remote %s %d", sanitizeHost(s.RemoteHost), s.RemotePort)
	w("resolv-retry infinite")
	w("nobind")
	w("persist-key")
	w("persist-tun")
	if s.MTU > 0 {
		w("tun-mtu %d", s.MTU)
	}
	if s.RemoteCertTLS {
		w("remote-cert-tls server")
	}
	for _, d := range s.DNS {
		if d.IsValid() {
			w("dhcp-option DNS %s", d.String())
		}
	}
	w("auth SHA256")
	w("verb 3")
	inline := func(tag, body string) {
		w("<%s>", tag)
		b.WriteString(strings.TrimRight(body, "\n"))
		b.WriteString("\n")
		w("</%s>", tag)
	}
	inline("ca", s.CACertPEM)
	inline("cert", s.ClientCertPEM)
	inline("key", s.ClientKeyPEM)
	if strings.TrimSpace(s.TLSCryptKey) != "" {
		inline("tls-crypt", formatTLSCryptKey(s.TLSCryptKey))
	}
	return b.String(), nil
}

// TLSCryptArmor 把 hex 密钥转成 OpenVPN armor 文本（导出给 IKEv2/外部工具时用）。
func TLSCryptArmor(hexKey string) string { return formatTLSCryptKey(hexKey) }
