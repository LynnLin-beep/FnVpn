package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/control"
	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/driver/openvpn"
	"github.com/LynnLin-beep/FnVpn/internal/driver/wireguard"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/pki"
	"github.com/LynnLin-beep/FnVpn/internal/probe"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// maxJSONBody 是写接口请求体的上限。实例规格与对端请求都是几十字节级的 JSON，
// 64KiB 已经非常宽松；不设上限等于把内存交给客户端。
const maxJSONBody = 1 << 16

// errSpecCorrupt 标记"库里的规格不可用"：密文解不开、信封坏、或解出来的规格
// 通不过 Validate。它与 store.ErrNotFound 必须分开——前者是"我们的数据坏了"
// （500 + 人工介入），后者是"没这个东西"（404）。
var errSpecCorrupt = errors.New("profile spec is corrupt")

// errPeerSecretCorrupt 标记某对端的预共享密钥密文解不开。
//
// 绝不"解不开就当没有 PSK"：那样渲染出的服务端配置会缺 PresharedKey，
// 而客户端那份有 —— 结果是所有握手静默失败，dry-run 还看不出来。
var errPeerSecretCorrupt = errors.New("peer preshared key is corrupt")

// errSealerMissing 标记启动时没注入主密钥（属于装配错误，不是用户输入问题）。
var errSealerMissing = errors.New("api: sealer is not configured")

// wgKeyRe 匹配 WireGuard 的 base64 密钥形状（43 个 base64 字符 + '=' 填充）。
//
// 为什么需要它：`wg` / `wg-quick` 失败时可能把"出问题的那一行配置"回显进 stderr，
// 而那一行很可能就是 PrivateKey/PresharedKey。错误串会进 API 响应、事件表与
// profiles.last_error —— 三处都是"长期留存 + 可被读取"的表面。所以任何外部错误
// 在离开本层之前，先把密钥形状的 token 打码，再交给 WriteErr / AppendEvent。
//
// 这是**兜底**而不是主防线：主防线是"私钥只在 0600 配置与快照里"。
var (
	// 裸密钥形态：43 个 base64 字符 + `=` 填充（WireGuard 的 32 字节密钥恒为 44 字符）。
	wgKeyRe = regexp.MustCompile(`[A-Za-z0-9+/]{43}=`)
	// 赋值形态：`PrivateKey = <一串 base64>`（wg/wg-quick 回显配置行时的形状）。
	// 右侧要求像密钥（≥20 个 base64 字符），否则 "private_key: 格式非法" 这类
	// 普通提示会被误吞。
	secretAssignRe = regexp.MustCompile(`(?i)\b(private_?key|preshared_?key|psk)\b\s*[=:]\s*[A-Za-z0-9+/]{20,}={0,2}`)
)

// redactSecrets 把字符串里疑似密钥的 token 替换成占位符。
//
// 占位符用方括号而不是尖括号：响应走 JSON 编码器，`<`/`>` 会被转义成 \u003c，
// 运维在日志里搜 "[redacted-key]" 比搜转义串容易得多。
//
// 先处理赋值形态，再兜住裸 token：`PrivateKey = <key>` 被第一步整段吃掉后，
// 第二步不会留下半个 key。
func redactSecrets(s string) string {
	s = secretAssignRe.ReplaceAllString(s, "$1 = [redacted-key]")
	return wgKeyRe.ReplaceAllString(s, "[redacted-key]")
}

// redactIssues 对每条 issue 的可读文本打码。
//
// Message/Hint 是 issue 里唯一可能"与密钥同形"的字段（例如解析错误会把用户填的
// 原文回显出来）。Code/Field 是稳定契约，绝不改写。
func redactIssues(iss []domain.Issue) []domain.Issue {
	out := make([]domain.Issue, 0, len(iss))
	for _, i := range iss {
		i.Message = redactSecrets(i.Message)
		i.Hint = redactSecrets(i.Hint)
		out = append(out, i)
	}
	return out
}

// writeIssues 是"issue 类响应"的唯一出口：预检、校验失败、计划告警都走这里。
//
// 集中成一个出口是为了让脱敏不可能被漏掉——issue 正文可能回显用户输入，
// 而用户输入可能就是一段密钥。
func writeIssues(w http.ResponseWriter, status int, iss []domain.Issue) {
	WriteJSON(w, status, map[string]any{"issues": redactIssues(iss)})
}

// safeErr 返回可安全外传的错误文本（nil → 空串）。
func safeErr(err error) string {
	if err == nil {
		return ""
	}
	return redactSecrets(err.Error())
}

// newProfileID / newPeerID 生成 17 字符的小写 ID。
//
// 形状是硬约束而非风格：profileID 直接作为配置目录的分量
// （/etc/fnosvpn/profiles/<id>/），wireguard.ValidateProfileID 要求
// `^[a-z0-9_-]{8,32}$`，因此这里只用小写十六进制。
func newProfileID() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "prof_" + hex.EncodeToString(b), nil
}

func newPeerID() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "peer_" + hex.EncodeToString(b), nil
}

// shortHash 取哈希前 8 位用于事件文案（完整哈希太长，且事件里不需要）。
func shortHash(h string) string {
	if len(h) <= 8 {
		return h
	}
	return h[:8]
}

// writeMappedErr 把 store/control 的哨兵错误翻译成固定信封。
//
// code 是**对外契约**（前端按 code 分支），因此这张表集中在一处，任何新错误码
// 都必须先在这里登记。fallback 用于没有专门映射的错误。
func writeMappedErr(w http.ResponseWriter, err error, fallbackStatus int, fallbackCode, fallbackMsg string) {
	switch {
	case err == nil:
		return
	case errors.Is(err, store.ErrNotFound):
		WriteErr(w, http.StatusNotFound, "NOT_FOUND", "资源不存在", "")
	case errors.Is(err, store.ErrBusy):
		WriteErr(w, http.StatusConflict, "STORE_BUSY", "数据库繁忙（并发写冲突）", "稍后重试")
	case errors.Is(err, store.ErrDuplicate):
		WriteErr(w, http.StatusConflict, "DUPLICATE_NAME", "名称已存在", "换一个名称后重试")
	case errors.Is(err, store.ErrIdxExhausted):
		WriteErr(w, http.StatusConflict, "MARK_EXHAUSTED", "隧道编号已用尽", "删除闲置实例后重建（编号上限 254）")
	case errors.Is(err, store.ErrNoSealer):
		WriteErr(w, http.StatusInternalServerError, "SEALER_MISSING", "服务端未配置主密钥，无法读写规格", "")
	case errors.Is(err, control.ErrPlanStale):
		WriteErr(w, http.StatusConflict, "PLAN_STALE", "配置已变化，计划已过期", "请重新预览后再应用")
	case errors.Is(err, control.ErrNoSnapshot):
		WriteErr(w, http.StatusConflict, "NO_SNAPSHOT", "没有可回滚的快照", "先成功应用一次变更")
	case errors.Is(err, control.ErrSnapshotCorrupt):
		WriteErr(w, http.StatusInternalServerError, "SNAPSHOT_CORRUPT", "快照状态损坏，请回滚或重建实例", "")
	case errors.Is(err, errSpecCorrupt):
		WriteErr(w, http.StatusInternalServerError, "SPEC_CORRUPT", "规格状态损坏，请回滚或重建实例", "")
	case errors.Is(err, errPeerSecretCorrupt):
		WriteErr(w, http.StatusInternalServerError, "PEER_SECRET_CORRUPT", "对端预共享密钥损坏，无法渲染配置", "删除该对端后重建")
	case errors.Is(err, errSealerMissing):
		WriteErr(w, http.StatusInternalServerError, "SEALER_MISSING", "服务端未配置主密钥，无法读写规格", "")
	default:
		WriteErr(w, fallbackStatus, fallbackCode, fallbackMsg, safeErr(err))
	}
}

func (s *Server) handleListProfiles(w http.ResponseWriter, r *http.Request) {
	list, err := s.d.Store.ListProfiles(r.Context())
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "STORE_ERROR", "读取实例失败")
		return
	}
	out := make([]map[string]any, 0, len(list))
	for _, p := range list {
		out = append(out, publicProfile(p, false))
	}
	WriteJSON(w, http.StatusOK, map[string]any{"profiles": out})
}

type createProfileReq struct {
	Name     string          `json:"name"`
	Protocol string          `json:"protocol"`
	Role     string          `json:"role"`
	Spec     json.RawMessage `json:"spec"`
}

// specFromReq 把请求体里的 spec 翻译成领域规格。
//
// 两条刻意的设计：
//   - **空字段不报解析错**：`address` 为空时留零值 netip.Prefix，交给 Validate 报
//     PREFIX_INVALID。这样 /validate 能对"刚填了一半"的表单给出可渲染的 issue 列表，
//     而不是一句解析失败；
//   - **缺私钥就现生成**（仅服务端）：用户不该被迫先跑 `fnosvpn genkey`。生成的私钥
//     只经 EncodeSpec→Sealer 落库，永不回显。
func (s *Server) specFromReq(protocol, role string, raw json.RawMessage, keepPrivateKey string) (domain.Spec, error) {
	if protocol == string(domain.ProtoOpenVPN) {
		return s.openVPNSpecFromReq(domain.Role(role), raw, keepPrivateKey)
	}
	if protocol == string(domain.ProtoIKEv2) {
		return s.ikev2SpecFromReq(domain.Role(role), raw)
	}
	if protocol != string(domain.ProtoWireGuard) {
		return nil, fmt.Errorf("暂不支持协议 %q（当前支持 wireguard / openvpn）", protocol)
	}
	switch domain.Role(role) {
	case domain.RoleServer:
		var sp struct {
			ListenPort   int      `json:"listen_port"`
			Address      string   `json:"address"`
			MTU          int      `json:"mtu"`
			DNS          []string `json:"dns"`
			PrivateKey   string   `json:"private_key"`
			NoMasquerade bool     `json:"no_masquerade"`
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &sp); err != nil {
				return nil, err
			}
		}
		addr, err := parseOptionalPrefix(sp.Address)
		if err != nil {
			return nil, fmt.Errorf("address: %w", err)
		}
		dns, err := parseOptionalAddrs(sp.DNS)
		if err != nil {
			return nil, fmt.Errorf("dns: %w", err)
		}
		priv := sp.PrivateKey
		if priv == "" {
			// PATCH 场景必须沿用原有私钥：换钥等于把已经在用的客户端全部踢下线。
			priv = keepPrivateKey
		}
		if priv == "" {
			p, _, err := pki.GenerateKeyPair()
			if err != nil {
				return nil, err
			}
			priv = p
		}
		return domain.WGServerSpec{
			ListenPort: sp.ListenPort, Address: addr, MTU: sp.MTU,
			DNS: dns, PrivateKey: priv, NoMasquerade: sp.NoMasquerade,
		}, nil
	case domain.RoleClient:
		var sp struct {
			Address       string   `json:"address"`
			MTU           int      `json:"mtu"`
			DNS           []string `json:"dns"`
			PrivateKey    string   `json:"private_key"`
			PeerPublicKey string   `json:"peer_public_key"`
			PresharedKey  string   `json:"preshared_key"`
			Endpoint      string   `json:"endpoint"`
			Keepalive     int      `json:"keepalive"`
			Mode          string   `json:"mode"`
			SplitCIDRs    []string `json:"split_cidrs"`
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &sp); err != nil {
				return nil, err
			}
		}
		addr, err := parseOptionalPrefix(sp.Address)
		if err != nil {
			return nil, fmt.Errorf("address: %w", err)
		}
		priv := sp.PrivateKey
		if priv == "" {
			priv = keepPrivateKey
		}
		if priv == "" {
			p, _, err := pki.GenerateKeyPair()
			if err != nil {
				return nil, err
			}
			priv = p
		}
		cidrs, err := wireguard.MustParsePrefixes(sp.SplitCIDRs)
		if err != nil {
			return nil, fmt.Errorf("split_cidrs: %w", err)
		}
		dns, err := parseOptionalAddrs(sp.DNS)
		if err != nil {
			return nil, fmt.Errorf("dns: %w", err)
		}
		return domain.WGClientSpec{
			Address: addr, MTU: sp.MTU, PrivateKey: priv, PeerPublicKey: sp.PeerPublicKey,
			PresharedKey: sp.PresharedKey, Endpoint: sp.Endpoint, Keepalive: sp.Keepalive,
			Mode: domain.WGRouteMode(sp.Mode), SplitCIDRs: cidrs, DNS: dns,
		}, nil
	}
	return nil, errors.New("role must be server or client")
}

// parseOptionalPrefix 空串返回零值前缀（由 Validate 报 PREFIX_INVALID），
// 非空但非法则报错。
func parseOptionalPrefix(s string) (netip.Prefix, error) {
	if strings.TrimSpace(s) == "" {
		return netip.Prefix{}, nil
	}
	return netip.ParsePrefix(strings.TrimSpace(s))
}

// parseOptionalAddrs 逐个解析 DNS；**不静默丢弃**非法项——用户填错的 DNS 会在
// 客户端配置里变成错误解析，早报比晚错好。
func parseOptionalAddrs(in []string) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("%q 不是合法 IP", s)
		}
		out = append(out, a)
	}
	return out, nil
}

// specIssues 把一次解析错误包装成 issue 列表，保证 422 的响应形状统一。
// ifaceNameFor 返回该协议在某 idx 下的隧道接口名。
//
// WireGuard → fnv-wg<idx>；OpenVPN → fnv-ovpn<idx>；IKEv2 → 空（charon 自管 tun，
// 这类实例不参与我们自己的策略路由编译）。
func ifaceNameFor(proto domain.Protocol, idx int) string {
	switch proto {
	case domain.ProtoOpenVPN:
		return openvpn.IfaceName(idx)
	case domain.ProtoIKEv2:
		return ""
	default:
		return wireguard.IfaceName(idx)
	}
}

// specWithIssues 让"解析阶段已经知道具体哪里错"的场景把逐条 issue 透给调用方
// （典型：导入 .ovpn 时缺 <ca>/<key>）。否则用户只会看到一条笼统的 SPEC_INVALID。
type specWithIssues struct{ issues []domain.Issue }

func (e *specWithIssues) Error() string { return "spec has issues" }

func specIssues(err error) []domain.Issue {
	var sw *specWithIssues
	if errors.As(err, &sw) && len(sw.issues) > 0 {
		return sw.issues
	}
	return []domain.Issue{{
		Field: "spec", Code: "SPEC_INVALID", Severity: domain.SeverityError,
		Message: "规格无法解析", Hint: redactSecrets(err.Error()),
	}}
}

// handleValidateProfile 是"预检"：不落库、不生成计划，只回 issue 列表。
//
// 语义与创建刻意不同：校验失败（HasErrors）仍然回 200，因为 issues 自带 severity，
// UI 需要把"填到一半的表单"渲染成一串可读提示而不是一个错误页。真正的 422 只出现在
// 提交型写操作（创建/应用）上。
func (s *Server) handleValidateProfile(w http.ResponseWriter, r *http.Request) {
	var req createProfileReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBody)).Decode(&req); err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return
	}
	spec, err := s.specFromReq(req.Protocol, req.Role, req.Spec, "")
	if err != nil {
		writeIssues(w, http.StatusUnprocessableEntity, specIssues(err))
		return
	}
	writeIssues(w, http.StatusOK, spec.Validate())
}

// openVPNSpecFromReq 构造 OpenVPN 规格。
//
// 证书材料只在"第一次创建"时生成：PATCH 时沿用原 spec 里的 CA/服务端证书/tls-crypt，
// 否则每次改端口都会换 CA —— 已发出去的 .ovpn 全部失效，用户端表现是
// "TLS handshake failed"，极难归因。因此 keepPrivateKey 在这里承载的是
// 上一代 spec 的证书材料（不是 WG 的私钥）。
func (s *Server) openVPNSpecFromReq(role domain.Role, raw json.RawMessage, prevCerts string) (domain.Spec, error) {
	var sp struct {
		ListenPort      int      `json:"listen_port"`
		Network         string   `json:"network"`
		ServerAddr      string   `json:"server_addr"`
		MTU             int      `json:"mtu"`
		DNS             []string `json:"dns"`
		PushRoutes      []string `json:"push_routes"`
		RedirectGateway bool     `json:"redirect_gateway"`
		Cipher          string   `json:"cipher"`
		Keepalive       int      `json:"keepalive"`
		Proto           string   `json:"proto"`
		CAKeyPEM        string   `json:"ca_key_pem"`
		CACertPEM       string   `json:"ca_cert_pem"`
		ServerCertPEM   string   `json:"server_cert_pem"`
		ServerKeyPEM    string   `json:"server_key_pem"`
		TLSCryptKey     string   `json:"tls_crypt_key"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &sp); err != nil {
			return nil, err
		}
	}
	if role == domain.RoleClient {
		// 客户端角色：粘贴一份 .ovpn，解析出连接参数与内联凭据。
		var in struct {
			OvpnText string `json:"ovpn_text"`
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
		}
		if strings.TrimSpace(in.OvpnText) == "" {
			return nil, errors.New("请粘贴 .ovpn 内容（需含 <ca>/<cert>/<key> 内联段）")
		}
		sp, iss, err := openvpn.ParseClientOvpn(in.OvpnText)
		if err != nil {
			return nil, err
		}
		if len(iss) > 0 {
			return nil, &specWithIssues{issues: iss}
		}
		return sp, nil
	}

	port := sp.ListenPort
	if port == 0 {
		port = 1194
	}
	network := domain.OpenVPNDefaultNetwork()
	if strings.TrimSpace(sp.Network) != "" {
		p, err := parseOptionalPrefix(sp.Network)
		if err != nil {
			return nil, fmt.Errorf("network: %w", err)
		}
		if p.IsValid() {
			network = p
		}
	}
	serverAddr := domain.OpenVPNDefaultServerAddr()
	if strings.TrimSpace(sp.ServerAddr) != "" {
		a, err := netip.ParseAddr(strings.TrimSpace(sp.ServerAddr))
		if err != nil {
			return nil, fmt.Errorf("server_addr: %w", err)
		}
		serverAddr = a
	} else if network.IsValid() {
		// 默认取网段第一个可用地址（.1）。
		a := network.Masked().Addr()
		serverAddr = a.Next()
	}
	dns, err := parseOptionalAddrs(sp.DNS)
	if err != nil {
		return nil, fmt.Errorf("dns: %w", err)
	}
	var push []netip.Prefix
	for _, r := range sp.PushRoutes {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		pf, err := netip.ParsePrefix(r)
		if err != nil {
			return nil, fmt.Errorf("push_routes: %w", err)
		}
		push = append(push, pf)
	}
	proto := strings.TrimSpace(sp.Proto)
	if proto == "" {
		proto = "udp"
	}

	caKey, caCert, srvCert, srvKey, tlsKey := sp.CAKeyPEM, sp.CACertPEM, sp.ServerCertPEM, sp.ServerKeyPEM, sp.TLSCryptKey
	// prevCerts 是上一代 spec 的 JSON（见 privateKeyOf 的 OpenVPN 分支）。
	if caKey == "" || caCert == "" || srvCert == "" || srvKey == "" || tlsKey == "" {
		if prev, ok := decodeOpenVPNCerts(prevCerts); ok {
			caKey, caCert, srvCert, srvKey, tlsKey = prev[0], prev[1], prev[2], prev[3], prev[4]
		}
	}
	if caKey == "" || caCert == "" || srvCert == "" || srvKey == "" || tlsKey == "" {
		ca, err := pki.NewCA("FnVPN CA", 10*365*24*time.Hour)
		if err != nil {
			return nil, err
		}
		var srvSAN []netip.Addr
		if serverAddr.IsValid() {
			srvSAN = append(srvSAN, serverAddr)
		}
		cert, key, err := ca.Issue(pki.IssueOptions{
			CommonName: "FnVPN", Server: true, DNS: []string{"localhost"},
			IPs: srvSAN, Validity: 10 * 365 * 24 * time.Hour,
		})
		if err != nil {
			return nil, err
		}
		rawKey, err := pki.NewTLSCryptKey()
		if err != nil {
			return nil, err
		}
		caKey, caCert, srvCert, srvKey, tlsKey = string(ca.KeyPEM), string(ca.CertPEM), string(cert), string(key), hex.EncodeToString(rawKey)
	}

	return domain.OpenVPNServerSpec{
		ListenPort: port, Proto: proto, Network: network, ServerAddr: serverAddr,
		MTU: sp.MTU, DNS: dns, PushRoutes: push, RedirectGateway: sp.RedirectGateway,
		Cipher: sp.Cipher, Keepalive: sp.Keepalive,
		CAKeyPEM: caKey, CACertPEM: caCert, ServerCertPEM: srvCert, ServerKeyPEM: srvKey, TLSCryptKey: tlsKey,
	}, nil
}

// ikev2SpecFromReq 构造 IKEv2 服务端规格。
//
// 与 OpenVPN 的取舍：IKEv2 走 **PSK**，不需要 CA/证书；客户端只需
// "服务器地址 + 自己的 identity + 预共享密钥"三项，手机端体验最好。
// 默认密钥（spec.PSK）可选：留空时只认每个对端各自的密钥。
func (s *Server) ikev2SpecFromReq(role domain.Role, raw json.RawMessage) (domain.Spec, error) {
	if role != domain.RoleServer {
		return nil, errors.New("IKEv2 客户端请用系统自带客户端（Windows/iOS/Android 原生支持），本面板只做服务端")
	}
	var sp struct {
		LocalID       string   `json:"local_id"`
		PoolCIDR      string   `json:"pool_cidr"`
		LocalNetworks []string `json:"local_networks"`
		DNS           []string `json:"dns"`
		Proposal      string   `json:"proposal"`
		PSK           string   `json:"psk"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &sp); err != nil {
			return nil, err
		}
	}
	pool := netip.MustParsePrefix("10.20.0.0/24")
	if strings.TrimSpace(sp.PoolCIDR) != "" {
		pf, err := netip.ParsePrefix(strings.TrimSpace(sp.PoolCIDR))
		if err != nil {
			return nil, fmt.Errorf("pool_cidr: %w", err)
		}
		pool = pf
	}
	var nets []netip.Prefix
	for _, n := range sp.LocalNetworks {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		pf, err := netip.ParsePrefix(n)
		if err != nil {
			return nil, fmt.Errorf("local_networks: %w", err)
		}
		nets = append(nets, pf)
	}
	dns, err := parseOptionalAddrs(sp.DNS)
	if err != nil {
		return nil, fmt.Errorf("dns: %w", err)
	}
	return domain.IKEv2ServerSpec{
		LocalID: strings.TrimSpace(sp.LocalID), PoolCIDR: pool,
		LocalNetworks: nets, DNS: dns, Proposal: strings.TrimSpace(sp.Proposal),
		PSK: strings.TrimSpace(sp.PSK),
	}, nil
}

// decodeOpenVPNCerts 从上一代 spec 的 JSON 里取回四件证书材料。
func decodeOpenVPNCerts(blob string) ([5]string, bool) {
	var out [5]string
	if strings.TrimSpace(blob) == "" {
		return out, false
	}
	var prev domain.OpenVPNServerSpec
	if err := json.Unmarshal([]byte(blob), &prev); err != nil {
		return out, false
	}
	out = [5]string{prev.CAKeyPEM, prev.CACertPEM, prev.ServerCertPEM, prev.ServerKeyPEM, prev.TLSCryptKey}
	return out, out[0] != ""
}

func (s *Server) handleCreateProfile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req createProfileReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBody)).Decode(&req); err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		WriteErr(w, http.StatusBadRequest, "NAME_REQUIRED", "请填写实例名称", "")
		return
	}
	spec, err := s.specFromReq(req.Protocol, req.Role, req.Spec, "")
	if err != nil {
		writeIssues(w, http.StatusUnprocessableEntity, specIssues(err))
		return
	}
	if iss := spec.Validate(); domain.HasErrors(iss) {
		writeIssues(w, http.StatusUnprocessableEntity, iss)
		return
	}
	if s.d.Sealer == nil {
		writeMappedErr(w, errSealerMissing, http.StatusInternalServerError, "INTERNAL", "创建实例失败")
		return
	}

	id, err := newProfileID()
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "生成实例 ID 失败", "")
		return
	}
	idx, err := s.d.Store.AllocateIdx(ctx, id)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "ALLOCATE_FAILED", "分配隧道编号失败")
		return
	}

	now := s.d.Now().UTC()
	p := &domain.Profile{
		ID: id, Name: req.Name, Protocol: domain.Protocol(req.Protocol), Role: domain.Role(req.Role),
		Spec: spec, State: domain.StateDraft, TableID: idx,
		Iface:     ifaceNameFor(domain.Protocol(req.Protocol), idx),
		Mark:      wireguardMark(idx),
		CreatedAt: now, UpdatedAt: now,
	}
	encoded, err := domain.EncodeSpec(p.Protocol, p.Role, spec)
	if err != nil {
		_ = s.d.Store.ReleaseIdx(ctx, id)
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "规格编码失败", "")
		return
	}
	sealed, err := s.d.Sealer.Seal(encoded)
	if err != nil {
		_ = s.d.Store.ReleaseIdx(ctx, id)
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "规格封存失败", "")
		return
	}
	// spec_meta 只放**非敏感**摘要（iface / 编号）：它会在列表页被直接读出来。
	meta, _ := json.Marshal(map[string]any{"iface": p.Iface, "table_id": p.TableID})
	if err := s.d.Store.CreateProfile(ctx, p, sealed, string(meta)); err != nil {
		// 名字冲突等失败场景下归还编号，避免编号被一次失败的创建永久吃掉。
		_ = s.d.Store.ReleaseIdx(ctx, id)
		writeMappedErr(w, err, http.StatusInternalServerError, "CREATE_FAILED", "创建实例失败")
		return
	}
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "profile.created", ProfileID: p.ID,
		Message: "创建实例 " + p.Name, Actor: s.clientIP(r)})

	resp := map[string]any{
		"id": p.ID, "name": p.Name, "iface": p.Iface, "table_id": p.TableID, "mark": p.Mark,
		"state": p.State,
	}
	plan, perr := s.buildPlan(ctx, p)
	if perr != nil {
		// 实例已经建好了：不能因为"还没法生成计划"就回 500 让用户以为没建成。
		// 如实回 201 + 一条 warning，前端提示"该实例暂时无法生成计划"。
		resp["issues"] = redactIssues([]domain.Issue{{
			Field: "spec", Code: "PLAN_FAILED", Severity: domain.SeverityWarning,
			Message: "实例已创建，但暂时无法生成变更计划", Hint: safeErr(perr),
		}})
		WriteJSON(w, http.StatusCreated, resp)
		return
	}
	resp["plan"] = map[string]any{"hash": plan.Hash}
	WriteJSON(w, http.StatusCreated, resp)
}

// wireguardMark 返回实例的 fwmark。数值与算式只在 internal/domain/marks.go 定义
// （mark = 0x5600|idx），本处不再自带一份 0x5600 —— 三处各写一遍正是规则漂移的来源。
func wireguardMark(idx int) uint32 { return domain.MarkFor(idx) }

// loadProfile 读取实例元数据，并用 Store.LoadProfileSpec 解封 + 校验规格。
//
// 为什么必须走 LoadProfileSpec：它内部是 DecodeSpecValidated（解封→解码→Validate），
// 裸 DecodeSpec 会放过"解开了但规格非法"的密文，让上层拿一份不可用的配置去 apply。
//
// 三种错误出口对上层含义不同，因此这里用哨兵错误区分：
//   - store.ErrNotFound → 404；
//   - errSpecCorrupt（密文坏 / 解码失败 / 校验不过）→ 500，要人工介入；
//   - 其它 → 500。
func (s *Server) loadProfile(r *http.Request) (*domain.Profile, error) {
	id := r.PathValue("id")
	p, _, _, err := s.d.Store.GetProfile(r.Context(), id)
	if err != nil {
		return nil, err
	}
	spec, iss, err := s.d.Store.LoadProfileSpec(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrNoSealer) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", errSpecCorrupt, err)
	}
	if spec == nil {
		return nil, fmt.Errorf("%w: 已存规格未通过校验（%s）", errSpecCorrupt, firstIssueText(iss))
	}
	p.Spec = spec
	return p, nil
}

// firstIssueText 取第一条 error 级 issue 的可读描述（不参与任何密钥内容）。
func firstIssueText(iss []domain.Issue) string {
	for _, i := range iss {
		if i.Severity == domain.SeverityError {
			if i.Field == "" {
				return i.Code + ": " + i.Message
			}
			return i.Field + ": " + i.Message
		}
	}
	return "no error issue"
}

// peersForPlan 取该实例的对端，并把 PSK 解出来。
//
// 必须解密：服务端配置里每个 [Peer] 的 PresharedKey 要和客户端那份一致，
// 否则握手直接失败。ListPeers 刻意不返回 PSK 密文（列表页用不到），所以这里
// 逐个 GetPeer 取密文再 Open。明文 PSK 只活在本次请求的栈上，不进响应/日志/事件。
func (s *Server) peersForPlan(ctx context.Context, profileID string) ([]domain.Peer, error) {
	list, err := s.d.Store.ListPeers(ctx, profileID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.Peer, 0, len(list))
	for _, p := range list {
		// 已吊销/已停用的对端不会进配置，无需解密。
		if p.RevokedAt != nil || !p.Enabled {
			out = append(out, *p)
			continue
		}
		_, sealed, err := s.d.Store.GetPeer(ctx, profileID, p.ID)
		if err != nil {
			return nil, err
		}
		if len(sealed) == 0 {
			out = append(out, *p)
			continue
		}
		if s.d.Sealer == nil {
			return nil, errSealerMissing
		}
		plain, err := s.d.Sealer.Open(sealed)
		if err != nil {
			return nil, fmt.Errorf("%w: 对端 %s: %v", errPeerSecretCorrupt, p.ID, err)
		}
		cp := *p
		cp.PresharedKey = string(plain)
		out = append(out, cp)
	}
	return out, nil
}

// buildPlan 是对外 handler 唯一的"生成计划"入口：先取对端（含解密的 PSK），再交给 Applier。
//
// 所有路径（create 的预计划、/plan、/apply、enable）都必须走这里，plan_hash 才可能
// 在同一份状态下保持稳定 —— 否则用户先 /plan 再 /apply 会莫名拿到 409。
func (s *Server) buildPlan(ctx context.Context, p *domain.Profile) (control.Plan, error) {
	peers, err := s.peersForPlan(ctx, p.ID)
	if err != nil {
		return control.Plan{}, err
	}
	return s.d.Applier.BuildPlan(planProfile(p), peers)
}

// syncPrevSiteCIDRsFromPlan 把"本代真的铺了哪些站点网段"写回 spec.PrevSiteCIDRs。
//
// 为什么必须落库：站点主表路由的撤销依赖 `spec.PrevSiteCIDRs`（"上一代有、本代没有"
// 的网段要 `ip route del`）。这份历史若只活在内存里，下一次进程重启/下一代 apply 就再也
// 拿不到它 —— 陈旧路由会把整个远端网段吸进一个不再有对端的隧道（黑洞，现象是
// "远端局域网访问超时"）。
//
// **数据来源是刚装载/重放的那份 plan，不是二次读库**（F2）：并发改对端时，二次
// `peersForPlan` 读到的可能是"下一份"对端集合，于是历史记下的网段既没铺过、
// 也会漏掉真正铺过的那些 —— 下一代撤销就会去删一条从未存在的路由，而真正的
// 陈旧路由永远没人管。plan 是**这一次真的执行过的东西**，只有它是可信的。
//
// 三个边界：
//   - 只对**服务端**规格有意义（客户端不铺站点路由，M1）；
//   - 内容没变就不重写（避免每次 apply 都重新封存 spec_enc、平白改写 updated_at）；
//   - 回写失败**不撤销已经生效的变更**（内核已经改完了，再动只会更糟），
//     但必须让调用方能把失败透出去（history_persisted=false + 事件），
//     否则用户永远不知道"历史没记住"这件事。
func (s *Server) syncPrevSiteCIDRsFromPlan(ctx context.Context, p *domain.Profile, plan control.Plan) (bool, error) {
	srv, ok := p.Spec.(domain.WGServerSpec)
	if !ok {
		return true, nil // 客户端实例没有站点路由，历史与之一致（空）
	}
	cur := siteCIDRsFromPlan(plan.Artifacts.Commands)
	if samePrefixes(srv.PrevSiteCIDRs, cur) {
		return true, nil
	}
	if s.d.Sealer == nil {
		return false, s.failHistoryPersist(ctx, p, errSealerMissing)
	}
	srv.PrevSiteCIDRs = cur
	encoded, err := domain.EncodeSpec(p.Protocol, p.Role, srv)
	if err != nil {
		return false, s.failHistoryPersist(ctx, p, err)
	}
	sealed, err := s.d.Sealer.Seal(encoded)
	if err != nil {
		return false, s.failHistoryPersist(ctx, p, err)
	}
	// meta/idx 传空/0 = "这次不改分配结果"（store.UpdateProfileFields 的保护性语义）。
	if err := historyWrite(ctx, s.d.Store, p.ID, sealed, p.Generation, p.TableID); err != nil {
		return false, s.failHistoryPersist(ctx, p, err)
	}
	p.Spec = srv
	return true, nil
}

// failHistoryPersist 记录一次"站点网段历史没能回写"并返回可透出的错误。
//
// 事件用 `router.history_persist_failed`（severity=warning）：它是**长期**问题
// （下一代撤销会失效），不是一次请求的偶发噪声，所以必须能被事件流/审计查到。
func (s *Server) failHistoryPersist(ctx context.Context, p *domain.Profile, err error) error {
	text := safeErr(err)
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "router.history_persist_failed",
		Severity: "warning", ProfileID: p.ID,
		Message: "站点网段历史未能回写（下一代撤销可能失效）", Detail: text})
	return errors.New(text)
}

// historyWrite 是"把封存后的规格写回库"的唯一落点（单测可替换以注入失败）。
//
// 为什么抽成变量：回写失败这条分支必须能被**真实**触发，否则只能靠"关库"这种会
// 污染其它断言的极端手段（F4 要求响应里有 history_persisted 字段，就必须有测试钉住它）。
var historyWrite = func(ctx context.Context, st *store.Store, id string, sealed []byte, gen int64, tableID int) error {
	return st.UpdateProfileFields(ctx, id, sealed, "", gen, "", tableID, 0)
}

// siteCIDRsFromPlan 从**已装载的计划**里反解"本代铺到 main 表的站点网段"。
//
// argv 形状由 driver/wireguard.SiteRoutes 决定（`ip -4 route replace <cidr> dev <iface>
// table main`，黄金文件 wg_server_s2s.conf 钉住）；这里只认"replace + table main"，
// del 命令不参与 —— 历史要记的是**本代还在用的**集合（撤销靠 prev − cur 计算）。
//
// 为什么不用 peers 再算一遍：见 syncPrevSiteCIDRsFromPlan 的 F2 说明。
func siteCIDRsFromPlan(cmds []exec.Command) []netip.Prefix {
	var out []netip.Prefix
	for _, c := range cmds {
		a := c.Argv
		if len(a) < 9 || a[2] != "route" || a[3] != "replace" || a[7] != "table" || a[8] != "main" {
			continue
		}
		p, err := netip.ParsePrefix(a[4])
		if err != nil || !p.Addr().Is4() || p.Bits() >= 32 {
			continue
		}
		out = append(out, p.Masked())
	}
	return domain.MergeCIDRs(out)
}

// samePrefixes 报告两组前缀是否等价（按字符串比：值相同即可，顺序无关由 MergeCIDRs 保证）。
func samePrefixes(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Masked() != b[i].Masked() {
			return false
		}
	}
	return true
}

// historyFields 把回写结果填进响应体（F4：业务已生效 → HTTP 仍 200，但必须能判别）。
func historyFields(resp map[string]any, persisted bool, err error) {
	resp["history_persisted"] = persisted
	if err != nil {
		resp["history_error"] = safeErr(err)
	}
}

// planProfile 返回用于生成计划的实例副本。
//
// 唯一的改写是 **Generation**：驱动用 `p.Generation == 0` 判断 "wg-quick up（建接口）"
// 还是 "wg syncconf（热更新已有接口）"。而 Generation 是只增的记账值，Stop 之后并不归零
// —— 于是"停用 → 启用"会拿着 syncconf 去改一个已经不存在的接口，必然失败。
// 这里按**接口是否应该存在**判断：
//
//	draft（从未应用）/ down（已停用） → 0，走 wg-quick up；
//	up / degraded / failed            → 保持原值（接口通常还在，syncconf 才对）。
//
// 改编 instance 的 Generation 不进库：它是"这次怎么执行"的决策，不是状态本身。
func planProfile(p *domain.Profile) domain.Profile {
	cp := *p
	if cp.State == domain.StateDraft || cp.State == domain.StateDown {
		cp.Generation = 0
	}
	return cp
}

// publicProfile 是实例的对外表示。withSpec=true 时附带**只有非敏感字段**的 spec。
//
// 硬约束：私钥/PSK/任何密钥材料一律不出现在响应里。列表页连 spec 都不带
// （列表只需要名字与状态，多给一个字段就是多一处泄露面）。
func publicProfile(p *domain.Profile, withSpec bool) map[string]any {
	out := map[string]any{
		"id": p.ID, "name": p.Name, "protocol": p.Protocol, "role": p.Role,
		"enabled": p.Enabled, "iface": p.Iface, "table_id": p.TableID, "mark": p.Mark,
		"state": p.State, "state_reason": p.StateReason, "last_error": p.LastError,
		"generation": p.Generation, "created_at": p.CreatedAt, "updated_at": p.UpdatedAt,
	}
	if withSpec {
		out["spec"] = publicSpec(p.Spec)
	}
	return out
}

// publicSpec 只回显非敏感字段：私钥、预共享密钥一律不出。
func publicSpec(sp domain.Spec) map[string]any {
	switch v := sp.(type) {
	case domain.WGServerSpec:
		return map[string]any{
			"listen_port": v.ListenPort, "address": v.Address.String(), "mtu": v.MTU,
			"dns": v.DNS, "no_masquerade": v.NoMasquerade,
		}
	case domain.WGClientSpec:
		return map[string]any{
			"address": v.Address.String(), "mtu": v.MTU, "endpoint": v.Endpoint,
			"peer_public_key": v.PeerPublicKey, "mode": v.Mode, "keepalive": v.Keepalive,
			"split_cidrs": v.SplitCIDRs, "dns": v.DNS,
		}
	}
	return map[string]any{}
}

func (s *Server) handleGetProfile(w http.ResponseWriter, r *http.Request) {
	p, err := s.loadProfile(r)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "LOAD_FAILED", "读取实例失败")
		return
	}
	WriteJSON(w, http.StatusOK, publicProfile(p, true))
}

// privateKeyOf 取出规格里的私钥（只在本进程内用于"沿用旧钥"，绝不外传）。
// privateKeyOf 返回"PATCH 时必须沿用、绝不能重新生成"的材料。
//
//   - WireGuard：私钥（换钥 = 所有对端掉线）；
//   - OpenVPN server：CA/服务端证书/私钥/tls-crypt（换 CA = 所有已发 .ovpn 失效）。
//
// OpenVPN 的四件材料装成 JSON 字符串随 keepPrivateKey 传递，避免再加一个参数。
func privateKeyOf(sp domain.Spec) string {
	switch v := sp.(type) {
	case domain.WGServerSpec:
		return v.PrivateKey
	case domain.WGClientSpec:
		return v.PrivateKey
	case domain.OpenVPNServerSpec:
		blob, err := json.Marshal(map[string]string{
			"ca_key_pem": v.CAKeyPEM, "ca_cert_pem": v.CACertPEM,
			"server_cert_pem": v.ServerCertPEM,
			"server_key_pem":  v.ServerKeyPEM, "tls_crypt_key": v.TLSCryptKey,
		})
		if err != nil {
			return ""
		}
		return string(blob)
	}
	return ""
}

// handleUpdateProfile 只允许修改**规格**（PATCH /profiles/{id}）。
//
// 为什么必须有这条路由：store 没有改名入口（UpdateProfileFields 只碰 spec 与分配列），
// 而"删除+重建"会永久吃掉一个隧道编号（编号不回收，上限 254）。没有"改规格"的通道，
// 用户改一次 MTU 就得烧掉一个编号 —— 那不是可用产品。
//
// 两条硬约束：
//   - 请求里没给 private_key 时**沿用原私钥**。重新生成会把所有已发出的客户端配置
//     一次踢下线（它们认的是旧服务端公钥）。
//   - 改名在 P1 明确拒绝（422 NAME_IMMUTABLE），而不是静默忽略。
//
// 状态语义：只有"正在运行"的实例会因为规格变更变成 degraded（跑的不是最新配置）；
// draft/down/failed 如实保持 —— 不编造一个更好看的状态。
func (s *Server) handleUpdateProfile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.loadProfile(r)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "LOAD_FAILED", "读取实例失败")
		return
	}
	var req struct {
		Name string          `json:"name"`
		Spec json.RawMessage `json:"spec"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBody)).Decode(&req); err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return
	}
	if n := strings.TrimSpace(req.Name); n != "" && n != p.Name {
		WriteErr(w, http.StatusUnprocessableEntity, "NAME_IMMUTABLE", "P1 不支持修改实例名称",
			"隧道编号与配置路径都按实例固定分配，改名请删除后重建（会占用新编号）")
		return
	}
	if len(req.Spec) == 0 {
		WriteErr(w, http.StatusBadRequest, "SPEC_REQUIRED", "请提供 spec", "")
		return
	}
	// 私钥不可通过 PATCH 更换：换钥等于让所有已发出的客户端配置立刻失效
	// （它们认的是旧服务端公钥）。这里 fail-closed，而不是"收到了就静默换上"。
	var privProbe struct {
		PrivateKey json.RawMessage `json:"private_key"`
	}
	if err := json.Unmarshal(req.Spec, &privProbe); err == nil && privProbe.PrivateKey != nil {
		WriteErr(w, http.StatusUnprocessableEntity, "PRIVATE_KEY_IMMUTABLE",
			"不能通过修改实例更换服务端密钥",
			"更换服务端密钥请新建实例；密钥轮换功能在 P1.1")
		return
	}
	if s.d.Sealer == nil {
		writeMappedErr(w, errSealerMissing, http.StatusInternalServerError, "INTERNAL", "更新实例失败")
		return
	}
	spec, err := s.specFromReq(string(p.Protocol), string(p.Role), req.Spec, privateKeyOf(p.Spec))
	if err != nil {
		writeIssues(w, http.StatusUnprocessableEntity, specIssues(err))
		return
	}
	if iss := spec.Validate(); domain.HasErrors(iss) {
		writeIssues(w, http.StatusUnprocessableEntity, iss)
		return
	}
	// 保留上一代站点网段历史：它是"撤销陈旧主表路由"的唯一依据，一次改 MTU 不能把它抹掉
	// （抹掉之后那些 `route replace <cidr> dev fnv-*` 就再也没人负责删了）。
	if oldSrv, ok := p.Spec.(domain.WGServerSpec); ok {
		if newSrv, isSrv := spec.(domain.WGServerSpec); isSrv {
			newSrv.PrevSiteCIDRs = oldSrv.PrevSiteCIDRs
			spec = newSrv
		}
	}
	encoded, err := domain.EncodeSpec(p.Protocol, p.Role, spec)
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "规格编码失败", "")
		return
	}
	sealed, err := s.d.Sealer.Seal(encoded)
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "规格封存失败", "")
		return
	}
	// meta/idx 传空/0 表示"这次不改分配结果"（见 store.UpdateProfileFields 的保护性语义）。
	if err := s.d.Store.UpdateProfileFields(ctx, p.ID, sealed, "", p.Generation, "", p.TableID, 0); err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "UPDATE_FAILED", "保存实例规格失败")
		return
	}
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "profile.spec_updated", ProfileID: p.ID,
		Message: "修改实例规格 " + p.Name, Actor: s.clientIP(r)})
	p.Spec = spec
	if p.State == domain.StateUp {
		if err := s.d.Store.UpdateProfileState(ctx, p.ID, domain.StateDegraded, "规格已修改，尚未应用", ""); err == nil {
			p.State = domain.StateDegraded
		}
	}

	resp := map[string]any{"id": p.ID, "name": p.Name, "state": p.State, "generation": p.Generation}
	if plan, perr := s.buildPlan(ctx, p); perr != nil {
		resp["issues"] = redactIssues([]domain.Issue{{
			Field: "spec", Code: "PLAN_FAILED", Severity: domain.SeverityWarning,
			Message: "规格已保存，但暂时无法生成变更计划", Hint: safeErr(perr),
		}})
	} else {
		resp["plan"] = map[string]any{"hash": plan.Hash}
	}
	WriteJSON(w, http.StatusOK, resp)
}

// handleProfileStatus 返回该实例的实测状态。
//
// Collect 的契约：err != nil 表示**我们没拿到可信观测**（命令跑不起来/非零退出），
// 此时 Status 里的 Unobserved=true 而不是 Present=false。所以必须先看 err，绝不能
// 把 err 吞掉再读 Present —— 那等于把"没看见"报成"不存在"。
func (s *Server) handleProfileStatus(w http.ResponseWriter, r *http.Request) {
	p, err := s.loadProfile(r)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "LOAD_FAILED", "读取实例失败")
		return
	}
	iface := p.Iface
	if iface == "" && p.TableID > 0 {
		iface = p.Iface
		if iface == "" {
			iface = ifaceNameFor(p.Protocol, p.TableID)
		}
	}
	// 协议分派：WireGuard 读内核，OpenVPN 读 pidfile/状态文件，IKEv2 查 swanctl。
	if p.Protocol == domain.ProtoOpenVPN {
		st := probe.CollectOpenVPN(openvpn.PidPath(p.ID), openvpn.StatusPath(p.ID))
		WriteJSON(w, http.StatusOK, map[string]any{"profile_id": p.ID, "state": p.State, "probe": st})
		return
	}
	if p.Protocol == domain.ProtoIKEv2 {
		st := probe.CollectIKEv2(r.Context(), s.d.Exec, "fnv-"+p.ID)
		WriteJSON(w, http.StatusOK, map[string]any{"profile_id": p.ID, "state": p.State, "probe": st})
		return
	}
	st, perr := probe.NewWireGuard(s.d.Exec).Collect(r.Context(), iface)
	if perr != nil {
		WriteErr(w, http.StatusBadGateway, "PROBE_UNKNOWN", "无法获取隧道状态", safeErr(perr))
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"profile_id": p.ID, "state": p.State, "probe": st,
	})
}

// planView 是计划的对外摘要：只有哈希、文件元信息与 argv。
//
// 刻意不回文件内容：.conf 里就是私钥。
func planView(plan control.Plan) map[string]any {
	files := make([]map[string]any, 0, len(plan.Artifacts.Files))
	for _, f := range plan.Artifacts.Files {
		files = append(files, map[string]any{"path": f.Path, "bytes": len(f.Data), "mode": uint32(f.Mode.Perm())})
	}
	cmds := make([][]string, 0, len(plan.Artifacts.Commands))
	for _, c := range plan.Artifacts.Commands {
		cmds = append(cmds, c.Argv)
	}
	return map[string]any{
		"profile_id": plan.ProfileID, "hash": plan.Hash,
		"files": files, "commands": cmds, "warnings": plan.Artifacts.Warnings,
	}
}

func (s *Server) handlePlanProfile(w http.ResponseWriter, r *http.Request) {
	p, err := s.loadProfile(r)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "LOAD_FAILED", "读取实例失败")
		return
	}
	plan, err := s.buildPlan(r.Context(), p)
	if err != nil {
		writeMappedErr(w, err, http.StatusUnprocessableEntity, "PLAN_FAILED", "生成变更计划失败")
		return
	}
	WriteJSON(w, http.StatusOK, planView(plan))
}

func (s *Server) handleApplyProfile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.loadProfile(r)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "LOAD_FAILED", "读取实例失败")
		return
	}
	var req struct {
		PlanHash string `json:"plan_hash"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return
	}
	plan, err := s.buildPlan(ctx, p)
	if err != nil {
		writeMappedErr(w, err, http.StatusUnprocessableEntity, "PLAN_FAILED", "生成变更计划失败")
		return
	}
	// plan_hash 校验是硬约束：用户看到的是 A，执行的必须是 A。不匹配就是 409，
	// 绝不"将就着执行一个更新的计划"。
	if req.PlanHash != plan.Hash {
		WriteErr(w, http.StatusConflict, "PLAN_STALE", "配置已变化，计划已过期", "请重新预览后再应用")
		return
	}
	if err := s.d.Applier.Apply(ctx, plan); err != nil {
		s.handleApplyFailure(w, r, p, err)
		return
	}
	// 站点网段历史（撤销陈旧路由的唯一依据）只在**成功落地之后**才更新，
	// 且数据来自**刚装载的这份 plan**（不二次读库，见 syncPrevSiteCIDRsFromPlan 的 F2 说明）。
	historyOK, historyErr := s.syncPrevSiteCIDRsFromPlan(ctx, p, plan)
	gen := p.Generation + 1
	if err := s.d.Store.BumpGeneration(ctx, p.ID, gen); err != nil {
		// 已经生效了：如实报告"应用成功但记账失败"，不要回滚真实变更。
		_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "profile.generation_bump_failed", Severity: "warn",
			ProfileID: p.ID, Message: "应用成功但代际推进失败", Detail: safeErr(err), Actor: s.clientIP(r)})
	}
	_ = s.d.Store.UpdateProfileState(ctx, p.ID, domain.StateUp, "", "")
	// 应用成功 = 正在运行：enabled 必须同步（它是对外可见的"是否启用"）。
	_ = s.d.Store.SetProfileEnabled(ctx, p.ID, true)
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "profile.state_changed", ProfileID: p.ID,
		Message: "应用成功，进入 up", Detail: "hash=" + plan.Hash, Actor: s.clientIP(r)})
	resp := map[string]any{"hash": plan.Hash, "generation": gen, "state": domain.StateUp}
	historyFields(resp, historyOK, historyErr)
	WriteJSON(w, http.StatusOK, resp)
}

// handleApplyFailure 处理"计划执行失败"这条路径：**先真的回滚**，再按回滚结果回话。
//
// 为什么回滚是安全的（review 过 control 的语义）：Apply **先固化上一代快照、再写新文件**，
// 失败时不提交 applied/last，所以此时 Rollback 恢复的正是"最后一次成功的那一代"——
// 也就是"失败即回到上一良好状态"，不会降级到更早的某一代。
//
// 为什么不能只把状态标成 failed：Applier 的失败契约是"磁盘可能已经是新配置、
// 内核没跟上"（错误串带 `files written; runtime command failed`）。只改状态会让
// 磁盘停在一份从未生效的配置上，而 UI 显示"失败"——下一次回滚/重试就更难推理。
// 因此这里先调 Rollback 把磁盘与内核都换回上一代，两种结果用**不同的 code**：
//
//	APPLY_ROLLED_BACK (502)   已复原，用户可以直接重试；
//	APPLY_ROLLBACK_FAILED (503) 没复原，需要人工介入（detail 里带两次错误摘要）。
func (s *Server) handleApplyFailure(w http.ResponseWriter, r *http.Request, p *domain.Profile, applyErr error) {
	ctx := r.Context()
	// 快照状态损坏不是"命令失败"：回滚同样依赖那份状态，再滚一次只会把问题
	// 说成"回滚失败"。这里如实报 500，把运维动作指向"查磁盘或重建实例"。
	if errors.Is(applyErr, control.ErrSnapshotCorrupt) {
		_ = s.d.Store.UpdateProfileState(ctx, p.ID, domain.StateFailed, "快照状态损坏，请回滚或重建实例", safeErr(applyErr))
		_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "profile.apply_failed", Severity: "error",
			ProfileID: p.ID, Message: "应用失败：快照状态损坏", Detail: safeErr(applyErr), Actor: s.clientIP(r)})
		writeMappedErr(w, applyErr, http.StatusInternalServerError, "SNAPSHOT_CORRUPT", "快照状态损坏，请回滚或重建实例")
		return
	}
	prev, rbErr := s.d.Applier.Rollback(ctx, p.ID)
	// 两次错误都要打码后再外传：命令失败时 stderr 可能回显了配置行（含私钥）。
	applyText, rbText := safeErr(applyErr), safeErr(rbErr)
	if rbErr == nil {
		_ = s.d.Store.UpdateProfileState(ctx, p.ID, domain.StateDegraded,
			"上次应用失败，已回滚到上一代", applyText)
		_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "profile.apply_failed_rolled_back", Severity: "error",
			ProfileID: p.ID, Message: "应用失败，已回滚到 " + shortHash(prev.Hash),
			Detail: applyText, Actor: s.clientIP(r)})
		WriteErr(w, http.StatusBadGateway, "APPLY_ROLLED_BACK", "应用失败，已回滚到上一代配置", applyText)
		return
	}
	detail := fmt.Sprintf("apply: %s；rollback: %s", applyText, rbText)
	_ = s.d.Store.UpdateProfileState(ctx, p.ID, domain.StateFailed, "应用失败且回滚失败，需人工介入", detail)
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "profile.apply_failed", Severity: "error",
		ProfileID: p.ID, Message: "应用失败且回滚失败，需人工介入", Detail: detail, Actor: s.clientIP(r)})
	WriteErr(w, http.StatusServiceUnavailable, "APPLY_ROLLBACK_FAILED", "应用失败且回滚失败，需人工介入", detail)
}

func (s *Server) handleEnableProfile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.loadProfile(r)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "LOAD_FAILED", "读取实例失败")
		return
	}
	plan, err := s.buildPlan(ctx, p)
	if err != nil {
		writeMappedErr(w, err, http.StatusUnprocessableEntity, "PLAN_FAILED", "生成变更计划失败")
		return
	}
	if err := s.d.Applier.Apply(ctx, plan); err != nil {
		s.handleApplyFailure(w, r, p, err)
		return
	}
	historyOK, historyErr := s.syncPrevSiteCIDRsFromPlan(ctx, p, plan)
	gen := p.Generation + 1
	_ = s.d.Store.BumpGeneration(ctx, p.ID, gen)
	_ = s.d.Store.UpdateProfileState(ctx, p.ID, domain.StateUp, "", "")
	_ = s.d.Store.SetProfileEnabled(ctx, p.ID, true)
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "profile.enabled", ProfileID: p.ID,
		Message: "启用实例", Detail: "hash=" + plan.Hash, Actor: s.clientIP(r)})
	resp := map[string]any{"state": domain.StateUp, "hash": plan.Hash, "generation": gen}
	historyFields(resp, historyOK, historyErr)
	WriteJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDisableProfile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.loadProfile(r)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "LOAD_FAILED", "读取实例失败")
		return
	}
	// draft（从未应用）与 down（已经停了）都没有接口可停。control.Stop 在 P1 是
	// 无条件 `wg-quick down`，对着不存在的接口跑只会换来一个 500 级别的 502 和噪音；
	// 而"停止"本身必须是幂等的（用户会连点、脚本会重试）。
	if p.State != domain.StateDraft && p.State != domain.StateDown {
		if err := s.d.Applier.Stop(ctx, *p); err != nil {
			writeMappedErr(w, err, http.StatusBadGateway, "STOP_FAILED", "停止失败")
			return
		}
	}
	_ = s.d.Store.UpdateProfileState(ctx, p.ID, domain.StateDown, "", "")
	_ = s.d.Store.SetProfileEnabled(ctx, p.ID, false)
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "profile.disabled", ProfileID: p.ID,
		Message: "停用实例", Actor: s.clientIP(r)})
	WriteJSON(w, http.StatusOK, map[string]any{"state": domain.StateDown})
}

// handleDeleteProfile 删除实例（DELETE /profiles/{id}）。
//
// 顺序不可换：
//  1. **先停接口**（仅运行中的实例）：库行一删，接口就再没有主人了 —— 配置路径按实例
//     ID 走，留着它只能靠人工 `wg-quick down` 收尾，那是"删除"最不该留下的尾巴；
//  2. **删库**：不存在 → 404（不把"没删到任何行"说成成功）；
//  3. **归还编号**：ReleaseIdx 只把该行标记为 released —— 编号**不回收**，released 行
//     永久占位，所以它绝不会被再分配给另一个实例（见 store.AllocateIdx 的语义）；
//  4. **审计** profile.deleted：删除不可撤销，必须可归因。
//
// 刻意**不走** loadProfile：它要解封规格，而规格损坏的实例恰恰最需要被删掉。
// 删除是坏实例的逃生路径，不能被解密失败堵死（TableID 从元数据就能拿到）。
func (s *Server) handleDeleteProfile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _, _, err := s.d.Store.GetProfile(ctx, r.PathValue("id"))
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "LOAD_FAILED", "读取实例失败")
		return
	}
	// 与 disable 同一条判据：draft（从未应用）/down（已经停了）没有接口可停。
	if p.State != domain.StateDraft && p.State != domain.StateDown {
		if err := s.d.Applier.Stop(ctx, *p); err != nil {
			// 停不下来就不删：否则接口会带着一份已无主的配置继续跑。
			writeMappedErr(w, err, http.StatusBadGateway, "STOP_FAILED", "停止失败，未删除实例")
			return
		}
	}
	if err := s.d.Store.DeleteProfile(ctx, p.ID); err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "DELETE_FAILED", "删除实例失败")
		return
	}
	// 归还编号：失败不影响"已删除"这一事实（编号至多继续保持占用），但要留痕。
	if err := s.d.Store.ReleaseIdx(ctx, p.ID); err != nil {
		_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "profile.idx_release_failed", Severity: "warn",
			ProfileID: p.ID, Message: "实例已删除但编号未能标记释放", Detail: safeErr(err), Actor: s.clientIP(r)})
	}
	// 清理孤儿快照：<snapRoot>/<profileID> 里是历史代配置（含私钥，0600），实例已经
	// 删掉了，它们再没有任何读路径 —— 长期滞留就是一份不必要的密钥材料暴露面。
	// 走 Executor（副作用一律经它）而不是直接 os.RemoveAll：权限/沙箱/审计的口径统一。
	// 失败**不阻断**删除（库行已经删掉，回滚删除比留一份孤儿快照危险得多），
	// 但必须留 warning 事件 —— 静默失败等于让密钥材料无痕迹地留在盘上。
	if snapDir, sderr := s.d.Applier.SnapshotDir(p.ID); sderr != nil {
		_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "profile.snapshot_cleanup_failed", Severity: "warning",
			ProfileID: p.ID, Message: "实例已删除，但快照目录无法定位，未清理", Detail: safeErr(sderr), Actor: s.clientIP(r)})
	} else if _, rerr := s.d.Exec.RemovePath(ctx, snapDir, true); rerr != nil {
		_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "profile.snapshot_cleanup_failed", Severity: "warning",
			ProfileID: p.ID, Message: "实例已删除，但快照目录清理失败（含旧配置，请人工确认）",
			Detail: snapDir + ": " + safeErr(rerr), Actor: s.clientIP(r)})
	}

	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "profile.deleted", ProfileID: p.ID,
		Message: "删除实例 " + p.Name, Detail: fmt.Sprintf("table_id=%d", p.TableID), Actor: s.clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRollbackProfile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.loadProfile(r)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "LOAD_FAILED", "读取实例失败")
		return
	}
	prev, err := s.d.Applier.Rollback(ctx, p.ID)
	if err != nil {
		// ErrNoSnapshot→409、ErrSnapshotCorrupt→500、其余（命令失败）→502。
		writeMappedErr(w, err, http.StatusBadGateway, "ROLLBACK_FAILED", "回滚失败")
		return
	}
	// F1：回滚重放的是旧计划，main 表里的站点路由随之变回**那一代**的集合。
	// 历史若不跟着回写，prev 就比实际状态"新"一代：恢复回来的旧网段永远撤不掉
	// （应撤未撤 = 黑洞），这正是约束 3 要防的东西。数据同样取自**被重放的 plan**。
	historyOK, historyErr := s.syncPrevSiteCIDRsFromPlan(ctx, p, prev)
	_ = s.d.Store.UpdateProfileState(ctx, p.ID, domain.StateUp, "已回滚到 "+shortHash(prev.Hash), "")
	// 回滚把接口带回 up（syncconf 热更新或 wg-quick up 重建），enabled 必须跟着回到 true：
	// state=up 而 enabled=false 就是同一事实的两种说法，用户无从判断哪个是真的。
	_ = s.d.Store.SetProfileEnabled(ctx, p.ID, true)
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "profile.rolled_back", ProfileID: p.ID,
		Message: "回滚到 " + shortHash(prev.Hash), Detail: "hash=" + prev.Hash, Actor: s.clientIP(r)})
	resp := map[string]any{"hash": prev.Hash}
	historyFields(resp, historyOK, historyErr)
	WriteJSON(w, http.StatusOK, resp)
}
