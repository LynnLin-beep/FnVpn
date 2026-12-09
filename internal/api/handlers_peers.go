package api

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/bundle"
	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/driver/openvpn"
	"github.com/LynnLin-beep/FnVpn/internal/driver/wireguard"
	"github.com/LynnLin-beep/FnVpn/internal/pki"
	"github.com/LynnLin-beep/FnVpn/internal/routing"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// peerQRSize 是创建对端时二维码的边长（像素）。落在 bundle 的 [MinQRSize,MaxQRSize] 内。
const peerQRSize = 320

func (s *Server) handleListPeers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	profileID := r.PathValue("id")
	// 先确认实例存在：对不存在的实例回空列表等于把 404 说成"没有对端"。
	if _, _, _, err := s.d.Store.GetProfile(ctx, profileID); err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "STORE_ERROR", "读取实例失败")
		return
	}
	peers, err := s.d.Store.ListPeers(ctx, profileID)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "STORE_ERROR", "读取对端失败")
		return
	}
	out := make([]map[string]any, 0, len(peers))
	for _, p := range peers {
		out = append(out, peerView(p))
	}
	WriteJSON(w, http.StatusOK, map[string]any{"peers": out})
}

// peerView 是对端的对外表示：只有公钥与隧道地址，绝无 PSK/私钥。
//
// allowed_cidrs 是**站点**对端宣告的远端网段：它是网段清单（不是密钥材料），
// T17 的「站点到站点」区块要显示它才能回答"这台机器为哪些远端网段铺了主表路由"。
// 少了这个字段，UI 只能显示空列表 —— 那会把"已配置的站点"显示成"没配"。
func peerView(p *domain.Peer) map[string]any {
	ip := ""
	if p.TunnelIP.IsValid() {
		ip = p.TunnelIP.String()
	}
	return map[string]any{
		"id": p.ID, "name": p.Name, "kind": p.Kind, "public_key": p.PublicKey,
		"tunnel_ip": ip, "enabled": p.Enabled, "revoked": p.RevokedAt != nil,
		// cert_serial 只对证书型协议（OpenVPN）有意义：吊销与审计都靠它定位证书。
		"cert_serial": p.CertSerial,
		"created_at":  p.CreatedAt, "allowed_cidrs": prefixStrings(p.AllowedCIDRs),
	}
}

// hostCapacity 返回网段内可用的主机数（/24 → 254）。
func hostCapacity(prefix netip.Prefix) int {
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		return 0
	}
	bits := 32 - prefix.Bits()
	if bits <= 1 || bits >= 31 {
		return 0
	}
	return (1 << bits) - 2
}

// maxIPTries 是一次分配的上限。
//
// /8 之类的大网段容量上百万，逐个找会变成 CPU 放大的入口；P1 的对端规模是
// 家用/小团队（几十个），4096 次探测足够。超出上限返回 "no free tunnel ip"，
// 属于可接受的 P1 限制（真到那个量级需要换成稀疏索引）。
const maxIPTries = 4096

// nextTunnelIP 在网段内挑未占用的最小可用地址（跳过网络号、广播地址与已用地址）。
func nextTunnelIP(prefix netip.Prefix, used map[netip.Addr]bool) (netip.Addr, error) {
	capN := hostCapacity(prefix)
	if capN == 0 {
		return netip.Addr{}, errors.New("prefix has no usable host address")
	}
	cur := prefix.Masked().Addr()
	for i := 0; i < capN && i < maxIPTries; i++ {
		cur = cur.Next()
		if !cur.IsValid() || !prefix.Contains(cur) {
			break
		}
		if used[cur] {
			continue
		}
		return cur, nil
	}
	return netip.Addr{}, errors.New("no free tunnel ip")
}

// peerEndpoint 用请求的 Host 头推出客户端应使用的 Endpoint。
//
// 推不出来（Host 为空/无主机名）时返回空串，由调用方回 422 要求显式给 endpoint：
// **绝不**塞一个 NAS_IP_OR_DOMAIN 之类的占位符 —— 那会把一份扫不出可用配置的
// 二维码交给用户，且失败点被推迟到"连不上"。
func peerEndpoint(r *http.Request, port int) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		host = h
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	// IPv6 字面量必须加方括号，否则拼出来的是有歧义的裸地址。
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func (s *Server) handleCreatePeer(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.loadProfile(r)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "LOAD_FAILED", "读取实例失败")
		return
	}
	if p.Role != domain.RoleServer {
		WriteErr(w, http.StatusUnprocessableEntity, "ROLE_MISMATCH", "只有服务端实例可以新增对端", "")
		return
	}
	// 协议分派：三种协议的"对端"含义不同 ——
	//   WireGuard：密钥对（Curve25519）+ 可选 PSK
	//   OpenVPN  ：CA 签发的一张客户端证书
	//   IKEv2    ：identity + 预共享密钥（PSK），地址由服务端池动态分配
	if ovpn, ok := p.Spec.(domain.OpenVPNServerSpec); ok {
		s.createOpenVPNPeer(w, r, p, ovpn)
		return
	}
	if ik, ok := p.Spec.(domain.IKEv2ServerSpec); ok {
		s.createIKEv2Peer(w, r, p, ik)
		return
	}
	spec, ok := p.Spec.(domain.WGServerSpec)
	if !ok {
		WriteErr(w, http.StatusUnprocessableEntity, "SPEC_INVALID", "实例规格无法识别", "")
		return
	}
	if s.d.Sealer == nil {
		writeMappedErr(w, errSealerMissing, http.StatusInternalServerError, "INTERNAL", "创建对端失败")
		return
	}
	var req struct {
		Name     string `json:"name"`
		Kind     string `json:"kind"`
		Endpoint string `json:"endpoint"`
		// AllowedCIDRs 是**站点**对端宣告的远端网段（P2 T14 的站点到站点）。
		//
		// 服务端会把每个非 /32 前缀铺成一条 main 表路由（`ip route replace <cidr> dev
		// fnv-*`），并靠 spec.PrevSiteCIDRs 记住"上一代铺过什么"来撤销陈旧路由。
		// 这里严格校验（不合法就 422）：一个被静默丢掉的网段会让用户以为站点已经通了。
		AllowedCIDRs []string `json:"allowed_cidrs"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		WriteErr(w, http.StatusBadRequest, "NAME_REQUIRED", "请填写对端名称", "")
		return
	}
	kind := domain.PeerDevice
	if req.Kind != "" {
		switch k := domain.PeerKind(req.Kind); k {
		case domain.PeerDevice, domain.PeerSite, domain.PeerUser:
			kind = k
		default:
			WriteErr(w, http.StatusUnprocessableEntity, "KIND_INVALID", "对端类型非法", "可选 device|site|user")
			return
		}
	}

	// 候选地址只用于"落库之前"的完整校验。真正的独占性由 peers(profile_id,tunnel_ip)
	// 的唯一索引裁决：并发请求可能各自算出同一个"最小空闲地址"，落库时只有一个能成功。
	candidate, err := s.pickPeerIP(ctx, p.ID, spec)
	if err != nil {
		WriteErr(w, http.StatusConflict, "IP_EXHAUSTED", "隧道网段地址已用尽", "请扩大网段或删除闲置对端")
		return
	}

	priv, pub, err := pki.GenerateKeyPair()
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "生成密钥失败", "")
		return
	}
	psk, err := pki.GeneratePresharedKey()
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "生成预共享密钥失败", "")
		return
	}
	serverPub, err := pki.PublicFromPrivate(spec.PrivateKey)
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "服务端公钥派生失败", "")
		return
	}
	peerID, err := newPeerID()
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "生成对端 ID 失败", "")
		return
	}

	// endpoint 必须在落库**之前**定下来：推不出对外地址就直接 422，
	// 否则会出现"对端建好了、配置却发不出去"的半成品。
	endpoint := strings.TrimSpace(req.Endpoint)
	if endpoint == "" {
		endpoint = peerEndpoint(r, spec.ListenPort)
		if endpoint == "" {
			WriteErr(w, http.StatusUnprocessableEntity, "ENDPOINT_REQUIRED",
				"无法从请求推断对外地址", "请显式提供 endpoint（如 vpn.example.com:51820）")
			return
		}
	}
	if !endpointClean(endpoint) {
		WriteErr(w, http.StatusUnprocessableEntity, "ENDPOINT_INVALID", "endpoint 含非法字符",
			"例如 vpn.example.com:51820")
		return
	}

	// 客户端配置按最终地址生成；candidate 与最终地址只差主机位，因此先用 candidate
	// 跑一遍完整校验（key/endpoint/mode/DNS 都校验），把用户输入问题挡在落库之前。
	clientSpecFor := func(ip netip.Addr) domain.WGClientSpec {
		return domain.WGClientSpec{
			Address:       netip.PrefixFrom(ip, spec.Address.Bits()),
			MTU:           spec.MTU,
			PrivateKey:    priv,
			PeerPublicKey: serverPub,
			PresharedKey:  psk,
			Endpoint:      endpoint,
			Keepalive:     25,
			Mode:          domain.WGFull,
			SplitCIDRs:    []netip.Prefix{spec.Address.Masked()},
			DNS:           spec.DNS,
		}
	}
	if iss := clientSpecFor(candidate).Validate(); domain.HasErrors(iss) {
		writeIssues(w, http.StatusUnprocessableEntity, iss)
		return
	}

	// AllowedCIDRs 默认留空：服务端配置里该对端的 AllowedIPs 会退化成
	// `<tunnel_ip>/32`。若在这里填整个服务端网段，每个对端都会写一条
	// 10.181.0.0/24 —— 内核按最长前缀只能命中一个，其余对端直接不可达。
	// 站点对端才需要显式给出"远端 LAN 网段"（请求里的 allowed_cidrs）。
	cidrs, iss := parsePeerCIDRs(req.AllowedCIDRs)
	if domain.HasErrors(iss) {
		writeIssues(w, http.StatusUnprocessableEntity, iss)
		return
	}
	peer := &domain.Peer{
		ID: peerID, ProfileID: p.ID, Name: req.Name, Kind: kind,
		PublicKey: pub, Enabled: true, CreatedAt: s.d.Now().UTC(),
		AllowedCIDRs: cidrs,
	}
	// 站点冲突必须在**落库前**拦（与策略保存同一道门禁、同一实现）：
	// 把本机 LAN 网段指向隧道会让整个局域网（含管理面）被吸进站点，
	// 现象是"突然全断"而不是"这条不通"，事后极难归因。
	if gis := s.siteConflictForNewPeer(ctx, *peer); domain.HasErrors(gis) {
		writeIssues(w, http.StatusUnprocessableEntity, gis)
		return
	}
	sealedPSK, err := s.d.Sealer.Seal([]byte(psk))
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "封存预共享密钥失败", "")
		return
	}
	ip, err := createPeerWithIPRetry(ctx,
		func(int) (netip.Addr, error) { return s.pickPeerIP(ctx, p.ID, spec) },
		func(ip netip.Addr) error {
			cp := *peer
			cp.TunnelIP = ip
			return s.d.Store.CreatePeer(ctx, &cp, sealedPSK)
		})
	if err != nil {
		s.writePeerCreateErr(w, r, p.ID, peer.Name, err)
		return
	}
	peer.TunnelIP = ip

	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "peer.added", ProfileID: p.ID, PeerID: peer.ID,
		Message: "新增对端 " + peer.Name, Actor: s.clientIP(r)})

	// 落库成功后才渲染：地址已定（重试可能换过），且此时没有任何用户输入能让它失败。
	confText, err := wireguard.RenderClient(clientSpecFor(ip), p.Iface)
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "渲染客户端配置失败", "")
		return
	}
	qrPNG, err := bundle.QRPNG(confText, peerQRSize)
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "生成二维码失败", "")
		return
	}

	// 审计：这是密钥材料离开控制面的那一刻（config_text 里是客户端私钥与 PSK，
	// qr_png 是同一份内容的编码）。必须在**回响应之前**落下，否则"发出去了却没记录"
	// 的窗口就是审计缺口。明细只写导出发生在哪个对端，绝不写配置内容。
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "peer.key_exported", Severity: "audit",
		ProfileID: p.ID, PeerID: peer.ID, Actor: s.clientIP(r),
		Message: "导出对端 " + peer.Name + " 的客户端配置（一次性）",
		Detail:  "endpoint=" + endpoint + " tunnel_ip=" + ip.String()})

	// P1 不持久化客户端私钥：配置与二维码**只在这一次响应里**给出。
	// UI 必须强提示"立即保存，关掉就没了"。
	WriteJSON(w, http.StatusCreated, map[string]any{
		"id": peer.ID, "name": peer.Name, "kind": peer.Kind, "tunnel_ip": ip.String(),
		"public_key": pub, "preshared": true, "endpoint": endpoint,
		"config_text": confText,
		"qr_png":      "data:image/png;base64," + base64.StdEncoding.EncodeToString(qrPNG),
	})
}

// createOpenVPNPeer 创建 OpenVPN 对端：签发客户端证书 + 分配隧道地址 + 导出 .ovpn。
//
// 与 WireGuard 的差异（也是这里的全部复杂度）：
//   - 凭据不是"密钥对"而是"CA 签发的一张证书"，因此需要 CA 私钥（只存在 profile spec 里）；
//   - 证书序列号必须记下来（吊销与审计都要靠它定位到具体那张证书）；
//   - 导出的 .ovpn 自包含（内联 ca/cert/key/tls-crypt），可扫码或下载。
//
// 私钥只在"创建这一次"离开控制面：库里存的是 Sealer 密文，响应里是唯一一次明文。
func (s *Server) createOpenVPNPeer(w http.ResponseWriter, r *http.Request, p *domain.Profile, spec domain.OpenVPNServerSpec) {
	ctx := r.Context()
	var req struct {
		Name     string `json:"name"`
		Kind     string `json:"kind"`
		Endpoint string `json:"endpoint"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		WriteErr(w, http.StatusBadRequest, "NAME_REQUIRED", "请填写对端名称", "")
		return
	}
	kind := domain.PeerDevice
	if req.Kind != "" {
		switch k := domain.PeerKind(req.Kind); k {
		case domain.PeerDevice, domain.PeerSite, domain.PeerUser:
			kind = k
		default:
			WriteErr(w, http.StatusUnprocessableEntity, "KIND_INVALID", "对端类型非法", "可选 device|site|user")
			return
		}
	}
	if s.d.Sealer == nil {
		writeMappedErr(w, errSealerMissing, http.StatusInternalServerError, "INTERNAL", "创建对端失败")
		return
	}

	ca, err := pki.LoadCA([]byte(spec.CACertPEM), []byte(spec.CAKeyPEM))
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "CA_INVALID", "实例的 CA 不可用")
		return
	}
	peerID, err := newPeerID()
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "生成对端 ID 失败", "")
		return
	}
	certPEM, keyPEM, err := ca.Issue(pki.IssueOptions{
		CommonName: peerID, Validity: 2 * 365 * 24 * time.Hour,
	})
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "签发客户端证书失败", "")
		return
	}
	serial := ""
	if blk, _ := pem.Decode(certPEM); blk != nil {
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			serial = c.SerialNumber.Text(16)
		}
	}

	endpoint := strings.TrimSpace(req.Endpoint)
	if endpoint == "" {
		endpoint = peerEndpoint(r, spec.ListenPort)
	}
	host, port := splitEndpoint(endpoint, spec.ListenPort)
	if host == "" {
		WriteErr(w, http.StatusUnprocessableEntity, "ENDPOINT_REQUIRED",
			"无法从请求推断对外地址", "请显式提供 endpoint（如 vpn.example.com:1194）")
		return
	}

	// endpoint 一起封存：重新导出 .ovpn 时必须用**当初这个对端**的对外地址，
	// 否则换一次导出口（内网 IP / 域名）就会得到一份连不上或连错地方的配置。
	creds, err := json.Marshal(map[string]string{
		"cert_pem": string(certPEM), "key_pem": string(keyPEM), "endpoint": endpoint,
	})
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "编码凭据失败", "")
		return
	}
	sealed, err := s.d.Sealer.Seal(creds)
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "封存凭据失败", "")
		return
	}

	existing, err := s.d.Store.ListPeers(ctx, p.ID)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "LOAD_FAILED", "读取对端失败")
		return
	}
	used := map[netip.Addr]bool{spec.ServerAddr: true}
	for _, e := range existing {
		if e.TunnelIP.IsValid() {
			used[e.TunnelIP] = true
		}
	}

	peer := &domain.Peer{
		ID: peerID, ProfileID: p.ID, Name: req.Name, Kind: kind,
		Enabled: true, CreatedAt: s.d.Now().UTC(), CertSerial: serial,
	}
	ip, err := createPeerWithIPRetry(ctx,
		func(int) (netip.Addr, error) { return nextTunnelIP(spec.Network, used) },
		func(ip netip.Addr) error {
			cp := *peer
			cp.TunnelIP = ip
			if err := s.d.Store.CreatePeer(ctx, &cp, nil); err != nil {
				return err
			}
			return s.d.Store.SetPeerCredentials(ctx, cp.ID, serial, sealed)
		})
	if err != nil {
		s.writePeerCreateErr(w, r, p.ID, peer.Name, err)
		return
	}
	peer.TunnelIP = ip

	ovpnText, err := openvpn.RenderClientOvpn(domain.OpenVPNClientSpec{
		RemoteHost: host, RemotePort: port, Proto: spec.Proto, MTU: spec.MTU,
		CACertPEM: spec.CACertPEM, ClientCertPEM: string(certPEM), ClientKeyPEM: string(keyPEM),
		TLSCryptKey: spec.TLSCryptKey, RemoteCertTLS: true, DNS: spec.DNS,
	})
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "渲染 .ovpn 失败", "")
		return
	}
	// 二维码容量有限：内联了证书的 .ovpn 通常 3–5KB，超过单张二维码上限。
	// 这种情况**不编造**二维码，而是明确告诉用户"请下载 .ovpn 文件"
	// （静默丢掉二维码，用户会以为扫不出来是自己手机的问题）。
	qrPNG, qrNote := []byte(nil), ""
	if len(ovpnText) <= maxQRPayloadBytes {
		qrPNG, err = bundle.QRPNG(ovpnText, peerQRSize)
		if err != nil {
			qrPNG, qrNote = nil, "二维码生成失败，请下载 .ovpn 文件"
		}
	} else {
		qrNote = "配置过大（含证书），二维码不适用于 OpenVPN；请下载 .ovpn 文件"
	}

	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "peer.added", ProfileID: p.ID, PeerID: peer.ID,
		Message: "新增对端 " + peer.Name, Actor: s.clientIP(r)})
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "peer.key_exported", Severity: "audit",
		ProfileID: p.ID, PeerID: peer.ID, Actor: s.clientIP(r),
		Message: "导出对端 " + peer.Name + " 的 .ovpn（一次性）",
		Detail:  "endpoint=" + endpoint + " serial=" + serial})

	WriteJSON(w, http.StatusCreated, map[string]any{
		"id": peer.ID, "name": peer.Name, "kind": peer.Kind, "tunnel_ip": ip.String(),
		"cert_serial": serial, "endpoint": endpoint,
		"config_text": ovpnText,
		"qr_png":      qrDataURL(qrPNG),
		"qr_note":     qrNote,
	})
}

// createIKEv2Peer 创建 IKEv2 对端：生成 PSK 并给出客户端接入信息。
//
// identity 直接用对端 ID（创建后不变）：它既写进服务端 secrets，也是客户端
// 配置里的"用户名"。地址由服务端 IP 池动态分配，因此这里不预分配 tunnel_ip。
func (s *Server) createIKEv2Peer(w http.ResponseWriter, r *http.Request, p *domain.Profile, spec domain.IKEv2ServerSpec) {
	ctx := r.Context()
	var req struct {
		Name string `json:"name"`
		Kind string `json:"kind"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		WriteErr(w, http.StatusBadRequest, "NAME_REQUIRED", "请填写对端名称", "")
		return
	}
	kind := domain.PeerDevice
	if req.Kind != "" {
		switch k := domain.PeerKind(req.Kind); k {
		case domain.PeerDevice, domain.PeerSite, domain.PeerUser:
			kind = k
		default:
			WriteErr(w, http.StatusUnprocessableEntity, "KIND_INVALID", "对端类型非法", "可选 device|site|user")
			return
		}
	}
	if s.d.Sealer == nil {
		writeMappedErr(w, errSealerMissing, http.StatusInternalServerError, "INTERNAL", "创建对端失败")
		return
	}
	psk, err := pki.GeneratePresharedKey()
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "生成预共享密钥失败", "")
		return
	}
	sealed, err := s.d.Sealer.Seal([]byte(psk))
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "封存预共享密钥失败", "")
		return
	}
	peerID, err := newPeerID()
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "生成对端 ID 失败", "")
		return
	}
	peer := &domain.Peer{ID: peerID, ProfileID: p.ID, Name: req.Name, Kind: kind,
		Enabled: true, CreatedAt: s.d.Now().UTC()}
	if err := s.d.Store.CreatePeer(ctx, peer, sealed); err != nil {
		s.writePeerCreateErr(w, r, p.ID, peer.Name, err)
		return
	}
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "peer.added", ProfileID: p.ID, PeerID: peer.ID,
		Message: "新增对端 " + peer.Name, Actor: s.clientIP(r)})
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "peer.key_exported", Severity: "audit",
		ProfileID: p.ID, PeerID: peer.ID, Actor: s.clientIP(r),
		Message: "导出对端 " + peer.Name + " 的 IKEv2 接入信息（一次性）"})

	// 客户端接入信息：不是"可导入的配置文件"（各平台 UI 差异太大），
	// 而是三行可照抄的参数 + 一段 swanctl 片段（给 Linux 客户端直接用）。
	var b strings.Builder
	fmt.Fprintf(&b, "# FnVPN IKEv2 接入信息（服务器：%s）\n", spec.LocalID)
	fmt.Fprintf(&b, "服务器地址 : %s\n", spec.LocalID)
	fmt.Fprintf(&b, "用户名/ID  : %s\n", peer.ID)
	fmt.Fprintf(&b, "预共享密钥 : %s\n", psk)
	fmt.Fprintf(&b, "\n# Windows / iOS / Android：新建 IKEv2 VPN，类型选「预共享密钥」，按上面三项填写。\n")
	fmt.Fprintf(&b, "# Linux（strongSwan）客户端可直接用：\n")
	fmt.Fprintf(&b, "connections {\n  fnv-client {\n    remote_addrs = %s\n    local {{ auth = psk  id = %s }}\n    remote {{ auth = psk  id = %s }}\n    children {{ fnv-client-child {{ remote_ts = 0.0.0.0/0 }} }}\n  }}\n}\nsecrets {{ ike-fnv {{ id = %s  secret = \"%s\" }} }}\n",
		spec.LocalID, peer.ID, spec.LocalID, peer.ID, psk)

	qrPNG, _ := bundle.QRPNG(peer.ID, peerQRSize)
	WriteJSON(w, http.StatusCreated, map[string]any{
		"id": peer.ID, "name": peer.Name, "kind": peer.Kind,
		"identity": peer.ID, "endpoint": spec.LocalID,
		"config_text": b.String(),
		"qr_png":      qrDataURL(qrPNG),
		"qr_note":     "二维码仅含用户名（密钥请从下方文本复制）",
	})
}

// splitEndpoint 把 "host:port" 拆开；只有 host 时用默认端口补齐。
func splitEndpoint(endpoint string, defaultPort int) (string, int) {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return "", 0
	}
	if h, ps, err := net.SplitHostPort(endpoint); err == nil {
		if n, err := strconv.Atoi(ps); err == nil && n > 0 && n <= 65535 {
			return h, n
		}
		return h, defaultPort
	}
	return endpoint, defaultPort
}

// pickPeerIP 选中该实例下一个可用隧道地址。
//
// 它只做"读现有对端 + 挑一个没用的地址"：真正的独占性由
// peers(profile_id, tunnel_ip) 的唯一索引裁决（见 migrations/0002）。
// 服务端自己的地址也要占位 —— 把 10.181.0.1 分给客户端会让两头撞地址。
func (s *Server) pickPeerIP(ctx context.Context, profileID string, spec domain.WGServerSpec) (netip.Addr, error) {
	existing, err := s.d.Store.ListPeers(ctx, profileID)
	if err != nil {
		return netip.Addr{}, err
	}
	used := map[netip.Addr]bool{spec.Address.Addr(): true}
	for _, e := range existing {
		if e.TunnelIP.IsValid() {
			used[e.TunnelIP] = true
		}
	}
	return nextTunnelIP(spec.Address, used)
}

// peerIPAttempts 是"撞了换个地址再试"的总次数（首次 + 一次重试）。
const peerIPAttempts = 2

// createPeerWithIPRetry 选地址并落库；唯一索引冲突时换一个地址重试一次。
//
// 为什么重试而不是直接 409：两个并发请求各自算出同一个"最小空闲地址"是正常现象，
// 让用户因此失败毫无意义 —— 第二次挑地址时前一个请求已经落库，used 集合自然排除
// 那个地址，重试几乎总能成功。持续冲突（网段真满了）会以 IP_CONFLICT 暴露。
//
// 两个回调让它能被单测：生产路径传 pickPeerIP + store.CreatePeer，
// 测试可以直接注入"第一次给已占用地址、第二次给另一个"。
func createPeerWithIPRetry(
	ctx context.Context,
	pickIP func(attempt int) (netip.Addr, error),
	insert func(ip netip.Addr) error,
) (netip.Addr, error) {
	var lastErr error
	for attempt := 0; attempt < peerIPAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return netip.Addr{}, err
		}
		ip, err := pickIP(attempt)
		if err != nil {
			return netip.Addr{}, err
		}
		if err := insert(ip); err != nil {
			if errors.Is(err, store.ErrDuplicate) && attempt < peerIPAttempts-1 {
				lastErr = err
				continue
			}
			return netip.Addr{}, err
		}
		return ip, nil
	}
	return netip.Addr{}, lastErr
}

// writePeerCreateErr 把"对端落库失败"翻译成用户能行动的错误。
//
// 唯一约束冲突有两个来源，动作完全不同：名字重复（改名字）与隧道地址冲突（重试/扩容）。
// 用 ListPeers 回查一次名字来判别，而不是去匹配数据库错误字符串。
func (s *Server) writePeerCreateErr(w http.ResponseWriter, r *http.Request, profileID, name string, err error) {
	if !errors.Is(err, store.ErrDuplicate) {
		writeMappedErr(w, err, http.StatusInternalServerError, "CREATE_FAILED", "创建对端失败")
		return
	}
	if peers, lerr := s.d.Store.ListPeers(r.Context(), profileID); lerr == nil {
		for _, e := range peers {
			if e.Name == name {
				WriteErr(w, http.StatusConflict, "DUPLICATE_NAME", "对端名称已存在", "换一个名称后重试")
				return
			}
		}
	}
	WriteErr(w, http.StatusConflict, "IP_CONFLICT", "隧道地址冲突，请重试",
		"并发创建时可能出现；若持续失败，请检查网段是否已用尽")
}

// endpointClean 拒绝含控制字符的 endpoint：它会被原样写进客户端配置，
// 换行等于往配置里插指令。与驱动层的 requireClean 同一判据，只是提前到落库之前报 422。
func endpointClean(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func (s *Server) handleDeletePeer(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	profileID, peerID := r.PathValue("id"), r.PathValue("pid")
	if _, _, err := s.d.Store.GetPeer(ctx, profileID, peerID); err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "STORE_ERROR", "删除对端失败")
		return
	}
	if err := s.d.Store.DeletePeer(ctx, profileID, peerID); err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "STORE_ERROR", "删除对端失败")
		return
	}
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "peer.removed", ProfileID: profileID, PeerID: peerID,
		Message: "删除对端", Actor: s.clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}

// handlePeerBundle 在 P1 明确不可用。
//
// 设计决定：P1 不持久化客户端私钥 —— 那会把"创建时的一次暴露"变成"长期可导出"。
// 重复导出等于给已发出的配置开了后门，所以这里如实回 501 并给出重建指引，
// 而不是假装成功（回一个空包/坏包比报错更糟）。
//
// P1.1 会把客户端私钥加密落库后再开放重复导出，届时此 handler 换成真正的 zip。
func (s *Server) handlePeerBundle(w http.ResponseWriter, r *http.Request) {
	p, err := s.loadProfile(r)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "LOAD_FAILED", "读取实例失败")
		return
	}
	// OpenVPN 的客户端证书是**保存下来的**（ca/cert/key 经 Sealer 封存），
	// 因此可以随时重新导出 .ovpn —— 不需要"删了重建"。这在实用上很重要：
	// 用户手机换机、配置文件丢了，都要能再拿一份。
	if spec, ok := p.Spec.(domain.OpenVPNServerSpec); ok {
		s.serveOpenVPNPeerOvpn(w, r, p, spec)
		return
	}
	WriteErr(w, http.StatusNotImplemented, "BUNDLE_UNAVAILABLE",
		"配置只在创建对端时显示一次",
		"如需重新分发，请删除该对端后重建（P1.1 将支持加密保存客户端私钥）")
}

// serveOpenVPNPeerOvpn 重新导出某个 OpenVPN 对端的 .ovpn（text/plain 附件）。
//
// 私钥在内存里解封、随响应发出，之后立刻丢弃：不落临时文件、不进日志。
func (s *Server) serveOpenVPNPeerOvpn(w http.ResponseWriter, r *http.Request, p *domain.Profile, spec domain.OpenVPNServerSpec) {
	if s.d.Sealer == nil {
		writeMappedErr(w, errSealerMissing, http.StatusInternalServerError, "INTERNAL", "读取凭据失败")
		return
	}
	peerID := r.PathValue("pid")
	peer, _, err := s.d.Store.GetPeer(r.Context(), p.ID, peerID)
	if err != nil {
		writeMappedErr(w, err, http.StatusNotFound, "PEER_NOT_FOUND", "对端不存在")
		return
	}
	_, sealed, err := s.d.Store.GetPeerCredentials(r.Context(), peerID)
	if err != nil || len(sealed) == 0 {
		WriteErr(w, http.StatusNotFound, "NO_CREDENTIALS", "该对端没有已保存的证书", "请重新创建对端")
		return
	}
	raw, err := s.d.Sealer.Open(sealed)
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "解封凭据失败", "")
		return
	}
	var creds struct {
		CertPEM  string `json:"cert_pem"`
		KeyPEM   string `json:"key_pem"`
		Endpoint string `json:"endpoint"`
	}
	if err := json.Unmarshal(raw, &creds); err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "凭据内容损坏", "")
		return
	}
	endpoint := creds.Endpoint
	if q := strings.TrimSpace(r.URL.Query().Get("endpoint")); q != "" && endpointClean(q) {
		endpoint = q // 显式覆盖（例如对外地址变了、或当初存的是内网地址）
	}
	host, port := splitEndpoint(endpoint, spec.ListenPort)
	if host == "" {
		host, port = peerEndpointHost(r, spec.ListenPort)
	}
	if host == "" {
		WriteErr(w, http.StatusUnprocessableEntity, "ENDPOINT_REQUIRED",
			"无法推断对外地址", "请用 ?endpoint=vpn.example.com:1194 指定")
		return
	}
	ovpn, err := openvpn.RenderClientOvpn(domain.OpenVPNClientSpec{
		RemoteHost: host, RemotePort: port, Proto: spec.Proto, MTU: spec.MTU,
		CACertPEM: spec.CACertPEM, ClientCertPEM: creds.CertPEM, ClientKeyPEM: creds.KeyPEM,
		TLSCryptKey: spec.TLSCryptKey, RemoteCertTLS: true, DNS: spec.DNS,
	})
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "渲染 .ovpn 失败", "")
		return
	}
	_ = s.d.Store.AppendEvent(r.Context(), store.Event{Kind: "peer.key_exported", Severity: "audit",
		ProfileID: p.ID, PeerID: peerID, Actor: s.clientIP(r),
		Message: "重新导出对端 " + peer.Name + " 的 .ovpn", Detail: "endpoint=" + host})

	name := safeDownloadName(p.Name + "-" + peer.Name)
	w.Header().Set("Content-Type", "application/x-openvpn-profile")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.ovpn"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(ovpn))
}

// peerEndpointHost 取导出用的对外地址：优先 ?endpoint=，其次从请求推断。
func peerEndpointHost(r *http.Request, defaultPort int) (string, int) {
	if q := strings.TrimSpace(r.URL.Query().Get("endpoint")); q != "" {
		if !endpointClean(q) {
			return "", 0
		}
		return splitEndpoint(q, defaultPort)
	}
	return splitEndpoint(peerEndpoint(r, defaultPort), defaultPort)
}

// safeDownloadName 把用户可控的文件名压成安全形状（去路径分隔符与控制字符）。
func safeDownloadName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f || r == '/' || r == '\\' || r == '"':
			b.WriteRune('-')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), "-. ")
	if out == "" {
		return "fnosvpn"
	}
	return out
}

// parsePeerCIDRs 解析请求里的远端网段清单（严格：非法项直接拒绝，不静默丢弃）。
//
// 与 domain.ParsePrefixList 的分工：那个用于**配置串**（宽松、丢弃并回报），
// 这里用于**用户输入**（422 + 逐条 issue）—— 用户填错一个网段时静默丢掉它，
// 等于告诉他"站点已连通"，而实际什么路由都没铺。
func parsePeerCIDRs(raw []string) ([]netip.Prefix, []domain.Issue) {
	var out []netip.Prefix
	var iss []domain.Issue
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() {
			iss = append(iss, domain.Issue{Field: "allowed_cidrs", Code: "PREFIX_INVALID",
				Severity: domain.SeverityError,
				Message:  "远端网段 " + s + " 不是合法 IPv4 CIDR", Hint: "例如 192.168.50.0/24"})
			continue
		}
		out = append(out, p.Masked())
	}
	return domain.MergeCIDRs(out), iss
}

// siteConflictForNewPeer 在落库前检查"新增该对端会不会造成站点网段冲突"。
//
// 用**全部对端 + 这个新对端**做一次检查（跨 profile），判据与 apply 前的门禁同一实现
// （routing.SiteConflictIssues）。本机 LAN 网段来自 settings（未配置时该维度不参与判定，
// Doctor 的 routing-lan-cidrs 会提示）。
func (s *Server) siteConflictForNewPeer(ctx context.Context, candidate domain.Peer) []domain.Issue {
	if len(candidate.AllowedCIDRs) == 0 {
		return nil
	}
	peers, err := s.allPeers(ctx)
	if err != nil {
		return []domain.Issue{{Field: "", Code: "STORE_ERROR", Severity: domain.SeverityError,
			Message: "读取站点配置失败", Hint: safeErr(err)}}
	}
	peers = append(peers, candidate)
	return routing.SiteConflictIssues(peers, s.localCIDRs(ctx))
}

// maxQRPayloadBytes 是单张二维码能容纳的近似上限（约 2.9KB 为二进制上限，
// 这里留出保守余量）。超过它就不该再尝试生成二维码。
const maxQRPayloadBytes = 2000

// qrDataURL 把 PNG 包成 data URL；空 PNG 返回空串（表示"本次没有二维码"）。
func qrDataURL(png []byte) string {
	if len(png) == 0 {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
}
