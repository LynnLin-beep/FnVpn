package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/fnosvpn/fnosvpn/internal/bundle"
	"github.com/fnosvpn/fnosvpn/internal/domain"
	"github.com/fnosvpn/fnosvpn/internal/driver/wireguard"
	"github.com/fnosvpn/fnosvpn/internal/pki"
	"github.com/fnosvpn/fnosvpn/internal/store"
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
func peerView(p *domain.Peer) map[string]any {
	ip := ""
	if p.TunnelIP.IsValid() {
		ip = p.TunnelIP.String()
	}
	return map[string]any{
		"id": p.ID, "name": p.Name, "kind": p.Kind, "public_key": p.PublicKey,
		"tunnel_ip": ip, "enabled": p.Enabled, "revoked": p.RevokedAt != nil,
		"created_at": p.CreatedAt,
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
	spec, ok := p.Spec.(domain.WGServerSpec)
	if !ok {
		WriteErr(w, http.StatusUnprocessableEntity, "SPEC_INVALID", "实例规格不是 WireGuard 服务端", "")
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

	existing, err := s.d.Store.ListPeers(ctx, p.ID)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "STORE_ERROR", "读取对端失败")
		return
	}
	// 服务端自己的地址也要占位：把 10.181.0.1 分给客户端会让两头撞地址。
	used := map[netip.Addr]bool{spec.Address.Addr(): true}
	for _, e := range existing {
		if e.TunnelIP.IsValid() {
			used[e.TunnelIP] = true
		}
	}
	ip, err := nextTunnelIP(spec.Address, used)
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

	clientSpec := domain.WGClientSpec{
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
	// 先校验再落库：endpoint 写错、DNS 非法这类问题必须在建对端之前报出来。
	if iss := clientSpec.Validate(); domain.HasErrors(iss) {
		WriteJSON(w, http.StatusUnprocessableEntity, map[string]any{"issues": iss})
		return
	}
	confText, err := wireguard.RenderClient(clientSpec, p.Iface)
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "渲染客户端配置失败", "")
		return
	}
	qrPNG, err := bundle.QRPNG(confText, peerQRSize)
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "生成二维码失败", "")
		return
	}

	// AllowedCIDRs 刻意留空：服务端配置里该对端的 AllowedIPs 会退化成
	// `<tunnel_ip>/32`。若在这里填整个服务端网段，每个对端都会写一条
	// 10.181.0.0/24 —— 内核按最长前缀只能命中一个，其余对端直接不可达。
	peer := &domain.Peer{
		ID: peerID, ProfileID: p.ID, Name: req.Name, Kind: kind,
		PublicKey: pub, TunnelIP: ip, Enabled: true,
		CreatedAt: s.d.Now().UTC(),
	}
	sealedPSK, err := s.d.Sealer.Seal([]byte(psk))
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "封存预共享密钥失败", "")
		return
	}
	if err := s.d.Store.CreatePeer(ctx, peer, sealedPSK); err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "CREATE_FAILED", "创建对端失败")
		return
	}
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "peer.added", ProfileID: p.ID, PeerID: peer.ID,
		Message: "新增对端 " + peer.Name, Actor: s.clientIP(r)})

	// P1 不持久化客户端私钥：配置与二维码**只在这一次响应里**给出。
	// UI 必须强提示"立即保存，关掉就没了"。
	WriteJSON(w, http.StatusCreated, map[string]any{
		"id": peer.ID, "name": peer.Name, "kind": peer.Kind, "tunnel_ip": ip.String(),
		"public_key": pub, "preshared": true, "endpoint": endpoint,
		"config_text": confText,
		"qr_png":      "data:image/png;base64," + base64.StdEncoding.EncodeToString(qrPNG),
	})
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
	if _, err := s.loadProfile(r); err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "LOAD_FAILED", "读取实例失败")
		return
	}
	WriteErr(w, http.StatusNotImplemented, "BUNDLE_UNAVAILABLE",
		"配置只在创建对端时显示一次",
		"如需重新分发，请删除该对端后重建（P1.1 将支持加密保存客户端私钥）")
}
