package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

// peerColumns 与 peers 表列一一对应。cert_serial/cred_enc 供 OpenVPN 这类
// "证书型协议"使用（WireGuard 对端这两列为空）。
const peerColumns = `id,profile_id,name,kind,pubkey,preshared_key_enc,tunnel_ip,allowed_cidrs,cert_serial,cred_enc,quota_bytes,enabled,revoked_at,created_at`

// peerRow 是 peers 表的扫描中转：tunnel_ip / allowed_cidrs 以文本存储，读时再解析。
type peerRow struct {
	ID           string
	ProfileID    string
	Name         string
	Kind         string
	Pubkey       string
	PSKEnc       []byte
	TunnelIP     string
	AllowedCIDRs string
	CertSerial   string
	CredEnc      []byte
	QuotaBytes   int64
	Enabled      int
	RevokedAt    sql.NullInt64
	CreatedAt    int64
}

// toPeer 把一行转成领域对象。解析失败（历史脏数据）就留空值，不让读取整体失败。
func (r peerRow) toPeer() *domain.Peer {
	p := &domain.Peer{
		ID: r.ID, ProfileID: r.ProfileID, Name: r.Name, Kind: domain.PeerKind(r.Kind),
		PublicKey: r.Pubkey, QuotaBytes: r.QuotaBytes, Enabled: r.Enabled == 1,
		CreatedAt: time.Unix(r.CreatedAt, 0),
	}
	if r.TunnelIP != "" {
		if addr, err := netip.ParseAddr(r.TunnelIP); err == nil {
			p.TunnelIP = addr
		}
	}
	if r.AllowedCIDRs != "" {
		var cidrs []netip.Prefix
		if err := json.Unmarshal([]byte(r.AllowedCIDRs), &cidrs); err == nil {
			p.AllowedCIDRs = cidrs
		}
	}
	p.CertSerial = r.CertSerial
	if r.RevokedAt.Valid {
		ts := time.Unix(r.RevokedAt.Int64, 0)
		p.RevokedAt = &ts
	}
	return p
}

// encodeTunnelIP 把 netip.Addr 转成可存储文本；零值存空串（不存 "invalid IP"）。
func encodeTunnelIP(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

// encodeCIDRs 把前缀列表存成 JSON；空列表存 "[]"（schema 默认值，便于直接查库）。
func encodeCIDRs(cidrs []netip.Prefix) (string, error) {
	if len(cidrs) == 0 {
		return "[]", nil
	}
	b, err := json.Marshal(cidrs)
	if err != nil {
		return "", fmt.Errorf("store: encode allowed_cidrs: %w", err)
	}
	return string(b), nil
}

// CreatePeer 插入对端。pskEnc 必须是 Sealer 的密文（可为 nil：无 PSK 的站点对端）。
//
// 唯一性 (profile_id,name) 与插入在**同一事务**内完成：先查再插，避免两个并发请求
// 都通过检查后一个成功一个撞约束、错误语义不一致。约束命中时同样归一到 ErrDuplicate。
func (s *Store) CreatePeer(ctx context.Context, p *domain.Peer, pskEnc []byte) error {
	cidrs, err := encodeCIDRs(p.AllowedCIDRs)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return classifyErr(err)
	}
	defer func() { _ = tx.Rollback() }()

	var dup int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM peers WHERE profile_id=? AND name=?`,
		p.ProfileID, p.Name).Scan(&dup); err != nil {
		return classifyErr(err)
	}
	if dup > 0 {
		return fmt.Errorf("%w: 对端 %q 已存在于该实例", ErrDuplicate, p.Name)
	}

	_, err = tx.ExecContext(ctx, `INSERT INTO peers
 (id,profile_id,name,kind,pubkey,preshared_key_enc,tunnel_ip,allowed_cidrs,quota_bytes,enabled,revoked_at,created_at)
 VALUES (?,?,?,?,?,?,?,?,?,?,NULL,?)`,
		p.ID, p.ProfileID, p.Name, string(p.Kind), p.PublicKey, nullIfEmpty(pskEnc), encodeTunnelIP(p.TunnelIP),
		cidrs, p.QuotaBytes, boolInt(p.Enabled), p.CreatedAt.Unix())
	if err != nil {
		return classifyErr(err)
	}
	return classifyErr(tx.Commit())
}

// ListPeers 列出某实例的对端（按创建时间升序）。不返回 PSK 密文：列表页用不到。
func (s *Store) ListPeers(ctx context.Context, profileID string) ([]*domain.Peer, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+peerColumns+` FROM peers WHERE profile_id=? ORDER BY created_at, id`, profileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.Peer
	for rows.Next() {
		var r peerRow
		if err := rows.Scan(&r.ID, &r.ProfileID, &r.Name, &r.Kind, &r.Pubkey, &r.PSKEnc, &r.TunnelIP, &r.AllowedCIDRs,
			&r.CertSerial, &r.CredEnc, &r.QuotaBytes, &r.Enabled, &r.RevokedAt, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r.toPeer())
	}
	return out, rows.Err()
}

// GetPeer 返回对端与 PSK 密文（可为 nil）。跨实例查询一律 ErrNotFound，避免越权读取。
func (s *Store) GetPeer(ctx context.Context, profileID, peerID string) (*domain.Peer, []byte, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+peerColumns+` FROM peers WHERE id=? AND profile_id=?`, peerID, profileID)
	var r peerRow
	err := row.Scan(&r.ID, &r.ProfileID, &r.Name, &r.Kind, &r.Pubkey, &r.PSKEnc, &r.TunnelIP, &r.AllowedCIDRs,
		&r.CertSerial, &r.CredEnc, &r.QuotaBytes, &r.Enabled, &r.RevokedAt, &r.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	return r.toPeer(), r.PSKEnc, nil
}

// UpdatePeer 更新对端可变字段（名称/类型/公钥/隧道 IP/允许网段/配额/启用）。
// pskEnc 为空（nil 或零长度）时**保留原 PSK 密文** —— 与 UpdateProfileFields 同一条防事故原则：
// 一条"只改配额"的更新不能顺手把密钥抹掉。
func (s *Store) UpdatePeer(ctx context.Context, p *domain.Peer, pskEnc []byte) error {
	cidrs, err := encodeCIDRs(p.AllowedCIDRs)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE peers SET
  name=?, kind=?, pubkey=?,
  preshared_key_enc = CASE WHEN length(?) > 0 THEN ? ELSE preshared_key_enc END,
  tunnel_ip=?, allowed_cidrs=?, quota_bytes=?, enabled=?
 WHERE id=? AND profile_id=?`,
		p.Name, string(p.Kind), p.PublicKey, nullIfEmpty(pskEnc), nullIfEmpty(pskEnc),
		encodeTunnelIP(p.TunnelIP), cidrs, p.QuotaBytes, boolInt(p.Enabled), p.ID, p.ProfileID)
	return classifyErr(err)
}

// DeletePeer 硬删除对端。
func (s *Store) DeletePeer(ctx context.Context, profileID, peerID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM peers WHERE id=? AND profile_id=?`, peerID, profileID)
	return classifyErr(err)
}

// MarkPeerRevoked 吊销对端：记 revoked_at 并禁用（保留记录用于审计与流量核对）。
func (s *Store) MarkPeerRevoked(ctx context.Context, profileID, peerID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE peers SET revoked_at=?, enabled=0 WHERE id=? AND profile_id=?`,
		time.Now().Unix(), peerID, profileID)
	return classifyErr(err)
}

// nullIfEmpty 把空切片转成 SQL NULL：BLOB 列上的 NULL 表示"没有密钥"，
// 而长度 0 的 blob 会被 length(?) 判成 0 —— 两者都能被 CASE 语义正确跳过，
// 但 NULL 在与旧数据比较时更干净。
func nullIfEmpty(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

// SetPeerCredentials 保存对端的加密凭据（OpenVPN 客户端证书+私钥）与证书序列号。
//
// 只接受 Sealer 产出的密文：本层不做加密（与 profiles.spec_enc 同一约定）。
// WireGuard 对端不需要凭据，这两列留空即可。
func (s *Store) SetPeerCredentials(ctx context.Context, peerID, certSerial string, sealed []byte) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE peers SET cert_serial=?, cred_enc=? WHERE id=?`, certSerial, sealed, peerID)
	if err != nil {
		return fmt.Errorf("store: set peer credentials %s: %w", peerID, err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetPeerCredentials 读回凭据密文与证书序列号。
//
// 返回的 sealed 仍是密文：调用方自行 Sealer.Open。这样"私钥只在需要时解封"
// 这条边界不会被 store 层打破。
func (s *Store) GetPeerCredentials(ctx context.Context, peerID string) (certSerial string, sealed []byte, err error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT cert_serial, cred_enc FROM peers WHERE id=?`, peerID)
	if err := row.Scan(&certSerial, &sealed); err != nil {
		if err == sql.ErrNoRows {
			return "", nil, ErrNotFound
		}
		return "", nil, err
	}
	return certSerial, sealed, nil
}
