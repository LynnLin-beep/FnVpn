package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"
)

// SessionTTL 是会话有效期（12 小时，与 API 文档一致）。
const SessionTTL = 12 * time.Hour

// Session 是已认证会话的**公开**视图：Token 只存在于内存/客户端 Cookie，
// 库里只有它的 SHA-256（见 hashToken），因此库泄露不等于会话泄露。
type Session struct {
	Token    string
	CSRF     string
	ReadOnly bool
	Expires  time.Time
}

// hashToken 把会话 token 摘要成库内主键（定长 hex，避免原始长度泄露）。
func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// randomToken 生成 n 字节密码学随机数并做 base64url 编码（无填充，可直接进 Cookie）。
func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// CreateSession 新建会话，返回**明文** token（只在此刻返回一次）。
func (s *Store) CreateSession(ctx context.Context, readonly bool, ua, ip string) (string, error) {
	tok, err := randomToken(32)
	if err != nil {
		return "", err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return "", err
	}
	now := time.Now()
	_, err = s.db.ExecContext(ctx, `INSERT INTO sessions(token_hash,created_at,expires_at,ua,ip,csrf,readonly) VALUES(?,?,?,?,?,?,?)`,
		hashToken(tok), now.Unix(), now.Add(SessionTTL).Unix(), ua, ip, csrf, boolInt(readonly))
	if err != nil {
		return "", classifyErr(err)
	}
	return tok, nil
}

// LookupSession 校验会话。过期即删除并返回 ErrNotFound（惰性清理，无需后台任务）。
func (s *Store) LookupSession(ctx context.Context, tok string) (*Session, error) {
	if tok == "" {
		return nil, ErrNotFound
	}
	h := hashToken(tok)
	row := s.db.QueryRowContext(ctx, `SELECT csrf, readonly, expires_at FROM sessions WHERE token_hash=?`, h)
	var csrf string
	var ro int
	var exp int64
	if err := row.Scan(&csrf, &ro, &exp); err != nil {
		return nil, ErrNotFound
	}
	if time.Now().Unix() >= exp {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash=?`, h)
		return nil, ErrNotFound
	}
	return &Session{Token: tok, CSRF: csrf, ReadOnly: ro == 1, Expires: time.Unix(exp, 0)}, nil
}

// DeleteSession 注销单个会话（幂等：不存在也不报错）。
func (s *Store) DeleteSession(ctx context.Context, tok string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash=?`, hashToken(tok))
	return classifyErr(err)
}

// DeleteAllSessions 注销全部会话（改口令、降级只读等场景）。
func (s *Store) DeleteAllSessions(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions`)
	return classifyErr(err)
}

// CountSessions 返回当前会话条数。
//
// 用途：测试里断言"某个操作不应创建会话"（例如改口令前的口令复核），
// 以及将来在体检页展示"当前有几个活动会话"。只读、无副作用。
func (s *Store) CountSessions(ctx context.Context) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions`).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count sessions: %w", err)
	}
	return n, nil
}
