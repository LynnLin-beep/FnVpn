package store

import (
	"context"
	"database/sql"
	"time"
)

// Event 是事件/审计记录。kind 是稳定标识（如 profile.created、peer.added、
// profile.apply_failed_rolled_back），severity 取 info|warn|error|audit。
//
// detail 只放非敏感补充信息（哈希、路径、命令摘要），**不得**写入密钥或 spec 明文。
type Event struct {
	ID        int64
	At        time.Time
	Kind      string
	Severity  string
	ProfileID string
	PeerID    string
	PolicyID  string
	Message   string
	Detail    string
	Actor     string
}

// AppendEvent 追加事件。At 零值取当前时间，Severity 空取 info。
//
// 审计失败不应拖垮主流程：调用方按需决定是否忽略返回的 error（计划中的调用点
// 都写成 `_ = ...AppendEvent`）。
func (s *Store) AppendEvent(ctx context.Context, ev Event) error {
	if ev.At.IsZero() {
		ev.At = time.Now()
	}
	if ev.Severity == "" {
		ev.Severity = "info"
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO events(at,kind,severity,profile_id,peer_id,policy_id,message,detail,actor)
 VALUES(?,?,?,?,?,?,?,?,?)`,
		ev.At.Unix(), ev.Kind, ev.Severity, nullIfEmptyStr(ev.ProfileID), nullIfEmptyStr(ev.PeerID),
		nullIfEmptyStr(ev.PolicyID), ev.Message, ev.Detail, ev.Actor)
	return classifyErr(err)
}

// ListEvents 按 id 倒序返回 id > sinceID 的事件（增量轮询：前端记住最后一个 id）。
// limit <= 0 或 > 500 时取 200，避免一次拉爆内存。
func (s *Store) ListEvents(ctx context.Context, sinceID int64, limit int) ([]Event, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,at,kind,severity,profile_id,peer_id,policy_id,message,detail,actor
 FROM events WHERE id > ? ORDER BY id DESC LIMIT ?`, sinceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var at int64
		var profileID, peerID, policyID sql.NullString
		if err := rows.Scan(&e.ID, &at, &e.Kind, &e.Severity, &profileID, &peerID, &policyID, &e.Message, &e.Detail, &e.Actor); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0)
		e.ProfileID, e.PeerID, e.PolicyID = profileID.String, peerID.String, policyID.String
		out = append(out, e)
	}
	return out, rows.Err()
}

// SetSetting 写设置项（upsert）。
func (s *Store) SetSetting(ctx context.Context, k, v string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	return classifyErr(err)
}

// PutSettingIfAbsent 只在键不存在时写入（INSERT ... ON CONFLICT DO NOTHING）。
//
// 返回 won=true 表示**本次调用**完成了写入。用于"只能有一个赢家"的引导场景：
// 两个进程同时首启时各自生成一份口令，只有一份会进库；只有抢赢的那个可以把它打印
// 给用户 —— 否则用户记下的是登不进去的那一串（而且库里只有哈希，无从找回）。
func (s *Store) PutSettingIfAbsent(ctx context.Context, k, v string) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO NOTHING`, k, v)
	if err != nil {
		return false, classifyErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// GetSetting 读设置项；不存在返回 ErrNotFound（调用方据此用默认值）。
func (s *Store) GetSetting(ctx context.Context, k string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT v FROM settings WHERE k=?`, k).Scan(&v)
	if err != nil {
		return "", ErrNotFound
	}
	return v, nil
}

// nullIfEmptyStr 把空字符串写成 SQL NULL（events 的可选外键列语义上是"无关联"）。
func nullIfEmptyStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}
