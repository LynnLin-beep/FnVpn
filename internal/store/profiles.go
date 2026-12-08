package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

const profileColumns = `id,name,protocol,role,enabled,autostart,boot_guard,spec_enc,spec_meta,generation,iface,table_id,mark,state,state_reason,last_error,created_at,updated_at`

// CreateProfile 插入实例。spec_enc 必须是 secrets.Sealer 的密文（本层不做加密）。
// 名称全局唯一：冲突返回 ErrDuplicate，由 API 转成 409。
func (s *Store) CreateProfile(ctx context.Context, p *domain.Profile, sealedSpec []byte, meta string) error {
	if len(sealedSpec) == 0 {
		// 空密文会让 LoadProfileSpec 永久失败，属于调用方 bug：当场拒绝，别静默落库。
		return fmt.Errorf("store: create profile %s: spec_enc must not be empty", p.ID)
	}
	if meta == "" {
		meta = "{}"
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO profiles
 (id,name,protocol,role,enabled,autostart,boot_guard,spec_enc,spec_meta,generation,iface,table_id,mark,state,state_reason,last_error,created_at,updated_at)
 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.Name, string(p.Protocol), string(p.Role), boolInt(p.Enabled), boolInt(p.AutoStart), boolInt(p.BootGuard),
		sealedSpec, meta, p.Generation, p.Iface, p.TableID, int64(p.Mark), string(p.State), p.StateReason, p.LastError,
		p.CreatedAt.Unix(), p.UpdatedAt.Unix())
	return classifyErr(err)
}

// GetProfile 返回元数据、封存密文与公开摘要（spec_meta）。
// 返回的 sealed 是密文，可直接交给 Sealer.Open；调用方不得把它当明文用。
func (s *Store) GetProfile(ctx context.Context, id string) (*domain.Profile, []byte, string, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+profileColumns+` FROM profiles WHERE id=?`, id)
	p, sealed, meta, err := scanProfile(row)
	if err != nil {
		return nil, nil, "", err
	}
	return p, sealed, meta, nil
}

// ListProfiles 按创建时间升序列出全部实例（不含封存密文：列表页用不到，也就不必解密）。
func (s *Store) ListProfiles(ctx context.Context) ([]*domain.Profile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,protocol,role,enabled,autostart,boot_guard,generation,iface,table_id,mark,state,state_reason,last_error,created_at,updated_at
 FROM profiles ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*domain.Profile
	for rows.Next() {
		var p domain.Profile
		var proto, role, state string
		var enabled, autostart, bootguard int
		var mark, created, updated int64
		if err := rows.Scan(&p.ID, &p.Name, &proto, &role, &enabled, &autostart, &bootguard, &p.Generation,
			&p.Iface, &p.TableID, &mark, &state, &p.StateReason, &p.LastError, &created, &updated); err != nil {
			return nil, err
		}
		p.Protocol, p.Role, p.State = domain.Protocol(proto), domain.Role(role), domain.State(state)
		p.Enabled, p.AutoStart, p.BootGuard = enabled == 1, autostart == 1, bootguard == 1
		p.Mark = uint32(mark)
		p.CreatedAt, p.UpdatedAt = time.Unix(created, 0), time.Unix(updated, 0)
		out = append(out, &p)
	}
	return out, rows.Err()
}

// UpdateProfileState 只改状态机字段（state/state_reason/last_error），永不触碰 spec_enc。
func (s *Store) UpdateProfileState(ctx context.Context, id string, st domain.State, reason, lastErr string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE profiles SET state=?, state_reason=?, last_error=?, updated_at=? WHERE id=?`,
		string(st), reason, lastErr, time.Now().Unix(), id)
	if err != nil {
		return classifyErr(err)
	}
	return requireRow(res, "profile", id)
}

// UpdateProfileFields 更新规格密文与分配结果。
//
// 保护性语义（防事故）：sealed/meta 为 nil 或空时**跳过**对应列，绝不用空值覆盖已有密文 ——
// 否则一次"只改 iface"的调用就会把 spec_enc 清空，实例从此无法应用（等于数据丢失）。
// 需要显式清空 spec_enc 的场景不存在：删除实例请用 DeleteProfile。
func (s *Store) UpdateProfileFields(ctx context.Context, id string, sealed []byte, meta string, gen int64, iface string, tableID, idx int) error {
	// idx<=0 表示"这次不改分配结果"：此时**保留原 mark**，不写 0x5600 —— 裸的 0x5600
	// 形似一个合法规则号（idx 位为 0），会让 ip rule 编译出无法归因的规则。
	// 与 spec_enc 的 CASE 保护同思路：没给值就不覆盖。
	// mark 的值只来自 domain.MarkFor（0x5600|idx 的唯一实现）。idx<=0 时不计算 ——
	// 该值在 SQL 里被 CASE 挡掉，但 domain.MarkFor 对越界是 fail-fast 的（panic），
	// 所以必须先按 idx>0 分支，不能让"这次不改分配结果"的调用走到它。
	var mark uint32
	if idx > 0 {
		mark = domain.MarkFor(idx)
	}
	// iface 同样走 CASE 保护：空串表示"这次不改接口名"。它曾被无条件写入，于是
	// PATCH /profiles/{id}（只改规格、iface 传空）会把接口名抹成空串，配置路径与
	// 观测目标随之失去指向 —— 一次改 MTU 就打断一条正在跑的隧道。
	res, err := s.db.ExecContext(ctx, `UPDATE profiles SET
  spec_enc  = CASE WHEN length(?) > 0 THEN ? ELSE spec_enc  END,
  spec_meta = CASE WHEN length(?) > 0 THEN ? ELSE spec_meta END,
  mark      = CASE WHEN ? > 0 THEN ? ELSE mark END,
  iface     = CASE WHEN length(?) > 0 THEN ? ELSE iface END,
  generation=?, table_id=?, updated_at=?
 WHERE id=?`,
		sealed, sealed, meta, meta, idx, int64(mark), iface, iface, gen, tableID, time.Now().Unix(), id)
	if err != nil {
		return classifyErr(err)
	}
	return requireRow(res, "profile", id)
}

// BumpGeneration 只推进代际，绝不触碰 spec_enc（避免把已封存规格覆盖成空）。
func (s *Store) BumpGeneration(ctx context.Context, id string, gen int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE profiles SET generation=?, updated_at=? WHERE id=?`, gen, time.Now().Unix(), id)
	if err != nil {
		return classifyErr(err)
	}
	return requireRow(res, "profile", id)
}

// DeleteProfile 删除实例；对端由 peers.profile_id 的 ON DELETE CASCADE 级联清理。
// 隧道编号不随删除回收（见 AllocateIdx/ReleaseIdx 的语义说明）。
//
// 删除不存在的 id 返回 ErrNotFound（**刻意不是幂等 nil**）：由 API 层决定是否把 404
// 当成功（例如 UI 重复点删除）。这里如实报告"没有删到任何行"，避免"删除成功"的假象。
func (s *Store) DeleteProfile(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM profiles WHERE id=?`, id)
	if err != nil {
		return classifyErr(err)
	}
	return requireRow(res, "profile", id)
}

// LoadProfileSpec 是 API 层读取规格的唯一入口：解封 + 结构解码 + 语义校验。
//
// 三种出口（与 domain.DecodeSpecValidated 一致）：
//   - 库错/未配置 Sealer/密文被篡改或密钥不符/信封坏 → (nil, nil, err)
//   - 解开了但有 error 级 issue                     → (nil, issues, nil)
//   - 解开了且可用                                   → (spec, issues, nil)
//
// 绝不返回"零值但没报错"的 spec：那会让上层拿空配置去 apply。
func (s *Store) LoadProfileSpec(ctx context.Context, id string) (domain.Spec, []domain.Issue, error) {
	sealer := s.sealerRef()
	if sealer == nil {
		return nil, nil, ErrNoSealer
	}
	var sealed []byte
	err := s.db.QueryRowContext(ctx, `SELECT spec_enc FROM profiles WHERE id=?`, id).Scan(&sealed)
	if err == sql.ErrNoRows {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	plain, err := sealer.Open(sealed)
	if err != nil {
		// 错误里只带实例 ID，绝不回显任何明文片段。
		return nil, nil, fmt.Errorf("store: 解封实例 %s 的规格失败（密文损坏或主密钥不匹配）: %w", id, err)
	}
	spec, issues, err := domain.DecodeSpecValidated(plain)
	if err != nil {
		return nil, nil, fmt.Errorf("store: 解码实例 %s 的规格失败: %w", id, err)
	}
	return spec, issues, nil
}

// scanProfile 把一行 profile 解成 (Profile, 封存密文, spec_meta)。
func scanProfile(row *sql.Row) (*domain.Profile, []byte, string, error) {
	var p domain.Profile
	var proto, role, state string
	var enabled, autostart, bootguard int
	var mark, created, updated int64
	var sealed []byte
	var meta string
	err := row.Scan(&p.ID, &p.Name, &proto, &role, &enabled, &autostart, &bootguard, &sealed, &meta,
		&p.Generation, &p.Iface, &p.TableID, &mark, &state, &p.StateReason, &p.LastError, &created, &updated)
	if err == sql.ErrNoRows {
		return nil, nil, "", ErrNotFound
	}
	if err != nil {
		return nil, nil, "", err
	}
	p.Protocol, p.Role, p.State = domain.Protocol(proto), domain.Role(role), domain.State(state)
	p.Enabled, p.AutoStart, p.BootGuard = enabled == 1, autostart == 1, bootguard == 1
	p.Mark = uint32(mark)
	p.CreatedAt, p.UpdatedAt = time.Unix(created, 0), time.Unix(updated, 0)
	return &p, sealed, meta, nil
}

// AllocateIdx 为该实例分配隧道编号（1..MaxIdx），返回已分配/已持有的编号。
//
// 语义（P1 冻结，后续任务的规则编译与 ip rule 都依赖它）：
//   - idx_alloc 的每一行都存在即占用，**包括 released=1 的行**；
//   - 只挑"整行不存在"的最小号，因此同一 idx 永不会被二次分配给另一个实例；
//   - 同一 profile 重复调用是幂等的：已持有（released=0）则原样返回；
//     已显式释放（released=1）则视为不再持有，分配一个新号（旧行永久占位）；
//   - 1..254 全被占用时返回 ErrIdxExhausted，不做回收/压缩整理（254 即产品上限，P2 再加整理命令）。
func (s *Store) AllocateIdx(ctx context.Context, profileID string) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, classifyErr(err)
	}
	defer func() { _ = tx.Rollback() }()

	var held int
	err = tx.QueryRowContext(ctx, `SELECT idx FROM idx_alloc WHERE profile_id=? AND released=0 ORDER BY idx LIMIT 1`, profileID).Scan(&held)
	switch {
	case err == nil:
		return held, classifyErr(tx.Commit())
	case !errors.Is(err, sql.ErrNoRows):
		return 0, classifyErr(err)
	}

	var idx int
	// 一条 SQL 找出"最小空闲号"：递归序列 1..MaxIdx LEFT JOIN 已有分配行。
	err = tx.QueryRowContext(ctx, `
WITH RECURSIVE seq(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM seq WHERE x < ?)
SELECT COALESCE(MIN(seq.x), 0) FROM seq LEFT JOIN idx_alloc a ON a.idx = seq.x WHERE a.idx IS NULL`, MaxIdx).Scan(&idx)
	if err != nil {
		return 0, classifyErr(err)
	}
	if idx == 0 {
		// P1 不压缩整理：254 用尽就是产品上限（P2 再加整理命令）。
		return 0, errIdxExhausted
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO idx_alloc(idx, profile_id, released) VALUES(?,?,0)`, idx, profileID); err != nil {
		return 0, classifyErr(err)
	}
	return idx, classifyErr(tx.Commit())
}

// ReleaseIdx 标记该实例的编号已释放；**不回收**该编号（后续分配不会再用到它）。
func (s *Store) ReleaseIdx(ctx context.Context, profileID string) error {
	// 幂等：从未分配过（或已释放过）的 profile 不报错 —— 调用点常见于"创建失败后归还"。
	_, err := s.db.ExecContext(ctx, `UPDATE idx_alloc SET released=1 WHERE profile_id=? AND released=0`, profileID)
	return classifyErr(err)
}

// CompactReport 是一次编号整理的结果。
type CompactReport struct {
	Reclaimed []int `json:"reclaimed"`
}

// CompactIdx 回收「已释放且无任何 profile 引用」的编号行。必须是显式动作
// （不随 apply 自动跑）：它会让旧日志/旧快照里的 idx 指向新实例。
//
// 与 AllocateIdx 的分工：AllocateIdx 只挑"整行不存在"的最小编号，因此同一 idx
// 永不会被二次分配给另一个实例；本方法把 released=1 且**没有任何 profile 的
// table_id 与之相同**的行整行删除，从而把编号还给分配池。二者合起来的语义是：
// 编号默认永不回收，回收只能由用户显式触发。
//
// dryRun 只报告不删行（给 UI 预览用）。
func (s *Store) CompactIdx(ctx context.Context, dryRun bool) (CompactReport, error) {
	rep := CompactReport{}
	rows, err := s.db.QueryContext(ctx, `
SELECT a.idx FROM idx_alloc a LEFT JOIN profiles p ON p.table_id = a.idx
WHERE a.released=1 AND p.id IS NULL ORDER BY a.idx`)
	if err != nil {
		return rep, classifyErr(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var idx int
		if err := rows.Scan(&idx); err != nil {
			return rep, classifyErr(err)
		}
		rep.Reclaimed = append(rep.Reclaimed, idx)
	}
	if err := rows.Err(); err != nil {
		return rep, classifyErr(err)
	}
	if dryRun || len(rep.Reclaimed) == 0 {
		return rep, nil
	}
	// 报告只列**真正删掉**的行：SELECT 是快照，若两语句之间有 profile 指向了该 idx，
	// reclaimIdx 的守卫会拒绝删除 —— 此时不能把"想删"谎报成"已回收"。
	kept := rep.Reclaimed[:0]
	for _, idx := range rep.Reclaimed {
		n, err := s.reclaimIdx(ctx, idx)
		if err != nil {
			return rep, err
		}
		if n > 0 {
			kept = append(kept, idx)
		}
	}
	rep.Reclaimed = kept
	return rep, nil
}

// reclaimIdx 删除一行可回收的编号，返回实际删除的行数（0 = 守卫拒绝）。
//
// 守卫必须在 DELETE 自身上，不能只依赖 CompactIdx 的 SELECT：SELECT 只是快照。
// 万一将来出现绕过 AllocateIdx 直接写 profiles.table_id 的路径，仅凭 `released=1`
// 就会把**在跑实例**的编号回收再分配给别人（两条隧道抢同一个 mark/table）。
// 因此单语句里同时要求两件事：该行已释放，且没有任何 profile 的 table_id 指向它。
func (s *Store) reclaimIdx(ctx context.Context, idx int) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM idx_alloc
WHERE idx=? AND released=1
  AND NOT EXISTS (SELECT 1 FROM profiles p WHERE p.table_id = idx_alloc.idx)`, idx)
	if err != nil {
		return 0, classifyErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, classifyErr(err)
	}
	return n, nil
}

// SetProfileEnabled 同步 profiles.enabled（对外可见的"是否启用"）。
//
// 为什么单独一条语句：enable/disable/apply 都已经在改 state，但 enabled 是对外
// 表现的另一个维度（UI 与未来开机自启都读它）。它曾经恒为 false —— 于是
// "启动"之后 GET /profiles/{id} 仍然说 enabled=false，前后矛盾。
// 只碰 enabled/updated_at，绝不触碰 spec_enc（与 BumpGeneration 同一条规矩）。
func (s *Store) SetProfileEnabled(ctx context.Context, id string, enabled bool) error {
	res, err := s.db.ExecContext(ctx, `UPDATE profiles SET enabled=?, updated_at=? WHERE id=?`,
		boolInt(enabled), time.Now().Unix(), id)
	if err != nil {
		return classifyErr(err)
	}
	return requireRow(res, "profile", id)
}
