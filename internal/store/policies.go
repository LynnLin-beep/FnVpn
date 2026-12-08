package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
)

// 策略写路径的哨兵错误。上层用 errors.Is 分支，用 PolicyError.Code 拿稳定错误码：
//
//	POLICY_INVALID          模型校验失败（Issues 里逐条给出）
//	HOPS_PRIORITY_CONFLICT  候选优先级不是 1..N 连续唯一（**不能**复用 ErrDuplicate：
//	                        "名称已存在"会让用户去改名字，而真正的问题是优先级序列）
//	HOPS_PROFILE_MISSING    候选出口引用了不存在的实例（errors.Is(err, ErrNotFound) 为真）
//	ON_ALL_DOWN_INVALID     on_all_down 不是 block|direct
var (
	ErrPolicyInvalid        = errors.New("策略校验未通过")
	ErrHopsPriorityConflict = errors.New("候选优先级必须从 1 连续且唯一")
)

// PolicyError 是策略写路径的结构化错误：Code 是稳定标识（API 直接映射成 400 错误码），
// Issues 只在模型校验失败时填充，err 供 errors.Is 判定底层语义。
type PolicyError struct {
	Code   string
	Msg    string
	Issues []domain.Issue
	err    error
}

func (e *PolicyError) Error() string {
	if e.Msg != "" {
		return e.Msg
	}
	return e.Code
}

func (e *PolicyError) Unwrap() error { return e.err }

// hasIssueCode 报告 issues 里是否有该 Code 的 error 级条目。
func hasIssueCode(iss []domain.Issue, code string) bool {
	for _, i := range iss {
		if i.Code == code && i.Severity == domain.SeverityError {
			return true
		}
	}
	return false
}

// validatePolicy 是写路径的唯一校验入口：**规则本身仍由 policy.Validate 拥有**，
// 这里只做"错误码归类" —— 优先级问题单列成 HOPS_PRIORITY_CONFLICT，其余归 POLICY_INVALID。
func validatePolicy(p *policy.Policy) *PolicyError {
	iss := p.Validate()
	if hasIssueCode(iss, "HOP_PRIORITY_INVALID") {
		return &PolicyError{
			Code:   "HOPS_PRIORITY_CONFLICT",
			Msg:    "候选优先级必须从 1 连续且唯一（不能有重复、空档或 <1 的值）",
			Issues: iss,
			err:    ErrHopsPriorityConflict,
		}
	}
	if domain.HasErrors(iss) {
		return &PolicyError{Code: "POLICY_INVALID", Msg: "策略校验未通过", Issues: iss, err: ErrPolicyInvalid}
	}
	return nil
}

// checkHopProfiles 校验候选出口引用的实例存在。
//
// 为什么在代码里查而不是加外键：policy_hops.profile_id 是既有表（0001）的列，
// SQLite 不支持给已有表 ALTER 出外键。悬空 profile 会让编译期生不出路由，
// 所以写入时当场拒绝（ErrNotFound 语义 + HOPS_PROFILE_MISSING 码）。
// ProfileID=="" 表示直连，永远合法。
func checkHopProfiles(ctx context.Context, tx *sql.Tx, p *policy.Policy) error {
	for _, h := range p.Egress {
		if h.ProfileID == "" {
			continue
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM profiles WHERE id=?`, h.ProfileID).Scan(&n); err != nil {
			return classifyErr(err)
		}
		if n == 0 {
			return &PolicyError{
				Code: "HOPS_PROFILE_MISSING",
				Msg:  fmt.Sprintf("候选出口引用了不存在的实例 %s（策略 %s）", h.ProfileID, p.ID),
				err:  ErrNotFound,
			}
		}
	}
	return nil
}

// policyColumns 是 policies 表的读取列。created_at 不在 Policy 里（排序用），
// on_all_down 是 R1 新增列（0003 迁移）。
const policyColumns = `id,name,enabled,classifier,health,switchback,sort_order,on_all_down`

// policyRow 是 policies 表的扫描中转：classifier/health 以 JSON 文本存储，读时再解。
type policyRow struct {
	ID         string
	Name       string
	Enabled    int
	Classifier string
	Health     string
	Switchback string
	SortOrder  int
	OnAllDown  string
}

// toPolicy 把一行转成领域对象。
//
// classifier/health 解不开时**返回错误而不是留空值**：一条读不出来的分类条件若被当作
// "无条件的兜底策略"，编译期会把全量流量塞进隧道 —— 宁可让这一行读取失败（上层报错、
// 跳过该策略），也不能静默放大策略的命中范围。
func (r policyRow) toPolicy() (*policy.Policy, error) {
	c, err := policy.UnmarshalClassifier(r.Classifier)
	if err != nil {
		return nil, fmt.Errorf("store: policy %s classifier: %w", r.ID, err)
	}
	h, err := policy.UnmarshalHealth(r.Health)
	if err != nil {
		return nil, fmt.Errorf("store: policy %s health: %w", r.ID, err)
	}
	onAllDown := r.OnAllDown
	if onAllDown == "" {
		onAllDown = policy.OnAllDownBlock // 老行/手工写入的空值一律按安全默认解释
	}
	return &policy.Policy{
		ID: r.ID, Name: r.Name, Enabled: r.Enabled == 1, SortOrder: r.SortOrder,
		Match: c, Health: h, Switchback: policy.SwitchbackMode(r.Switchback), OnAllDown: onAllDown,
	}, nil
}

// switchbackValue 把空值归一成 "auto"（schema 默认值同义）：
// 库里不留空串，下游 failover/API 读到 switchback 时不必再猜一次默认值。
func switchbackValue(m policy.SwitchbackMode) string {
	if m == "" {
		return string(policy.SwitchbackAuto)
	}
	return string(m)
}

// onAllDownValue 归一 on_all_down（"" → 'block'），非法值返回 ON_ALL_DOWN_INVALID。
//
// 为什么写入端再查一次：Validate 已经查过，但库是最后一道闸 —— 直接调 store 的
// 内部工具/脚本也不该能写进第三种取值。取值集合由 policy.OnAllDownValue 拥有。
func onAllDownValue(v string) (string, error) {
	norm, ok := policy.OnAllDownValue(v)
	if !ok {
		return "", &PolicyError{
			Code: "ON_ALL_DOWN_INVALID",
			Msg:  fmt.Sprintf("on_all_down 只能是 block|direct，得 %q", v),
			Issues: []domain.Issue{{
				Field: "on_all_down", Code: "ON_ALL_DOWN_INVALID", Severity: domain.SeverityError,
				Message: "全断时行为只能是 block|direct", Hint: "默认 block",
			}},
			err: ErrPolicyInvalid,
		}
	}
	return norm, nil
}

// CreatePolicy 插入策略与它的有序候选（单事务）。
//
// 候选是**整体有序语义**（priority 从 1 连续），所以先 DELETE 再按序 INSERT，
// 而不是逐条 upsert —— 后者会让删掉的旧候选残留在库里。
func (s *Store) CreatePolicy(ctx context.Context, p *policy.Policy) error {
	if err := validatePolicy(p); err != nil {
		return err
	}
	onAllDown, err := onAllDownValue(p.OnAllDown)
	if err != nil {
		return err
	}
	cls, err := policy.MarshalClassifier(p.Match)
	if err != nil {
		return err
	}
	hp, err := policy.MarshalHealth(p.Health)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return classifyErr(err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := checkHopProfiles(ctx, tx, p); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO policies
 (id,name,enabled,classifier,health,switchback,sort_order,on_all_down,created_at)
 VALUES (?,?,?,?,?,?,?,?,?)`,
		p.ID, p.Name, boolInt(p.Enabled), cls, hp, switchbackValue(p.Switchback), p.SortOrder,
		onAllDown, time.Now().Unix()); err != nil {
		return classifyErr(err)
	}
	if err := replaceHops(ctx, tx, p); err != nil {
		return err
	}
	return classifyErr(tx.Commit())
}

// UpdatePolicy 更新策略与候选（单事务，候选整体替换）。
func (s *Store) UpdatePolicy(ctx context.Context, p *policy.Policy) error {
	if err := validatePolicy(p); err != nil {
		return err
	}
	onAllDown, err := onAllDownValue(p.OnAllDown)
	if err != nil {
		return err
	}
	cls, err := policy.MarshalClassifier(p.Match)
	if err != nil {
		return err
	}
	hp, err := policy.MarshalHealth(p.Health)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return classifyErr(err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := checkHopProfiles(ctx, tx, p); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE policies SET
  name=?, enabled=?, classifier=?, health=?, switchback=?, sort_order=?, on_all_down=?
 WHERE id=?`,
		p.Name, boolInt(p.Enabled), cls, hp, switchbackValue(p.Switchback), p.SortOrder,
		onAllDown, p.ID)
	if err != nil {
		return classifyErr(err)
	}
	if err := requireRow(res, "policy", p.ID); err != nil {
		return err
	}
	if err := replaceHops(ctx, tx, p); err != nil {
		return err
	}
	return classifyErr(tx.Commit())
}

// replaceHops 在事务内整体替换候选出口（按优先级升序写入）。
//
// PK (policy_id, priority) 冲突**不能**走 classifyErr（它会说是"名称已存在"，错码）：
// 这里单列成 HOPS_PRIORITY_CONFLICT，让 API/UI 指到优先级而不是名字。
func replaceHops(ctx context.Context, tx *sql.Tx, p *policy.Policy) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM policy_hops WHERE policy_id=?`, p.ID); err != nil {
		return classifyErr(err)
	}
	for _, h := range p.HopsSorted() {
		if _, err := tx.ExecContext(ctx, `INSERT INTO policy_hops (policy_id,priority,profile_id) VALUES (?,?,?)`,
			p.ID, h.Priority, nullIfEmptyStr(h.ProfileID)); err != nil {
			if strings.Contains(err.Error(), "UNIQUE constraint failed") {
				return &PolicyError{
					Code: "HOPS_PRIORITY_CONFLICT",
					Msg:  fmt.Sprintf("候选优先级 %d 重复（策略 %s）", h.Priority, p.ID),
					err:  ErrHopsPriorityConflict,
				}
			}
			return classifyErr(err)
		}
	}
	return nil
}

// GetPolicy 读回策略与候选。不存在返回 ErrNotFound。
func (s *Store) GetPolicy(ctx context.Context, id string) (*policy.Policy, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+policyColumns+` FROM policies WHERE id=?`, id)
	var r policyRow
	err := row.Scan(&r.ID, &r.Name, &r.Enabled, &r.Classifier, &r.Health, &r.Switchback, &r.SortOrder, &r.OnAllDown)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	p, err := r.toPolicy()
	if err != nil {
		return nil, err
	}
	hops, err := s.hopsOf(ctx, id)
	if err != nil {
		return nil, err
	}
	p.Egress = hops
	return p, nil
}

// ListPolicies 按（sort_order, created_at, id）列出全部策略。
// 候选用一条查询批量取回再分组，避免 N+1。
func (s *Store) ListPolicies(ctx context.Context) ([]*policy.Policy, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+policyColumns+` FROM policies ORDER BY sort_order, created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*policy.Policy
	for rows.Next() {
		var r policyRow
		if err := rows.Scan(&r.ID, &r.Name, &r.Enabled, &r.Classifier, &r.Health, &r.Switchback, &r.SortOrder, &r.OnAllDown); err != nil {
			return nil, err
		}
		p, err := r.toPolicy()
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	all, err := s.allHops(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range out {
		p.Egress = all[p.ID]
	}
	return out, nil
}

// DeletePolicy 硬删除策略：policy_hops / policy_runtime 靠外键 ON DELETE CASCADE 清掉。
// 留下孤儿候选会让下一轮编译读到"已删除策略的出口"。
func (s *Store) DeletePolicy(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM policies WHERE id=?`, id)
	if err != nil {
		return classifyErr(err)
	}
	return requireRow(res, "policy", id)
}

// hopsOf 读回单条策略的候选（按优先级升序；profile_id 为 NULL 表示直连）。
func (s *Store) hopsOf(ctx context.Context, policyID string) ([]policy.EgressHop, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT priority, profile_id FROM policy_hops WHERE policy_id=? ORDER BY priority`, policyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []policy.EgressHop
	for rows.Next() {
		var prio int
		var profile sql.NullString
		if err := rows.Scan(&prio, &profile); err != nil {
			return nil, err
		}
		out = append(out, policy.EgressHop{Priority: prio, ProfileID: profile.String})
	}
	return out, rows.Err()
}

// allHops 读回全部候选并按 policy_id 分组（ListPolicies 用）。
func (s *Store) allHops(ctx context.Context) (map[string][]policy.EgressHop, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT policy_id, priority, profile_id FROM policy_hops ORDER BY policy_id, priority`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]policy.EgressHop{}
	for rows.Next() {
		var policyID string
		var prio int
		var profile sql.NullString
		if err := rows.Scan(&policyID, &prio, &profile); err != nil {
			return nil, err
		}
		out[policyID] = append(out[policyID], policy.EgressHop{Priority: prio, ProfileID: profile.String})
	}
	return out, rows.Err()
}

// SetActiveHop 记录策略当前生效的出口（UPSERT）。
//
// why 落库：switchback=auto 的 hold-down 需要"该出口从何时起生效"；重启后若丢失，
// 会立刻回切一次、产生一轮规则抖动。健康状态本身刻意不落库（重新探测更诚实）。
func (s *Store) SetActiveHop(ctx context.Context, policyID, profileID string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO policy_runtime (policy_id,profile_id,since) VALUES (?,?,?)
 ON CONFLICT(policy_id) DO UPDATE SET profile_id=excluded.profile_id, since=excluded.since`,
		policyID, profileID, at.Unix())
	return classifyErr(err)
}

// ActiveHops 返回全部策略当前生效出口（无记录的策略不出现在结果里）。
func (s *Store) ActiveHops(ctx context.Context) (map[string]policy.ActiveHop, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT policy_id, profile_id, since FROM policy_runtime`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]policy.ActiveHop{}
	for rows.Next() {
		var policyID, profileID string
		var since int64
		if err := rows.Scan(&policyID, &profileID, &since); err != nil {
			return nil, err
		}
		out[policyID] = policy.ActiveHop{ProfileID: profileID, Since: time.Unix(since, 0).UTC()}
	}
	return out, rows.Err()
}
