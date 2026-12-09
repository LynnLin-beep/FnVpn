package auth

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/store"
)

var (
	ErrBadCredentials = errors.New("bad credentials")
	ErrLocked         = errors.New("too many attempts, temporarily locked")
)

const (
	// maxLoginFailures 是触发锁定的失败次数。
	maxLoginFailures = 5

	// maxTrackedIPs 是失败/锁定表的容量上限。
	// 这两张表以客户端 IP 为键，而 IP 空间不可信：攻击者轮换源地址即可让表无限增长
	// （内存耗尽）。超过上限时按"最久未出现"淘汰，代价是被淘汰 IP 的计数归零 ——
	// 属于限流器可接受的精度损失，好过无界增长。
	maxTrackedIPs = 1024
)

// SettingAdminPasswordHash 是管理员口令哈希在 settings 表里的键。
//
// 放在 auth 包而不是 app 包：口令的生命周期（设置/校验/重置/是否已设置）
// 全部归 auth 管，app 只是调用方。API 层也需要读它来判断"是否还需要引导设置"。
const SettingAdminPasswordHash = "admin.password_hash"

// MinPasswordLen 是修改口令时的最小长度。
//
// 设为 3 是刻意的产品决定：家用 NAS 的默认口令是 `111`（开箱即用），
// 若把下限提到 10，"改口令"这条路就会被自己的策略堵死。
// 安全兜底不靠长度，而靠：默认口令在界面上常驻警示 + 登录失败 5 次锁定来源 15 分钟。
const MinPasswordLen = 3

// DefaultAdminPassword 是**未设置口令时**使用的默认口令（开箱即用）。
//
// 它一定会在界面上被显式提示（"正在使用默认口令"），并且一旦用户改口令即失效。
const DefaultAdminPassword = "111"

// SettingPasswordIsDefault 记录"当前口令是否仍是默认口令"。
//
// 为什么要单独存一个标志，而不是每次拿哈希去试：argon2id 校验要 ~100ms，
// 每次进站都试一遍没有意义；而"是否默认口令"直接决定要不要显示安全警示条。
const SettingPasswordIsDefault = "admin.password_is_default"

type Manager struct {
	st        *store.Store
	pwHash    string
	mu        sync.Mutex
	failures  map[string]int
	lastSeen  map[string]time.Time // 仅用于淘汰"最久未出现"的 IP
	lockUntil map[string]time.Time
	lockFor   time.Duration
}

func NewManager(st *store.Store, passwordHash string) *Manager {
	return &Manager{
		st: st, pwHash: passwordHash,
		failures: map[string]int{}, lastSeen: map[string]time.Time{}, lockUntil: map[string]time.Time{},
		lockFor: 15 * time.Minute,
	}
}

// NeedsSetup 报告"还没有设置管理员口令"——首次访问控制台时要走引导设置。
//
// 读库而不是读内存：口令可能被 CLI（admin reset-password）或另一进程改过，
// 以库为准才不会出现"内存里有、库里没有"的假登录。
func (m *Manager) NeedsSetup(ctx context.Context) bool {
	h, err := m.st.GetSetting(ctx, SettingAdminPasswordHash)
	switch {
	case err == nil:
		return h == ""
	case errors.Is(err, store.ErrNotFound):
		return true // 库里没有这个键 = 从来没设置过
	default:
		// 读失败时保守地认为"已设置"：宁可让用户看到登录页并在那里失败，
		// 也不要因为一次读错误把设置入口暴露给任何人（那等于任何人都能改口令）。
		return false
	}
}

// IsUsingDefaultPassword 报告当前是否仍在使用默认口令（用于常驻警示条）。
func (m *Manager) IsUsingDefaultPassword(ctx context.Context) bool {
	v, err := m.st.GetSetting(ctx, SettingPasswordIsDefault)
	return err == nil && v == "1"
}

// SetDefaultPassword 只在"从未设置过口令"时写入默认口令（111）并打上标记。
//
// 用 PutSettingIfAbsent 仲裁：多个进程同时首启时只会有一个真正写入，
// 其余进程读到的仍是"已经设置"的状态，不会互相覆盖。
func (m *Manager) SetDefaultPassword(ctx context.Context) error {
	return m.writePassword(ctx, DefaultAdminPassword, true, true)
}

// SetPassword 设置（覆盖）管理员口令，并同步内存里的哈希。
//
// 只应由两类调用方使用：首次引导（API /auth/setup，且必须校验当前未设置）
// 与 CLI 重置（root）。校验/授权不在这里做——本方法只负责"把口令变成哈希并存库"。
func (m *Manager) SetPassword(ctx context.Context, pw string) error {
	if len([]rune(pw)) < MinPasswordLen {
		return ErrPasswordTooShort
	}
	return m.writePassword(ctx, pw, false, false)
}

// writePassword 是两条路径（默认口令 / 用户口令）的共同实现。
//
//	onlyIfAbsent=true  → 只在此前没有口令时写入（首次引导，避免覆盖用户已改的口令）
//	isDefault=true     → 打上"仍在使用默认口令"标记，界面上会常驻警示
func (m *Manager) writePassword(ctx context.Context, pw string, onlyIfAbsent, isDefault bool) error {
	hash, err := HashPassword(pw)
	if err != nil {
		return err
	}
	if onlyIfAbsent {
		won, err := m.st.PutSettingIfAbsent(ctx, SettingAdminPasswordHash, hash)
		if err != nil {
			return err
		}
		if !won {
			return nil // 别人已经写过，保持库里的那一份
		}
	} else if err := m.st.SetSetting(ctx, SettingAdminPasswordHash, hash); err != nil {
		return err
	}

	m.mu.Lock()
	m.pwHash = hash
	m.mu.Unlock()

	flag := "0"
	if isDefault {
		flag = "1"
	}
	return m.st.SetSetting(ctx, SettingPasswordIsDefault, flag)
}

// LockFor 返回当前锁定窗口长度。上层（API 层）用它渲染"多久后自动解锁"，
// 而不是把 15 分钟硬编码在文案里 —— 测试注入更短窗口时文案要跟着变。
func (m *Manager) LockFor() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lockFor
}

// checkLocked 报告 ip 是否处于锁定中；顺带删除已过期的锁定条目，
// 否则过期条目会永久留在 map 里（既占内存，也让"是否锁定"的语义变脏）。
func (m *Manager) checkLocked(ip string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	until, ok := m.lockUntil[ip]
	if !ok {
		return false
	}
	if time.Now().Before(until) {
		return true
	}
	delete(m.lockUntil, ip)
	return false
}

// noteFailure 记一次失败并返回"此刻是否已被锁定"。调用前不校验锁状态，
// 由 Login 先 checkLocked；拆开是为了让"计数/淘汰策略"能脱离 argon2 单独测试。
func (m *Manager) noteFailure(ip string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()

	if _, tracked := m.failures[ip]; !tracked && len(m.failures)+len(m.lockUntil) >= maxTrackedIPs {
		m.evictLocked(now)
	}
	m.failures[ip]++
	m.lastSeen[ip] = now

	if m.failures[ip] >= maxLoginFailures {
		delete(m.failures, ip)
		delete(m.lastSeen, ip)
		if len(m.lockUntil) >= maxTrackedIPs {
			m.evictOldestLockLocked()
		}
		m.lockUntil[ip] = now.Add(m.lockFor)
		return true
	}
	return false
}

// evictLocked 先清掉已过期的锁定条目，再按"最久未出现"淘汰失败计数条目。
func (m *Manager) evictLocked(now time.Time) {
	for ip, until := range m.lockUntil {
		if !now.Before(until) {
			delete(m.lockUntil, ip)
		}
	}
	if len(m.failures) < maxTrackedIPs {
		return
	}
	oldestIP, oldest := "", time.Time{}
	for ip, ts := range m.lastSeen {
		if oldest.IsZero() || ts.Before(oldest) {
			oldestIP, oldest = ip, ts
		}
	}
	if oldestIP != "" {
		delete(m.failures, oldestIP)
		delete(m.lastSeen, oldestIP)
	}
}

func (m *Manager) evictOldestLockLocked() {
	oldestIP, oldest := "", time.Time{}
	for ip, until := range m.lockUntil {
		if oldest.IsZero() || until.Before(oldest) {
			oldestIP, oldest = ip, until
		}
	}
	if oldestIP != "" {
		delete(m.lockUntil, oldestIP)
	}
}

func (m *Manager) Login(ctx context.Context, pw, ua, ip string) (*store.Session, error) {
	if m.checkLocked(ip) {
		return nil, ErrLocked
	}

	// 口令哈希**以库为准**，不能只信构造时缓存的那一份：
	// `fnosvpn admin reset-password` 由另一个进程写库，若这里读缓存，
	// 用户重置完口令后必须重启服务才能登录 —— 那是运维现场最常见的"改了没用"。
	hash, err := m.st.GetSetting(ctx, SettingAdminPasswordHash)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		// 读库失败 ≠ 口令错误：不记失败次数，避免把"库暂时读不到"演成"账户被锁"。
		return nil, err
	}
	if hash != "" {
		m.mu.Lock()
		m.pwHash = hash // 顺手刷新缓存，后续并发登录少一次查询
		m.mu.Unlock()
	} else {
		hash = m.pwHash
	}

	ok, err := VerifyPassword(hash, pw)
	if err != nil || !ok {
		m.noteFailure(ip)
		return nil, ErrBadCredentials
	}

	m.mu.Lock()
	delete(m.failures, ip)
	delete(m.lastSeen, ip)
	delete(m.lockUntil, ip)
	m.mu.Unlock()

	tok, err := m.st.CreateSession(ctx, false, ua, ip)
	if err != nil {
		return nil, err
	}
	return m.st.LookupSession(ctx, tok)
}

// VerifyPassword 只校验口令是否正确，**不创建会话**。
//
// 为什么需要它：改口令等敏感操作前要"再确认一次当前口令"。若用 Login 来校验，
// 每改一次口令就会在 sessions 表里多一条永远不会被使用的记录，还会把失败计数清零
// （等于给撞库者一个"重置计数"的机会）。
func (m *Manager) VerifyPassword(ctx context.Context, pw, ip string) error {
	if m.checkLocked(ip) {
		return ErrLocked
	}
	hash, err := m.st.GetSetting(ctx, SettingAdminPasswordHash)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if hash == "" {
		m.mu.Lock()
		hash = m.pwHash
		m.mu.Unlock()
	}
	if ok, verr := VerifyPassword(hash, pw); verr != nil || !ok {
		m.noteFailure(ip)
		return ErrBadCredentials
	}
	m.mu.Lock()
	delete(m.failures, ip)
	delete(m.lastSeen, ip)
	delete(m.lockUntil, ip)
	m.mu.Unlock()
	return nil
}

func (m *Manager) Lookup(ctx context.Context, tok string) (*store.Session, error) {
	return m.st.LookupSession(ctx, tok)
}

func (m *Manager) Logout(ctx context.Context, tok string) error {
	return m.st.DeleteSession(ctx, tok)
}
