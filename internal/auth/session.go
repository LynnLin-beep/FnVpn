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

// MinPasswordLen 是设置口令时的最小长度。
// 这是"唯一一次由用户自己决定口令"的场景（安装期不再生成随机口令），
// 太短的弱口令比随机 16 位更容易被撞开，因此下限设 10。
const MinPasswordLen = 10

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

// SetPassword 设置（覆盖）管理员口令，并同步内存里的哈希。
//
// 只应由两类调用方使用：首次引导（API /auth/setup，且必须校验当前未设置）
// 与 CLI 重置（root）。校验/授权不在这里做——本方法只负责"把口令变成哈希并存库"。
func (m *Manager) SetPassword(ctx context.Context, pw string) error {
	if len([]rune(pw)) < MinPasswordLen {
		return ErrPasswordTooShort
	}
	hash, err := HashPassword(pw)
	if err != nil {
		return err
	}
	if err := m.st.SetSetting(ctx, SettingAdminPasswordHash, hash); err != nil {
		return err
	}
	m.mu.Lock()
	m.pwHash = hash
	m.mu.Unlock()
	return nil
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

	ok, err := VerifyPassword(m.pwHash, pw)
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

func (m *Manager) Lookup(ctx context.Context, tok string) (*store.Session, error) {
	return m.st.LookupSession(ctx, tok)
}

func (m *Manager) Logout(ctx context.Context, tok string) error {
	return m.st.DeleteSession(ctx, tok)
}
