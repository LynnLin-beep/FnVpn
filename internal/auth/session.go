package auth

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/store"
)

var (
	ErrBadCredentials = errors.New("bad credentials")
	ErrLocked         = errors.New("too many attempts, temporarily locked")
)

type Manager struct {
	st        *store.Store
	pwHash    string
	mu        sync.Mutex
	failures  map[string]int
	lockUntil map[string]time.Time
	lockFor   time.Duration
}

func NewManager(st *store.Store, passwordHash string) *Manager {
	return &Manager{
		st: st, pwHash: passwordHash,
		failures: map[string]int{}, lockUntil: map[string]time.Time{},
		lockFor: 15 * time.Minute,
	}
}

func (m *Manager) Login(ctx context.Context, pw, ua, ip string) (*store.Session, error) {
	m.mu.Lock()
	if until, ok := m.lockUntil[ip]; ok && time.Now().Before(until) {
		m.mu.Unlock()
		return nil, ErrLocked
	}
	m.mu.Unlock()

	ok, err := VerifyPassword(m.pwHash, pw)
	if err != nil || !ok {
		m.mu.Lock()
		m.failures[ip]++
		if m.failures[ip] >= 5 {
			m.lockUntil[ip] = time.Now().Add(m.lockFor)
			m.failures[ip] = 0
		}
		m.mu.Unlock()
		return nil, ErrBadCredentials
	}

	m.mu.Lock()
	delete(m.failures, ip)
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
