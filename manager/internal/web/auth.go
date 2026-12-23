package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"ikev2/manager/internal/store"
)

const (
	sessionCookie        = "ikev2_admin"
	sessionLifetime      = 7 * 24 * time.Hour
	maxActiveSessions    = 1024
	loginRateWindow      = 1 * time.Minute
	loginMaxAttempts     = 10
	loginLimiterMaxHosts = 512
)

type loginRateLimiter struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
}

func newLoginRateLimiter() *loginRateLimiter {
	return &loginRateLimiter{attempts: make(map[string][]time.Time)}
}

func (l *loginRateLimiter) allow(ip string, now time.Time) bool {
	if l == nil {
		return true
	}
	cutoff := now.Add(-loginRateWindow)
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.attempts) > loginLimiterMaxHosts {
		for k, times := range l.attempts {
			kept := pruneTimes(times, cutoff)
			if len(kept) == 0 {
				delete(l.attempts, k)
			} else {
				l.attempts[k] = kept
			}
		}
	}
	recent := pruneTimes(l.attempts[ip], cutoff)
	if len(recent) >= loginMaxAttempts {
		l.attempts[ip] = recent
		return false
	}
	l.attempts[ip] = append(recent, now)
	return true
}

func (l *loginRateLimiter) reset(ip string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	delete(l.attempts, ip)
	l.mu.Unlock()
}

func pruneTimes(times []time.Time, cutoff time.Time) []time.Time {
	n := 0
	for _, t := range times {
		if t.After(cutoff) {
			times[n] = t
			n++
		}
	}
	return times[:n]
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func hashSessionToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func credentialDigest(admin string, passwordHash []byte) []byte {
	h := sha256.New()
	h.Write([]byte(admin))
	h.Write([]byte{0})
	h.Write(passwordHash)
	return h.Sum(nil)
}

// authSessions manages cookie-backed login sessions with optional SQLite persistence
// and lazy expiration. Only SHA-256 digests of raw tokens are stored.
type authSessions struct {
	mu       sync.Mutex
	store    *store.Store
	admin    string
	digest   []byte
	now      func() time.Time
	loaded   bool
	sessions map[string]time.Time // token SHA-256 hex -> expiresAt
}

func (s *Server) ensureAuth() *authSessions {
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()
	if s.authStore != nil {
		return s.authStore
	}
	var db *store.Store
	if s.Accounts != nil && !s.Preview {
		db = s.Accounts.Store
	}
	mgr := &authSessions{
		store:    db,
		admin:    s.Admin,
		digest:   credentialDigest(s.Admin, s.PasswordHash),
		now:      time.Now,
		sessions: make(map[string]time.Time),
	}
	mgr.loadPersisted()
	s.authStore = mgr
	return mgr
}

func (s *Server) ensureLimiter() *loginRateLimiter {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.limiter == nil {
		s.limiter = newLoginRateLimiter()
	}
	return s.limiter
}

func (a *authSessions) loadPersisted() {
	if a.store == nil || a.loaded {
		return
	}
	a.loaded = true
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	items, err := a.store.AdminSessions(ctx)
	if err != nil {
		log.Printf("读取持久化登录会话失败: %v", err)
		return
	}
	now := a.now()
	pruned := false
	for _, item := range items {
		if item.TokenHash == "" || !item.ExpiresAt.After(now) ||
			item.Admin != a.admin || subtle.ConstantTimeCompare(item.PasswordDigest, a.digest) != 1 {
			_ = a.store.DeleteAdminSession(ctx, item.TokenHash)
			pruned = true
			continue
		}
		a.sessions[item.TokenHash] = item.ExpiresAt
	}
	for len(a.sessions) > maxActiveSessions {
		if evicted := a.evictEarliestLocked(); evicted != "" {
			_ = a.store.DeleteAdminSession(ctx, evicted)
		}
	}
	if pruned {
		_ = a.store.PruneAdminSessions(ctx, now)
	}
}

func (a *authSessions) valid(token string) bool {
	if token == "" {
		return false
	}
	now := a.now()
	tokenHash := hashSessionToken(token)
	a.mu.Lock()
	expires, ok := a.sessions[tokenHash]
	if !ok {
		a.mu.Unlock()
		return false
	}
	if !expires.After(now) {
		delete(a.sessions, tokenHash)
		a.mu.Unlock()
		a.deletePersisted(tokenHash)
		return false
	}
	a.mu.Unlock()
	return true
}

func (a *authSessions) create(oldToken string) string {
	var random [32]byte
	_, _ = rand.Read(random[:])
	token := base64.RawURLEncoding.EncodeToString(random[:])
	tokenHash := hashSessionToken(token)
	now := a.now()
	expiresAt := now.Add(sessionLifetime)

	var toDelete []string
	a.mu.Lock()
	for h, exp := range a.sessions {
		if !exp.After(now) {
			delete(a.sessions, h)
			toDelete = append(toDelete, h)
		}
	}
	if oldToken != "" {
		oldHash := hashSessionToken(oldToken)
		if _, ok := a.sessions[oldHash]; ok {
			delete(a.sessions, oldHash)
			toDelete = append(toDelete, oldHash)
		}
	}
	for len(a.sessions) >= maxActiveSessions {
		if evicted := a.evictEarliestLocked(); evicted != "" {
			toDelete = append(toDelete, evicted)
		}
	}
	a.sessions[tokenHash] = expiresAt
	a.mu.Unlock()

	if a.store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		for _, h := range toDelete {
			_ = a.store.DeleteAdminSession(ctx, h)
		}
		if err := a.store.SaveAdminSession(ctx, store.AdminSession{
			TokenHash:      tokenHash,
			Admin:          a.admin,
			PasswordDigest: a.digest,
			ExpiresAt:      expiresAt,
		}); err != nil {
			log.Printf("保存登录会话失败: %v", err)
		}
	}
	return token
}

func (a *authSessions) revoke(token string) {
	if token == "" {
		return
	}
	tokenHash := hashSessionToken(token)
	a.mu.Lock()
	_, existed := a.sessions[tokenHash]
	delete(a.sessions, tokenHash)
	a.mu.Unlock()
	if existed {
		a.deletePersisted(tokenHash)
	}
}

func (a *authSessions) deletePersisted(tokenHash string) {
	if a.store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = a.store.DeleteAdminSession(ctx, tokenHash)
}

func (a *authSessions) evictEarliestLocked() string {
	var oldestHash string
	var oldestExp time.Time
	first := true
	for h, exp := range a.sessions {
		if first || exp.Before(oldestExp) {
			oldestHash = h
			oldestExp = exp
			first = false
		}
	}
	if oldestHash != "" {
		delete(a.sessions, oldestHash)
	}
	return oldestHash
}
