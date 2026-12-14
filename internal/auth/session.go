package auth

import (
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/db"
)

const (
	SessionCookieName = "vps_hub_sid"
	SessionTTL        = 24 * time.Hour
	PreAuthTTL        = 5 * time.Minute
)

var (
	ErrRateLimited    = errors.New("too many failed login attempts")
	ErrInvalidCreds   = errors.New("invalid username or password")
	ErrInvalidPreAuth = errors.New("invalid or expired 2FA token")
	ErrInvalidTOTP    = errors.New("invalid 2FA verification code")
)

type preAuthEntry struct {
	UserID    int64
	IP        string
	ExpiresAt time.Time
}

// LoginResult describes the outcome of Step 1 or Step 2 authentication.
type LoginResult struct {
	Requires2FA  bool        `json:"requires_2fa"`
	PreAuthToken string      `json:"pre_auth_token,omitempty"`
	Session      *db.Session `json:"-"`
	CSRFToken    string      `json:"csrf_token,omitempty"`
	Username     string      `json:"username,omitempty"`
	TOTPEnabled  bool        `json:"totp_enabled"`
	RetryAfter   int         `json:"retry_after_sec,omitempty"`
	Remaining    int         `json:"remaining_attempts,omitempty"`
}

// Manager coordinates login, 2FA, session lifecycle, and rate limiting.
type Manager struct {
	store   *db.Store
	limiter *RateLimiter

	mu       sync.Mutex
	preAuths map[string]preAuthEntry
}

// NewManager creates an auth Manager.
func NewManager(store *db.Store) *Manager {
	return &Manager{
		store:    store,
		limiter:  NewRateLimiter(store),
		preAuths: make(map[string]preAuthEntry),
	}
}

// Limiter exposes the underlying RateLimiter.
func (m *Manager) Limiter() *RateLimiter {
	return m.limiter
}

// LoginStep1 verifies username/password, enforcing IP rate limits and optional 2FA challenge.
func (m *Manager) LoginStep1(username, password, ip, userAgent string) (LoginResult, error) {
	allowed, retryAfter, err := m.limiter.Check(ip)
	if err != nil {
		return LoginResult{}, err
	}
	if !allowed {
		return LoginResult{
			RetryAfter: int(retryAfter.Seconds()) + 1,
		}, ErrRateLimited
	}

	user, err := m.store.GetAdminByUsername(username)
	if err != nil {
		return LoginResult{}, err
	}

	valid := false
	if user != nil {
		ok, vErr := crypto.VerifyPassword(password, user.PasswordHash)
		if vErr == nil && ok {
			valid = true
		}
	}
	if !valid {
		locked, rem, fErr := m.limiter.RecordFailure(ip)
		if fErr != nil {
			return LoginResult{}, fErr
		}
		_ = m.store.AddAuditLog(username, "login_failed", "panel", fmt.Sprintf("ip=%s locked=%v", ip, locked), ip, "failed")
		if locked {
			return LoginResult{
				RetryAfter: int(LockoutDuration.Seconds()),
				Remaining:  0,
			}, ErrRateLimited
		}
		return LoginResult{Remaining: rem}, ErrInvalidCreds
	}

	if user.TOTPEnabled {
		token, err := crypto.RandomHex(24)
		if err != nil {
			return LoginResult{}, err
		}
		m.mu.Lock()
		m.pruneExpiredPreAuthLocked(time.Now().UTC())
		m.preAuths[token] = preAuthEntry{
			UserID:    user.ID,
			IP:        ip,
			ExpiresAt: time.Now().UTC().Add(PreAuthTTL),
		}
		m.mu.Unlock()
		return LoginResult{
			Requires2FA:  true,
			PreAuthToken: token,
			Username:     user.Username,
			TOTPEnabled:  true,
		}, nil
	}

	return m.completeLogin(user, ip, userAgent)
}

// LoginStep2 validates the 2FA TOTP code for a pending preAuthToken.
func (m *Manager) LoginStep2(preAuthToken, totpCode, ip, userAgent string) (LoginResult, error) {
	allowed, retryAfter, err := m.limiter.Check(ip)
	if err != nil {
		return LoginResult{}, err
	}
	if !allowed {
		return LoginResult{
			RetryAfter: int(retryAfter.Seconds()) + 1,
		}, ErrRateLimited
	}

	now := time.Now().UTC()
	m.mu.Lock()
	m.pruneExpiredPreAuthLocked(now)
	entry, ok := m.preAuths[preAuthToken]
	if !ok || now.After(entry.ExpiresAt) || entry.IP != ip {
		m.mu.Unlock()
		return LoginResult{}, ErrInvalidPreAuth
	}
	m.mu.Unlock()

	user, err := m.store.GetAdminByID(entry.UserID)
	if err != nil || user == nil {
		return LoginResult{}, ErrInvalidPreAuth
	}
	secret, err := m.store.GetAdminTOTPSecret(user)
	if err != nil {
		return LoginResult{}, err
	}
	valid, err := crypto.VerifyTOTP(secret, totpCode, now)
	if err != nil || !valid {
		locked, rem, fErr := m.limiter.RecordFailure(ip)
		if fErr != nil {
			return LoginResult{}, fErr
		}
		_ = m.store.AddAuditLog(user.Username, "login_2fa_failed", "panel", fmt.Sprintf("ip=%s locked=%v", ip, locked), ip, "failed")
		if locked {
			m.mu.Lock()
			delete(m.preAuths, preAuthToken)
			m.mu.Unlock()
			return LoginResult{RetryAfter: int(LockoutDuration.Seconds())}, ErrRateLimited
		}
		return LoginResult{Remaining: rem}, ErrInvalidTOTP
	}

	m.mu.Lock()
	delete(m.preAuths, preAuthToken)
	m.mu.Unlock()
	return m.completeLogin(user, ip, userAgent)
}

func (m *Manager) completeLogin(user *db.AdminUser, ip, userAgent string) (LoginResult, error) {
	if err := m.limiter.Reset(ip); err != nil {
		return LoginResult{}, err
	}
	_ = m.store.PurgeExpiredSessions()

	sid, err := crypto.RandomHex(32)
	if err != nil {
		return LoginResult{}, err
	}
	csrf, err := crypto.RandomHex(32)
	if err != nil {
		return LoginResult{}, err
	}
	now := time.Now().UTC()
	sess := db.Session{
		ID:         sid,
		UserID:     user.ID,
		Username:   user.Username,
		CSRFToken:  csrf,
		IP:         ip,
		UserAgent:  truncateString(userAgent, 256),
		CreatedAt:  now,
		ExpiresAt:  now.Add(SessionTTL),
		LastSeenAt: now,
	}
	if err := m.store.CreateSession(sess); err != nil {
		return LoginResult{}, err
	}
	_ = m.store.AddAuditLog(user.Username, "login_success", "panel", "session created", ip, "ok")
	return LoginResult{
		Requires2FA: false,
		Session:     &sess,
		CSRFToken:   csrf,
		Username:    user.Username,
		TOTPEnabled: user.TOTPEnabled,
	}, nil
}

// ValidateSession looks up and refreshes a session ID.
func (m *Manager) ValidateSession(sessionID string) (*db.Session, error) {
	if sessionID == "" {
		return nil, nil
	}
	sess, err := m.store.GetSession(sessionID)
	if err != nil || sess == nil {
		return nil, err
	}
	now := time.Now().UTC()
	if now.Sub(sess.LastSeenAt) > time.Minute {
		_ = m.store.TouchSession(sess.ID, now)
		sess.LastSeenAt = now
	}
	return sess, nil
}

// Logout destroys a single session.
func (m *Manager) Logout(sessionID string) error {
	if sessionID == "" {
		return nil
	}
	return m.store.DeleteSession(sessionID)
}

// KickOtherSessions invalidates all other sessions belonging to userID.
func (m *Manager) KickOtherSessions(userID int64, keepSessionID string) (int64, error) {
	return m.store.DeleteOtherSessions(userID, keepSessionID)
}

// SetSessionCookie writes the hardened session cookie.
func SetSessionCookie(w http.ResponseWriter, sessionID string, expiresAt time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    sessionID,
		Path:     "/",
		Expires:  expiresAt,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
}

// ClearSessionCookie expires the session cookie immediately.
func ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
}

func (m *Manager) pruneExpiredPreAuthLocked(now time.Time) {
	for k, v := range m.preAuths {
		if now.After(v.ExpiresAt) {
			delete(m.preAuths, k)
		}
	}
}

func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
