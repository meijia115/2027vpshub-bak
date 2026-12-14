package auth

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/meijia115/2027vpshub/internal/db"
)

const (
	MaxLoginFailures = 5
	LockoutDuration  = 15 * time.Minute
	AttemptWindow    = 15 * time.Minute
)

// RateLimiter enforces IP-based login failure lockouts backed by SQLite.
type RateLimiter struct {
	store *db.Store
	nowFn func() time.Time
}

// NewRateLimiter creates a RateLimiter using store.
func NewRateLimiter(store *db.Store) *RateLimiter {
	return &RateLimiter{
		store: store,
		nowFn: func() time.Time { return time.Now().UTC() },
	}
}

// Check returns whether ip is permitted to attempt login and remaining lockout duration if blocked.
func (rl *RateLimiter) Check(ip string) (bool, time.Duration, error) {
	now := rl.nowFn()
	attempt, err := rl.store.GetLoginAttempt(ip)
	if err != nil {
		return false, 0, err
	}
	if attempt == nil {
		return true, 0, nil
	}
	if attempt.LockedUntil.Valid && now.Before(attempt.LockedUntil.Time) {
		return false, attempt.LockedUntil.Time.Sub(now), nil
	}
	return true, 0, nil
}

// RecordFailure increments failed attempts for ip and locks the IP after MaxLoginFailures.
func (rl *RateLimiter) RecordFailure(ip string) (locked bool, remainingAttempts int, err error) {
	now := rl.nowFn()
	attempt, err := rl.store.GetLoginAttempt(ip)
	if err != nil {
		return false, 0, err
	}

	var next db.LoginAttempt
	next.IP = ip
	next.UpdatedAt = now

	if attempt == nil ||
		(attempt.LockedUntil.Valid && !now.Before(attempt.LockedUntil.Time)) ||
		(!attempt.FirstFailedAt.Valid || now.Sub(attempt.FirstFailedAt.Time) > AttemptWindow) {
		next.FailedCount = 1
		next.FirstFailedAt = sql.NullTime{Time: now, Valid: true}
		next.LockedUntil = sql.NullTime{Valid: false}
	} else {
		next.FailedCount = attempt.FailedCount + 1
		next.FirstFailedAt = attempt.FirstFailedAt
		if next.FailedCount >= MaxLoginFailures {
			next.LockedUntil = sql.NullTime{Time: now.Add(LockoutDuration), Valid: true}
			locked = true
		}
	}

	if saveErr := rl.store.SaveLoginAttempt(next); saveErr != nil {
		return false, 0, fmt.Errorf("save login failure: %w", saveErr)
	}
	remaining := MaxLoginFailures - next.FailedCount
	if remaining < 0 {
		remaining = 0
	}
	return locked, remaining, nil
}

// Reset clears failure history for ip upon successful authentication.
func (rl *RateLimiter) Reset(ip string) error {
	return rl.store.ClearLoginAttempt(ip)
}
