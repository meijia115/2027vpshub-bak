package db

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// AdminUser represents an administrator account stored in admin_users.
type AdminUser struct {
	ID            int64
	Username      string
	PasswordHash  string
	TOTPSecretEnc string
	TOTPEnabled   bool
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// Session represents an active authenticated panel session.
type Session struct {
	ID         string    `json:"id"`
	UserID     int64     `json:"user_id"`
	Username   string    `json:"username"`
	CSRFToken  string    `json:"-"`
	IP         string    `json:"ip"`
	UserAgent  string    `json:"user_agent"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
}

// LoginAttempt tracks failed login attempts by client IP.
type LoginAttempt struct {
	IP            string
	FailedCount   int
	FirstFailedAt sql.NullTime
	LockedUntil   sql.NullTime
	UpdatedAt     time.Time
}

// CountAdmins returns the number of registered administrator accounts.
func (s *Store) CountAdmins() (int, error) {
	var n int
	if err := s.sqlDB.QueryRow(`SELECT COUNT(*) FROM admin_users`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count admins: %w", err)
	}
	return n, nil
}

// CreateAdmin creates a new administrator user.
func (s *Store) CreateAdmin(username, passwordHash string) (int64, error) {
	res, err := s.sqlDB.Exec(`
		INSERT INTO admin_users (username, password_hash)
		VALUES (?, ?)
	`, username, passwordHash)
	if err != nil {
		return 0, fmt.Errorf("create admin %q: %w", username, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("last insert id: %w", err)
	}
	return id, nil
}

// GetAdminByUsername loads an admin user by username.
func (s *Store) GetAdminByUsername(username string) (*AdminUser, error) {
	return s.scanAdmin(`SELECT id, username, password_hash, totp_secret_enc, totp_enabled, created_at, updated_at FROM admin_users WHERE username = ?`, username)
}

// GetAdminByID loads an admin user by ID.
func (s *Store) GetAdminByID(id int64) (*AdminUser, error) {
	return s.scanAdmin(`SELECT id, username, password_hash, totp_secret_enc, totp_enabled, created_at, updated_at FROM admin_users WHERE id = ?`, id)
}

// GetPrimaryAdmin loads the first registered admin user (for CLI rescue commands).
func (s *Store) GetPrimaryAdmin() (*AdminUser, error) {
	return s.scanAdmin(`SELECT id, username, password_hash, totp_secret_enc, totp_enabled, created_at, updated_at FROM admin_users ORDER BY id ASC LIMIT 1`)
}

func (s *Store) scanAdmin(query string, args ...any) (*AdminUser, error) {
	var u AdminUser
	var totpEnabled int
	err := s.sqlDB.QueryRow(query, args...).Scan(
		&u.ID, &u.Username, &u.PasswordHash, &u.TOTPSecretEnc, &totpEnabled, &u.CreatedAt, &u.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query admin user: %w", err)
	}
	u.TOTPEnabled = totpEnabled == 1
	return &u, nil
}

// UpdateAdminPassword updates the Argon2id password hash for userID.
func (s *Store) UpdateAdminPassword(userID int64, passwordHash string) error {
	_, err := s.sqlDB.Exec(`
		UPDATE admin_users
		SET password_hash = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, passwordHash, userID)
	if err != nil {
		return fmt.Errorf("update admin password: %w", err)
	}
	return nil
}

// EnableAdminTOTP encrypts and persists the TOTP secret and activates 2FA.
func (s *Store) EnableAdminTOTP(userID int64, secretPlain string) error {
	enc, err := s.Encrypt(secretPlain)
	if err != nil {
		return fmt.Errorf("encrypt totp secret: %w", err)
	}
	_, err = s.sqlDB.Exec(`
		UPDATE admin_users
		SET totp_secret_enc = ?, totp_enabled = 1, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, enc, userID)
	if err != nil {
		return fmt.Errorf("enable admin totp: %w", err)
	}
	return nil
}

// DisableAdminTOTP disables 2FA and clears the stored TOTP secret.
func (s *Store) DisableAdminTOTP(userID int64) error {
	_, err := s.sqlDB.Exec(`
		UPDATE admin_users
		SET totp_secret_enc = '', totp_enabled = 0, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, userID)
	if err != nil {
		return fmt.Errorf("disable admin totp: %w", err)
	}
	return nil
}

// GetAdminTOTPSecret returns the decrypted TOTP secret if set.
func (s *Store) GetAdminTOTPSecret(u *AdminUser) (string, error) {
	if u == nil || u.TOTPSecretEnc == "" {
		return "", nil
	}
	return s.Decrypt(u.TOTPSecretEnc)
}

// CreateSession inserts a new session row.
func (s *Store) CreateSession(sess Session) error {
	_, err := s.sqlDB.Exec(`
		INSERT INTO sessions (id, user_id, csrf_token, ip, user_agent, created_at, expires_at, last_seen_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, sess.ID, sess.UserID, sess.CSRFToken, sess.IP, sess.UserAgent, sess.CreatedAt.UTC(), sess.ExpiresAt.UTC(), sess.LastSeenAt.UTC())
	if err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	return nil
}

// GetSession retrieves an active non-expired session by ID.
func (s *Store) GetSession(id string) (*Session, error) {
	var sess Session
	err := s.sqlDB.QueryRow(`
		SELECT s.id, s.user_id, u.username, s.csrf_token, s.ip, s.user_agent, s.created_at, s.expires_at, s.last_seen_at
		FROM sessions s
		JOIN admin_users u ON u.id = s.user_id
		WHERE s.id = ?
	`, id).Scan(
		&sess.ID, &sess.UserID, &sess.Username, &sess.CSRFToken, &sess.IP, &sess.UserAgent,
		&sess.CreatedAt, &sess.ExpiresAt, &sess.LastSeenAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get session: %w", err)
	}
	if time.Now().UTC().After(sess.ExpiresAt) {
		_ = s.DeleteSession(id)
		return nil, nil
	}
	return &sess, nil
}

// TouchSession updates last_seen_at for an active session.
func (s *Store) TouchSession(id string, now time.Time) error {
	_, err := s.sqlDB.Exec(`UPDATE sessions SET last_seen_at = ? WHERE id = ?`, now.UTC(), id)
	return err
}

// DeleteSession destroys a single session.
func (s *Store) DeleteSession(id string) error {
	_, err := s.sqlDB.Exec(`DELETE FROM sessions WHERE id = ?`, id)
	return err
}

// DeleteOtherSessions destroys all sessions for userID except keepSessionID.
func (s *Store) DeleteOtherSessions(userID int64, keepSessionID string) (int64, error) {
	res, err := s.sqlDB.Exec(`DELETE FROM sessions WHERE user_id = ? AND id != ?`, userID, keepSessionID)
	if err != nil {
		return 0, fmt.Errorf("delete other sessions: %w", err)
	}
	return res.RowsAffected()
}

// DeleteAllUserSessions destroys every session belonging to userID.
func (s *Store) DeleteAllUserSessions(userID int64) error {
	_, err := s.sqlDB.Exec(`DELETE FROM sessions WHERE user_id = ?`, userID)
	return err
}

// ListUserSessions lists non-expired sessions for userID.
func (s *Store) ListUserSessions(userID int64) ([]Session, error) {
	rows, err := s.sqlDB.Query(`
		SELECT s.id, s.user_id, u.username, s.ip, s.user_agent, s.created_at, s.expires_at, s.last_seen_at
		FROM sessions s
		JOIN admin_users u ON u.id = s.user_id
		WHERE s.user_id = ? AND s.expires_at > ?
		ORDER BY s.last_seen_at DESC
	`, userID, time.Now().UTC())
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	defer rows.Close()

	var list []Session
	for rows.Next() {
		var sess Session
		if err := rows.Scan(&sess.ID, &sess.UserID, &sess.Username, &sess.IP, &sess.UserAgent, &sess.CreatedAt, &sess.ExpiresAt, &sess.LastSeenAt); err != nil {
			return nil, fmt.Errorf("scan session: %w", err)
		}
		list = append(list, sess)
	}
	return list, rows.Err()
}

// PurgeExpiredSessions removes expired session rows.
func (s *Store) PurgeExpiredSessions() error {
	_, err := s.sqlDB.Exec(`DELETE FROM sessions WHERE expires_at <= ?`, time.Now().UTC())
	return err
}

// GetLoginAttempt returns login attempt state for ip, if present.
func (s *Store) GetLoginAttempt(ip string) (*LoginAttempt, error) {
	var a LoginAttempt
	err := s.sqlDB.QueryRow(`
		SELECT ip, failed_count, first_failed_at, locked_until, updated_at
		FROM login_attempts WHERE ip = ?
	`, ip).Scan(&a.IP, &a.FailedCount, &a.FirstFailedAt, &a.LockedUntil, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get login attempt: %w", err)
	}
	return &a, nil
}

// SaveLoginAttempt upserts login failure tracking state for ip.
func (s *Store) SaveLoginAttempt(a LoginAttempt) error {
	_, err := s.sqlDB.Exec(`
		INSERT INTO login_attempts (ip, failed_count, first_failed_at, locked_until, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(ip) DO UPDATE SET
			failed_count = excluded.failed_count,
			first_failed_at = excluded.first_failed_at,
			locked_until = excluded.locked_until,
			updated_at = excluded.updated_at
	`, a.IP, a.FailedCount, a.FirstFailedAt, a.LockedUntil, a.UpdatedAt.UTC())
	return err
}

// ClearLoginAttempt resets failure tracking for ip.
func (s *Store) ClearLoginAttempt(ip string) error {
	_, err := s.sqlDB.Exec(`DELETE FROM login_attempts WHERE ip = ?`, ip)
	return err
}

// ClearAllLoginAttempts resets all IP rate-limit lockouts (used by CLI reset-pwd).
func (s *Store) ClearAllLoginAttempts() error {
	_, err := s.sqlDB.Exec(`DELETE FROM login_attempts`)
	return err
}
