package db

import (
	"fmt"
	"time"
)

// AuditLog represents an entry in audit_logs.
type AuditLog struct {
	ID        int64     `json:"id"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	Detail    string    `json:"detail"`
	IP        string    `json:"ip"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

// AddAuditLog inserts an audit log record.
func (s *Store) AddAuditLog(actor, action, target, detail, ip, status string) error {
	if actor == "" {
		actor = "system"
	}
	if status == "" {
		status = "ok"
	}
	_, err := s.sqlDB.Exec(`
		INSERT INTO audit_logs (actor, action, target, detail, ip, status)
		VALUES (?, ?, ?, ?, ?, ?)
	`, actor, action, target, detail, ip, status)
	if err != nil {
		return fmt.Errorf("insert audit log: %w", err)
	}
	return nil
}

// ListAuditLogs returns the newest limit audit records.
func (s *Store) ListAuditLogs(limit int) ([]AuditLog, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.sqlDB.Query(`
		SELECT id, actor, action, target, detail, ip, status, created_at
		FROM audit_logs
		ORDER BY id DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit logs: %w", err)
	}
	defer rows.Close()

	var logs []AuditLog
	for rows.Next() {
		var l AuditLog
		if err := rows.Scan(&l.ID, &l.Actor, &l.Action, &l.Target, &l.Detail, &l.IP, &l.Status, &l.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan audit log: %w", err)
		}
		logs = append(logs, l)
	}
	return logs, rows.Err()
}
