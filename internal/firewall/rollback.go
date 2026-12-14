package firewall

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/sys"
)

// DefaultDeadManTimeout is the 30-second confirmation window before automatic firewall rollback.
const DefaultDeadManTimeout = 30 * time.Second

// Snapshot represents a firewall rollback checkpoint in firewall_snapshots.
type Snapshot struct {
	ID            int64     `json:"id"`
	Token         string    `json:"token"`
	IPv4RulesDump string    `json:"-"`
	IPv6RulesDump string    `json:"-"`
	DBRulesJSON   string    `json:"-"`
	Status        string    `json:"status"` // "pending", "confirmed", "rolled_back"
	ExpiresAt     time.Time `json:"expires_at"`
	RemainingSec  int       `json:"remaining_sec"`
	CreatedAt     time.Time `json:"created_at"`
}

// RollbackManager coordinates 30-second Dead-Man's Rollback safety for firewall mutations.
type RollbackManager struct {
	store   *db.Store
	runner  sys.Runner
	timeout time.Duration

	mu     sync.Mutex
	timers map[string]*time.Timer
}

// NewRollbackManager creates a RollbackManager with DefaultDeadManTimeout.
func NewRollbackManager(store *db.Store, runner sys.Runner) *RollbackManager {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	return &RollbackManager{
		store:   store,
		runner:  runner,
		timeout: DefaultDeadManTimeout,
		timers:  make(map[string]*time.Timer),
	}
}

// SetTimeoutForTest overrides the dead-man timer duration in unit tests.
func (rm *RollbackManager) SetTimeoutForTest(d time.Duration) {
	rm.mu.Lock()
	rm.timeout = d
	rm.mu.Unlock()
}

// BeginChangeWithDeadMan snapshots active iptables + DB rules, runs applyFn, and arms a 30s auto-rollback timer.
func (rm *RollbackManager) BeginChangeWithDeadMan(ctx context.Context, applyFn func() error) (*Snapshot, error) {
	pendings, err := rm.listPendingSnapshots()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	for _, p := range pendings {
		if now.After(p.expiresAt) {
			if rbErr := rm.executeRollback(ctx, p.token); rbErr != nil {
				return nil, fmt.Errorf("rollback expired firewall snapshot %s: %w", p.token, rbErr)
			}
		} else {
			return nil, errors.New("当前存在待确认的防火墙变更，请先点击「确认保留」或等待倒计时自动回滚后再操作")
		}
	}

	if err := SeedSystemRules(rm.store); err != nil {
		return nil, err
	}
	oldRules, err := ListRules(rm.store)
	if err != nil {
		return nil, err
	}
	rulesBytes, err := json.Marshal(oldRules)
	if err != nil {
		return nil, err
	}

	v4Dump := ""
	if sys.CommandExists("iptables-save") {
		if res, sErr := rm.runner.Run(ctx, "iptables-save"); sErr == nil {
			v4Dump = res.Stdout
		}
	}
	v6Dump := ""
	if sys.CommandExists("ip6tables-save") {
		if res, sErr := rm.runner.Run(ctx, "ip6tables-save"); sErr == nil {
			v6Dump = res.Stdout
		}
	}

	token, err := crypto.RandomHex(16)
	if err != nil {
		return nil, err
	}

	rm.mu.Lock()
	timeout := rm.timeout
	rm.mu.Unlock()

	now = time.Now().UTC()
	expiresAt := now.Add(timeout)

	res, err := rm.store.DB().Exec(`
		INSERT INTO firewall_snapshots (token, ipv4_rules_dump, ipv6_rules_dump, db_rules_json, status, expires_at)
		VALUES (?, ?, ?, ?, 'pending', ?)
	`, token, v4Dump, v6Dump, string(rulesBytes), expiresAt)
	if err != nil {
		return nil, fmt.Errorf("create firewall snapshot: %w", err)
	}
	id, _ := res.LastInsertId()

	snap := &Snapshot{
		ID:            id,
		Token:         token,
		IPv4RulesDump: v4Dump,
		IPv6RulesDump: v6Dump,
		DBRulesJSON:   string(rulesBytes),
		Status:        "pending",
		ExpiresAt:     expiresAt,
		RemainingSec:  int(timeout.Seconds()),
		CreatedAt:     now,
	}

	if err := applyFn(); err != nil {
		_ = rm.executeRollback(context.Background(), token)
		return nil, err
	}

	timer := time.AfterFunc(timeout, func() {
		_ = rm.executeRollback(context.Background(), token)
	})
	rm.mu.Lock()
	rm.timers[token] = timer
	rm.mu.Unlock()

	return snap, nil
}

// Confirm marks a pending snapshot confirmed and disarms its 30s rollback timer.
func (rm *RollbackManager) Confirm(token string) error {
	rm.mu.Lock()
	if t, ok := rm.timers[token]; ok {
		t.Stop()
		delete(rm.timers, token)
	}
	rm.mu.Unlock()

	res, err := rm.store.DB().Exec(`
		UPDATE firewall_snapshots SET status = 'confirmed'
		WHERE token = ? AND status = 'pending'
	`, token)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errors.New("未找到待确认的防火墙快照或已超时自动回滚")
	}
	return nil
}

// PendingSnapshot returns the active pending snapshot if one exists and has not expired.
func (rm *RollbackManager) PendingSnapshot() (*Snapshot, error) {
	var s Snapshot
	err := rm.store.DB().QueryRow(`
		SELECT id, token, status, expires_at, created_at
		FROM firewall_snapshots
		WHERE status = 'pending'
		ORDER BY id DESC LIMIT 1
	`).Scan(&s.ID, &s.Token, &s.Status, &s.ExpiresAt, &s.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rem := int(time.Until(s.ExpiresAt).Seconds())
	if rem < 0 {
		rem = 0
	}
	s.RemainingSec = rem
	return &s, nil
}

// RecoverPendingSnapshots rolls back expired pending snapshots and re-arms timers for unexpired ones on startup.
func (rm *RollbackManager) RecoverPendingSnapshots(ctx context.Context) error {
	pendings, err := rm.listPendingSnapshots()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, p := range pendings {
		if !p.expiresAt.After(now) {
			if rbErr := rm.executeRollback(ctx, p.token); rbErr != nil {
				return rbErr
			}
			continue
		}
		rem := p.expiresAt.Sub(now)
		token := p.token
		rm.mu.Lock()
		if oldTimer, ok := rm.timers[token]; ok {
			oldTimer.Stop()
		}
		rm.timers[token] = time.AfterFunc(rem, func() {
			_ = rm.executeRollback(context.Background(), token)
		})
		rm.mu.Unlock()
	}
	return nil
}

type pendingSnapshotMeta struct {
	token     string
	expiresAt time.Time
}

func (rm *RollbackManager) listPendingSnapshots() ([]pendingSnapshotMeta, error) {
	rows, err := rm.store.DB().Query(`
		SELECT token, expires_at FROM firewall_snapshots
		WHERE status = 'pending' ORDER BY id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("query pending firewall snapshots: %w", err)
	}
	defer rows.Close()

	var list []pendingSnapshotMeta
	for rows.Next() {
		var item pendingSnapshotMeta
		if err := rows.Scan(&item.token, &item.expiresAt); err != nil {
			return nil, err
		}
		list = append(list, item)
	}
	return list, rows.Err()
}

func (rm *RollbackManager) executeRollback(ctx context.Context, token string) error {
	rm.mu.Lock()
	if t, ok := rm.timers[token]; ok {
		t.Stop()
		delete(rm.timers, token)
	}
	rm.mu.Unlock()

	var v4Dump, v6Dump, dbJSON, status string
	err := rm.store.DB().QueryRow(`
		SELECT ipv4_rules_dump, ipv6_rules_dump, db_rules_json, status
		FROM firewall_snapshots WHERE token = ?
	`, token).Scan(&v4Dump, &v6Dump, &dbJSON, &status)
	if err != nil || status != "pending" {
		return err
	}

	var oldRules []Rule
	if json.Unmarshal([]byte(dbJSON), &oldRules) == nil {
		tx, txErr := rm.store.DB().Begin()
		if txErr == nil {
			_, _ = tx.Exec(`DELETE FROM firewall_rules`)
			for _, r := range oldRules {
				_, _ = tx.Exec(`
					INSERT INTO firewall_rules (id, protocol, port_spec, source_cidr, ip_version, action, comment, is_system, enabled, sort_order, created_at)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				`, r.ID, r.Protocol, r.PortSpec, r.SourceCIDR, r.IPVersion, r.Action, r.Comment, boolToInt(r.IsSystem), boolToInt(r.Enabled), r.SortOrder, r.CreatedAt)
			}
			_ = tx.Commit()
		}
	}

	restoredViaDump := false
	if sr, ok := rm.runner.(sys.StdinRunner); ok {
		if v4Dump != "" && sys.CommandExists("iptables-restore") {
			_, _ = sr.RunWithStdin(ctx, v4Dump, "iptables-restore")
			restoredViaDump = true
		}
		if v6Dump != "" && sys.CommandExists("ip6tables-restore") {
			_, _ = sr.RunWithStdin(ctx, v6Dump, "ip6tables-restore")
			restoredViaDump = true
		}
	}
	if !restoredViaDump {
		_ = ApplyChains(ctx, rm.store, rm.runner)
	}

	_, _ = rm.store.DB().Exec(`UPDATE firewall_snapshots SET status = 'rolled_back' WHERE token = ?`, token)
	_ = rm.store.AddAuditLog("system", "firewall_deadman_rollback", token, "auto rolled back after 30s unconfirmed", "127.0.0.1", "ok")
	return nil
}
