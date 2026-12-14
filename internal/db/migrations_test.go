package db

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/meijia115/2027vpshub/internal/crypto"
)

func TestMigrateKeepaliveV2IdempotentAndUpgradeFromV1(t *testing.T) {
	dir := t.TempDir()
	key, err := crypto.LoadOrCreateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "legacy.db")

	// Simulate an existing v1 database with keepalive_sites missing v2 columns
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	v1DDL := `
CREATE TABLE schema_migrations (
	version INTEGER PRIMARY KEY,
	name TEXT NOT NULL,
	applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL DEFAULT '',
	is_encrypted INTEGER NOT NULL DEFAULT 0,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	totp_secret_enc TEXT NOT NULL DEFAULT '',
	totp_enabled INTEGER NOT NULL DEFAULT 0,
	force_pwd_change INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE keepalive_sites (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL,
	template TEXT NOT NULL DEFAULT 'custom',
	login_url TEXT NOT NULL,
	username TEXT NOT NULL DEFAULT '',
	password_enc TEXT NOT NULL DEFAULT '',
	totp_secret_enc TEXT NOT NULL DEFAULT '',
	totp_submit_selector TEXT NOT NULL DEFAULT '',
	captcha_type TEXT NOT NULL DEFAULT 'none',
	captcha_provider TEXT NOT NULL DEFAULT 'none',
	captcha_api_key_enc TEXT NOT NULL DEFAULT '',
	proxy_url_enc TEXT NOT NULL DEFAULT '',
	extra_selectors_json TEXT NOT NULL DEFAULT '{}',
	success_url_keyword TEXT NOT NULL DEFAULT '',
	success_selector TEXT NOT NULL DEFAULT '',
	browse_urls_json TEXT NOT NULL DEFAULT '[]',
	interval_days INTEGER NOT NULL DEFAULT 10,
	consecutive_failures INTEGER NOT NULL DEFAULT 0,
	next_run_at DATETIME,
	last_run_at DATETIME,
	last_status TEXT NOT NULL DEFAULT 'pending',
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO schema_migrations (version, name) VALUES (1, 'initial_schema');
INSERT INTO keepalive_sites (name, login_url, username) VALUES ('legacy-site', 'https://panel.example.com/login', 'alice');
`
	if _, err := rawDB.Exec(v1DDL); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v1 sqlite failed: %v", err)
	}
	_ = rawDB.Close()

	// Opening via db.Open should run migration v2 cleanly and preserve existing rows
	store, err := Open(dbPath, key)
	if err != nil {
		t.Fatalf("db.Open upgrade from v1 failed: %v", err)
	}
	defer store.Close()

	var verCount int
	if err := store.DB().QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = 2`).Scan(&verCount); err != nil {
		t.Fatal(err)
	}
	if verCount != 1 {
		t.Fatalf("expected migration v2 recorded once, got %d", verCount)
	}

	var (
		minSec, maxSec, jitter int
		schedMode, cronExpr    string
	)
	err = store.DB().QueryRow(`
		SELECT browse_min_seconds, browse_max_seconds, schedule_mode, interval_jitter_hours, cron_expr
		FROM keepalive_sites WHERE name = 'legacy-site'
	`).Scan(&minSec, &maxSec, &schedMode, &jitter, &cronExpr)
	if err != nil {
		t.Fatalf("query upgraded keepalive_sites row failed: %v", err)
	}
	if minSec != 15 || maxSec != 45 || schedMode != "interval" || jitter != 6 || cronExpr != "" {
		t.Fatalf("unexpected v2 column defaults on legacy row: min=%d max=%d mode=%q jitter=%d cron=%q",
			minSec, maxSec, schedMode, jitter, cronExpr)
	}

	// Verify migrateKeepaliveV2 itself is idempotent if executed again
	tx, err := store.DB().Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := migrateKeepaliveV2(tx); err != nil {
		_ = tx.Rollback()
		t.Fatalf("second migrateKeepaliveV2 run failed: %v", err)
	}
	_ = tx.Commit()
}

func TestMigrateHysteriaV3IdempotentAndUpgrade(t *testing.T) {
	dir := t.TempDir()
	key, err := crypto.LoadOrCreateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "legacy_v2.db")

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	v2DDL := `
CREATE TABLE schema_migrations (
	version INTEGER PRIMARY KEY,
	name TEXT NOT NULL,
	applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE hysteria_config (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	enabled INTEGER NOT NULL DEFAULT 0,
	listen_port INTEGER NOT NULL DEFAULT 443,
	hop_ports TEXT NOT NULL DEFAULT '',
	cert_domain TEXT NOT NULL DEFAULT '',
	sni_guard TEXT NOT NULL DEFAULT 'dns-san',
	auth_mode TEXT NOT NULL DEFAULT 'userpass',
	password_enc TEXT NOT NULL DEFAULT '',
	masquerade_json TEXT NOT NULL DEFAULT '{}',
	obfs_type TEXT NOT NULL DEFAULT 'none',
	obfs_params_json TEXT NOT NULL DEFAULT '{}',
	bandwidth_json TEXT NOT NULL DEFAULT '{}',
	congestion_json TEXT NOT NULL DEFAULT '{}',
	quic_json TEXT NOT NULL DEFAULT '{}',
	sniff_json TEXT NOT NULL DEFAULT '{}',
	direct_mode TEXT NOT NULL DEFAULT 'auto',
	acl_rules_text TEXT NOT NULL DEFAULT '',
	speed_test INTEGER NOT NULL DEFAULT 0,
	traffic_stats_enabled INTEGER NOT NULL DEFAULT 1,
	udp_idle_timeout TEXT NOT NULL DEFAULT '60s',
	disable_udp INTEGER NOT NULL DEFAULT 0,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO schema_migrations (version, name) VALUES (1, 'initial_schema'), (2, 'keepalive_browse_and_schedule');
INSERT INTO hysteria_config (id, enabled, listen_port) VALUES (1, 1, 443);
`
	if _, err := rawDB.Exec(v2DDL); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v2 sqlite failed: %v", err)
	}
	_ = rawDB.Close()

	store, err := Open(dbPath, key)
	if err != nil {
		t.Fatalf("db.Open upgrade from v2 failed: %v", err)
	}
	defer store.Close()

	var verCount int
	if err := store.DB().QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = 3`).Scan(&verCount); err != nil {
		t.Fatal(err)
	}
	if verCount != 1 {
		t.Fatalf("expected migration v3 recorded once, got %d", verCount)
	}

	var disableStatelessReset int
	var trafficStatsSecretEnc string
	if err := store.DB().QueryRow(`
		SELECT disable_stateless_reset, traffic_stats_secret_enc
		FROM hysteria_config WHERE id = 1
	`).Scan(&disableStatelessReset, &trafficStatsSecretEnc); err != nil {
		t.Fatalf("query upgraded hysteria_config row failed: %v", err)
	}
	if disableStatelessReset != 0 || trafficStatsSecretEnc != "" {
		t.Fatalf("unexpected v3 column defaults: disable_stateless_reset=%d traffic_stats_secret_enc=%q",
			disableStatelessReset, trafficStatsSecretEnc)
	}

	// Verify migrateHysteriaV3 itself is idempotent when executed again.
	tx, err := store.DB().Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := migrateHysteriaV3(tx); err != nil {
		_ = tx.Rollback()
		t.Fatalf("second migrateHysteriaV3 run failed: %v", err)
	}
	_ = tx.Commit()
}
