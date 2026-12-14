package db

import (
	"database/sql"
	"fmt"
)

type migration struct {
	version int
	name    string
	sql     string
	fn      func(tx *sql.Tx) error
}

var migrations = []migration{
	{
		version: 1,
		name:    "initial_schema",
		sql: `
CREATE TABLE IF NOT EXISTS admin_users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	totp_secret_enc TEXT NOT NULL DEFAULT '',
	totp_enabled INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sessions (
	id TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
	csrf_token TEXT NOT NULL,
	ip TEXT NOT NULL DEFAULT '',
	user_agent TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	expires_at DATETIME NOT NULL,
	last_seen_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS login_attempts (
	ip TEXT PRIMARY KEY,
	failed_count INTEGER NOT NULL DEFAULT 0,
	first_failed_at DATETIME,
	locked_until DATETIME,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL DEFAULT '',
	is_encrypted INTEGER NOT NULL DEFAULT 0,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS audit_logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	actor TEXT NOT NULL DEFAULT 'system',
	action TEXT NOT NULL,
	target TEXT NOT NULL DEFAULT '',
	detail TEXT NOT NULL DEFAULT '',
	ip TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'ok',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS software_packages (
	slug TEXT PRIMARY KEY,
	display_name TEXT NOT NULL,
	category TEXT NOT NULL,
	is_locked INTEGER NOT NULL DEFAULT 0,
	repo TEXT NOT NULL DEFAULT '',
	pinned_version TEXT NOT NULL DEFAULT 'latest',
	installed_version TEXT NOT NULL DEFAULT '',
	install_status TEXT NOT NULL DEFAULT 'not_installed',
	install_method TEXT NOT NULL DEFAULT 'registry',
	service_name TEXT NOT NULL DEFAULT '',
	custom_registry_json TEXT NOT NULL DEFAULT '{}',
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS teldrive_configs (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	pg_dsn_enc TEXT NOT NULL DEFAULT '',
	pg_version TEXT NOT NULL DEFAULT '',
	signing_key_enc TEXT NOT NULL DEFAULT '',
	data_key_enc TEXT NOT NULL DEFAULT '',
	allowed_users TEXT NOT NULL DEFAULT '',
	active_key_version TEXT NOT NULL DEFAULT 'v1',
	encryption_keys_enc TEXT NOT NULL DEFAULT '',
	tg_app_id INTEGER NOT NULL DEFAULT 0,
	tg_app_hash_enc TEXT NOT NULL DEFAULT '',
	upload_threads INTEGER NOT NULL DEFAULT 8,
	api_token_enc TEXT NOT NULL DEFAULT '',
	rclone_port INTEGER NOT NULL DEFAULT 18080,
	stage INTEGER NOT NULL DEFAULT 0,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sites (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	domain TEXT NOT NULL UNIQUE,
	site_type TEXT NOT NULL,
	root_path TEXT NOT NULL DEFAULT '',
	upstream_url TEXT NOT NULL DEFAULT '',
	php_fpm_sock TEXT NOT NULL DEFAULT '',
	cert_domain TEXT NOT NULL DEFAULT '',
	extra_caddy_snippet TEXT NOT NULL DEFAULT '',
	is_panel INTEGER NOT NULL DEFAULT 0,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS certificates (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	domain TEXT NOT NULL UNIQUE,
	san_domains TEXT NOT NULL DEFAULT '',
	ca_provider TEXT NOT NULL DEFAULT 'letsencrypt',
	challenge_type TEXT NOT NULL DEFAULT 'http01',
	dns_provider TEXT NOT NULL DEFAULT '',
	dns_creds_enc TEXT NOT NULL DEFAULT '',
	cert_path TEXT NOT NULL,
	key_path TEXT NOT NULL,
	expires_at DATETIME,
	last_renew_at DATETIME,
	last_renew_error TEXT NOT NULL DEFAULT '',
	alert_sent_at DATETIME,
	auto_renew INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS xray_config (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	enabled INTEGER NOT NULL DEFAULT 0,
	transport TEXT NOT NULL DEFAULT 'raw',
	listen_port INTEGER NOT NULL DEFAULT 443,
	reality_target TEXT NOT NULL DEFAULT '127.0.0.1:8443',
	reality_target_site_id INTEGER REFERENCES sites(id) ON DELETE RESTRICT,
	reality_xver INTEGER NOT NULL DEFAULT 1,
	server_names_json TEXT NOT NULL DEFAULT '[]',
	allow_empty_sni INTEGER NOT NULL DEFAULT 0,
	private_key_enc TEXT NOT NULL DEFAULT '',
	public_key TEXT NOT NULL DEFAULT '',
	short_ids_json TEXT NOT NULL DEFAULT '[""]',
	mldsa65_seed_enc TEXT NOT NULL DEFAULT '',
	mldsa65_verify TEXT NOT NULL DEFAULT '',
	vless_decryption_enc TEXT NOT NULL DEFAULT '',
	vless_encryption TEXT NOT NULL DEFAULT '',
	min_client_ver TEXT NOT NULL DEFAULT '',
	max_time_diff INTEGER NOT NULL DEFAULT 0,
	limit_fallback_upload INTEGER NOT NULL DEFAULT 0,
	limit_fallback_download INTEGER NOT NULL DEFAULT 0,
	xhttp_config_json TEXT NOT NULL DEFAULT '{}',
	grpc_config_json TEXT NOT NULL DEFAULT '{}',
	sniffing_json TEXT NOT NULL DEFAULT '{}',
	routing_json TEXT NOT NULL DEFAULT '{}',
	freedom_domain_strategy TEXT NOT NULL DEFAULT 'AsIs',
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS xray_users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	uuid TEXT NOT NULL UNIQUE,
	email TEXT NOT NULL,
	flow TEXT NOT NULL DEFAULT 'xtls-rprx-vision',
	fingerprint TEXT NOT NULL DEFAULT 'chrome',
	spider_x TEXT NOT NULL DEFAULT '/',
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS hysteria_config (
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

CREATE TABLE IF NOT EXISTS hysteria_users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE,
	password_enc TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS dae_config (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	enabled INTEGER NOT NULL DEFAULT 0,
	wan_interface TEXT NOT NULL DEFAULT 'auto',
	tproxy_port_protect INTEGER NOT NULL DEFAULT 1,
	auto_config_kernel_param INTEGER NOT NULL DEFAULT 1,
	allow_insecure INTEGER NOT NULL DEFAULT 0,
	dns_upstream TEXT NOT NULL DEFAULT 'tcp+udp://dns.google:53',
	geoip_last_synced_at DATETIME,
	group_policy TEXT NOT NULL DEFAULT 'min_moving_avg',
	check_interval TEXT NOT NULL DEFAULT '30s',
	check_tolerance TEXT NOT NULL DEFAULT '50ms',
	extra_direct_rules TEXT NOT NULL DEFAULT '',
	extra_proxy_rules TEXT NOT NULL DEFAULT '',
	probe_alert_enabled INTEGER NOT NULL DEFAULT 1,
	last_probe_ok INTEGER NOT NULL DEFAULT 1,
	last_probe_at DATETIME,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS dae_nodes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	kind TEXT NOT NULL,
	name TEXT NOT NULL,
	uri_enc TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	last_latency_ms INTEGER NOT NULL DEFAULT 0,
	is_alive INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS dae_cdn_cidrs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	provider TEXT NOT NULL,
	cidr TEXT NOT NULL,
	ip_version INTEGER NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	source TEXT NOT NULL DEFAULT 'builtin',
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	UNIQUE(provider, cidr)
);

CREATE TABLE IF NOT EXISTS firewall_rules (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	protocol TEXT NOT NULL,
	port_spec TEXT NOT NULL,
	source_cidr TEXT NOT NULL DEFAULT '0.0.0.0/0',
	ip_version TEXT NOT NULL DEFAULT 'both',
	action TEXT NOT NULL DEFAULT 'ACCEPT',
	comment TEXT NOT NULL DEFAULT '',
	is_system INTEGER NOT NULL DEFAULT 0,
	enabled INTEGER NOT NULL DEFAULT 1,
	sort_order INTEGER NOT NULL DEFAULT 100,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS firewall_snapshots (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	token TEXT NOT NULL UNIQUE,
	ipv4_rules_dump TEXT NOT NULL,
	ipv6_rules_dump TEXT NOT NULL,
	db_rules_json TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'pending',
	expires_at DATETIME NOT NULL,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS traffic_monthly (
	month_key TEXT PRIMARY KEY,
	iface TEXT NOT NULL,
	last_boot_id TEXT NOT NULL DEFAULT '',
	last_raw_tx_bytes INTEGER NOT NULL DEFAULT 0,
	accumulated_tx_bytes INTEGER NOT NULL DEFAULT 0,
	warn80_sent_at DATETIME,
	warn90_sent_at DATETIME,
	tripped_at DATETIME,
	tripped_services_json TEXT NOT NULL DEFAULT '[]',
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS keepalive_sites (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL,
	template TEXT NOT NULL DEFAULT 'custom',
	login_url TEXT NOT NULL,
	username TEXT NOT NULL,
	password_enc TEXT NOT NULL,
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
	interval_days INTEGER NOT NULL DEFAULT 7,
	consecutive_failures INTEGER NOT NULL DEFAULT 0,
	next_run_at DATETIME,
	last_run_at DATETIME,
	last_status TEXT NOT NULL DEFAULT 'pending',
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS keepalive_logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	site_id INTEGER NOT NULL REFERENCES keepalive_sites(id) ON DELETE CASCADE,
	trigger_type TEXT NOT NULL DEFAULT 'scheduled',
	status TEXT NOT NULL,
	step_reached TEXT NOT NULL DEFAULT '',
	error_message TEXT NOT NULL DEFAULT '',
	screenshot_path TEXT NOT NULL DEFAULT '',
	duration_ms INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_keepalive_logs_site_id ON keepalive_logs(site_id, created_at DESC);

CREATE TABLE IF NOT EXISTS backup_records (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tag TEXT NOT NULL,
	trigger_type TEXT NOT NULL DEFAULT 'manual',
	status TEXT NOT NULL,
	failed_stage TEXT NOT NULL DEFAULT '',
	size_bytes INTEGER NOT NULL DEFAULT 0,
	sha256 TEXT NOT NULL DEFAULT '',
	arch TEXT NOT NULL DEFAULT '',
	manifest_json TEXT NOT NULL DEFAULT '{}',
	duration_ms INTEGER NOT NULL DEFAULT 0,
	error_log TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`,
	},
	{
		version: 2,
		name:    "keepalive_browse_and_schedule",
		fn:      migrateKeepaliveV2,
	},
	{
		version: 3,
		name:    "hysteria_extra_fields",
		fn:      migrateHysteriaV3,
	},
}

type columnDef struct {
	name string
	def  string
}

func ensureTableColumns(tx *sql.Tx, table string, cols []columnDef) error {
	rows, err := tx.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return fmt.Errorf("inspect %s columns: %w", table, err)
	}
	existing := make(map[string]bool)
	for rows.Next() {
		var (
			cid         int
			name, ctype string
			notnull     int
			dflt        sql.NullString
			pk          int
		)
		if scanErr := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); scanErr != nil {
			_ = rows.Close()
			return fmt.Errorf("scan table_info(%s): %w", table, scanErr)
		}
		existing[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	for _, c := range cols {
		if existing[c.name] {
			continue
		}
		stmt := fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, c.name, c.def)
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("add column %s to %s: %w", c.name, table, err)
		}
	}
	return nil
}

func migrateKeepaliveV2(tx *sql.Tx) error {
	return ensureTableColumns(tx, "keepalive_sites", []columnDef{
		{"browse_min_seconds", "INTEGER NOT NULL DEFAULT 15"},
		{"browse_max_seconds", "INTEGER NOT NULL DEFAULT 45"},
		{"schedule_mode", "TEXT NOT NULL DEFAULT 'interval'"},
		{"interval_jitter_hours", "INTEGER NOT NULL DEFAULT 6"},
		{"cron_expr", "TEXT NOT NULL DEFAULT ''"},
	})
}

func migrateHysteriaV3(tx *sql.Tx) error {
	var tableCount int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='hysteria_config'`).Scan(&tableCount); err != nil {
		return fmt.Errorf("check hysteria_config existence: %w", err)
	}
	if tableCount == 0 {
		return nil
	}
	return ensureTableColumns(tx, "hysteria_config", []columnDef{
		{"disable_stateless_reset", "INTEGER NOT NULL DEFAULT 0"},
		{"traffic_stats_secret_enc", "TEXT NOT NULL DEFAULT ''"},
	})
}

func (s *Store) migrate() error {
	if _, err := s.sqlDB.Exec(`
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			name TEXT NOT NULL,
			applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		);
	`); err != nil {
		return fmt.Errorf("create schema_migrations table: %w", err)
	}

	for _, m := range migrations {
		var count int
		if err := s.sqlDB.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, m.version).Scan(&count); err != nil {
			return fmt.Errorf("check migration %d: %w", m.version, err)
		}
		if count > 0 {
			continue
		}

		tx, err := s.sqlDB.Begin()
		if err != nil {
			return fmt.Errorf("begin migration %d: %w", m.version, err)
		}
		if m.sql != "" {
			if _, err := tx.Exec(m.sql); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("execute migration %d (%s): %w", m.version, m.name, err)
			}
		}
		if m.fn != nil {
			if err := m.fn(tx); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("execute migration %d (%s): %w", m.version, m.name, err)
			}
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations (version, name) VALUES (?, ?)`, m.version, m.name); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %d: %w", m.version, err)
		}
	}
	return nil
}
