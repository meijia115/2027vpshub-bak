package config

import "path/filepath"

// BuildInfo carries compile-time release metadata injected via -ldflags.
type BuildInfo struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"build_date"`
}

// Paths defines all filesystem locations used by VPS Hub and managed services.
type Paths struct {
	BaseDir            string
	MasterKeyPath      string
	DBPath             string
	PanelCertPath      string
	PanelKeyPath       string
	CertsDir           string
	BackupsDir         string
	ACMEWebroot        string
	CaddyfilePath      string
	CaddySitesDir      string
	XrayConfigPath     string
	HysteriaConfigPath string
	DaeConfigPath      string
	DaeGeoIPPath       string
	SystemdDir         string
	TeldriveConfigPath string
	RcloneConfigPath   string
	Aria2ConfigPath    string
	OpenListDataDir    string
	SwapFilePath       string
	KeepaliveShotsDir  string
}

// DefaultPaths returns the production filesystem layout.
func DefaultPaths() Paths {
	base := "/etc/vps-hub"
	return Paths{
		BaseDir:            base,
		MasterKeyPath:      filepath.Join(base, "master.key"),
		DBPath:             filepath.Join(base, "vps-hub.db"),
		PanelCertPath:      filepath.Join(base, "panel.crt"),
		PanelKeyPath:       filepath.Join(base, "panel.key"),
		CertsDir:           filepath.Join(base, "certs"),
		BackupsDir:         filepath.Join(base, "backups"),
		ACMEWebroot:        "/var/www/acme-challenge",
		CaddyfilePath:      "/etc/caddy/Caddyfile",
		CaddySitesDir:      "/etc/caddy/sites-enabled",
		XrayConfigPath:     "/usr/local/etc/xray/config.json",
		HysteriaConfigPath: "/etc/hysteria/config.yaml",
		DaeConfigPath:      "/usr/local/etc/dae/config.dae",
		DaeGeoIPPath:       "/usr/local/share/dae/geoip.dat",
		SystemdDir:         "/etc/systemd/system",
		TeldriveConfigPath: "/etc/teldrive/config.toml",
		RcloneConfigPath:   filepath.Join(base, "rclone.conf"),
		Aria2ConfigPath:    "/etc/aria2/aria2.conf",
		OpenListDataDir:    "/opt/openlist/data",
		SwapFilePath:       "/swapfile",
		KeepaliveShotsDir:  "/var/lib/vps-hub/keepalive-shots",
	}
}

// Snapshot repository defaults for Phase 2 dependency mirror.
const (
	DefaultSnapshotRepo = "meijia115/2027vpshub"
	DefaultSnapshotTag  = "deps-snapshot-v1"
)

// Canonical setting keys stored in the SQLite settings table.
const (
	SettingPanelPort             = "panel_port"
	SettingPanelEntryPath        = "panel_entry_path"
	SettingPanelDomain           = "panel_domain"
	SettingPanelMigrated443      = "panel_migrated_443"
	SettingGitHubMirror          = "github_mirror_prefix"
	SettingHostPublicIPv4Override = "host_public_ipv4_override"

	SettingSMTPEnabled = "smtp_enabled"
	SettingSMTPHost    = "smtp_host"
	SettingSMTPPort    = "smtp_port"
	SettingSMTPUser    = "smtp_user"
	SettingSMTPPass    = "smtp_pass_enc"
	SettingSMTPFrom    = "smtp_from"
	SettingSMTPTo      = "smtp_to"
	SettingSMTPTLSMode = "smtp_tls_mode"

	SettingAria2RPCSecret = "aria2_rpc_secret_enc"
	SettingAria2Dir       = "aria2_download_dir"
	SettingOpenListPort   = "openlist_port"

	SettingACMEEmail      = "acme_email"
	SettingACMEDefaultCA  = "acme_default_ca"
	SettingACMEGTSEABKid  = "acme_gts_eab_kid"
	SettingACMEGTSEABHMAC = "acme_gts_eab_hmac_enc"
	SettingACMEGTSRegDone = "acme_gts_registered"

	SettingTrafficEnabled       = "traffic_enabled"
	SettingTrafficIface         = "traffic_iface"
	SettingTrafficLimitGB       = "traffic_limit_gb"
	SettingTrafficResetDay      = "traffic_reset_day"
	SettingTrafficAutoShutdown  = "traffic_auto_shutdown"
	SettingTrafficOverrideMonth = "traffic_override_month"

	SettingBackupEnabled   = "backup_enabled"
	SettingBackupRepo      = "backup_repo"
	SettingBackupPAT       = "backup_pat_enc"
	SettingBackupPass      = "backup_passphrase_enc"
	SettingBackupCron      = "backup_cron"
	SettingBackupKeepCount = "backup_keep_count"
)
