package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/sys"
)

const (
	// ArchiveMagic identifies VPS Hub encrypted backup archives (8 bytes).
	ArchiveMagic = "VPSHUB1\x00"
	saltSize     = 32
	nonceSize    = 12
)

// Backup module identifiers (6 Chinese-labeled categories).
const (
	ModuleSites     = "sites"
	ModuleDrive     = "drive"
	ModuleNodes     = "nodes"
	ModuleKeepalive = "keepalive"
	ModulePanel     = "panel"
	ModuleApps      = "apps"
)

// AllBackupModules lists all 6 backup modules in canonical order.
var AllBackupModules = []string{
	ModuleSites,
	ModuleDrive,
	ModuleNodes,
	ModuleKeepalive,
	ModulePanel,
	ModuleApps,
}

var moduleChineseLabels = map[string]string{
	ModuleSites:     "网站与证书",
	ModuleDrive:     "网盘与挂载",
	ModuleNodes:     "节点与分流",
	ModuleKeepalive: "网站保活",
	ModulePanel:     "面板与防火墙",
	ModuleApps:      "已装软件清单",
}

// NormalizeBackupModules validates and orders module IDs; empty input selects all 6 modules.
func NormalizeBackupModules(mods []string) ([]string, error) {
	if len(mods) == 0 {
		out := make([]string, len(AllBackupModules))
		copy(out, AllBackupModules)
		return out, nil
	}
	seen := make(map[string]bool, len(mods))
	for _, m := range mods {
		norm := strings.ToLower(strings.TrimSpace(m))
		if norm == "" {
			continue
		}
		if _, ok := moduleChineseLabels[norm]; !ok {
			return nil, fmt.Errorf("未知备份分类: %s", m)
		}
		seen[norm] = true
	}
	if len(seen) == 0 {
		out := make([]string, len(AllBackupModules))
		copy(out, AllBackupModules)
		return out, nil
	}
	var out []string
	for _, m := range AllBackupModules {
		if seen[m] {
			out = append(out, m)
		}
	}
	return out, nil
}

func toModuleSet(mods []string) map[string]bool {
	set := make(map[string]bool, len(mods))
	for _, m := range mods {
		set[m] = true
	}
	return set
}

// FormatModulesSummaryCN returns a human-readable Chinese list of module names.
func FormatModulesSummaryCN(modules []string) string {
	norm, err := NormalizeBackupModules(modules)
	if err != nil || len(norm) == 0 {
		return "整机全量"
	}
	if len(norm) == len(AllBackupModules) {
		return "整机全量（全部6类）"
	}
	labels := make([]string, 0, len(norm))
	for _, m := range norm {
		if lbl, ok := moduleChineseLabels[m]; ok {
			labels = append(labels, lbl)
		}
	}
	return strings.Join(labels, "、")
}

// FormatBackupExportFilename builds a .enc filename tagged with Chinese category labels.
func FormatBackupExportFilename(tag string, modules []string) string {
	base := strings.TrimSpace(tag)
	if base == "" {
		base = "backup-" + time.Now().UTC().Format("20060102-150405")
	}
	norm, err := NormalizeBackupModules(modules)
	if err != nil {
		return base + ".enc"
	}
	set := toModuleSet(norm)
	var suffix string
	switch {
	case len(norm) == len(AllBackupModules):
		suffix = "整机搬家"
	case len(norm) == 2 && set[ModuleSites] && set[ModuleKeepalive]:
		suffix = "只搬网站"
	case len(norm) == 1 && set[ModuleDrive]:
		suffix = "只搬网盘"
	default:
		labels := make([]string, 0, len(norm))
		for _, m := range norm {
			labels = append(labels, moduleChineseLabels[m])
		}
		suffix = strings.Join(labels, "+")
	}
	return fmt.Sprintf("%s-%s.enc", base, suffix)
}

// BackupOptions configures modular encrypted archive creation.
type BackupOptions struct {
	Tag        string
	AppVersion string
	Passphrase string
	Modules    []string
}

// InstalledAppRecord records an installed software package in Manifest.
type InstalledAppRecord struct {
	Slug             string `json:"slug"`
	DisplayName      string `json:"display_name"`
	InstalledVersion string `json:"installed_version"`
	InstallMethod    string `json:"install_method,omitempty"`
}

// ManifestItem records metadata for one archived file inside a backup.
type ManifestItem struct {
	Name        string `json:"name"`
	ArchivePath string `json:"archive_path"`
	SizeBytes   int64  `json:"size_bytes"`
	SHA256      string `json:"sha256"`
}

// Manifest describes the full contents and source environment of an encrypted backup.
type Manifest struct {
	FormatVersion string               `json:"format_version"`
	AppVersion    string               `json:"app_version"`
	Tag           string               `json:"tag"`
	Hostname      string               `json:"hostname"`
	Arch          string               `json:"arch"`
	CreatedAt     time.Time            `json:"created_at"`
	Modules       []string             `json:"modules,omitempty"`
	InstalledApps []InstalledAppRecord `json:"installed_apps,omitempty"`
	HasTeldrive   bool                 `json:"has_teldrive"`
	HasPGDump     bool                 `json:"has_pg_dump"`
	PGVersion     string               `json:"pg_version,omitempty"`
	Notes         []string             `json:"notes,omitempty"`
	Items         []ManifestItem       `json:"items"`
}

// DynamicScope reports what components are currently present on the host for backup.
type DynamicScope struct {
	CoreItems       []string             `json:"core_items"`
	HasTeldrive     bool                 `json:"has_teldrive"`
	HasRclone       bool                 `json:"has_rclone"`
	HasExternalPG   bool                 `json:"has_external_pg"`
	PGVersion       string               `json:"pg_version"`
	PGDumpBinary    string               `json:"pg_dump_binary"`
	CertDomains     int                  `json:"cert_domains"`
	SiteDirs        int                  `json:"site_dirs"`
	KeepaliveShots  int                  `json:"keepalive_shots"`
	HasOpenListDB   bool                 `json:"has_openlist_db"`
	HasAria2Session bool                 `json:"has_aria2_session"`
	InstalledApps   []InstalledAppRecord `json:"installed_apps,omitempty"`
}

// PackResult holds the encrypted archive bytes and metadata produced by BuildEncryptedBackup.
type PackResult struct {
	EncryptedBytes []byte
	ArchiveSHA256  string
	SizeBytes      int64
	Manifest       Manifest
	FailedStage    string
}

type portableSiteRecord struct {
	Domain            string `json:"domain"`
	SiteType          string `json:"site_type"`
	RootPath          string `json:"root_path"`
	UpstreamURL       string `json:"upstream_url"`
	PHPFpmSock        string `json:"php_fpm_sock"`
	CertDomain        string `json:"cert_domain"`
	ExtraCaddySnippet string `json:"extra_caddy_snippet"`
	IsPanel           bool   `json:"is_panel"`
	Enabled           bool   `json:"enabled"`
}

type portableCertRecord struct {
	Domain        string     `json:"domain"`
	SANDomains    string     `json:"san_domains"`
	CAProvider    string     `json:"ca_provider"`
	ChallengeType string     `json:"challenge_type"`
	DNSProvider   string     `json:"dns_provider"`
	DNSCredsPlain string     `json:"dns_creds_plain,omitempty"`
	CertPath      string     `json:"cert_path"`
	KeyPath       string     `json:"key_path"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	LastRenewAt   *time.Time `json:"last_renew_at,omitempty"`
	LastRenewErr  string     `json:"last_renew_error"`
	AlertSentAt   *time.Time `json:"alert_sent_at,omitempty"`
	AutoRenew     bool       `json:"auto_renew"`
}

type portableTeldriveRecord struct {
	PGDSNPlain          string `json:"pg_dsn_plain,omitempty"`
	PGVersion           string `json:"pg_version"`
	SigningKeyPlain     string `json:"signing_key_plain,omitempty"`
	DataKeyPlain        string `json:"data_key_plain,omitempty"`
	AllowedUsers        string `json:"allowed_users"`
	ActiveKeyVersion    string `json:"active_key_version"`
	EncryptionKeysPlain string `json:"encryption_keys_plain,omitempty"`
	TGAppID             int64  `json:"tg_app_id"`
	TGAppHashPlain      string `json:"tg_app_hash_plain,omitempty"`
	UploadThreads       int    `json:"upload_threads"`
	APITokenPlain       string `json:"api_token_plain,omitempty"`
	RclonePort          int    `json:"rclone_port"`
	Stage               int    `json:"stage"`
}

type portableSettingRecord struct {
	Key         string `json:"key"`
	ValuePlain  string `json:"value_plain"`
	IsEncrypted bool   `json:"is_encrypted"`
}

type portableXrayConfig struct {
	Enabled               bool   `json:"enabled"`
	Transport             string `json:"transport"`
	ListenPort            int    `json:"listen_port"`
	RealityTarget         string `json:"reality_target"`
	RealityTargetSiteDom  string `json:"reality_target_site_domain,omitempty"`
	RealityXver           int    `json:"reality_xver"`
	ServerNamesJSON       string `json:"server_names_json"`
	AllowEmptySNI         bool   `json:"allow_empty_sni"`
	PrivateKeyPlain       string `json:"private_key_plain,omitempty"`
	PublicKey             string `json:"public_key"`
	ShortIDsJSON          string `json:"short_ids_json"`
	MLDSA65SeedPlain      string `json:"mldsa65_seed_plain,omitempty"`
	MLDSA65Verify         string `json:"mldsa65_verify"`
	VLESSDecryptionPlain  string `json:"vless_decryption_plain,omitempty"`
	VLESSEncryption       string `json:"vless_encryption"`
	MinClientVer          string `json:"min_client_ver"`
	MaxTimeDiff           int    `json:"max_time_diff"`
	LimitFallbackUpload   int    `json:"limit_fallback_upload"`
	LimitFallbackDownload int    `json:"limit_fallback_download"`
	XHTTPConfigJSON       string `json:"xhttp_config_json"`
	GRPCConfigJSON        string `json:"grpc_config_json"`
	SniffingJSON          string `json:"sniffing_json"`
	RoutingJSON           string `json:"routing_json"`
	FreedomDomainStrategy string `json:"freedom_domain_strategy"`
}

type portableXrayUser struct {
	UUID        string `json:"uuid"`
	Email       string `json:"email"`
	Flow        string `json:"flow"`
	Fingerprint string `json:"fingerprint"`
	SpiderX     string `json:"spider_x"`
	Enabled     bool   `json:"enabled"`
}

type portableHysteriaConfig struct {
	Enabled               bool   `json:"enabled"`
	ListenPort            int    `json:"listen_port"`
	HopPorts              string `json:"hop_ports"`
	CertDomain            string `json:"cert_domain"`
	SNIGuard              string `json:"sni_guard"`
	AuthMode              string `json:"auth_mode"`
	PasswordPlain         string `json:"password_plain,omitempty"`
	MasqueradeJSON        string `json:"masquerade_json"`
	ObfsType              string `json:"obfs_type"`
	ObfsParamsJSON        string `json:"obfs_params_json"`
	BandwidthJSON         string `json:"bandwidth_json"`
	CongestionJSON        string `json:"congestion_json"`
	QUICJSON              string `json:"quic_json"`
	SniffJSON             string `json:"sniff_json"`
	DirectMode            string `json:"direct_mode"`
	ACLRulesText          string `json:"acl_rules_text"`
	SpeedTest             bool   `json:"speed_test"`
	TrafficStatsEnabled   bool   `json:"traffic_stats_enabled"`
	UDPIdleTimeout        string `json:"udp_idle_timeout"`
	DisableUDP            bool   `json:"disable_udp"`
	DisableStatelessReset bool   `json:"disable_stateless_reset"`
	TrafficSecretPlain    string `json:"traffic_secret_plain,omitempty"`
}

type portableHysteriaUser struct {
	Username      string `json:"username"`
	PasswordPlain string `json:"password_plain,omitempty"`
	Enabled       bool   `json:"enabled"`
}

type portableDaeConfig struct {
	Enabled               bool       `json:"enabled"`
	WanInterface          string     `json:"wan_interface"`
	TProxyPortProtect     bool       `json:"tproxy_port_protect"`
	AutoConfigKernelParam bool       `json:"auto_config_kernel_param"`
	AllowInsecure         bool       `json:"allow_insecure"`
	DNSUpstream           string     `json:"dns_upstream"`
	GeoIPLastSyncedAt     *time.Time `json:"geoip_last_synced_at,omitempty"`
	GroupPolicy           string     `json:"group_policy"`
	CheckInterval         string     `json:"check_interval"`
	CheckTolerance        string     `json:"check_tolerance"`
	ExtraDirectRules      string     `json:"extra_direct_rules"`
	ExtraProxyRules       string     `json:"extra_proxy_rules"`
	ProbeAlertEnabled     bool       `json:"probe_alert_enabled"`
	LastProbeOK           bool       `json:"last_probe_ok"`
	LastProbeAt           *time.Time `json:"last_probe_at,omitempty"`
}

type portableDaeNode struct {
	Kind          string `json:"kind"`
	Name          string `json:"name"`
	URIPlain      string `json:"uri_plain,omitempty"`
	Enabled       bool   `json:"enabled"`
	LastLatencyMs int    `json:"last_latency_ms"`
	IsAlive       bool   `json:"is_alive"`
}

type portableDaeCDN struct {
	Provider  string `json:"provider"`
	CIDR      string `json:"cidr"`
	IPVersion int    `json:"ip_version"`
	Enabled   bool   `json:"enabled"`
	Source    string `json:"source"`
}

type portableKeepaliveSite struct {
	OldID               int64      `json:"old_id"`
	Name                string     `json:"name"`
	Template            string     `json:"template"`
	LoginURL            string     `json:"login_url"`
	Username            string     `json:"username"`
	PasswordPlain       string     `json:"password_plain,omitempty"`
	TOTPSecretPlain     string     `json:"totp_secret_plain,omitempty"`
	TOTPSubmitSelector  string     `json:"totp_submit_selector"`
	CaptchaType         string     `json:"captcha_type"`
	CaptchaProvider     string     `json:"captcha_provider"`
	CaptchaAPIKeyPlain  string     `json:"captcha_api_key_plain,omitempty"`
	ProxyURLPlain       string     `json:"proxy_url_plain,omitempty"`
	ExtraSelectorsJSON  string     `json:"extra_selectors_json"`
	SuccessURLKeyword   string     `json:"success_url_keyword"`
	SuccessSelector     string     `json:"success_selector"`
	BrowseURLsJSON      string     `json:"browse_urls_json"`
	IntervalDays        int        `json:"interval_days"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	NextRunAt           *time.Time `json:"next_run_at,omitempty"`
	LastRunAt           *time.Time `json:"last_run_at,omitempty"`
	LastStatus          string     `json:"last_status"`
	Enabled             bool       `json:"enabled"`
	BrowseMinSeconds    int        `json:"browse_min_seconds"`
	BrowseMaxSeconds    int        `json:"browse_max_seconds"`
	ScheduleMode        string     `json:"schedule_mode"`
	IntervalJitterHours int        `json:"interval_jitter_hours"`
	CronExpr            string     `json:"cron_expr"`
}

type portableKeepaliveLog struct {
	OldSiteID      int64     `json:"old_site_id"`
	TriggerType    string    `json:"trigger_type"`
	Status         string    `json:"status"`
	StepReached    string    `json:"step_reached"`
	ErrorMessage   string    `json:"error_message"`
	ScreenshotPath string    `json:"screenshot_path"`
	DurationMs     int64     `json:"duration_ms"`
	CreatedAt      time.Time `json:"created_at"`
}

// portableDBBundle stores per-module database rows inside the passphrase-encrypted archive
// so partial restores can merge selected modules without touching panel/master.key/DB.
type portableDBBundle struct {
	Sites          []portableSiteRecord     `json:"sites,omitempty"`
	Certificates   []portableCertRecord     `json:"certificates,omitempty"`
	ACMESettings   []portableSettingRecord  `json:"acme_settings,omitempty"`
	Teldrive       *portableTeldriveRecord  `json:"teldrive,omitempty"`
	DriveSettings  []portableSettingRecord  `json:"drive_settings,omitempty"`
	XrayConfig     *portableXrayConfig      `json:"xray_config,omitempty"`
	XrayUsers      []portableXrayUser       `json:"xray_users,omitempty"`
	HysteriaConfig *portableHysteriaConfig  `json:"hysteria_config,omitempty"`
	HysteriaUsers  []portableHysteriaUser   `json:"hysteria_users,omitempty"`
	DaeConfig      *portableDaeConfig       `json:"dae_config,omitempty"`
	DaeNodes       []portableDaeNode        `json:"dae_nodes,omitempty"`
	DaeCDNCIDRs    []portableDaeCDN         `json:"dae_cdn_cidrs,omitempty"`
	KeepaliveSites []portableKeepaliveSite  `json:"keepalive_sites,omitempty"`
	KeepaliveLogs  []portableKeepaliveLog   `json:"keepalive_logs,omitempty"`
}

// DetectDynamicScope inspects what core and optional components are active on this VPS.
func DetectDynamicScope(store *db.Store, paths config.Paths) DynamicScope {
	scope := DynamicScope{
		CoreItems: []string{"vps-hub.db (VACUUM INTO)", "master.key"},
	}
	openListDB := filepath.Join(paths.OpenListDataDir, "data.db")
	aria2Session := filepath.Join(filepath.Dir(paths.Aria2ConfigPath), "aria2.session")
	scope.HasOpenListDB = fileExists(openListDB)
	scope.HasAria2Session = fileExists(aria2Session)

	checks := []struct {
		label string
		path  string
	}{
		{"Caddyfile", paths.CaddyfilePath},
		{"Xray config.json", paths.XrayConfigPath},
		{"Hysteria 2 config.yaml", paths.HysteriaConfigPath},
		{"dae config.dae", paths.DaeConfigPath},
		{"dae geoip.dat", paths.DaeGeoIPPath},
		{"Aria2 aria2.conf", paths.Aria2ConfigPath},
		{"Aria2 aria2.session", aria2Session},
		{"OpenList config.json", filepath.Join(paths.OpenListDataDir, "config.json")},
		{"OpenList data.db", openListDB},
	}
	for _, c := range checks {
		if fileExists(c.path) {
			scope.CoreItems = append(scope.CoreItems, c.label)
		}
	}

	if entries, err := os.ReadDir(paths.CertsDir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				scope.CertDomains++
			}
		}
	}
	if entries, err := os.ReadDir(paths.KeepaliveShotsDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".png") {
				scope.KeepaliveShots++
			}
		}
	}

	if store != nil {
		var pgEnc, pgVer string
		var stage int
		_ = store.DB().QueryRow(`SELECT pg_dsn_enc, pg_version, stage FROM teldrive_configs WHERE id = 1`).Scan(&pgEnc, &pgVer, &stage)
		scope.HasTeldrive = stage >= 1 || fileExists(paths.TeldriveConfigPath)
		scope.HasRclone = fileExists(paths.RcloneConfigPath)
		scope.HasExternalPG = pgEnc != ""
		scope.PGVersion = pgVer
		if scope.HasExternalPG {
			scope.PGDumpBinary = findPGToolFn("pg_dump", pgVer)
		}

		for _, s := range querySiteBackupTargets(store) {
			if fileExists(s.rootDir) {
				scope.SiteDirs++
			}
		}
		scope.InstalledApps = collectInstalledApps(store)
	} else {
		scope.HasTeldrive = fileExists(paths.TeldriveConfigPath)
		scope.HasRclone = fileExists(paths.RcloneConfigPath)
	}
	return scope
}

// BuildEncryptedBackup creates a full encrypted backup with all 6 modules selected.
func BuildEncryptedBackup(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, tag, appVersion, passphrase string, logFn func(string)) (*PackResult, error) {
	return BuildEncryptedBackupWithOptions(ctx, paths, store, runner, BackupOptions{
		Tag:        tag,
		AppVersion: appVersion,
		Passphrase: passphrase,
	}, logFn)
}

// BuildEncryptedBackupWithOptions creates a modular encrypted backup containing only the selected modules.
func BuildEncryptedBackupWithOptions(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, opts BackupOptions, logFn func(string)) (*PackResult, error) {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	if logFn == nil {
		logFn = func(string) {}
	}
	if strings.TrimSpace(opts.Passphrase) == "" {
		return &PackResult{FailedStage: "encrypt"}, errors.New("备份加密口令不能为空")
	}

	selectedModules, err := NormalizeBackupModules(opts.Modules)
	if err != nil {
		return &PackResult{FailedStage: "config_check"}, err
	}
	modSet := toModuleSet(selectedModules)

	tmpDir, err := os.MkdirTemp("", "vpshub-backup-*")
	if err != nil {
		return &PackResult{FailedStage: "sqlite_vacuum"}, err
	}
	defer os.RemoveAll(tmpDir)

	hostname, _ := os.Hostname()
	manifest := Manifest{
		FormatVersion: "2.0",
		AppVersion:    opts.AppVersion,
		Tag:           opts.Tag,
		Hostname:      hostname,
		Arch:          runtime.GOARCH,
		CreatedAt:     time.Now().UTC(),
		Modules:       selectedModules,
	}

	type archiveEntry struct {
		name        string
		archivePath string
		data        []byte
		mode        int64
	}
	var entries []archiveEntry

	addBytes := func(label, arcPath string, data []byte, mode int64) {
		sum := sha256.Sum256(data)
		manifest.Items = append(manifest.Items, ManifestItem{
			Name:        label,
			ArchivePath: arcPath,
			SizeBytes:   int64(len(data)),
			SHA256:      hex.EncodeToString(sum[:]),
		})
		entries = append(entries, archiveEntry{
			name:        label,
			archivePath: arcPath,
			data:        data,
			mode:        mode,
		})
	}
	addFileIfExists := func(label, srcPath, arcPath string, mode int64) bool {
		data, rErr := os.ReadFile(srcPath)
		if rErr != nil {
			return false
		}
		addBytes(label, arcPath, data, mode)
		return true
	}

	logFn("已选择备份分类: " + FormatModulesSummaryCN(selectedModules))

	// Export portable DB bundle for selected non-panel modules so partial restores work cleanly.
	if modSet[ModuleSites] || modSet[ModuleDrive] || modSet[ModuleNodes] || modSet[ModuleKeepalive] {
		bundle, bErr := extractPortableDBBundle(store, modSet)
		if bErr != nil {
			return &PackResult{FailedStage: "sqlite_vacuum"}, fmt.Errorf("提取模块数据库配置失败: %w", bErr)
		}
		bundleBytes, mErr := json.Marshal(bundle)
		if mErr != nil {
			return &PackResult{FailedStage: "tar_pack"}, mErr
		}
		addBytes("模块化数据库配置 (modules/db.json)", "modules/db.json", bundleBytes, 0600)
	}

	// Module: panel (full SQLite snapshot, master.key, panel TLS certs)
	if modSet[ModulePanel] {
		logFn("正在生成 SQLite 事务一致性快照 (VACUUM INTO)...")
		dbSnapPath := filepath.Join(tmpDir, "vps-hub.db")
		if err := SnapshotSQLite(store, dbSnapPath); err != nil {
			return &PackResult{FailedStage: "sqlite_vacuum"}, fmt.Errorf("SQLite VACUUM INTO 失败: %w", err)
		}
		dbBytes, err := os.ReadFile(dbSnapPath)
		if err != nil {
			return &PackResult{FailedStage: "sqlite_vacuum"}, err
		}
		addBytes("SQLite 数据库快照", "core/vps-hub.db", dbBytes, 0600)
		addFileIfExists("Master Key", paths.MasterKeyPath, "core/master.key", 0600)
		addFileIfExists("面板自签证书", paths.PanelCertPath, "core/panel.crt", 0644)
		addFileIfExists("面板私钥", paths.PanelKeyPath, "core/panel.key", 0600)
	}

	// Module: sites (Caddyfile, SSL certs, website source & built-in SQLite DBs)
	if modSet[ModuleSites] {
		addFileIfExists("Caddyfile", paths.CaddyfilePath, "configs/caddy/Caddyfile", 0644)
		if fileExists(paths.CertsDir) {
			_ = filepath.Walk(paths.CertsDir, func(p string, info os.FileInfo, wErr error) error {
				if wErr != nil || info == nil || info.IsDir() {
					return nil
				}
				rel, rErr := filepath.Rel(paths.CertsDir, p)
				if rErr != nil {
					return nil
				}
				addFileIfExists("TLS 证书 "+filepath.ToSlash(rel), p, "certs/"+filepath.ToSlash(rel), int64(info.Mode().Perm()))
				return nil
			})
		}

		siteTargets := querySiteBackupTargets(store)
		siteFilesCount := 0
		for _, st := range siteTargets {
			if !fileExists(st.rootDir) {
				continue
			}
			_ = filepath.WalkDir(st.rootDir, func(p string, d fs.DirEntry, wErr error) error {
				if wErr != nil || d == nil || d.IsDir() || d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
					return nil
				}
				rel, rErr := filepath.Rel(st.rootDir, p)
				if rErr != nil {
					return nil
				}
				info, iErr := d.Info()
				mode := int64(0644)
				if iErr == nil {
					mode = int64(info.Mode().Perm())
				}
				arcPath := "sites/" + st.domain + "/" + filepath.ToSlash(rel)
				if addFileIfExists("站点文件 "+st.domain+"/"+filepath.ToSlash(rel), p, arcPath, mode) {
					siteFilesCount++
				}
				return nil
			})
		}
		logFn(fmt.Sprintf("网站与证书打包完成（站点文件 %d 个）", siteFilesCount))
	}

	// Module: nodes (Xray, Hysteria 2, dae + geoip.dat)
	if modSet[ModuleNodes] {
		addFileIfExists("Xray config.json", paths.XrayConfigPath, "configs/xray/config.json", 0600)
		addFileIfExists("Hysteria config.yaml", paths.HysteriaConfigPath, "configs/hysteria/config.yaml", 0640)
		addFileIfExists("dae config.dae", paths.DaeConfigPath, "configs/dae/config.dae", 0600)
		addFileIfExists("dae geoip.dat", paths.DaeGeoIPPath, "configs/dae/geoip.dat", 0644)
	}

	// Module: keepalive (keepalive screenshots; DB rows already in modules/db.json)
	if modSet[ModuleKeepalive] {
		if fileExists(paths.KeepaliveShotsDir) {
			if files, rErr := os.ReadDir(paths.KeepaliveShotsDir); rErr == nil {
				for _, f := range files {
					if !f.IsDir() && strings.HasSuffix(f.Name(), ".png") {
						p := filepath.Join(paths.KeepaliveShotsDir, f.Name())
						addFileIfExists("保活截图 "+f.Name(), p, "keepalive/"+f.Name(), 0640)
					}
				}
			}
		}
	}

	// Module: drive (Teldrive + Rclone + OpenList config & data.db + Aria2 conf & session + optional pg_dump)
	if modSet[ModuleDrive] {
		addFileIfExists("Aria2 config", paths.Aria2ConfigPath, "configs/aria2/aria2.conf", 0600)
		aria2SessionPath := filepath.Join(filepath.Dir(paths.Aria2ConfigPath), "aria2.session")
		addFileIfExists("Aria2 session", aria2SessionPath, "configs/aria2/aria2.session", 0644)
		addFileIfExists("OpenList config.json", filepath.Join(paths.OpenListDataDir, "config.json"), "configs/openlist/config.json", 0600)
		addFileIfExists("OpenList data.db", filepath.Join(paths.OpenListDataDir, "data.db"), "configs/openlist/data.db", 0600)

		var pgEnc, pgVer string
		var tdStage int
		_ = store.DB().QueryRow(`SELECT pg_dsn_enc, pg_version, stage FROM teldrive_configs WHERE id = 1`).Scan(&pgEnc, &pgVer, &tdStage)

		if tdStage >= 1 || fileExists(paths.TeldriveConfigPath) {
			manifest.HasTeldrive = true
			addFileIfExists("Teldrive config.toml", paths.TeldriveConfigPath, "configs/teldrive/config.toml", 0600)
			addFileIfExists("Rclone config", paths.RcloneConfigPath, "configs/teldrive/rclone.conf", 0600)
		} else {
			manifest.Notes = append(manifest.Notes, "Teldrive 2.0 未配置，已跳过")
		}

		var sensitiveSecrets []string
		if pgEnc != "" {
			pgDSN, dErr := store.Decrypt(pgEnc)
			if dErr != nil {
				return &PackResult{FailedStage: "pg_dump"}, fmt.Errorf("解密 PostgreSQL DSN 失败: %w", dErr)
			}
			if pgDSN != "" {
				if u, uErr := url.Parse(pgDSN); uErr == nil && u.User != nil {
					if pw, ok := u.User.Password(); ok && pw != "" {
						sensitiveSecrets = append(sensitiveSecrets, pw)
					}
				}
				manifest.PGVersion = pgVer
				pgDumpBin := findPGToolFn("pg_dump", pgVer)
				if pgDumpBin == "" {
					note := "已配置外部 PostgreSQL，但系统未找到对应版本 pg_dump（请安装 postgresql-client），已跳过远程 PostgreSQL 导出并继续打包其余模块"
					if strings.TrimSpace(pgVer) != "" {
						note = fmt.Sprintf("已配置外部 PostgreSQL (PG %s)，但系统未找到对应版本 pg_dump（请安装 postgresql-client），已跳过远程 PostgreSQL 导出并继续打包其余模块", pgVer)
					}
					logFn(note)
					manifest.Notes = append(manifest.Notes, note)
				} else {
					logFn(fmt.Sprintf("正在使用 %s 导出外部 PostgreSQL 快照 (PG %s)...", pgDumpBin, pgVer))
					pgDumpPath := filepath.Join(tmpDir, "teldrive.pg.dump")
					if err := RunPGDump(ctx, runner, pgDumpBin, pgDSN, pgDumpPath); err != nil {
						return &PackResult{FailedStage: "pg_dump"}, errors.New(SanitizeSecrets(err.Error(), sensitiveSecrets...))
					}
					addFileIfExists("PostgreSQL Dump (custom)", pgDumpPath, "db/teldrive.pg.dump", 0600)
					manifest.HasPGDump = true
				}
			}
		} else {
			manifest.Notes = append(manifest.Notes, "外部 PostgreSQL DSN 未配置，已跳过 pg_dump")
		}
	}

	// Module: apps (record installed software names & versions in manifest)
	if modSet[ModuleApps] {
		manifest.InstalledApps = collectInstalledApps(store)
		logFn(fmt.Sprintf("已记录已装软件清单 (%d 项)", len(manifest.InstalledApps)))
	}

	// Append manifest.json last so it records all item sizes & SHA-256 digests
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return &PackResult{FailedStage: "tar_pack"}, err
	}
	entries = append(entries, archiveEntry{
		name:        "manifest.json",
		archivePath: "manifest.json",
		data:        append(manifestBytes, '\n'),
		mode:        0644,
	})

	logFn("正在打包 .tar.gz 并使用 Argon2id + AES-256-GCM 加密...")
	var tarGzBuf bytes.Buffer
	gzw := gzip.NewWriter(&tarGzBuf)
	tw := tar.NewWriter(gzw)
	for _, ent := range entries {
		hdr := &tar.Header{
			Name:    ent.archivePath,
			Size:    int64(len(ent.data)),
			Mode:    ent.mode,
			ModTime: manifest.CreatedAt,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return &PackResult{FailedStage: "tar_pack"}, err
		}
		if _, err := tw.Write(ent.data); err != nil {
			return &PackResult{FailedStage: "tar_pack"}, err
		}
	}
	if err := tw.Close(); err != nil {
		return &PackResult{FailedStage: "tar_pack"}, err
	}
	if err := gzw.Close(); err != nil {
		return &PackResult{FailedStage: "tar_pack"}, err
	}

	encBytes, err := EncryptArchive(opts.Passphrase, tarGzBuf.Bytes())
	if err != nil {
		return &PackResult{FailedStage: "encrypt"}, err
	}
	sum := sha256.Sum256(encBytes)

	return &PackResult{
		EncryptedBytes: encBytes,
		ArchiveSHA256:  hex.EncodeToString(sum[:]),
		SizeBytes:      int64(len(encBytes)),
		Manifest:       manifest,
	}, nil
}

type siteBackupTarget struct {
	domain  string
	rootDir string
}

func querySiteBackupTargets(store *db.Store) []siteBackupTarget {
	if store == nil || store.DB() == nil {
		return nil
	}
	rows, err := store.DB().Query(`SELECT domain, site_type, root_path FROM sites ORDER BY id ASC`)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out []siteBackupTarget
	for rows.Next() {
		var domain, siteType, rootPath string
		if err := rows.Scan(&domain, &siteType, &rootPath); err != nil {
			continue
		}
		if siteType != "static" && siteType != "php" {
			continue
		}
		dir := strings.TrimSpace(rootPath)
		if dir == "" {
			dir = filepath.Join("/var/www", domain)
		}
		out = append(out, siteBackupTarget{domain: domain, rootDir: filepath.Clean(dir)})
	}
	return out
}

func collectInstalledApps(store *db.Store) []InstalledAppRecord {
	if store == nil || store.DB() == nil {
		return nil
	}
	rows, err := store.DB().Query(`
		SELECT slug, display_name, installed_version, install_method
		FROM software_packages
		WHERE install_status = 'installed'
		ORDER BY slug ASC
	`)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out []InstalledAppRecord
	for rows.Next() {
		var r InstalledAppRecord
		if err := rows.Scan(&r.Slug, &r.DisplayName, &r.InstalledVersion, &r.InstallMethod); err != nil {
			continue
		}
		out = append(out, r)
	}
	return out
}

func decryptOptional(store *db.Store, cipherText string) string {
	if store == nil || cipherText == "" {
		return ""
	}
	plain, err := store.Decrypt(cipherText)
	if err != nil {
		return ""
	}
	return plain
}

func nullableTimePtr(nt sql.NullTime) *time.Time {
	if !nt.Valid {
		return nil
	}
	t := nt.Time
	return &t
}

func extractPortableDBBundle(store *db.Store, modSet map[string]bool) (*portableDBBundle, error) {
	bundle := &portableDBBundle{}
	if store == nil || store.DB() == nil {
		return bundle, nil
	}
	sqlDB := store.DB()

	if modSet[ModuleSites] {
		rows, err := sqlDB.Query(`
			SELECT domain, site_type, root_path, upstream_url, php_fpm_sock,
			       cert_domain, extra_caddy_snippet, is_panel, enabled
			FROM sites ORDER BY id ASC
		`)
		if err == nil {
			for rows.Next() {
				var s portableSiteRecord
				var isPanel, enabled int
				if sErr := rows.Scan(&s.Domain, &s.SiteType, &s.RootPath, &s.UpstreamURL, &s.PHPFpmSock,
					&s.CertDomain, &s.ExtraCaddySnippet, &isPanel, &enabled); sErr == nil {
					s.IsPanel = isPanel == 1
					s.Enabled = enabled == 1
					bundle.Sites = append(bundle.Sites, s)
				}
			}
			_ = rows.Close()
		}

		cRows, err := sqlDB.Query(`
			SELECT domain, san_domains, ca_provider, challenge_type, dns_provider,
			       dns_creds_enc, cert_path, key_path, expires_at, last_renew_at,
			       last_renew_error, alert_sent_at, auto_renew
			FROM certificates ORDER BY id ASC
		`)
		if err == nil {
			for cRows.Next() {
				var c portableCertRecord
				var credsEnc string
				var exp, lastRen, alertAt sql.NullTime
				var autoRen int
				if cErr := cRows.Scan(&c.Domain, &c.SANDomains, &c.CAProvider, &c.ChallengeType, &c.DNSProvider,
					&credsEnc, &c.CertPath, &c.KeyPath, &exp, &lastRen, &c.LastRenewErr, &alertAt, &autoRen); cErr == nil {
					c.DNSCredsPlain = decryptOptional(store, credsEnc)
					c.ExpiresAt = nullableTimePtr(exp)
					c.LastRenewAt = nullableTimePtr(lastRen)
					c.AlertSentAt = nullableTimePtr(alertAt)
					c.AutoRenew = autoRen == 1
					bundle.Certificates = append(bundle.Certificates, c)
				}
			}
			_ = cRows.Close()
		}

		for _, k := range []string{
			config.SettingACMEEmail,
			config.SettingACMEDefaultCA,
			config.SettingACMEGTSEABKid,
			config.SettingACMEGTSEABHMAC,
			config.SettingACMEGTSRegDone,
		} {
			if val, found, sErr := store.GetSetting(k); sErr == nil && found {
				bundle.ACMESettings = append(bundle.ACMESettings, portableSettingRecord{
					Key:         k,
					ValuePlain:  val,
					IsEncrypted: k == config.SettingACMEGTSEABHMAC,
				})
			}
		}
	}

	if modSet[ModuleDrive] {
		var (
			pgEnc, pgVer, signEnc, dataEnc, allowed, activeVer, keysEnc, hashEnc, tokEnc string
			threads, rclonePort, stage                                                    int
			appID64                                                                       int64
		)
		err := sqlDB.QueryRow(`
			SELECT pg_dsn_enc, pg_version, signing_key_enc, data_key_enc, allowed_users,
			       active_key_version, encryption_keys_enc, tg_app_id, tg_app_hash_enc,
			       upload_threads, api_token_enc, rclone_port, stage
			FROM teldrive_configs WHERE id = 1
		`).Scan(&pgEnc, &pgVer, &signEnc, &dataEnc, &allowed, &activeVer, &keysEnc,
			&appID64, &hashEnc, &threads, &tokEnc, &rclonePort, &stage)
		if err == nil {
			bundle.Teldrive = &portableTeldriveRecord{
				PGDSNPlain:          decryptOptional(store, pgEnc),
				PGVersion:           pgVer,
				SigningKeyPlain:     decryptOptional(store, signEnc),
				DataKeyPlain:        decryptOptional(store, dataEnc),
				AllowedUsers:        allowed,
				ActiveKeyVersion:    activeVer,
				EncryptionKeysPlain: decryptOptional(store, keysEnc),
				TGAppID:             appID64,
				TGAppHashPlain:      decryptOptional(store, hashEnc),
				UploadThreads:       threads,
				APITokenPlain:       decryptOptional(store, tokEnc),
				RclonePort:          rclonePort,
				Stage:               stage,
			}
		}

		for _, k := range []string{
			config.SettingAria2RPCSecret,
			config.SettingAria2Dir,
			config.SettingOpenListPort,
		} {
			if val, found, sErr := store.GetSetting(k); sErr == nil && found {
				bundle.DriveSettings = append(bundle.DriveSettings, portableSettingRecord{
					Key:         k,
					ValuePlain:  val,
					IsEncrypted: k == config.SettingAria2RPCSecret,
				})
			}
		}
	}

	if modSet[ModuleNodes] {
		var (
			xc                                   portableXrayConfig
			en, allowEmpty                       int
			siteID                               sql.NullInt64
			privEnc, mldsaEnc, vlessDecEnc       string
		)
		err := sqlDB.QueryRow(`
			SELECT enabled, transport, listen_port, reality_target, reality_target_site_id,
			       reality_xver, server_names_json, allow_empty_sni, private_key_enc, public_key,
			       short_ids_json, mldsa65_seed_enc, mldsa65_verify, vless_decryption_enc,
			       vless_encryption, min_client_ver, max_time_diff, limit_fallback_upload,
			       limit_fallback_download, xhttp_config_json, grpc_config_json, sniffing_json,
			       routing_json, freedom_domain_strategy
			FROM xray_config WHERE id = 1
		`).Scan(&en, &xc.Transport, &xc.ListenPort, &xc.RealityTarget, &siteID,
			&xc.RealityXver, &xc.ServerNamesJSON, &allowEmpty, &privEnc, &xc.PublicKey,
			&xc.ShortIDsJSON, &mldsaEnc, &xc.MLDSA65Verify, &vlessDecEnc,
			&xc.VLESSEncryption, &xc.MinClientVer, &xc.MaxTimeDiff, &xc.LimitFallbackUpload,
			&xc.LimitFallbackDownload, &xc.XHTTPConfigJSON, &xc.GRPCConfigJSON, &xc.SniffingJSON,
			&xc.RoutingJSON, &xc.FreedomDomainStrategy)
		if err == nil {
			xc.Enabled = en == 1
			xc.AllowEmptySNI = allowEmpty == 1
			xc.PrivateKeyPlain = decryptOptional(store, privEnc)
			xc.MLDSA65SeedPlain = decryptOptional(store, mldsaEnc)
			xc.VLESSDecryptionPlain = decryptOptional(store, vlessDecEnc)
			if siteID.Valid {
				_ = sqlDB.QueryRow(`SELECT domain FROM sites WHERE id = ?`, siteID.Int64).Scan(&xc.RealityTargetSiteDom)
			}
			bundle.XrayConfig = &xc
		}

		xuRows, err := sqlDB.Query(`SELECT uuid, email, flow, fingerprint, spider_x, enabled FROM xray_users ORDER BY id ASC`)
		if err == nil {
			for xuRows.Next() {
				var u portableXrayUser
				var uEn int
				if uErr := xuRows.Scan(&u.UUID, &u.Email, &u.Flow, &u.Fingerprint, &u.SpiderX, &uEn); uErr == nil {
					u.Enabled = uEn == 1
					bundle.XrayUsers = append(bundle.XrayUsers, u)
				}
			}
			_ = xuRows.Close()
		}

		var (
			hc                           portableHysteriaConfig
			hEn, spd, tStats, dUDP, dSR  int
			hPwdEnc, tSecEnc             string
		)
		err = sqlDB.QueryRow(`
			SELECT enabled, listen_port, hop_ports, cert_domain, sni_guard, auth_mode,
			       password_enc, masquerade_json, obfs_type, obfs_params_json, bandwidth_json,
			       congestion_json, quic_json, sniff_json, direct_mode, acl_rules_text,
			       speed_test, traffic_stats_enabled, udp_idle_timeout, disable_udp,
			       disable_stateless_reset, traffic_stats_secret_enc
			FROM hysteria_config WHERE id = 1
		`).Scan(&hEn, &hc.ListenPort, &hc.HopPorts, &hc.CertDomain, &hc.SNIGuard, &hc.AuthMode,
			&hPwdEnc, &hc.MasqueradeJSON, &hc.ObfsType, &hc.ObfsParamsJSON, &hc.BandwidthJSON,
			&hc.CongestionJSON, &hc.QUICJSON, &hc.SniffJSON, &hc.DirectMode, &hc.ACLRulesText,
			&spd, &tStats, &hc.UDPIdleTimeout, &dUDP, &dSR, &tSecEnc)
		if err == nil {
			hc.Enabled = hEn == 1
			hc.SpeedTest = spd == 1
			hc.TrafficStatsEnabled = tStats == 1
			hc.DisableUDP = dUDP == 1
			hc.DisableStatelessReset = dSR == 1
			hc.PasswordPlain = decryptOptional(store, hPwdEnc)
			hc.TrafficSecretPlain = decryptOptional(store, tSecEnc)
			bundle.HysteriaConfig = &hc
		}

		huRows, err := sqlDB.Query(`SELECT username, password_enc, enabled FROM hysteria_users ORDER BY id ASC`)
		if err == nil {
			for huRows.Next() {
				var u portableHysteriaUser
				var pEnc string
				var uEn int
				if uErr := huRows.Scan(&u.Username, &pEnc, &uEn); uErr == nil {
					u.PasswordPlain = decryptOptional(store, pEnc)
					u.Enabled = uEn == 1
					bundle.HysteriaUsers = append(bundle.HysteriaUsers, u)
				}
			}
			_ = huRows.Close()
		}

		var (
			dc                                           portableDaeConfig
			dEn, tpp, ackp, allowInsec, probeEn, lastOK  int
			geoSynced, lastProbe                         sql.NullTime
		)
		err = sqlDB.QueryRow(`
			SELECT enabled, wan_interface, tproxy_port_protect, auto_config_kernel_param,
			       allow_insecure, dns_upstream, geoip_last_synced_at, group_policy,
			       check_interval, check_tolerance, extra_direct_rules, extra_proxy_rules,
			       probe_alert_enabled, last_probe_ok, last_probe_at
			FROM dae_config WHERE id = 1
		`).Scan(&dEn, &dc.WanInterface, &tpp, &ackp, &allowInsec, &dc.DNSUpstream,
			&geoSynced, &dc.GroupPolicy, &dc.CheckInterval, &dc.CheckTolerance,
			&dc.ExtraDirectRules, &dc.ExtraProxyRules, &probeEn, &lastOK, &lastProbe)
		if err == nil {
			dc.Enabled = dEn == 1
			dc.TProxyPortProtect = tpp == 1
			dc.AutoConfigKernelParam = ackp == 1
			dc.AllowInsecure = allowInsec == 1
			dc.ProbeAlertEnabled = probeEn == 1
			dc.LastProbeOK = lastOK == 1
			dc.GeoIPLastSyncedAt = nullableTimePtr(geoSynced)
			dc.LastProbeAt = nullableTimePtr(lastProbe)
			bundle.DaeConfig = &dc
		}

		dnRows, err := sqlDB.Query(`SELECT kind, name, uri_enc, enabled, last_latency_ms, is_alive FROM dae_nodes ORDER BY id ASC`)
		if err == nil {
			for dnRows.Next() {
				var n portableDaeNode
				var uEnc string
				var nEn, alive int
				if nErr := dnRows.Scan(&n.Kind, &n.Name, &uEnc, &nEn, &n.LastLatencyMs, &alive); nErr == nil {
					n.URIPlain = decryptOptional(store, uEnc)
					n.Enabled = nEn == 1
					n.IsAlive = alive == 1
					bundle.DaeNodes = append(bundle.DaeNodes, n)
				}
			}
			_ = dnRows.Close()
		}

		dcRows, err := sqlDB.Query(`SELECT provider, cidr, ip_version, enabled, source FROM dae_cdn_cidrs ORDER BY id ASC`)
		if err == nil {
			for dcRows.Next() {
				var c portableDaeCDN
				var cEn int
				if cErr := dcRows.Scan(&c.Provider, &c.CIDR, &c.IPVersion, &cEn, &c.Source); cErr == nil {
					c.Enabled = cEn == 1
					bundle.DaeCDNCIDRs = append(bundle.DaeCDNCIDRs, c)
				}
			}
			_ = dcRows.Close()
		}
	}

	if modSet[ModuleKeepalive] {
		kaRows, err := sqlDB.Query(`
			SELECT id, name, template, login_url, username, password_enc, totp_secret_enc,
			       totp_submit_selector, captcha_type, captcha_provider, captcha_api_key_enc,
			       proxy_url_enc, extra_selectors_json, success_url_keyword, success_selector,
			       browse_urls_json, interval_days, consecutive_failures, next_run_at,
			       last_run_at, last_status, enabled, browse_min_seconds, browse_max_seconds,
			       schedule_mode, interval_jitter_hours, cron_expr
			FROM keepalive_sites ORDER BY id ASC
		`)
		if err == nil {
			for kaRows.Next() {
				var s portableKeepaliveSite
				var pwdEnc, totpEnc, capEnc, proxyEnc string
				var nextRun, lastRun sql.NullTime
				var kEn int
				if kErr := kaRows.Scan(&s.OldID, &s.Name, &s.Template, &s.LoginURL, &s.Username,
					&pwdEnc, &totpEnc, &s.TOTPSubmitSelector, &s.CaptchaType, &s.CaptchaProvider,
					&capEnc, &proxyEnc, &s.ExtraSelectorsJSON, &s.SuccessURLKeyword, &s.SuccessSelector,
					&s.BrowseURLsJSON, &s.IntervalDays, &s.ConsecutiveFailures, &nextRun, &lastRun,
					&s.LastStatus, &kEn, &s.BrowseMinSeconds, &s.BrowseMaxSeconds, &s.ScheduleMode,
					&s.IntervalJitterHours, &s.CronExpr); kErr == nil {
					s.PasswordPlain = decryptOptional(store, pwdEnc)
					s.TOTPSecretPlain = decryptOptional(store, totpEnc)
					s.CaptchaAPIKeyPlain = decryptOptional(store, capEnc)
					s.ProxyURLPlain = decryptOptional(store, proxyEnc)
					s.NextRunAt = nullableTimePtr(nextRun)
					s.LastRunAt = nullableTimePtr(lastRun)
					s.Enabled = kEn == 1
					bundle.KeepaliveSites = append(bundle.KeepaliveSites, s)
				}
			}
			_ = kaRows.Close()
		}

		klRows, err := sqlDB.Query(`
			SELECT site_id, trigger_type, status, step_reached, error_message, screenshot_path, duration_ms, created_at
			FROM keepalive_logs ORDER BY id ASC
		`)
		if err == nil {
			for klRows.Next() {
				var l portableKeepaliveLog
				if lErr := klRows.Scan(&l.OldSiteID, &l.TriggerType, &l.Status, &l.StepReached, &l.ErrorMessage, &l.ScreenshotPath, &l.DurationMs, &l.CreatedAt); lErr == nil {
					bundle.KeepaliveLogs = append(bundle.KeepaliveLogs, l)
				}
			}
			_ = klRows.Close()
		}
	}

	return bundle, nil
}

// SnapshotSQLite produces a consistent standalone copy of the active WAL SQLite database using VACUUM INTO.
func SnapshotSQLite(store *db.Store, destPath string) error {
	if store == nil || store.DB() == nil {
		return errors.New("database store is nil")
	}
	_ = os.Remove(destPath)
	escaped := strings.ReplaceAll(destPath, "'", "''")
	_, err := store.DB().Exec(fmt.Sprintf("VACUUM INTO '%s'", escaped))
	return err
}

// EncryptArchive encrypts plaintext tar.gz bytes using Argon2id key derivation + AES-256-GCM.
// Binary format: VPSHUB1\x00 (8B) || salt (32B) || nonce (12B) || ciphertext.
func EncryptArchive(passphrase string, plain []byte) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("passphrase cannot be empty")
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key := crypto.DeriveBackupKey(passphrase, salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonce, plain, []byte(ArchiveMagic))

	out := make([]byte, 0, len(ArchiveMagic)+saltSize+nonceSize+len(sealed))
	out = append(out, []byte(ArchiveMagic)...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, sealed...)
	return out, nil
}

// DecryptArchive verifies magic header and decrypts a VPSHUB1 encrypted backup archive.
func DecryptArchive(passphrase string, enc []byte) ([]byte, error) {
	minLen := len(ArchiveMagic) + saltSize + nonceSize + 16
	if len(enc) < minLen || string(enc[:len(ArchiveMagic)]) != ArchiveMagic {
		return nil, errors.New("无效的 VPS Hub 加密归档格式（Magic 不匹配）")
	}
	off := len(ArchiveMagic)
	salt := enc[off : off+saltSize]
	off += saltSize
	nonce := enc[off : off+nonceSize]
	off += nonceSize
	ciphertext := enc[off:]

	key := crypto.DeriveBackupKey(passphrase, salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(ArchiveMagic))
	if err != nil {
		return nil, errors.New("备份解密失败：备份加密口令错误或归档数据已损坏")
	}
	return plain, nil
}

// RunPGDump runs pg_dump --format=custom passing PGPASSWORD strictly via environment variables.
func RunPGDump(ctx context.Context, runner sys.Runner, pgDumpBin, dsn, outPath string) error {
	args, env, err := parsePGConnArgs(dsn)
	if err != nil {
		return err
	}
	args = append(args, "--format=custom", "--no-owner", "--no-acl", "-f", outPath)
	if er, ok := runner.(sys.EnvRunner); ok {
		_, err = er.RunWithEnv(ctx, env, pgDumpBin, args...)
		return err
	}
	_, err = runner.Run(ctx, pgDumpBin, args...)
	return err
}

func parsePGConnArgs(dsn string) (args []string, env []string, err error) {
	u, err := url.Parse(strings.TrimSpace(dsn))
	if err != nil {
		return nil, nil, fmt.Errorf("解析 PostgreSQL DSN 失败: %w", err)
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if host == "" || dbName == "" {
		return nil, nil, errors.New("PostgreSQL DSN 缺少主机或数据库名")
	}
	args = []string{"-h", host, "-p", port, "-d", dbName}
	if u.User != nil {
		if user := u.User.Username(); user != "" {
			args = append(args, "-U", user)
		}
		if pwd, ok := u.User.Password(); ok && pwd != "" {
			env = append(env, "PGPASSWORD="+pwd)
		}
	}
	if sslMode := u.Query().Get("sslmode"); sslMode != "" {
		env = append(env, "PGSSLMODE="+sslMode)
	}
	return args, env, nil
}

func findPGTool(toolName, pgVer string) string {
	major := strings.SplitN(strings.TrimSpace(pgVer), ".", 2)[0]
	if major != "" {
		cand := fmt.Sprintf("/usr/lib/postgresql/%s/bin/%s", major, toolName)
		if fileExists(cand) {
			return cand
		}
	}
	if p, err := exec.LookPath(toolName); err == nil {
		return p
	}
	return ""
}

// SanitizeSecrets redacts any sensitive secret values before persisting logs or sending emails.
func SanitizeSecrets(text string, secrets ...string) string {
	out := text
	for _, s := range secrets {
		if len(s) >= 4 {
			out = strings.ReplaceAll(out, s, "***REDACTED***")
		}
	}
	return out
}

func fileExists(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}
