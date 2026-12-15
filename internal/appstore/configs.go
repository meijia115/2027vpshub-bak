package appstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/sys"
)

// TeldriveStage1Request captures Stage 1 settings aligned with Teldrive 2.0 config.sample.toml.
type TeldriveStage1Request struct {
	PGDSN            string            `json:"pg_dsn"`
	PGVersion        string            `json:"pg_version"`
	SigningKey       string            `json:"signing_key"`
	DataKey          string            `json:"data_key"`
	AllowedUsers     []string          `json:"allowed_users"`
	ActiveKeyVersion string            `json:"active_key_version"`
	EncryptionKeys   map[string]string `json:"encryption_keys"`
	TGAppID          int64             `json:"tg_app_id"`
	TGAppHash        string            `json:"tg_app_hash"`
	UploadThreads    int               `json:"upload_threads"`
	CreateCaddySite  bool              `json:"create_caddy_site"`
	Domain           string            `json:"domain"`
}

// TeldriveStage2Request captures Stage 2 API Token & Rclone WebDAV settings.
type TeldriveStage2Request struct {
	APIToken   string `json:"api_token"`
	RclonePort int    `json:"rclone_port"`
}

// TeldriveWizardView returns non-sensitive state & secret presence flags for the UI wizard.
type TeldriveWizardView struct {
	Stage            int      `json:"stage"`
	PGVersion        string   `json:"pg_version"`
	HasPGDSN         bool     `json:"has_pg_dsn"`
	HasSigningKey    bool     `json:"has_signing_key"`
	HasDataKey       bool     `json:"has_data_key"`
	AllowedUsers     []string `json:"allowed_users"`
	ActiveKeyVersion string   `json:"active_key_version"`
	KeyVersions      []string `json:"key_versions"`
	TGAppID          int64    `json:"tg_app_id"`
	HasTGAppHash     bool     `json:"has_tg_app_hash"`
	UploadThreads    int      `json:"upload_threads"`
	HasAPIToken      bool     `json:"has_api_token"`
	RclonePort       int      `json:"rclone_port"`
	RcloneBindAddr   string   `json:"rclone_bind_addr"`
}

// Aria2ConfigView describes Aria2 configuration returned to UI.
type Aria2ConfigView struct {
	HasSecret   bool   `json:"has_secret"`
	DownloadDir string `json:"download_dir"`
	RPCPort     int    `json:"rpc_port"`
}

// OpenListConfigView describes OpenList configuration returned to UI.
type OpenListConfigView struct {
	Port           int    `json:"port"`
	DataDir        string `json:"data_dir"`
	ConfigPresent  bool   `json:"config_present"`
	AdminActionOut string `json:"admin_action_out,omitempty"`
}

var pgVersionRe = regexp.MustCompile(`^(\d+(?:\.\d+)?)`)

// TestPostgresDSN connects to an external PostgreSQL database and returns the detected version (e.g. "16.4").
func TestPostgresDSN(ctx context.Context, dsn string) (shortVer string, fullVer string, err error) {
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		return "", "", errors.New("PostgreSQL DSN 不能为空")
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return "", "", fmt.Errorf("初始化 pgx 连接失败: %w", err)
	}
	defer sqlDB.Close()

	if err := sqlDB.PingContext(cctx); err != nil {
		return "", "", fmt.Errorf("PostgreSQL 连通性测试失败: %w", err)
	}
	if err := sqlDB.QueryRowContext(cctx, "SHOW server_version").Scan(&fullVer); err != nil {
		return "", "", fmt.Errorf("查询 server_version 失败: %w", err)
	}
	m := pgVersionRe.FindStringSubmatch(strings.TrimSpace(fullVer))
	if len(m) >= 2 {
		shortVer = m[1]
	} else {
		shortVer = strings.TrimSpace(fullVer)
	}
	return shortVer, fullVer, nil
}

func normalizeTeldriveKeyVersion(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V") {
		s = strings.TrimSpace(s[1:])
	}
	if s == "" {
		return "1"
	}
	if n, err := strconv.ParseInt(s, 10, 32); err == nil && n >= 0 {
		return strconv.FormatInt(n, 10)
	}
	return "1"
}

// BuildTeldriveTOML renders Teldrive 2.0.17 configuration adhering to its TOML schema.
func BuildTeldriveTOML(req TeldriveStage1Request) string {
	activeVer := normalizeTeldriveKeyVersion(req.ActiveKeyVersion)
	if req.UploadThreads <= 0 {
		req.UploadThreads = 8
	}

	var usersQuoted []string
	for _, u := range req.AllowedUsers {
		u = strings.TrimSpace(u)
		if u != "" {
			usersQuoted = append(usersQuoted, strconv.Quote(u))
		}
	}

	type encKeyEntry struct {
		verNum int64
		verStr string
		val    string
	}
	encMap := make(map[string]string)
	for ver, val := range req.EncryptionKeys {
		val = strings.TrimSpace(val)
		if strings.TrimSpace(ver) == "" || val == "" {
			continue
		}
		norm := normalizeTeldriveKeyVersion(ver)
		encMap[norm] = val
	}
	var encEntries []encKeyEntry
	for k, v := range encMap {
		n, _ := strconv.ParseInt(k, 10, 32)
		encEntries = append(encEntries, encKeyEntry{verNum: n, verStr: k, val: v})
	}
	sort.Slice(encEntries, func(i, j int) bool {
		return encEntries[i].verNum < encEntries[j].verNum
	})

	var b strings.Builder
	b.WriteString("# Generated by VPS Hub (Teldrive 2.0)\n\n")
	b.WriteString("[http]\n")
	b.WriteString("address = \"127.0.0.1:8080\"\n\n")

	b.WriteString("[database]\n")
	b.WriteString(fmt.Sprintf("url = %s\n\n", strconv.Quote(req.PGDSN)))

	b.WriteString("[security]\n")
	b.WriteString(fmt.Sprintf("signing-key = %s\n", strconv.Quote(req.SigningKey)))
	b.WriteString(fmt.Sprintf("data-key = %s\n", strconv.Quote(req.DataKey)))
	b.WriteString(fmt.Sprintf("allowed-users = [%s]\n\n", strings.Join(usersQuoted, ", ")))

	b.WriteString("[encryption]\n")
	b.WriteString(fmt.Sprintf("active-key-version = %s\n\n", activeVer))
	b.WriteString("[encryption.keys]\n")
	for _, entry := range encEntries {
		b.WriteString(fmt.Sprintf("%s = %s\n", entry.verStr, strconv.Quote(entry.val)))
	}
	b.WriteString("\n[telegram]\n")
	b.WriteString(fmt.Sprintf("app-id = %d\n", req.TGAppID))
	b.WriteString(fmt.Sprintf("app-hash = %s\n", strconv.Quote(req.TGAppHash)))
	b.WriteString(fmt.Sprintf("upload-threads = %d\n", req.UploadThreads))
	return b.String()
}

// GetTeldriveWizardView reads the persisted Teldrive wizard state without exposing encrypted secrets.
func GetTeldriveWizardView(store *db.Store) (TeldriveWizardView, error) {
	view := TeldriveWizardView{
		ActiveKeyVersion: "1",
		UploadThreads:    8,
		RclonePort:       18080,
		RcloneBindAddr:   "127.0.0.1:18080",
	}
	var pgDSNEnc, pgVer, signEnc, dataEnc, allowedRaw, activeVer, keysEnc, appHashEnc, apiTokEnc string
	var appID int64
	var threads, rclonePort, stage int
	err := store.DB().QueryRow(`
		SELECT pg_dsn_enc, pg_version, signing_key_enc, data_key_enc, allowed_users,
		       active_key_version, encryption_keys_enc, tg_app_id, tg_app_hash_enc,
		       upload_threads, api_token_enc, rclone_port, stage
		FROM teldrive_configs WHERE id = 1
	`).Scan(&pgDSNEnc, &pgVer, &signEnc, &dataEnc, &allowedRaw,
		&activeVer, &keysEnc, &appID, &appHashEnc,
		&threads, &apiTokEnc, &rclonePort, &stage)
	if errors.Is(err, sql.ErrNoRows) {
		return view, nil
	}
	if err != nil {
		return view, err
	}

	view.Stage = stage
	view.PGVersion = pgVer
	view.HasPGDSN = pgDSNEnc != ""
	view.HasSigningKey = signEnc != ""
	view.HasDataKey = dataEnc != ""
	if allowedRaw != "" {
		_ = json.Unmarshal([]byte(allowedRaw), &view.AllowedUsers)
	}
	if activeVer != "" {
		view.ActiveKeyVersion = normalizeTeldriveKeyVersion(activeVer)
	}
	if keysEnc != "" {
		if plain, dErr := store.Decrypt(keysEnc); dErr == nil {
			var km map[string]string
			if json.Unmarshal([]byte(plain), &km) == nil {
				for k := range km {
					view.KeyVersions = append(view.KeyVersions, normalizeTeldriveKeyVersion(k))
				}
			}
		}
	}
	view.TGAppID = appID
	view.HasTGAppHash = appHashEnc != ""
	if threads > 0 {
		view.UploadThreads = threads
	}
	view.HasAPIToken = apiTokEnc != ""
	if rclonePort > 0 {
		view.RclonePort = rclonePort
	}
	view.RcloneBindAddr = fmt.Sprintf("127.0.0.1:%d", view.RclonePort)
	return view, nil
}

// SaveTeldriveStage1 encrypts Stage 1 secrets, generates /etc/teldrive/config.toml, starts Teldrive,
// and optionally registers a Caddy reverse proxy site.
func SaveTeldriveStage1(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, req TeldriveStage1Request) (string, error) {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	// Allow retaining existing encrypted values when left blank during re-edit
	req, err := mergeExistingTeldriveSecrets(store, req)
	if err != nil {
		return "", err
	}
	req.ActiveKeyVersion = normalizeTeldriveKeyVersion(req.ActiveKeyVersion)
	normKeys := make(map[string]string, len(req.EncryptionKeys))
	for k, v := range req.EncryptionKeys {
		v = strings.TrimSpace(v)
		if strings.TrimSpace(k) == "" || v == "" {
			continue
		}
		normKeys[normalizeTeldriveKeyVersion(k)] = v
	}
	req.EncryptionKeys = normKeys

	if req.PGDSN == "" {
		return "", errors.New("PostgreSQL DSN 不能为空")
	}
	if req.SigningKey == "" || req.DataKey == "" {
		return "", errors.New("signing-key 与 data-key 不能为空")
	}
	if len(req.EncryptionKeys) == 0 {
		return "", errors.New("至少需要一组 encryption keys")
	}
	if req.TGAppID <= 0 || req.TGAppHash == "" {
		return "", errors.New("Telegram app-id 与 app-hash 不能为空")
	}

	if req.PGVersion == "" {
		if ver, _, pErr := TestPostgresDSN(ctx, req.PGDSN); pErr == nil {
			req.PGVersion = ver
		}
	}

	pgDSNEnc, err := store.Encrypt(req.PGDSN)
	if err != nil {
		return "", err
	}
	signEnc, err := store.Encrypt(req.SigningKey)
	if err != nil {
		return "", err
	}
	dataEnc, err := store.Encrypt(req.DataKey)
	if err != nil {
		return "", err
	}
	keysBytes, _ := json.Marshal(req.EncryptionKeys)
	keysEnc, err := store.Encrypt(string(keysBytes))
	if err != nil {
		return "", err
	}
	appHashEnc, err := store.Encrypt(req.TGAppHash)
	if err != nil {
		return "", err
	}
	allowedBytes, _ := json.Marshal(req.AllowedUsers)

	if req.UploadThreads <= 0 {
		req.UploadThreads = 8
	}

	_, err = store.DB().Exec(`
		INSERT INTO teldrive_configs (
			id, pg_dsn_enc, pg_version, signing_key_enc, data_key_enc, allowed_users,
			active_key_version, encryption_keys_enc, tg_app_id, tg_app_hash_enc,
			upload_threads, stage, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, CURRENT_TIMESTAMP)
		ON CONFLICT(id) DO UPDATE SET
			pg_dsn_enc = excluded.pg_dsn_enc,
			pg_version = excluded.pg_version,
			signing_key_enc = excluded.signing_key_enc,
			data_key_enc = excluded.data_key_enc,
			allowed_users = excluded.allowed_users,
			active_key_version = excluded.active_key_version,
			encryption_keys_enc = excluded.encryption_keys_enc,
			tg_app_id = excluded.tg_app_id,
			tg_app_hash_enc = excluded.tg_app_hash_enc,
			upload_threads = excluded.upload_threads,
			stage = MAX(teldrive_configs.stage, 1),
			updated_at = CURRENT_TIMESTAMP
	`, pgDSNEnc, req.PGVersion, signEnc, dataEnc, string(allowedBytes),
		req.ActiveKeyVersion, keysEnc, req.TGAppID, appHashEnc, req.UploadThreads)
	if err != nil {
		return "", fmt.Errorf("保存 Teldrive 配置失败: %w", err)
	}

	tomlContent := BuildTeldriveTOML(req)
	if err := os.MkdirAll(filepath.Dir(paths.TeldriveConfigPath), 0750); err != nil {
		return "", err
	}
	if err := os.WriteFile(paths.TeldriveConfigPath, []byte(tomlContent), 0600); err != nil {
		return "", fmt.Errorf("写入 %s 失败: %w", paths.TeldriveConfigPath, err)
	}

	sd := sys.NewSystemdManager(runner)
	unitPath := filepath.Join(paths.SystemdDir, "teldrive.service")
	if _, statErr := os.Stat(unitPath); statErr == nil {
		_ = sd.Enable(ctx, "teldrive")
		_ = sd.Restart(ctx, "teldrive")
	}

	if req.CreateCaddySite && strings.TrimSpace(req.Domain) != "" {
		domain := strings.TrimSpace(req.Domain)
		if err := upsertTeldriveProxySite(ctx, paths, store, runner, domain); err != nil {
			return req.PGVersion, fmt.Errorf("Teldrive 已配置但创建 Caddy 反代失败: %w", err)
		}
	}
	return req.PGVersion, nil
}

// SaveTeldriveStage2 persists the Teldrive API token, generates rclone.conf, and starts rclone serve webdav on 127.0.0.1.
func SaveTeldriveStage2(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, req TeldriveStage2Request) error {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	port := req.RclonePort
	if port <= 0 || port > 65535 {
		port = 18080
	}
	token := strings.TrimSpace(req.APIToken)
	if token == "" {
		var oldEnc string
		_ = store.DB().QueryRow(`SELECT api_token_enc FROM teldrive_configs WHERE id = 1`).Scan(&oldEnc)
		if oldEnc != "" {
			token, _ = store.Decrypt(oldEnc)
		}
	}
	if token == "" {
		return errors.New("请回填 Teldrive Web 登录后的 API Token")
	}

	tokEnc, err := store.Encrypt(token)
	if err != nil {
		return err
	}
	res, err := store.DB().Exec(`
		UPDATE teldrive_configs
		SET api_token_enc = ?, rclone_port = ?, stage = 2, updated_at = CURRENT_TIMESTAMP
		WHERE id = 1
	`, tokEnc, port)
	if err != nil {
		return err
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return errors.New("请先完成阶段 1 基础配置并保存")
	}

	rcloneConf := fmt.Sprintf("[teldrive]\ntype = teldrive\nurl = http://127.0.0.1:8080\naccess_token = %s\n", token)
	if err := os.MkdirAll(filepath.Dir(paths.RcloneConfigPath), 0750); err != nil {
		return err
	}
	if err := os.WriteFile(paths.RcloneConfigPath, []byte(rcloneConf), 0600); err != nil {
		return fmt.Errorf("写入 %s 失败: %w", paths.RcloneConfigPath, err)
	}

	sd := sys.NewSystemdManager(runner)
	unit := fmt.Sprintf(`[Unit]
Description=Rclone Serve WebDAV for Teldrive (Managed by VPS Hub)
After=network-online.target teldrive.service

[Service]
Type=simple
User=root
OOMScoreAdjust=-500
ExecStart=/usr/local/bin/rclone serve webdav teldrive: --config %s --addr 127.0.0.1:%d
Restart=on-failure
RestartSec=3s

[Install]
WantedBy=multi-user.target
`, paths.RcloneConfigPath, port)

	if err := sd.WriteUnitFile(ctx, filepath.Join(paths.SystemdDir, "rclone-webdav.service"), unit); err != nil {
		return err
	}
	_ = sd.Enable(ctx, "rclone-webdav")
	return sd.Restart(ctx, "rclone-webdav")
}

func mergeExistingTeldriveSecrets(store *db.Store, req TeldriveStage1Request) (TeldriveStage1Request, error) {
	var pgEnc, signEnc, dataEnc, keysEnc, hashEnc, pgVer string
	err := store.DB().QueryRow(`
		SELECT pg_dsn_enc, pg_version, signing_key_enc, data_key_enc, encryption_keys_enc, tg_app_hash_enc
		FROM teldrive_configs WHERE id = 1
	`).Scan(&pgEnc, &pgVer, &signEnc, &dataEnc, &keysEnc, &hashEnc)
	if errors.Is(err, sql.ErrNoRows) {
		return req, nil
	}
	if err != nil {
		return req, err
	}
	if req.PGDSN == "" && pgEnc != "" {
		req.PGDSN, _ = store.Decrypt(pgEnc)
	}
	if req.PGVersion == "" {
		req.PGVersion = pgVer
	}
	if req.SigningKey == "" && signEnc != "" {
		req.SigningKey, _ = store.Decrypt(signEnc)
	}
	if req.DataKey == "" && dataEnc != "" {
		req.DataKey, _ = store.Decrypt(dataEnc)
	}
	if len(req.EncryptionKeys) == 0 && keysEnc != "" {
		if plain, dErr := store.Decrypt(keysEnc); dErr == nil {
			_ = json.Unmarshal([]byte(plain), &req.EncryptionKeys)
		}
	}
	if req.TGAppHash == "" && hashEnc != "" {
		req.TGAppHash, _ = store.Decrypt(hashEnc)
	}
	return req, nil
}

func upsertTeldriveProxySite(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, domain string) error {
	_, err := store.DB().Exec(`
		INSERT INTO sites (domain, site_type, upstream_url, enabled)
		VALUES (?, 'proxy', 'http://127.0.0.1:8080', 1)
		ON CONFLICT(domain) DO UPDATE SET
			site_type = 'proxy',
			upstream_url = 'http://127.0.0.1:8080',
			enabled = 1,
			updated_at = CURRENT_TIMESTAMP
	`, domain)
	if err != nil {
		return err
	}
	snippet := fmt.Sprintf(`%s:8443 {
	tls %s %s
	@blocked path *.sqlite* */.env* */.git*
	respond @blocked 403
	reverse_proxy http://127.0.0.1:8080
}
`, domain, paths.PanelCertPath, paths.PanelKeyPath)

	target := filepath.Join(paths.CaddySitesDir, domain+".caddy")
	if sys.CommandExists("caddy") {
		if err := os.MkdirAll(paths.CaddySitesDir, 0755); err != nil {
			return err
		}
		if err := os.WriteFile(target, []byte(snippet), 0644); err != nil {
			return err
		}
		_, _ = runner.Run(ctx, "systemctl", "reload", "caddy")
	}
	return nil
}

// EnsureAria2Initialized initializes default Aria2 settings & config file if missing.
func EnsureAria2Initialized(paths config.Paths, store *db.Store) (Aria2ConfigView, error) {
	secret, found, err := store.GetSetting(config.SettingAria2RPCSecret)
	if err != nil {
		return Aria2ConfigView{}, err
	}
	if !found || secret == "" {
		secret, err = crypto.RandomHex(16)
		if err != nil {
			return Aria2ConfigView{}, err
		}
		if err := store.SetSetting(config.SettingAria2RPCSecret, secret, true); err != nil {
			return Aria2ConfigView{}, err
		}
	}
	dlDir, err := store.GetSettingOrDefault(config.SettingAria2Dir, "/var/downloads/aria2")
	if err != nil {
		return Aria2ConfigView{}, err
	}
	_ = os.MkdirAll(dlDir, 0755)
	confDir := filepath.Dir(paths.Aria2ConfigPath)
	if err := os.MkdirAll(confDir, 0755); err != nil {
		return Aria2ConfigView{}, err
	}
	sessionPath := filepath.Join(confDir, "aria2.session")
	if err := ensureAria2SessionFile(sessionPath); err != nil {
		return Aria2ConfigView{}, err
	}

	if _, statErr := os.Stat(paths.Aria2ConfigPath); errors.Is(statErr, os.ErrNotExist) {
		conf := renderAria2Conf(dlDir, secret, 6800, sessionPath)
		if err := os.WriteFile(paths.Aria2ConfigPath, []byte(conf), 0600); err != nil {
			return Aria2ConfigView{}, err
		}
	}
	return Aria2ConfigView{
		HasSecret:   secret != "",
		DownloadDir: dlDir,
		RPCPort:     6800,
	}, nil
}

// SaveAria2Config updates Aria2 RPC secret & download directory and restarts aria2.
func SaveAria2Config(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, rpcSecret, downloadDir string) error {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	dlDir := strings.TrimSpace(downloadDir)
	if dlDir == "" {
		dlDir = "/var/downloads/aria2"
	}
	if err := os.MkdirAll(dlDir, 0755); err != nil {
		return err
	}
	if err := store.SetSetting(config.SettingAria2Dir, dlDir, false); err != nil {
		return err
	}
	secret := strings.TrimSpace(rpcSecret)
	if secret == "" {
		secret, _ = store.GetSettingOrDefault(config.SettingAria2RPCSecret, "")
	}
	if secret == "" {
		var err error
		secret, err = crypto.RandomHex(16)
		if err != nil {
			return err
		}
	}
	if err := store.SetSetting(config.SettingAria2RPCSecret, secret, true); err != nil {
		return err
	}

	confDir := filepath.Dir(paths.Aria2ConfigPath)
	if err := os.MkdirAll(confDir, 0755); err != nil {
		return err
	}
	sessionPath := filepath.Join(confDir, "aria2.session")
	if err := ensureAria2SessionFile(sessionPath); err != nil {
		return err
	}
	if err := os.WriteFile(paths.Aria2ConfigPath, []byte(renderAria2Conf(dlDir, secret, 6800, sessionPath)), 0600); err != nil {
		return err
	}
	sd := sys.NewSystemdManager(runner)
	return sd.Restart(ctx, "aria2")
}

func ensureAria2SessionFile(sessionPath string) error {
	if err := os.MkdirAll(filepath.Dir(sessionPath), 0755); err != nil {
		return err
	}
	f, err := os.OpenFile(sessionPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_ = f.Close()
	return os.Chmod(sessionPath, 0644)
}

func renderAria2Conf(dlDir, rpcSecret string, port int, sessionPath string) string {
	if strings.TrimSpace(sessionPath) == "" {
		sessionPath = "/etc/aria2/aria2.session"
	}
	return fmt.Sprintf(`dir=%s
continue=true
max-concurrent-downloads=5
max-connection-per-server=8
min-split-size=10M
enable-rpc=true
rpc-listen-all=false
rpc-listen-port=%d
rpc-secret=%s
save-session=%s
input-file=%s
`, dlDir, port, rpcSecret, sessionPath, sessionPath)
}

// GetOpenListConfig reads the current OpenList listening port.
func GetOpenListConfig(paths config.Paths, store *db.Store) OpenListConfigView {
	portStr, _ := store.GetSettingOrDefault(config.SettingOpenListPort, "5244")
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		port = 5244
	}
	cfgPath := filepath.Join(paths.OpenListDataDir, "config.json")
	_, statErr := os.Stat(cfgPath)
	if statErr == nil {
		if data, rErr := os.ReadFile(cfgPath); rErr == nil {
			var parsed struct {
				Scheme struct {
					HTTPPort int `json:"http_port"`
				} `json:"scheme"`
			}
			if json.Unmarshal(data, &parsed) == nil && parsed.Scheme.HTTPPort > 0 {
				port = parsed.Scheme.HTTPPort
			}
		}
	}
	return OpenListConfigView{
		Port:          port,
		DataDir:       paths.OpenListDataDir,
		ConfigPresent: statErr == nil,
	}
}

// SaveOpenListConfig updates OpenList HTTP port and optionally resets or randomizes the admin password.
func SaveOpenListConfig(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, port int, newPassword string, randomizePwd bool) (string, error) {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	if port <= 0 || port > 65535 {
		port = 5244
	}
	if err := store.SetSetting(config.SettingOpenListPort, strconv.Itoa(port), false); err != nil {
		return "", err
	}

	cfgPath := filepath.Join(paths.OpenListDataDir, "config.json")
	if data, err := os.ReadFile(cfgPath); err == nil {
		var raw map[string]any
		if json.Unmarshal(data, &raw) == nil {
			scheme, ok := raw["scheme"].(map[string]any)
			if !ok {
				scheme = make(map[string]any)
			}
			scheme["http_port"] = port
			raw["scheme"] = scheme
			if updated, mErr := json.MarshalIndent(raw, "", "  "); mErr == nil {
				_ = os.WriteFile(cfgPath, updated, 0600)
			}
		}
	}

	var outMsg string
	if sys.CommandExists("/usr/local/bin/openlist") {
		if randomizePwd {
			res, err := runner.Run(ctx, "/usr/local/bin/openlist", "admin", "random", "--data", paths.OpenListDataDir)
			if err != nil {
				return "", err
			}
			outMsg = strings.TrimSpace(res.Stdout + "\n" + res.Stderr)
		} else if strings.TrimSpace(newPassword) != "" {
			res, err := runner.Run(ctx, "/usr/local/bin/openlist", "admin", "set", strings.TrimSpace(newPassword), "--data", paths.OpenListDataDir)
			if err != nil {
				return "", err
			}
			outMsg = strings.TrimSpace(res.Stdout + "\n" + res.Stderr)
		}
		sd := sys.NewSystemdManager(runner)
		_ = sd.Restart(ctx, "openlist")
	}
	return outMsg, nil
}
