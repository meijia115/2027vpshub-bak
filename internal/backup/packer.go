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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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

// ManifestItem records metadata for one archived file inside a backup.
type ManifestItem struct {
	Name        string `json:"name"`
	ArchivePath string `json:"archive_path"`
	SizeBytes   int64  `json:"size_bytes"`
	SHA256      string `json:"sha256"`
}

// Manifest describes the full contents and source environment of an encrypted backup.
type Manifest struct {
	FormatVersion string         `json:"format_version"`
	AppVersion    string         `json:"app_version"`
	Tag           string         `json:"tag"`
	Hostname      string         `json:"hostname"`
	Arch          string         `json:"arch"`
	CreatedAt     time.Time      `json:"created_at"`
	HasTeldrive   bool           `json:"has_teldrive"`
	HasPGDump     bool           `json:"has_pg_dump"`
	PGVersion     string         `json:"pg_version,omitempty"`
	Notes         []string       `json:"notes,omitempty"`
	Items         []ManifestItem `json:"items"`
}

// DynamicScope reports what components are currently present on the host for backup.
type DynamicScope struct {
	CoreItems      []string `json:"core_items"`
	HasTeldrive    bool     `json:"has_teldrive"`
	HasRclone      bool     `json:"has_rclone"`
	HasExternalPG  bool     `json:"has_external_pg"`
	PGVersion      string   `json:"pg_version"`
	PGDumpBinary   string   `json:"pg_dump_binary"`
	CertDomains    int      `json:"cert_domains"`
	KeepaliveShots int      `json:"keepalive_shots"`
}

// PackResult holds the encrypted archive bytes and metadata produced by BuildEncryptedBackup.
type PackResult struct {
	EncryptedBytes []byte
	ArchiveSHA256  string
	SizeBytes      int64
	Manifest       Manifest
	FailedStage    string
}

// DetectDynamicScope inspects what core and optional components are active on this VPS.
func DetectDynamicScope(store *db.Store, paths config.Paths) DynamicScope {
	scope := DynamicScope{
		CoreItems: []string{"vps-hub.db (VACUUM INTO)", "master.key"},
	}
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
		{"OpenList config.json", filepath.Join(paths.OpenListDataDir, "config.json")},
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

	var pgEnc, pgVer string
	var stage int
	if store != nil {
		_ = store.DB().QueryRow(`SELECT pg_dsn_enc, pg_version, stage FROM teldrive_configs WHERE id = 1`).Scan(&pgEnc, &pgVer, &stage)
	}
	scope.HasTeldrive = stage >= 1 || fileExists(paths.TeldriveConfigPath)
	scope.HasRclone = fileExists(paths.RcloneConfigPath)
	scope.HasExternalPG = pgEnc != ""
	scope.PGVersion = pgVer
	if scope.HasExternalPG {
		scope.PGDumpBinary = findPGTool("pg_dump", pgVer)
	}
	return scope
}

// BuildEncryptedBackup creates a transactional SQLite snapshot, optional PG dump, manifest.json,
// packages everything into a deterministic .tar.gz, and encrypts it with Argon2id + AES-256-GCM.
func BuildEncryptedBackup(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, tag, appVersion, passphrase string, logFn func(string)) (*PackResult, error) {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	if logFn == nil {
		logFn = func(string) {}
	}
	if strings.TrimSpace(passphrase) == "" {
		return &PackResult{FailedStage: "encrypt"}, errors.New("备份加密口令不能为空")
	}

	tmpDir, err := os.MkdirTemp("", "vpshub-backup-*")
	if err != nil {
		return &PackResult{FailedStage: "sqlite_vacuum"}, err
	}
	defer os.RemoveAll(tmpDir)

	hostname, _ := os.Hostname()
	manifest := Manifest{
		FormatVersion: "1.0",
		AppVersion:    appVersion,
		Tag:           tag,
		Hostname:      hostname,
		Arch:          runtime.GOARCH,
		CreatedAt:     time.Now().UTC(),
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
	addFileIfExists := func(label, srcPath, arcPath string, mode int64) {
		data, rErr := os.ReadFile(srcPath)
		if rErr != nil {
			return
		}
		addBytes(label, arcPath, data, mode)
	}

	// 1. Transactional SQLite snapshot via VACUUM INTO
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

	// 2. Master key & core TLS certs (inside passphrase-encrypted archive)
	addFileIfExists("Master Key", paths.MasterKeyPath, "core/master.key", 0600)
	addFileIfExists("面板自签证书", paths.PanelCertPath, "core/panel.crt", 0644)
	addFileIfExists("面板私钥", paths.PanelKeyPath, "core/panel.key", 0600)

	// 3. Service configuration files
	addFileIfExists("Caddyfile", paths.CaddyfilePath, "configs/caddy/Caddyfile", 0644)
	addFileIfExists("Xray config.json", paths.XrayConfigPath, "configs/xray/config.json", 0600)
	addFileIfExists("Hysteria config.yaml", paths.HysteriaConfigPath, "configs/hysteria/config.yaml", 0640)
	addFileIfExists("dae config.dae", paths.DaeConfigPath, "configs/dae/config.dae", 0600)
	addFileIfExists("dae geoip.dat", paths.DaeGeoIPPath, "configs/dae/geoip.dat", 0644)
	addFileIfExists("Aria2 config", paths.Aria2ConfigPath, "configs/aria2/aria2.conf", 0600)
	addFileIfExists("OpenList config.json", filepath.Join(paths.OpenListDataDir, "config.json"), "configs/openlist/config.json", 0600)

	// 4. SSL/TLS certificates under /etc/vps-hub/certs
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

	// 5. Keepalive screenshots (recent assets)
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

	// 6. Dynamic scope awareness: Teldrive 2.0 + Rclone + External PostgreSQL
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
			pgDumpBin := findPGTool("pg_dump", pgVer)
			if pgDumpBin == "" {
				return &PackResult{FailedStage: "pg_dump"}, errors.New("已配置外部 PostgreSQL 但系统未找到对应版本 pg_dump，请安装 postgresql-client")
			}
			logFn(fmt.Sprintf("正在使用 %s 导出外部 PostgreSQL 快照 (PG %s)...", pgDumpBin, pgVer))
			pgDumpPath := filepath.Join(tmpDir, "teldrive.pg.dump")
			if err := RunPGDump(ctx, runner, pgDumpBin, pgDSN, pgDumpPath); err != nil {
				return &PackResult{FailedStage: "pg_dump"}, errors.New(SanitizeSecrets(err.Error(), sensitiveSecrets...))
			}
			addFileIfExists("PostgreSQL Dump (custom)", pgDumpPath, "db/teldrive.pg.dump", 0600)
			manifest.HasPGDump = true
		}
	} else {
		manifest.Notes = append(manifest.Notes, "外部 PostgreSQL DSN 未配置，已跳过 pg_dump")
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

	encBytes, err := EncryptArchive(passphrase, tarGzBuf.Bytes())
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
