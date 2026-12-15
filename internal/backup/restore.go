package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/sys"
)

// InspectResult summarizes decrypted manifest metadata and cross-architecture warnings before restore.
type InspectResult struct {
	Manifest            Manifest `json:"manifest"`
	HostArch            string   `json:"host_arch"`
	CrossArch           bool     `json:"cross_arch"`
	CrossArchWarning    string   `json:"cross_arch_warning,omitempty"`
	HasPGDump           bool     `json:"has_pg_dump"`
	PGVersion           string   `json:"pg_version,omitempty"`
	RestoredPanelDomain string   `json:"restored_panel_domain,omitempty"`
	RestoredEntryPath   string   `json:"restored_entry_path,omitempty"`
	RestoredPanelPort   string   `json:"restored_panel_port,omitempty"`
	RestoredMigrated443 bool     `json:"restored_migrated_443,omitempty"`
}

// RestoreOptions controls destructive restore sub-steps.
type RestoreOptions struct {
	RestorePG bool `json:"restore_pg"` // default false: only restore DSN connection config
}

// InspectArchive decrypts encBytes with passphrase and parses manifest.json without modifying host state.
func InspectArchive(encBytes []byte, passphrase string) (*InspectResult, error) {
	tarGzBytes, err := DecryptArchive(passphrase, encBytes)
	if err != nil {
		return nil, err
	}
	files, err := unpackTarGzToMemory(tarGzBytes)
	if err != nil {
		return nil, fmt.Errorf("解包归档失败: %w", err)
	}
	manifestRaw, ok := files["manifest.json"]
	if !ok {
		return nil, errors.New("归档内缺少 manifest.json")
	}
	var m Manifest
	if err := json.Unmarshal(manifestRaw, &m); err != nil {
		return nil, fmt.Errorf("解析 manifest.json 失败: %w", err)
	}

	hostArch := runtime.GOARCH
	crossArch := m.Arch != "" && m.Arch != hostArch
	warn := ""
	if crossArch {
		warn = fmt.Sprintf("检测到跨架构迁移（备份源：%s → 本机：%s）：数据与配置可直接恢复，二进制组件请在还原后于「软件商店」按本机架构重装。",
			m.Arch, hostArch)
	}

	return &InspectResult{
		Manifest:         m,
		HostArch:         hostArch,
		CrossArch:        crossArch,
		CrossArchWarning: warn,
		HasPGDump:        m.HasPGDump,
		PGVersion:        m.PGVersion,
	}, nil
}

// ExecuteRestore safely snapshots local pre-restore configs, restores master.key, SQLite DB,
// service configs, certs, and optionally runs pg_restore when opts.RestorePG is explicitly true.
func ExecuteRestore(ctx context.Context, paths config.Paths, runner sys.Runner, encBytes []byte, passphrase string, opts RestoreOptions, logFn func(string)) (*InspectResult, error) {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	if logFn == nil {
		logFn = func(string) {}
	}

	tarGzBytes, err := DecryptArchive(passphrase, encBytes)
	if err != nil {
		return nil, err
	}
	files, err := unpackTarGzToMemory(tarGzBytes)
	if err != nil {
		return nil, fmt.Errorf("解包归档失败: %w", err)
	}
	manifestRaw, ok := files["manifest.json"]
	if !ok {
		return nil, errors.New("归档内缺少 manifest.json")
	}
	var m Manifest
	if err := json.Unmarshal(manifestRaw, &m); err != nil {
		return nil, err
	}

	// 1. Pre-restore local emergency snapshot
	emergencyDir := filepath.Join(paths.BaseDir, "pre-restore-"+time.Now().UTC().Format("20060102-150405"))
	_ = os.MkdirAll(emergencyDir, 0700)
	for _, p := range []string{paths.MasterKeyPath, paths.DBPath, paths.CaddyfilePath, paths.XrayConfigPath, paths.HysteriaConfigPath, paths.DaeConfigPath} {
		if data, rErr := os.ReadFile(p); rErr == nil {
			_ = os.WriteFile(filepath.Join(emergencyDir, filepath.Base(p)), data, 0600)
		}
	}
	logFn("已创建本机还原前应急备份: " + emergencyDir)

	// 2. Restore core files
	writeTarget := func(arcPath, dstPath string, mode os.FileMode) error {
		data, exists := files[arcPath]
		if !exists {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(dstPath), 0755); err != nil {
			return err
		}
		tmp := dstPath + ".restore-tmp"
		if err := os.WriteFile(tmp, data, mode); err != nil {
			return err
		}
		return os.Rename(tmp, dstPath)
	}

	if err := writeTarget("core/master.key", paths.MasterKeyPath, 0600); err != nil {
		return nil, fmt.Errorf("还原 master.key 失败: %w", err)
	}
	if err := writeTarget("core/vps-hub.db", paths.DBPath, 0600); err != nil {
		return nil, fmt.Errorf("还原 SQLite 数据库失败: %w", err)
	}
	// Remove stale WAL/SHM sidecar files after replacing main DB file
	_ = os.Remove(paths.DBPath + "-wal")
	_ = os.Remove(paths.DBPath + "-shm")

	meta, err := inspectRestoredStore(paths)
	if err != nil {
		return nil, err
	}

	_ = writeTarget("core/panel.crt", paths.PanelCertPath, 0644)
	_ = writeTarget("core/panel.key", paths.PanelKeyPath, 0600)
	_ = writeTarget("configs/caddy/Caddyfile", paths.CaddyfilePath, 0644)
	_ = writeTarget("configs/xray/config.json", paths.XrayConfigPath, 0600)
	_ = writeTarget("configs/hysteria/config.yaml", paths.HysteriaConfigPath, 0640)
	_ = writeTarget("configs/dae/config.dae", paths.DaeConfigPath, 0600)
	_ = writeTarget("configs/dae/geoip.dat", paths.DaeGeoIPPath, 0644)
	_ = writeTarget("configs/aria2/aria2.conf", paths.Aria2ConfigPath, 0600)
	_ = writeTarget("configs/openlist/config.json", filepath.Join(paths.OpenListDataDir, "config.json"), 0600)
	_ = writeTarget("configs/teldrive/config.toml", paths.TeldriveConfigPath, 0600)
	_ = writeTarget("configs/teldrive/rclone.conf", paths.RcloneConfigPath, 0600)

	// Restore TLS certificates and keepalive screenshots
	for arcPath, data := range files {
		if strings.HasPrefix(arcPath, "certs/") {
			rel := strings.TrimPrefix(arcPath, "certs/")
			mode := os.FileMode(0644)
			if strings.HasSuffix(rel, "privkey.pem") {
				mode = 0640
			}
			_ = writeTarget(arcPath, filepath.Join(paths.CertsDir, filepath.FromSlash(rel)), mode)
		} else if strings.HasPrefix(arcPath, "keepalive/") {
			rel := strings.TrimPrefix(arcPath, "keepalive/")
			if paths.KeepaliveShotsDir != "" {
				_ = writeTarget(arcPath, filepath.Join(paths.KeepaliveShotsDir, filepath.FromSlash(rel)), 0640)
			}
		}
		_ = data
	}
	logFn("核心数据库、主密钥、配置与证书已恢复完成")

	// 3. Optional PostgreSQL restore (only when explicitly requested)
	if opts.RestorePG {
		if dumpBytes, hasDump := files["db/teldrive.pg.dump"]; hasDump {
			if err := restoreExternalPostgres(ctx, paths, runner, dumpBytes, m.PGVersion, logFn); err != nil {
				return nil, err
			}
		}
	}

	// 4. Reload systemd services (caddy + DB-enabled node engines + active optional services)
	sd := sys.NewSystemdManager(runner)
	enabledServices := map[string]bool{
		"caddy":           true,
		"xray":            meta.xrayEnabled,
		"hysteria-server": meta.hy2Enabled,
		"dae":             meta.daeEnabled,
	}
	for _, svc := range []string{"caddy", "xray", "hysteria-server", "dae"} {
		if !enabledServices[svc] {
			continue
		}
		if st := sd.Status(ctx, svc); st.Installed {
			if svc == "dae" {
				_ = sd.EnableNow(ctx, svc)
			}
			_ = sd.Restart(ctx, svc)
		}
	}
	for _, svc := range []string{"teldrive", "rclone-webdav", "aria2", "openlist"} {
		if st := sd.Status(ctx, svc); st.Installed && st.ActiveState == "active" {
			_ = sd.Restart(ctx, svc)
		}
	}

	hostArch := runtime.GOARCH
	crossArch := m.Arch != "" && m.Arch != hostArch
	warn := ""
	if crossArch {
		warn = fmt.Sprintf("跨架构提示（%s -> %s）：配置已还原，请至软件商店按本机架构重装二进制组件。", m.Arch, hostArch)
	}
	return &InspectResult{
		Manifest:            m,
		HostArch:            hostArch,
		CrossArch:           crossArch,
		CrossArchWarning:    warn,
		HasPGDump:           m.HasPGDump,
		PGVersion:           m.PGVersion,
		RestoredPanelDomain: meta.panelDomain,
		RestoredEntryPath:   meta.entryPath,
		RestoredPanelPort:   meta.panelPort,
		RestoredMigrated443: meta.migrated443,
	}, nil
}

type restoredStoreMeta struct {
	panelDomain string
	entryPath   string
	panelPort   string
	migrated443 bool
	xrayEnabled bool
	hy2Enabled  bool
	daeEnabled  bool
}

func inspectRestoredStore(paths config.Paths) (restoredStoreMeta, error) {
	var meta restoredStoreMeta
	if _, statErr := os.Stat(paths.MasterKeyPath); statErr != nil {
		return meta, fmt.Errorf("缺少还原后的 master.key: %w", statErr)
	}
	masterKey, err := crypto.LoadOrCreateMasterKey(paths.MasterKeyPath)
	if err != nil {
		return meta, fmt.Errorf("读取还原后的 master.key 失败: %w", err)
	}
	restoredStore, err := db.Open(paths.DBPath, masterKey)
	if err != nil {
		return meta, fmt.Errorf("使用还原后的 master.key 打开新数据库失败: %w", err)
	}
	defer restoredStore.Close()

	var encSample string
	qErr := restoredStore.DB().QueryRow(`SELECT value FROM settings WHERE is_encrypted = 1 AND value != '' LIMIT 1`).Scan(&encSample)
	if qErr == nil && encSample != "" {
		if _, decErr := restoredStore.Decrypt(encSample); decErr != nil {
			return meta, fmt.Errorf("还原后的 master.key 无法解密数据库密文: %w", decErr)
		}
	} else if qErr != nil && !errors.Is(qErr, sql.ErrNoRows) {
		return meta, fmt.Errorf("校验还原数据库加密字段失败: %w", qErr)
	}

	if meta.panelDomain, err = restoredStore.GetSettingOrDefault(config.SettingPanelDomain, ""); err != nil {
		return meta, fmt.Errorf("读取还原后 panel_domain 失败: %w", err)
	}
	if meta.entryPath, err = restoredStore.GetSettingOrDefault(config.SettingPanelEntryPath, ""); err != nil {
		return meta, fmt.Errorf("读取还原后 panel_entry_path 失败: %w", err)
	}
	if meta.panelPort, err = restoredStore.GetSettingOrDefault(config.SettingPanelPort, ""); err != nil {
		return meta, fmt.Errorf("读取还原后 panel_port 失败: %w", err)
	}
	migratedStr, err := restoredStore.GetSettingOrDefault(config.SettingPanelMigrated443, "false")
	if err != nil {
		return meta, fmt.Errorf("读取还原后 panel_migrated_443 失败: %w", err)
	}
	meta.migrated443 = migratedStr == "true" || migratedStr == "1"

	var xrayEn, hy2En, daeEn int
	if err := restoredStore.DB().QueryRow(`SELECT enabled FROM xray_config WHERE id = 1`).Scan(&xrayEn); err == nil {
		meta.xrayEnabled = xrayEn == 1
	}
	if err := restoredStore.DB().QueryRow(`SELECT enabled FROM hysteria_config WHERE id = 1`).Scan(&hy2En); err == nil {
		meta.hy2Enabled = hy2En == 1
	}
	if err := restoredStore.DB().QueryRow(`SELECT enabled FROM dae_config WHERE id = 1`).Scan(&daeEn); err == nil {
		meta.daeEnabled = daeEn == 1
	}
	return meta, nil
}

func restoreExternalPostgres(ctx context.Context, paths config.Paths, runner sys.Runner, dumpBytes []byte, pgVer string, logFn func(string)) error {
	masterKey, err := crypto.LoadOrCreateMasterKey(paths.MasterKeyPath)
	if err != nil {
		return err
	}
	restoredStore, err := db.Open(paths.DBPath, masterKey)
	if err != nil {
		return err
	}
	defer restoredStore.Close()

	var pgEnc string
	_ = restoredStore.DB().QueryRow(`SELECT pg_dsn_enc FROM teldrive_configs WHERE id = 1`).Scan(&pgEnc)
	if pgEnc == "" {
		return errors.New("已勾选恢复 PostgreSQL，但还原后的数据库中未找到 pg_dsn")
	}
	pgDSN, err := restoredStore.Decrypt(pgEnc)
	if err != nil {
		return err
	}

	pgRestoreBin := findPGTool("pg_restore", pgVer)
	if pgRestoreBin == "" {
		return errors.New("未找到 pg_restore，请先安装对应版本 postgresql-client")
	}

	tmpDump, err := os.CreateTemp("", "vpshub-pgrestore-*.dump")
	if err != nil {
		return err
	}
	tmpPath := tmpDump.Name()
	defer os.Remove(tmpPath)
	if _, err := tmpDump.Write(dumpBytes); err != nil {
		_ = tmpDump.Close()
		return err
	}
	_ = tmpDump.Close()

	args, env, err := parsePGConnArgs(pgDSN)
	if err != nil {
		return err
	}
	args = append(args, "--clean", "--if-exists", "--no-owner", "--no-acl", tmpPath)
	logFn(fmt.Sprintf("正在使用 %s 覆写还原外部 PostgreSQL...", pgRestoreBin))

	if er, ok := runner.(sys.EnvRunner); ok {
		_, err = er.RunWithEnv(ctx, env, pgRestoreBin, args...)
	} else {
		_, err = runner.Run(ctx, pgRestoreBin, args...)
	}
	if err != nil {
		return fmt.Errorf("pg_restore 失败: %w", err)
	}
	return nil
}

func unpackTarGzToMemory(tarGzBytes []byte) (map[string][]byte, error) {
	gzr, err := gzip.NewReader(bytes.NewReader(tarGzBytes))
	if err != nil {
		return nil, err
	}
	defer gzr.Close()

	out := make(map[string][]byte)
	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		clean := strings.TrimPrefix(filepath.ToSlash(filepath.Clean("/"+hdr.Name)), "/")
		if clean == "" || strings.HasPrefix(clean, "..") {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, 256<<20))
		if err != nil {
			return nil, err
		}
		out[clean] = data
	}
	return out, nil
}
