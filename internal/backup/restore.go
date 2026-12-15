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
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/appstore"
	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/firewall"
	"github.com/meijia115/2027vpshub/internal/sys"
	"github.com/meijia115/2027vpshub/internal/webmgr"
)

var (
	rcloneBinaryPath      = "/usr/local/bin/rclone"
	findPGToolFn          = findPGTool
	probePGVersionFn      = appstore.TestPostgresDSN
	applyFirewallChainsFn = firewall.ApplyChains
)

// AppDiffItem compares an installed app recorded in the backup against the current host.
type AppDiffItem struct {
	Slug           string `json:"slug"`
	DisplayName    string `json:"display_name"`
	BackupVersion  string `json:"backup_version"`
	CurrentVersion string `json:"current_version,omitempty"`
	Status         string `json:"status"` // "installed" or "missing"
}

// InspectResult summarizes decrypted manifest metadata, module availability, and cross-arch warnings.
type InspectResult struct {
	Manifest            Manifest             `json:"manifest"`
	HostArch            string               `json:"host_arch"`
	CrossArch           bool                 `json:"cross_arch"`
	CrossArchWarning    string               `json:"cross_arch_warning,omitempty"`
	HasPGDump           bool                 `json:"has_pg_dump"`
	PGVersion           string               `json:"pg_version,omitempty"`
	AvailableModules    []string             `json:"available_modules"`
	AppComparisons      []AppDiffItem        `json:"app_comparisons,omitempty"`
	MissingApps         []InstalledAppRecord `json:"missing_apps,omitempty"`
	PanelRestored       bool                 `json:"panel_restored"`
	RestoredPanelDomain string               `json:"restored_panel_domain,omitempty"`
	RestoredEntryPath   string               `json:"restored_entry_path,omitempty"`
	RestoredPanelPort   string               `json:"restored_panel_port,omitempty"`
	RestoredMigrated443 bool                 `json:"restored_migrated_443,omitempty"`
}

// RestoreOptions controls selective module restoration and destructive sub-steps.
type RestoreOptions struct {
	RestorePG          bool     `json:"restore_pg"`            // default false: only restore DSN connection config
	TargetPGDSN        string   `json:"target_pg_dsn,omitempty"` // optional: restore pg dump into a new target DSN and switch config
	Modules            []string `json:"modules,omitempty"`     // empty: restore all modules available in archive
	InstallMissingApps bool     `json:"install_missing_apps"`  // optional: install missing apps via AppStore
}

var appBinaryProbes = map[string][]string{
	"xray":      {"/usr/local/bin/xray"},
	"caddy":     {"/usr/local/bin/caddy"},
	"hysteria":  {"/usr/local/bin/hysteria"},
	"dae":       {"/usr/local/bin/dae"},
	"teldrive":  {"/usr/local/bin/teldrive"},
	"rclone":    {"/usr/local/bin/rclone"},
	"openlist":  {"/usr/local/bin/openlist"},
	"acme":      {"/root/.acme.sh/acme.sh"},
	"php83":     {"/usr/local/bin/php-fpm8.3", "/usr/sbin/php-fpm8.3"},
	"aria2":     {"/usr/bin/aria2c"},
	"keepalive": {"/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome"},
}

func resolveArchiveModules(m Manifest) []string {
	if len(m.Modules) == 0 {
		out := make([]string, len(AllBackupModules))
		copy(out, AllBackupModules)
		return out
	}
	norm, err := NormalizeBackupModules(m.Modules)
	if err != nil {
		out := make([]string, len(AllBackupModules))
		copy(out, AllBackupModules)
		return out
	}
	return norm
}

func resolveRestoreModules(m Manifest, requested []string) ([]string, error) {
	avail := resolveArchiveModules(m)
	if len(requested) == 0 {
		return avail, nil
	}
	reqNorm, err := NormalizeBackupModules(requested)
	if err != nil {
		return nil, err
	}
	availSet := toModuleSet(avail)
	var out []string
	for _, mod := range reqNorm {
		if availSet[mod] {
			out = append(out, mod)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("所选还原分类均未包含在当前备份归档中")
	}
	return out, nil
}

func compareAppsWithHost(store *db.Store, apps []InstalledAppRecord) ([]AppDiffItem, []InstalledAppRecord) {
	if len(apps) == 0 {
		return nil, nil
	}
	dbInstalled := make(map[string]string)
	if store != nil && store.DB() != nil {
		rows, err := store.DB().Query(`SELECT slug, installed_version FROM software_packages WHERE install_status = 'installed'`)
		if err == nil {
			for rows.Next() {
				var slug, ver string
				if rows.Scan(&slug, &ver) == nil {
					dbInstalled[slug] = ver
				}
			}
			_ = rows.Close()
		}
	}

	var diffs []AppDiffItem
	var missing []InstalledAppRecord
	for _, app := range apps {
		installed := false
		curVer := dbInstalled[app.Slug]
		if curVer != "" {
			installed = true
		}
		if !installed {
			for _, bin := range appBinaryProbes[app.Slug] {
				if fileExists(bin) || sys.CommandExists(bin) {
					installed = true
					if curVer == "" {
						curVer = "已检测"
					}
					break
				}
			}
		}
		item := AppDiffItem{
			Slug:           app.Slug,
			DisplayName:    app.DisplayName,
			BackupVersion:  app.InstalledVersion,
			CurrentVersion: curVer,
			Status:         "installed",
		}
		if !installed {
			item.Status = "missing"
			missing = append(missing, app)
		}
		diffs = append(diffs, item)
	}
	return diffs, missing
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

	availModules := resolveArchiveModules(m)
	diffs, missing := compareAppsWithHost(nil, m.InstalledApps)

	return &InspectResult{
		Manifest:         m,
		HostArch:         hostArch,
		CrossArch:        crossArch,
		CrossArchWarning: warn,
		HasPGDump:        m.HasPGDump,
		PGVersion:        m.PGVersion,
		AvailableModules: availModules,
		AppComparisons:   diffs,
		MissingApps:      missing,
	}, nil
}

// ExecuteRestore safely snapshots local pre-restore configs and restores either full panel+modules
// or selected business modules without overwriting the target host's master.key, panel credentials,
// ports, or unselected module data.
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

	selectedModules, err := resolveRestoreModules(m, opts.Modules)
	if err != nil {
		return nil, err
	}
	modSet := toModuleSet(selectedModules)
	logFn("本次还原模块: " + FormatModulesSummaryCN(selectedModules))

	// 1. Pre-restore local emergency snapshot
	emergencyDir := filepath.Join(paths.BaseDir, "pre-restore-"+time.Now().UTC().Format("20060102-150405"))
	_ = os.MkdirAll(emergencyDir, 0700)
	for _, p := range []string{paths.MasterKeyPath, paths.DBPath, paths.CaddyfilePath, paths.XrayConfigPath, paths.HysteriaConfigPath, paths.DaeConfigPath} {
		if data, rErr := os.ReadFile(p); rErr == nil {
			_ = os.WriteFile(filepath.Join(emergencyDir, filepath.Base(p)), data, 0600)
		}
	}
	logFn("已创建本机还原前应急备份: " + emergencyDir)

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

	var meta restoredStoreMeta
	var activeStore *db.Store
	var bundle *portableDBBundle
	panelSelected := modSet[ModulePanel]

	if panelSelected {
		if _, hasKey := files["core/master.key"]; !hasKey {
			return nil, errors.New("归档内缺少 core/master.key，无法还原面板与防火墙模块")
		}
		if _, hasDB := files["core/vps-hub.db"]; !hasDB {
			return nil, errors.New("归档内缺少 core/vps-hub.db，无法还原面板与防火墙模块")
		}
		if err := writeTarget("core/master.key", paths.MasterKeyPath, 0600); err != nil {
			return nil, fmt.Errorf("还原 master.key 失败: %w", err)
		}
		if err := writeTarget("core/vps-hub.db", paths.DBPath, 0600); err != nil {
			return nil, fmt.Errorf("还原 SQLite 数据库失败: %w", err)
		}
		_ = os.Remove(paths.DBPath + "-wal")
		_ = os.Remove(paths.DBPath + "-shm")
		_ = writeTarget("core/panel.crt", paths.PanelCertPath, 0644)
		_ = writeTarget("core/panel.key", paths.PanelKeyPath, 0600)

		var opened *db.Store
		meta, opened, err = inspectAndOpenRestoredStore(paths)
		if err != nil {
			return nil, err
		}
		activeStore = opened
		defer activeStore.Close()
		logFn("已整库还原面板主库 (vps-hub.db)、master.key 与面板证书")
	} else {
		// Partial restore: keep existing host master.key, vps-hub.db, admin credentials, ports & firewall intact.
		bundle, err = loadPortableBundleFromArchive(files, modSet)
		if err != nil {
			return nil, err
		}
		masterKey, kErr := crypto.LoadOrCreateMasterKey(paths.MasterKeyPath)
		if kErr != nil {
			return nil, fmt.Errorf("读取本机 master.key 失败: %w", kErr)
		}
		targetStore, oErr := db.Open(paths.DBPath, masterKey)
		if oErr != nil {
			return nil, fmt.Errorf("打开本机数据库失败: %w", oErr)
		}
		activeStore = targetStore
		defer activeStore.Close()

		if err := mergeModuleDataIntoStore(activeStore, paths, bundle, modSet); err != nil {
			return nil, fmt.Errorf("合并模块数据至本机数据库失败: %w", err)
		}
		meta = readRuntimeNodeMeta(activeStore)
		logFn("已保留本机面板密码、端口与防火墙设置，仅合并所选业务模块数据（密钥已使用本机 master.key 重加密）")
	}

	// Restore files for module: sites
	if modSet[ModuleSites] {
		for arcPath := range files {
			if strings.HasPrefix(arcPath, "certs/") {
				rel := strings.TrimPrefix(arcPath, "certs/")
				mode := os.FileMode(0644)
				if strings.HasSuffix(rel, "privkey.pem") {
					mode = 0640
				}
				_ = writeTarget(arcPath, filepath.Join(paths.CertsDir, filepath.FromSlash(rel)), mode)
			}
		}

		siteRoots := resolveSiteRootsMap(activeStore, bundle)
		restoredRoots := make(map[string]bool)
		siteFilesRestored := 0
		for arcPath := range files {
			if !strings.HasPrefix(arcPath, "sites/") {
				continue
			}
			rest := strings.TrimPrefix(arcPath, "sites/")
			parts := strings.SplitN(rest, "/", 2)
			if len(parts) != 2 {
				continue
			}
			domain, rel := parts[0], parts[1]
			if domain == "" || rel == "" || strings.Contains(domain, "..") || strings.ContainsAny(domain, `/\`) {
				continue
			}
			cleanRel := filepath.ToSlash(filepath.Clean("/" + rel))
			cleanRel = strings.TrimPrefix(cleanRel, "/")
			if cleanRel == "" || strings.HasPrefix(cleanRel, "..") {
				continue
			}
			rootDir := siteRoots[domain]
			if rootDir == "" {
				rootDir = filepath.Join("/var/www", domain)
			}
			dst := filepath.Join(rootDir, filepath.FromSlash(cleanRel))
			if err := writeTarget(arcPath, dst, 0644); err != nil {
				return nil, fmt.Errorf("还原站点文件 %s 失败: %w", dst, err)
			}
			restoredRoots[rootDir] = true
			siteFilesRestored++
		}
		for rootDir := range restoredRoots {
			_, _, _ = webmgr.FixSiteDirOwnership(rootDir)
		}
		if siteFilesRestored > 0 {
			logFn(fmt.Sprintf("已还原 %d 个站点源码/数据库文件并修复 www-data:www-data 权限", siteFilesRestored))
		}

		if panelSelected {
			_ = writeTarget("configs/caddy/Caddyfile", paths.CaddyfilePath, 0644)
		} else {
			if !fileExists(paths.CaddyfilePath) {
				_ = writeTarget("configs/caddy/Caddyfile", paths.CaddyfilePath, 0644)
			}
			if _, syncErr := webmgr.SyncCaddyfile(ctx, paths, activeStore, runner); syncErr != nil {
				logFn("提示: 重建 Caddyfile 校验未通过（" + syncErr.Error() + "），将保留现有 Caddyfile")
				if !fileExists(paths.CaddyfilePath) {
					_ = writeTarget("configs/caddy/Caddyfile", paths.CaddyfilePath, 0644)
				}
			}
		}
	}

	// Restore files for module: nodes
	if modSet[ModuleNodes] {
		_ = writeTarget("configs/xray/config.json", paths.XrayConfigPath, 0600)
		_ = writeTarget("configs/hysteria/config.yaml", paths.HysteriaConfigPath, 0640)
		_ = writeTarget("configs/dae/config.dae", paths.DaeConfigPath, 0600)
		_ = writeTarget("configs/dae/geoip.dat", paths.DaeGeoIPPath, 0644)
	}

	// Restore files for module: keepalive
	if modSet[ModuleKeepalive] && paths.KeepaliveShotsDir != "" {
		for arcPath := range files {
			if strings.HasPrefix(arcPath, "keepalive/") {
				rel := strings.TrimPrefix(arcPath, "keepalive/")
				_ = writeTarget(arcPath, filepath.Join(paths.KeepaliveShotsDir, filepath.FromSlash(rel)), 0640)
			}
		}
	}

	// Restore files for module: drive
	if modSet[ModuleDrive] {
		_ = writeTarget("configs/aria2/aria2.conf", paths.Aria2ConfigPath, 0600)
		aria2SessionDst := filepath.Join(filepath.Dir(paths.Aria2ConfigPath), "aria2.session")
		if _, hasSession := files["configs/aria2/aria2.session"]; hasSession {
			_ = writeTarget("configs/aria2/aria2.session", aria2SessionDst, 0644)
		} else if _, hasAriaConf := files["configs/aria2/aria2.conf"]; hasAriaConf {
			if err := ensureEmptyFile(aria2SessionDst, 0644); err != nil {
				return nil, fmt.Errorf("创建 aria2.session 失败: %w", err)
			}
		}

		openListDBDst := filepath.Join(paths.OpenListDataDir, "data.db")
		_ = writeTarget("configs/openlist/config.json", filepath.Join(paths.OpenListDataDir, "config.json"), 0600)
		if _, hasOLDB := files["configs/openlist/data.db"]; hasOLDB {
			_ = writeTarget("configs/openlist/data.db", openListDBDst, 0600)
			_ = os.Remove(openListDBDst + "-wal")
			_ = os.Remove(openListDBDst + "-shm")
		}

		_ = writeTarget("configs/teldrive/config.toml", paths.TeldriveConfigPath, 0600)
		_ = writeTarget("configs/teldrive/rclone.conf", paths.RcloneConfigPath, 0600)

		var teldriveConfigUpdated bool
		if opts.RestorePG {
			if dumpBytes, hasDump := files["db/teldrive.pg.dump"]; hasDump {
				var pgErr error
				teldriveConfigUpdated, pgErr = restoreExternalPostgres(ctx, paths, activeStore, runner, dumpBytes, m.PGVersion, opts.TargetPGDSN, logFn)
				if pgErr != nil {
					return nil, pgErr
				}
			}
		}
	}

	// Module: apps comparison & optional auto-install of missing packages
	var appDiffs []AppDiffItem
	var missingApps []InstalledAppRecord
	if modSet[ModuleApps] && len(m.InstalledApps) > 0 {
		appDiffs, missingApps = compareAppsWithHost(activeStore, m.InstalledApps)
		if len(missingApps) == 0 {
			logFn(fmt.Sprintf("已装软件对比完成：备份内 %d 项软件在本机均已就绪", len(m.InstalledApps)))
		} else {
			names := make([]string, 0, len(missingApps))
			for _, ma := range missingApps {
				names = append(names, fmt.Sprintf("%s(%s)", ma.DisplayName, ma.InstalledVersion))
			}
			logFn("检测到本机缺失备份中的软件: " + strings.Join(names, "、"))
			if opts.InstallMissingApps {
				inst := appstore.NewInstaller(paths, activeStore, runner, func(_, topic, msg string) {
					logFn(fmt.Sprintf("[补装 %s] %s", topic, msg))
				})
				for _, ma := range missingApps {
					if iErr := inst.Install(ctx, ma.Slug, "auto"); iErr != nil {
						logFn(fmt.Sprintf("补装 %s 失败（可稍后在软件商店手动安装）: %v", ma.DisplayName, iErr))
					} else {
						logFn(fmt.Sprintf("已成功补装 %s", ma.DisplayName))
					}
				}
				appDiffs, missingApps = compareAppsWithHost(activeStore, m.InstalledApps)
			}
		}
	}

	// Reload ONLY systemd services associated with the selected modules
	sd := sys.NewSystemdManager(runner)
	if modSet[ModuleSites] || panelSelected {
		if st := sd.Status(ctx, "caddy"); st.Installed {
			_ = sd.Restart(ctx, "caddy")
		}
		if modSet[ModuleSites] && hasPHPSites(activeStore) {
			if st := sd.Status(ctx, "php8.3-fpm"); st.Installed {
				_ = sd.Restart(ctx, "php8.3-fpm")
			}
		}
	}
	if modSet[ModuleNodes] {
		nodeServices := map[string]bool{
			"xray":            meta.xrayEnabled,
			"hysteria-server": meta.hy2Enabled,
			"dae":             meta.daeEnabled,
		}
		for _, svc := range []string{"xray", "hysteria-server", "dae"} {
			if !nodeServices[svc] {
				continue
			}
			if st := sd.Status(ctx, svc); st.Installed {
				if svc == "dae" {
					_ = sd.EnableNow(ctx, svc)
				}
				_ = sd.Restart(ctx, svc)
			}
		}
	}
	if modSet[ModuleDrive] {
		rcloneUnitCreated := ensureRcloneWebdavService(ctx, paths, activeStore, sd, logFn)
		driveRestored := map[string]bool{
			"teldrive":      files["configs/teldrive/config.toml"] != nil || teldriveConfigUpdated,
			"rclone-webdav": files["configs/teldrive/rclone.conf"] != nil || rcloneUnitCreated,
			"aria2":         files["configs/aria2/aria2.conf"] != nil,
			"openlist":      files["configs/openlist/config.json"] != nil || files["configs/openlist/data.db"] != nil,
		}
		for _, svc := range []string{"teldrive", "rclone-webdav", "aria2", "openlist"} {
			if svc == "rclone-webdav" && rcloneUnitCreated {
				continue
			}
			if st := sd.Status(ctx, svc); st.Installed && (st.ActiveState == "active" || driveRestored[svc]) {
				_ = sd.Restart(ctx, svc)
			}
		}
	}

	if panelSelected {
		if fwErr := applyFirewallChainsFn(ctx, activeStore, runner); fwErr != nil {
			logFn("提示: 同步还原后防火墙规则失败: " + fwErr.Error())
		} else if sys.CommandExists("iptables") || sys.CommandExists("ip6tables") {
			logFn("已将还原后的防火墙放行端口规则同步应用至 iptables/ip6tables")
		}
	}

	hostArch := runtime.GOARCH
	crossArch := m.Arch != "" && m.Arch != hostArch
	warn := ""
	if crossArch {
		warn = fmt.Sprintf("跨架构提示（%s → %s）：配置已还原，请至软件商店按本机架构重装二进制组件。", m.Arch, hostArch)
	}
	return &InspectResult{
		Manifest:            m,
		HostArch:            hostArch,
		CrossArch:           crossArch,
		CrossArchWarning:    warn,
		HasPGDump:           m.HasPGDump,
		PGVersion:           m.PGVersion,
		AvailableModules:    resolveArchiveModules(m),
		AppComparisons:      appDiffs,
		MissingApps:         missingApps,
		PanelRestored:       panelSelected,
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

func inspectAndOpenRestoredStore(paths config.Paths) (restoredStoreMeta, *db.Store, error) {
	var meta restoredStoreMeta
	if _, statErr := os.Stat(paths.MasterKeyPath); statErr != nil {
		return meta, nil, fmt.Errorf("缺少还原后的 master.key: %w", statErr)
	}
	masterKey, err := crypto.LoadOrCreateMasterKey(paths.MasterKeyPath)
	if err != nil {
		return meta, nil, fmt.Errorf("读取还原后的 master.key 失败: %w", err)
	}
	restoredStore, err := db.Open(paths.DBPath, masterKey)
	if err != nil {
		return meta, nil, fmt.Errorf("使用还原后的 master.key 打开新数据库失败: %w", err)
	}

	var encSample string
	qErr := restoredStore.DB().QueryRow(`SELECT value FROM settings WHERE is_encrypted = 1 AND value != '' LIMIT 1`).Scan(&encSample)
	if qErr == nil && encSample != "" {
		if _, decErr := restoredStore.Decrypt(encSample); decErr != nil {
			_ = restoredStore.Close()
			return meta, nil, fmt.Errorf("还原后的 master.key 无法解密数据库密文: %w", decErr)
		}
	} else if qErr != nil && !errors.Is(qErr, sql.ErrNoRows) {
		_ = restoredStore.Close()
		return meta, nil, fmt.Errorf("校验还原数据库加密字段失败: %w", qErr)
	}

	if meta.panelDomain, err = restoredStore.GetSettingOrDefault(config.SettingPanelDomain, ""); err != nil {
		_ = restoredStore.Close()
		return meta, nil, fmt.Errorf("读取还原后 panel_domain 失败: %w", err)
	}
	if meta.entryPath, err = restoredStore.GetSettingOrDefault(config.SettingPanelEntryPath, ""); err != nil {
		_ = restoredStore.Close()
		return meta, nil, fmt.Errorf("读取还原后 panel_entry_path 失败: %w", err)
	}
	if meta.panelPort, err = restoredStore.GetSettingOrDefault(config.SettingPanelPort, ""); err != nil {
		_ = restoredStore.Close()
		return meta, nil, fmt.Errorf("读取还原后 panel_port 失败: %w", err)
	}
	migratedStr, err := restoredStore.GetSettingOrDefault(config.SettingPanelMigrated443, "false")
	if err != nil {
		_ = restoredStore.Close()
		return meta, nil, fmt.Errorf("读取还原后 panel_migrated_443 失败: %w", err)
	}
	meta.migrated443 = migratedStr == "true" || migratedStr == "1"

	nodeMeta := readRuntimeNodeMeta(restoredStore)
	meta.xrayEnabled = nodeMeta.xrayEnabled
	meta.hy2Enabled = nodeMeta.hy2Enabled
	meta.daeEnabled = nodeMeta.daeEnabled
	return meta, restoredStore, nil
}

func readRuntimeNodeMeta(store *db.Store) restoredStoreMeta {
	var meta restoredStoreMeta
	if store == nil || store.DB() == nil {
		return meta
	}
	var xrayEn, hy2En, daeEn int
	if err := store.DB().QueryRow(`SELECT enabled FROM xray_config WHERE id = 1`).Scan(&xrayEn); err == nil {
		meta.xrayEnabled = xrayEn == 1
	}
	if err := store.DB().QueryRow(`SELECT enabled FROM hysteria_config WHERE id = 1`).Scan(&hy2En); err == nil {
		meta.hy2Enabled = hy2En == 1
	}
	if err := store.DB().QueryRow(`SELECT enabled FROM dae_config WHERE id = 1`).Scan(&daeEn); err == nil {
		meta.daeEnabled = daeEn == 1
	}
	return meta
}

func loadPortableBundleFromArchive(files map[string][]byte, modSet map[string]bool) (*portableDBBundle, error) {
	if raw, ok := files["modules/db.json"]; ok {
		var bundle portableDBBundle
		if err := json.Unmarshal(raw, &bundle); err != nil {
			return nil, fmt.Errorf("解析 modules/db.json 失败: %w", err)
		}
		return &bundle, nil
	}

	// Legacy v1.0 backup fallback: extract selected module rows from archived core/vps-hub.db + core/master.key
	keyBytes, hasKey := files["core/master.key"]
	dbBytes, hasDB := files["core/vps-hub.db"]
	if !hasKey || !hasDB {
		return &portableDBBundle{}, nil
	}
	tmpDir, err := os.MkdirTemp("", "vpshub-legacy-extract-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	keyPath := filepath.Join(tmpDir, "master.key")
	dbPath := filepath.Join(tmpDir, "vps-hub.db")
	if err := os.WriteFile(keyPath, keyBytes, 0600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(dbPath, dbBytes, 0600); err != nil {
		return nil, err
	}
	legacyKey, err := crypto.LoadOrCreateMasterKey(keyPath)
	if err != nil {
		return nil, fmt.Errorf("读取旧版备份 master.key 失败: %w", err)
	}
	legacyStore, err := db.Open(dbPath, legacyKey)
	if err != nil {
		return nil, fmt.Errorf("打开旧版备份数据库失败: %w", err)
	}
	defer legacyStore.Close()

	return extractPortableDBBundle(legacyStore, modSet)
}

func encryptOptional(store *db.Store, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	return store.Encrypt(plain)
}

func mergeModuleDataIntoStore(store *db.Store, paths config.Paths, bundle *portableDBBundle, modSet map[string]bool) error {
	if bundle == nil {
		return nil
	}
	sqlDB := store.DB()

	if modSet[ModuleSites] {
		for _, c := range bundle.Certificates {
			credsEnc, err := encryptOptional(store, c.DNSCredsPlain)
			if err != nil {
				return err
			}
			certPath := filepath.Join(paths.CertsDir, c.Domain, "fullchain.pem")
			keyPath := filepath.Join(paths.CertsDir, c.Domain, "privkey.pem")
			if c.CertPath != "" && filepath.Base(c.CertPath) != "." {
				certPath = filepath.Join(paths.CertsDir, c.Domain, filepath.Base(c.CertPath))
			}
			if c.KeyPath != "" && filepath.Base(c.KeyPath) != "." {
				keyPath = filepath.Join(paths.CertsDir, c.Domain, filepath.Base(c.KeyPath))
			}
			_, err = sqlDB.Exec(`
				INSERT INTO certificates (
					domain, san_domains, ca_provider, challenge_type, dns_provider,
					dns_creds_enc, cert_path, key_path, expires_at, last_renew_at,
					last_renew_error, alert_sent_at, auto_renew, updated_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
				ON CONFLICT(domain) DO UPDATE SET
					san_domains = excluded.san_domains,
					ca_provider = excluded.ca_provider,
					challenge_type = excluded.challenge_type,
					dns_provider = excluded.dns_provider,
					dns_creds_enc = excluded.dns_creds_enc,
					cert_path = excluded.cert_path,
					key_path = excluded.key_path,
					expires_at = excluded.expires_at,
					last_renew_at = excluded.last_renew_at,
					last_renew_error = excluded.last_renew_error,
					alert_sent_at = excluded.alert_sent_at,
					auto_renew = excluded.auto_renew,
					updated_at = CURRENT_TIMESTAMP
			`, c.Domain, c.SANDomains, c.CAProvider, c.ChallengeType, c.DNSProvider,
				credsEnc, certPath, keyPath, c.ExpiresAt, c.LastRenewAt,
				c.LastRenewErr, c.AlertSentAt, boolInt(c.AutoRenew))
			if err != nil {
				return fmt.Errorf("merge certificate %s: %w", c.Domain, err)
			}
		}

		for _, s := range bundle.Sites {
			// Without panel selected, never import panel reverse proxy site so host panel port/domain stays intact.
			if s.IsPanel || s.SiteType == "panel" {
				continue
			}
			_, err := sqlDB.Exec(`
				INSERT INTO sites (
					domain, site_type, root_path, upstream_url, php_fpm_sock,
					cert_domain, extra_caddy_snippet, is_panel, enabled, updated_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, CURRENT_TIMESTAMP)
				ON CONFLICT(domain) DO UPDATE SET
					site_type = excluded.site_type,
					root_path = excluded.root_path,
					upstream_url = excluded.upstream_url,
					php_fpm_sock = excluded.php_fpm_sock,
					cert_domain = excluded.cert_domain,
					extra_caddy_snippet = excluded.extra_caddy_snippet,
					enabled = excluded.enabled,
					updated_at = CURRENT_TIMESTAMP
			`, s.Domain, s.SiteType, s.RootPath, s.UpstreamURL, s.PHPFpmSock,
				s.CertDomain, s.ExtraCaddySnippet, boolInt(s.Enabled))
			if err != nil {
				return fmt.Errorf("merge site %s: %w", s.Domain, err)
			}
		}

		for _, st := range bundle.ACMESettings {
			if err := store.SetSetting(st.Key, st.ValuePlain, st.IsEncrypted); err != nil {
				return err
			}
		}
	}

	if modSet[ModuleDrive] {
		if td := bundle.Teldrive; td != nil {
			pgEnc, err := encryptOptional(store, td.PGDSNPlain)
			if err != nil {
				return err
			}
			signEnc, err := encryptOptional(store, td.SigningKeyPlain)
			if err != nil {
				return err
			}
			dataEnc, err := encryptOptional(store, td.DataKeyPlain)
			if err != nil {
				return err
			}
			keysEnc, err := encryptOptional(store, td.EncryptionKeysPlain)
			if err != nil {
				return err
			}
			hashEnc, err := encryptOptional(store, td.TGAppHashPlain)
			if err != nil {
				return err
			}
			tokEnc, err := encryptOptional(store, td.APITokenPlain)
			if err != nil {
				return err
			}
			_, err = sqlDB.Exec(`
				INSERT INTO teldrive_configs (
					id, pg_dsn_enc, pg_version, signing_key_enc, data_key_enc, allowed_users,
					active_key_version, encryption_keys_enc, tg_app_id, tg_app_hash_enc,
					upload_threads, api_token_enc, rclone_port, stage, updated_at
				) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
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
					api_token_enc = excluded.api_token_enc,
					rclone_port = excluded.rclone_port,
					stage = excluded.stage,
					updated_at = CURRENT_TIMESTAMP
			`, pgEnc, td.PGVersion, signEnc, dataEnc, td.AllowedUsers,
				td.ActiveKeyVersion, keysEnc, td.TGAppID, hashEnc,
				td.UploadThreads, tokEnc, td.RclonePort, td.Stage)
			if err != nil {
				return fmt.Errorf("merge teldrive_configs: %w", err)
			}
		}

		for _, st := range bundle.DriveSettings {
			if err := store.SetSetting(st.Key, st.ValuePlain, st.IsEncrypted); err != nil {
				return err
			}
		}
	}

	if modSet[ModuleNodes] {
		if xc := bundle.XrayConfig; xc != nil {
			privEnc, err := encryptOptional(store, xc.PrivateKeyPlain)
			if err != nil {
				return err
			}
			mldsaEnc, err := encryptOptional(store, xc.MLDSA65SeedPlain)
			if err != nil {
				return err
			}
			vlessEnc, err := encryptOptional(store, xc.VLESSDecryptionPlain)
			if err != nil {
				return err
			}
			var targetSiteID any
			if xc.RealityTargetSiteDom != "" {
				var resolvedID int64
				if qErr := sqlDB.QueryRow(`SELECT id FROM sites WHERE domain = ?`, xc.RealityTargetSiteDom).Scan(&resolvedID); qErr == nil && resolvedID > 0 {
					targetSiteID = resolvedID
				}
			}
			_, err = sqlDB.Exec(`
				INSERT INTO xray_config (
					id, enabled, transport, listen_port, reality_target, reality_target_site_id,
					reality_xver, server_names_json, allow_empty_sni, private_key_enc, public_key,
					short_ids_json, mldsa65_seed_enc, mldsa65_verify, vless_decryption_enc,
					vless_encryption, min_client_ver, max_time_diff, limit_fallback_upload,
					limit_fallback_download, xhttp_config_json, grpc_config_json, sniffing_json,
					routing_json, freedom_domain_strategy, updated_at
				) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
				ON CONFLICT(id) DO UPDATE SET
					enabled = excluded.enabled,
					transport = excluded.transport,
					listen_port = excluded.listen_port,
					reality_target = excluded.reality_target,
					reality_target_site_id = excluded.reality_target_site_id,
					reality_xver = excluded.reality_xver,
					server_names_json = excluded.server_names_json,
					allow_empty_sni = excluded.allow_empty_sni,
					private_key_enc = excluded.private_key_enc,
					public_key = excluded.public_key,
					short_ids_json = excluded.short_ids_json,
					mldsa65_seed_enc = excluded.mldsa65_seed_enc,
					mldsa65_verify = excluded.mldsa65_verify,
					vless_decryption_enc = excluded.vless_decryption_enc,
					vless_encryption = excluded.vless_encryption,
					min_client_ver = excluded.min_client_ver,
					max_time_diff = excluded.max_time_diff,
					limit_fallback_upload = excluded.limit_fallback_upload,
					limit_fallback_download = excluded.limit_fallback_download,
					xhttp_config_json = excluded.xhttp_config_json,
					grpc_config_json = excluded.grpc_config_json,
					sniffing_json = excluded.sniffing_json,
					routing_json = excluded.routing_json,
					freedom_domain_strategy = excluded.freedom_domain_strategy,
					updated_at = CURRENT_TIMESTAMP
			`, boolInt(xc.Enabled), xc.Transport, xc.ListenPort, xc.RealityTarget, targetSiteID,
				xc.RealityXver, xc.ServerNamesJSON, boolInt(xc.AllowEmptySNI), privEnc, xc.PublicKey,
				xc.ShortIDsJSON, mldsaEnc, xc.MLDSA65Verify, vlessEnc,
				xc.VLESSEncryption, xc.MinClientVer, xc.MaxTimeDiff, xc.LimitFallbackUpload,
				xc.LimitFallbackDownload, xc.XHTTPConfigJSON, xc.GRPCConfigJSON, xc.SniffingJSON,
				xc.RoutingJSON, xc.FreedomDomainStrategy)
			if err != nil {
				return fmt.Errorf("merge xray_config: %w", err)
			}
		}

		if len(bundle.XrayUsers) > 0 || bundle.XrayConfig != nil {
			tx, err := sqlDB.Begin()
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`DELETE FROM xray_users`); err != nil {
				_ = tx.Rollback()
				return err
			}
			for _, u := range bundle.XrayUsers {
				if _, err := tx.Exec(`
					INSERT INTO xray_users (uuid, email, flow, fingerprint, spider_x, enabled)
					VALUES (?, ?, ?, ?, ?, ?)
				`, u.UUID, u.Email, u.Flow, u.Fingerprint, u.SpiderX, boolInt(u.Enabled)); err != nil {
					_ = tx.Rollback()
					return err
				}
			}
			if err := tx.Commit(); err != nil {
				return err
			}
		}

		if hc := bundle.HysteriaConfig; hc != nil {
			pwdEnc, err := encryptOptional(store, hc.PasswordPlain)
			if err != nil {
				return err
			}
			tSecEnc, err := encryptOptional(store, hc.TrafficSecretPlain)
			if err != nil {
				return err
			}
			_, err = sqlDB.Exec(`
				INSERT INTO hysteria_config (
					id, enabled, listen_port, hop_ports, cert_domain, sni_guard, auth_mode,
					password_enc, masquerade_json, obfs_type, obfs_params_json, bandwidth_json,
					congestion_json, quic_json, sniff_json, direct_mode, acl_rules_text,
					speed_test, traffic_stats_enabled, udp_idle_timeout, disable_udp,
					disable_stateless_reset, traffic_stats_secret_enc, updated_at
				) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
				ON CONFLICT(id) DO UPDATE SET
					enabled = excluded.enabled,
					listen_port = excluded.listen_port,
					hop_ports = excluded.hop_ports,
					cert_domain = excluded.cert_domain,
					sni_guard = excluded.sni_guard,
					auth_mode = excluded.auth_mode,
					password_enc = excluded.password_enc,
					masquerade_json = excluded.masquerade_json,
					obfs_type = excluded.obfs_type,
					obfs_params_json = excluded.obfs_params_json,
					bandwidth_json = excluded.bandwidth_json,
					congestion_json = excluded.congestion_json,
					quic_json = excluded.quic_json,
					sniff_json = excluded.sniff_json,
					direct_mode = excluded.direct_mode,
					acl_rules_text = excluded.acl_rules_text,
					speed_test = excluded.speed_test,
					traffic_stats_enabled = excluded.traffic_stats_enabled,
					udp_idle_timeout = excluded.udp_idle_timeout,
					disable_udp = excluded.disable_udp,
					disable_stateless_reset = excluded.disable_stateless_reset,
					traffic_stats_secret_enc = excluded.traffic_stats_secret_enc,
					updated_at = CURRENT_TIMESTAMP
			`, boolInt(hc.Enabled), hc.ListenPort, hc.HopPorts, hc.CertDomain, hc.SNIGuard, hc.AuthMode,
				pwdEnc, hc.MasqueradeJSON, hc.ObfsType, hc.ObfsParamsJSON, hc.BandwidthJSON,
				hc.CongestionJSON, hc.QUICJSON, hc.SniffJSON, hc.DirectMode, hc.ACLRulesText,
				boolInt(hc.SpeedTest), boolInt(hc.TrafficStatsEnabled), hc.UDPIdleTimeout, boolInt(hc.DisableUDP),
				boolInt(hc.DisableStatelessReset), tSecEnc)
			if err != nil {
				return fmt.Errorf("merge hysteria_config: %w", err)
			}
		}

		if len(bundle.HysteriaUsers) > 0 || bundle.HysteriaConfig != nil {
			tx, err := sqlDB.Begin()
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`DELETE FROM hysteria_users`); err != nil {
				_ = tx.Rollback()
				return err
			}
			for _, u := range bundle.HysteriaUsers {
				pwdEnc, err := encryptOptional(store, u.PasswordPlain)
				if err != nil {
					_ = tx.Rollback()
					return err
				}
				if _, err := tx.Exec(`
					INSERT INTO hysteria_users (username, password_enc, enabled)
					VALUES (?, ?, ?)
				`, u.Username, pwdEnc, boolInt(u.Enabled)); err != nil {
					_ = tx.Rollback()
					return err
				}
			}
			if err := tx.Commit(); err != nil {
				return err
			}
		}

		if dc := bundle.DaeConfig; dc != nil {
			_, err := sqlDB.Exec(`
				INSERT INTO dae_config (
					id, enabled, wan_interface, tproxy_port_protect, auto_config_kernel_param,
					allow_insecure, dns_upstream, geoip_last_synced_at, group_policy,
					check_interval, check_tolerance, extra_direct_rules, extra_proxy_rules,
					probe_alert_enabled, last_probe_ok, last_probe_at, updated_at
				) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
				ON CONFLICT(id) DO UPDATE SET
					enabled = excluded.enabled,
					wan_interface = excluded.wan_interface,
					tproxy_port_protect = excluded.tproxy_port_protect,
					auto_config_kernel_param = excluded.auto_config_kernel_param,
					allow_insecure = excluded.allow_insecure,
					dns_upstream = excluded.dns_upstream,
					geoip_last_synced_at = excluded.geoip_last_synced_at,
					group_policy = excluded.group_policy,
					check_interval = excluded.check_interval,
					check_tolerance = excluded.check_tolerance,
					extra_direct_rules = excluded.extra_direct_rules,
					extra_proxy_rules = excluded.extra_proxy_rules,
					probe_alert_enabled = excluded.probe_alert_enabled,
					last_probe_ok = excluded.last_probe_ok,
					last_probe_at = excluded.last_probe_at,
					updated_at = CURRENT_TIMESTAMP
			`, boolInt(dc.Enabled), dc.WanInterface, boolInt(dc.TProxyPortProtect), boolInt(dc.AutoConfigKernelParam),
				boolInt(dc.AllowInsecure), dc.DNSUpstream, dc.GeoIPLastSyncedAt, dc.GroupPolicy,
				dc.CheckInterval, dc.CheckTolerance, dc.ExtraDirectRules, dc.ExtraProxyRules,
				boolInt(dc.ProbeAlertEnabled), boolInt(dc.LastProbeOK), dc.LastProbeAt)
			if err != nil {
				return fmt.Errorf("merge dae_config: %w", err)
			}
		}

		if len(bundle.DaeNodes) > 0 || bundle.DaeConfig != nil {
			tx, err := sqlDB.Begin()
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`DELETE FROM dae_nodes`); err != nil {
				_ = tx.Rollback()
				return err
			}
			for _, n := range bundle.DaeNodes {
				uEnc, err := encryptOptional(store, n.URIPlain)
				if err != nil {
					_ = tx.Rollback()
					return err
				}
				if _, err := tx.Exec(`
					INSERT INTO dae_nodes (kind, name, uri_enc, enabled, last_latency_ms, is_alive)
					VALUES (?, ?, ?, ?, ?, ?)
				`, n.Kind, n.Name, uEnc, boolInt(n.Enabled), n.LastLatencyMs, boolInt(n.IsAlive)); err != nil {
					_ = tx.Rollback()
					return err
				}
			}
			if err := tx.Commit(); err != nil {
				return err
			}
		}

		if len(bundle.DaeCDNCIDRs) > 0 {
			tx, err := sqlDB.Begin()
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`DELETE FROM dae_cdn_cidrs`); err != nil {
				_ = tx.Rollback()
				return err
			}
			for _, c := range bundle.DaeCDNCIDRs {
				if _, err := tx.Exec(`
					INSERT INTO dae_cdn_cidrs (provider, cidr, ip_version, enabled, source)
					VALUES (?, ?, ?, ?, ?)
				`, c.Provider, c.CIDR, c.IPVersion, boolInt(c.Enabled), c.Source); err != nil {
					_ = tx.Rollback()
					return err
				}
			}
			if err := tx.Commit(); err != nil {
				return err
			}
		}
	}

	if modSet[ModuleKeepalive] && (len(bundle.KeepaliveSites) > 0 || len(bundle.KeepaliveLogs) > 0) {
		tx, err := sqlDB.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM keepalive_logs`); err != nil {
			_ = tx.Rollback()
			return err
		}
		if _, err := tx.Exec(`DELETE FROM keepalive_sites`); err != nil {
			_ = tx.Rollback()
			return err
		}
		idMap := make(map[int64]int64, len(bundle.KeepaliveSites))
		for _, s := range bundle.KeepaliveSites {
			pwdEnc, err := encryptOptional(store, s.PasswordPlain)
			if err != nil {
				_ = tx.Rollback()
				return err
			}
			totpEnc, err := encryptOptional(store, s.TOTPSecretPlain)
			if err != nil {
				_ = tx.Rollback()
				return err
			}
			capEnc, err := encryptOptional(store, s.CaptchaAPIKeyPlain)
			if err != nil {
				_ = tx.Rollback()
				return err
			}
			proxyEnc, err := encryptOptional(store, s.ProxyURLPlain)
			if err != nil {
				_ = tx.Rollback()
				return err
			}
			res, err := tx.Exec(`
				INSERT INTO keepalive_sites (
					name, template, login_url, username, password_enc, totp_secret_enc,
					totp_submit_selector, captcha_type, captcha_provider, captcha_api_key_enc,
					proxy_url_enc, extra_selectors_json, success_url_keyword, success_selector,
					browse_urls_json, interval_days, consecutive_failures, next_run_at,
					last_run_at, last_status, enabled, browse_min_seconds, browse_max_seconds,
					schedule_mode, interval_jitter_hours, cron_expr
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			`, s.Name, s.Template, s.LoginURL, s.Username, pwdEnc, totpEnc,
				s.TOTPSubmitSelector, s.CaptchaType, s.CaptchaProvider, capEnc,
				proxyEnc, s.ExtraSelectorsJSON, s.SuccessURLKeyword, s.SuccessSelector,
				s.BrowseURLsJSON, s.IntervalDays, s.ConsecutiveFailures, s.NextRunAt,
				s.LastRunAt, s.LastStatus, boolInt(s.Enabled), s.BrowseMinSeconds, s.BrowseMaxSeconds,
				s.ScheduleMode, s.IntervalJitterHours, s.CronExpr)
			if err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("merge keepalive_site %s: %w", s.Name, err)
			}
			newID, _ := res.LastInsertId()
			idMap[s.OldID] = newID
		}
		for _, l := range bundle.KeepaliveLogs {
			newSiteID, ok := idMap[l.OldSiteID]
			if !ok || newSiteID <= 0 {
				continue
			}
			if _, err := tx.Exec(`
				INSERT INTO keepalive_logs (site_id, trigger_type, status, step_reached, error_message, screenshot_path, duration_ms, created_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			`, newSiteID, l.TriggerType, l.Status, l.StepReached, l.ErrorMessage, l.ScreenshotPath, l.DurationMs, l.CreatedAt); err != nil {
				_ = tx.Rollback()
				return err
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}

	return nil
}

func resolveSiteRootsMap(store *db.Store, bundle *portableDBBundle) map[string]string {
	out := make(map[string]string)
	if bundle != nil {
		for _, s := range bundle.Sites {
			if strings.TrimSpace(s.RootPath) != "" {
				out[s.Domain] = filepath.Clean(s.RootPath)
			} else if s.SiteType == "static" || s.SiteType == "php" {
				out[s.Domain] = filepath.Join("/var/www", s.Domain)
			}
		}
	}
	if store != nil && store.DB() != nil {
		for _, st := range querySiteBackupTargets(store) {
			if out[st.domain] == "" {
				out[st.domain] = st.rootDir
			}
		}
	}
	return out
}

func hasPHPSites(store *db.Store) bool {
	if store == nil || store.DB() == nil {
		return false
	}
	var cnt int
	_ = store.DB().QueryRow(`SELECT COUNT(*) FROM sites WHERE site_type = 'php' AND enabled = 1`).Scan(&cnt)
	return cnt > 0
}

func ensureEmptyFile(path string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_ = f.Close()
	return os.Chmod(path, mode)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func ensureRcloneWebdavService(ctx context.Context, paths config.Paths, store *db.Store, sd *sys.SystemdManager, logFn func(string)) bool {
	if sd == nil || paths.RcloneConfigPath == "" {
		return false
	}
	if !fileExists(rcloneBinaryPath) || !fileExists(paths.RcloneConfigPath) {
		return false
	}
	sdDir := strings.TrimSpace(paths.SystemdDir)
	if sdDir == "" {
		sdDir = "/etc/systemd/system"
	}
	unitPath := filepath.Join(sdDir, "rclone-webdav.service")
	if fileExists(unitPath) {
		return false
	}

	port := 18080
	if store != nil && store.DB() != nil {
		var dbPort int
		if err := store.DB().QueryRow(`SELECT rclone_port FROM teldrive_configs WHERE id = 1`).Scan(&dbPort); err == nil && dbPort > 0 && dbPort <= 65535 {
			port = dbPort
		}
	}

	unit := appstore.RenderRcloneWebDAVUnit(paths.RcloneConfigPath, port)
	if err := sd.WriteUnitFile(ctx, unitPath, unit); err != nil {
		logFn("提示: 自动生成 rclone-webdav.service 失败: " + err.Error())
		return false
	}
	_ = sd.Enable(ctx, "rclone-webdav")
	if err := sd.Restart(ctx, "rclone-webdav"); err != nil {
		logFn("提示: 启动 rclone-webdav.service 失败: " + err.Error())
		return true
	}
	logFn(fmt.Sprintf("已自动创建并启动 rclone-webdav.service (127.0.0.1:%d)", port))
	return true
}

func rewriteTeldriveConfigDatabaseURL(tomlPath, newDSN string) error {
	raw, err := os.ReadFile(tomlPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	quotedURL := "url = " + strconv.Quote(newDSN)
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines)+2)
	inDatabase := false
	replaced := false
	sawDatabaseSection := false

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			if inDatabase && !replaced {
				out = append(out, quotedURL)
				replaced = true
			}
			inDatabase = trimmed == "[database]"
			if inDatabase {
				sawDatabaseSection = true
			}
			out = append(out, line)
			continue
		}
		if inDatabase && !strings.HasPrefix(trimmed, "#") {
			if eqIdx := strings.IndexByte(trimmed, '='); eqIdx > 0 {
				key := strings.TrimSpace(trimmed[:eqIdx])
				if key == "url" {
					if !replaced {
						out = append(out, quotedURL)
						replaced = true
					}
					continue
				}
			}
		}
		out = append(out, line)
	}

	if inDatabase && !replaced {
		out = append(out, quotedURL)
		replaced = true
	}
	if !sawDatabaseSection && !replaced {
		if len(out) > 0 && out[len(out)-1] != "" {
			out = append(out, "")
		}
		out = append(out, "[database]", quotedURL)
	}

	updated := strings.Join(out, "\n")
	tmp := tomlPath + ".restore-tmp"
	if err := os.WriteFile(tmp, []byte(updated), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, tomlPath)
}

func extractDSNPassword(dsn string) string {
	u, err := url.Parse(strings.TrimSpace(dsn))
	if err != nil || u.User == nil {
		return ""
	}
	pw, _ := u.User.Password()
	return pw
}

func restoreExternalPostgres(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, dumpBytes []byte, pgVer, targetPGDSN string, logFn func(string)) (bool, error) {
	if store == nil {
		return false, errors.New("数据库实例不可用")
	}
	targetDSN := strings.TrimSpace(targetPGDSN)
	pgDSN := targetDSN
	if pgDSN == "" {
		var pgEnc string
		_ = store.DB().QueryRow(`SELECT pg_dsn_enc FROM teldrive_configs WHERE id = 1`).Scan(&pgEnc)
		if pgEnc == "" {
			return false, errors.New("已勾选恢复 PostgreSQL，但还原后的数据库中未找到 pg_dsn")
		}
		var err error
		pgDSN, err = store.Decrypt(pgEnc)
		if err != nil {
			return false, err
		}
	}

	pgRestoreBin := findPGToolFn("pg_restore", pgVer)
	if pgRestoreBin == "" {
		return false, errors.New("未找到 pg_restore，请先安装对应版本 postgresql-client")
	}

	args, env, err := parsePGConnArgs(pgDSN)
	if err != nil {
		return false, err
	}

	tmpDump, err := os.CreateTemp("", "vpshub-pgrestore-*.dump")
	if err != nil {
		return false, err
	}
	tmpPath := tmpDump.Name()
	defer os.Remove(tmpPath)
	if _, err := tmpDump.Write(dumpBytes); err != nil {
		_ = tmpDump.Close()
		return false, err
	}
	_ = tmpDump.Close()

	args = append(args, "--clean", "--if-exists", "--no-owner", "--no-acl", tmpPath)
	if targetDSN != "" {
		logFn(fmt.Sprintf("正在使用 %s 覆写还原至目标新库 PostgreSQL...", pgRestoreBin))
	} else {
		logFn(fmt.Sprintf("正在使用 %s 覆写还原外部 PostgreSQL...", pgRestoreBin))
	}

	if er, ok := runner.(sys.EnvRunner); ok {
		_, err = er.RunWithEnv(ctx, env, pgRestoreBin, args...)
	} else {
		_, err = runner.Run(ctx, pgRestoreBin, args...)
	}
	if err != nil {
		pw := extractDSNPassword(pgDSN)
		return false, fmt.Errorf("pg_restore 失败: %s", SanitizeSecrets(err.Error(), pw))
	}

	if targetDSN == "" {
		return false, nil
	}

	newPGVer := strings.TrimSpace(pgVer)
	probeCtx, probeCancel := context.WithTimeout(ctx, 5*time.Second)
	if detectedVer, _, pErr := probePGVersionFn(probeCtx, targetDSN); pErr == nil && strings.TrimSpace(detectedVer) != "" {
		newPGVer = strings.TrimSpace(detectedVer)
	}
	probeCancel()

	newEnc, err := store.Encrypt(targetDSN)
	if err != nil {
		return false, fmt.Errorf("加密目标 PostgreSQL DSN 失败: %w", err)
	}
	if _, err := store.DB().Exec(`
		INSERT INTO teldrive_configs (id, pg_dsn_enc, pg_version, updated_at)
		VALUES (1, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(id) DO UPDATE SET
			pg_dsn_enc = excluded.pg_dsn_enc,
			pg_version = CASE WHEN excluded.pg_version != '' THEN excluded.pg_version ELSE teldrive_configs.pg_version END,
			updated_at = CURRENT_TIMESTAMP
	`, newEnc, newPGVer); err != nil {
		return false, fmt.Errorf("更新 teldrive_configs 目标 PostgreSQL DSN 失败: %w", err)
	}

	teldriveUpdated := false
	if paths.TeldriveConfigPath != "" && fileExists(paths.TeldriveConfigPath) {
		if err := rewriteTeldriveConfigDatabaseURL(paths.TeldriveConfigPath, targetDSN); err != nil {
			return false, fmt.Errorf("重写 %s 中的 [database] url 失败: %w", paths.TeldriveConfigPath, err)
		}
		teldriveUpdated = true
		logFn("已将目标新库 DSN 更新至面板数据库与 " + paths.TeldriveConfigPath)
	} else {
		logFn("已将目标新库 DSN 加密更新至面板数据库")
	}
	return teldriveUpdated, nil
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
