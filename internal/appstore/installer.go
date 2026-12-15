package appstore

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/sys"
)

// LogPublisher emits real-time progress events (wired to SSEBroker).
type LogPublisher func(eventType, topic, message string)

// PreflightResult summarizes host readiness before installing resource- or kernel-gated software.
type PreflightResult struct {
	OK          bool     `json:"ok"`
	Slug        string   `json:"slug"`
	RAMMB       int64    `json:"ram_mb"`
	SwapMB      int64    `json:"swap_mb"`
	TotalMemMB  int64    `json:"total_mem_mb"`
	NeedSwap    bool     `json:"need_swap"`
	Kernel      string   `json:"kernel"`
	HasBTF      bool     `json:"has_btf"`
	IsContainer bool     `json:"is_container"`
	Reasons     []string `json:"reasons"`
}

// UpstreamUpdateInfo reports latest upstream version vs installed/snapshot versions.
type UpstreamUpdateInfo struct {
	Slug             string `json:"slug"`
	InstalledVersion string `json:"installed_version"`
	SnapshotVersion  string `json:"snapshot_version"`
	UpstreamVersion  string `json:"upstream_version"`
	HasUpdate        bool   `json:"has_update"`
}

// Installer orchestrates package preflight, installation, upgrades, rollback, and uninstall guardrails.
type Installer struct {
	paths         config.Paths
	store         *db.Store
	runner        sys.Runner
	client        *http.Client
	publish       LogPublisher
	fileExistsFn  func(string) bool
	phpBinPath    string
	phpRunDir     string
	procSwapsPath string
}

// NewInstaller constructs an Installer.
func NewInstaller(paths config.Paths, store *db.Store, runner sys.Runner, publish LogPublisher) *Installer {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	if publish == nil {
		publish = func(_, _, _ string) {}
	}
	return &Installer{
		paths:   paths,
		store:   store,
		runner:  runner,
		client:  &http.Client{Timeout: 5 * time.Minute},
		publish: publish,
	}
}

func (in *Installer) emit(slug, msg string) {
	in.publish("appstore_log", slug, msg)
}

// Preflight evaluates kernel, BTF, container, and 2 GB RAM+Swap requirements for slug.
func (in *Installer) Preflight(ctx context.Context, slug string) PreflightResult {
	info := sys.CollectHostInfo(ctx)
	res := PreflightResult{
		OK:          true,
		Slug:        slug,
		RAMMB:       info.TotalRAMMB,
		SwapMB:      info.TotalSwapMB,
		TotalMemMB:  info.TotalRAMMB + info.TotalSwapMB,
		Kernel:      info.KernelVersion,
		HasBTF:      info.HasBTF,
		IsContainer: info.IsContainer,
	}

	switch slug {
	case "dae":
		if !kernelAtLeast(info.KernelVersion, 5, 8) {
			res.OK = false
			res.Reasons = append(res.Reasons, fmt.Sprintf("内核版本过低 (%s)，dae eBPF 要求 Linux >= 5.8", info.KernelVersion))
		}
		if !info.HasBTF {
			res.OK = false
			res.Reasons = append(res.Reasons, "缺少 /sys/kernel/btf/vmlinux (内核未开启 CONFIG_DEBUG_INFO_BTF)")
		}
		if info.IsContainer {
			res.OK = false
			res.Reasons = append(res.Reasons, "检测到容器环境 (Docker/LXC)，无法加载宿主机 eBPF/tc 规则")
		}
	case "keepalive":
		if res.TotalMemMB < 2048 {
			res.OK = false
			res.NeedSwap = true
			res.Reasons = append(res.Reasons, fmt.Sprintf("当前物理内存 + Swap 仅 %d MB（不足 2048 MB），建议先一键创建 2 GB Swap", res.TotalMemMB))
		}
	}
	return res
}

func (in *Installer) baseDir() string {
	if in.paths.BaseDir != "" {
		return in.paths.BaseDir
	}
	return "/etc/vps-hub"
}

func (in *Installer) checkFileExists(path string) bool {
	if in.fileExistsFn != nil {
		return in.fileExistsFn(path)
	}
	_, err := os.Stat(path)
	return err == nil
}

func (in *Installer) phpBinaryPath() string {
	if in.phpBinPath != "" {
		return in.phpBinPath
	}
	return "/usr/local/bin/php-fpm8.3"
}

func (in *Installer) phpRuntimeDir() string {
	if in.phpRunDir != "" {
		return in.phpRunDir
	}
	return "/run/php"
}

func (in *Installer) swapsFilePath() string {
	if in.procSwapsPath != "" {
		return in.procSwapsPath
	}
	return "/proc/swaps"
}

// CreateSwap2GB creates and activates a 2 GB swapfile and persists it to /etc/fstab.
func (in *Installer) CreateSwap2GB(ctx context.Context) error {
	info := sys.CollectHostInfo(ctx)
	totalMem := info.TotalRAMMB + info.TotalSwapMB
	if totalMem >= 2048 {
		in.emit("system", fmt.Sprintf("当前物理内存 + Swap 已达 %d MB（>= 2048 MB），跳过创建", totalMem))
		return nil
	}

	swapPath := in.paths.SwapFilePath
	if swapPath == "" {
		swapPath = "/swapfile"
	}
	swapsBytes, _ := os.ReadFile(in.swapsFilePath())
	swapsText := string(swapsBytes)
	if strings.Contains(swapsText, swapPath) {
		if swapPath == "/swapfile" {
			swapPath = "/swapfile-vpshub"
			in.emit("system", fmt.Sprintf("检测到 /swapfile 已激活但总内存仍仅 %d MB（< 2048 MB），自动切换目标路径为 %s 创建 2 GB 补充 Swap", totalMem, swapPath))
		}
		if strings.Contains(swapsText, swapPath) {
			return fmt.Errorf("Swap 文件 %s 已在 /proc/swaps 中激活，但总内存仍不足 2048 MB（当前 %d MB）", swapPath, totalMem)
		}
	}

	in.emit("system", "正在分配 2 GB Swap 空间: "+swapPath)
	if _, err := in.runner.Run(ctx, "fallocate", "-l", "2G", swapPath); err != nil {
		in.emit("system", "fallocate 不可用，回退使用 dd 创建 2 GB Swap（约需数秒）...")
		if _, ddErr := in.runner.Run(ctx, "dd", "if=/dev/zero", "of="+swapPath, "bs=1M", "count=2048"); ddErr != nil {
			return fmt.Errorf("create swapfile: %w", ddErr)
		}
	}
	if err := os.Chmod(swapPath, 0600); err != nil {
		return fmt.Errorf("chmod swapfile: %w", err)
	}
	if _, err := in.runner.Run(ctx, "mkswap", swapPath); err != nil {
		return fmt.Errorf("mkswap: %w", err)
	}
	if _, err := in.runner.Run(ctx, "swapon", swapPath); err != nil {
		return fmt.Errorf("swapon: %w", err)
	}

	fstabData, err := os.ReadFile("/etc/fstab")
	if err == nil && !strings.Contains(string(fstabData), swapPath) {
		line := fmt.Sprintf("%s none swap sw 0 0\n", swapPath)
		f, oErr := os.OpenFile("/etc/fstab", os.O_APPEND|os.O_WRONLY, 0644)
		if oErr == nil {
			_, _ = f.WriteString(line)
			_ = f.Close()
		}
	}

	after := sys.CollectHostInfo(ctx)
	in.emit("system", fmt.Sprintf("2 GB Swap 创建并挂载成功（物理内存 %d MB + Swap %d MB = 共 %d MB）",
		after.TotalRAMMB, after.TotalSwapMB, after.TotalRAMMB+after.TotalSwapMB))
	return nil
}

// Install installs or upgrades slug using mode: "auto" (snapshot-first), "snapshot", or "upstream".
func (in *Installer) Install(ctx context.Context, slug, mode string) error {
	spec, ok := CatalogSpec(slug)
	if !ok {
		return fmt.Errorf("未知软件包: %s", slug)
	}
	if mode == "" {
		mode = "auto"
	}
	if mode == "upstream" && !spec.SupportsCheck {
		return fmt.Errorf("%s 为锁定版本或系统 APT 软件包，禁止自动追新上游最新版", spec.DisplayName)
	}

	pre := in.Preflight(ctx, slug)
	if !pre.OK {
		reason := strings.Join(pre.Reasons, "；")
		in.emit(slug, "环境预检未通过: "+reason)
		return errors.New(reason)
	}

	_ = setPackageState(in.store, slug, "installing", "", mode)
	in.emit(slug, fmt.Sprintf("开始安装 %s (策略=%s)...", spec.DisplayName, mode))

	var installedVer string
	var usedMethod string
	var err error

	switch slug {
	case "aria2":
		installedVer, err = in.installAria2APT(ctx)
		usedMethod = "apt"
	case "php83":
		installedVer, usedMethod, err = in.installPHP83Static(ctx, mode)
	case "keepalive":
		installedVer, err = in.installKeepaliveChromium(ctx)
		usedMethod = "apt"
	default:
		installedVer, usedMethod, err = in.installFromRegistry(ctx, spec, mode)
	}

	if err != nil {
		_ = setPackageState(in.store, slug, "failed", "", usedMethod)
		in.emit(slug, "安装失败: "+err.Error())
		return err
	}

	if err := setPackageState(in.store, slug, "installed", installedVer, usedMethod); err != nil {
		return err
	}
	in.emit(slug, fmt.Sprintf("%s 安装完成 (版本 %s, 来源 %s)", spec.DisplayName, installedVer, usedMethod))
	return nil
}

func (in *Installer) installFromRegistry(ctx context.Context, spec PackageCatalogSpec, mode string) (string, string, error) {
	mirror, _ := in.store.GetSettingOrDefault(config.SettingGitHubMirror, "")
	override, _ := GetRegistryOverride(in.store, spec.Slug)
	arch := hostGOARCH()

	var resolved *ResolvedDownload
	var err error

	if override.CustomRepo != "" || override.CustomTag != "" {
		repo := spec.Repo
		if override.CustomRepo != "" {
			repo = override.CustomRepo
		}
		tag := spec.PinnedVersion
		if tag == "" || tag == "snapshot" {
			tag = "latest"
		}
		if override.CustomTag != "" {
			tag = override.CustomTag
		}
		in.emit(spec.Slug, fmt.Sprintf("使用自定义 Registry (%s @ %s)...", repo, tag))
		resolved, err = ResolveFromUpstream(ctx, in.client, repo, spec.Slug, tag, arch, mirror)
		if err != nil {
			return "", "custom", err
		}
		resolved.Source = "custom"
	} else if mode == "upstream" {
		in.emit(spec.Slug, fmt.Sprintf("直连上游 GitHub Releases (%s latest)...", spec.Repo))
		resolved, err = ResolveFromUpstream(ctx, in.client, spec.Repo, spec.Slug, "latest", arch, mirror)
		if err != nil {
			return "", "upstream", err
		}
	} else {
		in.emit(spec.Slug, fmt.Sprintf("优先检查仓库快照 %s/%s...", config.DefaultSnapshotRepo, config.DefaultSnapshotTag))
		manifest, mErr := FetchSnapshotManifest(ctx, in.client, mirror)
		if mErr == nil {
			resolved, err = ResolveFromSnapshot(manifest, spec.Slug, arch, mirror)
		} else {
			err = mErr
		}
		if err != nil {
			if mode == "snapshot" {
				return "", "snapshot", fmt.Errorf("快照拉取失败: %w", err)
			}
			in.emit(spec.Slug, fmt.Sprintf("快照不可用 (%v)，平滑回退直连上游 %s...", err, spec.Repo))
			tag := spec.PinnedVersion
			if tag == "" || tag == "snapshot" {
				tag = "latest"
			}
			resolved, err = ResolveFromUpstream(ctx, in.client, spec.Repo, spec.Slug, tag, arch, mirror)
			if err != nil {
				return "", "upstream", err
			}
		}
	}

	tmpDir, err := os.MkdirTemp("", "vpshub-"+spec.Slug+"-*")
	if err != nil {
		return "", resolved.Source, err
	}
	defer os.RemoveAll(tmpDir)

	dlPath := filepath.Join(tmpDir, resolved.Filename)
	in.emit(spec.Slug, fmt.Sprintf("正在下载 %s (%s)...", resolved.Filename, resolved.Version))
	gotSHA, err := DownloadAndVerifyFile(ctx, in.client, resolved.URL, dlPath, resolved.ExpectedSHA256, resolved.ExpectedSHA512)
	if err != nil {
		return "", resolved.Source, err
	}
	in.emit(spec.Slug, fmt.Sprintf("SHA-256 校验通过: %s", gotSHA))

	if err := in.deployArchiveOrBinary(ctx, spec.Slug, dlPath, tmpDir); err != nil {
		return "", resolved.Source, err
	}
	return resolved.Version, resolved.Source, nil
}

func (in *Installer) deployArchiveOrBinary(ctx context.Context, slug, dlPath, tmpDir string) error {
	sd := sys.NewSystemdManager(in.runner)

	switch slug {
	case "xray":
		_ = sd.Stop(ctx, "xray")
		if err := ExtractZipFiles(dlPath, map[string]string{
			"xray":        "/usr/local/bin/xray",
			"geoip.dat":   "/usr/local/share/xray/geoip.dat",
			"geosite.dat": "/usr/local/share/xray/geosite.dat",
		}); err != nil {
			return err
		}
		_ = os.Chmod("/usr/local/bin/xray", 0755)
		_ = sd.Start(ctx, "xray")

	case "caddy":
		_ = sd.Stop(ctx, "caddy")
		if err := ExtractTarGzBinary(dlPath, "caddy", "/usr/local/bin/caddy"); err != nil {
			return err
		}
		_ = os.Chmod("/usr/local/bin/caddy", 0755)
		_ = sd.Start(ctx, "caddy")

	case "hysteria":
		_ = sd.Stop(ctx, "hysteria-server")
		if err := copyFileWithMode(dlPath, "/usr/local/bin/hysteria", 0755); err != nil {
			return err
		}
		_ = os.MkdirAll("/etc/hysteria", 0755)
		unitPath := filepath.Join(in.paths.SystemdDir, "hysteria-server.service")
		if err := sd.WriteUnitFile(ctx, unitPath, hysteriaUnitTemplate()); err != nil {
			return err
		}

	case "dae":
		_ = sd.Stop(ctx, "dae")
		if err := extractDaeBinaryFromZip(dlPath, "/usr/local/bin/dae"); err != nil {
			return err
		}
		_ = os.MkdirAll(filepath.Dir(in.paths.DaeConfigPath), 0755)
		_ = os.MkdirAll(filepath.Dir(in.paths.DaeGeoIPPath), 0755)
		unitPath := filepath.Join(in.paths.SystemdDir, "dae.service")
		if err := sd.WriteUnitFile(ctx, unitPath, daeUnitTemplate(in.paths.DaeConfigPath)); err != nil {
			return err
		}

	case "openlist":
		_ = sd.Stop(ctx, "openlist")
		if err := ExtractTarGzBinary(dlPath, "openlist", "/usr/local/bin/openlist"); err != nil {
			return err
		}
		_ = os.MkdirAll(in.paths.OpenListDataDir, 0755)
		unitPath := filepath.Join(in.paths.SystemdDir, "openlist.service")
		if err := sd.WriteUnitFile(ctx, unitPath, openlistUnitTemplate(in.paths.OpenListDataDir)); err != nil {
			return err
		}
		_ = sd.Enable(ctx, "openlist")
		_ = sd.Start(ctx, "openlist")

	case "teldrive":
		_ = sd.Stop(ctx, "teldrive")
		if err := ExtractTarGzBinary(dlPath, "teldrive", "/usr/local/bin/teldrive"); err != nil {
			return err
		}
		_ = os.MkdirAll(filepath.Dir(in.paths.TeldriveConfigPath), 0750)
		unitPath := filepath.Join(in.paths.SystemdDir, "teldrive.service")
		if err := sd.WriteUnitFile(ctx, unitPath, teldriveUnitTemplate(in.paths.TeldriveConfigPath)); err != nil {
			return err
		}

	case "rclone":
		sdDir := in.paths.SystemdDir
		if sdDir == "" {
			sdDir = "/etc/systemd/system"
		}
		unitPath := filepath.Join(sdDir, "rclone-webdav.service")
		unitExists := in.checkFileExists(unitPath)
		if unitExists {
			_ = sd.Stop(ctx, "rclone-webdav")
		}
		if strings.HasSuffix(dlPath, ".zip") {
			if err := ExtractZipFiles(dlPath, map[string]string{"rclone": "/usr/local/bin/rclone"}); err != nil {
				return err
			}
		} else {
			if err := ExtractTarGzBinary(dlPath, "rclone", "/usr/local/bin/rclone"); err != nil {
				return err
			}
		}
		_ = os.Chmod("/usr/local/bin/rclone", 0755)
		if unitExists {
			_ = sd.Restart(ctx, "rclone-webdav")
			in.emit("rclone", "已重启 rclone-webdav.service")
		} else {
			in.emit("rclone", "rclone-webdav.service 尚未创建，跳过重启（等待 Teldrive 阶段 2 配置后启动）")
		}

	case "acme":
		unpackDir := filepath.Join(tmpDir, "acme-src")
		if err := ExtractTarGzToDir(dlPath, unpackDir); err != nil {
			return err
		}
		matches, _ := filepath.Glob(filepath.Join(unpackDir, "*", "acme.sh"))
		if len(matches) == 0 {
			return errors.New("acme.sh entrypoint not found inside archive")
		}
		scriptPath := matches[0]
		_ = os.Chmod(scriptPath, 0755)
		srcDir := filepath.Dir(scriptPath)
		installArgs := []string{"--install", "--home", "/root/.acme.sh", "--nocron"}
		var err error
		if dr, ok := in.runner.(sys.DirRunner); ok {
			_, err = dr.RunInDir(ctx, srcDir, "./acme.sh", installArgs...)
		} else {
			_, err = in.runner.Run(ctx, scriptPath, installArgs...)
		}
		if err != nil {
			return fmt.Errorf("install acme.sh: %w", err)
		}
		if !in.checkFileExists("/root/.acme.sh/acme.sh") {
			return errors.New("acme.sh 安装命令执行完成，但未检测到 /root/.acme.sh/acme.sh")
		}
	}
	return nil
}

func (in *Installer) installPHP83Static(ctx context.Context, _ string) (string, string, error) {
	override, _ := GetRegistryOverride(in.store, "php83")
	mirror, _ := in.store.GetSettingOrDefault(config.SettingGitHubMirror, "")
	arch := hostGOARCH()

	var tarURL, expectedSHA, usedMethod string
	if override.StaticTarURL != "" {
		in.emit("php83", "使用自定义静态 PHP 8.3 FPM 包...")
		tarURL = override.StaticTarURL
		expectedSHA = override.StaticSHA256
		usedMethod = "custom_static"
	} else {
		in.emit("php83", fmt.Sprintf("从仓库快照 %s/%s 拉取静态 PHP 8.3 FPM...", config.DefaultSnapshotRepo, config.DefaultSnapshotTag))
		manifest, mErr := FetchSnapshotManifest(ctx, in.client, mirror)
		if mErr != nil {
			return "", "snapshot", fmt.Errorf("获取仓库快照清单失败（%v），请先在 GitHub Actions 运行一次 Sync Dependency Snapshot 以打包 PHP 8.3 静态二进制（本面板已彻底禁用 APT 安装 PHP）", mErr)
		}
		resolved, rErr := ResolveFromSnapshot(manifest, "php83", arch, mirror)
		if rErr != nil {
			return "", "snapshot", fmt.Errorf("仓库快照中尚未同步 php83（%v），请先在 GitHub Actions 运行一次 Sync Dependency Snapshot", rErr)
		}
		tarURL = resolved.URL
		expectedSHA = resolved.ExpectedSHA256
		usedMethod = "snapshot"
	}

	tmpDir, err := os.MkdirTemp("", "vpshub-php83-*")
	if err != nil {
		return "", usedMethod, err
	}
	defer os.RemoveAll(tmpDir)

	dlPath := filepath.Join(tmpDir, "php83-fpm.tar.gz")
	in.emit("php83", "正在下载静态 PHP 8.3 FPM 包...")
	gotSHA, err := DownloadAndVerifyFile(ctx, in.client, tarURL, dlPath, expectedSHA, "")
	if err != nil {
		return "", usedMethod, err
	}
	if gotSHA != "" {
		in.emit("php83", fmt.Sprintf("SHA-256 校验通过: %s", gotSHA))
	}

	sd := sys.NewSystemdManager(in.runner)
	_ = sd.Stop(ctx, "php8.3-fpm")

	binPath := in.phpBinaryPath()
	if err := ExtractTarGzBinary(dlPath, "php-fpm", binPath); err != nil {
		return "", usedMethod, err
	}
	_ = os.Chmod(binPath, 0755)

	phpDir := filepath.Join(in.baseDir(), "php")
	if err := os.MkdirAll(phpDir, 0755); err != nil {
		return "", usedMethod, fmt.Errorf("create php config dir: %w", err)
	}
	if err := os.MkdirAll(in.phpRuntimeDir(), 0755); err != nil {
		return "", usedMethod, fmt.Errorf("create php runtime dir: %w", err)
	}

	if err := os.WriteFile(filepath.Join(phpDir, "php.ini"), []byte(buildPHPIni()), 0644); err != nil {
		return "", usedMethod, fmt.Errorf("write php.ini: %w", err)
	}
	fpmUser, fpmGroup := detectPHPFPMUserGroup("/etc/passwd", "/etc/group")
	if err := os.WriteFile(filepath.Join(phpDir, "php-fpm.conf"), []byte(buildPHPFPMConf(fpmUser, fpmGroup)), 0644); err != nil {
		return "", usedMethod, fmt.Errorf("write php-fpm.conf: %w", err)
	}

	if err := sd.WriteUnitFile(ctx, filepath.Join(in.paths.SystemdDir, "php8.3-fpm.service"), phpStaticUnitTemplate()); err != nil {
		return "", usedMethod, err
	}
	_ = sd.Enable(ctx, "php8.3-fpm")
	if err := sd.Restart(ctx, "php8.3-fpm"); err != nil {
		return "", usedMethod, fmt.Errorf("restart php8.3-fpm: %w", err)
	}
	return detectBinaryVersion(ctx, "php83", binPath), usedMethod, nil
}

func buildPHPIni() string {
	return `[PHP]
memory_limit = 128M
upload_max_filesize = 64M
post_max_size = 64M
max_execution_time = 60
cgi.fix_pathinfo = 0
date.timezone = UTC

[opcache]
opcache.enable = 1
opcache.memory_consumption = 64
`
}

func buildPHPFPMConf(user, group string) string {
	if user == "" {
		user = "nobody"
	}
	if group == "" {
		group = "nobody"
	}
	return fmt.Sprintf(`[global]
pid = /run/vps-hub/php8.3-fpm.pid
error_log = /var/log/vps-hub-php8.3-fpm.log
daemonize = no

[www]
user = %s
group = %s
listen = /run/php/php8.3-fpm.sock
listen.mode = 0666
pm = ondemand
pm.max_children = 8
pm.process_idle_timeout = 30s
pm.max_requests = 500
clear_env = no
`, user, group)
}

func detectPHPFPMUserGroup(passwdPath, groupPath string) (string, string) {
	users := parseSystemNames(passwdPath)
	groups := parseSystemNames(groupPath)
	if users["www-data"] && groups["www-data"] {
		return "www-data", "www-data"
	}
	if groups["nogroup"] {
		return "nobody", "nogroup"
	}
	return "nobody", "nobody"
}

func parseSystemNames(path string) map[string]bool {
	out := make(map[string]bool)
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, ':'); idx > 0 {
			out[line[:idx]] = true
		}
	}
	return out
}

func (in *Installer) installAria2APT(ctx context.Context) (string, error) {
	in.emit("aria2", "通过系统 APT 安装 aria2...")
	if _, err := in.runner.Run(ctx, "apt-get", "update", "-qq"); err != nil {
		return "", err
	}
	if _, err := in.runner.Run(ctx, "apt-get", "install", "-y", "aria2"); err != nil {
		return "", err
	}
	if _, err := EnsureAria2Initialized(in.paths, in.store); err != nil {
		return "", err
	}
	sd := sys.NewSystemdManager(in.runner)
	if err := sd.WriteUnitFile(ctx, filepath.Join(in.paths.SystemdDir, "aria2.service"), aria2UnitTemplate(in.paths.Aria2ConfigPath)); err != nil {
		return "", err
	}
	_ = sd.Enable(ctx, "aria2")
	_ = sd.Start(ctx, "aria2")
	return detectBinaryVersion(ctx, "aria2", "/usr/bin/aria2c"), nil
}

func (in *Installer) installKeepaliveChromium(ctx context.Context) (string, error) {
	osID, _ := readOSReleaseIDAndCodename()
	in.emit("keepalive", fmt.Sprintf("准备安装宿主机 Chromium + 中文字体 (OS=%s)...", osID))
	if _, err := in.runner.Run(ctx, "apt-get", "update", "-qq"); err != nil {
		return "", err
	}
	if osID == "ubuntu" {
		in.emit("keepalive", "Ubuntu 环境启用 ppa:xtradeb/apps 原生 .deb（避开 Snap）...")
		_, _ = in.runner.Run(ctx, "apt-get", "install", "-y", "-qq", "software-properties-common")
		if _, err := in.runner.Run(ctx, "add-apt-repository", "-y", "ppa:xtradeb/apps"); err != nil {
			return "", fmt.Errorf("add ppa:xtradeb/apps: %w", err)
		}
		pin := "Package: chromium*\nPin: release o=LP-PPA-xtradeb-apps\nPin-Priority: 1001\n"
		_ = os.WriteFile("/etc/apt/preferences.d/xtradeb-chromium", []byte(pin), 0644)
		if _, err := in.runner.Run(ctx, "apt-get", "update", "-qq"); err != nil {
			return "", err
		}
	}
	if _, err := in.runner.Run(ctx, "apt-get", "install", "-y", "chromium", "fonts-noto-cjk"); err != nil {
		return "", err
	}
	bin := "/usr/bin/chromium"
	if !sys.CommandExists(bin) && sys.CommandExists("/usr/bin/chromium-browser") {
		bin = "/usr/bin/chromium-browser"
	}
	return detectBinaryVersion(ctx, "keepalive", bin), nil
}

// CheckAllUpstreamUpdates checks upstream GitHub latest tags for the 6 unpinned packages.
func (in *Installer) CheckAllUpstreamUpdates(ctx context.Context) ([]UpstreamUpdateInfo, error) {
	mirror, _ := in.store.GetSettingOrDefault(config.SettingGitHubMirror, "")
	manifest, _ := FetchSnapshotManifest(ctx, in.client, mirror)
	snapMap := make(map[string]string)
	if manifest != nil {
		for _, p := range manifest.Packages {
			snapMap[p.Slug] = p.Version
		}
	}

	views, err := ListPackages(ctx, in.store, in.runner, manifest)
	if err != nil {
		return nil, err
	}

	var out []UpstreamUpdateInfo
	for _, v := range views {
		if !v.SupportsUpgrade {
			continue
		}
		rel, rErr := FetchUpstreamRelease(ctx, in.client, v.Repo, "latest")
		if rErr != nil {
			continue
		}
		hasUpdate := v.InstalledVersion != "" && rel.TagName != "" && v.InstalledVersion != rel.TagName
		out = append(out, UpstreamUpdateInfo{
			Slug:             v.Slug,
			InstalledVersion: v.InstalledVersion,
			SnapshotVersion:  snapMap[v.Slug],
			UpstreamVersion:  rel.TagName,
			HasUpdate:        hasUpdate,
		})
	}
	return out, nil
}

// Uninstall removes slug after enforcing lock, PHP site, Hy2 NAT, and dae service guardrails.
func (in *Installer) Uninstall(ctx context.Context, slug string) error {
	spec, ok := CatalogSpec(slug)
	if !ok {
		return fmt.Errorf("未知软件包: %s", slug)
	}
	if spec.IsLocked {
		return fmt.Errorf("%s 为系统核心底座，已锁定禁止卸载", spec.DisplayName)
	}

	if slug == "php83" {
		var phpSiteCount int
		if err := in.store.DB().QueryRow(`SELECT COUNT(*) FROM sites WHERE site_type = 'php'`).Scan(&phpSiteCount); err == nil && phpSiteCount > 0 {
			return fmt.Errorf("当前存在 %d 个 PHP 站点正在引用 PHP 8.3，请先在「网站管理」删除或迁移对应站点后再卸载", phpSiteCount)
		}
	}

	in.emit(slug, fmt.Sprintf("开始卸载 %s...", spec.DisplayName))
	sd := sys.NewSystemdManager(in.runner)
	if spec.ServiceName != "" {
		_ = sd.Stop(ctx, spec.ServiceName)
		_ = sd.Disable(ctx, spec.ServiceName)
	}

	switch slug {
	case "hysteria":
		in.cleanupHysteriaPortHopping(ctx)
		if in.store != nil {
			_, _ = in.store.DB().Exec(`UPDATE hysteria_config SET enabled = 0, updated_at = CURRENT_TIMESTAMP WHERE id = 1`)
		}
		_ = os.Remove("/usr/local/bin/hysteria")
		_ = os.Remove(filepath.Join(in.paths.SystemdDir, "hysteria-server.service"))
	case "dae":
		in.cleanupDaeNetwork(ctx)
		if in.store != nil {
			_, _ = in.store.DB().Exec(`UPDATE dae_config SET enabled = 0, updated_at = CURRENT_TIMESTAMP WHERE id = 1`)
		}
		_ = os.Remove("/usr/local/bin/dae")
		_ = os.Remove(filepath.Join(in.paths.SystemdDir, "dae.service"))
	case "teldrive":
		_ = sd.Stop(ctx, "rclone-webdav")
		_ = sd.Disable(ctx, "rclone-webdav")
		_ = os.Remove("/usr/local/bin/teldrive")
		_ = os.Remove(filepath.Join(in.paths.SystemdDir, "teldrive.service"))
	case "rclone":
		_ = os.Remove("/usr/local/bin/rclone")
		_ = os.Remove(filepath.Join(in.paths.SystemdDir, "rclone-webdav.service"))
	case "openlist":
		_ = os.Remove("/usr/local/bin/openlist")
		_ = os.Remove(filepath.Join(in.paths.SystemdDir, "openlist.service"))
	case "acme":
		_ = os.RemoveAll("/root/.acme.sh")
	case "php83":
		_ = os.Remove(in.phpBinaryPath())
		_ = os.Remove(filepath.Join(in.paths.SystemdDir, "php8.3-fpm.service"))
		_ = os.RemoveAll(filepath.Join(in.baseDir(), "php"))
	case "aria2":
		_, _ = in.runner.Run(ctx, "apt-get", "remove", "-y", "aria2")
		_ = os.Remove(filepath.Join(in.paths.SystemdDir, "aria2.service"))
	case "keepalive":
		_, _ = in.runner.Run(ctx, "apt-get", "remove", "-y", "chromium")
	}

	_ = sd.DaemonReload(ctx)
	if err := setPackageState(in.store, slug, "not_installed", "", spec.InstallMethod); err != nil {
		return err
	}
	in.emit(slug, fmt.Sprintf("%s 已安全卸载", spec.DisplayName))
	return nil
}

func (in *Installer) cleanupHysteriaPortHopping(ctx context.Context) {
	var hopPorts string
	if in.store != nil {
		_ = in.store.DB().QueryRow(`SELECT hop_ports FROM hysteria_config WHERE id = 1`).Scan(&hopPorts)
	}
	portRange := parseHopPortRangeColon(hopPorts)
	for _, bin := range []string{"iptables", "ip6tables"} {
		if !sys.CommandExists(bin) {
			continue
		}
		_, _ = in.runner.Run(ctx, bin, "-t", "nat", "-D", "PREROUTING", "-j", "VPSHUB_HY2_HOP")
		_, _ = in.runner.Run(ctx, bin, "-t", "nat", "-F", "VPSHUB_HY2_HOP")
		_, _ = in.runner.Run(ctx, bin, "-t", "nat", "-X", "VPSHUB_HY2_HOP")
		if portRange != "" {
			_, _ = in.runner.Run(ctx, bin, "-D", "VPSHUB_IN", "-p", "udp", "--dport", portRange, "-j", "ACCEPT")
		}
	}
	if sys.CommandExists("netfilter-persistent") {
		_, _ = in.runner.Run(ctx, "netfilter-persistent", "save")
	}
	in.emit("hysteria", "已清理防火墙 VPSHUB_HY2_HOP 端口跳跃规则")
}

func parseHopPortRangeColon(spec string) string {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return ""
	}
	spec = strings.ReplaceAll(spec, ":", "-")
	parts := strings.Split(spec, "-")
	if len(parts) != 2 {
		return ""
	}
	s, e1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	e, e2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if e1 != nil || e2 != nil || s < 1 || e > 65535 || s >= e {
		return ""
	}
	return fmt.Sprintf("%d:%d", s, e)
}

func (in *Installer) cleanupDaeNetwork(ctx context.Context) {
	if iface := sys.DetectDefaultInterface(); iface != "" && sys.CommandExists("tc") {
		_, _ = in.runner.Run(ctx, "tc", "qdisc", "del", "dev", iface, "clsact")
	}
	in.emit("dae", "已停止 dae 服务并清理 tc/eBPF 挂载状态")
}

// ServiceAction controls a package's systemd lifecycle ("start", "stop", "restart", "reload").
func (in *Installer) ServiceAction(ctx context.Context, slug, action string) error {
	spec, ok := CatalogSpec(slug)
	if !ok || spec.ServiceName == "" {
		return fmt.Errorf("%s 无关联的 systemd 服务", slug)
	}
	if action == "stop" && (slug == "xray" || slug == "caddy") && in.store != nil {
		migratedStr, _ := in.store.GetSettingOrDefault(config.SettingPanelMigrated443, "false")
		if migratedStr == "true" || migratedStr == "1" {
			return errors.New("面板已迁移至 443 端口，禁止停止核心底座组件（否则将导致控制面板断联），请使用重启或重载")
		}
	}
	sd := sys.NewSystemdManager(in.runner)
	switch action {
	case "start":
		return sd.Start(ctx, spec.ServiceName)
	case "stop":
		return sd.Stop(ctx, spec.ServiceName)
	case "restart":
		return sd.Restart(ctx, spec.ServiceName)
	case "reload":
		return sd.Reload(ctx, spec.ServiceName)
	default:
		return fmt.Errorf("不支持的服务动作: %s", action)
	}
}

// ServiceLogs returns recent journalctl output for slug.
func (in *Installer) ServiceLogs(ctx context.Context, slug string, lines int) (string, error) {
	spec, ok := CatalogSpec(slug)
	if !ok || spec.ServiceName == "" {
		return "", fmt.Errorf("%s 无关联服务日志", slug)
	}
	sd := sys.NewSystemdManager(in.runner)
	return sd.Journal(ctx, spec.ServiceName, lines)
}

func extractDaeBinaryFromZip(zipPath, destPath string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()

	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := filepath.Base(f.Name)
		if base == "dae" || strings.HasPrefix(base, "dae-linux-") {
			if err := os.MkdirAll(filepath.Dir(destPath), 0755); err != nil {
				return err
			}
			rc, err := f.Open()
			if err != nil {
				return err
			}
			out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
			if err != nil {
				_ = rc.Close()
				return err
			}
			_, copyErr := io.Copy(out, io.LimitReader(rc, 256<<20))
			closeErr := out.Close()
			_ = rc.Close()
			if copyErr != nil {
				return copyErr
			}
			return closeErr
		}
	}
	return errors.New("dae binary not found inside zip archive")
}

func copyFileWithMode(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	inFile, err := os.Open(src)
	if err != nil {
		return err
	}
	defer inFile.Close()

	outFile, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(outFile, inFile)
	closeErr := outFile.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func kernelAtLeast(kernel string, minMajor, minMinor int) bool {
	if kernel == "" {
		return false
	}
	core := strings.SplitN(kernel, "-", 2)[0]
	parts := strings.Split(core, ".")
	if len(parts) < 2 {
		return false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return maj > minMajor || (maj == minMajor && min >= minMinor)
}

func readOSReleaseIDAndCodename() (id, codename string) {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "ID=") {
			id = strings.ToLower(strings.Trim(strings.TrimPrefix(line, "ID="), `"'`))
		}
		if strings.HasPrefix(line, "VERSION_CODENAME=") {
			codename = strings.ToLower(strings.Trim(strings.TrimPrefix(line, "VERSION_CODENAME="), `"'`))
		}
	}
	return id, codename
}

func detectBinaryVersion(ctx context.Context, slug, bin string) string {
	runner := sys.ExecRunner{}
	var args []string
	switch slug {
	case "xray":
		args = []string{"version"}
	case "caddy":
		args = []string{"version"}
	case "hysteria":
		args = []string{"version"}
	case "dae":
		args = []string{"--version"}
	case "teldrive":
		args = []string{"version"}
	case "rclone":
		args = []string{"version"}
	case "openlist":
		args = []string{"version"}
	case "acme":
		args = []string{"--version"}
	case "php83":
		args = []string{"-v"}
	case "aria2":
		args = []string{"--version"}
	case "keepalive":
		args = []string{"--version"}
	default:
		return "installed"
	}
	res, err := runner.Run(ctx, bin, args...)
	if err != nil {
		return "installed"
	}
	first := strings.TrimSpace(strings.SplitN(res.Stdout, "\n", 2)[0])
	if first == "" {
		return "installed"
	}
	if len(first) > 48 {
		first = first[:48]
	}
	return first
}

func hysteriaUnitTemplate() string {
	return `[Unit]
Description=Hysteria 2 Server (Managed by VPS Hub)
After=network.target nss-lookup.target

[Service]
Type=simple
User=root
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
OOMScoreAdjust=-500
ExecStart=/usr/local/bin/hysteria server -c /etc/hysteria/config.yaml
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`
}

func daeUnitTemplate(cfgPath string) string {
	return fmt.Sprintf(`[Unit]
Description=dae Transparent Proxy (Managed by VPS Hub)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
OOMScoreAdjust=-500
LimitNPROC=4096
LimitNOFILE=1048576
ExecStart=/usr/local/bin/dae run --disable-timestamp -c %s
ExecReload=/usr/local/bin/dae reload $MAINPID
Restart=on-abnormal
RestartSec=3s

[Install]
WantedBy=multi-user.target
`, cfgPath)
}

func openlistUnitTemplate(dataDir string) string {
	return fmt.Sprintf(`[Unit]
Description=OpenList Drive Service (Managed by VPS Hub)
After=network-online.target

[Service]
Type=simple
User=root
OOMScoreAdjust=-500
ExecStart=/usr/local/bin/openlist server --data %s
Restart=on-failure
RestartSec=3s

[Install]
WantedBy=multi-user.target
`, dataDir)
}

func teldriveUnitTemplate(cfgPath string) string {
	return fmt.Sprintf(`[Unit]
Description=Teldrive 2.0 Service (Managed by VPS Hub)
After=network-online.target

[Service]
Type=simple
User=root
OOMScoreAdjust=-500
ExecStart=/usr/local/bin/teldrive run -c %s
Restart=on-failure
RestartSec=3s

[Install]
WantedBy=multi-user.target
`, cfgPath)
}

func phpStaticUnitTemplate() string {
	return `[Unit]
Description=PHP 8.3 FPM Static Service (Managed by VPS Hub)
After=network.target

[Service]
Type=simple
User=root
RuntimeDirectory=php vps-hub
RuntimeDirectoryMode=0755
OOMScoreAdjust=-500
ExecStart=/usr/local/bin/php-fpm8.3 -F -y /etc/vps-hub/php/php-fpm.conf -c /etc/vps-hub/php/php.ini
Restart=on-failure
RestartSec=3s

[Install]
WantedBy=multi-user.target
`
}

func aria2UnitTemplate(cfgPath string) string {
	return fmt.Sprintf(`[Unit]
Description=Aria2 Download Daemon (Managed by VPS Hub)
After=network-online.target

[Service]
Type=simple
User=root
OOMScoreAdjust=-500
ExecStart=/usr/bin/aria2c --conf-path=%s
Restart=on-failure
RestartSec=3s

[Install]
WantedBy=multi-user.target
`, cfgPath)
}

// EnsureRandomHex32 exposes 32-byte hex key generation for Teldrive signing/data/encryption keys.
func EnsureRandomHex32() (string, error) {
	return crypto.RandomHex(32)
}
