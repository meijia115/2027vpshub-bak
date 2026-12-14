package webmgr

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/sys"
)

// Site represents a row in the sites table enriched with cross-module reference flags.
type Site struct {
	ID                int64     `json:"id"`
	Domain            string    `json:"domain"`
	SiteType          string    `json:"site_type"` // "static", "php", "proxy", "panel"
	RootPath          string    `json:"root_path"`
	UpstreamURL       string    `json:"upstream_url"`
	PHPFpmSock        string    `json:"php_fpm_sock"`
	CertDomain        string    `json:"cert_domain"`
	ExtraCaddySnippet string    `json:"extra_caddy_snippet"`
	IsPanel           bool      `json:"is_panel"`
	Enabled           bool      `json:"enabled"`
	XrayReferenced    bool      `json:"xray_referenced"`
	Hy2Referenced     bool      `json:"hy2_referenced"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// SiteInput holds validated payload fields for creating or updating a site.
type SiteInput struct {
	Domain            string `json:"domain"`
	SiteType          string `json:"site_type"`
	RootPath          string `json:"root_path"`
	UpstreamURL       string `json:"upstream_url"`
	PHPFpmSock        string `json:"php_fpm_sock"`
	CertDomain        string `json:"cert_domain"`
	ExtraCaddySnippet string `json:"extra_caddy_snippet"`
	Enabled           bool   `json:"enabled"`
}

// QuickProxyPreset offers one-click local service reverse proxy targets.
type QuickProxyPreset struct {
	Slug        string `json:"slug"`
	Label       string `json:"label"`
	UpstreamURL string `json:"upstream_url"`
}

var domainRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)

// ValidateDomain verifies domain is a strict non-wildcard FQDN.
func ValidateDomain(domain string) error {
	d := strings.TrimSpace(domain)
	if d == "" || len(d) > 253 {
		return errors.New("域名不能为空或超过 253 字符")
	}
	if strings.Contains(d, "*") {
		return errors.New("网站域名禁止使用通配符 *")
	}
	if !domainRe.MatchString(d) {
		return fmt.Errorf("无效域名格式: %s", d)
	}
	return nil
}

// ListSites returns all managed sites annotated with Xray Reality and Hysteria 2 reference badges.
func ListSites(store *db.Store) ([]Site, error) {
	sites, err := loadRawSites(store)
	if err != nil {
		return nil, err
	}

	var xraySiteID sql.NullInt64
	_ = store.DB().QueryRow(`SELECT reality_target_site_id FROM xray_config WHERE id = 1`).Scan(&xraySiteID)

	var hy2CertDomain string
	_ = store.DB().QueryRow(`SELECT cert_domain FROM hysteria_config WHERE id = 1`).Scan(&hy2CertDomain)

	for i := range sites {
		if xraySiteID.Valid && sites[i].ID == xraySiteID.Int64 {
			sites[i].XrayReferenced = true
		}
		if hy2CertDomain != "" && (hy2CertDomain == sites[i].Domain || (sites[i].CertDomain != "" && hy2CertDomain == sites[i].CertDomain)) {
			sites[i].Hy2Referenced = true
		}
	}
	return sites, nil
}

func loadRawSites(store *db.Store) ([]Site, error) {
	rows, err := store.DB().Query(`
		SELECT id, domain, site_type, root_path, upstream_url, php_fpm_sock,
		       cert_domain, extra_caddy_snippet, is_panel, enabled, created_at, updated_at
		FROM sites
		ORDER BY is_panel DESC, id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("query sites: %w", err)
	}
	defer rows.Close()

	var out []Site
	for rows.Next() {
		var s Site
		var isPanel, enabled int
		if err := rows.Scan(&s.ID, &s.Domain, &s.SiteType, &s.RootPath, &s.UpstreamURL, &s.PHPFpmSock,
			&s.CertDomain, &s.ExtraCaddySnippet, &isPanel, &enabled, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan site: %w", err)
		}
		s.IsPanel = isPanel == 1
		s.Enabled = enabled == 1
		out = append(out, s)
	}
	return out, rows.Err()
}

// CreateSite validates, persists, prepares webroot if needed, and atomically applies Caddyfile.
func CreateSite(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, in SiteInput) (*Site, error) {
	norm, err := normalizeAndValidateSiteInput(store, in, false)
	if err != nil {
		return nil, err
	}
	if norm.SiteType == "static" || norm.SiteType == "php" {
		if err := ensureSiteWebroot(norm.RootPath, norm.Domain, norm.SiteType); err != nil {
			return nil, err
		}
	}

	enabledInt := 0
	if norm.Enabled {
		enabledInt = 1
	}
	res, err := store.DB().Exec(`
		INSERT INTO sites (domain, site_type, root_path, upstream_url, php_fpm_sock, cert_domain, extra_caddy_snippet, is_panel, enabled)
		VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
	`, norm.Domain, norm.SiteType, norm.RootPath, norm.UpstreamURL, norm.PHPFpmSock, norm.CertDomain, norm.ExtraCaddySnippet, enabledInt)
	if err != nil {
		return nil, fmt.Errorf("保存站点失败: %w", err)
	}
	id, _ := res.LastInsertId()

	if _, syncErr := SyncCaddyfile(ctx, paths, store, runner); syncErr != nil {
		_, _ = store.DB().Exec(`DELETE FROM sites WHERE id = ?`, id)
		return nil, fmt.Errorf("Caddy 配置校验或重载失败，已回滚站点创建: %w", syncErr)
	}

	return getSiteByID(store, id)
}

// UpdateSite updates an existing site and atomically reloads Caddy (rolling back DB row on Caddy failure).
func UpdateSite(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, id int64, in SiteInput) (*Site, error) {
	oldSite, err := getSiteByID(store, id)
	if err != nil {
		return nil, err
	}
	if oldSite == nil {
		return nil, errors.New("站点不存在")
	}

	if oldSite.IsPanel {
		in.Domain = oldSite.Domain
		in.SiteType = "panel"
		in.UpstreamURL = oldSite.UpstreamURL
	}

	norm, err := normalizeAndValidateSiteInput(store, in, oldSite.IsPanel)
	if err != nil {
		return nil, err
	}
	if norm.SiteType == "static" || norm.SiteType == "php" {
		if err := ensureSiteWebroot(norm.RootPath, norm.Domain, norm.SiteType); err != nil {
			return nil, err
		}
	}

	enabledInt := 0
	if norm.Enabled {
		enabledInt = 1
	}
	_, err = store.DB().Exec(`
		UPDATE sites
		SET domain = ?, site_type = ?, root_path = ?, upstream_url = ?, php_fpm_sock = ?,
		    cert_domain = ?, extra_caddy_snippet = ?, enabled = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, norm.Domain, norm.SiteType, norm.RootPath, norm.UpstreamURL, norm.PHPFpmSock, norm.CertDomain, norm.ExtraCaddySnippet, enabledInt, id)
	if err != nil {
		return nil, fmt.Errorf("更新站点失败: %w", err)
	}

	if _, syncErr := SyncCaddyfile(ctx, paths, store, runner); syncErr != nil {
		oldEnabled := 0
		if oldSite.Enabled {
			oldEnabled = 1
		}
		_, _ = store.DB().Exec(`
			UPDATE sites
			SET domain = ?, site_type = ?, root_path = ?, upstream_url = ?, php_fpm_sock = ?,
			    cert_domain = ?, extra_caddy_snippet = ?, enabled = ?
			WHERE id = ?
		`, oldSite.Domain, oldSite.SiteType, oldSite.RootPath, oldSite.UpstreamURL, oldSite.PHPFpmSock, oldSite.CertDomain, oldSite.ExtraCaddySnippet, oldEnabled, id)
		return nil, fmt.Errorf("Caddy 配置校验或重载失败，已回滚站点修改: %w", syncErr)
	}

	return getSiteByID(store, id)
}

// DeleteSite enforces Xray/Hysteria/Panel reference guardrails and deletes the site atomically.
func DeleteSite(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, id int64) error {
	site, err := getSiteByID(store, id)
	if err != nil {
		return err
	}
	if site == nil {
		return errors.New("站点不存在")
	}
	if site.IsPanel {
		return errors.New("当前站点为面板入口域名站点，不可直接删除")
	}

	var xraySiteID sql.NullInt64
	if err := store.DB().QueryRow(`SELECT reality_target_site_id FROM xray_config WHERE id = 1`).Scan(&xraySiteID); err == nil {
		if xraySiteID.Valid && xraySiteID.Int64 == id {
			return fmt.Errorf("站点 %s 正被 Xray Reality 伪装回落目标引用，请先前往「节点管理 -> Xray」切换伪装目标后再删除", site.Domain)
		}
	}

	var hy2Enabled int
	var hy2Cert string
	if err := store.DB().QueryRow(`SELECT enabled, cert_domain FROM hysteria_config WHERE id = 1`).Scan(&hy2Enabled, &hy2Cert); err == nil {
		if hy2Enabled == 1 && hy2Cert != "" && (hy2Cert == site.Domain || (site.CertDomain != "" && hy2Cert == site.CertDomain)) {
			return fmt.Errorf("站点关联证书 %s 正被运行中的 Hysteria 2 引用，请先在「节点管理 -> Hysteria 2」更换证书后再删除", hy2Cert)
		}
	}

	if _, err := store.DB().Exec(`DELETE FROM sites WHERE id = ?`, id); err != nil {
		return fmt.Errorf("删除站点失败（可能仍存在外键引用）: %w", err)
	}
	if _, syncErr := SyncCaddyfile(ctx, paths, store, runner); syncErr != nil {
		isPanelInt := 0
		if site.IsPanel {
			isPanelInt = 1
		}
		enabledInt := 0
		if site.Enabled {
			enabledInt = 1
		}
		if _, rbErr := store.DB().Exec(`
			INSERT INTO sites (
				id, domain, site_type, root_path, upstream_url, php_fpm_sock,
				cert_domain, extra_caddy_snippet, is_panel, enabled, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, site.ID, site.Domain, site.SiteType, site.RootPath, site.UpstreamURL, site.PHPFpmSock,
			site.CertDomain, site.ExtraCaddySnippet, isPanelInt, enabledInt, site.CreatedAt, site.UpdatedAt); rbErr != nil {
			return fmt.Errorf("重载 Caddy 失败 (%v) 且回滚站点记录失败: %w", syncErr, rbErr)
		}
		return fmt.Errorf("重载 Caddy 失败，已回滚站点删除: %w", syncErr)
	}
	return nil
}

// MigratePanelTo443 binds a certified domain to the control panel on :443 via Caddy loopback reverse proxy
// and optionally closes the temporary cold-start high port in firewall & systemd.
func MigratePanelTo443(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, domain string, closeTempPort bool) (string, error) {
	domain = strings.TrimSpace(domain)
	if err := ValidateDomain(domain); err != nil {
		return "", err
	}
	var certPath, keyPath string
	err := store.DB().QueryRow(`SELECT cert_path, key_path FROM certificates WHERE domain = ?`, domain).Scan(&certPath, &keyPath)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("域名 %s 尚未签发有效 ACME 证书，请先在「证书管理」完成签发", domain)
	}
	if err != nil {
		return "", err
	}
	if !fileExists(certPath) || !fileExists(keyPath) {
		return "", fmt.Errorf("域名 %s 的证书文件不存在，请先重新签发/安装", domain)
	}

	panelPort, err := store.GetSettingOrDefault(config.SettingPanelPort, "")
	if err != nil || panelPort == "" {
		return "", errors.New("未读取到面板端口 panel_port")
	}
	entryPath, err := store.GetSettingOrDefault(config.SettingPanelEntryPath, "")
	if err != nil || entryPath == "" {
		return "", errors.New("未读取到面板随机入口路径")
	}

	upstream := fmt.Sprintf("https://127.0.0.1:%s", panelPort)
	tx, err := store.DB().Begin()
	if err != nil {
		return "", err
	}
	_, _ = tx.Exec(`UPDATE sites SET is_panel = 0 WHERE is_panel = 1`)
	_, err = tx.Exec(`
		INSERT INTO sites (domain, site_type, upstream_url, cert_domain, is_panel, enabled)
		VALUES (?, 'panel', ?, ?, 1, 1)
		ON CONFLICT(domain) DO UPDATE SET
			site_type = 'panel',
			upstream_url = excluded.upstream_url,
			cert_domain = excluded.cert_domain,
			is_panel = 1,
			enabled = 1,
			updated_at = CURRENT_TIMESTAMP
	`, domain, upstream, domain)
	if err != nil {
		_ = tx.Rollback()
		return "", fmt.Errorf("写入面板站点失败: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}

	if _, err := SyncCaddyfile(ctx, paths, store, runner); err != nil {
		return "", fmt.Errorf("更新 Caddyfile 失败: %w", err)
	}

	if err := store.SetSetting(config.SettingPanelDomain, domain, false); err != nil {
		return "", err
	}
	if closeTempPort {
		if err := store.SetSetting(config.SettingPanelMigrated443, "true", false); err != nil {
			return "", err
		}
		_, _ = store.DB().Exec(`DELETE FROM firewall_rules WHERE protocol = 'tcp' AND port_spec = ? AND is_system = 1`, panelPort)
		removeTempPortFromFirewall(ctx, runner, panelPort)
	}

	newURL := fmt.Sprintf("https://%s/%s/", domain, entryPath)
	return newURL, nil
}

func removeTempPortFromFirewall(ctx context.Context, runner sys.Runner, panelPort string) {
	if runner == nil || panelPort == "" {
		return
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		if !sys.CommandExists(bin) {
			continue
		}
		_, _ = runner.Run(ctx, bin, "-D", "VPSHUB_IN", "-p", "tcp", "--dport", panelPort, "-j", "ACCEPT")
	}
	if sys.CommandExists("netfilter-persistent") {
		_, _ = runner.Run(ctx, "netfilter-persistent", "save")
	}
}

// QuickProxyPresets returns local reverse proxy shortcuts for installed services.
func QuickProxyPresets(store *db.Store) []QuickProxyPreset {
	olPort, _ := store.GetSettingOrDefault(config.SettingOpenListPort, "5244")
	if _, err := strconv.Atoi(olPort); err != nil {
		olPort = "5244"
	}
	return []QuickProxyPreset{
		{Slug: "teldrive", Label: "Teldrive 2.0 (127.0.0.1:8080)", UpstreamURL: "http://127.0.0.1:8080"},
		{Slug: "openlist", Label: "OpenList (127.0.0.1:" + olPort + ")", UpstreamURL: "http://127.0.0.1:" + olPort},
		{Slug: "aria2", Label: "Aria2 RPC (127.0.0.1:6800)", UpstreamURL: "http://127.0.0.1:6800"},
	}
}

func normalizeAndValidateSiteInput(store *db.Store, in SiteInput, allowPanel bool) (SiteInput, error) {
	in.Domain = strings.TrimSpace(in.Domain)
	if err := ValidateDomain(in.Domain); err != nil {
		return in, err
	}
	in.SiteType = strings.ToLower(strings.TrimSpace(in.SiteType))
	in.CertDomain = strings.TrimSpace(in.CertDomain)
	in.RootPath = strings.TrimSpace(in.RootPath)
	in.UpstreamURL = strings.TrimSpace(in.UpstreamURL)
	in.PHPFpmSock = strings.TrimSpace(in.PHPFpmSock)

	switch in.SiteType {
	case "static":
		if in.RootPath == "" {
			in.RootPath = filepath.Join("/var/www", in.Domain)
		}
	case "php":
		if !isPHP83Available(store) {
			return in, errors.New("PHP 8.3 FPM 尚未安装，请先前往「软件商店」安装 PHP 8.3 FPM")
		}
		if in.RootPath == "" {
			in.RootPath = filepath.Join("/var/www", in.Domain)
		}
		if in.PHPFpmSock == "" {
			in.PHPFpmSock = "/run/php/php8.3-fpm.sock"
		}
	case "proxy":
		if !strings.HasPrefix(in.UpstreamURL, "http://") && !strings.HasPrefix(in.UpstreamURL, "https://") {
			return in, errors.New("反向代理上游地址必须以 http:// 或 https:// 开头")
		}
	case "panel":
		if !allowPanel {
			return in, errors.New("面板站点请通过「面板迁移至 443」向导创建")
		}
	default:
		return in, fmt.Errorf("不支持的站点类型: %s", in.SiteType)
	}
	return in, nil
}

func isPHP83Available(store *db.Store) bool {
	if sys.CommandExists("/usr/local/bin/php-fpm8.3") || sys.CommandExists("/usr/sbin/php-fpm8.3") || sys.CommandExists("php-fpm8.3") {
		return true
	}
	var status string
	if err := store.DB().QueryRow(`SELECT install_status FROM software_packages WHERE slug = 'php83'`).Scan(&status); err == nil && status == "installed" {
		return true
	}
	return false
}

func ensureSiteWebroot(rootPath, domain, siteType string) error {
	if err := os.MkdirAll(rootPath, 0755); err != nil {
		return fmt.Errorf("创建站点目录 %s 失败: %w", rootPath, err)
	}
	indexHTML := filepath.Join(rootPath, "index.html")
	indexPHP := filepath.Join(rootPath, "index.php")
	if !fileExists(indexHTML) && !fileExists(indexPHP) {
		if siteType == "php" {
			body := fmt.Sprintf("<?php\nheader('Content-Type: text/html; charset=utf-8');\necho '<h1>%s</h1><p>PHP ' . PHP_VERSION . ' Ready (Managed by VPS Hub)</p>';\n", domain)
			if err := os.WriteFile(indexPHP, []byte(body), 0644); err != nil {
				return err
			}
		} else {
			body := fmt.Sprintf("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>%s</title></head><body><h1>%s</h1><p>Served by VPS Hub + Caddy.</p></body></html>\n", domain, domain)
			if err := os.WriteFile(indexHTML, []byte(body), 0644); err != nil {
				return err
			}
		}
	}
	_, _, _ = FixSiteDirOwnership(rootPath)
	return nil
}

func getSiteByID(store *db.Store, id int64) (*Site, error) {
	var s Site
	var isPanel, enabled int
	err := store.DB().QueryRow(`
		SELECT id, domain, site_type, root_path, upstream_url, php_fpm_sock,
		       cert_domain, extra_caddy_snippet, is_panel, enabled, created_at, updated_at
		FROM sites WHERE id = ?
	`, id).Scan(&s.ID, &s.Domain, &s.SiteType, &s.RootPath, &s.UpstreamURL, &s.PHPFpmSock,
		&s.CertDomain, &s.ExtraCaddySnippet, &isPanel, &enabled, &s.CreatedAt, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s.IsPanel = isPanel == 1
	s.Enabled = enabled == 1
	return &s, nil
}
