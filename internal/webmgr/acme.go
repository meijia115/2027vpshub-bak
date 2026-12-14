package webmgr

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/notify"
	"github.com/meijia115/2027vpshub/internal/sys"
)

// ACMEBinaryPath is the standard installation path for acme.sh.
const ACMEBinaryPath = "/root/.acme.sh/acme.sh"

// LogPublisher emits real-time progress events (wired to SSEBroker).
type LogPublisher func(eventType, topic, message string)

// CertificateView represents a certificate record enriched with live expiration metrics.
type CertificateView struct {
	ID             int64      `json:"id"`
	Domain         string     `json:"domain"`
	SANDomains     []string   `json:"san_domains"`
	CAProvider     string     `json:"ca_provider"`    // "gts", "letsencrypt", "zerossl"
	ChallengeType  string     `json:"challenge_type"` // "http01", "dns01"
	DNSProvider    string     `json:"dns_provider"`
	HasDNSCreds    bool       `json:"has_dns_creds"`
	CertPath       string     `json:"cert_path"`
	KeyPath        string     `json:"key_path"`
	CertExists     bool       `json:"cert_exists"`
	ExpiresAt      *time.Time `json:"expires_at"`
	DaysRemaining  int        `json:"days_remaining"`
	LastRenewAt    *time.Time `json:"last_renew_at"`
	LastRenewError string     `json:"last_renew_error"`
	AlertSentAt    *time.Time `json:"alert_sent_at"`
	AutoRenew      bool       `json:"auto_renew"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// IssueCertRequest holds parameters for issuing or re-issuing an ACME certificate.
type IssueCertRequest struct {
	Domain        string            `json:"domain"`
	SANDomains    []string          `json:"san_domains"`
	CAProvider    string            `json:"ca_provider"`    // "letsencrypt", "gts", "zerossl"
	ChallengeType string            `json:"challenge_type"` // "http01", "dns01"
	DNSProvider   string            `json:"dns_provider"`
	DNSCreds      map[string]string `json:"dns_creds"`
	Email         string            `json:"email"`
	GTSEABKid     string            `json:"gts_eab_kid"`
	GTSEABHMACKey string            `json:"gts_eab_hmac_key"`
	AutoRenew     bool              `json:"auto_renew"`
}

// ACMESettingsView returns saved ACME account preferences (never exposing HMAC secret).
type ACMESettingsView struct {
	Email         string `json:"email"`
	DefaultCA     string `json:"default_ca"`
	GTSEABKid     string `json:"gts_eab_kid"`
	HasGTSEABHMAC bool   `json:"has_gts_eab_hmac"`
	GTSRegistered bool   `json:"gts_registered"`
}

// GetACMESettings returns stored CA & GTS EAB configuration safely.
func GetACMESettings(store *db.Store) ACMESettingsView {
	email, _ := store.GetSettingOrDefault(config.SettingACMEEmail, "")
	defCA, _ := store.GetSettingOrDefault(config.SettingACMEDefaultCA, "letsencrypt")
	kid, _ := store.GetSettingOrDefault(config.SettingACMEGTSEABKid, "")
	hmac, _ := store.GetSettingOrDefault(config.SettingACMEGTSEABHMAC, "")
	reg, _ := store.GetSettingOrDefault(config.SettingACMEGTSRegDone, "false")
	return ACMESettingsView{
		Email:         email,
		DefaultCA:     defCA,
		GTSEABKid:     kid,
		HasGTSEABHMAC: hmac != "",
		GTSRegistered: reg == "true" || reg == "1",
	}
}

// ListCertificates lists all certificates ordered by domain with live X.509 expiry inspection.
func ListCertificates(store *db.Store) ([]CertificateView, error) {
	rows, err := store.DB().Query(`
		SELECT id, domain, san_domains, ca_provider, challenge_type, dns_provider, dns_creds_enc,
		       cert_path, key_path, expires_at, last_renew_at, last_renew_error, alert_sent_at,
		       auto_renew, created_at, updated_at
		FROM certificates
		ORDER BY domain ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("query certificates: %w", err)
	}
	defer rows.Close()

	now := time.Now().UTC()
	var list []CertificateView
	for rows.Next() {
		var c CertificateView
		var sanRaw, dnsEnc string
		var expiresAt, lastRenewAt, alertSentAt sql.NullTime
		var autoRenew int
		if err := rows.Scan(&c.ID, &c.Domain, &sanRaw, &c.CAProvider, &c.ChallengeType, &c.DNSProvider, &dnsEnc,
			&c.CertPath, &c.KeyPath, &expiresAt, &lastRenewAt, &c.LastRenewError, &alertSentAt,
			&autoRenew, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan certificate: %w", err)
		}
		if sanRaw != "" {
			for _, part := range strings.Split(sanRaw, ",") {
				p := strings.TrimSpace(part)
				if p != "" {
					c.SANDomains = append(c.SANDomains, p)
				}
			}
		}
		c.HasDNSCreds = dnsEnc != ""
		c.AutoRenew = autoRenew == 1
		c.CertExists = fileExists(c.CertPath) && fileExists(c.KeyPath)

		if expiresAt.Valid {
			t := expiresAt.Time
			c.ExpiresAt = &t
		}
		if c.CertExists {
			if realExp, pErr := ParseCertExpiry(c.CertPath); pErr == nil {
				c.ExpiresAt = &realExp
			}
		}
		if c.ExpiresAt != nil {
			c.DaysRemaining = int(math.Floor(c.ExpiresAt.Sub(now).Hours() / 24))
		}
		if lastRenewAt.Valid {
			t := lastRenewAt.Time
			c.LastRenewAt = &t
		}
		if alertSentAt.Valid {
			t := alertSentAt.Time
			c.AlertSentAt = &t
		}
		list = append(list, c)
	}
	return list, rows.Err()
}

// IssueCertificate runs acme.sh to issue a certificate, installs it to /etc/vps-hub/certs/<domain>/,
// updates SQLite, and reloads Caddy & Hysteria 2.
func IssueCertificate(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, publish LogPublisher, req IssueCertRequest) error {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	if publish == nil {
		publish = func(_, _, _ string) {}
	}

	domain := strings.TrimSpace(req.Domain)
	if err := ValidateDomain(domain); err != nil {
		return err
	}
	ca := strings.ToLower(strings.TrimSpace(req.CAProvider))
	if ca == "" {
		ca = "letsencrypt"
	}
	if ca != "letsencrypt" && ca != "gts" && ca != "zerossl" {
		return fmt.Errorf("不支持的 CA 提供商: %s", ca)
	}
	challenge := strings.ToLower(strings.TrimSpace(req.ChallengeType))
	if challenge == "" {
		challenge = "http01"
	}
	if challenge != "http01" && challenge != "dns01" {
		return fmt.Errorf("不支持的验证方式: %s", challenge)
	}

	acmeBin := resolveACMEBinary()
	if acmeBin == "" {
		return errors.New("未检测到 acme.sh，请先前往「软件商店」安装 acme.sh 证书引擎")
	}

	email := strings.TrimSpace(req.Email)
	if email == "" {
		email, _ = store.GetSettingOrDefault(config.SettingACMEEmail, "")
	}
	if email != "" {
		_ = store.SetSetting(config.SettingACMEEmail, email, false)
	}
	_ = store.SetSetting(config.SettingACMEDefaultCA, ca, false)

	publish("acme_log", domain, fmt.Sprintf("开始为 %s 申请证书 (CA=%s, 验证=%s)...", domain, ca, challenge))

	if err := ensureCAAccountRegistered(ctx, store, runner, publish, acmeBin, ca, email, req.GTSEABKid, req.GTSEABHMACKey); err != nil {
		return err
	}

	var dnsEnv []string
	var dnsCredsEnc string
	if challenge == "dns01" {
		req.DNSProvider = strings.TrimSpace(req.DNSProvider)
		if req.DNSProvider == "" {
			return errors.New("DNS-01 验证必须选择或填写 DNS Provider（如 dns_cf / dns_ali / dns_dp）")
		}
		creds := req.DNSCreds
		if len(creds) == 0 {
			creds, _ = loadExistingDNSCreds(store, domain)
		}
		if len(creds) == 0 {
			return errors.New("请填写 DNS API 密钥凭据")
		}
		for k, v := range creds {
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if k != "" && v != "" {
				dnsEnv = append(dnsEnv, k+"="+v)
			}
		}
		rawCreds, _ := json.Marshal(creds)
		var err error
		dnsCredsEnc, err = store.Encrypt(string(rawCreds))
		if err != nil {
			return err
		}
	} else {
		if err := os.MkdirAll(paths.ACMEWebroot, 0755); err != nil {
			return fmt.Errorf("创建 ACME webroot 失败: %w", err)
		}
	}

	args := []string{"--issue", "--server", caServerName(ca), "-d", domain}
	var cleanSANs []string
	for _, s := range req.SANDomains {
		s = strings.TrimSpace(s)
		if s == "" || s == domain {
			continue
		}
		if err := ValidateDomain(s); err != nil {
			return fmt.Errorf("备用域名 %w", err)
		}
		cleanSANs = append(cleanSANs, s)
		args = append(args, "-d", s)
	}
	if challenge == "http01" {
		args = append(args, "--webroot", paths.ACMEWebroot)
	} else {
		args = append(args, "--dns", req.DNSProvider)
	}
	args = append(args, "--keylength", "ec-256", "--force")

	publish("acme_log", domain, "正在向 CA 发起挑战并签发证书...")
	res, err := runACME(ctx, runner, dnsEnv, acmeBin, args...)
	if err != nil {
		errMsg := formatACMEErrorDetail(res, err)
		publish("acme_log", domain, "证书签发失败: "+errMsg)
		return fmt.Errorf("acme.sh 签发失败: %s", errMsg)
	}

	certDir := filepath.Join(paths.CertsDir, domain)
	if err := os.MkdirAll(certDir, 0750); err != nil {
		return err
	}
	certPath := filepath.Join(certDir, "fullchain.pem")
	keyPath := filepath.Join(certDir, "privkey.pem")

	if _, instErr := runACME(ctx, runner, nil, acmeBin, "--install-cert", "-d", domain, "--ecc",
		"--fullchain-file", certPath, "--key-file", keyPath); instErr != nil {
		// Retry without --ecc in case acme.sh stored RSA directory layout
		if res2, instErr2 := runACME(ctx, runner, nil, acmeBin, "--install-cert", "-d", domain,
			"--fullchain-file", certPath, "--key-file", keyPath); instErr2 != nil {
			return fmt.Errorf("安装证书到 %s 失败: %s", certDir, formatACMEErrorDetail(res2, instErr2))
		}
	}
	_ = os.Chmod(certPath, 0644)
	_ = os.Chmod(keyPath, 0640)

	var expiresAt *time.Time
	if exp, pErr := ParseCertExpiry(certPath); pErr == nil {
		expiresAt = &exp
	}

	autoRenewInt := 0
	if req.AutoRenew {
		autoRenewInt = 1
	}
	sanJoined := strings.Join(cleanSANs, ",")
	_, err = store.DB().Exec(`
		INSERT INTO certificates (
			domain, san_domains, ca_provider, challenge_type, dns_provider, dns_creds_enc,
			cert_path, key_path, expires_at, last_renew_at, last_renew_error, alert_sent_at, auto_renew, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, '', NULL, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(domain) DO UPDATE SET
			san_domains = excluded.san_domains,
			ca_provider = excluded.ca_provider,
			challenge_type = excluded.challenge_type,
			dns_provider = excluded.dns_provider,
			dns_creds_enc = CASE WHEN excluded.dns_creds_enc != '' THEN excluded.dns_creds_enc ELSE certificates.dns_creds_enc END,
			cert_path = excluded.cert_path,
			key_path = excluded.key_path,
			expires_at = excluded.expires_at,
			last_renew_at = CURRENT_TIMESTAMP,
			last_renew_error = '',
			alert_sent_at = NULL,
			auto_renew = excluded.auto_renew,
			updated_at = CURRENT_TIMESTAMP
	`, domain, sanJoined, ca, challenge, req.DNSProvider, dnsCredsEnc, certPath, keyPath, expiresAt, autoRenewInt)
	if err != nil {
		return fmt.Errorf("保存证书记录失败: %w", err)
	}

	publish("acme_log", domain, "证书安装成功 (0640)，正在重载 Caddy 与 Hysteria 2...")
	reloadServicesAfterCert(ctx, paths, store, runner)
	publish("acme_log", domain, "证书签发与部署流程全部完成！")
	return nil
}

// RenewCertificate triggers immediate acme.sh renewal for certID and updates DB status.
func RenewCertificate(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, publish LogPublisher, certID int64) error {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	if publish == nil {
		publish = func(_, _, _ string) {}
	}

	var domain, ca, challenge, dnsEnc, certPath, keyPath string
	err := store.DB().QueryRow(`
		SELECT domain, ca_provider, challenge_type, dns_creds_enc, cert_path, key_path
		FROM certificates WHERE id = ?
	`, certID).Scan(&domain, &ca, &challenge, &dnsEnc, &certPath, &keyPath)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("证书记录不存在")
	}
	if err != nil {
		return err
	}

	acmeBin := resolveACMEBinary()
	if acmeBin == "" {
		return errors.New("未检测到 acme.sh")
	}

	var dnsEnv []string
	if challenge == "dns01" && dnsEnc != "" {
		if plain, dErr := store.Decrypt(dnsEnc); dErr == nil {
			var creds map[string]string
			if json.Unmarshal([]byte(plain), &creds) == nil {
				for k, v := range creds {
					if k != "" && v != "" {
						dnsEnv = append(dnsEnv, k+"="+v)
					}
				}
			}
		}
	}

	publish("acme_log", domain, "正在执行证书续期...")
	res, renewErr := runACME(ctx, runner, dnsEnv, acmeBin, "--renew", "-d", domain, "--ecc", "--force")
	if renewErr != nil && shouldFallbackNonECC(res, renewErr) {
		publish("acme_log", domain, "未找到 ECC 证书目录，尝试以标准 RSA/非 ECC 模式续期...")
		res, renewErr = runACME(ctx, runner, dnsEnv, acmeBin, "--renew", "-d", domain, "--force")
	}
	if renewErr != nil {
		errMsg := formatACMEErrorDetail(res, renewErr)
		_, _ = store.DB().Exec(`UPDATE certificates SET last_renew_error = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, errMsg, certID)
		publish("acme_log", domain, "续期失败: "+errMsg)
		return fmt.Errorf("续期失败: %s", errMsg)
	}

	if _, instErr := runACME(ctx, runner, nil, acmeBin, "--install-cert", "-d", domain, "--ecc",
		"--fullchain-file", certPath, "--key-file", keyPath); instErr != nil {
		if res2, instErr2 := runACME(ctx, runner, nil, acmeBin, "--install-cert", "-d", domain,
			"--fullchain-file", certPath, "--key-file", keyPath); instErr2 != nil {
			errMsg := formatACMEErrorDetail(res2, instErr2)
			_, _ = store.DB().Exec(`UPDATE certificates SET last_renew_error = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, errMsg, certID)
			publish("acme_log", domain, "安装续期证书失败: "+errMsg)
			return fmt.Errorf("安装续期证书失败: %s", errMsg)
		}
	}
	_ = os.Chmod(certPath, 0644)
	_ = os.Chmod(keyPath, 0640)

	var expiresAt *time.Time
	if exp, pErr := ParseCertExpiry(certPath); pErr == nil {
		expiresAt = &exp
	}
	_, _ = store.DB().Exec(`
		UPDATE certificates
		SET expires_at = ?, last_renew_at = CURRENT_TIMESTAMP, last_renew_error = '', alert_sent_at = NULL, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, expiresAt, certID)

	reloadServicesAfterCert(ctx, paths, store, runner)
	publish("acme_log", domain, "证书续期并重载完成")
	return nil
}

// DeleteCertificate deletes a certificate record after checking site and Hysteria 2 references.
func DeleteCertificate(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, certID int64) error {
	var domain, certPath, keyPath string
	err := store.DB().QueryRow(`SELECT domain, cert_path, key_path FROM certificates WHERE id = ?`, certID).Scan(&domain, &certPath, &keyPath)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("证书记录不存在")
	}
	if err != nil {
		return err
	}

	var siteRefCount int
	_ = store.DB().QueryRow(`SELECT COUNT(*) FROM sites WHERE is_panel = 1 AND (domain = ? OR cert_domain = ?)`, domain, domain).Scan(&siteRefCount)
	if siteRefCount > 0 {
		return fmt.Errorf("证书 %s 正被面板入口域名引用，无法删除", domain)
	}

	var normalSiteRefs int
	if err := store.DB().QueryRow(`SELECT COUNT(*) FROM sites WHERE is_panel = 0 AND (domain = ? OR cert_domain = ?)`, domain, domain).Scan(&normalSiteRefs); err != nil {
		return err
	}
	if normalSiteRefs > 0 {
		return fmt.Errorf("证书 %s 正被 %d 个网站引用，请先在「网站管理」更换证书或删除对应站点后再删除", domain, normalSiteRefs)
	}

	var hy2Enabled int
	var hy2Cert string
	if err := store.DB().QueryRow(`SELECT enabled, cert_domain FROM hysteria_config WHERE id = 1`).Scan(&hy2Enabled, &hy2Cert); err == nil {
		if hy2Enabled == 1 && hy2Cert == domain {
			return fmt.Errorf("证书 %s 正被运行中的 Hysteria 2 节点引用，请先切换节点证书后再删除", domain)
		}
	}

	if _, err := store.DB().Exec(`DELETE FROM certificates WHERE id = ?`, certID); err != nil {
		return err
	}
	_ = os.Remove(certPath)
	_ = os.Remove(keyPath)
	_, _ = SyncCaddyfile(ctx, paths, store, runner)
	return nil
}

// ParseCertExpiry reads an X.509 PEM certificate file and returns its NotAfter timestamp in UTC.
func ParseCertExpiry(certPath string) (time.Time, error) {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return time.Time{}, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return time.Time{}, errors.New("invalid PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return cert.NotAfter.UTC(), nil
}

// ShouldAlertCertExpiry returns true when certificate expires in < 15 days, renewal failed,
// and no alert has been sent in the past 24 hours.
func ShouldAlertCertExpiry(expiresAt *time.Time, lastRenewErr string, alertSentAt *time.Time, now time.Time) bool {
	if expiresAt == nil || strings.TrimSpace(lastRenewErr) == "" {
		return false
	}
	daysRemaining := expiresAt.Sub(now).Hours() / 24
	if daysRemaining >= 15 {
		return false
	}
	if alertSentAt != nil && now.Sub(*alertSentAt) < 24*time.Hour {
		return false
	}
	return true
}

// CheckAllCertificatesAndAlert inspects certificate expiry, attempts renewal when < 30 days remain,
// and sends an SMTP alert if < 15 days remain and renewal failed.
func CheckAllCertificatesAndAlert(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, publish LogPublisher) {
	certs, err := ListCertificates(store)
	if err != nil {
		return
	}
	now := time.Now().UTC()
	for _, c := range certs {
		if c.ExpiresAt == nil {
			continue
		}
		if c.AutoRenew && c.DaysRemaining < 30 {
			if rErr := RenewCertificate(ctx, paths, store, runner, publish, c.ID); rErr != nil {
				c.LastRenewError = rErr.Error()
			} else {
				continue
			}
		}
		if ShouldAlertCertExpiry(c.ExpiresAt, c.LastRenewError, c.AlertSentAt, now) {
			smtpCfg, sErr := notify.LoadSMTPConfig(store)
			if sErr != nil || !smtpCfg.Enabled {
				continue
			}
			html := notify.RenderAlertEmail(
				fmt.Sprintf("SSL 证书即将到期且续期失败 (%s)", c.Domain),
				"CERT ALERT",
				"#EF4444",
				fmt.Sprintf("域名 %s 的证书仅剩 %d 天到期（到期时间 %s），自动续期失败，请及时检查 DNS/80 端口或 API 凭据。",
					c.Domain, c.DaysRemaining, c.ExpiresAt.Format("2006-01-02 15:04 UTC")),
				c.LastRenewError,
			)
			if sendErr := notify.Send(ctx, smtpCfg, notify.Message{
				Subject:  fmt.Sprintf("[VPS Hub] 证书续期失败告警: %s (剩余 %d 天)", c.Domain, c.DaysRemaining),
				HTMLBody: html,
			}); sendErr == nil {
				_, _ = store.DB().Exec(`UPDATE certificates SET alert_sent_at = CURRENT_TIMESTAMP WHERE id = ?`, c.ID)
			}
		}
	}
}

// StartCertScheduler runs periodic daily certificate expiry checks until ctx is cancelled.
func StartCertScheduler(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, publish LogPublisher) {
	go func() {
		initial := time.NewTimer(2 * time.Minute)
		defer initial.Stop()
		select {
		case <-ctx.Done():
			return
		case <-initial.C:
			CheckAllCertificatesAndAlert(ctx, paths, store, runner, publish)
		}

		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				CheckAllCertificatesAndAlert(ctx, paths, store, runner, publish)
			}
		}
	}()
}

func ensureCAAccountRegistered(ctx context.Context, store *db.Store, runner sys.Runner, publish LogPublisher, acmeBin, ca, email, kid, hmac string) error {
	switch ca {
	case "zerossl":
		if email == "" {
			return errors.New("ZeroSSL 必须提供联系邮箱地址")
		}
		publish("acme_log", "zerossl", "正在校验/注册 ZeroSSL 账户...")
		res, err := runACME(ctx, runner, nil, acmeBin, "--register-account", "-m", email, "--server", "zerossl")
		if err != nil {
			detail := formatACMEErrorDetail(res, err)
			publish("acme_log", "zerossl", "ZeroSSL 账户注册失败: "+detail)
			return fmt.Errorf("ZeroSSL 账户注册失败: %s", detail)
		}
		if out := strings.TrimSpace(res.Stdout); out != "" {
			publish("acme_log", "zerossl", out)
		}
	case "gts":
		savedKid, _ := store.GetSettingOrDefault(config.SettingACMEGTSEABKid, "")
		savedHMAC, _ := store.GetSettingOrDefault(config.SettingACMEGTSEABHMAC, "")
		regDone, _ := store.GetSettingOrDefault(config.SettingACMEGTSRegDone, "false")
		kid = strings.TrimSpace(kid)
		hmac = strings.TrimSpace(hmac)
		if kid == "" {
			kid = savedKid
		}
		if hmac == "" {
			hmac = savedHMAC
		}
		if kid != "" && hmac != "" {
			_ = store.SetSetting(config.SettingACMEGTSEABKid, kid, false)
			_ = store.SetSetting(config.SettingACMEGTSEABHMAC, hmac, true)
			if kid != savedKid || hmac != savedHMAC || regDone != "true" {
				if email == "" {
					return errors.New("Google Trust Services EAB 注册需要填写联系邮箱")
				}
				publish("acme_log", "gts", "正在向 Google Trust Services 绑定一次性 EAB 账户...")
				res, err := runACME(ctx, runner, nil, acmeBin,
					"--register-account", "-m", email, "--server", "google",
					"--eab-kid", kid, "--eab-hmac-key", hmac)
				if err != nil {
					return fmt.Errorf("GTS EAB 注册失败: %s", formatACMEErrorDetail(res, err))
				}
				_ = store.SetSetting(config.SettingACMEGTSRegDone, "true", false)
			}
		} else if regDone != "true" {
			return errors.New("首次使用 Google Trust Services (GTS) 需提供 EAB Key ID 与 EAB HMAC Key")
		}
	}
	return nil
}

func caServerName(ca string) string {
	switch ca {
	case "gts":
		return "google"
	case "zerossl":
		return "zerossl"
	default:
		return "letsencrypt"
	}
}

func resolveACMEBinary() string {
	if fileExists(ACMEBinaryPath) {
		return ACMEBinaryPath
	}
	if sys.CommandExists("acme.sh") {
		return "acme.sh"
	}
	return ""
}

func runACME(ctx context.Context, runner sys.Runner, extraEnv []string, bin string, args ...string) (sys.CommandResult, error) {
	hasHome := false
	for _, a := range args {
		if a == "--home" {
			hasHome = true
			break
		}
	}
	fullArgs := make([]string, 0, len(args)+2)
	fullArgs = append(fullArgs, args...)
	if !hasHome {
		fullArgs = append(fullArgs, "--home", "/root/.acme.sh")
	}
	if len(extraEnv) > 0 {
		if er, ok := runner.(sys.EnvRunner); ok {
			return er.RunWithEnv(ctx, extraEnv, bin, fullArgs...)
		}
	}
	return runner.Run(ctx, bin, fullArgs...)
}

func formatACMEErrorDetail(res sys.CommandResult, err error) string {
	var parts []string
	if s := strings.TrimSpace(res.Stderr); s != "" {
		parts = append(parts, s)
	}
	if s := strings.TrimSpace(res.Stdout); s != "" {
		parts = append(parts, s)
	}
	combined := strings.TrimSpace(strings.Join(parts, "\n"))
	if combined == "" && err != nil {
		combined = err.Error()
	}
	runes := []rune(combined)
	const maxRunes = 1000
	if len(runes) > maxRunes {
		combined = "..." + string(runes[len(runes)-maxRunes:])
	}
	return combined
}

func loadExistingDNSCreds(store *db.Store, domain string) (map[string]string, error) {
	var enc string
	err := store.DB().QueryRow(`SELECT dns_creds_enc FROM certificates WHERE domain = ?`, domain).Scan(&enc)
	if err != nil || enc == "" {
		return nil, err
	}
	plain, err := store.Decrypt(enc)
	if err != nil {
		return nil, err
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(plain), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func reloadServicesAfterCert(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner) {
	_, _ = SyncCaddyfile(ctx, paths, store, runner)
	sd := sys.NewSystemdManager(runner)
	if st := sd.Status(ctx, "hysteria-server"); st.ActiveState == "active" {
		_ = sd.Restart(ctx, "hysteria-server")
	}
}

func shouldFallbackNonECC(res sys.CommandResult, err error) bool {
	detail := strings.ToLower(formatACMEErrorDetail(res, err))
	for _, needle := range []string{"is not an issued domain", "not found", "no such file", "cannot find"} {
		if strings.Contains(detail, needle) {
			return true
		}
	}
	return false
}
