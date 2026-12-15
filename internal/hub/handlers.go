package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/notify"
	"github.com/meijia115/2027vpshub/internal/sys"
	"github.com/meijia115/2027vpshub/web"
)

func (s *Server) buildMux() http.Handler {
	mux := http.NewServeMux()

	// Embedded frontend shell & static assets
	mux.HandleFunc("GET /{$}", s.handleIndex)
	assetFS, _ := fs.Sub(web.FS, ".")
	mux.Handle("GET /assets/", http.StripPrefix("/assets/", http.FileServer(http.FS(assetFS))))

	// Public authentication routes (still hidden behind /<entry_path>/)
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/login/2fa", s.handleLogin2FA)
	mux.HandleFunc("GET /api/auth/me", s.handleMe)

	// Protected routes (Session + CSRF on mutations)
	protected := http.NewServeMux()
	protected.HandleFunc("POST /api/auth/logout", s.handleLogout)
	protected.HandleFunc("POST /api/auth/kick-others", s.handleKickOthers)
	protected.HandleFunc("POST /api/auth/password", s.handleChangePassword)
	protected.HandleFunc("POST /api/auth/2fa/setup", s.handle2FASetup)
	protected.HandleFunc("POST /api/auth/2fa/enable", s.handle2FAEnable)
	protected.HandleFunc("POST /api/auth/2fa/disable", s.handle2FADisable)
	protected.HandleFunc("GET /api/sessions", s.handleListSessions)
	protected.HandleFunc("GET /api/system/overview", s.handleSystemOverview)
	protected.HandleFunc("GET /api/system/interfaces", s.handleSystemInterfaces)
	protected.HandleFunc("GET /api/settings", s.handleGetSettings)
	protected.HandleFunc("PUT /api/settings", s.handlePutSettings)
	protected.HandleFunc("POST /api/settings/smtp/test", s.handleTestSMTP)
	protected.HandleFunc("GET /api/audit-logs", s.handleAuditLogs)
	protected.Handle("GET /api/events", s.sse)

	// Phase 2: Software Store + Release Registry + Install Wizards
	protected.HandleFunc("GET /api/appstore/packages", s.handleAppstoreList)
	protected.HandleFunc("POST /api/appstore/check-updates", s.handleAppstoreCheckUpdates)
	protected.HandleFunc("GET /api/appstore/packages/{slug}/preflight", s.handleAppstorePreflight)
	protected.HandleFunc("POST /api/appstore/swap", s.handleAppstoreCreateSwap)
	protected.HandleFunc("POST /api/appstore/packages/{slug}/install", s.handleAppstoreInstall)
	protected.HandleFunc("POST /api/appstore/batch-install", s.handleAppstoreBatchInstall)
	protected.HandleFunc("POST /api/appstore/packages/{slug}/uninstall", s.handleAppstoreUninstall)
	protected.HandleFunc("POST /api/appstore/packages/{slug}/service", s.handleAppstoreServiceAction)
	protected.HandleFunc("GET /api/appstore/packages/{slug}/logs", s.handleAppstoreServiceLogs)
	protected.HandleFunc("PUT /api/appstore/packages/{slug}/registry", s.handleAppstoreUpdateRegistry)
	protected.HandleFunc("GET /api/appstore/teldrive", s.handleTeldriveGet)
	protected.HandleFunc("POST /api/appstore/teldrive/test-pg", s.handleTeldriveTestPG)
	protected.HandleFunc("POST /api/appstore/teldrive/gen-keys", s.handleTeldriveGenKeys)
	protected.HandleFunc("POST /api/appstore/teldrive/stage1", s.handleTeldriveStage1)
	protected.HandleFunc("POST /api/appstore/teldrive/stage2", s.handleTeldriveStage2)
	protected.HandleFunc("GET /api/appstore/aria2", s.handleAria2Get)
	protected.HandleFunc("PUT /api/appstore/aria2", s.handleAria2Save)
	protected.HandleFunc("GET /api/appstore/openlist", s.handleOpenListGet)
	protected.HandleFunc("PUT /api/appstore/openlist", s.handleOpenListSave)

	// Phase 3: Website Management + acme.sh Certificate Center + Caddy/Xray FSM
	protected.HandleFunc("GET /api/sites", s.handleSitesList)
	protected.HandleFunc("POST /api/sites", s.handleSitesCreate)
	protected.HandleFunc("PUT /api/sites/{id}", s.handleSitesUpdate)
	protected.HandleFunc("DELETE /api/sites/{id}", s.handleSitesDelete)
	protected.HandleFunc("POST /api/sites/{id}/upload", s.handleSitesUpload)
	protected.HandleFunc("GET /api/sites/{id}/files", s.handleSitesListFiles)
	protected.HandleFunc("DELETE /api/sites/{id}/files", s.handleSitesDeleteFile)
	protected.HandleFunc("POST /api/sites/{id}/fix-permissions", s.handleSitesFixPermissions)
	protected.HandleFunc("POST /api/sites/migrate-panel", s.handleSitesMigratePanel)
	protected.HandleFunc("GET /api/sites/caddyfile", s.handleCaddyfilePreview)
	protected.HandleFunc("GET /api/certs", s.handleCertsList)
	protected.HandleFunc("POST /api/certs/issue", s.handleCertsIssue)
	protected.HandleFunc("POST /api/certs/{id}/renew", s.handleCertsRenew)
	protected.HandleFunc("DELETE /api/certs/{id}", s.handleCertsDelete)

	// Phase 4: Node Management (Xray 2026 + Hysteria 2 2026 + dae native geoip.dat)
	protected.HandleFunc("GET /api/nodes/xray", s.handleXrayGet)
	protected.HandleFunc("PUT /api/nodes/xray", s.handleXraySave)
	protected.HandleFunc("POST /api/nodes/xray/preset", s.handleXrayPreset)
	protected.HandleFunc("POST /api/nodes/xray/gen-keys", s.handleXrayGenKeys)
	protected.HandleFunc("POST /api/nodes/xray/gen-mldsa65", s.handleXrayGenMLDSA65)
	protected.HandleFunc("POST /api/nodes/xray/gen-vlessenc", s.handleXrayGenVLESS)
	protected.HandleFunc("POST /api/nodes/xray/gen-uuid", s.handleXrayGenUUID)
	protected.HandleFunc("GET /api/nodes/xray/preview", s.handleXrayPreview)
	protected.HandleFunc("GET /api/nodes/xray/links", s.handleXrayLinks)
	protected.HandleFunc("GET /api/nodes/hysteria", s.handleHysteriaGet)
	protected.HandleFunc("PUT /api/nodes/hysteria", s.handleHysteriaSave)
	protected.HandleFunc("POST /api/nodes/hysteria/preset", s.handleHysteriaPreset)
	protected.HandleFunc("POST /api/nodes/hysteria/scale-quic", s.handleHysteriaScaleQUIC)
	protected.HandleFunc("GET /api/nodes/hysteria/preview", s.handleHysteriaPreview)
	protected.HandleFunc("GET /api/nodes/hysteria/links", s.handleHysteriaLinks)
	protected.HandleFunc("GET /api/nodes/dae", s.handleDaeGet)
	protected.HandleFunc("PUT /api/nodes/dae", s.handleDaeSave)
	protected.HandleFunc("POST /api/nodes/dae/nodes", s.handleDaeNodeSave)
	protected.HandleFunc("DELETE /api/nodes/dae/nodes/{id}", s.handleDaeNodeDelete)
	protected.HandleFunc("GET /api/nodes/dae/cdn-cidrs", s.handleDaeCDNCIDRsList)
	protected.HandleFunc("POST /api/nodes/dae/cdn-cidrs", s.handleDaeCDNCIDRAdd)
	protected.HandleFunc("DELETE /api/nodes/dae/cdn-cidrs/{id}", s.handleDaeCDNCIDRDelete)
	protected.HandleFunc("POST /api/nodes/dae/sync-cdn", s.handleDaeSyncCDN)
	protected.HandleFunc("POST /api/nodes/dae/gcp-preset", s.handleDaeGCPPreset)
	protected.HandleFunc("POST /api/nodes/dae/probe", s.handleDaeProbe)
	protected.HandleFunc("GET /api/nodes/dae/preview", s.handleDaePreview)
	protected.HandleFunc("POST /api/nodes/qr", s.handleNodeQR)

	// Phase 5: Firewall + 30s Dead-Man's Rollback + Monthly Traffic Breaker + Keepalive
	protected.HandleFunc("GET /api/firewall/rules", s.handleFirewallList)
	protected.HandleFunc("POST /api/firewall/rules", s.handleFirewallCreate)
	protected.HandleFunc("POST /api/firewall/rules/{id}/toggle", s.handleFirewallToggle)
	protected.HandleFunc("DELETE /api/firewall/rules/{id}", s.handleFirewallDelete)
	protected.HandleFunc("POST /api/firewall/confirm", s.handleFirewallConfirm)
	protected.HandleFunc("GET /api/firewall/traffic", s.handleTrafficGet)
	protected.HandleFunc("PUT /api/firewall/traffic", s.handleTrafficSave)
	protected.HandleFunc("POST /api/firewall/traffic/recover", s.handleTrafficRecover)
	protected.HandleFunc("GET /api/keepalive/status", s.handleKeepaliveStatus)
	protected.HandleFunc("POST /api/keepalive/sites", s.handleKeepaliveSaveSite)
	protected.HandleFunc("PUT /api/keepalive/sites/{id}", s.handleKeepaliveSaveSite)
	protected.HandleFunc("DELETE /api/keepalive/sites/{id}", s.handleKeepaliveDeleteSite)
	protected.HandleFunc("POST /api/keepalive/sites/{id}/test", s.handleKeepaliveTestSite)
	protected.HandleFunc("GET /api/keepalive/logs", s.handleKeepaliveLogs)
	protected.HandleFunc("GET /api/keepalive/logs/{id}/screenshot", s.handleKeepaliveScreenshot)

	// Phase 6: Encrypted GitHub Release Backup & Restore
	protected.HandleFunc("GET /api/backup/status", s.handleBackupStatus)
	protected.HandleFunc("PUT /api/backup/config", s.handleBackupSaveConfig)
	protected.HandleFunc("POST /api/backup/test-github", s.handleBackupTestGitHub)
	protected.HandleFunc("POST /api/backup/run", s.handleBackupRun)
	protected.HandleFunc("POST /api/backup/export", s.handleBackupExport)
	protected.HandleFunc("GET /api/backup/github-releases", s.handleBackupGitHubReleases)
	protected.HandleFunc("POST /api/backup/inspect-github", s.handleBackupInspectGitHub)
	protected.HandleFunc("POST /api/backup/restore-github", s.handleBackupRestoreGitHub)
	protected.HandleFunc("POST /api/backup/inspect-upload", s.handleBackupInspectUpload)
	protected.HandleFunc("POST /api/backup/restore-upload", s.handleBackupRestoreUpload)

	mux.Handle("/api/", auth.RequireAuth(s.authMgr, auth.RequireCSRF(protected)))

	return auth.SecurityHeaders(
		auth.EntryPathMiddleware(s.getEntryPath, mux),
	)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	data, err := web.FS.ReadFile("index.html")
	if err != nil {
		http.Error(w, "frontend assets missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "用户名和密码不能为空")
		return
	}

	ip := auth.ExtractClientIP(r)
	res, err := s.authMgr.LoginStep1(req.Username, req.Password, ip, r.UserAgent())
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrRateLimited):
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":           fmt.Sprintf("失败次数过多，IP 已被锁定，请在 %d 秒后重试", res.RetryAfter),
				"retry_after_sec": res.RetryAfter,
			})
		case errors.Is(err, auth.ErrInvalidCreds):
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":              fmt.Sprintf("用户名或密码错误（剩余尝试次数：%d）", res.Remaining),
				"remaining_attempts": res.Remaining,
			})
		default:
			writeError(w, http.StatusInternalServerError, "登录处理失败")
		}
		return
	}

	if !res.Requires2FA && res.Session != nil {
		auth.SetSessionCookie(w, res.Session.ID, res.Session.ExpiresAt)
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLogin2FA(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PreAuthToken string `json:"pre_auth_token"`
		Code         string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	ip := auth.ExtractClientIP(r)
	res, err := s.authMgr.LoginStep2(strings.TrimSpace(req.PreAuthToken), strings.TrimSpace(req.Code), ip, r.UserAgent())
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrRateLimited):
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":           fmt.Sprintf("验证失败次数过多，请在 %d 秒后重试", res.RetryAfter),
				"retry_after_sec": res.RetryAfter,
			})
		case errors.Is(err, auth.ErrInvalidPreAuth):
			writeError(w, http.StatusUnauthorized, "2FA 会话已失效，请重新输入账号密码")
		case errors.Is(err, auth.ErrInvalidTOTP):
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":              fmt.Sprintf("动态验证码错误（剩余尝试次数：%d）", res.Remaining),
				"remaining_attempts": res.Remaining,
			})
		default:
			writeError(w, http.StatusInternalServerError, "2FA 验证失败")
		}
		return
	}
	if res.Session != nil {
		auth.SetSessionCookie(w, res.Session.ID, res.Session.ExpiresAt)
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(auth.SessionCookieName)
	if err != nil || cookie.Value == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"authenticated": false})
		return
	}
	sess, err := s.authMgr.ValidateSession(cookie.Value)
	if err != nil || sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"authenticated": false})
		return
	}
	user, _ := s.store.GetAdminByID(sess.UserID)
	totpEnabled := user != nil && user.TOTPEnabled
	panelPort, _ := s.store.GetSettingOrDefault(config.SettingPanelPort, "")
	panelDomain, _ := s.store.GetSettingOrDefault(config.SettingPanelDomain, "")
	migratedStr, _ := s.store.GetSettingOrDefault(config.SettingPanelMigrated443, "false")

	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"username":      sess.Username,
		"totp_enabled":  totpEnabled,
		"csrf_token":    sess.CSRFToken,
		"panel_port":    panelPort,
		"entry_path":    s.getEntryPath(),
		"panel_domain":  panelDomain,
		"migrated_443":  migratedStr == "true" || migratedStr == "1",
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess, _ := auth.SessionFromContext(r.Context())
	if sess != nil {
		_ = s.authMgr.Logout(sess.ID)
		_ = s.store.AddAuditLog(sess.Username, "logout", "panel", "manual logout", auth.ExtractClientIP(r), "ok")
	}
	auth.ClearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleKickOthers(w http.ResponseWriter, r *http.Request) {
	sess, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	kicked, err := s.authMgr.KickOtherSessions(sess.UserID, sess.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "清理其他会话失败")
		return
	}
	_ = s.store.AddAuditLog(sess.Username, "kick_sessions", "panel", fmt.Sprintf("kicked=%d", kicked), auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"kicked": kicked})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	sess, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	if len(req.NewPassword) < 10 {
		writeError(w, http.StatusBadRequest, "新密码长度至少需要 10 位")
		return
	}
	user, err := s.store.GetAdminByID(sess.UserID)
	if err != nil || user == nil {
		writeError(w, http.StatusInternalServerError, "用户不存在")
		return
	}
	valid, err := crypto.VerifyPassword(req.CurrentPassword, user.PasswordHash)
	if err != nil || !valid {
		writeError(w, http.StatusBadRequest, "当前密码不正确")
		return
	}
	newHash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "密码哈希失败")
		return
	}
	if err := s.store.UpdateAdminPassword(user.ID, newHash); err != nil {
		writeError(w, http.StatusInternalServerError, "更新密码失败")
		return
	}
	_, _ = s.authMgr.KickOtherSessions(user.ID, sess.ID)
	_ = s.store.AddAuditLog(sess.Username, "change_password", user.Username, "password updated and other sessions kicked", auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handle2FASetup(w http.ResponseWriter, r *http.Request) {
	sess, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	secret, err := crypto.GenerateTOTPSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成 TOTP 密钥失败")
		return
	}
	s.pendingTOTPMu.Lock()
	s.pendingTOTP[sess.UserID] = pendingTOTPEntry{
		Secret:    secret,
		ExpiresAt: time.Now().UTC().Add(10 * time.Minute),
	}
	s.pendingTOTPMu.Unlock()

	uri := crypto.BuildOTPAuthURI("VPS Hub", sess.Username, secret)
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":      secret,
		"otpauth_uri": uri,
	})
}

func (s *Server) handle2FAEnable(w http.ResponseWriter, r *http.Request) {
	sess, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}

	s.pendingTOTPMu.Lock()
	entry, exists := s.pendingTOTP[sess.UserID]
	s.pendingTOTPMu.Unlock()
	if !exists || time.Now().UTC().After(entry.ExpiresAt) {
		writeError(w, http.StatusBadRequest, "2FA 初始化密钥已过期，请重新生成")
		return
	}
	valid, err := crypto.VerifyTOTP(entry.Secret, strings.TrimSpace(req.Code), time.Now().UTC())
	if err != nil || !valid {
		writeError(w, http.StatusBadRequest, "6 位动态验证码校验失败")
		return
	}
	if err := s.store.EnableAdminTOTP(sess.UserID, entry.Secret); err != nil {
		writeError(w, http.StatusInternalServerError, "保存 2FA 配置失败")
		return
	}
	s.pendingTOTPMu.Lock()
	delete(s.pendingTOTP, sess.UserID)
	s.pendingTOTPMu.Unlock()

	_ = s.store.AddAuditLog(sess.Username, "enable_2fa", sess.Username, "TOTP 2FA enabled", auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handle2FADisable(w http.ResponseWriter, r *http.Request) {
	sess, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	user, err := s.store.GetAdminByID(sess.UserID)
	if err != nil || user == nil {
		writeError(w, http.StatusInternalServerError, "用户不存在")
		return
	}
	okPwd, err := crypto.VerifyPassword(req.Password, user.PasswordHash)
	if err != nil || !okPwd {
		writeError(w, http.StatusBadRequest, "密码验证失败")
		return
	}
	if user.TOTPEnabled {
		secret, sErr := s.store.GetAdminTOTPSecret(user)
		if sErr != nil {
			writeError(w, http.StatusInternalServerError, "读取 2FA 密钥失败")
			return
		}
		okCode, cErr := crypto.VerifyTOTP(secret, strings.TrimSpace(req.Code), time.Now().UTC())
		if cErr != nil || !okCode {
			writeError(w, http.StatusBadRequest, "2FA 验证码不正确")
			return
		}
	}
	if err := s.store.DisableAdminTOTP(user.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "关闭 2FA 失败")
		return
	}
	_ = s.store.AddAuditLog(sess.Username, "disable_2fa", sess.Username, "TOTP 2FA disabled", auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	sess, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	list, err := s.store.ListUserSessions(sess.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取会话列表失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"current_session_id": sess.ID,
		"sessions":           list,
	})
}

func (s *Server) handleSystemOverview(w http.ResponseWriter, r *http.Request) {
	hostInfo := sys.CollectHostInfo(r.Context())
	hostInfo.PublicIPv4 = s.effectiveHostPublicIPv4(hostInfo.PublicIPv4)
	sd := sys.NewSystemdManager(s.runner)
	services := []sys.ServiceStatus{
		sd.Status(r.Context(), "vps-hub"),
		sd.Status(r.Context(), "xray"),
		sd.Status(r.Context(), "caddy"),
		sd.Status(r.Context(), "hysteria-server"),
		sd.Status(r.Context(), "dae"),
	}
	panelPort, _ := s.store.GetSettingOrDefault(config.SettingPanelPort, "")
	panelDomain, _ := s.store.GetSettingOrDefault(config.SettingPanelDomain, "")
	migratedStr, _ := s.store.GetSettingOrDefault(config.SettingPanelMigrated443, "false")

	writeJSON(w, http.StatusOK, map[string]any{
		"build":        s.buildInfo,
		"host":         hostInfo,
		"services":     services,
		"panel_port":   panelPort,
		"entry_path":   s.getEntryPath(),
		"panel_domain": panelDomain,
		"migrated_443": migratedStr == "true" || migratedStr == "1",
	})
}

func (s *Server) handleSystemInterfaces(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"interfaces": sys.ListNetworkInterfaces(),
	})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	mirror, err := s.store.GetSettingOrDefault(config.SettingGitHubMirror, "")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取系统设置失败")
		return
	}
	hostIPv4Override, err := s.store.GetSettingOrDefault(config.SettingHostPublicIPv4Override, "")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取系统设置失败")
		return
	}
	smtpCfg, err := notify.LoadSMTPConfig(s.store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取 SMTP 设置失败")
		return
	}
	hasPassword := smtpCfg.Password != ""
	smtpCfg.Password = ""

	writeJSON(w, http.StatusOK, map[string]any{
		"github_mirror_prefix":     mirror,
		"host_public_ipv4_override": hostIPv4Override,
		"smtp": map[string]any{
			"enabled":      smtpCfg.Enabled,
			"host":         smtpCfg.Host,
			"port":         smtpCfg.Port,
			"username":     smtpCfg.Username,
			"has_password": hasPassword,
			"from":         smtpCfg.From,
			"to":           smtpCfg.To,
			"tls_mode":     smtpCfg.TLSMode,
		},
	})
}

func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	sess, _ := auth.SessionFromContext(r.Context())
	var req struct {
		GitHubMirrorPrefix     string `json:"github_mirror_prefix"`
		HostPublicIPv4Override string `json:"host_public_ipv4_override"`
		SMTP                   struct {
			Enabled  bool   `json:"enabled"`
			Host     string `json:"host"`
			Port     int    `json:"port"`
			Username string `json:"username"`
			Password string `json:"password"`
			From     string `json:"from"`
			To       string `json:"to"`
			TLSMode  string `json:"tls_mode"`
		} `json:"smtp"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}

	mirror := strings.TrimSpace(req.GitHubMirrorPrefix)
	if mirror != "" && !strings.HasPrefix(mirror, "https://") && !strings.HasPrefix(mirror, "http://") {
		writeError(w, http.StatusBadRequest, "GitHub 加速前缀必须以 https:// 或 http:// 开头")
		return
	}
	if err := s.store.SetSetting(config.SettingGitHubMirror, mirror, false); err != nil {
		writeError(w, http.StatusInternalServerError, "保存加速前缀失败")
		return
	}

	ipv4Override := strings.TrimSpace(req.HostPublicIPv4Override)
	if ipv4Override != "" {
		ip := net.ParseIP(ipv4Override)
		if ip == nil || ip.To4() == nil {
			writeError(w, http.StatusBadRequest, "锁定宿主机公网 IPv4 必须是有效的 IPv4 地址（或留空自动探测）")
			return
		}
		ipv4Override = ip.To4().String()
	}
	if err := s.store.SetSetting(config.SettingHostPublicIPv4Override, ipv4Override, false); err != nil {
		writeError(w, http.StatusInternalServerError, "保存宿主机公网 IPv4 锁定设置失败")
		return
	}

	tlsMode := strings.ToLower(strings.TrimSpace(req.SMTP.TLSMode))
	if tlsMode == "" {
		tlsMode = "starttls"
	}
	if tlsMode != "tls" && tlsMode != "starttls" && tlsMode != "none" {
		writeError(w, http.StatusBadRequest, "SMTP TLS 模式仅支持 tls / starttls / none")
		return
	}
	port := req.SMTP.Port
	if port <= 0 || port > 65535 {
		port = 587
	}

	pairs := []struct {
		key string
		val string
	}{
		{config.SettingSMTPEnabled, strconv.FormatBool(req.SMTP.Enabled)},
		{config.SettingSMTPHost, strings.TrimSpace(req.SMTP.Host)},
		{config.SettingSMTPPort, strconv.Itoa(port)},
		{config.SettingSMTPUser, strings.TrimSpace(req.SMTP.Username)},
		{config.SettingSMTPFrom, strings.TrimSpace(req.SMTP.From)},
		{config.SettingSMTPTo, strings.TrimSpace(req.SMTP.To)},
		{config.SettingSMTPTLSMode, tlsMode},
	}
	for _, p := range pairs {
		if err := s.store.SetSetting(p.key, p.val, false); err != nil {
			writeError(w, http.StatusInternalServerError, "保存 SMTP 配置失败")
			return
		}
	}
	if req.SMTP.Password != "" {
		if err := s.store.SetSetting(config.SettingSMTPPass, req.SMTP.Password, true); err != nil {
			writeError(w, http.StatusInternalServerError, "加密保存 SMTP 密码失败")
			return
		}
	}

	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "update_settings", "settings", "updated registry mirror & SMTP settings", auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTestSMTP(w http.ResponseWriter, r *http.Request) {
	sess, _ := auth.SessionFromContext(r.Context())
	var req struct {
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Username string `json:"username"`
		Password string `json:"password"`
		From     string `json:"from"`
		To       string `json:"to"`
		TLSMode  string `json:"tls_mode"`
	}
	_ = decodeJSON(r, &req)

	cfg, err := notify.LoadSMTPConfig(s.store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取 SMTP 配置失败")
		return
	}
	if h := strings.TrimSpace(req.Host); h != "" {
		cfg.Host = h
	}
	if req.Port > 0 && req.Port <= 65535 {
		cfg.Port = req.Port
	}
	if u := strings.TrimSpace(req.Username); u != "" {
		cfg.Username = u
	}
	if req.Password != "" {
		cfg.Password = req.Password
	}
	if f := strings.TrimSpace(req.From); f != "" {
		cfg.From = f
	}
	if t := strings.TrimSpace(req.To); t != "" {
		cfg.To = t
	}
	if m := strings.TrimSpace(req.TLSMode); m != "" {
		cfg.TLSMode = m
	}

	hostInfo := sys.CollectHostInfo(r.Context())
	hostInfo.PublicIPv4 = s.effectiveHostPublicIPv4(hostInfo.PublicIPv4)
	port, _ := s.store.GetSettingOrDefault(config.SettingPanelPort, "")
	entryPath := s.getEntryPath()
	entryURL := fmt.Sprintf("https://%s:%s/%s/", hostInfo.PublicIPv4, port, entryPath)
	migratedStr, _ := s.store.GetSettingOrDefault(config.SettingPanelMigrated443, "false")
	panelDomain, _ := s.store.GetSettingOrDefault(config.SettingPanelDomain, "")
	if (migratedStr == "true" || migratedStr == "1") && strings.TrimSpace(panelDomain) != "" {
		entryURL = fmt.Sprintf("https://%s/%s/", strings.TrimSpace(panelDomain), entryPath)
	}
	htmlBody := notify.RenderTestEmail(hostInfo.Hostname, entryURL, s.buildInfo.Version)

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	err = notify.Send(ctx, cfg, notify.Message{
		To:       cfg.To,
		Subject:  "[VPS Hub] SMTP 邮件通知测试成功",
		HTMLBody: htmlBody,
	})
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	if err != nil {
		_ = s.store.AddAuditLog(actor, "smtp_test", cfg.Host, err.Error(), auth.ExtractClientIP(r), "failed")
		writeError(w, http.StatusBadRequest, "测试邮件发送失败: "+err.Error())
		return
	}
	_ = s.store.AddAuditLog(actor, "smtp_test", cfg.To, "test email delivered", auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAuditLogs(w http.ResponseWriter, _ *http.Request) {
	logs, err := s.store.ListAuditLogs(100)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取审计日志失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}
