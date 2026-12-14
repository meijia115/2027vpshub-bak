package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/sys"
	"github.com/meijia115/2027vpshub/internal/webmgr"
)

func (s *Server) handleSitesList(w http.ResponseWriter, _ *http.Request) {
	sites, err := webmgr.ListSites(s.store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "加载站点列表失败: "+err.Error())
		return
	}
	fsm, err := webmgr.DetectFSMState(s.store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取 Caddy/Xray 状态机失败: "+err.Error())
		return
	}
	panelDomain, _ := s.store.GetSettingOrDefault(config.SettingPanelDomain, "")
	panelPort, _ := s.store.GetSettingOrDefault(config.SettingPanelPort, "")
	migratedStr, _ := s.store.GetSettingOrDefault(config.SettingPanelMigrated443, "false")

	writeJSON(w, http.StatusOK, map[string]any{
		"sites":   sites,
		"fsm":     fsm,
		"presets": webmgr.QuickProxyPresets(s.store),
		"panel": map[string]any{
			"domain":       panelDomain,
			"migrated_443": migratedStr == "true" || migratedStr == "1",
			"port":         panelPort,
			"entry_path":   s.getEntryPath(),
		},
	})
}

func (s *Server) handleSitesCreate(w http.ResponseWriter, r *http.Request) {
	var req webmgr.SiteInput
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	site, err := webmgr.CreateSite(ctx, s.paths, s.store, s.runner, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "site_create", site.Domain, site.SiteType, auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"site": site})
}

func (s *Server) handleSitesUpdate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效站点 ID")
		return
	}
	var req webmgr.SiteInput
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	site, err := webmgr.UpdateSite(ctx, s.paths, s.store, s.runner, id, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "site_update", site.Domain, site.SiteType, auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"site": site})
}

func (s *Server) handleSitesDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效站点 ID")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := webmgr.DeleteSite(ctx, s.paths, s.store, s.runner, id); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "site_delete", strconv.FormatInt(id, 10), "site removed", auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSitesUpload(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效站点 ID")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, webmgr.MaxSiteUploadBytes)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("单次上传大小不能超过 %d MiB", webmgr.MaxSiteUploadBytes>>20))
			return
		}
		writeError(w, http.StatusBadRequest, "解析上传表单失败: "+err.Error())
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}

	var fileHeaders []*multipart.FileHeader
	if r.MultipartForm != nil {
		fileHeaders = append(fileHeaders, r.MultipartForm.File["files"]...)
		fileHeaders = append(fileHeaders, r.MultipartForm.File["file"]...)
	}

	opts := webmgr.SiteUploadOptions{
		StripTopDir:        r.FormValue("strip_top_dir") != "false",
		CleanBeforeExtract: r.FormValue("clean_before_extract") == "true",
	}
	res, err := webmgr.HandleSiteUpload(s.store, id, fileHeaders, opts)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "site_upload", strconv.FormatInt(id, 10),
		fmt.Sprintf("files=%d bytes=%d", res.FileCount, res.TotalBytes), auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"root_path":  res.RootPath,
		"file_count": res.FileCount,
		"total_bytes": res.TotalBytes,
	})
}

func (s *Server) handleSitesListFiles(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效站点 ID")
		return
	}
	subdir := r.URL.Query().Get("subdir")
	rootPath, curSub, entries, err := webmgr.ListSiteFiles(s.store, id, subdir)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"root_path": rootPath,
		"subdir":    curSub,
		"entries":   entries,
	})
}

func (s *Server) handleSitesDeleteFile(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效站点 ID")
		return
	}
	relPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if relPath == "" {
		var req struct {
			Path string `json:"path"`
		}
		_ = decodeJSON(r, &req)
		relPath = strings.TrimSpace(req.Path)
	}
	if err := webmgr.DeleteSiteFile(s.store, id, relPath); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "site_file_delete", strconv.FormatInt(id, 10), relPath, auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSitesFixPermissions(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效站点 ID")
		return
	}
	rootPath, owner, count, err := webmgr.FixSitePermissions(s.store, id)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "site_fix_permissions", strconv.FormatInt(id, 10),
		fmt.Sprintf("owner=%s count=%d", owner, count), auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"root_path": rootPath,
		"owner":     owner,
		"count":     count,
	})
}

func (s *Server) handleSitesMigratePanel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain        string `json:"domain"`
		CloseTempPort bool   `json:"close_temp_port"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	newURL, err := webmgr.MigratePanelTo443(ctx, s.paths, s.store, s.runner, req.Domain, req.CloseTempPort)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "panel_migrate_443", req.Domain, "close_temp_port="+strconv.FormatBool(req.CloseTempPort), auth.ExtractClientIP(r), "ok")

	if req.CloseTempPort {
		// Delay restart briefly so the HTTP response flushes cleanly to the client.
		go func() {
			time.Sleep(600 * time.Millisecond)
			sd := sys.NewSystemdManager(s.runner)
			_ = sd.Restart(context.Background(), "vps-hub")
		}()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"new_url":    newURL,
		"restarting": req.CloseTempPort,
	})
}

func (s *Server) handleCaddyfilePreview(w http.ResponseWriter, _ *http.Request) {
	fsm, err := webmgr.DetectFSMState(s.store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	raw, err := os.ReadFile(s.paths.CaddyfilePath)
	content := ""
	if err == nil {
		content = string(raw)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"fsm":       fsm,
		"caddyfile": content,
	})
}

func (s *Server) handleCertsList(w http.ResponseWriter, _ *http.Request) {
	certs, err := webmgr.ListCertificates(s.store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "加载证书列表失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"certs":         certs,
		"acme_settings": webmgr.GetACMESettings(s.store),
	})
}

func (s *Server) handleCertsIssue(w http.ResponseWriter, r *http.Request) {
	var req webmgr.IssueCertRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	domain := strings.TrimSpace(req.Domain)
	if err := webmgr.ValidateDomain(domain); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.tryBeginCertJob(domain) {
		writeError(w, http.StatusConflict, "该域名正在签发或续期中，请勿重复提交")
		return
	}

	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	clientIP := auth.ExtractClientIP(r)

	go func() {
		defer s.endCertJob(domain)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		err := webmgr.IssueCertificate(ctx, s.paths, s.store, s.runner, s.sse.Publish, req)
		if err != nil {
			_ = s.store.AddAuditLog(actor, "cert_issue", domain, err.Error(), clientIP, "failed")
			s.publishACMEDone(domain, false, err.Error())
			return
		}
		_ = s.store.AddAuditLog(actor, "cert_issue", domain, "ca="+req.CAProvider+" challenge="+req.ChallengeType, clientIP, "ok")
		s.publishACMEDone(domain, true, "证书签发并部署成功")
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{"started": true, "domain": domain})
}

func (s *Server) handleCertsRenew(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效证书 ID")
		return
	}
	jobKey := "renew-" + strconv.FormatInt(id, 10)
	if !s.tryBeginCertJob(jobKey) {
		writeError(w, http.StatusConflict, "该证书正在续期中")
		return
	}

	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	clientIP := auth.ExtractClientIP(r)

	go func() {
		defer s.endCertJob(jobKey)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		err := webmgr.RenewCertificate(ctx, s.paths, s.store, s.runner, s.sse.Publish, id)
		if err != nil {
			_ = s.store.AddAuditLog(actor, "cert_renew", jobKey, err.Error(), clientIP, "failed")
			s.publishACMEDone(jobKey, false, err.Error())
			return
		}
		_ = s.store.AddAuditLog(actor, "cert_renew", jobKey, "renewed", clientIP, "ok")
		s.publishACMEDone(jobKey, true, "证书续期完成")
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{"started": true})
}

func (s *Server) handleCertsDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效证书 ID")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := webmgr.DeleteCertificate(ctx, s.paths, s.store, s.runner, id); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "cert_delete", strconv.FormatInt(id, 10), "certificate deleted", auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) publishACMEDone(topic string, ok bool, message string) {
	payload, _ := json.Marshal(map[string]any{
		"topic":   topic,
		"ok":      ok,
		"message": message,
	})
	s.sse.Publish("acme_done", topic, string(payload))
}
