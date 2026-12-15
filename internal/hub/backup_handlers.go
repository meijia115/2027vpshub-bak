package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
	"github.com/meijia115/2027vpshub/internal/backup"
	"github.com/meijia115/2027vpshub/internal/config"
)

const maxBackupUploadBytes int64 = 128 << 20 // 128 MiB

func (s *Server) handleBackupStatus(w http.ResponseWriter, _ *http.Request) {
	cfg := backup.GetBackupConfig(s.store)
	scope := backup.DetectDynamicScope(s.store, s.paths)
	records, err := backup.ListBackupRecords(s.store, 30)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.backupMu.Lock()
	running := s.backupRunning
	s.backupMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"config":  cfg,
		"scope":   scope,
		"records": records,
		"running": running,
	})
}

func (s *Server) handleBackupSaveConfig(w http.ResponseWriter, r *http.Request) {
	var req backup.BackupConfig
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	if err := backup.SaveBackupConfig(s.store, req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "backup_config_save", req.Repo, "updated", auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"config": backup.GetBackupConfig(s.store)})
}

func (s *Server) handleBackupTestGitHub(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Repo string `json:"repo"`
		PAT  string `json:"pat"`
	}
	if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	res, err := backup.TestGitHubConnection(ctx, s.store, "", req.Repo, req.PAT)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
}

func (s *Server) handleBackupRun(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Modules []string `json:"modules"`
	}
	if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	modules, err := backup.NormalizeBackupModules(req.Modules)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.tryBeginBackupJob() {
		writeError(w, http.StatusConflict, "已有备份任务正在运行中，请稍候")
		return
	}
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	clientIP := auth.ExtractClientIP(r)

	go func() {
		defer s.endBackupJob()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()

		rec, err := backup.RunBackupWithOptions(ctx, s.paths, s.store, s.runner, s.sse.Publish, "", "manual", s.buildInfo.Version, modules)
		ok := err == nil
		msg := "备份任务完成"
		if err != nil {
			msg = err.Error()
			_ = s.store.AddAuditLog(actor, "backup_run", "manual", msg, clientIP, "failed")
		} else if rec != nil {
			_ = s.store.AddAuditLog(actor, "backup_run", rec.Tag, "modules="+strings.Join(modules, ","), clientIP, "ok")
		}
		payload, _ := json.Marshal(map[string]any{
			"ok":      ok,
			"message": msg,
			"record":  rec,
		})
		s.sse.Publish("backup_done", "manual", string(payload))
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{"started": true, "modules": modules})
}

func (s *Server) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Modules    []string `json:"modules"`
		Passphrase string   `json:"passphrase"`
	}
	if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	modules, err := backup.NormalizeBackupModules(req.Modules)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	passphrase := req.Passphrase
	if strings.TrimSpace(passphrase) == "" {
		passphrase, _ = s.store.GetSettingOrDefault(config.SettingBackupPass, "")
	}
	if strings.TrimSpace(passphrase) == "" {
		writeError(w, http.StatusBadRequest, "请先在策略中设置独立备份加密口令，或在导出时临时输入口令")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	tag := "backup-" + time.Now().UTC().Format("20060102-150405")
	packRes, err := backup.BuildEncryptedBackupWithOptions(ctx, s.paths, s.store, s.runner, backup.BackupOptions{
		Tag:        tag,
		AppVersion: s.buildInfo.Version,
		Passphrase: passphrase,
		Modules:    modules,
	}, func(msg string) {
		s.sse.Publish("backup_log", tag, msg)
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "backup_export", tag, "modules="+strings.Join(modules, ","), auth.ExtractClientIP(r), "ok")

	filename := backup.FormatBackupExportFilename(tag, packRes.Manifest.Modules)
	escaped := url.PathEscape(filename)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="vpshub-backup.enc"; filename*=UTF-8''%s`, escaped))
	w.Header().Set("X-Backup-Filename", escaped)
	w.Header().Set("Content-Length", strconv.Itoa(len(packRes.EncryptedBytes)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(packRes.EncryptedBytes)
}

func (s *Server) handleBackupGitHubReleases(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	entries, err := backup.ListGitHubBackups(ctx, s.store, "")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"releases": entries})
}

func (s *Server) handleBackupInspectGitHub(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AssetID    int64  `json:"asset_id"`
		Passphrase string `json:"passphrase"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	if req.AssetID <= 0 || req.Passphrase == "" {
		writeError(w, http.StatusBadRequest, "请提供有效的 Release Asset ID 与备份加密口令")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	encBytes, err := backup.DownloadGitHubBackupAsset(ctx, s.store, "", req.AssetID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	inspect, err := backup.InspectArchive(encBytes, req.Passphrase)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"inspect": inspect})
}

func (s *Server) handleBackupRestoreGitHub(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AssetID            int64    `json:"asset_id"`
		Passphrase         string   `json:"passphrase"`
		RestorePG          bool     `json:"restore_pg"`
		TargetPGDSN        string   `json:"target_pg_dsn"`
		Modules            []string `json:"modules"`
		InstallMissingApps bool     `json:"install_missing_apps"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	if req.AssetID <= 0 || req.Passphrase == "" {
		writeError(w, http.StatusBadRequest, "请提供有效的 Release Asset ID 与备份加密口令")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	encBytes, err := backup.DownloadGitHubBackupAsset(ctx, s.store, "", req.AssetID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var logs []string
	inspect, err := backup.ExecuteRestore(ctx, s.paths, s.runner, encBytes, req.Passphrase, backup.RestoreOptions{
		RestorePG:          req.RestorePG,
		TargetPGDSN:        req.TargetPGDSN,
		Modules:            req.Modules,
		InstallMissingApps: req.InstallMissingApps,
	}, func(msg string) {
		logs = append(logs, msg)
		s.sse.Publish("backup_log", "restore", msg)
	})
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	if err != nil {
		_ = s.store.AddAuditLog(actor, "backup_restore_github", strconv.FormatInt(req.AssetID, 10), err.Error(), auth.ExtractClientIP(r), "failed")
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.store.AddAuditLog(actor, "backup_restore_github", strconv.FormatInt(req.AssetID, 10), "modules="+strings.Join(req.Modules, ","), auth.ExtractClientIP(r), "ok")
	s.finishBackupRestoreResponse(w, inspect, logs)
}

type uploadedRestoreParams struct {
	data               []byte
	passphrase         string
	restorePG          bool
	targetPGDSN        string
	modules            []string
	installMissingApps bool
}

func parseModulesFormValue(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if strings.HasPrefix(raw, "[") {
		var list []string
		if json.Unmarshal([]byte(raw), &list) == nil {
			return list
		}
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func readUploadedBackupArchive(w http.ResponseWriter, r *http.Request) (uploadedRestoreParams, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBackupUploadBytes)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		return uploadedRestoreParams{}, err
	}
	passphrase := r.FormValue("passphrase")
	restorePGStr := strings.ToLower(strings.TrimSpace(r.FormValue("restore_pg")))
	restorePG := restorePGStr == "true" || restorePGStr == "1"
	targetPGDSN := strings.TrimSpace(r.FormValue("target_pg_dsn"))
	installAppsStr := strings.ToLower(strings.TrimSpace(r.FormValue("install_missing_apps")))
	installMissingApps := installAppsStr == "true" || installAppsStr == "1"
	modules := parseModulesFormValue(r.FormValue("modules"))

	f, _, err := r.FormFile("file")
	if err != nil {
		return uploadedRestoreParams{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return uploadedRestoreParams{}, err
	}
	return uploadedRestoreParams{
		data:               data,
		passphrase:         passphrase,
		restorePG:          restorePG,
		targetPGDSN:        targetPGDSN,
		modules:            modules,
		installMissingApps: installMissingApps,
	}, nil
}

func (s *Server) handleBackupInspectUpload(w http.ResponseWriter, r *http.Request) {
	params, err := readUploadedBackupArchive(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "读取上传归档失败: "+err.Error())
		return
	}
	if params.passphrase == "" {
		writeError(w, http.StatusBadRequest, "请输入备份加密口令")
		return
	}
	inspect, err := backup.InspectArchive(params.data, params.passphrase)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"inspect": inspect})
}

func (s *Server) handleBackupRestoreUpload(w http.ResponseWriter, r *http.Request) {
	params, err := readUploadedBackupArchive(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "读取上传归档失败: "+err.Error())
		return
	}
	if params.passphrase == "" {
		writeError(w, http.StatusBadRequest, "请输入备份加密口令")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	var logs []string
	inspect, err := backup.ExecuteRestore(ctx, s.paths, s.runner, params.data, params.passphrase, backup.RestoreOptions{
		RestorePG:          params.restorePG,
		TargetPGDSN:        params.targetPGDSN,
		Modules:            params.modules,
		InstallMissingApps: params.installMissingApps,
	}, func(msg string) {
		logs = append(logs, msg)
		s.sse.Publish("backup_log", "restore", msg)
	})
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	if err != nil {
		_ = s.store.AddAuditLog(actor, "backup_restore_upload", "local_file", err.Error(), auth.ExtractClientIP(r), "failed")
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.store.AddAuditLog(actor, "backup_restore_upload", "local_file", "modules="+strings.Join(params.modules, ","), auth.ExtractClientIP(r), "ok")
	s.finishBackupRestoreResponse(w, inspect, logs)
}

func (s *Server) finishBackupRestoreResponse(w http.ResponseWriter, inspect *backup.InspectResult, logs []string) {
	restarting := inspect != nil && inspect.PanelRestored
	newEntryURL := ""
	if restarting {
		newEntryURL = buildRestoredEntryURL(inspect)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"restarting":    restarting,
		"new_entry_url": newEntryURL,
		"inspect":       inspect,
		"logs":          logs,
	})
	if restarting {
		go func() {
			time.Sleep(1200 * time.Millisecond)
			_, _ = s.runner.Run(context.Background(), "systemctl", "restart", "vps-hub")
		}()
	}
}

func buildRestoredEntryURL(inspect *backup.InspectResult) string {
	if inspect == nil {
		return "/"
	}
	entry := strings.Trim(strings.TrimSpace(inspect.RestoredEntryPath), "/")
	if entry == "" {
		return "/"
	}
	domain := strings.TrimSpace(inspect.RestoredPanelDomain)
	if inspect.RestoredMigrated443 && domain != "" {
		return fmt.Sprintf("https://%s/%s/", domain, entry)
	}
	return fmt.Sprintf("/%s/", entry)
}
