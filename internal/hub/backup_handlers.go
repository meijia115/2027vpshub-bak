package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
	"github.com/meijia115/2027vpshub/internal/backup"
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

		rec, err := backup.RunBackup(ctx, s.paths, s.store, s.runner, s.sse.Publish, "", "manual", s.buildInfo.Version)
		ok := err == nil
		msg := "备份任务完成"
		if err != nil {
			msg = err.Error()
			_ = s.store.AddAuditLog(actor, "backup_run", "manual", msg, clientIP, "failed")
		} else if rec != nil {
			_ = s.store.AddAuditLog(actor, "backup_run", rec.Tag, "uploaded", clientIP, "ok")
		}
		payload, _ := json.Marshal(map[string]any{
			"ok":      ok,
			"message": msg,
			"record":  rec,
		})
		s.sse.Publish("backup_done", "manual", string(payload))
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{"started": true})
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
		AssetID    int64  `json:"asset_id"`
		Passphrase string `json:"passphrase"`
		RestorePG  bool   `json:"restore_pg"`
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
		RestorePG: req.RestorePG,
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
	s.finishBackupRestoreResponse(w, inspect, logs)
}

func readUploadedBackupArchive(w http.ResponseWriter, r *http.Request) ([]byte, string, bool, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBackupUploadBytes)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		return nil, "", false, err
	}
	passphrase := r.FormValue("passphrase")
	restorePGStr := strings.ToLower(strings.TrimSpace(r.FormValue("restore_pg")))
	restorePG := restorePGStr == "true" || restorePGStr == "1"

	f, _, err := r.FormFile("file")
	if err != nil {
		return nil, "", false, err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, "", false, err
	}
	return data, passphrase, restorePG, nil
}

func (s *Server) handleBackupInspectUpload(w http.ResponseWriter, r *http.Request) {
	encBytes, passphrase, _, err := readUploadedBackupArchive(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "读取上传归档失败: "+err.Error())
		return
	}
	if passphrase == "" {
		writeError(w, http.StatusBadRequest, "请输入备份加密口令")
		return
	}
	inspect, err := backup.InspectArchive(encBytes, passphrase)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"inspect": inspect})
}

func (s *Server) handleBackupRestoreUpload(w http.ResponseWriter, r *http.Request) {
	encBytes, passphrase, restorePG, err := readUploadedBackupArchive(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "读取上传归档失败: "+err.Error())
		return
	}
	if passphrase == "" {
		writeError(w, http.StatusBadRequest, "请输入备份加密口令")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	var logs []string
	inspect, err := backup.ExecuteRestore(ctx, s.paths, s.runner, encBytes, passphrase, backup.RestoreOptions{
		RestorePG: restorePG,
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
	s.finishBackupRestoreResponse(w, inspect, logs)
}

func (s *Server) finishBackupRestoreResponse(w http.ResponseWriter, inspect *backup.InspectResult, logs []string) {
	newEntryURL := buildRestoredEntryURL(inspect)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"restarting":    true,
		"new_entry_url": newEntryURL,
		"inspect":       inspect,
		"logs":          logs,
	})
	go func() {
		time.Sleep(1200 * time.Millisecond)
		_, _ = s.runner.Run(context.Background(), "systemctl", "restart", "vps-hub")
	}()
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
