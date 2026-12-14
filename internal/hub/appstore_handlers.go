package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/appstore"
	"github.com/meijia115/2027vpshub/internal/auth"
	"github.com/meijia115/2027vpshub/internal/config"
)

func (s *Server) newInstaller() *appstore.Installer {
	return appstore.NewInstaller(s.paths, s.store, s.runner, s.sse.Publish)
}

func (s *Server) handleAppstoreList(w http.ResponseWriter, r *http.Request) {
	mirror, _ := s.store.GetSettingOrDefault(config.SettingGitHubMirror, "")
	var manifest *appstore.DepsManifest
	if r.URL.Query().Get("refresh") == "1" {
		mCtx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		m, err := appstore.FetchSnapshotManifest(mCtx, nil, mirror)
		cancel()
		if err == nil {
			manifest = m
			s.cacheManifest(m)
		}
	}
	if manifest == nil {
		manifest = s.getCachedManifest()
	}
	if manifest == nil {
		mCtx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		if m, err := appstore.FetchSnapshotManifest(mCtx, nil, mirror); err == nil {
			manifest = m
			s.cacheManifest(m)
		}
		cancel()
	}

	pkgs, err := appstore.ListPackages(r.Context(), s.store, s.runner, manifest)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "加载软件商店目录失败: "+err.Error())
		return
	}
	syncedAt := ""
	if manifest != nil {
		syncedAt = manifest.SyncedAt
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"packages":         pkgs,
		"snapshot_repo":    config.DefaultSnapshotRepo,
		"snapshot_tag":     config.DefaultSnapshotTag,
		"snapshot_synced":  syncedAt,
		"github_mirror":    mirror,
	})
}

func (s *Server) handleAppstoreCheckUpdates(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	updates, err := s.newInstaller().CheckAllUpstreamUpdates(ctx)
	if err != nil {
		writeError(w, http.StatusBadRequest, "检查上游更新失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"updates": updates})
}

func (s *Server) handleAppstorePreflight(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	if _, ok := appstore.CatalogSpec(slug); !ok {
		writeError(w, http.StatusNotFound, "未知软件包")
		return
	}
	res := s.newInstaller().Preflight(r.Context(), slug)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAppstoreCreateSwap(w http.ResponseWriter, r *http.Request) {
	sess, _ := auth.SessionFromContext(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	if err := s.newInstaller().CreateSwap2GB(ctx); err != nil {
		writeError(w, http.StatusBadRequest, "创建 2 GB Swap 失败: "+err.Error())
		return
	}
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "create_swap", s.paths.SwapFilePath, "created 2GB swapfile", auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAppstoreInstall(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	if _, ok := appstore.CatalogSpec(slug); !ok {
		writeError(w, http.StatusNotFound, "未知软件包")
		return
	}
	var req struct {
		Mode string `json:"mode"`
	}
	_ = decodeJSON(r, &req)
	if req.Mode == "" {
		req.Mode = "auto"
	}

	if !s.tryBeginInstallJob(slug) {
		writeError(w, http.StatusConflict, "该软件包正在安装或升级中，请勿重复提交")
		return
	}

	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	clientIP := auth.ExtractClientIP(r)

	go func() {
		defer s.endInstallJob(slug)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		err := s.newInstaller().Install(ctx, slug, req.Mode)
		if err != nil {
			_ = s.store.AddAuditLog(actor, "app_install", slug, err.Error(), clientIP, "failed")
			s.publishAppstoreDone(slug, false, err.Error())
			return
		}
		_ = s.store.AddAuditLog(actor, "app_install", slug, "mode="+req.Mode, clientIP, "ok")
		s.publishAppstoreDone(slug, true, "安装完成")
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{"started": true, "slug": slug})
}

func (s *Server) handleAppstoreBatchInstall(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Slugs []string `json:"slugs"`
		Mode  string   `json:"mode"`
	}
	if err := decodeJSON(r, &req); err != nil || len(req.Slugs) == 0 {
		writeError(w, http.StatusBadRequest, "请至少选择一个软件包")
		return
	}
	if req.Mode == "" {
		req.Mode = "auto"
	}
	for _, slug := range req.Slugs {
		if _, ok := appstore.CatalogSpec(slug); !ok {
			writeError(w, http.StatusBadRequest, "包含未知软件包: "+slug)
			return
		}
	}

	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	clientIP := auth.ExtractClientIP(r)

	go func(slugs []string, mode string) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		inst := s.newInstaller()
		for _, slug := range slugs {
			if !s.tryBeginInstallJob(slug) {
				s.sse.Publish("appstore_log", slug, "任务已在执行中，跳过重复调度")
				continue
			}
			err := inst.Install(ctx, slug, mode)
			s.endInstallJob(slug)
			if err != nil {
				_ = s.store.AddAuditLog(actor, "app_batch_install", slug, err.Error(), clientIP, "failed")
				s.publishAppstoreDone(slug, false, err.Error())
			} else {
				_ = s.store.AddAuditLog(actor, "app_batch_install", slug, "mode="+mode, clientIP, "ok")
				s.publishAppstoreDone(slug, true, "安装完成")
			}
		}
	}(append([]string(nil), req.Slugs...), req.Mode)

	writeJSON(w, http.StatusAccepted, map[string]any{"started": true, "count": len(req.Slugs)})
}

func (s *Server) handleAppstoreUninstall(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if err := s.newInstaller().Uninstall(ctx, slug); err != nil {
		_ = s.store.AddAuditLog(actor, "app_uninstall", slug, err.Error(), auth.ExtractClientIP(r), "failed")
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.store.AddAuditLog(actor, "app_uninstall", slug, "uninstalled cleanly", auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAppstoreServiceAction(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := s.newInstaller().ServiceAction(ctx, slug, req.Action); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "app_service", slug, "action="+req.Action, auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAppstoreServiceLogs(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	logs, err := s.newInstaller().ServiceLogs(ctx, slug, 120)
	if err != nil && logs == "" {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

func (s *Server) handleAppstoreUpdateRegistry(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	var req appstore.CustomRegistryOverride
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	req.CustomRepo = strings.TrimSpace(req.CustomRepo)
	req.CustomTag = strings.TrimSpace(req.CustomTag)
	req.StaticTarURL = strings.TrimSpace(req.StaticTarURL)
	req.StaticSHA256 = strings.TrimSpace(req.StaticSHA256)
	if err := appstore.UpdateRegistryOverride(s.store, slug, req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTeldriveGet(w http.ResponseWriter, _ *http.Request) {
	view, err := appstore.GetTeldriveWizardView(s.store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleTeldriveTestPG(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DSN string `json:"dsn"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	shortVer, fullVer, err := appstore.TestPostgresDSN(r.Context(), req.DSN)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"pg_version":   shortVer,
		"full_version": fullVer,
	})
}

func (s *Server) handleTeldriveGenKeys(w http.ResponseWriter, _ *http.Request) {
	k1, err := appstore.EnsureRandomHex32()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	k2, err := appstore.EnsureRandomHex32()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	k3, err := appstore.EnsureRandomHex32()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"signing_key": k1,
		"data_key":    k2,
		"enc_key_v1":  k3,
	})
}

func (s *Server) handleTeldriveStage1(w http.ResponseWriter, r *http.Request) {
	var req appstore.TeldriveStage1Request
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	pgVer, err := appstore.SaveTeldriveStage1(ctx, s.paths, s.store, s.runner, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "teldrive_stage1", "teldrive", "pg_version="+pgVer, auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pg_version": pgVer})
}

func (s *Server) handleTeldriveStage2(w http.ResponseWriter, r *http.Request) {
	var req appstore.TeldriveStage2Request
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := appstore.SaveTeldriveStage2(ctx, s.paths, s.store, s.runner, req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	port := req.RclonePort
	if port <= 0 {
		port = 18080
	}
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "teldrive_stage2", "rclone-webdav", fmt.Sprintf("127.0.0.1:%d", port), auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"rclone_bind_addr": fmt.Sprintf("127.0.0.1:%d", port),
	})
}

func (s *Server) handleAria2Get(w http.ResponseWriter, _ *http.Request) {
	view, err := appstore.EnsureAria2Initialized(s.paths, s.store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleAria2Save(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RPCSecret   string `json:"rpc_secret"`
		DownloadDir string `json:"download_dir"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := appstore.SaveAria2Config(ctx, s.paths, s.store, s.runner, req.RPCSecret, req.DownloadDir); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleOpenListGet(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, appstore.GetOpenListConfig(s.paths, s.store))
}

func (s *Server) handleOpenListSave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Port              int    `json:"port"`
		NewPassword       string `json:"new_password"`
		RandomizePassword bool   `json:"randomize_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	out, err := appstore.SaveOpenListConfig(ctx, s.paths, s.store, s.runner, req.Port, req.NewPassword, req.RandomizePassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "admin_output": out})
}

func (s *Server) publishAppstoreDone(slug string, ok bool, message string) {
	payload, _ := json.Marshal(map[string]any{
		"slug":    slug,
		"ok":      ok,
		"message": message,
	})
	s.sse.Publish("appstore_done", slug, string(payload))
}
