package hub

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/firewall"
	"github.com/meijia115/2027vpshub/internal/keepalive"
	"github.com/meijia115/2027vpshub/internal/sys"
)

// --- Firewall & 30s Dead-Man's Rollback ---

func (s *Server) handleFirewallList(w http.ResponseWriter, _ *http.Request) {
	rules, err := firewall.ListRules(s.store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	pending, _ := s.fwRollback.PendingSnapshot()
	panelPort, _ := s.store.GetSettingOrDefault(config.SettingPanelPort, "")
	writeJSON(w, http.StatusOK, map[string]any{
		"rules":            rules,
		"pending_snapshot": pending,
		"ssh_port":         sys.DetectSSHPort(),
		"panel_port":       panelPort,
	})
}

func (s *Server) handleFirewallCreate(w http.ResponseWriter, r *http.Request) {
	var req firewall.Rule
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	snap, err := firewall.CreateRule(ctx, s.store, s.fwRollback, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "fw_rule_create", req.Protocol+":"+req.PortSpec, req.Action, auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"snapshot": snap})
}

func (s *Server) handleFirewallToggle(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效规则 ID")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	snap, err := firewall.ToggleRule(ctx, s.store, s.fwRollback, id, req.Enabled)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"snapshot": snap})
}

func (s *Server) handleFirewallDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效规则 ID")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	snap, err := firewall.DeleteRule(ctx, s.store, s.fwRollback, id)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "fw_rule_delete", strconv.FormatInt(id, 10), "deleted", auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"snapshot": snap})
}

func (s *Server) handleFirewallConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	if err := s.fwRollback.Confirm(req.Token); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Monthly Traffic Circuit Breaker ---

func (s *Server) handleTrafficGet(w http.ResponseWriter, _ *http.Request) {
	st, err := firewall.GetTrafficStatus(s.store, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	st.Interfaces = sys.ListNetworkInterfaces()
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleTrafficSave(w http.ResponseWriter, r *http.Request) {
	var req firewall.TrafficConfig
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	if err := firewall.SaveTrafficConfig(s.store, req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTrafficRecover(w http.ResponseWriter, r *http.Request) {
	opts := firewall.RecoverOptions{}
	if err := decodeJSON(r, &opts); err != nil {
		if errors.Is(err, io.EOF) {
			opts.BypassCurrentMonth = true
		} else {
			writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := firewall.RecoverFromTripWithOptions(ctx, s.store, s.runner, s.keepaliveEng, s.xrayCircuitCtrl(), opts); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Website Keepalive ---

func (s *Server) handleKeepaliveStatus(w http.ResponseWriter, _ *http.Request) {
	sites, err := s.keepaliveEng.ListSites()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"chromium_installed": keepalive.IsChromiumInstalled(),
		"paused":             s.keepaliveEng.IsPaused(),
		"templates":          keepalive.BuiltinTemplates(),
		"sites":              sites,
	})
}

func (s *Server) handleKeepaliveSaveSite(w http.ResponseWriter, r *http.Request) {
	var req keepalive.SiteConfig
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	if idStr := r.PathValue("id"); idStr != "" {
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, "无效站点 ID")
			return
		}
		req.ID = id
	}
	id, err := s.keepaliveEng.SaveSite(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id})
}

func (s *Server) handleKeepaliveDeleteSite(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效站点 ID")
		return
	}
	if err := s.keepaliveEng.DeleteSite(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleKeepaliveTestSite(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效站点 ID")
		return
	}
	if !keepalive.IsChromiumInstalled() {
		writeError(w, http.StatusBadRequest, "宿主机 Chromium 尚未安装，请先前往「软件商店」安装网站保活引擎")
		return
	}
	jobKey := strconv.FormatInt(id, 10)
	if !s.tryBeginKeepaliveJob(jobKey) {
		writeError(w, http.StatusConflict, "保活任务正在运行中，请稍候")
		return
	}

	timeout := s.keepaliveEng.GetSiteTimeout(id)
	go func() {
		defer s.endKeepaliveJob(jobKey)
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		runErr := s.keepaliveEng.RunSite(ctx, id, "manual")
		msg := "保活测试通过"
		ok := true
		if runErr != nil {
			ok = false
			msg = runErr.Error()
		}
		payload, _ := json.Marshal(map[string]any{"site_id": id, "ok": ok, "message": msg})
		s.sse.Publish("keepalive_done", "site-"+jobKey, string(payload))
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{"started": true})
}

func (s *Server) handleKeepaliveLogs(w http.ResponseWriter, r *http.Request) {
	var siteID int64
	if q := r.URL.Query().Get("site_id"); q != "" {
		siteID, _ = strconv.ParseInt(q, 10, 64)
	}
	logs, err := s.keepaliveEng.ListLogs(siteID, 80)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

func (s *Server) handleKeepaliveScreenshot(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.NotFound(w, r)
		return
	}
	data, err := s.keepaliveEng.GetLogScreenshot(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}
