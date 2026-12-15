package hub

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/nodemgr"
	"github.com/meijia115/2027vpshub/internal/sys"
	"github.com/meijia115/2027vpshub/internal/webmgr"
	qrcode "github.com/skip2/go-qrcode"
)

func stripHostPort(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(host, "[]")
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	}
	return s
}

func isBinaryInstalled(absPath, cmdName string) bool {
	if absPath != "" {
		if _, err := os.Stat(absPath); err == nil {
			return true
		}
	}
	return sys.CommandExists(cmdName)
}

func (s *Server) effectiveHostPublicIPv4(detected string) string {
	if s != nil && s.store != nil {
		if raw, err := s.store.GetSettingOrDefault(config.SettingHostPublicIPv4Override, ""); err == nil {
			if trimmed := stripHostPort(raw); trimmed != "" {
				if ip := net.ParseIP(trimmed); ip != nil && ip.To4() != nil {
					return ip.To4().String()
				}
			}
		}
	}
	return stripHostPort(detected)
}

func (s *Server) resolveNodeShareHosts(r *http.Request, extraDomain string) (preferred string, candidates []string) {
	info := sys.CollectHostInfo(r.Context())
	ipv4 := s.effectiveHostPublicIPv4(info.PublicIPv4)
	ipv6 := stripHostPort(info.PublicIPv6)
	extra := stripHostPort(extraDomain)
	panelDomRaw, _ := s.store.GetSettingOrDefault(config.SettingPanelDomain, "")
	panelDom := stripHostPort(panelDomRaw)

	if qHost := stripHostPort(r.URL.Query().Get("host")); qHost != "" {
		preferred = qHost
	} else {
		switch {
		case ipv4 != "":
			preferred = ipv4
		case ipv6 != "":
			preferred = ipv6
		case extra != "":
			preferred = extra
		default:
			preferred = stripHostPort(r.Host)
		}
	}

	seen := make(map[string]bool)
	for _, c := range []string{ipv4, ipv6, extra, panelDom} {
		if c != "" && !seen[c] {
			seen[c] = true
			candidates = append(candidates, c)
		}
	}
	return preferred, candidates
}

// --- Xray-core 2026 handlers ---

func (s *Server) handleXrayGet(w http.ResponseWriter, r *http.Request) {
	cfg, err := nodemgr.GetXrayConfig(s.store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sites, _ := webmgr.ListSites(s.store)
	preferred, candidates := s.resolveNodeShareHosts(r, "")
	writeJSON(w, http.StatusOK, map[string]any{
		"config":                     cfg,
		"sites":                      sites,
		"xray_installed":             isBinaryInstalled("/usr/local/bin/xray", "xray"),
		"recommended_external_targets": nodemgr.RecommendedExternalRealityTargets(),
		"host_candidates":            candidates,
		"public_host":                preferred,
	})
}

func (s *Server) handleXrayPreset(w http.ResponseWriter, r *http.Request) {
	var req nodemgr.XrayPresetRequest
	if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	res, err := nodemgr.GenerateXrayRecommendedPreset(ctx, s.store, s.runner, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleXraySave(w http.ResponseWriter, r *http.Request) {
	var req nodemgr.XrayConfigView
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	saved, err := nodemgr.SaveXrayConfig(ctx, s.paths, s.store, s.runner, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "xray_save", "xray", "enabled="+strconv.FormatBool(saved.Enabled)+" transport="+saved.Transport, auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"config": saved})
}

func (s *Server) handleXrayGenKeys(w http.ResponseWriter, _ *http.Request) {
	priv, pub, err := nodemgr.GenerateX25519Keypair()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"private_key": priv,
		"public_key":  pub,
	})
}

func (s *Server) handleXrayGenMLDSA65(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	seed, verify, err := nodemgr.GenerateMLDSA65(ctx, s.runner)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"seed":   seed,
		"verify": verify,
	})
}

func (s *Server) handleXrayGenUUID(w http.ResponseWriter, _ *http.Request) {
	u, err := nodemgr.GenerateUUIDv4()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"uuid": u})
}

func (s *Server) handleXrayGenVLESS(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	dec, enc, err := nodemgr.GenerateVLESSKeys(ctx, s.runner)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"decryption": dec,
		"encryption": enc,
	})
}

func (s *Server) handleXrayPreview(w http.ResponseWriter, _ *http.Request) {
	txt, err := nodemgr.PreviewXrayConfigJSON(s.store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config_json": txt})
}

func (s *Server) handleXrayLinks(w http.ResponseWriter, r *http.Request) {
	cfg, err := nodemgr.GetXrayConfig(s.store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	preferred, candidates := s.resolveNodeShareHosts(r, "")
	writeJSON(w, http.StatusOK, map[string]any{
		"links":           nodemgr.BuildXrayShareLinks(cfg, preferred),
		"host":            preferred,
		"host_candidates": candidates,
	})
}

// --- Hysteria 2 2026 handlers ---

func (s *Server) handleHysteriaGet(w http.ResponseWriter, r *http.Request) {
	cfg, err := nodemgr.GetHysteriaConfig(s.store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	certs, _ := webmgr.ListCertificates(s.store)
	preferred, candidates := s.resolveNodeShareHosts(r, cfg.CertDomain)
	writeJSON(w, http.StatusOK, map[string]any{
		"config":             cfg,
		"certs":              certs,
		"hysteria_installed": isBinaryInstalled("/usr/local/bin/hysteria", "hysteria"),
		"host_candidates":    candidates,
		"public_host":        preferred,
	})
}

func (s *Server) handleHysteriaPreset(w http.ResponseWriter, r *http.Request) {
	var req nodemgr.HysteriaPresetRequest
	if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	res, err := nodemgr.GenerateHysteriaRecommendedPreset(s.store, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleHysteriaSave(w http.ResponseWriter, r *http.Request) {
	var req nodemgr.HysteriaConfigView
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	saved, err := nodemgr.SaveHysteriaConfig(ctx, s.paths, s.store, s.runner, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "hy2_save", "hysteria", "enabled="+strconv.FormatBool(saved.Enabled)+" cert="+saved.CertDomain, auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"config": saved})
}

func (s *Server) handleHysteriaScaleQUIC(w http.ResponseWriter, r *http.Request) {
	var req struct {
		InitStream int64 `json:"init_stream"`
		MaxStream  int64 `json:"max_stream"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	initConn, maxConn := nodemgr.ScaleQUICConnWindows(req.InitStream, req.MaxStream)
	writeJSON(w, http.StatusOK, map[string]any{
		"init_conn": initConn,
		"max_conn":  maxConn,
	})
}

func (s *Server) handleHysteriaPreview(w http.ResponseWriter, _ *http.Request) {
	txt, err := nodemgr.PreviewHysteriaYAML(s.paths, s.store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config_yaml": txt})
}

func (s *Server) handleHysteriaLinks(w http.ResponseWriter, r *http.Request) {
	cfg, err := nodemgr.GetHysteriaConfig(s.store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	preferred, candidates := s.resolveNodeShareHosts(r, cfg.CertDomain)
	links, err := nodemgr.BuildHysteriaShareLinks(s.store, preferred)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"links":           links,
		"host":            preferred,
		"host_candidates": candidates,
	})
}

// --- dae transparent proxy & geoip.dat handlers ---

func (s *Server) handleDaeGet(w http.ResponseWriter, r *http.Request) {
	cfg, err := nodemgr.GetDaeConfig(s.store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	svcStatus := sys.NewSystemdManager(s.runner).Status(r.Context(), "dae")
	writeJSON(w, http.StatusOK, map[string]any{
		"config":         cfg,
		"interfaces":     sys.ListNetworkInterfaces(),
		"dae_installed":  isBinaryInstalled("/usr/local/bin/dae", "dae"),
		"service_status": svcStatus,
	})
}

func (s *Server) handleDaeSave(w http.ResponseWriter, r *http.Request) {
	var req nodemgr.DaeConfigView
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	saved, err := nodemgr.SaveDaeConfig(ctx, s.paths, s.store, s.runner, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sess, _ := auth.SessionFromContext(r.Context())
	actor := "admin"
	if sess != nil {
		actor = sess.Username
	}
	_ = s.store.AddAuditLog(actor, "dae_save", "dae", "enabled="+strconv.FormatBool(saved.Enabled), auth.ExtractClientIP(r), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"config": saved})
}

func (s *Server) handleDaeNodeSave(w http.ResponseWriter, r *http.Request) {
	var req nodemgr.DaeNode
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	id, err := nodemgr.AddOrUpdateDaeNode(s.store, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id})
}

func (s *Server) handleDaeNodeDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效节点 ID")
		return
	}
	if err := nodemgr.DeleteDaeNode(s.store, id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDaeCDNCIDRsList(w http.ResponseWriter, _ *http.Request) {
	list, err := nodemgr.ListCDNCIDRs(s.store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cidrs": list})
}

func (s *Server) handleDaeCDNCIDRAdd(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider string `json:"provider"`
		CIDR     string `json:"cidr"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}
	if err := nodemgr.AddCustomCDNCIDR(s.store, s.paths.DaeGeoIPPath, req.Provider, req.CIDR); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDaeCDNCIDRDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效 CIDR ID")
		return
	}
	if err := nodemgr.DeleteCDNCIDR(s.store, s.paths.DaeGeoIPPath, id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDaeSyncCDN(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	n, err := nodemgr.SyncCDNCIDRsOnline(ctx, s.store, s.paths.DaeGeoIPPath, nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"synced_count": n})
}

func (s *Server) handleDaeGCPPreset(w http.ResponseWriter, _ *http.Request) {
	if err := nodemgr.ApplyGCPPreset(s.store, s.paths.DaeGeoIPPath); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDaeProbe(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	alive, total, err := nodemgr.ProbeDaeNodes(ctx, s.store)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"alive": alive, "total": total})
}

func (s *Server) handleDaePreview(w http.ResponseWriter, _ *http.Request) {
	txt, err := nodemgr.RenderDaeConfig(s.store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config_dae": txt})
}

func (s *Server) handleNodeQR(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Text) == "" {
		writeError(w, http.StatusBadRequest, "二维码内容不能为空")
		return
	}
	qr, err := qrcode.New(req.Text, qrcode.Medium)
	if err != nil {
		writeError(w, http.StatusBadRequest, "生成二维码失败: "+err.Error())
		return
	}
	bitmap := qr.Bitmap()
	n := len(bitmap)
	var b strings.Builder
	b.WriteString(fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="220" height="220" shape-rendering="crispEdges">`, n, n))
	b.WriteString(`<rect width="100%" height="100%" fill="#FFFFFF"/>`)
	for y, row := range bitmap {
		for x, dark := range row {
			if dark {
				b.WriteString(fmt.Sprintf(`<rect x="%d" y="%d" width="1" height="1" fill="#0F172A"/>`, x, y))
			}
		}
	}
	b.WriteString(`</svg>`)
	writeJSON(w, http.StatusOK, map[string]any{"svg": b.String()})
}
