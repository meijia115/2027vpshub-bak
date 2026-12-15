package nodemgr

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/notify"
	"github.com/meijia115/2027vpshub/internal/sys"
)

// DaeNode represents a node or subscription entry stored in dae_nodes.
type DaeNode struct {
	ID            int64     `json:"id"`
	Kind          string    `json:"kind"` // "node" or "subscription"
	Name          string    `json:"name"`
	URI           string    `json:"uri,omitempty"`
	HasURI        bool      `json:"has_uri"`
	Enabled       bool      `json:"enabled"`
	LastLatencyMs int       `json:"last_latency_ms"`
	IsAlive       bool      `json:"is_alive"`
	CreatedAt     time.Time `json:"created_at"`
}

// DaeConfigView represents complete dae transparent proxy settings.
type DaeConfigView struct {
	Enabled                 bool       `json:"enabled"`
	WanInterface            string     `json:"wan_interface"`
	TProxyPortProtect       bool       `json:"tproxy_port_protect"`
	AutoConfigKernelParam   bool       `json:"auto_config_kernel_param"`
	AllowInsecure           bool       `json:"allow_insecure"`
	DNSUpstream             string     `json:"dns_upstream"`
	GeoIPLastSyncedAt       *time.Time `json:"geoip_last_synced_at"`
	GroupPolicy             string     `json:"group_policy"` // "min", "min_moving_avg", "random"
	CheckInterval           string     `json:"check_interval"`
	CheckTolerance          string     `json:"check_tolerance"`
	ExtraDirectRules        string     `json:"extra_direct_rules"`
	ExtraProxyRules         string     `json:"extra_proxy_rules"`
	ProbeAlertEnabled       bool       `json:"probe_alert_enabled"`
	LastProbeOK             bool       `json:"last_probe_ok"`
	LastProbeAt             *time.Time `json:"last_probe_at"`
	Nodes                   []DaeNode  `json:"nodes"`
	AutoMustDirectTCPPorts  string     `json:"auto_must_direct_tcp_ports"`
	AutoMustDirectUDPPorts  string     `json:"auto_must_direct_udp_ports"`
}

// GetDaeConfig loads dae configuration, nodes, and synthesized anti-lockout port lists.
func GetDaeConfig(store *db.Store) (DaeConfigView, error) {
	view := defaultDaeConfigView()
	var (
		en, tproxy, autoKernel, allowInsec, probeAlert, lastOK int
		wan, dnsUp, policy, interval, tol, exDir, exProxy      string
		geoSynced, lastProbe                                   sql.NullTime
	)
	err := store.DB().QueryRow(`
		SELECT enabled, wan_interface, tproxy_port_protect, auto_config_kernel_param,
		       allow_insecure, dns_upstream, geoip_last_synced_at, group_policy,
		       check_interval, check_tolerance, extra_direct_rules, extra_proxy_rules,
		       probe_alert_enabled, last_probe_ok, last_probe_at
		FROM dae_config WHERE id = 1
	`).Scan(&en, &wan, &tproxy, &autoKernel, &allowInsec, &dnsUp, &geoSynced, &policy,
		&interval, &tol, &exDir, &exProxy, &probeAlert, &lastOK, &lastProbe)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return view, err
	}
	if err == nil {
		view.Enabled = en == 1
		if wan != "" {
			view.WanInterface = wan
		}
		view.TProxyPortProtect = tproxy == 1
		view.AutoConfigKernelParam = autoKernel == 1
		view.AllowInsecure = allowInsec == 1
		if dnsUp != "" {
			view.DNSUpstream = dnsUp
		}
		if geoSynced.Valid {
			t := geoSynced.Time
			view.GeoIPLastSyncedAt = &t
		}
		if policy != "" {
			view.GroupPolicy = policy
		}
		if interval != "" {
			view.CheckInterval = interval
		}
		if tol != "" {
			view.CheckTolerance = tol
		}
		view.ExtraDirectRules = exDir
		view.ExtraProxyRules = exProxy
		view.ProbeAlertEnabled = probeAlert == 1
		view.LastProbeOK = lastOK == 1
		if lastProbe.Valid {
			t := lastProbe.Time
			view.LastProbeAt = &t
		}
	}

	nodes, err := listDaeNodes(store, false)
	if err != nil {
		return view, err
	}
	view.Nodes = nodes
	view.AutoMustDirectTCPPorts, view.AutoMustDirectUDPPorts = collectProtectedPorts(store)
	return view, nil
}

// SaveDaeConfig validates nodes, compiles geoip.dat, validates config.dae (0600) & restarts dae
// BEFORE persisting dae_config to SQLite so failed validation never pollutes the database.
func SaveDaeConfig(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, req DaeConfigView) (DaeConfigView, error) {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	if req.WanInterface == "" {
		req.WanInterface = "auto"
	}
	if req.DNSUpstream == "" {
		req.DNSUpstream = "tcp+udp://8.8.8.8:53"
	}
	if req.GroupPolicy != "min" && req.GroupPolicy != "min_moving_avg" && req.GroupPolicy != "random" {
		req.GroupPolicy = "min_moving_avg"
	}
	if req.CheckInterval == "" {
		req.CheckInterval = "30s"
	}
	if req.CheckTolerance == "" {
		req.CheckTolerance = "50ms"
	}

	sd := sys.NewSystemdManager(runner)
	if !req.Enabled {
		if err := CompileGeoIPDat(store, paths.DaeGeoIPPath); err != nil {
			return DaeConfigView{}, fmt.Errorf("compile geoip.dat: %w", err)
		}
		rendered, err := renderDaeConfigFromView(store, req)
		if err != nil {
			return DaeConfigView{}, err
		}
		if err := persistDaeConfig(store, req); err != nil {
			return DaeConfigView{}, err
		}
		_ = os.MkdirAll(filepath.Dir(paths.DaeConfigPath), 0750)
		_ = os.WriteFile(paths.DaeConfigPath, []byte(rendered), 0600)
		_ = os.Chmod(paths.DaeConfigPath, 0600)
		_ = sd.DisableNow(ctx, "dae")
		return GetDaeConfig(store)
	}

	// Ensure at least one enabled node or subscription exists before compiling/validating/saving dae
	nodes, err := listDaeNodes(store, true)
	if err != nil {
		return DaeConfigView{}, err
	}
	hasEnabledNode := false
	for _, n := range nodes {
		if n.Enabled && n.URI != "" {
			hasEnabledNode = true
			break
		}
	}
	if !hasEnabledNode {
		return DaeConfigView{}, errors.New("启用 dae 前请至少添加并启用一个外部节点或订阅链接")
	}

	if err := CompileGeoIPDat(store, paths.DaeGeoIPPath); err != nil {
		return DaeConfigView{}, fmt.Errorf("compile geoip.dat: %w", err)
	}

	rendered, err := renderDaeConfigFromView(store, req)
	if err != nil {
		return DaeConfigView{}, err
	}

	healDaeServiceUnit(ctx, paths.SystemdDir, sd)

	if err := sys.AtomicWriteAndApply(ctx, runner, sys.AtomicWriteSpec{
		TargetPath: paths.DaeConfigPath,
		Content:    []byte(rendered),
		Mode:       0600,
		ValidateCmd: func(tmp string) (string, []string) {
			return "/usr/local/bin/dae", []string{"validate", "-c", tmp}
		},
		ReloadService: "dae",
		ReloadAction:  "restart",
	}); err != nil {
		return DaeConfigView{}, err
	}

	if err := sd.EnableNow(ctx, "dae"); err != nil {
		return DaeConfigView{}, fmt.Errorf("enable dae service: %w", err)
	}
	if err := persistDaeConfig(store, req); err != nil {
		return DaeConfigView{}, err
	}
	return GetDaeConfig(store)
}

func persistDaeConfig(store *db.Store, req DaeConfigView) error {
	_, err := store.DB().Exec(`
		INSERT INTO dae_config (
			id, enabled, wan_interface, tproxy_port_protect, auto_config_kernel_param,
			allow_insecure, dns_upstream, group_policy, check_interval, check_tolerance,
			extra_direct_rules, extra_proxy_rules, probe_alert_enabled, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(id) DO UPDATE SET
			enabled = excluded.enabled,
			wan_interface = excluded.wan_interface,
			tproxy_port_protect = excluded.tproxy_port_protect,
			auto_config_kernel_param = excluded.auto_config_kernel_param,
			allow_insecure = excluded.allow_insecure,
			dns_upstream = excluded.dns_upstream,
			group_policy = excluded.group_policy,
			check_interval = excluded.check_interval,
			check_tolerance = excluded.check_tolerance,
			extra_direct_rules = excluded.extra_direct_rules,
			extra_proxy_rules = excluded.extra_proxy_rules,
			probe_alert_enabled = excluded.probe_alert_enabled,
			updated_at = CURRENT_TIMESTAMP
	`, boolToInt(req.Enabled), req.WanInterface, boolToInt(req.TProxyPortProtect),
		boolToInt(req.AutoConfigKernelParam), boolToInt(req.AllowInsecure), req.DNSUpstream,
		req.GroupPolicy, req.CheckInterval, req.CheckTolerance, req.ExtraDirectRules,
		req.ExtraProxyRules, boolToInt(req.ProbeAlertEnabled))
	if err != nil {
		return fmt.Errorf("save dae_config: %w", err)
	}
	return nil
}

// AddOrUpdateDaeNode inserts or updates a dae node/subscription with AES-256-GCM URI encryption.
func AddOrUpdateDaeNode(store *db.Store, node DaeNode) (int64, error) {
	node.Kind = strings.ToLower(strings.TrimSpace(node.Kind))
	if node.Kind != "node" && node.Kind != "subscription" {
		return 0, errors.New("类型必须为 node 或 subscription")
	}
	node.Name = strings.TrimSpace(node.Name)
	if node.Name == "" {
		return 0, errors.New("节点或订阅名称不能为空")
	}
	uri := strings.TrimSpace(node.URI)
	if node.ID == 0 {
		if uri == "" {
			return 0, errors.New("节点或订阅链接不能为空")
		}
		enc, err := store.Encrypt(uri)
		if err != nil {
			return 0, err
		}
		res, err := store.DB().Exec(`
			INSERT INTO dae_nodes (kind, name, uri_enc, enabled) VALUES (?, ?, ?, ?)
		`, node.Kind, node.Name, enc, boolToInt(node.Enabled))
		if err != nil {
			return 0, err
		}
		return res.LastInsertId()
	}

	if uri != "" {
		enc, err := store.Encrypt(uri)
		if err != nil {
			return 0, err
		}
		_, err = store.DB().Exec(`
			UPDATE dae_nodes SET kind = ?, name = ?, uri_enc = ?, enabled = ? WHERE id = ?
		`, node.Kind, node.Name, enc, boolToInt(node.Enabled), node.ID)
		return node.ID, err
	}
	_, err := store.DB().Exec(`
		UPDATE dae_nodes SET kind = ?, name = ?, enabled = ? WHERE id = ?
	`, node.Kind, node.Name, boolToInt(node.Enabled), node.ID)
	return node.ID, err
}

// DeleteDaeNode deletes a node/subscription entry by ID.
func DeleteDaeNode(store *db.Store, id int64) error {
	_, err := store.DB().Exec(`DELETE FROM dae_nodes WHERE id = ?`, id)
	return err
}

// ApplyGCPPreset configures dae for GCP e2-micro anti-CDN-egress optimization and recompiles geoip.dat.
func ApplyGCPPreset(store *db.Store, geoipPath string) error {
	if err := SeedCDNCIDRs(store); err != nil {
		return err
	}
	_, err := store.DB().Exec(`
		INSERT INTO dae_config (
			id, wan_interface, tproxy_port_protect, auto_config_kernel_param,
			allow_insecure, dns_upstream, group_policy, check_interval, check_tolerance,
			probe_alert_enabled, updated_at
		) VALUES (1, 'auto', 1, 1, 0, 'tcp+udp://8.8.8.8:53', 'min_moving_avg', '30s', '50ms', 1, CURRENT_TIMESTAMP)
		ON CONFLICT(id) DO UPDATE SET
			wan_interface = 'auto',
			tproxy_port_protect = 1,
			auto_config_kernel_param = 1,
			allow_insecure = 0,
			dns_upstream = 'tcp+udp://8.8.8.8:53',
			group_policy = 'min_moving_avg',
			updated_at = CURRENT_TIMESTAMP
	`)
	if err != nil {
		return err
	}
	return CompileGeoIPDat(store, geoipPath)
}

var daeStatusFn = func(ctx context.Context, runner sys.Runner) sys.ServiceStatus {
	return sys.NewSystemdManager(runner).Status(ctx, "dae")
}

func hasDaeVpsHubDirectRule(content string) bool {
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if strings.Contains(t, "vps-hub") && strings.Contains(t, "must_direct") {
			return true
		}
	}
	return false
}

// EnsureDaeConfigUpToDate checks on panel startup whether an active dae service is running a
// legacy config.dae missing the vps-hub direct rule, and if so atomically re-renders & reloads it.
func EnsureDaeConfigUpToDate(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner) (bool, error) {
	if store == nil || store.DB() == nil || strings.TrimSpace(paths.DaeConfigPath) == "" {
		return false, nil
	}
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	st := daeStatusFn(ctx, runner)
	if st.ActiveState != "active" {
		return false, nil
	}
	raw, err := os.ReadFile(paths.DaeConfigPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if hasDaeVpsHubDirectRule(string(raw)) {
		return false, nil
	}

	if strings.TrimSpace(paths.DaeGeoIPPath) != "" {
		if _, statErr := os.Stat(paths.DaeGeoIPPath); errors.Is(statErr, os.ErrNotExist) {
			if gErr := CompileGeoIPDat(store, paths.DaeGeoIPPath); gErr != nil {
				return false, fmt.Errorf("compile geoip.dat: %w", gErr)
			}
		}
	}

	rendered, err := RenderDaeConfig(store)
	if err != nil {
		return false, err
	}

	sd := sys.NewSystemdManager(runner)
	healDaeServiceUnit(ctx, paths.SystemdDir, sd)

	if err := sys.AtomicWriteAndApply(ctx, runner, sys.AtomicWriteSpec{
		TargetPath: paths.DaeConfigPath,
		Content:    []byte(rendered),
		Mode:       0600,
		ValidateCmd: func(tmp string) (string, []string) {
			return "/usr/local/bin/dae", []string{"validate", "-c", tmp}
		},
		ReloadService: "dae",
		ReloadAction:  "reload",
	}); err != nil {
		return false, err
	}
	return true, nil
}

// RenderDaeConfig synthesizes config.dae with auto must_direct rules, no docker0 lan_interface,
// private + cdnip routing, and user nodes/subscriptions.
func RenderDaeConfig(store *db.Store) (string, error) {
	cfg, err := GetDaeConfig(store)
	if err != nil {
		return "", err
	}
	return renderDaeConfigFromView(store, cfg)
}

func renderDaeConfigFromView(store *db.Store, cfg DaeConfigView) (string, error) {
	nodes, err := listDaeNodes(store, true)
	if err != nil {
		return "", err
	}

	var subs []DaeNode
	var rawNodes []DaeNode
	for _, n := range nodes {
		if !n.Enabled || n.URI == "" {
			continue
		}
		if n.Kind == "subscription" {
			subs = append(subs, n)
		} else {
			rawNodes = append(rawNodes, n)
		}
	}

	tcpPorts, udpPorts := collectProtectedPorts(store)

	var b strings.Builder
	b.WriteString("# Managed by VPS Hub - dae Transparent Proxy (GCP Anti-CDN Optimized)\n\n")
	b.WriteString("global {\n")
	b.WriteString("\t# WAN-only egress transparent proxy\n")
	b.WriteString(fmt.Sprintf("\twan_interface: %s\n", cfg.WanInterface))
	b.WriteString("\tlog_level: info\n")
	b.WriteString("\ttproxy_port: 12345\n")
	b.WriteString(fmt.Sprintf("\ttproxy_port_protect: %t\n", cfg.TProxyPortProtect))
	b.WriteString(fmt.Sprintf("\tauto_config_kernel_parameter: %t\n", cfg.AutoConfigKernelParam))
	b.WriteString(fmt.Sprintf("\tallow_insecure: %t\n", cfg.AllowInsecure))
	b.WriteString("\tdial_mode: domain\n")
	b.WriteString("\ttcp_check_url: 'http://cp.cloudflare.com'\n")
	b.WriteString(fmt.Sprintf("\tcheck_interval: %s\n", cfg.CheckInterval))
	b.WriteString(fmt.Sprintf("\tcheck_tolerance: %s\n", cfg.CheckTolerance))
	b.WriteString("}\n\n")

	if len(subs) > 0 {
		b.WriteString("subscription {\n")
		for _, s := range subs {
			b.WriteString(fmt.Sprintf("\t%s: '%s'\n", sanitizeDaeIdentifier(s.Name, s.ID), escapeSingleQuote(s.URI)))
		}
		b.WriteString("}\n\n")
	}

	if len(rawNodes) > 0 {
		b.WriteString("node {\n")
		for _, n := range rawNodes {
			b.WriteString(fmt.Sprintf("\t%s: '%s'\n", sanitizeDaeIdentifier(n.Name, n.ID), escapeSingleQuote(n.URI)))
		}
		b.WriteString("}\n\n")
	}

	b.WriteString("dns {\n")
	b.WriteString("\tupstream {\n")
	b.WriteString(fmt.Sprintf("\t\tgoogledns: '%s'\n", escapeSingleQuote(cfg.DNSUpstream)))
	b.WriteString("\t}\n")
	b.WriteString("\trouting {\n")
	b.WriteString("\t\trequest {\n")
	b.WriteString("\t\t\tfallback: googledns\n")
	b.WriteString("\t\t}\n")
	b.WriteString("\t}\n")
	b.WriteString("}\n\n")

	b.WriteString("group {\n")
	b.WriteString("\tmy_group {\n")
	for _, s := range subs {
		b.WriteString(fmt.Sprintf("\t\tfilter: subtag(%s)\n", sanitizeDaeIdentifier(s.Name, s.ID)))
	}
	b.WriteString(fmt.Sprintf("\t\tpolicy: %s\n", cfg.GroupPolicy))
	b.WriteString("\t}\n")
	b.WriteString("}\n\n")

	b.WriteString("routing {\n")
	b.WriteString("\t# Auto anti-lockout rules for host daemons and active VPS Hub ports\n")
	b.WriteString("\tpname(NetworkManager, systemd-resolved, sshd, vps-hub, vpshub) -> must_direct\n")
	b.WriteString(fmt.Sprintf("\tl4proto(udp) && sport(%s) -> must_direct\n", udpPorts))
	b.WriteString(fmt.Sprintf("\tl4proto(tcp) && sport(%s) -> must_direct\n", tcpPorts))
	b.WriteString("\tdip(geoip:private, 224.0.0.0/3, 'ff00::/8') -> direct\n")

	for _, line := range strings.Split(cfg.ExtraDirectRules, "\n") {
		t := strings.TrimSpace(line)
		if t != "" && !strings.HasPrefix(t, "#") {
			b.WriteString("\t" + t + "\n")
		}
	}
	for _, line := range strings.Split(cfg.ExtraProxyRules, "\n") {
		t := strings.TrimSpace(line)
		if t != "" && !strings.HasPrefix(t, "#") {
			b.WriteString("\t" + t + "\n")
		}
	}

	b.WriteString("\tdip(geoip:cdnip) -> my_group\n")
	b.WriteString("\tfallback: direct\n")
	b.WriteString("}\n")

	return b.String(), nil
}

// ProbeDaeNodes checks connectivity of all enabled dae nodes/subscriptions and triggers an
// SMTP alert when all nodes become unreachable (24h/state-transition deduplicated).
func ProbeDaeNodes(ctx context.Context, store *db.Store) (aliveCount, totalCount int, err error) {
	nodes, err := listDaeNodes(store, true)
	if err != nil {
		return 0, 0, err
	}

	client := &http.Client{Timeout: 8 * time.Second}
	var failDetails []string
	for _, n := range nodes {
		if !n.Enabled {
			continue
		}
		totalCount++
		latencyMs, pErr := probeSingleNode(ctx, client, n)
		alive := 0
		if pErr == nil {
			alive = 1
			aliveCount++
		} else {
			failDetails = append(failDetails, fmt.Sprintf("%s (%s): %v", n.Name, n.Kind, pErr))
		}
		_, _ = store.DB().Exec(`UPDATE dae_nodes SET last_latency_ms = ?, is_alive = ? WHERE id = ?`, latencyMs, alive, n.ID)
	}

	if totalCount == 0 {
		return 0, 0, nil
	}

	var enabledInt, probeAlertInt, lastProbeOK int
	_ = store.DB().QueryRow(`SELECT enabled, probe_alert_enabled, last_probe_ok FROM dae_config WHERE id = 1`).
		Scan(&enabledInt, &probeAlertInt, &lastProbeOK)

	allFailed := aliveCount == 0
	newOK := 1
	if allFailed {
		newOK = 0
	}
	_, _ = store.DB().Exec(`UPDATE dae_config SET last_probe_ok = ?, last_probe_at = CURRENT_TIMESTAMP WHERE id = 1`, newOK)

	if enabledInt == 1 && probeAlertInt == 1 && allFailed && lastProbeOK == 1 {
		if smtpCfg, sErr := notify.LoadSMTPConfig(store); sErr == nil && smtpCfg.Enabled {
			html := notify.RenderAlertEmail(
				"dae 外部出口节点全部不可达",
				"DAE PROBE ALERT",
				"#EF4444",
				fmt.Sprintf("已检测到全部 %d 个 dae 节点/订阅探活失败，CDN 分流流量当前可能无法走外部代理。", totalCount),
				strings.Join(failDetails, "\n"),
			)
			_ = notify.Send(ctx, smtpCfg, notify.Message{
				Subject:  "[VPS Hub] dae 外部节点全部不可达告警",
				HTMLBody: html,
			})
		}
	}
	return aliveCount, totalCount, nil
}

// StartDaeProbeScheduler periodically probes dae external nodes every 5 minutes.
func StartDaeProbeScheduler(ctx context.Context, store *db.Store) {
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				var enabled int
				if err := store.DB().QueryRow(`SELECT enabled FROM dae_config WHERE id = 1`).Scan(&enabled); err == nil && enabled == 1 {
					pCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
					_, _, _ = ProbeDaeNodes(pCtx, store)
					cancel()
				}
			}
		}
	}()
}

func probeSingleNode(ctx context.Context, client *http.Client, n DaeNode) (int, error) {
	start := time.Now()
	if n.Kind == "subscription" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, n.URI, nil)
		if err != nil {
			return 0, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 400 {
			return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return int(time.Since(start).Milliseconds()), nil
	}

	u, err := url.Parse(n.URI)
	if err != nil || u.Host == "" {
		return 0, fmt.Errorf("无法解析节点主机地址")
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		host = net.JoinHostPort(host, "443")
	}
	d := net.Dialer{Timeout: 6 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return 0, err
	}
	_ = conn.Close()
	return int(time.Since(start).Milliseconds()), nil
}

func collectProtectedPorts(store *db.Store) (tcpSpec, udpSpec string) {
	tcpSet := map[int]bool{
		80:   true,
		443:  true,
		8443: true,
	}
	sshPort := sys.DetectSSHPort()
	if sshPort > 0 {
		tcpSet[sshPort] = true
	}
	if panelPortStr, _ := store.GetSettingOrDefault(config.SettingPanelPort, ""); panelPortStr != "" {
		if p, err := strconv.Atoi(panelPortStr); err == nil && p > 0 {
			tcpSet[p] = true
		}
	}
	var xrayPort int
	if err := store.DB().QueryRow(`SELECT listen_port FROM xray_config WHERE id = 1`).Scan(&xrayPort); err == nil && xrayPort > 0 {
		tcpSet[xrayPort] = true
	}

	var tcpPorts []int
	for p := range tcpSet {
		tcpPorts = append(tcpPorts, p)
	}
	sort.Ints(tcpPorts)
	var tcpStrs []string
	for _, p := range tcpPorts {
		tcpStrs = append(tcpStrs, strconv.Itoa(p))
	}
	tcpSpec = strings.Join(tcpStrs, ", ")

	// UDP ports: Hysteria 2 listen_port + hop_ports
	udpParts := []string{}
	var hy2Port int
	var hopPorts string
	if err := store.DB().QueryRow(`SELECT listen_port, hop_ports FROM hysteria_config WHERE id = 1`).Scan(&hy2Port, &hopPorts); err == nil {
		if hy2Port > 0 {
			udpParts = append(udpParts, strconv.Itoa(hy2Port))
		}
		if s, e, pErr := ParseHopPortRange(hopPorts); pErr == nil && s > 0 && e > s {
			udpParts = append(udpParts, fmt.Sprintf("%d-%d", s, e))
		}
	}
	if len(udpParts) == 0 {
		udpParts = append(udpParts, "443")
	}
	udpSpec = strings.Join(udpParts, ", ")
	return tcpSpec, udpSpec
}

func listDaeNodes(store *db.Store, decryptURI bool) ([]DaeNode, error) {
	rows, err := store.DB().Query(`
		SELECT id, kind, name, uri_enc, enabled, last_latency_ms, is_alive, created_at
		FROM dae_nodes ORDER BY id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DaeNode
	for rows.Next() {
		var n DaeNode
		var uriEnc string
		var en, alive int
		if err := rows.Scan(&n.ID, &n.Kind, &n.Name, &uriEnc, &en, &n.LastLatencyMs, &alive, &n.CreatedAt); err != nil {
			return nil, err
		}
		n.HasURI = uriEnc != ""
		n.Enabled = en == 1
		n.IsAlive = alive == 1
		if decryptURI && uriEnc != "" {
			n.URI, _ = store.Decrypt(uriEnc)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func sanitizeDaeIdentifier(name string, id int64) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	s := strings.Trim(b.String(), "_")
	if s == "" || (s[0] >= '0' && s[0] <= '9') {
		return fmt.Sprintf("node_%d", id)
	}
	return fmt.Sprintf("%s_%d", s, id)
}

func escapeSingleQuote(s string) string {
	return strings.ReplaceAll(s, "'", "\\'")
}

func healDaeServiceUnit(ctx context.Context, systemdDir string, sd *sys.SystemdManager) {
	dir := strings.TrimSpace(systemdDir)
	if dir == "" {
		dir = "/etc/systemd/system"
	}
	unitPath := filepath.Join(dir, "dae.service")
	raw, err := os.ReadFile(unitPath)
	if err != nil {
		return
	}
	content := string(raw)
	if !strings.Contains(content, "CapabilityBoundingSet=") {
		return
	}
	lines := strings.Split(content, "\n")
	filtered := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "CapabilityBoundingSet=") || strings.HasPrefix(trimmed, "AmbientCapabilities=") {
			continue
		}
		filtered = append(filtered, line)
	}
	if err := os.WriteFile(unitPath, []byte(strings.Join(filtered, "\n")), 0644); err == nil && sd != nil {
		_ = sd.DaemonReload(ctx)
	}
}

func defaultDaeConfigView() DaeConfigView {
	return DaeConfigView{
		Enabled:               false,
		WanInterface:          "auto",
		TProxyPortProtect:     true,
		AutoConfigKernelParam: true,
		AllowInsecure:         false,
		DNSUpstream:           "tcp+udp://8.8.8.8:53",
		GroupPolicy:           "min_moving_avg",
		CheckInterval:         "30s",
		CheckTolerance:        "50ms",
		ProbeAlertEnabled:     true,
		LastProbeOK:           true,
	}
}
