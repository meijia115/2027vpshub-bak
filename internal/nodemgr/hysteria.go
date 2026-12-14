package nodemgr

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/sys"
	"gopkg.in/yaml.v3"
)

// Hy2Masquerade defines Hysteria 2 masquerade settings (listenHTTP/listenHTTPS are strictly forbidden).
type Hy2Masquerade struct {
	Type             string `json:"type"` // "none", "proxy", "file", "string"
	ProxyURL         string `json:"proxy_url"`
	ProxyRewriteHost bool   `json:"proxy_rewrite_host"`
	ProxyInsecure    bool   `json:"proxy_insecure"`
	FileDir          string `json:"file_dir"`
	StringContent    string `json:"string_content"`
	StringStatusCode int    `json:"string_status_code"`
}

// Hy2ObfsParams holds salamander / gecko obfuscation settings.
type Hy2ObfsParams struct {
	Password       string `json:"password,omitempty"`
	HasPassword    bool   `json:"has_password"`
	MaxPacketSize  int    `json:"max_packet_size,omitempty"`
	PaddingMinSize int    `json:"padding_min_size,omitempty"`
	PaddingMaxSize int    `json:"padding_max_size,omitempty"`
}

// Hy2Bandwidth holds Hysteria 2 bandwidth shaping settings.
type Hy2Bandwidth struct {
	Up                      string `json:"up"`
	Down                    string `json:"down"`
	DisableLossCompensation bool   `json:"disable_loss_compensation"`
	IgnoreClientBandwidth   bool   `json:"ignore_client_bandwidth"`
}

// Hy2Congestion holds congestion controller settings.
type Hy2Congestion struct {
	Type       string `json:"type"`        // "bbr", "reno"
	BBRProfile string `json:"bbr_profile"` // "conservative", "standard", "aggressive"
}

// Hy2QUIC holds QUIC transport tuning parameters enforcing the 2:5 stream/conn window ratio.
type Hy2QUIC struct {
	InitStreamReceiveWindow int64  `json:"init_stream_receive_window"`
	MaxStreamReceiveWindow  int64  `json:"max_stream_receive_window"`
	InitConnReceiveWindow   int64  `json:"init_conn_receive_window"`
	MaxConnReceiveWindow    int64  `json:"max_conn_receive_window"`
	MaxIdleTimeout          string `json:"max_idle_timeout"`
	MaxIncomingStreams      int64  `json:"max_incoming_streams"`
	DisablePathMTUDiscovery bool   `json:"disable_path_mtu_discovery"`
}

// Hy2Sniff holds Hysteria 2 traffic sniffing settings.
type Hy2Sniff struct {
	Enable        bool   `json:"enable"`
	Timeout       string `json:"timeout"`
	RewriteDomain bool   `json:"rewrite_domain"`
}

// Hy2User represents a userpass entry in hysteria_users.
type Hy2User struct {
	ID          int64     `json:"id"`
	Username    string    `json:"username"`
	Password    string    `json:"password,omitempty"`
	HasPassword bool      `json:"has_password"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
}

// HysteriaConfigView holds complete 2026 Hysteria 2 configuration.
type HysteriaConfigView struct {
	Enabled               bool          `json:"enabled"`
	ListenPort            int           `json:"listen_port"`
	HopPorts              string        `json:"hop_ports"`
	CertDomain            string        `json:"cert_domain"`
	SNIGuard              string        `json:"sni_guard"` // "dns-san", "strict", "disable"
	AuthMode              string        `json:"auth_mode"` // "password", "userpass"
	Password              string        `json:"password,omitempty"`
	HasPassword           bool          `json:"has_password"`
	Masquerade            Hy2Masquerade `json:"masquerade"`
	ObfsType              string        `json:"obfs_type"` // "none", "salamander", "gecko"
	ObfsParams            Hy2ObfsParams `json:"obfs_params"`
	Bandwidth             Hy2Bandwidth  `json:"bandwidth"`
	Congestion            Hy2Congestion `json:"congestion"`
	QUIC                  Hy2QUIC       `json:"quic"`
	Sniff                 Hy2Sniff      `json:"sniff"`
	DirectMode            string        `json:"direct_mode"` // "auto", "64", "46", "6", "4"
	ACLRulesText          string        `json:"acl_rules_text"`
	SpeedTest             bool          `json:"speed_test"`
	TrafficStatsEnabled   bool          `json:"traffic_stats_enabled"`
	TrafficStatsSecret    string        `json:"traffic_stats_secret,omitempty"`
	DisableStatelessReset bool          `json:"disable_stateless_reset"`
	UDPIdleTimeout        string        `json:"udp_idle_timeout"`
	DisableUDP            bool          `json:"disable_udp"`
	Users                 []Hy2User     `json:"users"`
}

// ScaleQUICConnWindows calculates minimum compliant connection receive windows (2.5x stream windows).
func ScaleQUICConnWindows(initStream, maxStream int64) (initConn, maxConn int64) {
	if initStream > 0 {
		initConn = (initStream*5 + 1) / 2
	}
	if maxStream > 0 {
		maxConn = (maxStream*5 + 1) / 2
	}
	return initConn, maxConn
}

// ValidateQUICWindows enforces the Hysteria 2 mandatory 2:5 stream-to-connection receive window ratio.
func ValidateQUICWindows(q Hy2QUIC) error {
	if q.InitStreamReceiveWindow > 0 && q.InitConnReceiveWindow*2 < q.InitStreamReceiveWindow*5 {
		minConn, _ := ScaleQUICConnWindows(q.InitStreamReceiveWindow, 0)
		return fmt.Errorf("QUIC initConnReceiveWindow (%d) 必须 >= initStreamReceiveWindow (%d) 的 2.5 倍（至少 %d）",
			q.InitConnReceiveWindow, q.InitStreamReceiveWindow, minConn)
	}
	if q.MaxStreamReceiveWindow > 0 && q.MaxConnReceiveWindow*2 < q.MaxStreamReceiveWindow*5 {
		_, minMax := ScaleQUICConnWindows(0, q.MaxStreamReceiveWindow)
		return fmt.Errorf("QUIC maxConnReceiveWindow (%d) 必须 >= maxStreamReceiveWindow (%d) 的 2.5 倍（至少 %d）",
			q.MaxConnReceiveWindow, q.MaxStreamReceiveWindow, minMax)
	}
	return nil
}

// ParseHopPortRange validates and parses a port hopping range string like "20000-30000".
func ParseHopPortRange(spec string) (start, end int, err error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 0, 0, nil
	}
	spec = strings.ReplaceAll(spec, ":", "-")
	parts := strings.Split(spec, "-")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("端口跳跃区间格式无效（应如 20000-30000）: %s", spec)
	}
	s, e1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	e, e2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if e1 != nil || e2 != nil || s < 1 || e > 65535 || s >= e {
		return 0, 0, fmt.Errorf("端口跳跃区间数值非法: %s", spec)
	}
	return s, e, nil
}

// GetHysteriaConfig loads Hysteria 2 configuration and users from SQLite.
func GetHysteriaConfig(store *db.Store) (HysteriaConfigView, error) {
	view := defaultHysteriaConfigView()
	var (
		enabled, listenPort, speedTest, trafficStats, disableUDP int
		hopPorts, certDomain, sniGuard, authMode, pwdEnc         string
		masqJSON, obfsType, obfsJSON, bwJSON, congJSON, quicJSON string
		sniffJSON, directMode, aclText, udpTimeout               string
	)
	err := store.DB().QueryRow(`
		SELECT enabled, listen_port, hop_ports, cert_domain, sni_guard, auth_mode, password_enc,
		       masquerade_json, obfs_type, obfs_params_json, bandwidth_json, congestion_json,
		       quic_json, sniff_json, direct_mode, acl_rules_text, speed_test,
		       traffic_stats_enabled, udp_idle_timeout, disable_udp
		FROM hysteria_config WHERE id = 1
	`).Scan(&enabled, &listenPort, &hopPorts, &certDomain, &sniGuard, &authMode, &pwdEnc,
		&masqJSON, &obfsType, &obfsJSON, &bwJSON, &congJSON,
		&quicJSON, &sniffJSON, &directMode, &aclText, &speedTest,
		&trafficStats, &udpTimeout, &disableUDP)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return view, fmt.Errorf("query hysteria_config: %w", err)
	}
	if err == nil {
		view.Enabled = enabled == 1
		if listenPort > 0 {
			view.ListenPort = listenPort
		}
		view.HopPorts = hopPorts
		view.CertDomain = certDomain
		if sniGuard != "" {
			view.SNIGuard = sniGuard
		}
		if authMode != "" {
			view.AuthMode = authMode
		}
		view.HasPassword = pwdEnc != ""
		_ = json.Unmarshal([]byte(masqJSON), &view.Masquerade)
		if obfsType != "" {
			view.ObfsType = obfsType
		}
		var storedObfs struct {
			PasswordEnc    string `json:"password_enc"`
			MaxPacketSize  int    `json:"max_packet_size"`
			PaddingMinSize int    `json:"padding_min_size"`
			PaddingMaxSize int    `json:"padding_max_size"`
		}
		if json.Unmarshal([]byte(obfsJSON), &storedObfs) == nil {
			view.ObfsParams.HasPassword = storedObfs.PasswordEnc != ""
			view.ObfsParams.MaxPacketSize = storedObfs.MaxPacketSize
			view.ObfsParams.PaddingMinSize = storedObfs.PaddingMinSize
			view.ObfsParams.PaddingMaxSize = storedObfs.PaddingMaxSize
		}
		_ = json.Unmarshal([]byte(bwJSON), &view.Bandwidth)
		_ = json.Unmarshal([]byte(congJSON), &view.Congestion)
		_ = json.Unmarshal([]byte(quicJSON), &view.QUIC)
		_ = json.Unmarshal([]byte(sniffJSON), &view.Sniff)
		if directMode != "" {
			view.DirectMode = directMode
		}
		view.ACLRulesText = aclText
		view.SpeedTest = speedTest == 1
		view.TrafficStatsEnabled = trafficStats == 1
		if udpTimeout != "" {
			view.UDPIdleTimeout = udpTimeout
		}
		view.DisableUDP = disableUDP == 1
	}

	users, uErr := listHysteriaUsers(store)
	if uErr != nil {
		return view, uErr
	}
	view.Users = users
	return view, nil
}

// SaveHysteriaConfig validates, persists, syncs UDP port hopping NAT rules, and atomically updates config.yaml.
func SaveHysteriaConfig(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, req HysteriaConfigView) (HysteriaConfigView, error) {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	norm, pwdPlain, obfsPwdPlain, userPwds, err := normalizeAndValidateHysteria(paths, store, req)
	if err != nil {
		return HysteriaConfigView{}, err
	}

	pwdEnc := ""
	if pwdPlain != "" {
		pwdEnc, err = store.Encrypt(pwdPlain)
		if err != nil {
			return HysteriaConfigView{}, err
		}
	}
	obfsPwdEnc := ""
	if obfsPwdPlain != "" {
		obfsPwdEnc, err = store.Encrypt(obfsPwdPlain)
		if err != nil {
			return HysteriaConfigView{}, err
		}
	}

	masqBytes, _ := json.Marshal(norm.Masquerade)
	obfsBytes, _ := json.Marshal(map[string]any{
		"password_enc":     obfsPwdEnc,
		"max_packet_size":  norm.ObfsParams.MaxPacketSize,
		"padding_min_size": norm.ObfsParams.PaddingMinSize,
		"padding_max_size": norm.ObfsParams.PaddingMaxSize,
	})
	bwBytes, _ := json.Marshal(norm.Bandwidth)
	congBytes, _ := json.Marshal(norm.Congestion)
	quicBytes, _ := json.Marshal(norm.QUIC)
	sniffBytes, _ := json.Marshal(norm.Sniff)

	tx, err := store.DB().Begin()
	if err != nil {
		return HysteriaConfigView{}, err
	}
	_, err = tx.Exec(`
		INSERT INTO hysteria_config (
			id, enabled, listen_port, hop_ports, cert_domain, sni_guard, auth_mode, password_enc,
			masquerade_json, obfs_type, obfs_params_json, bandwidth_json, congestion_json,
			quic_json, sniff_json, direct_mode, acl_rules_text, speed_test,
			traffic_stats_enabled, udp_idle_timeout, disable_udp, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(id) DO UPDATE SET
			enabled = excluded.enabled,
			listen_port = excluded.listen_port,
			hop_ports = excluded.hop_ports,
			cert_domain = excluded.cert_domain,
			sni_guard = excluded.sni_guard,
			auth_mode = excluded.auth_mode,
			password_enc = CASE WHEN excluded.password_enc != '' THEN excluded.password_enc ELSE hysteria_config.password_enc END,
			masquerade_json = excluded.masquerade_json,
			obfs_type = excluded.obfs_type,
			obfs_params_json = excluded.obfs_params_json,
			bandwidth_json = excluded.bandwidth_json,
			congestion_json = excluded.congestion_json,
			quic_json = excluded.quic_json,
			sniff_json = excluded.sniff_json,
			direct_mode = excluded.direct_mode,
			acl_rules_text = excluded.acl_rules_text,
			speed_test = excluded.speed_test,
			traffic_stats_enabled = excluded.traffic_stats_enabled,
			udp_idle_timeout = excluded.udp_idle_timeout,
			disable_udp = excluded.disable_udp,
			updated_at = CURRENT_TIMESTAMP
	`, boolToInt(norm.Enabled), norm.ListenPort, norm.HopPorts, norm.CertDomain, norm.SNIGuard, norm.AuthMode, pwdEnc,
		string(masqBytes), norm.ObfsType, string(obfsBytes), string(bwBytes), string(congBytes),
		string(quicBytes), string(sniffBytes), norm.DirectMode, norm.ACLRulesText, boolToInt(norm.SpeedTest),
		boolToInt(norm.TrafficStatsEnabled), norm.UDPIdleTimeout, boolToInt(norm.DisableUDP))
	if err != nil {
		_ = tx.Rollback()
		return HysteriaConfigView{}, fmt.Errorf("save hysteria_config: %w", err)
	}

	if norm.Users != nil {
		if _, err := tx.Exec(`DELETE FROM hysteria_users`); err != nil {
			_ = tx.Rollback()
			return HysteriaConfigView{}, err
		}
		for _, u := range norm.Users {
			uPwd := userPwds[u.Username]
			uEnc, eErr := store.Encrypt(uPwd)
			if eErr != nil {
				_ = tx.Rollback()
				return HysteriaConfigView{}, eErr
			}
			if _, err := tx.Exec(`
				INSERT INTO hysteria_users (username, password_enc, enabled)
				VALUES (?, ?, ?)
			`, u.Username, uEnc, boolToInt(u.Enabled)); err != nil {
				_ = tx.Rollback()
				return HysteriaConfigView{}, fmt.Errorf("save hysteria user %s: %w", u.Username, err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return HysteriaConfigView{}, err
	}

	yamlBytes, err := RenderHysteriaYAML(paths, norm, pwdPlain, obfsPwdPlain, userPwds)
	if err != nil {
		return HysteriaConfigView{}, err
	}

	// Sync port hopping rules in iptables/ip6tables
	SyncHysteriaPortHopping(ctx, runner, norm.Enabled, norm.ListenPort, norm.HopPorts)

	sd := sys.NewSystemdManager(runner)
	if !norm.Enabled {
		_ = os.MkdirAll(filepath.Dir(paths.HysteriaConfigPath), 0755)
		_ = os.WriteFile(paths.HysteriaConfigPath, yamlBytes, 0640)
		_ = sd.Stop(ctx, "hysteria-server")
		_ = sd.Disable(ctx, "hysteria-server")
		return GetHysteriaConfig(store)
	}

	if err := sys.AtomicWriteAndApply(ctx, runner, sys.AtomicWriteSpec{
		TargetPath:    paths.HysteriaConfigPath,
		Content:       yamlBytes,
		Mode:          0640,
		ReloadService: "hysteria-server",
		ReloadAction:  "restart",
	}); err != nil {
		return HysteriaConfigView{}, err
	}
	_ = sd.Enable(ctx, "hysteria-server")
	return GetHysteriaConfig(store)
}

// RenderHysteriaYAML generates the complete 2026 Hysteria 2 config.yaml without listenHTTP/listenHTTPS.
func RenderHysteriaYAML(paths config.Paths, cfg HysteriaConfigView, pwdPlain, obfsPwdPlain string, userPwds map[string]string) ([]byte, error) {
	doc := make(map[string]any)
	doc["listen"] = fmt.Sprintf(":%d", cfg.ListenPort)

	certPath := filepath.Join(paths.CertsDir, cfg.CertDomain, "fullchain.pem")
	keyPath := filepath.Join(paths.CertsDir, cfg.CertDomain, "privkey.pem")
	if cfg.CertDomain == "" {
		certPath = paths.PanelCertPath
		keyPath = paths.PanelKeyPath
	}
	tlsSection := map[string]any{
		"cert":     certPath,
		"key":      keyPath,
		"sniGuard": cfg.SNIGuard,
	}
	doc["tls"] = tlsSection

	if cfg.AuthMode == "password" {
		doc["auth"] = map[string]any{
			"type":     "password",
			"password": pwdPlain,
		}
	} else {
		upMap := make(map[string]string)
		for _, u := range cfg.Users {
			if !u.Enabled {
				continue
			}
			if pw := userPwds[u.Username]; pw != "" {
				upMap[u.Username] = pw
			}
		}
		doc["auth"] = map[string]any{
			"type":     "userpass",
			"userpass": upMap,
		}
	}

	switch cfg.ObfsType {
	case "salamander":
		doc["obfs"] = map[string]any{
			"type": "salamander",
			"salamander": map[string]any{
				"password": obfsPwdPlain,
			},
		}
	case "gecko":
		geckoCfg := map[string]any{
			"password": obfsPwdPlain,
		}
		if cfg.ObfsParams.MaxPacketSize > 0 {
			geckoCfg["maxPacketSize"] = cfg.ObfsParams.MaxPacketSize
		}
		if cfg.ObfsParams.PaddingMinSize > 0 || cfg.ObfsParams.PaddingMaxSize > 0 {
			geckoCfg["padding"] = map[string]any{
				"min": cfg.ObfsParams.PaddingMinSize,
				"max": cfg.ObfsParams.PaddingMaxSize,
			}
		}
		doc["obfs"] = map[string]any{
			"type":  "gecko",
			"gecko": geckoCfg,
		}
	}

	// Masquerade: strictly NEVER set listenHTTP / listenHTTPS so TCP :443 stays owned by Xray
	switch cfg.Masquerade.Type {
	case "proxy":
		doc["masquerade"] = map[string]any{
			"type": "proxy",
			"proxy": map[string]any{
				"url":         cfg.Masquerade.ProxyURL,
				"rewriteHost": cfg.Masquerade.ProxyRewriteHost,
				"insecure":    cfg.Masquerade.ProxyInsecure,
			},
		}
	case "file":
		doc["masquerade"] = map[string]any{
			"type": "file",
			"file": map[string]any{
				"dir": cfg.Masquerade.FileDir,
			},
		}
	case "string":
		sc := cfg.Masquerade.StringStatusCode
		if sc == 0 {
			sc = 200
		}
		doc["masquerade"] = map[string]any{
			"type": "string",
			"string": map[string]any{
				"content":    cfg.Masquerade.StringContent,
				"statusCode": sc,
			},
		}
	}

	if cfg.Bandwidth.Up != "" || cfg.Bandwidth.Down != "" || cfg.Bandwidth.DisableLossCompensation {
		bw := make(map[string]any)
		if cfg.Bandwidth.Up != "" {
			bw["up"] = cfg.Bandwidth.Up
		}
		if cfg.Bandwidth.Down != "" {
			bw["down"] = cfg.Bandwidth.Down
		}
		if cfg.Bandwidth.DisableLossCompensation {
			bw["disableLossCompensation"] = true
		}
		doc["bandwidth"] = bw
	}
	if cfg.Bandwidth.IgnoreClientBandwidth {
		doc["ignoreClientBandwidth"] = true
	}

	cong := map[string]any{"type": cfg.Congestion.Type}
	if cfg.Congestion.Type == "bbr" && cfg.Congestion.BBRProfile != "" {
		cong["bbrProfile"] = cfg.Congestion.BBRProfile
	}
	doc["congestion"] = cong

	quicMap := make(map[string]any)
	if cfg.QUIC.InitStreamReceiveWindow > 0 {
		quicMap["initStreamReceiveWindow"] = cfg.QUIC.InitStreamReceiveWindow
	}
	if cfg.QUIC.MaxStreamReceiveWindow > 0 {
		quicMap["maxStreamReceiveWindow"] = cfg.QUIC.MaxStreamReceiveWindow
	}
	if cfg.QUIC.InitConnReceiveWindow > 0 {
		quicMap["initConnReceiveWindow"] = cfg.QUIC.InitConnReceiveWindow
	}
	if cfg.QUIC.MaxConnReceiveWindow > 0 {
		quicMap["maxConnReceiveWindow"] = cfg.QUIC.MaxConnReceiveWindow
	}
	if cfg.QUIC.MaxIdleTimeout != "" {
		quicMap["maxIdleTimeout"] = cfg.QUIC.MaxIdleTimeout
	}
	if cfg.QUIC.MaxIncomingStreams > 0 {
		quicMap["maxIncomingStreams"] = cfg.QUIC.MaxIncomingStreams
	}
	if cfg.QUIC.DisablePathMTUDiscovery {
		quicMap["disablePathMTUDiscovery"] = true
	}
	if len(quicMap) > 0 {
		doc["quic"] = quicMap
	}

	doc["disableStatelessReset"] = cfg.DisableStatelessReset
	doc["disableUDP"] = cfg.DisableUDP
	if cfg.UDPIdleTimeout != "" {
		doc["udpIdleTimeout"] = cfg.UDPIdleTimeout
	}
	doc["speedTest"] = cfg.SpeedTest

	if cfg.TrafficStatsEnabled {
		secret := cfg.TrafficStatsSecret
		if secret == "" {
			secret = "vpshub-local-stats"
		}
		doc["trafficStats"] = map[string]any{
			"listen": "127.0.0.1:9999",
			"secret": secret,
		}
	}

	if cfg.Sniff.Enable {
		sniffMap := map[string]any{
			"enable":        true,
			"rewriteDomain": cfg.Sniff.RewriteDomain,
		}
		if cfg.Sniff.Timeout != "" {
			sniffMap["timeout"] = cfg.Sniff.Timeout
		}
		doc["sniff"] = sniffMap
	}

	doc["outbounds"] = []map[string]any{
		{
			"name": "default",
			"type": "direct",
			"direct": map[string]any{
				"mode": cfg.DirectMode,
			},
		},
	}

	var aclLines []string
	for _, line := range strings.Split(cfg.ACLRulesText, "\n") {
		t := strings.TrimSpace(line)
		if t != "" && !strings.HasPrefix(t, "#") {
			aclLines = append(aclLines, t)
		}
	}
	if len(aclLines) > 0 {
		doc["acl"] = map[string]any{
			"inline": aclLines,
		}
	}

	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return append([]byte("# Managed by VPS Hub - Hysteria 2\n"), out...), nil
}

// PreviewHysteriaYAML renders the current persisted Hysteria 2 YAML configuration.
func PreviewHysteriaYAML(paths config.Paths, store *db.Store) (string, error) {
	cfg, err := GetHysteriaConfig(store)
	if err != nil {
		return "", err
	}
	pwdPlain, obfsPwdPlain, userPwds := loadHysteriaSecrets(store)
	b, err := RenderHysteriaYAML(paths, cfg, pwdPlain, obfsPwdPlain, userPwds)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// BuildHysteriaShareLinks produces standard hysteria2:// URIs for password or enabled userpass accounts.
func BuildHysteriaShareLinks(store *db.Store, host string) ([]map[string]string, error) {
	cfg, err := GetHysteriaConfig(store)
	if err != nil {
		return nil, err
	}
	if host == "" {
		host = cfg.CertDomain
	}
	if host == "" {
		host = "your-vps-ip"
	}
	pwdPlain, obfsPwdPlain, userPwds := loadHysteriaSecrets(store)

	buildURI := func(authStr, label string) string {
		q := url.Values{}
		if cfg.CertDomain != "" {
			q.Set("sni", cfg.CertDomain)
		}
		if cfg.HopPorts != "" {
			q.Set("mport", cfg.HopPorts)
		}
		if cfg.ObfsType != "" && cfg.ObfsType != "none" {
			q.Set("obfs", cfg.ObfsType)
			if obfsPwdPlain != "" {
				q.Set("obfs-password", obfsPwdPlain)
			}
		}
		return fmt.Sprintf("hysteria2://%s@%s:%d/?%s#%s", authStr, formatHostForURI(host), cfg.ListenPort, q.Encode(), url.PathEscape(label))
	}

	var links []map[string]string
	if cfg.AuthMode == "password" {
		links = append(links, map[string]string{
			"username": "default",
			"uri":      buildURI(url.PathEscape(pwdPlain), "hy2-default"),
		})
	} else {
		for _, u := range cfg.Users {
			if !u.Enabled {
				continue
			}
			authStr := url.PathEscape(u.Username) + ":" + url.PathEscape(userPwds[u.Username])
			links = append(links, map[string]string{
				"username": u.Username,
				"uri":      buildURI(authStr, "hy2-"+u.Username),
			})
		}
	}
	return links, nil
}

// SyncHysteriaPortHopping updates nat/PREROUTING VPSHUB_HY2_HOP and VPSHUB_IN UDP rules cleanly.
func SyncHysteriaPortHopping(ctx context.Context, runner sys.Runner, enabled bool, listenPort int, hopPorts string) {
	if runner == nil {
		return
	}
	start, end, err := ParseHopPortRange(hopPorts)
	if err != nil {
		return
	}
	portRange := ""
	if start > 0 && end > start {
		portRange = fmt.Sprintf("%d:%d", start, end)
	}

	for _, bin := range []string{"iptables", "ip6tables"} {
		if !sys.CommandExists(bin) {
			continue
		}
		_, _ = runner.Run(ctx, bin, "-t", "nat", "-D", "PREROUTING", "-j", "VPSHUB_HY2_HOP")
		_, _ = runner.Run(ctx, bin, "-t", "nat", "-F", "VPSHUB_HY2_HOP")
		_, _ = runner.Run(ctx, bin, "-t", "nat", "-X", "VPSHUB_HY2_HOP")

		if enabled && portRange != "" {
			if _, cErr := runner.Run(ctx, bin, "-t", "nat", "-N", "VPSHUB_HY2_HOP"); cErr == nil {
				_, _ = runner.Run(ctx, bin, "-t", "nat", "-A", "VPSHUB_HY2_HOP",
					"-p", "udp", "--dport", portRange, "-j", "REDIRECT", "--to-ports", strconv.Itoa(listenPort))
				_, _ = runner.Run(ctx, bin, "-t", "nat", "-I", "PREROUTING", "1", "-j", "VPSHUB_HY2_HOP")
			}
			_, _ = runner.Run(ctx, bin, "-C", "VPSHUB_IN", "-p", "udp", "--dport", portRange, "-j", "ACCEPT")
			if res, chkErr := runner.Run(ctx, bin, "-C", "VPSHUB_IN", "-p", "udp", "--dport", portRange, "-j", "ACCEPT"); chkErr != nil && res.ExitCode != 0 {
				_, _ = runner.Run(ctx, bin, "-A", "VPSHUB_IN", "-p", "udp", "--dport", portRange, "-j", "ACCEPT")
			}
		}
	}
	if sys.CommandExists("netfilter-persistent") {
		_, _ = runner.Run(ctx, "netfilter-persistent", "save")
	}
}

func normalizeAndValidateHysteria(paths config.Paths, store *db.Store, req HysteriaConfigView) (HysteriaConfigView, string, string, map[string]string, error) {
	if req.ListenPort <= 0 || req.ListenPort > 65535 {
		req.ListenPort = 443
	}
	req.HopPorts = strings.TrimSpace(req.HopPorts)
	if _, _, err := ParseHopPortRange(req.HopPorts); err != nil {
		return req, "", "", nil, err
	}
	req.CertDomain = strings.TrimSpace(req.CertDomain)
	if req.Enabled {
		if req.CertDomain == "" {
			return req, "", "", nil, errors.New("启用 Hysteria 2 必须选择已签发证书域名")
		}
		certFile := filepath.Join(paths.CertsDir, req.CertDomain, "fullchain.pem")
		keyFile := filepath.Join(paths.CertsDir, req.CertDomain, "privkey.pem")
		if _, err := os.Stat(certFile); err != nil {
			return req, "", "", nil, fmt.Errorf("未找到域名 %s 的证书文件 %s", req.CertDomain, certFile)
		}
		if _, err := os.Stat(keyFile); err != nil {
			return req, "", "", nil, fmt.Errorf("未找到域名 %s 的私钥文件 %s", req.CertDomain, keyFile)
		}
	}

	if req.SNIGuard == "" {
		req.SNIGuard = "dns-san"
	}
	if req.AuthMode != "password" && req.AuthMode != "userpass" {
		req.AuthMode = "userpass"
	}
	if req.ObfsType == "" {
		req.ObfsType = "none"
	}
	if req.DirectMode == "" {
		req.DirectMode = "auto"
	}
	if req.Congestion.Type == "" {
		req.Congestion.Type = "bbr"
	}
	if req.UDPIdleTimeout == "" {
		req.UDPIdleTimeout = "60s"
	}
	if err := ValidateQUICWindows(req.QUIC); err != nil {
		return req, "", "", nil, err
	}

	oldPwd, oldObfsPwd, oldUserPwds := loadHysteriaSecrets(store)
	pwdPlain := strings.TrimSpace(req.Password)
	if pwdPlain == "" {
		pwdPlain = oldPwd
	}
	if req.AuthMode == "password" && req.Enabled && pwdPlain == "" {
		var err error
		pwdPlain, err = crypto.RandomHex(12)
		if err != nil {
			return req, "", "", nil, err
		}
	}

	obfsPwdPlain := strings.TrimSpace(req.ObfsParams.Password)
	if obfsPwdPlain == "" && req.ObfsType != "none" {
		obfsPwdPlain = oldObfsPwd
	}
	if req.ObfsType != "none" && req.Enabled && obfsPwdPlain == "" {
		return req, "", "", nil, errors.New("启用混淆 (salamander/gecko) 必须填写混淆密码")
	}

	userPwds := make(map[string]string)
	for i := range req.Users {
		u := strings.TrimSpace(req.Users[i].Username)
		if u == "" {
			return req, "", "", nil, errors.New("Hysteria 2 用户名不能为空")
		}
		req.Users[i].Username = u
		pw := strings.TrimSpace(req.Users[i].Password)
		if pw == "" {
			pw = oldUserPwds[u]
		}
		if pw == "" {
			return req, "", "", nil, fmt.Errorf("用户 %s 密码不能为空", u)
		}
		userPwds[u] = pw
	}
	if req.AuthMode == "userpass" && req.Enabled && len(req.Users) == 0 {
		return req, "", "", nil, errors.New("userpass 认证模式下至少需要一个用户")
	}

	return req, pwdPlain, obfsPwdPlain, userPwds, nil
}

func loadHysteriaSecrets(store *db.Store) (pwd, obfsPwd string, users map[string]string) {
	users = make(map[string]string)
	var pwdEnc, obfsJSON string
	if err := store.DB().QueryRow(`SELECT password_enc, obfs_params_json FROM hysteria_config WHERE id = 1`).Scan(&pwdEnc, &obfsJSON); err == nil {
		if pwdEnc != "" {
			pwd, _ = store.Decrypt(pwdEnc)
		}
		var obfsObj struct {
			PasswordEnc string `json:"password_enc"`
		}
		if json.Unmarshal([]byte(obfsJSON), &obfsObj) == nil && obfsObj.PasswordEnc != "" {
			obfsPwd, _ = store.Decrypt(obfsObj.PasswordEnc)
		}
	}

	rows, err := store.DB().Query(`SELECT username, password_enc FROM hysteria_users`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var uname, enc string
			if rows.Scan(&uname, &enc) == nil && enc != "" {
				if plain, dErr := store.Decrypt(enc); dErr == nil {
					users[uname] = plain
				}
			}
		}
	}
	return pwd, obfsPwd, users
}

func listHysteriaUsers(store *db.Store) ([]Hy2User, error) {
	rows, err := store.DB().Query(`SELECT id, username, password_enc, enabled, created_at FROM hysteria_users ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []Hy2User
	for rows.Next() {
		var u Hy2User
		var enc string
		var en int
		if err := rows.Scan(&u.ID, &u.Username, &enc, &en, &u.CreatedAt); err != nil {
			return nil, err
		}
		u.HasPassword = enc != ""
		u.Enabled = en == 1
		list = append(list, u)
	}
	return list, rows.Err()
}

func defaultHysteriaConfigView() HysteriaConfigView {
	return HysteriaConfigView{
		Enabled:             false,
		ListenPort:          443,
		SNIGuard:            "dns-san",
		AuthMode:            "userpass",
		Masquerade:          Hy2Masquerade{Type: "proxy", ProxyURL: "https://news.ycombinator.com", ProxyRewriteHost: true},
		ObfsType:            "none",
		Congestion:          Hy2Congestion{Type: "bbr", BBRProfile: "standard"},
		QUIC:                Hy2QUIC{InitStreamReceiveWindow: 8388608, MaxStreamReceiveWindow: 8388608, InitConnReceiveWindow: 20971520, MaxConnReceiveWindow: 20971520, MaxIdleTimeout: "30s", MaxIncomingStreams: 1024},
		Sniff:               Hy2Sniff{Enable: true, Timeout: "2s", RewriteDomain: false},
		DirectMode:          "auto",
		TrafficStatsEnabled: true,
		UDPIdleTimeout:      "60s",
	}
}
