package nodemgr

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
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

// HysteriaPresetRequest configures read-only Hysteria 2 preset generation.
type HysteriaPresetRequest struct {
	CertDomain    string `json:"cert_domain"`
	AuthMode      string `json:"auth_mode"`
	MasqueradeURL string `json:"masquerade_url"`
}

// HysteriaPresetResult contains a ready-to-edit Hysteria 2 draft config and notes.
type HysteriaPresetResult struct {
	Config       HysteriaConfigView `json:"config"`
	HasValidCert bool               `json:"has_valid_cert"`
	Notes        []string           `json:"notes"`
	Warnings     []string           `json:"warnings,omitempty"`
}

// GenerateHysteriaRecommendedPreset builds a read-only official anti-censorship Hysteria 2 draft
// without modifying SQLite, disk config files, or running services.
func GenerateHysteriaRecommendedPreset(store *db.Store, req HysteriaPresetRequest) (*HysteriaPresetResult, error) {
	authMode := strings.ToLower(strings.TrimSpace(req.AuthMode))
	if authMode == "" {
		authMode = "password"
	}
	if authMode != "password" && authMode != "userpass" {
		return nil, fmt.Errorf("不支持的 Hysteria 2 认证模式: %s（仅支持 password 或 userpass）", req.AuthMode)
	}

	masqURL := strings.TrimSpace(req.MasqueradeURL)
	if masqURL == "" {
		masqURL = "https://www.bing.com/"
	}

	certDomain := strings.TrimSpace(req.CertDomain)
	hasValidCert := false
	if store != nil {
		if certDomain != "" {
			var certPath, keyPath string
			if err := store.DB().QueryRow(`SELECT cert_path, key_path FROM certificates WHERE domain = ?`, certDomain).Scan(&certPath, &keyPath); err == nil {
				if fileExistsSimple(certPath) && fileExistsSimple(keyPath) {
					hasValidCert = true
				}
			}
		} else {
			certDomain, hasValidCert = findLongestValidCertDomain(store)
		}
	}

	obfsPwd, err := randomURLSafeAlnum(24)
	if err != nil {
		return nil, fmt.Errorf("generate salamander password: %w", err)
	}
	authPwd, err := randomURLSafeAlnum(24)
	if err != nil {
		return nil, fmt.Errorf("generate auth password: %w", err)
	}
	statsSecret, err := randomURLSafeAlnum(24)
	if err != nil {
		return nil, fmt.Errorf("generate traffic stats secret: %w", err)
	}
	hopPorts, err := randomHy2HopPorts()
	if err != nil {
		return nil, fmt.Errorf("generate hop ports: %w", err)
	}

	cfg := HysteriaConfigView{
		Enabled:    true,
		ListenPort: 443,
		HopPorts:   hopPorts,
		CertDomain: certDomain,
		SNIGuard:   "dns-san",
		AuthMode:   authMode,
		Masquerade: Hy2Masquerade{
			Type:             "proxy",
			ProxyURL:         masqURL,
			ProxyRewriteHost: true,
			ProxyInsecure:    false,
		},
		ObfsType: "salamander",
		ObfsParams: Hy2ObfsParams{
			Password:    obfsPwd,
			HasPassword: true,
		},
		Congestion: Hy2Congestion{
			Type:       "bbr",
			BBRProfile: "standard",
		},
		QUIC: Hy2QUIC{
			InitStreamReceiveWindow: 8388608,
			MaxStreamReceiveWindow:  8388608,
			InitConnReceiveWindow:   20971520,
			MaxConnReceiveWindow:    20971520,
			MaxIdleTimeout:          "30s",
			MaxIncomingStreams:      1024,
		},
		Sniff: Hy2Sniff{
			Enable:        true,
			Timeout:       "2s",
			RewriteDomain: false,
		},
		DirectMode:            "auto",
		ACLRulesText:          "reject(10.0.0.0/8)\nreject(172.16.0.0/12)\nreject(192.168.0.0/16)\nreject(127.0.0.0/8)\nreject(fc00::/7)",
		TrafficStatsEnabled:   true,
		TrafficStatsSecret:    statsSecret,
		DisableStatelessReset: false,
		UDPIdleTimeout:        "60s",
		DisableUDP:            false,
	}
	if authMode == "password" {
		cfg.Password = authPwd
		cfg.HasPassword = true
	} else {
		cfg.Users = []Hy2User{{
			Username:    "user1",
			Password:    authPwd,
			HasPassword: true,
			Enabled:     true,
		}}
	}

	var warnings []string
	if !hasValidCert {
		warnings = append(warnings, "尚未检测到有效 ACME 证书，请先前往「网站与证书」为域名签发证书后再保存启用")
	}
	if !fileExistsSimple("/usr/local/bin/hysteria") && !sys.CommandExists("hysteria") {
		warnings = append(warnings, "未检测到 Hysteria 2 核心，请先前往「软件商店」安装后再保存启用")
	}

	notes := []string{
		fmt.Sprintf("已采用官方强抗审查组合：UDP 443 + 高位端口跳跃 (%s, 10000 端口宽幅抗 UDP QoS) + Salamander 24 位混淆 + BBR 拥塞控制", hopPorts),
		fmt.Sprintf("已启用反代伪装 (%s, rewriteHost=true) 与 2:5 合规 QUIC 窗口，严禁开启 listenHTTP/listenHTTPS", masqURL),
		"已内置默认私网回环 ACL 拦截规则与 24 位本地 TrafficStats API 密钥",
		"参数仅填入表单草稿，确认后点击「保存并生效」即可上线",
	}

	return &HysteriaPresetResult{
		Config:       cfg,
		HasValidCert: hasValidCert,
		Notes:        notes,
		Warnings:     warnings,
	}, nil
}

func findLongestValidCertDomain(store *db.Store) (string, bool) {
	type certRow struct {
		domain   string
		certPath string
		keyPath  string
	}
	rows, err := store.DB().Query(`
		SELECT domain, cert_path, key_path
		FROM certificates
		ORDER BY expires_at DESC, id DESC
	`)
	if err != nil {
		return "", false
	}
	var items []certRow
	for rows.Next() {
		var r certRow
		if scanErr := rows.Scan(&r.domain, &r.certPath, &r.keyPath); scanErr == nil {
			items = append(items, r)
		}
	}
	_ = rows.Close()

	for _, r := range items {
		if fileExistsSimple(r.certPath) && fileExistsSimple(r.keyPath) {
			return r.domain, true
		}
	}
	return "", false
}

func randomURLSafeAlnum(n int) (string, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	max := big.NewInt(int64(len(alphabet)))
	b := make([]byte, n)
	for i := 0; i < n; i++ {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b[i] = alphabet[idx.Int64()]
	}
	return string(b), nil
}

func randomHy2HopPorts() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(26)) // 0..25 -> k in 20..45
	if err != nil {
		return "", err
	}
	k := 20 + int(n.Int64())
	return fmt.Sprintf("%d-%d", k*1000, k*1000+9999), nil
}

// GetHysteriaConfig loads Hysteria 2 configuration and users from SQLite.
func GetHysteriaConfig(store *db.Store) (HysteriaConfigView, error) {
	view := defaultHysteriaConfigView()
	var (
		enabled, listenPort, speedTest, trafficStats, disableStatelessReset, disableUDP int
		hopPorts, certDomain, sniGuard, authMode, pwdEnc, statsSecretEnc                  string
		masqJSON, obfsType, obfsJSON, bwJSON, congJSON, quicJSON                          string
		sniffJSON, directMode, aclText, udpTimeout                                        string
	)
	err := store.DB().QueryRow(`
		SELECT enabled, listen_port, hop_ports, cert_domain, sni_guard, auth_mode, password_enc,
		       masquerade_json, obfs_type, obfs_params_json, bandwidth_json, congestion_json,
		       quic_json, sniff_json, direct_mode, acl_rules_text, speed_test,
		       traffic_stats_enabled, traffic_stats_secret_enc, disable_stateless_reset,
		       udp_idle_timeout, disable_udp
		FROM hysteria_config WHERE id = 1
	`).Scan(&enabled, &listenPort, &hopPorts, &certDomain, &sniGuard, &authMode, &pwdEnc,
		&masqJSON, &obfsType, &obfsJSON, &bwJSON, &congJSON,
		&quicJSON, &sniffJSON, &directMode, &aclText, &speedTest,
		&trafficStats, &statsSecretEnc, &disableStatelessReset, &udpTimeout, &disableUDP)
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
		if statsSecretEnc != "" {
			if plain, dErr := store.Decrypt(statsSecretEnc); dErr == nil {
				view.TrafficStatsSecret = plain
			}
		}
		view.DisableStatelessReset = disableStatelessReset == 1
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

	oldSnap, snapErr := snapshotHysteriaDB(store)
	if snapErr != nil {
		return HysteriaConfigView{}, snapErr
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
	statsSecretEnc := ""
	if norm.TrafficStatsSecret != "" {
		statsSecretEnc, err = store.Encrypt(norm.TrafficStatsSecret)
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
			traffic_stats_enabled, traffic_stats_secret_enc, disable_stateless_reset,
			udp_idle_timeout, disable_udp, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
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
			traffic_stats_secret_enc = CASE WHEN excluded.traffic_stats_secret_enc != '' THEN excluded.traffic_stats_secret_enc ELSE hysteria_config.traffic_stats_secret_enc END,
			disable_stateless_reset = excluded.disable_stateless_reset,
			udp_idle_timeout = excluded.udp_idle_timeout,
			disable_udp = excluded.disable_udp,
			updated_at = CURRENT_TIMESTAMP
	`, boolToInt(norm.Enabled), norm.ListenPort, norm.HopPorts, norm.CertDomain, norm.SNIGuard, norm.AuthMode, pwdEnc,
		string(masqBytes), norm.ObfsType, string(obfsBytes), string(bwBytes), string(congBytes),
		string(quicBytes), string(sniffBytes), norm.DirectMode, norm.ACLRulesText, boolToInt(norm.SpeedTest),
		boolToInt(norm.TrafficStatsEnabled), statsSecretEnc, boolToInt(norm.DisableStatelessReset),
		norm.UDPIdleTimeout, boolToInt(norm.DisableUDP))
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
		_ = restoreHysteriaDB(store, oldSnap)
		return HysteriaConfigView{}, err
	}

	// Sync port hopping rules in iptables/ip6tables (cleaning stale oldHopPorts rules if changed/disabled)
	SyncHysteriaPortHoppingWithPrev(ctx, runner, norm.Enabled, norm.ListenPort, oldSnap.hopPorts, norm.HopPorts)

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
		_ = restoreHysteriaDB(store, oldSnap)
		SyncHysteriaPortHoppingWithPrev(ctx, runner, oldSnap.enabled == 1, oldSnap.listenPort, norm.HopPorts, oldSnap.hopPorts)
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
		if strings.TrimSpace(pwdPlain) != "" {
			links = append(links, map[string]string{
				"username": "default",
				"uri":      buildURI(url.PathEscape(pwdPlain), "hy2-default"),
			})
		}
	} else {
		for _, u := range cfg.Users {
			if !u.Enabled {
				continue
			}
			uPwd := userPwds[u.Username]
			if strings.TrimSpace(uPwd) == "" {
				continue
			}
			authStr := url.PathEscape(u.Username) + ":" + url.PathEscape(uPwd)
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
	SyncHysteriaPortHoppingWithPrev(ctx, runner, enabled, listenPort, "", hopPorts)
}

// SyncHysteriaPortHoppingWithPrev updates port hopping NAT rules and removes stale oldHopPorts rules in VPSHUB_IN.
func SyncHysteriaPortHoppingWithPrev(ctx context.Context, runner sys.Runner, enabled bool, listenPort int, oldHopPorts, newHopPorts string) {
	if runner == nil {
		return
	}
	oldRange := ""
	if os, oe, oErr := ParseHopPortRange(oldHopPorts); oErr == nil && os > 0 && oe > os {
		oldRange = fmt.Sprintf("%d:%d", os, oe)
	}
	start, end, err := ParseHopPortRange(newHopPorts)
	if err != nil {
		return
	}
	newRange := ""
	if start > 0 && end > start {
		newRange = fmt.Sprintf("%d:%d", start, end)
	}

	for _, bin := range []string{"iptables", "ip6tables"} {
		if !sys.CommandExists(bin) {
			continue
		}
		if oldRange != "" && (!enabled || oldRange != newRange) {
			_, _ = runner.Run(ctx, bin, "-D", "VPSHUB_IN", "-p", "udp", "--dport", oldRange, "-j", "ACCEPT")
		}

		_, _ = runner.Run(ctx, bin, "-t", "nat", "-D", "PREROUTING", "-j", "VPSHUB_HY2_HOP")
		_, _ = runner.Run(ctx, bin, "-t", "nat", "-F", "VPSHUB_HY2_HOP")
		_, _ = runner.Run(ctx, bin, "-t", "nat", "-X", "VPSHUB_HY2_HOP")

		if enabled && newRange != "" {
			if _, cErr := runner.Run(ctx, bin, "-t", "nat", "-N", "VPSHUB_HY2_HOP"); cErr == nil {
				_, _ = runner.Run(ctx, bin, "-t", "nat", "-A", "VPSHUB_HY2_HOP",
					"-p", "udp", "--dport", newRange, "-j", "REDIRECT", "--to-ports", strconv.Itoa(listenPort))
				_, _ = runner.Run(ctx, bin, "-t", "nat", "-I", "PREROUTING", "1", "-j", "VPSHUB_HY2_HOP")
			}
			if _, chkErr := runner.Run(ctx, bin, "-C", "VPSHUB_IN", "-p", "udp", "--dport", newRange, "-j", "ACCEPT"); chkErr != nil {
				_, _ = runner.Run(ctx, bin, "-A", "VPSHUB_IN", "-p", "udp", "--dport", newRange, "-j", "ACCEPT")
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

	statsSecret := strings.TrimSpace(req.TrafficStatsSecret)
	if statsSecret == "" {
		statsSecret = loadHysteriaTrafficStatsSecret(store)
	}
	if req.TrafficStatsEnabled && statsSecret == "" {
		var genErr error
		statsSecret, genErr = crypto.RandomHex(16)
		if genErr != nil {
			return req, "", "", nil, genErr
		}
	}
	req.TrafficStatsSecret = statsSecret

	return req, pwdPlain, obfsPwdPlain, userPwds, nil
}

func loadHysteriaTrafficStatsSecret(store *db.Store) string {
	var enc string
	if err := store.DB().QueryRow(`SELECT traffic_stats_secret_enc FROM hysteria_config WHERE id = 1`).Scan(&enc); err == nil && enc != "" {
		if plain, dErr := store.Decrypt(enc); dErr == nil {
			return plain
		}
	}
	return ""
}

type hysteriaUserRow struct {
	username    string
	passwordEnc string
	enabled     int
	createdAt   time.Time
}

type hysteriaDBSnapshot struct {
	exists                bool
	enabled               int
	listenPort            int
	hopPorts              string
	certDomain            string
	sniGuard              string
	authMode              string
	passwordEnc           string
	masqueradeJSON        string
	obfsType              string
	obfsParamsJSON        string
	bandwidthJSON         string
	congestionJSON        string
	quicJSON              string
	sniffJSON             string
	directMode            string
	aclRulesText          string
	speedTest             int
	trafficStatsEnabled   int
	trafficStatsSecretEnc string
	disableStatelessReset int
	udpIdleTimeout        string
	disableUDP            int
	users                 []hysteriaUserRow
}

func snapshotHysteriaDB(store *db.Store) (hysteriaDBSnapshot, error) {
	var s hysteriaDBSnapshot
	err := store.DB().QueryRow(`
		SELECT enabled, listen_port, hop_ports, cert_domain, sni_guard, auth_mode, password_enc,
		       masquerade_json, obfs_type, obfs_params_json, bandwidth_json, congestion_json,
		       quic_json, sniff_json, direct_mode, acl_rules_text, speed_test,
		       traffic_stats_enabled, traffic_stats_secret_enc, disable_stateless_reset,
		       udp_idle_timeout, disable_udp
		FROM hysteria_config WHERE id = 1
	`).Scan(&s.enabled, &s.listenPort, &s.hopPorts, &s.certDomain, &s.sniGuard, &s.authMode, &s.passwordEnc,
		&s.masqueradeJSON, &s.obfsType, &s.obfsParamsJSON, &s.bandwidthJSON, &s.congestionJSON,
		&s.quicJSON, &s.sniffJSON, &s.directMode, &s.aclRulesText, &s.speedTest,
		&s.trafficStatsEnabled, &s.trafficStatsSecretEnc, &s.disableStatelessReset, &s.udpIdleTimeout, &s.disableUDP)
	if err == nil {
		s.exists = true
	} else if !errors.Is(err, sql.ErrNoRows) {
		return s, err
	}

	rows, uErr := store.DB().Query(`SELECT username, password_enc, enabled, created_at FROM hysteria_users ORDER BY id ASC`)
	if uErr != nil {
		return s, uErr
	}
	defer rows.Close()
	for rows.Next() {
		var u hysteriaUserRow
		if scanErr := rows.Scan(&u.username, &u.passwordEnc, &u.enabled, &u.createdAt); scanErr != nil {
			return s, scanErr
		}
		s.users = append(s.users, u)
	}
	return s, rows.Err()
}

func restoreHysteriaDB(store *db.Store, s hysteriaDBSnapshot) error {
	tx, err := store.DB().Begin()
	if err != nil {
		return err
	}
	if !s.exists {
		_, _ = tx.Exec(`DELETE FROM hysteria_config WHERE id = 1`)
	} else {
		_, err = tx.Exec(`
			INSERT INTO hysteria_config (
				id, enabled, listen_port, hop_ports, cert_domain, sni_guard, auth_mode, password_enc,
				masquerade_json, obfs_type, obfs_params_json, bandwidth_json, congestion_json,
				quic_json, sniff_json, direct_mode, acl_rules_text, speed_test,
				traffic_stats_enabled, traffic_stats_secret_enc, disable_stateless_reset,
				udp_idle_timeout, disable_udp, updated_at
			) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
			ON CONFLICT(id) DO UPDATE SET
				enabled = excluded.enabled,
				listen_port = excluded.listen_port,
				hop_ports = excluded.hop_ports,
				cert_domain = excluded.cert_domain,
				sni_guard = excluded.sni_guard,
				auth_mode = excluded.auth_mode,
				password_enc = excluded.password_enc,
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
				traffic_stats_secret_enc = excluded.traffic_stats_secret_enc,
				disable_stateless_reset = excluded.disable_stateless_reset,
				udp_idle_timeout = excluded.udp_idle_timeout,
				disable_udp = excluded.disable_udp,
				updated_at = CURRENT_TIMESTAMP
		`, s.enabled, s.listenPort, s.hopPorts, s.certDomain, s.sniGuard, s.authMode, s.passwordEnc,
			s.masqueradeJSON, s.obfsType, s.obfsParamsJSON, s.bandwidthJSON, s.congestionJSON,
			s.quicJSON, s.sniffJSON, s.directMode, s.aclRulesText, s.speedTest,
			s.trafficStatsEnabled, s.trafficStatsSecretEnc, s.disableStatelessReset, s.udpIdleTimeout, s.disableUDP)
		if err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM hysteria_users`); err != nil {
		_ = tx.Rollback()
		return err
	}
	for _, u := range s.users {
		if _, err := tx.Exec(`
			INSERT INTO hysteria_users (username, password_enc, enabled, created_at)
			VALUES (?, ?, ?, ?)
		`, u.username, u.passwordEnc, u.enabled, u.createdAt); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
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
