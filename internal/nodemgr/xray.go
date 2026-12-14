package nodemgr

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/sys"
	"github.com/meijia115/2027vpshub/internal/webmgr"
)

// XHTTPConfig holds Xray 2026 SplitHTTP (xhttp) transport settings.
type XHTTPConfig struct {
	Mode                 string `json:"mode"`
	Path                 string `json:"path"`
	Host                 string `json:"host"`
	XPaddingBytes        string `json:"x_padding_bytes"`
	ScMaxEachPostBytes   int64  `json:"sc_max_each_post_bytes"`
	ScMinPostsIntervalMs int64  `json:"sc_min_posts_interval_ms"`
}

// GRPCConfig holds Xray gRPC transport settings.
type GRPCConfig struct {
	ServiceName string `json:"service_name"`
	MultiMode   bool   `json:"multi_mode"`
}

// SniffingConfig holds Xray inbound sniffing settings.
type SniffingConfig struct {
	Enabled      bool     `json:"enabled"`
	DestOverride []string `json:"dest_override"`
	RouteOnly    bool     `json:"route_only"`
}

// XrayRoutingConfig holds Xray routing & blackhole settings.
type XrayRoutingConfig struct {
	DomainStrategy        string   `json:"domain_strategy"`
	BlockPrivate          bool     `json:"block_private"`
	BlockAds              bool     `json:"block_ads"`
	ExtraBlackholeDomains []string `json:"extra_blackhole_domains"`
	ExtraBlackholeIPs     []string `json:"extra_blackhole_ips"`
}

// XrayUser represents a VLESS client row in xray_users.
type XrayUser struct {
	ID          int64     `json:"id"`
	UUID        string    `json:"uuid"`
	Email       string    `json:"email"`
	Flow        string    `json:"flow"`
	Fingerprint string    `json:"fingerprint"`
	SpiderX     string    `json:"spider_x"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
}

// XrayConfigView represents the complete Xray 2026 configuration returned to and saved from UI.
type XrayConfigView struct {
	Enabled               bool              `json:"enabled"`
	Transport             string            `json:"transport"` // "raw", "xhttp", "grpc"
	ListenPort            int               `json:"listen_port"`
	RealityTarget         string            `json:"reality_target"`
	RealityTargetSiteID   *int64            `json:"reality_target_site_id"`
	RealityXver           int               `json:"reality_xver"`
	ServerNames           []string          `json:"server_names"`
	AllowEmptySNI         bool              `json:"allow_empty_sni"`
	PrivateKey            string            `json:"private_key,omitempty"`
	HasPrivateKey         bool              `json:"has_private_key"`
	PublicKey             string            `json:"public_key"`
	ShortIDs              []string          `json:"short_ids"`
	MLDSA65Seed           string            `json:"mldsa65_seed,omitempty"`
	HasMLDSA65Seed        bool              `json:"has_mldsa65_seed"`
	MLDSA65Verify         string            `json:"mldsa65_verify"`
	VLESSDecryption       string            `json:"vless_decryption,omitempty"`
	HasVLESSDecryption    bool              `json:"has_vless_decryption"`
	VLESSEncryption       string            `json:"vless_encryption"`
	MinClientVer          string            `json:"min_client_ver"`
	MaxTimeDiff           int64             `json:"max_time_diff"`
	LimitFallbackUpload   int64             `json:"limit_fallback_upload"`
	LimitFallbackDownload int64             `json:"limit_fallback_download"`
	XHTTPConfig           XHTTPConfig       `json:"xhttp_config"`
	GRPCConfig            GRPCConfig        `json:"grpc_config"`
	Sniffing              SniffingConfig    `json:"sniffing"`
	Routing               XrayRoutingConfig `json:"routing"`
	FreedomDomainStrategy string            `json:"freedom_domain_strategy"`
	Users                 []XrayUser        `json:"users"`
}

// GenerateX25519Keypair creates a standard Xray Reality X25519 keypair (raw base64url).
func GenerateX25519Keypair() (privateKey, publicKey string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate X25519 key: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(priv.Bytes()),
		base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

// GenerateUUIDv4 produces a standard RFC 4122 UUID v4 string.
func GenerateUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// GenerateMLDSA65 invokes `/usr/local/bin/xray mldsa65` via exec.Command without a shell.
func GenerateMLDSA65(ctx context.Context, runner sys.Runner) (seed, verify string, err error) {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	res, err := runner.Run(ctx, "/usr/local/bin/xray", "mldsa65")
	if err != nil {
		return "", "", fmt.Errorf("xray mldsa65 failed: %w", err)
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Seed:") {
			seed = strings.TrimSpace(strings.TrimPrefix(line, "Seed:"))
		} else if strings.HasPrefix(line, "Verify:") {
			verify = strings.TrimSpace(strings.TrimPrefix(line, "Verify:"))
		}
	}
	if seed == "" || verify == "" {
		return "", "", fmt.Errorf("failed to parse xray mldsa65 output: %s", res.Stdout)
	}
	return seed, verify, nil
}

// GenerateVLESSKeys invokes `/usr/local/bin/xray vlessenc` via exec without a shell
// and parses a matching (decryption, encryption) keypair.
func GenerateVLESSKeys(ctx context.Context, runner sys.Runner) (decryption, encryption string, err error) {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	res, err := runner.Run(ctx, "/usr/local/bin/xray", "vlessenc")
	if err != nil {
		return "", "", fmt.Errorf("xray vlessenc failed: %w", err)
	}
	return parseVLESSencOutput(res.Stdout)
}

func parseVLESSencOutput(out string) (decryption, encryption string, err error) {
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, `"decryption"`) || strings.HasPrefix(lower, "decryption:") {
			if idx := strings.IndexByte(line, ':'); idx >= 0 {
				val := strings.Trim(strings.TrimSpace(line[idx+1:]), `", `)
				if val != "" && decryption == "" {
					decryption = val
				}
			}
		} else if strings.HasPrefix(lower, `"encryption"`) || strings.HasPrefix(lower, "encryption:") {
			if idx := strings.IndexByte(line, ':'); idx >= 0 {
				val := strings.Trim(strings.TrimSpace(line[idx+1:]), `", `)
				if val != "" && encryption == "" {
					encryption = val
				}
			}
		}
		if decryption != "" && encryption != "" {
			return decryption, encryption, nil
		}
	}
	return "", "", fmt.Errorf("failed to parse xray vlessenc output: %s", out)
}

// GetXrayConfig loads Xray configuration & users (masking encrypted server private secrets).
func GetXrayConfig(store *db.Store) (XrayConfigView, error) {
	view := defaultXrayConfigView()
	var (
		enabled, listenPort, xver, allowEmpty int
		maxTimeDiff, limUp, limDown           int64
		siteID                                sql.NullInt64
		transport, target, snJSON, privEnc    string
		pubKey, sidJSON, mldsaSeedEnc         string
		mldsaVerify, vlessDecEnc, vlessEnc    string
		minVer, xhttpJSON, grpcJSON           string
		sniffJSON, routeJSON, freedomStrat    string
	)
	err := store.DB().QueryRow(`
		SELECT enabled, transport, listen_port, reality_target, reality_target_site_id, reality_xver,
		       server_names_json, allow_empty_sni, private_key_enc, public_key, short_ids_json,
		       mldsa65_seed_enc, mldsa65_verify, vless_decryption_enc, vless_encryption,
		       min_client_ver, max_time_diff, limit_fallback_upload, limit_fallback_download,
		       xhttp_config_json, grpc_config_json, sniffing_json, routing_json, freedom_domain_strategy
		FROM xray_config WHERE id = 1
	`).Scan(&enabled, &transport, &listenPort, &target, &siteID, &xver,
		&snJSON, &allowEmpty, &privEnc, &pubKey, &sidJSON,
		&mldsaSeedEnc, &mldsaVerify, &vlessDecEnc, &vlessEnc,
		&minVer, &maxTimeDiff, &limUp, &limDown,
		&xhttpJSON, &grpcJSON, &sniffJSON, &routeJSON, &freedomStrat)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return view, fmt.Errorf("query xray_config: %w", err)
	}
	if err == nil {
		view.Enabled = enabled == 1
		if transport != "" {
			view.Transport = transport
		}
		if listenPort > 0 {
			view.ListenPort = listenPort
		}
		if target != "" {
			view.RealityTarget = target
		}
		if siteID.Valid {
			v := siteID.Int64
			view.RealityTargetSiteID = &v
		}
		view.RealityXver = xver
		_ = json.Unmarshal([]byte(snJSON), &view.ServerNames)
		view.AllowEmptySNI = allowEmpty == 1
		view.HasPrivateKey = privEnc != ""
		view.PublicKey = pubKey
		_ = json.Unmarshal([]byte(sidJSON), &view.ShortIDs)
		view.HasMLDSA65Seed = mldsaSeedEnc != ""
		view.MLDSA65Verify = mldsaVerify
		view.HasVLESSDecryption = vlessDecEnc != ""
		view.VLESSEncryption = vlessEnc
		view.MinClientVer = minVer
		view.MaxTimeDiff = maxTimeDiff
		view.LimitFallbackUpload = limUp
		view.LimitFallbackDownload = limDown
		_ = json.Unmarshal([]byte(xhttpJSON), &view.XHTTPConfig)
		_ = json.Unmarshal([]byte(grpcJSON), &view.GRPCConfig)
		_ = json.Unmarshal([]byte(sniffJSON), &view.Sniffing)
		_ = json.Unmarshal([]byte(routeJSON), &view.Routing)
		if freedomStrat != "" {
			view.FreedomDomainStrategy = freedomStrat
		}
	}

	users, uErr := listXrayUsers(store)
	if uErr != nil {
		return view, uErr
	}
	view.Users = users
	return view, nil
}

// SaveXrayConfig validates, enforces transport/SNI rules, persists Xray config + users,
// coordinates Caddy State A/B FSM, and atomically updates /usr/local/etc/xray/config.json.
func SaveXrayConfig(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, req XrayConfigView) (XrayConfigView, error) {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	norm, privPlain, seedPlain, decPlain, err := normalizeAndValidateXray(store, req)
	if err != nil {
		return XrayConfigView{}, err
	}

	// Render and pre-validate Xray config.json BEFORE touching SQLite or Caddy FSM
	jsonBytes, err := RenderXrayConfigJSON(norm, privPlain, seedPlain, decPlain)
	if err != nil {
		return XrayConfigView{}, err
	}
	if err := validateXrayConfigBytes(ctx, runner, jsonBytes); err != nil {
		return XrayConfigView{}, fmt.Errorf("Xray 配置预校验失败（未修改数据库或 Caddy 状态）: %w", err)
	}

	// Persist config and users inside SQLite
	privEnc := ""
	if privPlain != "" {
		privEnc, err = store.Encrypt(privPlain)
		if err != nil {
			return XrayConfigView{}, err
		}
	}
	seedEnc := ""
	if seedPlain != "" {
		seedEnc, err = store.Encrypt(seedPlain)
		if err != nil {
			return XrayConfigView{}, err
		}
	}
	decEnc := ""
	if decPlain != "" {
		decEnc, err = store.Encrypt(decPlain)
		if err != nil {
			return XrayConfigView{}, err
		}
	}

	snBytes, _ := json.Marshal(norm.ServerNames)
	sidBytes, _ := json.Marshal(norm.ShortIDs)
	xhttpBytes, _ := json.Marshal(norm.XHTTPConfig)
	grpcBytes, _ := json.Marshal(norm.GRPCConfig)
	sniffBytes, _ := json.Marshal(norm.Sniffing)
	routeBytes, _ := json.Marshal(norm.Routing)

	tx, err := store.DB().Begin()
	if err != nil {
		return XrayConfigView{}, err
	}

	var siteIDVal any
	if norm.RealityTargetSiteID != nil {
		siteIDVal = *norm.RealityTargetSiteID
	}

	_, err = tx.Exec(`
		INSERT INTO xray_config (
			id, enabled, transport, listen_port, reality_target, reality_target_site_id, reality_xver,
			server_names_json, allow_empty_sni, private_key_enc, public_key, short_ids_json,
			mldsa65_seed_enc, mldsa65_verify, vless_decryption_enc, vless_encryption,
			min_client_ver, max_time_diff, limit_fallback_upload, limit_fallback_download,
			xhttp_config_json, grpc_config_json, sniffing_json, routing_json, freedom_domain_strategy, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(id) DO UPDATE SET
			enabled = excluded.enabled,
			transport = excluded.transport,
			listen_port = excluded.listen_port,
			reality_target = excluded.reality_target,
			reality_target_site_id = excluded.reality_target_site_id,
			reality_xver = excluded.reality_xver,
			server_names_json = excluded.server_names_json,
			allow_empty_sni = excluded.allow_empty_sni,
			private_key_enc = CASE WHEN excluded.private_key_enc != '' THEN excluded.private_key_enc ELSE xray_config.private_key_enc END,
			public_key = excluded.public_key,
			short_ids_json = excluded.short_ids_json,
			mldsa65_seed_enc = excluded.mldsa65_seed_enc,
			mldsa65_verify = excluded.mldsa65_verify,
			vless_decryption_enc = excluded.vless_decryption_enc,
			vless_encryption = excluded.vless_encryption,
			min_client_ver = excluded.min_client_ver,
			max_time_diff = excluded.max_time_diff,
			limit_fallback_upload = excluded.limit_fallback_upload,
			limit_fallback_download = excluded.limit_fallback_download,
			xhttp_config_json = excluded.xhttp_config_json,
			grpc_config_json = excluded.grpc_config_json,
			sniffing_json = excluded.sniffing_json,
			routing_json = excluded.routing_json,
			freedom_domain_strategy = excluded.freedom_domain_strategy,
			updated_at = CURRENT_TIMESTAMP
	`, boolToInt(norm.Enabled), norm.Transport, norm.ListenPort, norm.RealityTarget, siteIDVal, norm.RealityXver,
		string(snBytes), boolToInt(norm.AllowEmptySNI), privEnc, norm.PublicKey, string(sidBytes),
		seedEnc, norm.MLDSA65Verify, decEnc, norm.VLESSEncryption,
		norm.MinClientVer, norm.MaxTimeDiff, norm.LimitFallbackUpload, norm.LimitFallbackDownload,
		string(xhttpBytes), string(grpcBytes), string(sniffBytes), string(routeBytes), norm.FreedomDomainStrategy)
	if err != nil {
		_ = tx.Rollback()
		return XrayConfigView{}, fmt.Errorf("save xray_config: %w", err)
	}

	if norm.Users != nil {
		if _, err := tx.Exec(`DELETE FROM xray_users`); err != nil {
			_ = tx.Rollback()
			return XrayConfigView{}, err
		}
		for _, u := range norm.Users {
			flow := u.Flow
			if norm.Transport != "raw" {
				flow = ""
			}
			fp := u.Fingerprint
			if fp == "" {
				fp = "chrome"
			}
			spx := u.SpiderX
			if spx == "" {
				spx = "/"
			}
			if _, err := tx.Exec(`
				INSERT INTO xray_users (uuid, email, flow, fingerprint, spider_x, enabled)
				VALUES (?, ?, ?, ?, ?, ?)
			`, u.UUID, u.Email, flow, fp, spx, boolToInt(u.Enabled)); err != nil {
				_ = tx.Rollback()
				return XrayConfigView{}, fmt.Errorf("save xray user %s: %w", u.Email, err)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return XrayConfigView{}, err
	}

	// Coordinate Caddy/Xray FSM cleanly:
	// State B (Xray enabled + local 127.0.0.1:8443 xver=1): switch Caddy BEFORE restarting Xray.
	// State A (Xray disabled or external target): update Xray FIRST, then switch Caddy to State A.
	isStateB := norm.Enabled && norm.RealityTarget == "127.0.0.1:8443" && norm.RealityXver == 1
	if isStateB {
		if _, err := webmgr.SyncCaddyfile(ctx, paths, store, runner); err != nil {
			return XrayConfigView{}, fmt.Errorf("切换 Caddy 至状态 B 失败: %w", err)
		}
	}

	if err := sys.AtomicWriteAndApply(ctx, runner, sys.AtomicWriteSpec{
		TargetPath: paths.XrayConfigPath,
		Content:    jsonBytes,
		Mode:       0600,
		ValidateCmd: func(tmp string) (string, []string) {
			return "/usr/local/bin/xray", []string{"run", "-test", "-format", "json", "-config", tmp}
		},
		ReloadService: "xray",
		ReloadAction:  "restart",
	}); err != nil {
		return XrayConfigView{}, err
	}

	if !isStateB {
		if _, err := webmgr.SyncCaddyfile(ctx, paths, store, runner); err != nil {
			return XrayConfigView{}, fmt.Errorf("Xray 已更新，但同步 Caddy 状态 A 失败: %w", err)
		}
	}

	return GetXrayConfig(store)
}

func validateXrayConfigBytes(ctx context.Context, runner sys.Runner, jsonBytes []byte) error {
	tmpFile, err := os.CreateTemp("", ".xray-validate-*.json")
	if err != nil {
		return fmt.Errorf("create temp validation file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := tmpFile.Write(jsonBytes); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp validation file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp validation file: %w", err)
	}

	res, err := runner.Run(ctx, "/usr/local/bin/xray", "run", "-test", "-format", "json", "-config", tmpPath)
	if err != nil {
		detail := strings.TrimSpace(res.Stderr)
		if detail == "" {
			detail = strings.TrimSpace(res.Stdout)
		}
		if detail != "" {
			return fmt.Errorf("%w | %s", err, detail)
		}
		return err
	}
	return nil
}

// RenderXrayConfigJSON builds the complete 2026 Xray-core JSON configuration.
func RenderXrayConfigJSON(cfg XrayConfigView, privKey, mldsaSeed, vlessDecryption string) ([]byte, error) {
	if !cfg.Enabled {
		cold := map[string]any{
			"log": map[string]any{"loglevel": "warning"},
			"inbounds": []map[string]any{
				{
					"tag":      "coldstart-443",
					"port":     cfg.ListenPort,
					"protocol": "dokodemo-door",
					"settings": map[string]any{
						"address": "127.0.0.1",
						"port":    8443,
						"network": "tcp",
					},
				},
			},
			"outbounds": []map[string]any{
				{"tag": "direct", "protocol": "freedom"},
			},
		}
		out, err := json.MarshalIndent(cold, "", "  ")
		return append(out, '\n'), err
	}

	clients := make([]map[string]any, 0, len(cfg.Users))
	for _, u := range cfg.Users {
		if !u.Enabled {
			continue
		}
		c := map[string]any{
			"id":    u.UUID,
			"email": u.Email,
		}
		// Enforce: non-raw transports must NEVER emit a flow field
		if cfg.Transport == "raw" && u.Flow != "" {
			c["flow"] = u.Flow
		}
		clients = append(clients, c)
	}

	decryption := strings.TrimSpace(vlessDecryption)
	if decryption == "" {
		decryption = "none"
	}

	serverNames := append([]string(nil), cfg.ServerNames...)
	if cfg.AllowEmptySNI {
		hasEmpty := false
		for _, s := range serverNames {
			if s == "" {
				hasEmpty = true
				break
			}
		}
		if !hasEmpty {
			serverNames = append(serverNames, "")
		}
	}

	realitySettings := map[string]any{
		"show":        false,
		"target":      cfg.RealityTarget,
		"xver":        cfg.RealityXver,
		"serverNames": serverNames,
		"privateKey":  privKey,
		"shortIds":    cfg.ShortIDs,
	}
	if mldsaSeed != "" {
		realitySettings["mldsa65Seed"] = mldsaSeed
	}
	if cfg.MinClientVer != "" {
		realitySettings["minClientVer"] = cfg.MinClientVer
	}
	if cfg.MaxTimeDiff > 0 {
		realitySettings["maxTimeDiff"] = cfg.MaxTimeDiff
	}
	if cfg.LimitFallbackUpload > 0 || cfg.LimitFallbackDownload > 0 {
		realitySettings["limitFallbackUpload"] = map[string]any{"afterBytes": cfg.LimitFallbackUpload}
		realitySettings["limitFallbackDownload"] = map[string]any{"afterBytes": cfg.LimitFallbackDownload}
	}

	streamSettings := map[string]any{
		"network":         cfg.Transport,
		"security":        "reality",
		"realitySettings": realitySettings,
	}
	switch cfg.Transport {
	case "xhttp":
		xhttpObj := map[string]any{
			"mode": cfg.XHTTPConfig.Mode,
			"path": cfg.XHTTPConfig.Path,
		}
		if cfg.XHTTPConfig.Host != "" {
			xhttpObj["host"] = cfg.XHTTPConfig.Host
		}
		if cfg.XHTTPConfig.XPaddingBytes != "" {
			xhttpObj["xPaddingBytes"] = cfg.XHTTPConfig.XPaddingBytes
		}
		if cfg.XHTTPConfig.ScMaxEachPostBytes > 0 {
			xhttpObj["scMaxEachPostBytes"] = cfg.XHTTPConfig.ScMaxEachPostBytes
		}
		if cfg.XHTTPConfig.ScMinPostsIntervalMs > 0 {
			xhttpObj["scMinPostsIntervalMs"] = cfg.XHTTPConfig.ScMinPostsIntervalMs
		}
		streamSettings["xhttpSettings"] = xhttpObj
	case "grpc":
		streamSettings["grpcSettings"] = map[string]any{
			"serviceName": cfg.GRPCConfig.ServiceName,
			"multiMode":   cfg.GRPCConfig.MultiMode,
		}
	}

	inbound := map[string]any{
		"tag":      "vless-reality",
		"port":     cfg.ListenPort,
		"protocol": "vless",
		"settings": map[string]any{
			"clients":    clients,
			"decryption": decryption,
		},
		"streamSettings": streamSettings,
	}
	if cfg.Sniffing.Enabled {
		overrides := cfg.Sniffing.DestOverride
		if len(overrides) == 0 {
			overrides = []string{"http", "tls", "quic"}
		}
		inbound["sniffing"] = map[string]any{
			"enabled":      true,
			"destOverride": overrides,
			"routeOnly":    cfg.Sniffing.RouteOnly,
		}
	}

	var rules []map[string]any
	if cfg.Routing.BlockPrivate {
		rules = append(rules, map[string]any{
			"type":        "field",
			"ip":          []string{"geoip:private"},
			"outboundTag": "block",
		})
	}
	if cfg.Routing.BlockAds {
		rules = append(rules, map[string]any{
			"type":        "field",
			"domain":      []string{"geosite:category-ads-all"},
			"outboundTag": "block",
		})
	}
	if len(cfg.Routing.ExtraBlackholeDomains) > 0 {
		rules = append(rules, map[string]any{
			"type":        "field",
			"domain":      cfg.Routing.ExtraBlackholeDomains,
			"outboundTag": "block",
		})
	}
	if len(cfg.Routing.ExtraBlackholeIPs) > 0 {
		rules = append(rules, map[string]any{
			"type":        "field",
			"ip":          cfg.Routing.ExtraBlackholeIPs,
			"outboundTag": "block",
		})
	}

	doc := map[string]any{
		"log":      map[string]any{"loglevel": "warning"},
		"inbounds": []map[string]any{inbound},
		"outbounds": []map[string]any{
			{
				"tag":      "direct",
				"protocol": "freedom",
				"settings": map[string]any{},
				"streamSettings": map[string]any{
					"sockopt": map[string]any{
						"domainStrategy": cfg.FreedomDomainStrategy,
					},
				},
			},
			{
				"tag":      "block",
				"protocol": "blackhole",
			},
		},
		"routing": map[string]any{
			"domainStrategy": cfg.Routing.DomainStrategy,
			"rules":          rules,
		},
	}

	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// BuildXrayShareLinks builds standard vless:// URIs for all enabled clients.
func BuildXrayShareLinks(cfg XrayConfigView, host string) []map[string]string {
	if host == "" {
		host = "your-vps-ip"
	}
	sni := ""
	for _, s := range cfg.ServerNames {
		if s != "" {
			sni = s
			break
		}
	}
	sid := ""
	if len(cfg.ShortIDs) > 0 {
		sid = cfg.ShortIDs[0]
	}

	var links []map[string]string
	for _, u := range cfg.Users {
		if !u.Enabled {
			continue
		}
		q := url.Values{}
		enc := cfg.VLESSEncryption
		if enc == "" {
			enc = "none"
		}
		q.Set("encryption", enc)
		if cfg.Transport == "raw" && u.Flow != "" {
			q.Set("flow", u.Flow)
		}
		q.Set("security", "reality")
		if sni != "" {
			q.Set("sni", sni)
		}
		if u.Fingerprint != "" {
			q.Set("fp", u.Fingerprint)
		}
		if cfg.PublicKey != "" {
			q.Set("pbk", cfg.PublicKey)
		}
		if sid != "" {
			q.Set("sid", sid)
		}
		if u.SpiderX != "" {
			q.Set("spx", u.SpiderX)
		}
		if cfg.MLDSA65Verify != "" {
			q.Set("pqv", cfg.MLDSA65Verify)
		}
		q.Set("type", cfg.Transport)
		switch cfg.Transport {
		case "xhttp":
			if cfg.XHTTPConfig.Mode != "" {
				q.Set("mode", cfg.XHTTPConfig.Mode)
			}
			if cfg.XHTTPConfig.Path != "" {
				q.Set("path", cfg.XHTTPConfig.Path)
			}
			if cfg.XHTTPConfig.Host != "" {
				q.Set("host", cfg.XHTTPConfig.Host)
			}
		case "grpc":
			if cfg.GRPCConfig.ServiceName != "" {
				q.Set("serviceName", cfg.GRPCConfig.ServiceName)
			}
			if cfg.GRPCConfig.MultiMode {
				q.Set("mode", "multi")
			}
		}

		label := u.Email
		if label == "" {
			label = "vless-reality"
		}
		uri := fmt.Sprintf("vless://%s@%s:%d?%s#%s", u.UUID, formatHostForURI(host), cfg.ListenPort, q.Encode(), url.PathEscape(label))
		links = append(links, map[string]string{
			"email": u.Email,
			"uri":   uri,
		})
	}
	return links
}

// PreviewXrayConfigJSON renders current DB config (or provided override) for UI preview.
func PreviewXrayConfigJSON(store *db.Store) (string, error) {
	cfg, err := GetXrayConfig(store)
	if err != nil {
		return "", err
	}
	privPlain, seedPlain, decPlain, _ := loadExistingXraySecrets(store)
	b, err := RenderXrayConfigJSON(cfg, privPlain, seedPlain, decPlain)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func normalizeAndValidateXray(store *db.Store, req XrayConfigView) (XrayConfigView, string, string, string, error) {
	req.Transport = strings.ToLower(strings.TrimSpace(req.Transport))
	if req.Transport == "" {
		req.Transport = "raw"
	}
	if req.Transport != "raw" && req.Transport != "xhttp" && req.Transport != "grpc" {
		return req, "", "", "", fmt.Errorf("不支持的 Xray 传输协议: %s", req.Transport)
	}
	if req.ListenPort <= 0 || req.ListenPort > 65535 {
		req.ListenPort = 443
	}

	// Non-raw transports must clear flow
	for i := range req.Users {
		req.Users[i].UUID = strings.TrimSpace(req.Users[i].UUID)
		req.Users[i].Email = strings.TrimSpace(req.Users[i].Email)
		if req.Transport != "raw" {
			req.Users[i].Flow = ""
		} else if req.Users[i].Flow == "" {
			req.Users[i].Flow = "xtls-rprx-vision"
		}
	}

	// Target & xver coupling
	if req.RealityTargetSiteID != nil && *req.RealityTargetSiteID > 0 {
		var domain string
		err := store.DB().QueryRow(`SELECT domain FROM sites WHERE id = ?`, *req.RealityTargetSiteID).Scan(&domain)
		if errors.Is(err, sql.ErrNoRows) {
			return req, "", "", "", errors.New("所选本地伪装站点不存在")
		}
		if err != nil {
			return req, "", "", "", err
		}
		req.RealityTarget = "127.0.0.1:8443"
		req.RealityXver = 1
	} else {
		req.RealityTargetSiteID = nil
		req.RealityTarget = strings.TrimSpace(req.RealityTarget)
		if req.RealityTarget == "" {
			req.RealityTarget = "127.0.0.1:8443"
		}
		if req.RealityTarget == "127.0.0.1:8443" {
			req.RealityXver = 1
		} else {
			req.RealityXver = 0
		}
	}

	// Validate serverNames (forbid wildcard *)
	var cleanSN []string
	for _, s := range req.ServerNames {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.Contains(s, "*") {
			return req, "", "", "", fmt.Errorf("Reality serverNames 严禁使用通配符 *: %s", s)
		}
		cleanSN = append(cleanSN, s)
	}
	if req.Enabled && len(cleanSN) == 0 && !req.AllowEmptySNI {
		return req, "", "", "", errors.New("启用 Xray 时请至少填写一个精确 serverName（或勾选允许空 SNI）")
	}
	req.ServerNames = cleanSN

	// Validate shortIds (even-length hex <= 16)
	var cleanSIDs []string
	for _, sid := range req.ShortIDs {
		sid = strings.TrimSpace(sid)
		if sid == "" {
			cleanSIDs = append(cleanSIDs, "")
			continue
		}
		if len(sid) > 16 || len(sid)%2 != 0 {
			return req, "", "", "", fmt.Errorf("shortId 长度必须为偶数且不超过 16 位 hex: %s", sid)
		}
		if _, err := hex.DecodeString(sid); err != nil {
			return req, "", "", "", fmt.Errorf("shortId 必须为合法十六进制: %s", sid)
		}
		cleanSIDs = append(cleanSIDs, strings.ToLower(sid))
	}
	if len(cleanSIDs) == 0 {
		cleanSIDs = []string{""}
	}
	req.ShortIDs = cleanSIDs

	oldPriv, oldSeed, oldDec, _ := loadExistingXraySecrets(store)
	privPlain := strings.TrimSpace(req.PrivateKey)
	if privPlain == "" {
		privPlain = oldPriv
	}
	seedPlain := strings.TrimSpace(req.MLDSA65Seed)
	if seedPlain == "" && req.MLDSA65Verify != "" {
		seedPlain = oldSeed
	}
	decPlain := strings.TrimSpace(req.VLESSDecryption)
	if decPlain == "" && req.VLESSEncryption != "" {
		decPlain = oldDec
	}

	if req.Enabled && privPlain == "" {
		return req, "", "", "", errors.New("启用 Xray Reality 必须提供或生成 X25519 PrivateKey")
	}

	if req.XHTTPConfig.Mode == "" {
		req.XHTTPConfig.Mode = "auto"
	}
	if req.XHTTPConfig.Path == "" {
		req.XHTTPConfig.Path = "/xhttp"
	}
	if req.GRPCConfig.ServiceName == "" {
		req.GRPCConfig.ServiceName = "grpc"
	}
	if req.Routing.DomainStrategy == "" {
		req.Routing.DomainStrategy = "IPIfNonMatch"
	}
	if req.FreedomDomainStrategy == "" {
		req.FreedomDomainStrategy = "AsIs"
	}

	return req, privPlain, seedPlain, decPlain, nil
}

func loadExistingXraySecrets(store *db.Store) (priv, seed, dec string, err error) {
	var pEnc, sEnc, dEnc string
	err = store.DB().QueryRow(`SELECT private_key_enc, mldsa65_seed_enc, vless_decryption_enc FROM xray_config WHERE id = 1`).Scan(&pEnc, &sEnc, &dEnc)
	if err != nil {
		return "", "", "", err
	}
	if pEnc != "" {
		priv, _ = store.Decrypt(pEnc)
	}
	if sEnc != "" {
		seed, _ = store.Decrypt(sEnc)
	}
	if dEnc != "" {
		dec, _ = store.Decrypt(dEnc)
	}
	return priv, seed, dec, nil
}

func listXrayUsers(store *db.Store) ([]XrayUser, error) {
	rows, err := store.DB().Query(`
		SELECT id, uuid, email, flow, fingerprint, spider_x, enabled, created_at
		FROM xray_users ORDER BY id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []XrayUser
	for rows.Next() {
		var u XrayUser
		var en int
		if err := rows.Scan(&u.ID, &u.UUID, &u.Email, &u.Flow, &u.Fingerprint, &u.SpiderX, &en, &u.CreatedAt); err != nil {
			return nil, err
		}
		u.Enabled = en == 1
		users = append(users, u)
	}
	return users, rows.Err()
}

func defaultXrayConfigView() XrayConfigView {
	return XrayConfigView{
		Enabled:               false,
		Transport:             "raw",
		ListenPort:            443,
		RealityTarget:         "127.0.0.1:8443",
		RealityXver:           1,
		ServerNames:           []string{},
		ShortIDs:              []string{""},
		XHTTPConfig:           XHTTPConfig{Mode: "auto", Path: "/xhttp"},
		GRPCConfig:            GRPCConfig{ServiceName: "grpc"},
		Sniffing:              SniffingConfig{Enabled: true, DestOverride: []string{"http", "tls", "quic"}, RouteOnly: true},
		Routing:               XrayRoutingConfig{DomainStrategy: "IPIfNonMatch", BlockPrivate: true},
		FreedomDomainStrategy: "AsIs",
	}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func formatHostForURI(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}
