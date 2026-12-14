package nodemgr

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/sys"
)

type recordedCmd struct {
	bin  string
	args []string
}

type fakeRunner struct {
	cmds []recordedCmd
}

func (f *fakeRunner) Run(_ context.Context, bin string, args ...string) (sys.CommandResult, error) {
	f.cmds = append(f.cmds, recordedCmd{bin: bin, args: append([]string(nil), args...)})
	return sys.CommandResult{}, nil
}

func newTestStore(t *testing.T) (*db.Store, config.Paths) {
	t.Helper()
	dir := t.TempDir()
	paths := config.Paths{
		BaseDir:            dir,
		MasterKeyPath:      filepath.Join(dir, "master.key"),
		DBPath:             filepath.Join(dir, "test.db"),
		PanelCertPath:      filepath.Join(dir, "panel.crt"),
		PanelKeyPath:       filepath.Join(dir, "panel.key"),
		CertsDir:           filepath.Join(dir, "certs"),
		ACMEWebroot:        filepath.Join(dir, "acme"),
		CaddyfilePath:      filepath.Join(dir, "Caddyfile"),
		CaddySitesDir:      filepath.Join(dir, "sites-enabled"),
		XrayConfigPath:     filepath.Join(dir, "xray", "config.json"),
		HysteriaConfigPath: filepath.Join(dir, "hysteria", "config.yaml"),
		DaeConfigPath:      filepath.Join(dir, "dae", "config.dae"),
		DaeGeoIPPath:       filepath.Join(dir, "dae", "geoip.dat"),
	}
	key, err := crypto.LoadOrCreateMasterKey(paths.MasterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	store, err := db.Open(paths.DBPath, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, paths
}

func TestXrayTransportFlowClearingWildcardAndFSM(t *testing.T) {
	store, paths := newTestStore(t)
	runner := &fakeRunner{}

	if err := store.SetSetting(config.SettingPanelPort, "29876", false); err != nil {
		t.Fatal(err)
	}
	res, err := store.DB().Exec(`INSERT INTO sites (domain, site_type, root_path, enabled) VALUES ('mask.example.com', 'static', '/var/www/mask', 1)`)
	if err != nil {
		t.Fatal(err)
	}
	siteID, _ := res.LastInsertId()

	priv, pub, err := GenerateX25519Keypair()
	if err != nil || len(priv) != 43 || len(pub) != 43 {
		t.Fatalf("unexpected X25519 keypair: priv=%q pub=%q err=%v", priv, pub, err)
	}
	uuid, err := GenerateUUIDv4()
	if err != nil {
		t.Fatal(err)
	}

	// Wildcard serverNames must be rejected
	_, err = SaveXrayConfig(context.Background(), paths, store, runner, XrayConfigView{
		Enabled:             true,
		Transport:           "raw",
		ListenPort:          443,
		RealityTargetSiteID: &siteID,
		ServerNames:         []string{"*.example.com"},
		PrivateKey:          priv,
		PublicKey:           pub,
		Users:               []XrayUser{{UUID: uuid, Email: "u1", Flow: "xtls-rprx-vision", Enabled: true}},
	})
	if err == nil || !strings.Contains(err.Error(), "通配符") {
		t.Fatalf("expected wildcard rejection, got: %v", err)
	}

	// Non-raw (xhttp) must forcibly clear flow and coordinate State B before Xray restart
	saved, err := SaveXrayConfig(context.Background(), paths, store, runner, XrayConfigView{
		Enabled:             true,
		Transport:           "xhttp",
		ListenPort:          443,
		RealityTargetSiteID: &siteID,
		ServerNames:         []string{"mask.example.com"},
		PrivateKey:          priv,
		PublicKey:           pub,
		ShortIDs:            []string{"a1b2c3d4"},
		XHTTPConfig:         XHTTPConfig{Mode: "auto", Path: "/split"},
		Users:               []XrayUser{{UUID: uuid, Email: "u1", Flow: "xtls-rprx-vision", Fingerprint: "chrome", SpiderX: "/", Enabled: true}},
	})
	if err != nil {
		t.Fatalf("SaveXrayConfig xhttp failed: %v", err)
	}
	if len(saved.Users) != 1 || saved.Users[0].Flow != "" {
		t.Fatalf("expected flow cleared for xhttp transport, got %+v", saved.Users)
	}

	xrayJSONBytes, err := os.ReadFile(paths.XrayConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(xrayJSONBytes, &parsed); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(xrayJSONBytes), "xtls-rprx-vision") {
		t.Fatalf("rendered xhttp config.json must not contain flow:\n%s", string(xrayJSONBytes))
	}
	if strings.Contains(string(xrayJSONBytes), `"0.0.0.0"`) || strings.Contains(string(xrayJSONBytes), `"listen"`) {
		t.Fatalf("rendered xray config.json must omit listen for dual-stack IPv4+IPv6:\n%s", string(xrayJSONBytes))
	}

	caddyBytes, err := os.ReadFile(paths.CaddyfilePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(caddyBytes), "servers 127.0.0.1:8443") || !strings.Contains(string(caddyBytes), "proxy_protocol") {
		t.Fatalf("expected Caddyfile switched to State B:\n%s", string(caddyBytes))
	}

	links := BuildXrayShareLinks(saved, "203.0.113.5")
	if len(links) != 1 {
		t.Fatalf("expected 1 share link, got %d", len(links))
	}
	u, err := url.Parse(links[0]["uri"])
	if err != nil || u.Scheme != "vless" || u.Query().Get("type") != "xhttp" || u.Query().Get("flow") != "" {
		t.Fatalf("unexpected vless share link: %s (err=%v)", links[0]["uri"], err)
	}

	// Disabling Xray switches Caddy back to State A
	_, err = SaveXrayConfig(context.Background(), paths, store, runner, XrayConfigView{
		Enabled:             false,
		Transport:           "xhttp",
		ListenPort:          443,
		RealityTargetSiteID: &siteID,
		ServerNames:         []string{"mask.example.com"},
		PublicKey:           pub,
	})
	if err != nil {
		t.Fatalf("disable Xray failed: %v", err)
	}
	caddyAfter, _ := os.ReadFile(paths.CaddyfilePath)
	if strings.Contains(string(caddyAfter), "proxy_protocol") {
		t.Fatalf("expected Caddyfile restored to State A when Xray disabled:\n%s", string(caddyAfter))
	}
	xrayColdBytes, _ := os.ReadFile(paths.XrayConfigPath)
	if strings.Contains(string(xrayColdBytes), `"0.0.0.0"`) || strings.Contains(string(xrayColdBytes), `"listen"`) {
		t.Fatalf("cold-start xray config.json must omit listen for dual-stack IPv4+IPv6:\n%s", string(xrayColdBytes))
	}
}

func TestHysteriaQUICValidationNoListenHTTPAndShareLink(t *testing.T) {
	store, paths := newTestStore(t)
	runner := &fakeRunner{}

	// Invalid 2:5 ratio must fail
	if err := ValidateQUICWindows(Hy2QUIC{
		InitStreamReceiveWindow: 8388608,
		InitConnReceiveWindow:   10000000,
	}); err == nil {
		t.Fatal("expected 2:5 QUIC ratio violation error")
	}

	ic, mc := ScaleQUICConnWindows(8388608, 8388608)
	if ic != 20971520 || mc != 20971520 {
		t.Fatalf("unexpected scaled conn windows: %d, %d", ic, mc)
	}

	// Prepare dummy cert files for hy2.example.com
	certDir := filepath.Join(paths.CertsDir, "hy2.example.com")
	if err := os.MkdirAll(certDir, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(certDir, "fullchain.pem"), []byte("cert"), 0644)
	_ = os.WriteFile(filepath.Join(certDir, "privkey.pem"), []byte("key"), 0640)

	saved, err := SaveHysteriaConfig(context.Background(), paths, store, runner, HysteriaConfigView{
		Enabled:    true,
		ListenPort: 443,
		HopPorts:   "20000-30000",
		CertDomain: "hy2.example.com",
		SNIGuard:   "dns-san",
		AuthMode:   "userpass",
		Masquerade: Hy2Masquerade{Type: "proxy", ProxyURL: "https://example.org", ProxyRewriteHost: true},
		ObfsType:   "salamander",
		ObfsParams: Hy2ObfsParams{Password: "obfs-pass"},
		Congestion: Hy2Congestion{Type: "bbr", BBRProfile: "standard"},
		QUIC: Hy2QUIC{
			InitStreamReceiveWindow: 8388608,
			InitConnReceiveWindow:   ic,
			MaxStreamReceiveWindow:  8388608,
			MaxConnReceiveWindow:    mc,
		},
		DirectMode: "auto",
		Users:      []Hy2User{{Username: "alice", Password: "pw1", Enabled: true}},
	})
	if err != nil {
		t.Fatalf("SaveHysteriaConfig failed: %v", err)
	}
	if !saved.Enabled || saved.HopPorts != "20000-30000" {
		t.Fatalf("unexpected saved hy2 config: %+v", saved)
	}

	yamlBytes, err := os.ReadFile(paths.HysteriaConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	yamlStr := string(yamlBytes)
	if strings.Contains(yamlStr, "listenHTTP") || strings.Contains(yamlStr, "listenHTTPS") {
		t.Fatalf("Hysteria config.yaml must NEVER contain listenHTTP or listenHTTPS:\n%s", yamlStr)
	}

	links, err := BuildHysteriaShareLinks(store, "hy2.example.com")
	if err != nil || len(links) != 1 {
		t.Fatalf("BuildHysteriaShareLinks failed: %v", err)
	}
	u, err := url.Parse(links[0]["uri"])
	if err != nil || u.Scheme != "hysteria2" || u.Query().Get("mport") != "20000-30000" || u.Query().Get("obfs") != "salamander" {
		t.Fatalf("unexpected hysteria2 share link: %s (err=%v)", links[0]["uri"], err)
	}
}

func TestGeoIPDatProtobufRoundTripAndDaeSynthesis(t *testing.T) {
	store, paths := newTestStore(t)
	_ = store.SetSetting(config.SettingPanelPort, "31234", false)
	_, _ = store.DB().Exec(`INSERT INTO hysteria_config (id, enabled, listen_port, hop_ports) VALUES (1, 1, 443, '20000-30000')`)

	// Compile geoip.dat and decode back to verify byte-level protobuf accuracy
	if err := CompileGeoIPDat(store, paths.DaeGeoIPPath); err != nil {
		t.Fatalf("CompileGeoIPDat failed: %v", err)
	}
	rawDat, err := os.ReadFile(paths.DaeGeoIPPath)
	if err != nil || len(rawDat) == 0 {
		t.Fatalf("geoip.dat missing or empty: err=%v", err)
	}

	entries, err := DecodeGeoIPList(rawDat)
	if err != nil {
		t.Fatalf("DecodeGeoIPList failed: %v", err)
	}
	if len(entries) != 2 || entries[0].CountryCode != "PRIVATE" || entries[1].CountryCode != "CDNIP" {
		t.Fatalf("unexpected decoded geoip groups: %+v", entries)
	}

	foundPrivateV6 := false
	for _, c := range entries[0].CIDRs {
		if c == "fc00::/7" {
			foundPrivateV6 = true
		}
	}
	foundCFV4 := false
	foundFastlyV6 := false
	for _, c := range entries[1].CIDRs {
		if c == "104.16.0.0/13" {
			foundCFV4 = true
		}
		if c == "2a04:4e40::/32" {
			foundFastlyV6 = true
		}
	}
	if !foundPrivateV6 || !foundCFV4 || !foundFastlyV6 {
		t.Fatalf("missing expected IPv4/IPv6 CIDRs in decoded geoip.dat: private=%v cf=%v fastly=%v",
			foundPrivateV6, foundCFV4, foundFastlyV6)
	}

	// Render config.dae and verify anti-lockout rules & zero docker0
	daeCfg, err := RenderDaeConfig(store)
	if err != nil {
		t.Fatalf("RenderDaeConfig failed: %v", err)
	}
	if strings.Contains(daeCfg, "docker0") || strings.Contains(daeCfg, "lan_interface") {
		t.Fatalf("config.dae must not emit docker0 or lan_interface:\n%s", daeCfg)
	}
	for _, want := range []string{
		"wan_interface: auto",
		"pname(NetworkManager, systemd-resolved, sshd) -> must_direct",
		"l4proto(udp) && sport(443, 20000-30000) -> must_direct",
		"31234",
		"dip(geoip:private, 224.0.0.0/3, 'ff00::/8') -> direct",
		"dip(geoip:cdnip) -> my_group",
		"fallback: direct",
	} {
		if !strings.Contains(daeCfg, want) {
			t.Fatalf("config.dae missing %q:\n%s", want, daeCfg)
		}
	}
}

type preValidateFailRunner struct {
	cmds []recordedCmd
}

func (f *preValidateFailRunner) Run(_ context.Context, bin string, args ...string) (sys.CommandResult, error) {
	f.cmds = append(f.cmds, recordedCmd{bin: bin, args: append([]string(nil), args...)})
	if bin == "/usr/local/bin/xray" && len(args) >= 2 && args[0] == "run" && args[1] == "-test" {
		// Verify temp file preserves .json suffix
		tmpPath := args[len(args)-1]
		if filepath.Ext(tmpPath) != ".json" {
			return sys.CommandResult{}, errors.New("expected .json temp file for xray -test, got " + tmpPath)
		}
		return sys.CommandResult{Stderr: "Failed to start: invalid test config", ExitCode: 23}, errors.New("xray test failed")
	}
	return sys.CommandResult{}, nil
}

func TestXrayPreValidationFailureLeavesSQLiteAndCaddyIntact(t *testing.T) {
	store, paths := newTestStore(t)
	if err := os.WriteFile(paths.CaddyfilePath, []byte("# original caddy state A\n"), 0644); err != nil {
		t.Fatal(err)
	}

	priv, pub, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	uuid, err := GenerateUUIDv4()
	if err != nil {
		t.Fatal(err)
	}

	runner := &preValidateFailRunner{}
	_, err = SaveXrayConfig(context.Background(), paths, store, runner, XrayConfigView{
		Enabled:       true,
		Transport:     "raw",
		ListenPort:    443,
		RealityTarget: "127.0.0.1:8443",
		RealityXver:   1,
		ServerNames:   []string{"fail.example.com"},
		PrivateKey:    priv,
		PublicKey:     pub,
		ShortIDs:      []string{"abcd1234"},
		Users:         []XrayUser{{UUID: uuid, Email: "u1", Flow: "xtls-rprx-vision", Fingerprint: "chrome", SpiderX: "/", Enabled: true}},
	})
	if err == nil || !strings.Contains(err.Error(), "invalid test config") {
		t.Fatalf("expected xray pre-validation error, got: %v", err)
	}

	// SQLite xray_config row must NOT have been inserted/updated
	var count int
	if err := store.DB().QueryRow(`SELECT COUNT(*) FROM xray_config`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("expected xray_config table to remain empty after failed pre-validation, got %d rows", count)
	}

	// Caddyfile must remain untouched in State A
	caddyBytes, err := os.ReadFile(paths.CaddyfilePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(caddyBytes) != "# original caddy state A\n" {
		t.Fatalf("expected Caddyfile unchanged after failed pre-validation, got %q", string(caddyBytes))
	}

	// Xray config.json must NOT have been written
	if _, err := os.Stat(paths.XrayConfigPath); !os.IsNotExist(err) {
		t.Fatalf("expected %s not to exist after failed pre-validation", paths.XrayConfigPath)
	}
}

func TestParseVLESSencOutput(t *testing.T) {
	sample := `Choose one of the following methods:
Authentication: X25519, not Post-Quantum
"decryption": "mlkem768x25519plus.native.600s.abc123",
"encryption": "mlkem768x25519plus.native.0rtt.def456",

Authentication: ML-KEM-768
"decryption": "ignored-second-dec",
"encryption": "ignored-second-enc",
`
	dec, enc, err := parseVLESSencOutput(sample)
	if err != nil {
		t.Fatalf("parseVLESSencOutput failed: %v", err)
	}
	if dec != "mlkem768x25519plus.native.600s.abc123" || enc != "mlkem768x25519plus.native.0rtt.def456" {
		t.Fatalf("unexpected parsed vlessenc pair: dec=%q enc=%q", dec, enc)
	}

	if _, _, err := parseVLESSencOutput("invalid output without keys"); err == nil {
		t.Fatal("expected error for malformed vlessenc output")
	}
}
