package nodemgr

import (
	"context"
	"encoding/hex"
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
		"pname(NetworkManager, systemd-resolved, sshd, vps-hub, vpshub) -> must_direct",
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

type daeValidateFailRunner struct{}

func (daeValidateFailRunner) Run(_ context.Context, bin string, args ...string) (sys.CommandResult, error) {
	if bin == "/usr/local/bin/dae" && len(args) >= 1 && args[0] == "validate" {
		return sys.CommandResult{Stderr: "invalid dae config"}, errors.New("dae validate failed")
	}
	return sys.CommandResult{}, nil
}

func TestSaveDaeConfigDoesNotPolluteDBOnValidationFail(t *testing.T) {
	store, paths := newTestStore(t)

	// Case 1: no enabled nodes -> must fail without persisting enabled=1.
	if _, err := SaveDaeConfig(context.Background(), paths, store, &fakeRunner{}, DaeConfigView{
		Enabled: true,
	}); err == nil {
		t.Fatal("expected SaveDaeConfig to fail when no enabled nodes exist")
	}
	var enabledCount int
	_ = store.DB().QueryRow(`SELECT COUNT(*) FROM dae_config WHERE enabled = 1`).Scan(&enabledCount)
	if enabledCount != 0 {
		t.Fatalf("expected dae_config enabled=0 without nodes, got %d", enabledCount)
	}

	// Case 2: enabled node exists, but `dae validate -c` fails -> DB must stay enabled=0.
	if _, err := AddOrUpdateDaeNode(store, DaeNode{
		Kind:    "node",
		Name:    "test-node",
		URI:     "vless://00000000-0000-0000-0000-000000000000@example.com:443",
		Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveDaeConfig(context.Background(), paths, store, daeValidateFailRunner{}, DaeConfigView{
		Enabled: true,
	}); err == nil || !strings.Contains(err.Error(), "dae") {
		t.Fatalf("expected dae validation error, got: %v", err)
	}
	_ = store.DB().QueryRow(`SELECT COUNT(*) FROM dae_config WHERE enabled = 1`).Scan(&enabledCount)
	if enabledCount != 0 {
		t.Fatalf("expected dae_config to remain unpolluted (enabled=0) after validation fail, got %d", enabledCount)
	}
}

func TestSaveDaeConfigSystemdEnableNowAndDisableNow(t *testing.T) {
	store, paths := newTestStore(t)
	if _, err := AddOrUpdateDaeNode(store, DaeNode{
		Kind:    "node",
		Name:    "test-node",
		URI:     "vless://00000000-0000-0000-0000-000000000000@example.com:443",
		Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	hasCmd := func(cmds []recordedCmd, wantBin string, wantArgs ...string) bool {
		for _, c := range cmds {
			if c.bin != wantBin || len(c.args) != len(wantArgs) {
				continue
			}
			match := true
			for i := range wantArgs {
				if c.args[i] != wantArgs[i] {
					match = false
					break
				}
			}
			if match {
				return true
			}
		}
		return false
	}

	enableRunner := &fakeRunner{}
	saved, err := SaveDaeConfig(context.Background(), paths, store, enableRunner, DaeConfigView{
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("SaveDaeConfig enable failed: %v", err)
	}
	if !saved.Enabled {
		t.Fatal("expected saved.Enabled=true")
	}
	if !hasCmd(enableRunner.cmds, "systemctl", "enable", "--now", "dae") {
		t.Fatalf("expected systemctl enable --now dae, got %+v", enableRunner.cmds)
	}

	disableRunner := &fakeRunner{}
	disabled, err := SaveDaeConfig(context.Background(), paths, store, disableRunner, DaeConfigView{
		Enabled: false,
	})
	if err != nil {
		t.Fatalf("SaveDaeConfig disable failed: %v", err)
	}
	if disabled.Enabled {
		t.Fatal("expected disabled.Enabled=false")
	}
	if !hasCmd(disableRunner.cmds, "systemctl", "disable", "--now", "dae") {
		t.Fatalf("expected systemctl disable --now dae, got %+v", disableRunner.cmds)
	}
}

func TestSaveXrayRejectsEnabledWithoutUsers(t *testing.T) {
	store, paths := newTestStore(t)
	runner := &fakeRunner{}
	priv, pub, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := SaveXrayConfig(context.Background(), paths, store, runner, XrayConfigView{
		Enabled:       true,
		Transport:     "raw",
		ListenPort:    443,
		RealityTarget: "127.0.0.1:8443",
		RealityXver:   1,
		ServerNames:   []string{"example.com"},
		PrivateKey:    priv,
		PublicKey:     pub,
		Users:         []XrayUser{{UUID: "11111111-1111-4111-8111-111111111111", Email: "disabled", Enabled: false}},
	}); err == nil || !strings.Contains(err.Error(), "客户端用户") {
		t.Fatalf("expected rejection when enabled=true with no enabled users, got: %v", err)
	}
}

func TestHysteriaPersistsStatelessResetAndTrafficSecret(t *testing.T) {
	store, paths := newTestStore(t)
	runner := &fakeRunner{}

	certDir := filepath.Join(paths.CertsDir, "hy2.example.com")
	if err := os.MkdirAll(certDir, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(certDir, "fullchain.pem"), []byte("cert"), 0644)
	_ = os.WriteFile(filepath.Join(certDir, "privkey.pem"), []byte("key"), 0640)

	saved, err := SaveHysteriaConfig(context.Background(), paths, store, runner, HysteriaConfigView{
		Enabled:               true,
		ListenPort:            443,
		CertDomain:            "hy2.example.com",
		AuthMode:              "password",
		Password:              "hy2-pass-1",
		DisableStatelessReset: true,
		TrafficStatsEnabled:   true,
		TrafficStatsSecret:    "custom-stats-secret-99",
		DirectMode:            "auto",
	})
	if err != nil {
		t.Fatalf("SaveHysteriaConfig failed: %v", err)
	}
	if !saved.DisableStatelessReset || saved.TrafficStatsSecret != "custom-stats-secret-99" {
		t.Fatalf("expected persisted stateless reset and traffic secret, got %+v", saved)
	}

	// Re-saving with empty TrafficStatsSecret must preserve existing encrypted secret.
	resaved, err := SaveHysteriaConfig(context.Background(), paths, store, runner, HysteriaConfigView{
		Enabled:               true,
		ListenPort:            443,
		CertDomain:            "hy2.example.com",
		AuthMode:              "password",
		DisableStatelessReset: true,
		TrafficStatsEnabled:   true,
		TrafficStatsSecret:    "",
		DirectMode:            "auto",
	})
	if err != nil {
		t.Fatalf("re-save failed: %v", err)
	}
	if resaved.TrafficStatsSecret != "custom-stats-secret-99" || !resaved.DisableStatelessReset {
		t.Fatalf("expected preserved traffic stats secret on reload, got %+v", resaved)
	}
}

func TestGenerateXrayRecommendedPresetVisionAndXHTTP(t *testing.T) {
	store, paths := newTestStore(t)
	runner := &fakeRunner{}

	// (1) Without local certified site: selects external target + xver=0 for both vision & xhttp.
	resVision, err := GenerateXrayRecommendedPreset(context.Background(), store, runner, XrayPresetRequest{
		Profile: "vision",
	})
	if err != nil {
		t.Fatalf("GenerateXrayRecommendedPreset vision failed: %v", err)
	}
	if resVision.TargetSource != "external_sni" || resVision.Config.RealityXver != 0 || resVision.Config.RealityTarget != "www.microsoft.com:443" {
		t.Fatalf("expected external_sni www.microsoft.com:443 xver=0, got source=%s target=%s xver=%d",
			resVision.TargetSource, resVision.Config.RealityTarget, resVision.Config.RealityXver)
	}
	if resVision.Config.Transport != "raw" || resVision.Config.PrivateKey == "" || resVision.Config.PublicKey == "" || !resVision.Config.HasPrivateKey {
		t.Fatalf("expected vision transport and X25519 keys, got %+v", resVision.Config)
	}
	if len(resVision.Config.ShortIDs) != 1 || len(resVision.Config.ShortIDs[0]) != 16 {
		t.Fatalf("expected 16-char hex shortId, got %+v", resVision.Config.ShortIDs)
	}
	if _, err := hex.DecodeString(resVision.Config.ShortIDs[0]); err != nil {
		t.Fatalf("expected valid hex shortId, got %q: %v", resVision.Config.ShortIDs[0], err)
	}
	if len(resVision.Config.Users) != 1 || !resVision.Config.Users[0].Enabled || resVision.Config.Users[0].UUID == "" || resVision.Config.Users[0].Flow != "xtls-rprx-vision" {
		t.Fatalf("unexpected vision user: %+v", resVision.Config.Users)
	}
	if !resVision.Config.Routing.BlockPrivate || !resVision.Config.Routing.BlockAds {
		t.Fatalf("expected BlockPrivate and BlockAds enabled: %+v", resVision.Config.Routing)
	}

	resXHTTP, err := GenerateXrayRecommendedPreset(context.Background(), store, runner, XrayPresetRequest{
		Profile: "xhttp",
	})
	if err != nil {
		t.Fatalf("GenerateXrayRecommendedPreset xhttp failed: %v", err)
	}
	if resXHTTP.Config.Transport != "xhttp" || !strings.HasPrefix(resXHTTP.Config.XHTTPConfig.Path, "/") || resXHTTP.Config.XHTTPConfig.XPaddingBytes != "100-1000" {
		t.Fatalf("unexpected xhttp config: %+v", resXHTTP.Config.XHTTPConfig)
	}
	if len(resXHTTP.Config.Users) != 1 || resXHTTP.Config.Users[0].Flow != "" || !resXHTTP.Config.Users[0].Enabled {
		t.Fatalf("xhttp user must be enabled with empty flow: %+v", resXHTTP.Config.Users)
	}

	// (3) Read-only guarantee: xray_config and xray_users must remain untouched.
	var cfgCount, userCount int
	_ = store.DB().QueryRow(`SELECT COUNT(*) FROM xray_config`).Scan(&cfgCount)
	_ = store.DB().QueryRow(`SELECT COUNT(*) FROM xray_users`).Scan(&userCount)
	if cfgCount != 0 || userCount != 0 {
		t.Fatalf("preset generator must not write DB, got xray_config=%d xray_users=%d", cfgCount, userCount)
	}

	// (2) With local certified site: auto-selects 127.0.0.1:8443 + xver=1.
	certDir := filepath.Join(paths.CertsDir, "mask.example.com")
	if err := os.MkdirAll(certDir, 0755); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(certDir, "fullchain.pem")
	keyPath := filepath.Join(certDir, "privkey.pem")
	_ = os.WriteFile(certPath, []byte("cert"), 0644)
	_ = os.WriteFile(keyPath, []byte("key"), 0640)
	if _, err := store.DB().Exec(`INSERT INTO certificates (domain, cert_path, key_path) VALUES ('mask.example.com', ?, ?)`, certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec(`INSERT INTO sites (domain, site_type, root_path, cert_domain, is_panel, enabled) VALUES ('mask.example.com', 'static', '/var/www/mask', 'mask.example.com', 0, 1)`); err != nil {
		t.Fatal(err)
	}

	resLocal, err := GenerateXrayRecommendedPreset(context.Background(), store, runner, XrayPresetRequest{
		Profile:    "vision",
		TargetMode: "auto",
	})
	if err != nil {
		t.Fatalf("GenerateXrayRecommendedPreset local failed: %v", err)
	}
	if resLocal.TargetSource != "local_site" || resLocal.Config.RealityTarget != "127.0.0.1:8443" || resLocal.Config.RealityXver != 1 || resLocal.Config.RealityTargetSiteID == nil {
		t.Fatalf("expected local_site 127.0.0.1:8443 xver=1, got %+v", resLocal)
	}
	if len(resLocal.Config.ServerNames) != 1 || resLocal.Config.ServerNames[0] != "mask.example.com" {
		t.Fatalf("expected serverNames=[mask.example.com], got %+v", resLocal.Config.ServerNames)
	}
}

func TestGenerateHysteriaRecommendedPreset(t *testing.T) {
	store, paths := newTestStore(t)

	// (2) Without valid certificates: produces warning and HasValidCert=false.
	resNoCert, err := GenerateHysteriaRecommendedPreset(store, HysteriaPresetRequest{})
	if err != nil {
		t.Fatalf("GenerateHysteriaRecommendedPreset without cert failed: %v", err)
	}
	if resNoCert.HasValidCert || len(resNoCert.Warnings) == 0 {
		t.Fatalf("expected HasValidCert=false and warnings when no certs exist, got %+v", resNoCert)
	}

	// (1) With valid certificate: auto-binds cert, valid hop ports, 24-char alnum salamander, 2:5 QUIC, safe YAML.
	certDir := filepath.Join(paths.CertsDir, "hy2preset.example.com")
	if err := os.MkdirAll(certDir, 0755); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(certDir, "fullchain.pem")
	keyPath := filepath.Join(certDir, "privkey.pem")
	_ = os.WriteFile(certPath, []byte("cert"), 0644)
	_ = os.WriteFile(keyPath, []byte("key"), 0640)
	if _, err := store.DB().Exec(`INSERT INTO certificates (domain, cert_path, key_path) VALUES ('hy2preset.example.com', ?, ?)`, certPath, keyPath); err != nil {
		t.Fatal(err)
	}

	res, err := GenerateHysteriaRecommendedPreset(store, HysteriaPresetRequest{})
	if err != nil {
		t.Fatalf("GenerateHysteriaRecommendedPreset failed: %v", err)
	}
	if !res.HasValidCert || res.Config.CertDomain != "hy2preset.example.com" {
		t.Fatalf("expected auto-bound cert hy2preset.example.com, got valid=%v domain=%q", res.HasValidCert, res.Config.CertDomain)
	}
	s, e, hopErr := ParseHopPortRange(res.Config.HopPorts)
	if hopErr != nil || e-s != 9999 {
		t.Fatalf("expected valid 10000-port hop range, got %q (err=%v)", res.Config.HopPorts, hopErr)
	}
	obfsPwd := res.Config.ObfsParams.Password
	if res.Config.ObfsType != "salamander" || len(obfsPwd) != 24 {
		t.Fatalf("expected 24-char salamander password, got type=%s len=%d", res.Config.ObfsType, len(obfsPwd))
	}
	for i := 0; i < len(obfsPwd); i++ {
		c := obfsPwd[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			t.Fatalf("salamander password contains non-alphanumeric char %q in %q", c, obfsPwd)
		}
	}
	if err := ValidateQUICWindows(res.Config.QUIC); err != nil {
		t.Fatalf("expected 2:5 compliant QUIC windows: %v", err)
	}
	if res.Config.Masquerade.Type != "proxy" {
		t.Fatalf("expected proxy masquerade, got %+v", res.Config.Masquerade)
	}
	yamlBytes, err := RenderHysteriaYAML(paths, res.Config, res.Config.Password, obfsPwd, nil)
	if err != nil {
		t.Fatalf("RenderHysteriaYAML failed: %v", err)
	}
	if strings.Contains(string(yamlBytes), "listenHTTP") || strings.Contains(string(yamlBytes), "listenHTTPS") {
		t.Fatalf("rendered YAML must never contain listenHTTP/listenHTTPS:\n%s", string(yamlBytes))
	}

	// (3) Read-only guarantee: hysteria_config table must remain untouched.
	var hy2Count int
	_ = store.DB().QueryRow(`SELECT COUNT(*) FROM hysteria_config`).Scan(&hy2Count)
	if hy2Count != 0 {
		t.Fatalf("preset generator must not write hysteria_config, got count=%d", hy2Count)
	}
}

func TestBuildHysteriaShareLinksSkipsEmptyPassword(t *testing.T) {
	store, _ := newTestStore(t)

	if _, err := store.DB().Exec(`
		INSERT INTO hysteria_config (id, enabled, listen_port, auth_mode, password_enc)
		VALUES (1, 1, 443, 'password', '')
	`); err != nil {
		t.Fatal(err)
	}

	links, err := BuildHysteriaShareLinks(store, "1.2.3.4")
	if err != nil {
		t.Fatalf("BuildHysteriaShareLinks failed: %v", err)
	}
	if len(links) != 0 {
		t.Fatalf("expected empty links when password is empty, got %+v", links)
	}
}

func TestEnsureDaeConfigUpToDateHotPatchesLegacyConfig(t *testing.T) {
	origStatusFn := daeStatusFn
	defer func() { daeStatusFn = origStatusFn }()

	store, paths := newTestStore(t)
	if _, err := AddOrUpdateDaeNode(store, DaeNode{
		Kind:    "node",
		Name:    "test-node",
		URI:     "vless://00000000-0000-0000-0000-000000000000@example.com:443",
		Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(filepath.Dir(paths.DaeConfigPath), 0750); err != nil {
		t.Fatal(err)
	}
	legacyConfig := "routing {\n\tpname(NetworkManager, systemd-resolved, sshd) -> must_direct\n\tfallback: direct\n}\n"
	if err := os.WriteFile(paths.DaeConfigPath, []byte(legacyConfig), 0600); err != nil {
		t.Fatal(err)
	}

	// Case 1: dae.service is inactive -> should NOT hot-patch.
	daeStatusFn = func(_ context.Context, _ sys.Runner) sys.ServiceStatus {
		return sys.ServiceStatus{Name: "dae", Installed: true, ActiveState: "inactive"}
	}
	rInactive := &fakeRunner{}
	patched, err := EnsureDaeConfigUpToDate(context.Background(), paths, store, rInactive)
	if err != nil || patched {
		t.Fatalf("expected patched=false, err=nil when dae inactive; got patched=%v err=%v", patched, err)
	}
	if len(rInactive.cmds) != 0 {
		t.Fatalf("expected no commands when dae inactive, got %+v", rInactive.cmds)
	}

	// Case 2: dae.service is active & config.dae lacks vps-hub -> atomic render + validate + reload.
	daeStatusFn = func(_ context.Context, _ sys.Runner) sys.ServiceStatus {
		return sys.ServiceStatus{Name: "dae", Installed: true, ActiveState: "active"}
	}
	rActive := &fakeRunner{}
	patched, err = EnsureDaeConfigUpToDate(context.Background(), paths, store, rActive)
	if err != nil || !patched {
		t.Fatalf("expected patched=true, err=nil for legacy active config; got patched=%v err=%v", patched, err)
	}
	updatedBytes, err := os.ReadFile(paths.DaeConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updatedBytes), "pname(NetworkManager, systemd-resolved, sshd, vps-hub, vpshub) -> must_direct") {
		t.Fatalf("expected hot-patched config.dae to contain vps-hub direct rule:\n%s", string(updatedBytes))
	}
	sawValidate := false
	sawReload := false
	for _, c := range rActive.cmds {
		if c.bin == "/usr/local/bin/dae" && len(c.args) >= 2 && c.args[0] == "validate" {
			sawValidate = true
		}
		if c.bin == "systemctl" && len(c.args) == 2 && c.args[0] == "reload" && c.args[1] == "dae" {
			sawReload = true
		}
	}
	if !sawValidate || !sawReload {
		t.Fatalf("expected dae validate & systemctl reload dae, cmds=%+v", rActive.cmds)
	}

	// Case 3: config.dae already contains vps-hub direct rule -> idempotent no-op.
	rIdempotent := &fakeRunner{}
	patched, err = EnsureDaeConfigUpToDate(context.Background(), paths, store, rIdempotent)
	if err != nil || patched {
		t.Fatalf("expected patched=false on second run, got patched=%v err=%v", patched, err)
	}
	if len(rIdempotent.cmds) != 0 {
		t.Fatalf("expected no commands when vps-hub direct rule already present, got %+v", rIdempotent.cmds)
	}
}
