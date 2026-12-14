package appstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
		CaddySitesDir:      filepath.Join(dir, "caddy-sites"),
		SystemdDir:         filepath.Join(dir, "systemd"),
		TeldriveConfigPath: filepath.Join(dir, "teldrive", "config.toml"),
		RcloneConfigPath:   filepath.Join(dir, "rclone.conf"),
		Aria2ConfigPath:    filepath.Join(dir, "aria2", "aria2.conf"),
		OpenListDataDir:    filepath.Join(dir, "openlist"),
		SwapFilePath:       filepath.Join(dir, "swapfile"),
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

func TestDepsManifestParsingAndSnapshotResolution(t *testing.T) {
	raw := `{
		"snapshot_tag": "deps-snapshot-v1",
		"synced_at": "2026-12-14T10:00:00Z",
		"packages": [
			{
				"slug": "xray",
				"repo": "XTLS/Xray-core",
				"version": "v25.1.1",
				"policy": "latest",
				"synced_at": "2026-12-14T10:00:00Z",
				"assets": {
					"amd64": {"filename": "Xray-linux-64.zip", "sha256": "aaaa"},
					"arm64": {"filename": "Xray-linux-arm64-v8a.zip", "sha256": "bbbb"}
				}
			},
			{
				"slug": "acme",
				"repo": "acmesh-official/acme.sh",
				"version": "3.1.0",
				"policy": "latest",
				"synced_at": "2026-12-14T10:00:00Z",
				"assets": {
					"noarch": {"filename": "acme.sh-3.1.0.tar.gz", "sha256": "cccc"}
				}
			}
		]
	}`

	var manifest DepsManifest
	if err := json.Unmarshal([]byte(raw), &manifest); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}

	dlArm, err := ResolveFromSnapshot(&manifest, "xray", "arm64", "https://ghfast.top/")
	if err != nil {
		t.Fatalf("ResolveFromSnapshot xray arm64: %v", err)
	}
	if dlArm.ExpectedSHA256 != "bbbb" || !strings.HasPrefix(dlArm.URL, "https://ghfast.top/https://github.com/") {
		t.Fatalf("unexpected resolved download: %+v", dlArm)
	}

	dlAcme, err := ResolveFromSnapshot(&manifest, "acme", "amd64", "")
	if err != nil {
		t.Fatalf("ResolveFromSnapshot acme: %v", err)
	}
	if dlAcme.Filename != "acme.sh-3.1.0.tar.gz" || dlAcme.ExpectedSHA256 != "cccc" {
		t.Fatalf("unexpected acme resolved download: %+v", dlAcme)
	}
}

func TestMatchArchAssetAndDownloadVerify(t *testing.T) {
	assets := []GitHubAsset{
		{Name: "hysteria-linux-amd64-avx"},
		{Name: "hysteria-linux-amd64"},
		{Name: "hysteria-linux-arm64"},
		{Name: "openlist-linux-amd64-lite.tar.gz"},
		{Name: "openlist-linux-amd64-musl.tar.gz"},
		{Name: "openlist-linux-amd64.tar.gz"},
		{Name: "dae-linux-x86_64-v3_avx2.zip"},
		{Name: "dae-linux-x86_64.zip"},
	}

	hyAMD, err := MatchArchAsset(assets[:3], "amd64")
	if err != nil || hyAMD.Name != "hysteria-linux-amd64" {
		t.Fatalf("expected hysteria-linux-amd64, got %+v err=%v", hyAMD, err)
	}
	olAMD, err := MatchArchAsset(assets[3:6], "amd64")
	if err != nil || olAMD.Name != "openlist-linux-amd64.tar.gz" {
		t.Fatalf("expected openlist-linux-amd64.tar.gz, got %+v err=%v", olAMD, err)
	}
	daeAMD, err := MatchArchAsset(assets[6:], "amd64")
	if err != nil || daeAMD.Name != "dae-linux-x86_64.zip" {
		t.Fatalf("expected dae-linux-x86_64.zip, got %+v err=%v", daeAMD, err)
	}

	// Regression test: Caddy releases include .pem / .sig / .sbom / .deb files shorter than .tar.gz
	caddyAssets := []GitHubAsset{
		{Name: "caddy_2.11.9_linux_amd64.pem"},
		{Name: "caddy_2.11.9_linux_amd64.sig"},
		{Name: "caddy_2.11.9_linux_amd64.deb"},
		{Name: "caddy_2.11.9_linux_amd64.tar.gz.sbom.json"},
		{Name: "caddy_2.11.9_linux_amd64.tar.gz"},
		{Name: "caddy_2.11.9_linux_arm64.pem"},
		{Name: "caddy_2.11.9_linux_arm64.tar.gz"},
	}
	caddyAMD, err := MatchArchAssetForSlug("caddy", caddyAssets, "amd64")
	if err != nil || caddyAMD.Name != "caddy_2.11.9_linux_amd64.tar.gz" {
		t.Fatalf("expected caddy_2.11.9_linux_amd64.tar.gz, got %+v err=%v", caddyAMD, err)
	}
	caddyARM, err := MatchArchAssetForSlug("caddy", caddyAssets, "arm64")
	if err != nil || caddyARM.Name != "caddy_2.11.9_linux_arm64.tar.gz" {
		t.Fatalf("expected caddy_2.11.9_linux_arm64.tar.gz, got %+v err=%v", caddyARM, err)
	}

	payload := []byte("verified-binary-payload")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "bin")
	gotSum, err := DownloadAndVerifyFile(context.Background(), srv.Client(), srv.URL, dest, hexSum, "")
	if err != nil || gotSum != hexSum {
		t.Fatalf("expected verified download, gotSum=%s err=%v", gotSum, err)
	}

	if _, err := DownloadAndVerifyFile(context.Background(), srv.Client(), srv.URL, dest+".bad", strings.Repeat("0", 64), ""); err == nil {
		t.Fatal("expected SHA-256 mismatch error")
	}
}

func TestTeldriveTOMLAndTwoStageWizard(t *testing.T) {
	store, paths := newTestStore(t)
	runner := &fakeRunner{}

	req1 := TeldriveStage1Request{
		PGDSN:            "postgres://user:pass@db.example.com:5432/teldrive?sslmode=require",
		PGVersion:        "16.4",
		SigningKey:       "sign-123",
		DataKey:          "data-456",
		AllowedUsers:     []string{"alice", "bob"},
		ActiveKeyVersion: "v1",
		EncryptionKeys:   map[string]string{"v1": "enc-key-v1"},
		TGAppID:          123456,
		TGAppHash:        "abcdef123456",
		UploadThreads:    8,
	}

	tomlOut := BuildTeldriveTOML(req1)
	for _, want := range []string{"[database]", "[security]", "[encryption]", "[encryption.keys]", "[telegram]", `signing-key = "sign-123"`, `app-id = 123456`} {
		if !strings.Contains(tomlOut, want) {
			t.Fatalf("TOML missing %q:\n%s", want, tomlOut)
		}
	}

	pgVer, err := SaveTeldriveStage1(context.Background(), paths, store, runner, req1)
	if err != nil || pgVer != "16.4" {
		t.Fatalf("SaveTeldriveStage1 failed: ver=%q err=%v", pgVer, err)
	}
	if _, err := os.Stat(paths.TeldriveConfigPath); err != nil {
		t.Fatalf("expected teldrive config.toml created: %v", err)
	}

	if err := SaveTeldriveStage2(context.Background(), paths, store, runner, TeldriveStage2Request{
		APIToken:   "td-api-token-xyz",
		RclonePort: 18080,
	}); err != nil {
		t.Fatalf("SaveTeldriveStage2 failed: %v", err)
	}

	rcBytes, err := os.ReadFile(paths.RcloneConfigPath)
	if err != nil {
		t.Fatalf("read rclone.conf: %v", err)
	}
	if !strings.Contains(string(rcBytes), "access_token = td-api-token-xyz") {
		t.Fatalf("unexpected rclone.conf: %s", string(rcBytes))
	}

	view, err := GetTeldriveWizardView(store)
	if err != nil {
		t.Fatal(err)
	}
	if view.Stage != 2 || view.PGVersion != "16.4" || !view.HasAPIToken || view.RclonePort != 18080 {
		t.Fatalf("unexpected wizard view: %+v", view)
	}
}

func TestUninstallGuardrailsAndPolicy(t *testing.T) {
	store, paths := newTestStore(t)
	if err := SeedCatalog(store); err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{}
	inst := NewInstaller(paths, store, runner, nil)

	// Locked base packages cannot be uninstalled
	if err := inst.Uninstall(context.Background(), "xray"); err == nil {
		t.Fatal("expected error uninstalling locked xray")
	}
	if err := inst.Uninstall(context.Background(), "caddy"); err == nil {
		t.Fatal("expected error uninstalling locked caddy")
	}

	// Pinned package refuses upstream latest chase
	if err := inst.Install(context.Background(), "teldrive", "upstream"); err == nil {
		t.Fatal("expected pinned teldrive to reject upstream mode")
	}

	// PHP 8.3 uninstall blocked when a PHP site exists
	if _, err := store.DB().Exec(`INSERT INTO sites (domain, site_type) VALUES ('blog.example.com', 'php')`); err != nil {
		t.Fatal(err)
	}
	if err := inst.Uninstall(context.Background(), "php83"); err == nil || !strings.Contains(err.Error(), "PHP") {
		t.Fatalf("expected PHP site guardrail error, got: %v", err)
	}

	// Removing PHP site unblocks uninstall
	_, _ = store.DB().Exec(`DELETE FROM sites WHERE domain = 'blog.example.com'`)
	if err := inst.Uninstall(context.Background(), "php83"); err != nil {
		t.Fatalf("expected php83 uninstall to succeed after removing site, got: %v", err)
	}

	// Kernel >= 5.8 parser check
	if !kernelAtLeast("6.8.0-45-generic", 5, 8) || !kernelAtLeast("5.8.0", 5, 8) {
		t.Fatal("expected >= 5.8 kernels to pass")
	}
	if kernelAtLeast("5.4.0-100-generic", 5, 8) {
		t.Fatal("expected 5.4 kernel to fail >= 5.8 check")
	}
}
