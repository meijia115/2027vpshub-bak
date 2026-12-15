package appstore

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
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

type recordedDirCmd struct {
	dir  string
	bin  string
	args []string
}

type fakeDirRunner struct {
	cmds    []recordedCmd
	dirCmds []recordedDirCmd
}

func (f *fakeDirRunner) Run(_ context.Context, bin string, args ...string) (sys.CommandResult, error) {
	f.cmds = append(f.cmds, recordedCmd{bin: bin, args: append([]string(nil), args...)})
	return sys.CommandResult{}, nil
}

func (f *fakeDirRunner) RunInDir(_ context.Context, dir, bin string, args ...string) (sys.CommandResult, error) {
	f.dirCmds = append(f.dirCmds, recordedDirCmd{dir: dir, bin: bin, args: append([]string(nil), args...)})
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
		CaddyfilePath:      filepath.Join(dir, "Caddyfile"),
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
			},
			{
				"slug": "php83",
				"repo": "meijia115/2027vpshub",
				"version": "8.3.14",
				"policy": "pinned",
				"synced_at": "2026-12-14T10:00:00Z",
				"assets": {
					"amd64": {"filename": "php-8.3.14-fpm-linux-x86_64.tar.gz", "sha256": "dddd"},
					"arm64": {"filename": "php-8.3.14-fpm-linux-aarch64.tar.gz", "sha256": "eeee"}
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

	dlPHPAMD, err := ResolveFromSnapshot(&manifest, "php83", "amd64", "")
	if err != nil {
		t.Fatalf("ResolveFromSnapshot php83 amd64: %v", err)
	}
	if dlPHPAMD.Filename != "php-8.3.14-fpm-linux-x86_64.tar.gz" || dlPHPAMD.ExpectedSHA256 != "dddd" {
		t.Fatalf("unexpected php83 amd64 resolved download: %+v", dlPHPAMD)
	}

	dlPHPARM, err := ResolveFromSnapshot(&manifest, "php83", "arm64", "https://ghfast.top/")
	if err != nil {
		t.Fatalf("ResolveFromSnapshot php83 arm64: %v", err)
	}
	if dlPHPARM.Filename != "php-8.3.14-fpm-linux-aarch64.tar.gz" || dlPHPARM.ExpectedSHA256 != "eeee" || !strings.HasPrefix(dlPHPARM.URL, "https://ghfast.top/https://github.com/") {
		t.Fatalf("unexpected php83 arm64 resolved download: %+v", dlPHPARM)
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
	for _, want := range []string{
		"[http]",
		`address = "127.0.0.1:8080"`,
		"[database]",
		`url = "postgres://user:pass@db.example.com:5432/teldrive?sslmode=require"`,
		"[security]",
		`signing-key = "sign-123"`,
		`data-key = "data-456"`,
		"[encryption]",
		"active-key-version = 1",
		"[encryption.keys]",
		`1 = "enc-key-v1"`,
		"[telegram]",
		`app-id = 123456`,
		`upload-threads = 8`,
	} {
		if !strings.Contains(tomlOut, want) {
			t.Fatalf("TOML missing %q:\n%s", want, tomlOut)
		}
	}
	for _, forbidden := range []string{
		"[server]",
		"dsn =",
		"max-open-connections",
		"max-idle-connections",
		"session-file",
		`active-key-version = "`,
		`"1" =`,
		`"v1"`,
	} {
		if strings.Contains(tomlOut, forbidden) {
			t.Fatalf("TOML must not contain %q:\n%s", forbidden, tomlOut)
		}
	}

	// Also verify uppercase V prefix and numeric key versions
	tomlUpper := BuildTeldriveTOML(TeldriveStage1Request{
		PGDSN:            "postgres://db/td",
		SigningKey:       "s",
		DataKey:          "d",
		ActiveKeyVersion: "V2",
		EncryptionKeys:   map[string]string{"V2": "enc-2"},
		TGAppID:          1,
		TGAppHash:        "h",
	})
	if !strings.Contains(tomlUpper, "active-key-version = 2") || !strings.Contains(tomlUpper, `2 = "enc-2"`) {
		t.Fatalf("expected V2 stripped to int32 2:\n%s", tomlUpper)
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
	rcStr := string(rcBytes)
	if !strings.Contains(rcStr, "api_host = http://127.0.0.1:8080") || !strings.Contains(rcStr, "api_key = td-api-token-xyz") {
		t.Fatalf("expected api_host and api_key in rclone.conf:\n%s", rcStr)
	}
	if strings.Contains(rcStr, "access_token") || strings.Contains(rcStr, "url =") {
		t.Fatalf("legacy rclone fields must not appear in rclone.conf:\n%s", rcStr)
	}

	// Verify Teldrive auto-proxy site rebuilds full Caddyfile rather than writing orphaned *.caddy
	if err := upsertTeldriveProxySite(context.Background(), paths, store, runner, "pan.example.com"); err != nil {
		t.Fatalf("upsertTeldriveProxySite failed: %v", err)
	}
	caddyBytes, err := os.ReadFile(paths.CaddyfilePath)
	if err != nil {
		t.Fatalf("expected Caddyfile created by upsertTeldriveProxySite: %v", err)
	}
	if !strings.Contains(string(caddyBytes), "https://pan.example.com:8443") || !strings.Contains(string(caddyBytes), "reverse_proxy http://127.0.0.1:8080") {
		t.Fatalf("unexpected Caddyfile content:\n%s", string(caddyBytes))
	}
	if _, err := os.Stat(filepath.Join(paths.CaddySitesDir, "pan.example.com.caddy")); !os.IsNotExist(err) {
		t.Fatalf("must not write orphaned sites-enabled .caddy drop-in")
	}

	view, err := GetTeldriveWizardView(store)
	if err != nil {
		t.Fatal(err)
	}
	if view.Stage != 2 || view.PGVersion != "16.4" || !view.HasAPIToken || view.RclonePort != 18080 || view.ActiveKeyVersion != "1" {
		t.Fatalf("unexpected wizard view: %+v", view)
	}
}

func TestAria2SessionFileCreationAndPreservation(t *testing.T) {
	store, paths := newTestStore(t)
	runner := &fakeRunner{}
	sessionPath := filepath.Join(filepath.Dir(paths.Aria2ConfigPath), "aria2.session")

	if _, err := EnsureAria2Initialized(paths, store); err != nil {
		t.Fatalf("EnsureAria2Initialized failed: %v", err)
	}
	if _, err := os.Stat(paths.Aria2ConfigPath); err != nil {
		t.Fatalf("expected aria2.conf created: %v", err)
	}
	if _, err := os.Stat(sessionPath); err != nil {
		t.Fatalf("expected aria2.session created by EnsureAria2Initialized: %v", err)
	}

	// If session file is removed later, EnsureAria2Initialized recreates it even when aria2.conf exists
	if err := os.Remove(sessionPath); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureAria2Initialized(paths, store); err != nil {
		t.Fatalf("EnsureAria2Initialized recreate session failed: %v", err)
	}
	if _, err := os.Stat(sessionPath); err != nil {
		t.Fatalf("expected aria2.session recreated: %v", err)
	}

	// SaveAria2Config preserves existing aria2.session content and creates it if missing
	if err := os.WriteFile(sessionPath, []byte("gid=1234\n"), 0644); err != nil {
		t.Fatal(err)
	}
	dlDir := filepath.Join(paths.BaseDir, "downloads")
	if err := SaveAria2Config(context.Background(), paths, store, runner, "secret123", dlDir); err != nil {
		t.Fatalf("SaveAria2Config failed: %v", err)
	}
	data, err := os.ReadFile(sessionPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "gid=1234\n" {
		t.Fatalf("expected existing aria2.session content preserved, got %q", string(data))
	}

	if err := os.Remove(sessionPath); err != nil {
		t.Fatal(err)
	}
	if err := SaveAria2Config(context.Background(), paths, store, runner, "", dlDir); err != nil {
		t.Fatalf("SaveAria2Config recreate session failed: %v", err)
	}
	if _, err := os.Stat(sessionPath); err != nil {
		t.Fatalf("expected aria2.session created by SaveAria2Config: %v", err)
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

	// Removing PHP site unblocks uninstall (and never invokes apt-get)
	_, _ = store.DB().Exec(`DELETE FROM sites WHERE domain = 'blog.example.com'`)
	if err := inst.Uninstall(context.Background(), "php83"); err != nil {
		t.Fatalf("expected php83 uninstall to succeed after removing site, got: %v", err)
	}
	for _, cmd := range runner.cmds {
		if cmd.bin == "apt-get" {
			t.Fatalf("php83 uninstall must never invoke apt-get, got: %+v", cmd)
		}
	}

	// Kernel >= 5.8 parser check
	if !kernelAtLeast("6.8.0-45-generic", 5, 8) || !kernelAtLeast("5.8.0", 5, 8) {
		t.Fatal("expected >= 5.8 kernels to pass")
	}
	if kernelAtLeast("5.4.0-100-generic", 5, 8) {
		t.Fatal("expected 5.4 kernel to fail >= 5.8 check")
	}
}

func buildTestTarGzBytes(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, content := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0755,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestACMEInstallUsesDirRunnerAndHomeArg(t *testing.T) {
	store, paths := newTestStore(t)
	tmpDir := t.TempDir()
	tgzPath := filepath.Join(tmpDir, "acme.sh-3.1.0.tar.gz")
	tgzBytes := buildTestTarGzBytes(t, map[string][]byte{
		"acme.sh-3.1.0/acme.sh": []byte("#!/bin/sh\necho acme\n"),
	})
	if err := os.WriteFile(tgzPath, tgzBytes, 0644); err != nil {
		t.Fatal(err)
	}

	dr := &fakeDirRunner{}
	inst := NewInstaller(paths, store, dr, nil)
	inst.fileExistsFn = func(p string) bool {
		return p == "/root/.acme.sh/acme.sh"
	}

	if err := inst.deployArchiveOrBinary(context.Background(), "acme", tgzPath, tmpDir); err != nil {
		t.Fatalf("deployArchiveOrBinary acme failed: %v", err)
	}
	if len(dr.dirCmds) != 1 {
		t.Fatalf("expected 1 RunInDir call, got %d", len(dr.dirCmds))
	}
	call := dr.dirCmds[0]
	wantDir := filepath.Join(tmpDir, "acme-src", "acme.sh-3.1.0")
	if call.dir != wantDir {
		t.Fatalf("expected RunInDir dir=%q, got %q", wantDir, call.dir)
	}
	if call.bin != "./acme.sh" {
		t.Fatalf("expected bin=./acme.sh, got %q", call.bin)
	}
	joined := strings.Join(call.args, " ")
	if !strings.Contains(joined, "--install") || !strings.Contains(joined, "--home /root/.acme.sh") || !strings.Contains(joined, "--nocron") {
		t.Fatalf("expected --install --home /root/.acme.sh --nocron, got %v", call.args)
	}

	// Missing /root/.acme.sh/acme.sh after install must fail explicitly
	inst.fileExistsFn = func(string) bool { return false }
	if err := inst.deployArchiveOrBinary(context.Background(), "acme", tgzPath, t.TempDir()); err == nil || !strings.Contains(err.Error(), "/root/.acme.sh/acme.sh") {
		t.Fatalf("expected missing /root/.acme.sh/acme.sh error, got: %v", err)
	}
}

func TestPHP83StaticInstallConfAndUninstallNoAPT(t *testing.T) {
	store, paths := newTestStore(t)
	if err := SeedCatalog(store); err != nil {
		t.Fatal(err)
	}

	tgzBytes := buildTestTarGzBytes(t, map[string][]byte{
		"bin/php-fpm": []byte("fake-static-php-fpm-binary"),
	})
	sum := sha256.Sum256(tgzBytes)
	hexSum := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(tgzBytes)
	}))
	defer srv.Close()

	if err := UpdateRegistryOverride(store, "php83", CustomRegistryOverride{
		StaticTarURL: srv.URL + "/php83.tar.gz",
		StaticSHA256: hexSum,
	}); err != nil {
		t.Fatal(err)
	}

	runner := &fakeRunner{}
	inst := NewInstaller(paths, store, runner, nil)
	inst.phpBinPath = filepath.Join(paths.BaseDir, "bin", "php-fpm8.3")
	inst.phpRunDir = filepath.Join(paths.BaseDir, "run-php")

	if err := inst.Install(context.Background(), "php83", "auto"); err != nil {
		t.Fatalf("Install php83 static failed: %v", err)
	}

	fpmConfBytes, err := os.ReadFile(filepath.Join(paths.BaseDir, "php", "php-fpm.conf"))
	if err != nil {
		t.Fatalf("read php-fpm.conf: %v", err)
	}
	fpmConf := string(fpmConfBytes)
	for _, want := range []string{
		"pid = /run/vps-hub/php8.3-fpm.pid",
		"daemonize = no",
		"listen = /run/php/php8.3-fpm.sock",
		"pm = ondemand",
		"pm.max_children = 8",
	} {
		if !strings.Contains(fpmConf, want) {
			t.Fatalf("php-fpm.conf missing %q:\n%s", want, fpmConf)
		}
	}

	phpIniBytes, err := os.ReadFile(filepath.Join(paths.BaseDir, "php", "php.ini"))
	if err != nil {
		t.Fatalf("read php.ini: %v", err)
	}
	if !strings.Contains(string(phpIniBytes), "memory_limit = 128M") || !strings.Contains(string(phpIniBytes), "opcache.enable = 1") {
		t.Fatalf("unexpected php.ini:\n%s", string(phpIniBytes))
	}

	unitBytes, err := os.ReadFile(filepath.Join(paths.SystemdDir, "php8.3-fpm.service"))
	if err != nil {
		t.Fatalf("read php8.3-fpm.service: %v", err)
	}
	if !strings.Contains(string(unitBytes), "RuntimeDirectory=php vps-hub") || !strings.Contains(string(unitBytes), "/usr/local/bin/php-fpm8.3 -F -y /etc/vps-hub/php/php-fpm.conf -c /etc/vps-hub/php/php.ini") {
		t.Fatalf("unexpected php8.3-fpm.service:\n%s", string(unitBytes))
	}

	if err := inst.Uninstall(context.Background(), "php83"); err != nil {
		t.Fatalf("Uninstall php83 failed: %v", err)
	}
	for _, cmd := range runner.cmds {
		if cmd.bin == "apt-get" {
			t.Fatalf("php83 install/uninstall must never invoke apt-get, got: %+v", cmd)
		}
	}

	// Verify user/group fallback logic
	tmpSys := t.TempDir()
	p1 := filepath.Join(tmpSys, "passwd1")
	g1 := filepath.Join(tmpSys, "group1")
	_ = os.WriteFile(p1, []byte("root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"), 0644)
	_ = os.WriteFile(g1, []byte("root:x:0:\nwww-data:x:33:\n"), 0644)
	if u, g := detectPHPFPMUserGroup(p1, g1); u != "www-data" || g != "www-data" {
		t.Fatalf("expected www-data/www-data, got %s/%s", u, g)
	}

	g2 := filepath.Join(tmpSys, "group2")
	_ = os.WriteFile(g2, []byte("root:x:0:\nnogroup:x:65534:\n"), 0644)
	if u, g := detectPHPFPMUserGroup(filepath.Join(tmpSys, "missing"), g2); u != "nobody" || g != "nogroup" {
		t.Fatalf("expected nobody/nogroup, got %s/%s", u, g)
	}

	if u, g := detectPHPFPMUserGroup(filepath.Join(tmpSys, "missing"), filepath.Join(tmpSys, "missing")); u != "nobody" || g != "nobody" {
		t.Fatalf("expected nobody/nobody fallback, got %s/%s", u, g)
	}
}

func TestServiceActionBlocksStopWhenMigrated443(t *testing.T) {
	store, paths := newTestStore(t)
	runner := &fakeRunner{}
	inst := NewInstaller(paths, store, runner, nil)
	ctx := context.Background()

	// Not migrated yet: stop xray/caddy is permitted.
	if err := inst.ServiceAction(ctx, "xray", "stop"); err != nil {
		t.Fatalf("expected stop xray allowed before 443 migration, got: %v", err)
	}
	if err := inst.ServiceAction(ctx, "caddy", "stop"); err != nil {
		t.Fatalf("expected stop caddy allowed before 443 migration, got: %v", err)
	}

	for _, val := range []string{"true", "1"} {
		if err := store.SetSetting(config.SettingPanelMigrated443, val, false); err != nil {
			t.Fatal(err)
		}
		beforeCmds := len(runner.cmds)
		if err := inst.ServiceAction(ctx, "xray", "stop"); err == nil || !strings.Contains(err.Error(), "443") {
			t.Fatalf("expected stop xray blocked when migrated443=%s, got: %v", val, err)
		}
		if err := inst.ServiceAction(ctx, "caddy", "stop"); err == nil || !strings.Contains(err.Error(), "443") {
			t.Fatalf("expected stop caddy blocked when migrated443=%s, got: %v", val, err)
		}
		if len(runner.cmds) != beforeCmds {
			t.Fatalf("blocked stop must not invoke systemctl, got new cmds: %+v", runner.cmds[beforeCmds:])
		}
	}

	// restart/reload/start remain permitted even when migrated to 443.
	if err := inst.ServiceAction(ctx, "xray", "restart"); err != nil {
		t.Fatalf("expected restart xray allowed, got: %v", err)
	}
	if err := inst.ServiceAction(ctx, "caddy", "reload"); err != nil {
		t.Fatalf("expected reload caddy allowed, got: %v", err)
	}
	if err := inst.ServiceAction(ctx, "caddy", "start"); err != nil {
		t.Fatalf("expected start caddy allowed, got: %v", err)
	}
}

func TestUninstallResetsNodeEnabledState(t *testing.T) {
	store, paths := newTestStore(t)
	if err := SeedCatalog(store); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec(`INSERT INTO hysteria_config (id, enabled, hop_ports) VALUES (1, 1, '20000-30000')`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec(`INSERT INTO dae_config (id, enabled) VALUES (1, 1)`); err != nil {
		t.Fatal(err)
	}

	runner := &fakeRunner{}
	inst := NewInstaller(paths, store, runner, nil)
	ctx := context.Background()

	if err := inst.Uninstall(ctx, "hysteria"); err != nil {
		t.Fatalf("Uninstall hysteria failed: %v", err)
	}
	var hy2Enabled int
	if err := store.DB().QueryRow(`SELECT enabled FROM hysteria_config WHERE id = 1`).Scan(&hy2Enabled); err != nil {
		t.Fatal(err)
	}
	if hy2Enabled != 0 {
		t.Fatalf("expected hysteria_config.enabled=0 after uninstall, got %d", hy2Enabled)
	}

	if err := inst.Uninstall(ctx, "dae"); err != nil {
		t.Fatalf("Uninstall dae failed: %v", err)
	}
	var daeEnabled int
	if err := store.DB().QueryRow(`SELECT enabled FROM dae_config WHERE id = 1`).Scan(&daeEnabled); err != nil {
		t.Fatal(err)
	}
	if daeEnabled != 0 {
		t.Fatalf("expected dae_config.enabled=0 after uninstall, got %d", daeEnabled)
	}
}
