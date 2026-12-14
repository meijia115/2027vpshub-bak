package webmgr

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"mime/multipart"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/sys"
)

type recordedExec struct {
	env  []string
	bin  string
	args []string
}

type mockEnvRunner struct {
	calls []recordedExec
}

func (m *mockEnvRunner) Run(_ context.Context, bin string, args ...string) (sys.CommandResult, error) {
	m.calls = append(m.calls, recordedExec{bin: bin, args: append([]string(nil), args...)})
	return sys.CommandResult{}, nil
}

func (m *mockEnvRunner) RunWithEnv(_ context.Context, extraEnv []string, bin string, args ...string) (sys.CommandResult, error) {
	m.calls = append(m.calls, recordedExec{
		env:  append([]string(nil), extraEnv...),
		bin:  bin,
		args: append([]string(nil), args...),
	})
	return sys.CommandResult{}, nil
}

func newTestStore(t *testing.T) (*db.Store, config.Paths) {
	t.Helper()
	dir := t.TempDir()
	paths := config.Paths{
		BaseDir:       dir,
		MasterKeyPath: filepath.Join(dir, "master.key"),
		DBPath:        filepath.Join(dir, "test.db"),
		PanelCertPath: filepath.Join(dir, "panel.crt"),
		PanelKeyPath:  filepath.Join(dir, "panel.key"),
		CertsDir:      filepath.Join(dir, "certs"),
		ACMEWebroot:   filepath.Join(dir, "acme"),
		CaddyfilePath: filepath.Join(dir, "Caddyfile"),
		CaddySitesDir: filepath.Join(dir, "sites-enabled"),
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

func TestCaddyXrayStateMachineRender(t *testing.T) {
	store, paths := newTestStore(t)
	sites := []Site{
		{ID: 1, Domain: "blog.example.com", SiteType: "static", RootPath: "/var/www/blog", Enabled: true},
	}

	// State A: no xray_config row
	stA, err := DetectFSMState(store)
	if err != nil {
		t.Fatal(err)
	}
	if stA.Mode != "state_a" || stA.ProxyProtocol1278443 {
		t.Fatalf("expected state_a, got %+v", stA)
	}
	cfA := RenderCaddyfile(paths, stA, sites, nil)
	if strings.Contains(cfA, "proxy_protocol") {
		t.Fatalf("State A Caddyfile must not contain proxy_protocol:\n%s", cfA)
	}

	// State B: xray enabled + 127.0.0.1:8443 + xver 1
	_, err = store.DB().Exec(`
		INSERT INTO xray_config (id, enabled, reality_target, reality_xver)
		VALUES (1, 1, '127.0.0.1:8443', 1)
	`)
	if err != nil {
		t.Fatal(err)
	}
	stB, err := DetectFSMState(store)
	if err != nil {
		t.Fatal(err)
	}
	if stB.Mode != "state_b" || !stB.ProxyProtocol1278443 {
		t.Fatalf("expected state_b, got %+v", stB)
	}
	cfB := RenderCaddyfile(paths, stB, sites, nil)

	if !strings.Contains(cfB, "servers 127.0.0.1:8443 {") || !strings.Contains(cfB, "proxy_protocol {") {
		t.Fatalf("State B Caddyfile missing scoped 127.0.0.1:8443 proxy_protocol:\n%s", cfB)
	}
	if !strings.Contains(cfB, "respond @sensitive 403") || !strings.Contains(cfB, "/.env*") || !strings.Contains(cfB, "*.sqlite*") {
		t.Fatalf("Caddyfile missing sensitive file protection:\n%s", cfB)
	}

	// Verify :80 block NEVER contains proxy_protocol or tls
	idx80 := strings.Index(cfB, ":80 {")
	idx8443 := strings.Index(cfB, "https://127.0.0.1:8443 {")
	if idx80 < 0 || idx8443 <= idx80 {
		t.Fatalf("could not isolate :80 block in Caddyfile:\n%s", cfB)
	}
	block80 := cfB[idx80:idx8443]
	if strings.Contains(block80, "proxy_protocol") || strings.Contains(block80, "tls") {
		t.Fatalf(":80 block must never contain proxy_protocol or tls:\n%s", block80)
	}
	if !strings.Contains(block80, "/.well-known/acme-challenge/*") || !strings.Contains(block80, "301") {
		t.Fatalf(":80 block missing ACME webroot or 301 redirect:\n%s", block80)
	}
}

func TestSiteCRUDAndXrayReferenceGuardrail(t *testing.T) {
	store, paths := newTestStore(t)
	runner := &mockEnvRunner{}

	site, err := CreateSite(context.Background(), paths, store, runner, SiteInput{
		Domain:      "app.example.com",
		SiteType:    "proxy",
		UpstreamURL: "http://127.0.0.1:8080",
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("CreateSite failed: %v", err)
	}
	if len(runner.calls) < 2 || (runner.calls[0].bin != "caddy" && runner.calls[0].bin != "/usr/local/bin/caddy") || runner.calls[1].bin != "systemctl" {
		t.Fatalf("expected atomic caddy validate + systemctl reload, got %+v", runner.calls)
	}

	// Reference site from xray_config
	_, err = store.DB().Exec(`
		INSERT INTO xray_config (id, enabled, reality_target, reality_target_site_id, reality_xver)
		VALUES (1, 1, '127.0.0.1:8443', ?, 1)
	`, site.ID)
	if err != nil {
		t.Fatal(err)
	}

	list, err := ListSites(store)
	if err != nil || len(list) != 1 || !list[0].XrayReferenced {
		t.Fatalf("expected site marked XrayReferenced=true, got %+v err=%v", list, err)
	}

	// Attempt delete must be blocked cleanly
	if err := DeleteSite(context.Background(), paths, store, runner, site.ID); err == nil || !strings.Contains(err.Error(), "Xray Reality") {
		t.Fatalf("expected Xray reference guardrail error, got: %v", err)
	}

	// Unlink Xray reference, then delete succeeds
	_, _ = store.DB().Exec(`UPDATE xray_config SET reality_target_site_id = NULL WHERE id = 1`)
	if err := DeleteSite(context.Background(), paths, store, runner, site.ID); err != nil {
		t.Fatalf("expected DeleteSite to succeed after unlinking Xray: %v", err)
	}
}

func TestX509ExpiryAndAlertLogic(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "fullchain.pem")

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	notAfter := now.Add(10 * 24 * time.Hour)
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "cert.example.com"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
		t.Fatal(err)
	}

	parsedExp, err := ParseCertExpiry(certPath)
	if err != nil {
		t.Fatalf("ParseCertExpiry failed: %v", err)
	}
	if !parsedExp.Equal(notAfter) {
		t.Fatalf("expiry mismatch: got %v, want %v", parsedExp, notAfter)
	}

	exp20d := now.Add(20 * 24 * time.Hour)
	if ShouldAlertCertExpiry(&exp20d, "timeout", nil, now) {
		t.Fatal("expected no alert when >= 15 days remain")
	}
	if ShouldAlertCertExpiry(&parsedExp, "", nil, now) {
		t.Fatal("expected no alert when lastRenewErr is empty")
	}
	if !ShouldAlertCertExpiry(&parsedExp, "dns api error", nil, now) {
		t.Fatal("expected alert when < 15 days remain and renewal failed")
	}

	recentAlert := now.Add(-2 * time.Hour)
	if ShouldAlertCertExpiry(&parsedExp, "dns api error", &recentAlert, now) {
		t.Fatal("expected alert deduplication within 24 hours")
	}
	oldAlert := now.Add(-25 * time.Hour)
	if !ShouldAlertCertExpiry(&parsedExp, "dns api error", &oldAlert, now) {
		t.Fatal("expected alert after 24 hour cooldown")
	}
}

func TestRunACMESecretEnvNotInArgs(t *testing.T) {
	runner := &mockEnvRunner{}
	_, err := runACME(context.Background(), runner, []string{"CF_Token=secret-token-xyz"}, "/root/.acme.sh/acme.sh",
		"--issue", "--dns", "dns_cf", "-d", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("expected 1 call, got %d", len(runner.calls))
	}
	if len(runner.calls[0].env) != 1 || runner.calls[0].env[0] != "CF_Token=secret-token-xyz" {
		t.Fatalf("expected CF_Token in env, got %+v", runner.calls[0].env)
	}
	for _, arg := range runner.calls[0].args {
		if strings.Contains(arg, "secret-token-xyz") {
			t.Fatalf("secret leaked into CLI args: %s", arg)
		}
	}
	joinedArgs := strings.Join(runner.calls[0].args, " ")
	if !strings.Contains(joinedArgs, "--home /root/.acme.sh") {
		t.Fatalf("expected --home /root/.acme.sh in acme args, got: %v", runner.calls[0].args)
	}
}

func TestFormatACMEErrorDetailMergesStdoutAndStderr(t *testing.T) {
	detail := formatACMEErrorDetail(sys.CommandResult{
		Stdout: "Domain verify error: DNS NXDOMAIN",
		Stderr: "acme.sh exited 1",
	}, errors.New("exit 1"))
	if !strings.Contains(detail, "Domain verify error: DNS NXDOMAIN") || !strings.Contains(detail, "acme.sh exited 1") {
		t.Fatalf("expected merged stdout & stderr, got: %q", detail)
	}
}

func TestDeleteCertificateBlockedByNormalSite(t *testing.T) {
	store, paths := newTestStore(t)
	runner := &mockEnvRunner{}

	resCert, err := store.DB().Exec(`
		INSERT INTO certificates (domain, cert_path, key_path)
		VALUES ('sitecert.example.com', '/tmp/fullchain.pem', '/tmp/privkey.pem')
	`)
	if err != nil {
		t.Fatal(err)
	}
	certID, _ := resCert.LastInsertId()

	if _, err := store.DB().Exec(`
		INSERT INTO sites (domain, site_type, root_path, cert_domain, is_panel, enabled)
		VALUES ('app.example.com', 'static', '/var/www/app', 'sitecert.example.com', 0, 1)
	`); err != nil {
		t.Fatal(err)
	}

	if err := DeleteCertificate(context.Background(), paths, store, runner, certID); err == nil || !strings.Contains(err.Error(), "网站引用") {
		t.Fatalf("expected DeleteCertificate blocked by normal site reference, got: %v", err)
	}
	var count int
	_ = store.DB().QueryRow(`SELECT COUNT(*) FROM certificates WHERE id = ?`, certID).Scan(&count)
	if count != 1 {
		t.Fatalf("expected certificate row preserved, got count=%d", count)
	}
}

func TestSiteUploadCleanPreservesOldFilesOnCorruptArchive(t *testing.T) {
	store, _ := newTestStore(t)
	root := filepath.Join(t.TempDir(), "site-root")
	if err := os.MkdirAll(root, 0755); err != nil {
		t.Fatal(err)
	}
	keepPath := filepath.Join(root, "keep.txt")
	if err := os.WriteFile(keepPath, []byte("important-old-data"), 0644); err != nil {
		t.Fatal(err)
	}

	res, err := store.DB().Exec(`
		INSERT INTO sites (domain, site_type, root_path, enabled)
		VALUES ('static.example.com', 'static', ?, 1)
	`, root)
	if err != nil {
		t.Fatal(err)
	}
	siteID, _ := res.LastInsertId()

	corruptFH := buildMultipartFileHeader(t, "file", "corrupt.zip", []byte("not-a-valid-zip"))
	if _, err := HandleSiteUpload(store, siteID, []*multipart.FileHeader{corruptFH}, SiteUploadOptions{
		StripTopDir:        true,
		CleanBeforeExtract: true,
	}); err == nil {
		t.Fatal("expected corrupt zip upload to fail")
	}

	got, rErr := os.ReadFile(keepPath)
	if rErr != nil || string(got) != "important-old-data" {
		t.Fatalf("expected old site file preserved after corrupt archive, got=%q err=%v", string(got), rErr)
	}
}
