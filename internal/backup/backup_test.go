package backup

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/sys"
)

type mockRunner struct{}

func (mockRunner) Run(_ context.Context, _ string, _ ...string) (sys.CommandResult, error) {
	return sys.CommandResult{}, nil
}

func (mockRunner) RunWithStdin(_ context.Context, _ string, _ string, _ ...string) (sys.CommandResult, error) {
	return sys.CommandResult{}, nil
}

func setupTestEnv(t *testing.T) (*db.Store, config.Paths) {
	t.Helper()
	root := t.TempDir()
	paths := config.Paths{
		BaseDir:            filepath.Join(root, "etc/vps-hub"),
		MasterKeyPath:      filepath.Join(root, "etc/vps-hub/master.key"),
		DBPath:             filepath.Join(root, "etc/vps-hub/vps-hub.db"),
		PanelCertPath:      filepath.Join(root, "etc/vps-hub/panel.crt"),
		PanelKeyPath:       filepath.Join(root, "etc/vps-hub/panel.key"),
		CertsDir:           filepath.Join(root, "etc/vps-hub/certs"),
		CaddyfilePath:      filepath.Join(root, "etc/caddy/Caddyfile"),
		XrayConfigPath:     filepath.Join(root, "usr/local/etc/xray/config.json"),
		HysteriaConfigPath: filepath.Join(root, "etc/hysteria/config.yaml"),
		DaeConfigPath:      filepath.Join(root, "usr/local/etc/dae/config.dae"),
		DaeGeoIPPath:       filepath.Join(root, "usr/local/share/dae/geoip.dat"),
		TeldriveConfigPath: filepath.Join(root, "opt/teldrive/config.toml"),
		RcloneConfigPath:   filepath.Join(root, "etc/vps-hub/rclone.conf"),
		Aria2ConfigPath:    filepath.Join(root, "etc/vps-hub/aria2.conf"),
		OpenListDataDir:    filepath.Join(root, "opt/openlist/data"),
		KeepaliveShotsDir:  filepath.Join(root, "var/lib/vps-hub/keepalive-shots"),
	}
	_ = os.MkdirAll(paths.BaseDir, 0700)
	_ = os.MkdirAll(filepath.Dir(paths.CaddyfilePath), 0755)
	_ = os.MkdirAll(filepath.Join(paths.CertsDir, "example.com"), 0750)
	_ = os.WriteFile(paths.CaddyfilePath, []byte("{\n  auto_https disable_certs\n}\n"), 0644)
	_ = os.WriteFile(filepath.Join(paths.CertsDir, "example.com/fullchain.pem"), []byte("CERT-DATA"), 0644)
	_ = os.WriteFile(filepath.Join(paths.CertsDir, "example.com/privkey.pem"), []byte("KEY-DATA"), 0640)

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

func startMockSMTP(t *testing.T) (host string, port int, collected func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	var mails []string

	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				w := bufio.NewWriter(c)
				writeLine := func(s string) {
					_, _ = w.WriteString(s + "\r\n")
					_ = w.Flush()
				}
				writeLine("220 localhost ESMTP Mock")
				inData := false
				var body strings.Builder
				for {
					line, rErr := r.ReadString('\n')
					if rErr != nil {
						return
					}
					trimmed := strings.TrimRight(line, "\r\n")
					if inData {
						if trimmed == "." {
							inData = false
							mu.Lock()
							mails = append(mails, body.String())
							mu.Unlock()
							body.Reset()
							writeLine("250 2.0.0 Ok")
						} else {
							body.WriteString(line)
						}
						continue
					}
					upper := strings.ToUpper(trimmed)
					switch {
					case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
						writeLine("250-localhost")
						writeLine("250 SIZE 10485760")
					case strings.HasPrefix(upper, "MAIL FROM"):
						writeLine("250 2.1.0 Ok")
					case strings.HasPrefix(upper, "RCPT TO"):
						writeLine("250 2.1.5 Ok")
					case upper == "DATA":
						inData = true
						writeLine("354 End data with <CR><LF>.<CR><LF>")
					case upper == "QUIT":
						writeLine("221 2.0.0 Bye")
						return
					default:
						writeLine("250 Ok")
					}
				}
			}(conn)
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	return tcpAddr.IP.String(), tcpAddr.Port, func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := make([]string, len(mails))
		copy(out, mails)
		return out
	}
}

func TestSnapshotSQLiteEncryptDecryptAndExecuteRestore(t *testing.T) {
	store, paths := setupTestEnv(t)
	if err := store.SetSetting("site_note", "hello-vacuum", false); err != nil {
		t.Fatal(err)
	}

	// Verify VACUUM INTO works independently
	snapFile := filepath.Join(t.TempDir(), "snap.db")
	if err := SnapshotSQLite(store, snapFile); err != nil {
		t.Fatalf("SnapshotSQLite failed: %v", err)
	}
	masterKey, _ := crypto.LoadOrCreateMasterKey(paths.MasterKeyPath)
	snapStore, err := db.Open(snapFile, masterKey)
	if err != nil {
		t.Fatalf("reopen VACUUM INTO db failed: %v", err)
	}
	val, _ := snapStore.GetSettingOrDefault("site_note", "")
	_ = snapStore.Close()
	if val != "hello-vacuum" {
		t.Fatalf("expected hello-vacuum from snapshot DB, got %q", val)
	}

	pass := "CorrectHorseBatteryStaple!99"
	res, err := BuildEncryptedBackup(context.Background(), paths, store, mockRunner{}, "backup-test-1", "v1.0.0", pass, nil)
	if err != nil {
		t.Fatalf("BuildEncryptedBackup failed: %v", err)
	}
	if !bytes.HasPrefix(res.EncryptedBytes, []byte(ArchiveMagic)) {
		t.Fatalf("archive missing VPSHUB1 magic prefix")
	}
	if res.Manifest.HasTeldrive || res.Manifest.HasPGDump {
		t.Fatalf("expected dynamic detection to skip unconfigured Teldrive/PG")
	}

	// Wrong passphrase rejection
	if _, err := InspectArchive(res.EncryptedBytes, "WrongPassphrase"); err == nil {
		t.Fatalf("expected InspectArchive to fail with wrong passphrase")
	}

	// Correct passphrase inspect
	ins, err := InspectArchive(res.EncryptedBytes, pass)
	if err != nil {
		t.Fatalf("InspectArchive failed: %v", err)
	}
	if ins.CrossArch {
		t.Fatalf("same host arch should not report cross_arch")
	}

	// Mutate local Caddyfile then execute restore and confirm restoration + emergency snapshot
	_ = os.WriteFile(paths.CaddyfilePath, []byte("MUTATED\n"), 0644)
	if _, err := ExecuteRestore(context.Background(), paths, mockRunner{}, res.EncryptedBytes, pass, RestoreOptions{RestorePG: false}, nil); err != nil {
		t.Fatalf("ExecuteRestore failed: %v", err)
	}
	restoredCaddy, _ := os.ReadFile(paths.CaddyfilePath)
	if !strings.Contains(string(restoredCaddy), "auto_https disable_certs") {
		t.Fatalf("expected Caddyfile restored, got %q", string(restoredCaddy))
	}
}

func TestInspectArchiveCrossArchWarning(t *testing.T) {
	otherArch := "arm64"
	if runtime.GOARCH == "arm64" {
		otherArch = "amd64"
	}
	m := Manifest{
		FormatVersion: "1",
		Tag:           "backup-cross",
		Hostname:      "oracle-arm",
		Arch:          otherArch,
		CreatedAt:     time.Now().UTC(),
		HasPGDump:     true,
		PGVersion:     "16.4",
	}
	mRaw, _ := json.Marshal(m)

	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	_ = tw.WriteHeader(&tar.Header{Name: "manifest.json", Size: int64(len(mRaw)), Mode: 0644})
	_, _ = tw.Write(mRaw)
	_ = tw.Close()
	_ = gzw.Close()

	enc, err := EncryptArchive("my-pass", buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	ins, err := InspectArchive(enc, "my-pass")
	if err != nil {
		t.Fatal(err)
	}
	if !ins.CrossArch {
		t.Fatalf("expected CrossArch=true when source=%s host=%s", otherArch, runtime.GOARCH)
	}
	if !strings.Contains(ins.CrossArchWarning, otherArch) || !strings.Contains(ins.CrossArchWarning, runtime.GOARCH) {
		t.Fatalf("CrossArchWarning missing architectures: %s", ins.CrossArchWarning)
	}
	if !ins.HasPGDump || ins.PGVersion != "16.4" {
		t.Fatalf("expected PG metadata preserved in inspect result")
	}
}

type fakeGHRelease struct {
	ID          int64     `json:"id"`
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Body        string    `json:"body"`
	PublishedAt time.Time `json:"published_at"`
	UploadURL   string    `json:"upload_url"`
	Assets      []struct {
		ID                 int64  `json:"id"`
		Name               string `json:"name"`
		Size               int64  `json:"size"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

func TestGitHubBackupRetentionBackupsMDAndEmail(t *testing.T) {
	store, paths := setupTestEnv(t)

	smtpHost, smtpPort, getMails := startMockSMTP(t)
	_ = store.SetSetting(config.SettingSMTPEnabled, "true", false)
	_ = store.SetSetting(config.SettingSMTPHost, smtpHost, false)
	_ = store.SetSetting(config.SettingSMTPPort, fmt.Sprintf("%d", smtpPort), false)
	_ = store.SetSetting(config.SettingSMTPFrom, "vpshub@example.com", false)
	_ = store.SetSetting(config.SettingSMTPTo, "admin@example.com", false)
	_ = store.SetSetting(config.SettingSMTPTLSMode, "none", false)

	patSecret := "ghp_super_secret_pat_12345"
	passSecret := "UltraSecretBackupPass#99"
	if err := SaveBackupConfig(store, BackupConfig{
		Enabled:    true,
		Repo:       "meijia115/private-backups",
		PAT:        patSecret,
		Passphrase: passSecret,
		CronExpr:   "0 3 * * *",
		KeepCount:  2,
	}); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var nextID int64 = 100
	releases := []fakeGHRelease{
		{
			ID: 1, TagName: "backup-20260101-000001", Name: "old-1", Body: "Host=old | Arch=amd64",
			PublishedAt: time.Date(2026, 1, 1, 0, 0, 1, 0, time.UTC),
		},
		{
			ID: 2, TagName: "backup-20260102-000001", Name: "old-2", Body: "Host=old | Arch=amd64",
			PublishedAt: time.Date(2026, 1, 2, 0, 0, 1, 0, time.UTC),
		},
	}
	assetsData := map[int64][]byte{}
	deletedReleases := []string{}
	var latestBackupsMD string
	failNextUpload := false

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+patSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()

		p := r.URL.Path
		switch {
		case p == "/repos/meijia115/private-backups/releases" && r.Method == http.MethodPost:
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			nextID++
			id := nextID
			tag, _ := req["tag_name"].(string)
			body, _ := req["body"].(string)
			rel := fakeGHRelease{
				ID:          id,
				TagName:     tag,
				Name:        fmt.Sprint(req["name"]),
				Body:        body,
				PublishedAt: time.Now().UTC(),
				UploadURL:   fmt.Sprintf("%s/upload/%d{?name}", srv.URL, id),
			}
			releases = append([]fakeGHRelease{rel}, releases...)
			_ = json.NewEncoder(w).Encode(rel)

		case strings.HasPrefix(p, "/upload/") && r.Method == http.MethodPost:
			if failNextUpload {
				http.Error(w, "simulated upload outage with secret "+patSecret, http.StatusInternalServerError)
				return
			}
			var relID int64
			_, _ = fmt.Sscanf(p, "/upload/%d", &relID)
			raw, _ := io.ReadAll(r.Body)
			nextID++
			assetID := nextID
			assetsData[assetID] = raw
			name := r.URL.Query().Get("name")
			for i := range releases {
				if releases[i].ID == relID {
					releases[i].Assets = append(releases[i].Assets, struct {
						ID                 int64  `json:"id"`
						Name               string `json:"name"`
						Size               int64  `json:"size"`
						BrowserDownloadURL string `json:"browser_download_url"`
					}{ID: assetID, Name: name, Size: int64(len(raw))})
				}
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":1}`))

		case p == "/repos/meijia115/private-backups/releases" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(releases)

		case strings.HasPrefix(p, "/repos/meijia115/private-backups/releases/assets/") && r.Method == http.MethodGet:
			var aid int64
			_, _ = fmt.Sscanf(p, "/repos/meijia115/private-backups/releases/assets/%d", &aid)
			b, ok := assetsData[aid]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(b)

		case strings.HasPrefix(p, "/repos/meijia115/private-backups/releases/") && r.Method == http.MethodDelete:
			var relID int64
			_, _ = fmt.Sscanf(p, "/repos/meijia115/private-backups/releases/%d", &relID)
			kept := releases[:0]
			for _, rel := range releases {
				if rel.ID == relID {
					deletedReleases = append(deletedReleases, rel.TagName)
					continue
				}
				kept = append(kept, rel)
			}
			releases = kept
			w.WriteHeader(http.StatusNoContent)

		case strings.HasPrefix(p, "/repos/meijia115/private-backups/git/refs/tags/") && r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)

		case p == "/repos/meijia115/private-backups/contents/BACKUPS.md" && r.Method == http.MethodGet:
			w.WriteHeader(http.StatusNotFound)

		case p == "/repos/meijia115/private-backups/contents/BACKUPS.md" && r.Method == http.MethodPut:
			var req struct {
				Content string `json:"content"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			decoded, _ := base64.StdEncoding.DecodeString(req.Content)
			latestBackupsMD = string(decoded)
			_, _ = w.Write([]byte(`{"content":{"sha":"newsha"}}`))

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Success run + pruning + BACKUPS.md + SMTP success email
	rec, err := RunBackup(context.Background(), paths, store, mockRunner{}, nil, srv.URL, "manual", "v1.0.0")
	if err != nil {
		t.Fatalf("RunBackup failed: %v", err)
	}
	if rec.Status != "success" || rec.SizeBytes <= 0 || rec.SHA256 == "" {
		t.Fatalf("unexpected backup record: %+v", rec)
	}
	if len(deletedReleases) != 1 || deletedReleases[0] != "backup-20260101-000001" {
		t.Fatalf("expected oldest release pruned (KeepCount=2), deleted=%v", deletedReleases)
	}
	if !strings.Contains(latestBackupsMD, rec.Tag) {
		t.Fatalf("BACKUPS.md missing tag %s", rec.Tag)
	}
	if strings.Contains(latestBackupsMD, patSecret) || strings.Contains(latestBackupsMD, passSecret) {
		t.Fatalf("BACKUPS.md leaked secret credentials!")
	}

	// List & download from mock GitHub and inspect decrypted archive
	listed, err := ListGitHubBackups(context.Background(), store, srv.URL)
	if err != nil || len(listed) != 2 {
		t.Fatalf("expected 2 remaining GitHub releases, got %d (err=%v)", len(listed), err)
	}
	dlBytes, err := DownloadGitHubBackupAsset(context.Background(), store, srv.URL, listed[0].AssetID)
	if err != nil {
		t.Fatalf("DownloadGitHubBackupAsset failed: %v", err)
	}
	if _, err := InspectArchive(dlBytes, passSecret); err != nil {
		t.Fatalf("downloaded release archive decrypt failed: %v", err)
	}

	// 2. Failure run + secret sanitization + SMTP failure email
	mu.Lock()
	failNextUpload = true
	mu.Unlock()
	_, fErr := RunBackup(context.Background(), paths, store, mockRunner{}, nil, srv.URL, "cron", "v1.0.0")
	if fErr == nil {
		t.Fatalf("expected simulated upload failure")
	}
	if strings.Contains(fErr.Error(), patSecret) {
		t.Fatalf("error log leaked PAT: %s", fErr.Error())
	}

	mails := getMails()
	if len(mails) != 2 {
		t.Fatalf("expected 2 SMTP emails (1 success + 1 failure), got %d", len(mails))
	}
	mail0Body := decodeMIMEMailBody(t, mails[0])
	if !strings.Contains(mail0Body, rec.SHA256) {
		t.Fatalf("success email missing archive SHA-256 %s", rec.SHA256)
	}
	if !strings.Contains(mail0Body, rec.Tag) {
		t.Fatalf("success email missing release tag %s", rec.Tag)
	}
	mail1Body := decodeMIMEMailBody(t, mails[1])
	if !strings.Contains(mail1Body, "github_upload") || strings.Contains(mail1Body, patSecret) || strings.Contains(mails[1], patSecret) {
		t.Fatalf("failure email missing stage or leaked PAT")
	}
}

func decodeMIMEMailBody(t *testing.T, raw string) string {
	t.Helper()
	parts := strings.SplitN(raw, "\r\n\r\n", 2)
	if len(parts) != 2 {
		parts = strings.SplitN(raw, "\n\n", 2)
	}
	if len(parts) != 2 {
		return raw
	}
	headers, body := parts[0], parts[1]
	if strings.Contains(strings.ToLower(headers), "content-transfer-encoding: base64") {
		clean := strings.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, body)
		decoded, err := base64.StdEncoding.DecodeString(clean)
		if err != nil {
			t.Fatalf("decode MIME base64 body failed: %v", err)
		}
		return string(decoded)
	}
	return body
}

func TestMatchesCronAndSanitizeSecrets(t *testing.T) {
	ts := time.Date(2026, 12, 14, 3, 0, 0, 0, time.UTC)
	if !MatchesCron("0 3 * * *", ts) {
		t.Fatalf("expected 0 3 * * * to match 03:00")
	}
	if MatchesCron("15 3 * * *", ts) {
		t.Fatalf("expected 15 3 * * * not to match 03:00")
	}
	if !MatchesCron("*/5 * * * *", ts) {
		t.Fatalf("expected */5 * * * * to match minute 0")
	}

	cleaned := SanitizeSecrets("upload error with tok=abc123 and pw=xyz!", "abc123", "xyz!")
	if strings.Contains(cleaned, "abc123") || strings.Contains(cleaned, "xyz!") {
		t.Fatalf("secrets were not redacted: %s", cleaned)
	}
}

func TestGitHub403PATTroubleshootingMessage(t *testing.T) {
	err := formatGitHubAPIError("创建 GitHub Release", http.StatusForbidden, []byte(`{"message":"Resource not accessible by personal access token"}`))
	if err == nil {
		t.Fatal("expected error for 403 PAT response")
	}
	msg := err.Error()
	for _, want := range []string{"HTTP 403", "Repository access", "Contents", "Read and write"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("expected 403 error message to contain %q, got: %s", want, msg)
		}
	}
}

func TestGitHubEmptyRepoAutoInitAndRetry(t *testing.T) {
	var initialized bool
	var putContent string
	releaseAttempts := 0

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/repos/meijia115/empty-repo/releases" && r.Method == http.MethodPost:
			releaseAttempts++
			if !initialized {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"message":"Validation Failed","errors":[{"message":"Repository is empty"}]}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         int64(77),
				"upload_url": srv.URL + "/upload/77{?name}",
			})
		case r.URL.Path == "/repos/meijia115/empty-repo/contents/BACKUPS.md" && r.Method == http.MethodPut:
			var req struct {
				Content string `json:"content"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			raw, _ := base64.StdEncoding.DecodeString(req.Content)
			putContent = string(raw)
			initialized = true
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"content":{"sha":"initsha"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := srv.Client()
	relID, uploadURL, err := createGitHubRelease(context.Background(), client, srv.URL, "meijia115/empty-repo", "pat-tok", "backup-20261214", "body")
	if err != nil {
		t.Fatalf("createGitHubRelease on empty repo failed: %v", err)
	}
	if !initialized || releaseAttempts != 2 {
		t.Fatalf("expected empty repo auto-init + retry (initialized=%v attempts=%d)", initialized, releaseAttempts)
	}
	if relID != 77 || uploadURL != srv.URL+"/upload/77" {
		t.Fatalf("unexpected release result: id=%d uploadURL=%q", relID, uploadURL)
	}
	if !strings.Contains(putContent, "VPS Hub Encrypted Backups Ledger") {
		t.Fatalf("unexpected BACKUPS.md init content: %q", putContent)
	}
}

func TestExecuteRestoreValidatesKeyAndReturnsPanelMetadata(t *testing.T) {
	store, paths := setupTestEnv(t)
	if err := store.SetSetting(config.SettingPanelDomain, "panel.example.com", false); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(config.SettingPanelEntryPath, "restored-entry-99", false); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(config.SettingPanelPort, "34567", false); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(config.SettingPanelMigrated443, "true", false); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(config.SettingSMTPPass, "smtp-secret-token", true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec(`INSERT INTO xray_config (id, enabled) VALUES (1, 1)`); err != nil {
		t.Fatal(err)
	}

	pass := "RestoreMetaPassphrase#2026"
	res, err := BuildEncryptedBackup(context.Background(), paths, store, mockRunner{}, "backup-meta-1", "v1.0.0", pass, nil)
	if err != nil {
		t.Fatalf("BuildEncryptedBackup failed: %v", err)
	}

	// Restore onto a clean target directory (simulating fresh/replaced host state).
	targetRoot := t.TempDir()
	restorePaths := config.Paths{
		BaseDir:            filepath.Join(targetRoot, "etc/vps-hub"),
		MasterKeyPath:      filepath.Join(targetRoot, "etc/vps-hub/master.key"),
		DBPath:             filepath.Join(targetRoot, "etc/vps-hub/vps-hub.db"),
		PanelCertPath:      filepath.Join(targetRoot, "etc/vps-hub/panel.crt"),
		PanelKeyPath:       filepath.Join(targetRoot, "etc/vps-hub/panel.key"),
		CertsDir:           filepath.Join(targetRoot, "etc/vps-hub/certs"),
		CaddyfilePath:      filepath.Join(targetRoot, "etc/caddy/Caddyfile"),
		XrayConfigPath:     filepath.Join(targetRoot, "usr/local/etc/xray/config.json"),
		HysteriaConfigPath: filepath.Join(targetRoot, "etc/hysteria/config.yaml"),
		DaeConfigPath:      filepath.Join(targetRoot, "usr/local/etc/dae/config.dae"),
		DaeGeoIPPath:       filepath.Join(targetRoot, "usr/local/share/dae/geoip.dat"),
		TeldriveConfigPath: filepath.Join(targetRoot, "opt/teldrive/config.toml"),
		RcloneConfigPath:   filepath.Join(targetRoot, "etc/vps-hub/rclone.conf"),
		Aria2ConfigPath:    filepath.Join(targetRoot, "etc/vps-hub/aria2.conf"),
		OpenListDataDir:    filepath.Join(targetRoot, "opt/openlist/data"),
		KeepaliveShotsDir:  filepath.Join(targetRoot, "var/lib/vps-hub/keepalive-shots"),
	}

	ins, err := ExecuteRestore(context.Background(), restorePaths, mockRunner{}, res.EncryptedBytes, pass, RestoreOptions{RestorePG: false}, nil)
	if err != nil {
		t.Fatalf("ExecuteRestore failed: %v", err)
	}
	if ins.RestoredPanelDomain != "panel.example.com" {
		t.Fatalf("expected RestoredPanelDomain=panel.example.com, got %q", ins.RestoredPanelDomain)
	}
	if ins.RestoredEntryPath != "restored-entry-99" {
		t.Fatalf("expected RestoredEntryPath=restored-entry-99, got %q", ins.RestoredEntryPath)
	}
	if ins.RestoredPanelPort != "34567" {
		t.Fatalf("expected RestoredPanelPort=34567, got %q", ins.RestoredPanelPort)
	}
	if !ins.RestoredMigrated443 {
		t.Fatalf("expected RestoredMigrated443=true")
	}

	// Verify restored master.key can open restored DB and decrypt secrets.
	restoredKey, err := crypto.LoadOrCreateMasterKey(restorePaths.MasterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	restoredStore, err := db.Open(restorePaths.DBPath, restoredKey)
	if err != nil {
		t.Fatal(err)
	}
	defer restoredStore.Close()
	gotSecret, err := restoredStore.GetSettingOrDefault(config.SettingSMTPPass, "")
	if err != nil || gotSecret != "smtp-secret-token" {
		t.Fatalf("expected decrypted smtp_pass_enc=smtp-secret-token, got %q err=%v", gotSecret, err)
	}
}

func TestGitHubConnectionSuccessAndErrors(t *testing.T) {
	store, _ := setupTestEnv(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer pat-valid-123" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"Bad credentials"}`))
			return
		}
		if r.URL.Path == "/repos/meijia115/private-backups" && r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"full_name":      "meijia115/private-backups",
				"private":        true,
				"default_branch": "main",
				"permissions": map[string]bool{
					"push": true,
				},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"Not Found"}`))
	}))
	defer srv.Close()

	res, err := TestGitHubConnection(context.Background(), store, srv.URL, "meijia115/private-backups", "pat-valid-123")
	if err != nil {
		t.Fatalf("TestGitHubConnection failed: %v", err)
	}
	if res.FullName != "meijia115/private-backups" || !res.Private || !res.CanPush || res.DefaultBranch != "main" {
		t.Fatalf("unexpected GitHubTestResult: %+v", res)
	}

	if _, err := TestGitHubConnection(context.Background(), store, srv.URL, "meijia115/private-backups", "bad-pat"); err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("expected HTTP 401 error, got: %v", err)
	}

	if _, err := TestGitHubConnection(context.Background(), store, srv.URL, "meijia115/missing-repo", "pat-valid-123"); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("expected HTTP 404 error, got: %v", err)
	}
}

func TestModularBackupSiteSourceOpenListDBMissingPGDumpAndPartialRestore(t *testing.T) {
	store, paths := setupTestEnv(t)

	// 1. Seed site with source + built-in sqlite DB, OpenList config + data.db, Aria2 conf + session,
	//    Teldrive external PG DSN (without pg_dump installed), Xray node, and installed app.
	siteRoot := filepath.Join(t.TempDir(), "www", "blog.example.com")
	if err := os.MkdirAll(filepath.Join(siteRoot, "usr"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(siteRoot, "index.php"), []byte("<?php echo 'hello';"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(siteRoot, "usr/typecho.db"), []byte("SQLITE-SITE-DB"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec(`
		INSERT INTO sites (domain, site_type, root_path, enabled)
		VALUES ('blog.example.com', 'php', ?, 1)
	`, siteRoot); err != nil {
		t.Fatal(err)
	}

	_ = os.MkdirAll(paths.OpenListDataDir, 0755)
	_ = os.WriteFile(filepath.Join(paths.OpenListDataDir, "config.json"), []byte(`{"scheme":{"http_port":5244}}`), 0600)
	_ = os.WriteFile(filepath.Join(paths.OpenListDataDir, "data.db"), []byte("OPENLIST-SQLITE-DATA"), 0600)

	_ = os.MkdirAll(filepath.Dir(paths.Aria2ConfigPath), 0755)
	_ = os.WriteFile(paths.Aria2ConfigPath, []byte("enable-rpc=true\n"), 0600)
	aria2SessionSrc := filepath.Join(filepath.Dir(paths.Aria2ConfigPath), "aria2.session")
	_ = os.WriteFile(aria2SessionSrc, []byte("gid=aria2-task-1\n"), 0644)

	pgDSNEnc, err := store.Encrypt("postgres://u:secretpass@pg.example.com:5432/teldrive?sslmode=require")
	if err != nil {
		t.Fatal(err)
	}
	signEnc, _ := store.Encrypt("sign-key-source")
	dataEnc, _ := store.Encrypt("data-key-source")
	keysEnc, _ := store.Encrypt(`{"1":"enc-key-source"}`)
	hashEnc, _ := store.Encrypt("tg-hash-source")
	if _, err := store.DB().Exec(`
		INSERT INTO teldrive_configs (
			id, pg_dsn_enc, pg_version, signing_key_enc, data_key_enc,
			allowed_users, active_key_version, encryption_keys_enc,
			tg_app_id, tg_app_hash_enc, upload_threads, stage
		) VALUES (1, ?, '99.9', ?, ?, '["alice"]', '1', ?, 12345, ?, 8, 1)
	`, pgDSNEnc, signEnc, dataEnc, keysEnc, hashEnc); err != nil {
		t.Fatal(err)
	}
	_ = store.SetSetting(config.SettingAria2RPCSecret, "aria2-rpc-secret-source", true)
	_ = store.SetSetting(config.SettingPanelPort, "11111", false)
	_ = store.SetSetting(config.SettingPanelEntryPath, "old-panel-entry", false)
	if _, err := store.DB().Exec(`INSERT INTO xray_config (id, enabled, listen_port) VALUES (1, 1, 443)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec(`
		INSERT INTO software_packages (slug, display_name, category, installed_version, install_status, install_method)
		VALUES ('openlist', 'OpenList', 'drive', 'v4.0.0', 'installed', 'snapshot')
	`); err != nil {
		t.Fatal(err)
	}

	// Verify Chinese export filename tags
	if got := FormatBackupExportFilename("backup-20261215", []string{ModuleSites, ModuleKeepalive}); got != "backup-20261215-只搬网站.enc" {
		t.Fatalf("unexpected sites+keepalive filename: %s", got)
	}
	if got := FormatBackupExportFilename("backup-20261215", []string{ModuleDrive}); got != "backup-20261215-只搬网盘.enc" {
		t.Fatalf("unexpected drive filename: %s", got)
	}
	if got := FormatBackupExportFilename("backup-20261215", nil); got != "backup-20261215-整机搬家.enc" {
		t.Fatalf("unexpected full filename: %s", got)
	}

	// Ensure pg_dump lookup misses by using an unrealistic version "99.9" + restricted PATH
	t.Setenv("PATH", t.TempDir())
	var logs []string
	pass := "ModularBackupPass!2026"
	packRes, err := BuildEncryptedBackupWithOptions(context.Background(), paths, store, mockRunner{}, BackupOptions{
		Tag:        "backup-mod-1",
		AppVersion: "v2.0.2",
		Passphrase: pass,
		Modules:    []string{ModuleSites, ModuleDrive, ModuleApps},
	}, func(msg string) {
		logs = append(logs, msg)
	})
	if err != nil {
		t.Fatalf("BuildEncryptedBackupWithOptions failed despite missing pg_dump: %v", err)
	}

	// Verify pg_dump absence wrote Chinese note & log without aborting
	foundNote := false
	for _, n := range packRes.Manifest.Notes {
		if strings.Contains(n, "pg_dump") && strings.Contains(n, "跳过") {
			foundNote = true
		}
	}
	if !foundNote {
		t.Fatalf("expected non-fatal pg_dump skip note in manifest.Notes, got %+v", packRes.Manifest.Notes)
	}

	// Verify archive contains site source + sqlite, openlist data.db, aria2.session, and omits core/vps-hub.db & xray
	arcMap := make(map[string]bool)
	for _, it := range packRes.Manifest.Items {
		arcMap[it.ArchivePath] = true
	}
	for _, wantArc := range []string{
		"modules/db.json",
		"sites/blog.example.com/index.php",
		"sites/blog.example.com/usr/typecho.db",
		"configs/openlist/config.json",
		"configs/openlist/data.db",
		"configs/aria2/aria2.conf",
		"configs/aria2/aria2.session",
	} {
		if !arcMap[wantArc] {
			t.Fatalf("manifest missing expected archive item %q; items=%+v", wantArc, packRes.Manifest.Items)
		}
	}
	for _, unwanted := range []string{"core/vps-hub.db", "core/master.key", "configs/xray/config.json"} {
		if arcMap[unwanted] {
			t.Fatalf("partial backup (sites+drive+apps) must not contain %q", unwanted)
		}
	}
	if len(packRes.Manifest.InstalledApps) != 1 || packRes.Manifest.InstalledApps[0].Slug != "openlist" {
		t.Fatalf("expected installed_apps to contain openlist, got %+v", packRes.Manifest.InstalledApps)
	}

	// Prepare a fresh target VPS environment with its own master.key, panel port, entry path, admin user, and xray config.
	targetStore, targetPaths := setupTestEnv(t)
	_ = targetStore.SetSetting(config.SettingPanelPort, "55555", false)
	_ = targetStore.SetSetting(config.SettingPanelEntryPath, "new-host-entry", false)
	if _, err := targetStore.CreateAdmin("newadmin", "new-host-hash"); err != nil {
		t.Fatal(err)
	}
	if _, err := targetStore.DB().Exec(`INSERT INTO xray_config (id, enabled, listen_port) VALUES (1, 0, 8443)`); err != nil {
		t.Fatal(err)
	}
	origMasterKeyBytes, _ := os.ReadFile(targetPaths.MasterKeyPath)

	// Verify InspectArchive reports available modules and installed_apps comparison
	insPre, err := InspectArchive(packRes.EncryptedBytes, pass)
	if err != nil {
		t.Fatalf("InspectArchive failed: %v", err)
	}
	if len(insPre.AvailableModules) != 3 || insPre.AvailableModules[0] != ModuleSites || insPre.AvailableModules[1] != ModuleDrive || insPre.AvailableModules[2] != ModuleApps {
		t.Fatalf("unexpected AvailableModules: %+v", insPre.AvailableModules)
	}
	if len(insPre.AppComparisons) != 1 || insPre.AppComparisons[0].Slug != "openlist" {
		t.Fatalf("expected openlist in AppComparisons, got %+v", insPre.AppComparisons)
	}

	// Remove source site files to prove ExecuteRestore restores them onto siteRoot
	_ = os.RemoveAll(siteRoot)

	// Partial restore ONLY sites + drive (no panel, no nodes)
	ins, err := ExecuteRestore(context.Background(), targetPaths, mockRunner{}, packRes.EncryptedBytes, pass, RestoreOptions{
		Modules: []string{ModuleSites, ModuleDrive},
	}, nil)
	if err != nil {
		t.Fatalf("partial ExecuteRestore failed: %v", err)
	}
	if ins.PanelRestored {
		t.Fatalf("expected PanelRestored=false when panel module not selected")
	}

	// Verify target host master.key, admin user, panel port, entry path, and xray_config were NOT overwritten
	afterKeyBytes, _ := os.ReadFile(targetPaths.MasterKeyPath)
	if !bytes.Equal(origMasterKeyBytes, afterKeyBytes) {
		t.Fatalf("partial restore without panel must NOT overwrite target master.key")
	}
	if port, _ := targetStore.GetSettingOrDefault(config.SettingPanelPort, ""); port != "55555" {
		t.Fatalf("expected target panel_port=55555 preserved, got %q", port)
	}
	if entry, _ := targetStore.GetSettingOrDefault(config.SettingPanelEntryPath, ""); entry != "new-host-entry" {
		t.Fatalf("expected target panel_entry_path=new-host-entry preserved, got %q", entry)
	}
	admin, _ := targetStore.GetPrimaryAdmin()
	if admin == nil || admin.Username != "newadmin" {
		t.Fatalf("expected target admin user preserved, got %+v", admin)
	}
	var xrayPort int
	if err := targetStore.DB().QueryRow(`SELECT listen_port FROM xray_config WHERE id = 1`).Scan(&xrayPort); err != nil || xrayPort != 8443 {
		t.Fatalf("expected target xray_config untouched (listen_port=8443), got %d err=%v", xrayPort, err)
	}

	// Verify site source + sqlite, openlist data.db, aria2.session restored
	if gotSite, rErr := os.ReadFile(filepath.Join(siteRoot, "usr/typecho.db")); rErr != nil || string(gotSite) != "SQLITE-SITE-DB" {
		t.Fatalf("expected site sqlite restored, got %q err=%v", string(gotSite), rErr)
	}
	if gotOL, rErr := os.ReadFile(filepath.Join(targetPaths.OpenListDataDir, "data.db")); rErr != nil || string(gotOL) != "OPENLIST-SQLITE-DATA" {
		t.Fatalf("expected openlist data.db restored, got %q err=%v", string(gotOL), rErr)
	}
	if gotAria, rErr := os.ReadFile(filepath.Join(filepath.Dir(targetPaths.Aria2ConfigPath), "aria2.session")); rErr != nil || string(gotAria) != "gid=aria2-task-1\n" {
		t.Fatalf("expected aria2.session restored, got %q err=%v", string(gotAria), rErr)
	}

	// Verify merged DB secrets were re-encrypted with target host's master.key
	var targetPGEnc string
	if err := targetStore.DB().QueryRow(`SELECT pg_dsn_enc FROM teldrive_configs WHERE id = 1`).Scan(&targetPGEnc); err != nil {
		t.Fatalf("expected teldrive_configs merged into target DB: %v", err)
	}
	decDSN, err := targetStore.Decrypt(targetPGEnc)
	if err != nil || !strings.Contains(decDSN, "pg.example.com") {
		t.Fatalf("expected re-encrypted pg_dsn decryptable by target master.key, got %q err=%v", decDSN, err)
	}
	gotAriaSecret, err := targetStore.GetSettingOrDefault(config.SettingAria2RPCSecret, "")
	if err != nil || gotAriaSecret != "aria2-rpc-secret-source" {
		t.Fatalf("expected re-encrypted aria2_rpc_secret_enc=aria2-rpc-secret-source, got %q err=%v", gotAriaSecret, err)
	}
}

type recordedBackupCmd struct {
	bin string
	args []string
	env []string
}

type recordingBackupRunner struct {
	mu   sync.Mutex
	cmds []recordedBackupCmd
}

func (r *recordingBackupRunner) Run(_ context.Context, bin string, args ...string) (sys.CommandResult, error) {
	r.mu.Lock()
	r.cmds = append(r.cmds, recordedBackupCmd{bin: bin, args: append([]string(nil), args...)})
	r.mu.Unlock()
	return sys.CommandResult{}, nil
}

func (r *recordingBackupRunner) RunWithEnv(_ context.Context, extraEnv []string, bin string, args ...string) (sys.CommandResult, error) {
	r.mu.Lock()
	r.cmds = append(r.cmds, recordedBackupCmd{
		bin:  bin,
		args: append([]string(nil), args...),
		env:  append([]string(nil), extraEnv...),
	})
	r.mu.Unlock()
	if filepath.Base(bin) == "pg_dump" {
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-f" {
				_ = os.WriteFile(args[i+1], []byte("PGDMP-FAKE-DUMP"), 0600)
				break
			}
		}
	}
	return sys.CommandResult{}, nil
}

func TestExecuteRestoreTargetPGDSNSwitchRcloneWebDAVAndPanelFirewall(t *testing.T) {
	origFindPG := findPGToolFn
	origProbePG := probePGVersionFn
	origRcloneBin := rcloneBinaryPath
	origApplyFW := applyFirewallChainsFn
	defer func() {
		findPGToolFn = origFindPG
		probePGVersionFn = origProbePG
		rcloneBinaryPath = origRcloneBin
		applyFirewallChainsFn = origApplyFW
	}()

	findPGToolFn = func(toolName, _ string) string {
		return toolName
	}
	probePGVersionFn = func(_ context.Context, _ string) (string, string, error) {
		return "16.4", "16.4 (Debian)", nil
	}
	fakeRclone := filepath.Join(t.TempDir(), "rclone")
	if err := os.WriteFile(fakeRclone, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	rcloneBinaryPath = fakeRclone

	fwSyncCalls := 0
	applyFirewallChainsFn = func(_ context.Context, _ *db.Store, _ sys.Runner) error {
		fwSyncCalls++
		return nil
	}

	store, paths := setupTestEnv(t)
	oldDSN := "postgres://olduser:oldpass@oldpg.example.com:5432/teldrive?sslmode=disable"
	oldDSNEnc, err := store.Encrypt(oldDSN)
	if err != nil {
		t.Fatal(err)
	}
	signEnc, _ := store.Encrypt("sign-secret-1")
	dataEnc, _ := store.Encrypt("data-secret-1")
	keysEnc, _ := store.Encrypt(`{"1":"enc-secret-1"}`)
	hashEnc, _ := store.Encrypt("tg-hash-1")
	tokEnc, _ := store.Encrypt("td-api-token-1")
	if _, err := store.DB().Exec(`
		INSERT INTO teldrive_configs (
			id, pg_dsn_enc, pg_version, signing_key_enc, data_key_enc,
			allowed_users, active_key_version, encryption_keys_enc,
			tg_app_id, tg_app_hash_enc, upload_threads, api_token_enc, rclone_port, stage
		) VALUES (1, ?, '15.2', ?, ?, '["alice"]', '1', ?, 12345, ?, 8, ?, 18088, 2)
	`, oldDSNEnc, signEnc, dataEnc, keysEnc, hashEnc, tokEnc); err != nil {
		t.Fatal(err)
	}

	_ = os.MkdirAll(filepath.Dir(paths.TeldriveConfigPath), 0750)
	origToml := "[http]\naddress = \"127.0.0.1:8080\"\n\n[database]\nurl = \"" + oldDSN + "\"\n\n[security]\nsigning-key = \"sign-secret-1\"\n"
	if err := os.WriteFile(paths.TeldriveConfigPath, []byte(origToml), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.RcloneConfigPath, []byte("[teldrive]\ntype = teldrive\napi_key = td-api-token-1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	packRunner := &recordingBackupRunner{}
	pass := "TargetPGSwitchPass#2026"
	packRes, err := BuildEncryptedBackupWithOptions(context.Background(), paths, store, packRunner, BackupOptions{
		Tag:        "backup-pg-switch",
		AppVersion: "v2.0.2",
		Passphrase: pass,
		Modules:    []string{ModuleDrive, ModulePanel},
	}, nil)
	if err != nil {
		t.Fatalf("BuildEncryptedBackupWithOptions failed: %v", err)
	}
	if !packRes.Manifest.HasPGDump {
		t.Fatalf("expected manifest HasPGDump=true")
	}

	// Case 1: Partial restore (drive only) with target_pg_dsn -> switches DSN, rewrites config.toml, creates rclone-webdav.service, does NOT sync firewall.
	targetStore, targetPaths := setupTestEnv(t)
	targetPaths.SystemdDir = filepath.Join(filepath.Dir(targetPaths.BaseDir), "systemd/system")
	newDSN := "postgres://newuser:newpass@newpg.example.com:5433/teldrive_new?sslmode=require"
	restoreRunner1 := &recordingBackupRunner{}

	if _, err := ExecuteRestore(context.Background(), targetPaths, restoreRunner1, packRes.EncryptedBytes, pass, RestoreOptions{
		RestorePG:   true,
		TargetPGDSN: newDSN,
		Modules:     []string{ModuleDrive},
	}, nil); err != nil {
		t.Fatalf("ExecuteRestore with target_pg_dsn failed: %v", err)
	}

	if fwSyncCalls != 0 {
		t.Fatalf("expected 0 firewall sync calls when panel module not selected, got %d", fwSyncCalls)
	}

	// Verify pg_restore ran against newpg.example.com with newpass
	sawPGRestoreNew := false
	sawEnableRclone := false
	sawRestartRclone := false
	for _, c := range restoreRunner1.cmds {
		if filepath.Base(c.bin) == "pg_restore" {
			joined := strings.Join(c.args, " ")
			if strings.Contains(joined, "-h newpg.example.com") && strings.Contains(joined, "-p 5433") && strings.Contains(joined, "-d teldrive_new") {
				for _, e := range c.env {
					if e == "PGPASSWORD=newpass" {
						sawPGRestoreNew = true
					}
				}
			}
		}
		if c.bin == "systemctl" && len(c.args) == 2 && c.args[0] == "enable" && c.args[1] == "rclone-webdav" {
			sawEnableRclone = true
		}
		if c.bin == "systemctl" && len(c.args) == 2 && c.args[0] == "restart" && c.args[1] == "rclone-webdav" {
			sawRestartRclone = true
		}
	}
	if !sawPGRestoreNew {
		t.Fatalf("expected pg_restore against newpg.example.com with PGPASSWORD=newpass, cmds=%+v", restoreRunner1.cmds)
	}
	if !sawEnableRclone || !sawRestartRclone {
		t.Fatalf("expected rclone-webdav enable & restart, cmds=%+v", restoreRunner1.cmds)
	}

	// Verify activeStore teldrive_configs updated with encrypted newDSN & pg_version=16.4
	var gotEncDSN, gotPGVer string
	if err := targetStore.DB().QueryRow(`SELECT pg_dsn_enc, pg_version FROM teldrive_configs WHERE id = 1`).Scan(&gotEncDSN, &gotPGVer); err != nil {
		t.Fatal(err)
	}
	decNew, err := targetStore.Decrypt(gotEncDSN)
	if err != nil || decNew != newDSN {
		t.Fatalf("expected decrypted pg_dsn_enc=%q, got %q (err=%v)", newDSN, decNew, err)
	}
	if gotPGVer != "16.4" {
		t.Fatalf("expected updated pg_version=16.4, got %q", gotPGVer)
	}

	// Verify /etc/teldrive/config.toml rewritten cleanly while preserving other sections
	tomlBytes, err := os.ReadFile(targetPaths.TeldriveConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	tomlStr := string(tomlBytes)
	if !strings.Contains(tomlStr, `url = "`+newDSN+`"`) || strings.Contains(tomlStr, oldDSN) {
		t.Fatalf("expected config.toml [database] url rewritten to newDSN:\n%s", tomlStr)
	}
	if !strings.Contains(tomlStr, `address = "127.0.0.1:8080"`) || !strings.Contains(tomlStr, `signing-key = "sign-secret-1"`) {
		t.Fatalf("expected config.toml non-database sections preserved:\n%s", tomlStr)
	}

	// Verify rclone-webdav.service generated with rclone_port 18088
	unitBytes, err := os.ReadFile(filepath.Join(targetPaths.SystemdDir, "rclone-webdav.service"))
	if err != nil {
		t.Fatalf("expected rclone-webdav.service generated: %v", err)
	}
	if !strings.Contains(string(unitBytes), "--addr 127.0.0.1:18088") || !strings.Contains(string(unitBytes), "--config "+targetPaths.RcloneConfigPath) {
		t.Fatalf("unexpected rclone-webdav.service content:\n%s", string(unitBytes))
	}

	// Case 2: Full restore (panel + drive) with empty TargetPGDSN -> restores to oldDSN and syncs firewall.
	_, targetPaths2 := setupTestEnv(t)
	targetPaths2.SystemdDir = filepath.Join(filepath.Dir(targetPaths2.BaseDir), "systemd/system")
	restoreRunner2 := &recordingBackupRunner{}
	if _, err := ExecuteRestore(context.Background(), targetPaths2, restoreRunner2, packRes.EncryptedBytes, pass, RestoreOptions{
		RestorePG:   true,
		TargetPGDSN: "",
		Modules:     []string{ModulePanel, ModuleDrive},
	}, nil); err != nil {
		t.Fatalf("ExecuteRestore with panel + drive failed: %v", err)
	}
	if fwSyncCalls != 1 {
		t.Fatalf("expected 1 firewall sync call when panel module restored, got %d", fwSyncCalls)
	}
	sawPGRestoreOld := false
	for _, c := range restoreRunner2.cmds {
		if filepath.Base(c.bin) == "pg_restore" && strings.Contains(strings.Join(c.args, " "), "-h oldpg.example.com") {
			sawPGRestoreOld = true
		}
	}
	if !sawPGRestoreOld {
		t.Fatalf("expected pg_restore against original oldpg.example.com when TargetPGDSN is empty, cmds=%+v", restoreRunner2.cmds)
	}
	toml2Bytes, _ := os.ReadFile(targetPaths2.TeldriveConfigPath)
	if !strings.Contains(string(toml2Bytes), oldDSN) {
		t.Fatalf("expected config.toml to keep oldDSN when TargetPGDSN is empty:\n%s", string(toml2Bytes))
	}
}
