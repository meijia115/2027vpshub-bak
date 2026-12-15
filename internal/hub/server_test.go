package hub

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/db"
)

func TestServerEndToEndAuthAndSettings(t *testing.T) {
	dir := t.TempDir()
	paths := config.Paths{
		BaseDir:       dir,
		MasterKeyPath: filepath.Join(dir, "master.key"),
		DBPath:        filepath.Join(dir, "vps-hub.db"),
	}
	key, err := crypto.LoadOrCreateMasterKey(paths.MasterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	store, err := db.Open(paths.DBPath, key)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	entry := "0011223344556677"
	if err := store.SetSetting(config.SettingPanelEntryPath, entry, false); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(config.SettingPanelPort, "34567", false); err != nil {
		t.Fatal(err)
	}
	pwdHash, _ := crypto.HashPassword("PanelSecret!2026")
	if _, err := store.CreateAdmin("admin", pwdHash); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(paths, store, config.BuildInfo{Version: "test"})
	h := srv.Handler()

	// 1. Stealth 404 on root
	rec404 := httptest.NewRecorder()
	h.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on /, got %d", rec404.Code)
	}

	// 2. Embedded frontend index loads
	recIdx := httptest.NewRecorder()
	h.ServeHTTP(recIdx, httptest.NewRequest(http.MethodGet, "/"+entry+"/", nil))
	if recIdx.Code != http.StatusOK {
		t.Fatalf("expected 200 on entry index, got %d", recIdx.Code)
	}

	// 3. Login
	loginBody, _ := json.Marshal(map[string]string{
		"username": "admin",
		"password": "PanelSecret!2026",
	})
	loginReq := httptest.NewRequest(http.MethodPost, "/"+entry+"/api/auth/login", bytes.NewReader(loginBody))
	loginReq.RemoteAddr = "203.0.113.10:12345"
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected login 200, got %d: %s", loginRec.Code, loginRec.Body.String())
	}

	var loginResp struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginResp); err != nil {
		t.Fatal(err)
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 || loginResp.CSRFToken == "" {
		t.Fatal("expected session cookie and csrf_token")
	}
	sidCookie := cookies[0]

	// 4. PUT /api/settings with encrypted SMTP password
	putBody, _ := json.Marshal(map[string]any{
		"github_mirror_prefix": "https://ghfast.top/",
		"smtp": map[string]any{
			"enabled":  true,
			"host":     "smtp.example.com",
			"port":     465,
			"tls_mode": "tls",
			"username": "noreply@example.com",
			"password": "super-secret-smtp-password",
			"from":     "noreply@example.com",
			"to":       "ops@example.com",
		},
	})
	putReq := httptest.NewRequest(http.MethodPut, "/"+entry+"/api/settings", bytes.NewReader(putBody))
	putReq.AddCookie(sidCookie)
	putReq.Header.Set("X-CSRF-Token", loginResp.CSRFToken)
	putRec := httptest.NewRecorder()
	h.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("expected PUT settings 200, got %d: %s", putRec.Code, putRec.Body.String())
	}

	// 5. GET /api/settings masks password and reports has_password: true
	getReq := httptest.NewRequest(http.MethodGet, "/"+entry+"/api/settings", nil)
	getReq.AddCookie(sidCookie)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected GET settings 200, got %d", getRec.Code)
	}
	if bytes.Contains(getRec.Body.Bytes(), []byte("super-secret-smtp-password")) {
		t.Fatal("API response leaked plaintext SMTP password")
	}

	// 6. Logout invalidates session
	outReq := httptest.NewRequest(http.MethodPost, "/"+entry+"/api/auth/logout", bytes.NewReader([]byte(`{}`)))
	outReq.AddCookie(sidCookie)
	outReq.Header.Set("X-CSRF-Token", loginResp.CSRFToken)
	outRec := httptest.NewRecorder()
	h.ServeHTTP(outRec, outReq)
	if outRec.Code != http.StatusOK {
		t.Fatalf("expected logout 200, got %d", outRec.Code)
	}

	meReq := httptest.NewRequest(http.MethodGet, "/"+entry+"/api/auth/me", nil)
	meReq.AddCookie(sidCookie)
	meRec := httptest.NewRecorder()
	h.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", meRec.Code)
	}
}

func TestStripHostPort(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"1.2.3.4:34567", "1.2.3.4"},
		{"[2001:db8::1]:34567", "2001:db8::1"},
		{"panel.example.com:443", "panel.example.com"},
		{"1.2.3.4", "1.2.3.4"},
	}
	for _, tc := range cases {
		if got := stripHostPort(tc.in); got != tc.want {
			t.Fatalf("stripHostPort(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestHostPublicIPv4OverrideSettingsAndShareHost(t *testing.T) {
	dir := t.TempDir()
	paths := config.Paths{
		BaseDir:       dir,
		MasterKeyPath: filepath.Join(dir, "master.key"),
		DBPath:        filepath.Join(dir, "vps-hub.db"),
	}
	key, err := crypto.LoadOrCreateMasterKey(paths.MasterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	store, err := db.Open(paths.DBPath, key)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	entry := "aabbccddeeff0011"
	if err := store.SetSetting(config.SettingPanelEntryPath, entry, false); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(config.SettingPanelPort, "34567", false); err != nil {
		t.Fatal(err)
	}
	pwdHash, _ := crypto.HashPassword("PanelSecret!2026")
	if _, err := store.CreateAdmin("admin", pwdHash); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(paths, store, config.BuildInfo{Version: "test"})
	h := srv.Handler()

	loginBody, _ := json.Marshal(map[string]string{
		"username": "admin",
		"password": "PanelSecret!2026",
	})
	loginReq := httptest.NewRequest(http.MethodPost, "/"+entry+"/api/auth/login", bytes.NewReader(loginBody))
	loginReq.RemoteAddr = "203.0.113.10:12345"
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d", loginRec.Code)
	}
	var loginResp struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginResp)
	sidCookie := loginRec.Result().Cookies()[0]

	// Invalid IPv4 override must be rejected
	badBody, _ := json.Marshal(map[string]any{
		"host_public_ipv4_override": "not-an-ip",
	})
	badReq := httptest.NewRequest(http.MethodPut, "/"+entry+"/api/settings", bytes.NewReader(badBody))
	badReq.AddCookie(sidCookie)
	badReq.Header.Set("X-CSRF-Token", loginResp.CSRFToken)
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid ipv4 override, got %d: %s", badRec.Code, badRec.Body.String())
	}

	// Valid IPv4 override persists and takes precedence in resolveNodeShareHosts & GET /api/settings
	goodBody, _ := json.Marshal(map[string]any{
		"host_public_ipv4_override": "203.0.113.77",
	})
	goodReq := httptest.NewRequest(http.MethodPut, "/"+entry+"/api/settings", bytes.NewReader(goodBody))
	goodReq.AddCookie(sidCookie)
	goodReq.Header.Set("X-CSRF-Token", loginResp.CSRFToken)
	goodRec := httptest.NewRecorder()
	h.ServeHTTP(goodRec, goodReq)
	if goodRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid ipv4 override, got %d: %s", goodRec.Code, goodRec.Body.String())
	}

	getReq := httptest.NewRequest(http.MethodGet, "/"+entry+"/api/settings", nil)
	getReq.AddCookie(sidCookie)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	var settingsResp struct {
		HostPublicIPv4Override string `json:"host_public_ipv4_override"`
	}
	_ = json.Unmarshal(getRec.Body.Bytes(), &settingsResp)
	if settingsResp.HostPublicIPv4Override != "203.0.113.77" {
		t.Fatalf("expected host_public_ipv4_override=203.0.113.77, got %q", settingsResp.HostPublicIPv4Override)
	}

	preferred, candidates := srv.resolveNodeShareHosts(httptest.NewRequest(http.MethodGet, "/api/nodes/xray/links", nil), "node.example.com")
	if preferred != "203.0.113.77" {
		t.Fatalf("expected preferred host 203.0.113.77, got %q", preferred)
	}
	if len(candidates) == 0 || candidates[0] != "203.0.113.77" {
		t.Fatalf("expected first host candidate 203.0.113.77, got %+v", candidates)
	}
}
