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
