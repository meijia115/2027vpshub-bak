package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/db"
)

func newTestStore(t *testing.T) *db.Store {
	t.Helper()
	dir := t.TempDir()
	key, err := crypto.LoadOrCreateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}
	store, err := db.Open(filepath.Join(dir, "test.db"), key)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestLoginRateLimitAnd2FAFlow(t *testing.T) {
	store := newTestStore(t)
	hash, err := crypto.HashPassword("CorrectPass123!")
	if err != nil {
		t.Fatal(err)
	}
	uid, err := store.CreateAdmin("admin", hash)
	if err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(store)
	ip := "198.51.100.9"

	// 5 failures trigger lockout
	for i := 0; i < MaxLoginFailures; i++ {
		_, lErr := mgr.LoginStep1("admin", "bad-pass", ip, "TestAgent")
		if i < MaxLoginFailures-1 && !errors.Is(lErr, ErrInvalidCreds) {
			t.Fatalf("attempt %d: expected ErrInvalidCreds, got %v", i+1, lErr)
		}
		if i == MaxLoginFailures-1 && !errors.Is(lErr, ErrRateLimited) {
			t.Fatalf("attempt %d: expected ErrRateLimited, got %v", i+1, lErr)
		}
	}

	// Subsequent attempt even with correct password must remain locked
	_, lErr := mgr.LoginStep1("admin", "CorrectPass123!", ip, "TestAgent")
	if !errors.Is(lErr, ErrRateLimited) {
		t.Fatalf("expected lockout to block valid login, got %v", lErr)
	}

	// Clear lockout and enable TOTP 2FA
	_ = mgr.Limiter().Reset(ip)
	secret, err := crypto.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnableAdminTOTP(uid, secret); err != nil {
		t.Fatal(err)
	}

	step1, err := mgr.LoginStep1("admin", "CorrectPass123!", ip, "TestAgent")
	if err != nil {
		t.Fatalf("LoginStep1 failed: %v", err)
	}
	if !step1.Requires2FA || step1.PreAuthToken == "" || step1.Session != nil {
		t.Fatalf("expected 2FA challenge without session, got %+v", step1)
	}

	code, _, err := crypto.GenerateTOTPAt(secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	step2, err := mgr.LoginStep2(step1.PreAuthToken, code, ip, "TestAgent")
	if err != nil {
		t.Fatalf("LoginStep2 failed: %v", err)
	}
	if step2.Session == nil || step2.CSRFToken == "" {
		t.Fatalf("expected valid session and CSRF token, got %+v", step2)
	}
}

func TestEntryPathStealth404AndCSRF(t *testing.T) {
	store := newTestStore(t)
	hash, _ := crypto.HashPassword("CorrectPass123!")
	_, _ = store.CreateAdmin("admin", hash)

	mgr := NewManager(store)
	res, err := mgr.LoginStep1("admin", "CorrectPass123!", "127.0.0.1", "UA")
	if err != nil {
		t.Fatal(err)
	}

	inner := http.NewServeMux()
	inner.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	inner.Handle("POST /api/mutate", RequireAuth(mgr, RequireCSRF(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))))

	handler := EntryPathMiddleware(func() string { return "a1b2c3d4e5f60718" }, inner)

	// Root and wrong paths must return strict 404 (no redirect!)
	for _, p := range []string{"/", "/login", "/api/mutate", "/wronghex/"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("path %s: expected 404, got %d", p, rec.Code)
		}
	}

	// Valid entry path serves 200
	reqOK := httptest.NewRequest(http.MethodGet, "/a1b2c3d4e5f60718/", nil)
	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on entry path, got %d", recOK.Code)
	}

	// Mutation without CSRF token must return 403
	reqNoCSRF := httptest.NewRequest(http.MethodPost, "/a1b2c3d4e5f60718/api/mutate", nil)
	reqNoCSRF.AddCookie(&http.Cookie{Name: SessionCookieName, Value: res.Session.ID})
	recNoCSRF := httptest.NewRecorder()
	handler.ServeHTTP(recNoCSRF, reqNoCSRF)
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", recNoCSRF.Code)
	}

	// Mutation with valid CSRF token must return 200
	reqCSRF := httptest.NewRequest(http.MethodPost, "/a1b2c3d4e5f60718/api/mutate", nil)
	reqCSRF.AddCookie(&http.Cookie{Name: SessionCookieName, Value: res.Session.ID})
	reqCSRF.Header.Set("X-CSRF-Token", res.CSRFToken)
	recCSRF := httptest.NewRecorder()
	handler.ServeHTTP(recCSRF, reqCSRF)
	if recCSRF.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid CSRF token, got %d", recCSRF.Code)
	}
}
