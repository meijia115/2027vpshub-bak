package keepalive

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/db"
)

func newTestEngine(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	paths := config.Paths{
		BaseDir:           dir,
		MasterKeyPath:     filepath.Join(dir, "master.key"),
		DBPath:            filepath.Join(dir, "test.db"),
		KeepaliveShotsDir: filepath.Join(dir, "shots"),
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
	return NewEngine(paths, store, nil)
}

func TestBugFix1_TurnstileIframeParamExtraction(t *testing.T) {
	src := "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile/if/ov2/av0/rcv0/0x4AAAAAAAbCdEfGhIjK/auto?cdata=xyz123&action=login"
	sk, cdata, action := ExtractTurnstileParams(src, "", "", "")
	if sk != "0x4AAAAAAAbCdEfGhIjK" || cdata != "xyz123" || action != "login" {
		t.Fatalf("unexpected Turnstile extraction: sk=%q cdata=%q action=%q", sk, cdata, action)
	}
}

func TestBugFix3_StrictLoginSuccessEvaluation(t *testing.T) {
	// Never treat merely leaving /login as success without configured indicators
	if ok, _ := EvaluateLoginSuccess("https://example.com/home", false, "", ""); ok {
		t.Fatal("expected failure when no success criteria configured")
	}

	// Blacklisted paths always fail even if keyword/selector match
	for _, badURL := range []string{
		"https://x10hosting.com/panel/challenge",
		"https://x10hosting.com/panel/captcha",
		"https://x10hosting.com/panel/suspended",
		"https://x10hosting.com/panel/error",
		"https://alwaysdata.com/2fa/verify",
	} {
		if ok, _ := EvaluateLoginSuccess(badURL, true, "panel", ".dashboard"); ok {
			t.Fatalf("expected blacklisted URL %s to fail", badURL)
		}
	}

	// AND logic when both SuccessURLKeyword and SuccessSelector are set
	if ok, _ := EvaluateLoginSuccess("https://x10hosting.com/panel", false, "/panel", ".dashboard"); ok {
		t.Fatal("expected failure when selector missing despite matching URL keyword")
	}
	if ok, _ := EvaluateLoginSuccess("https://x10hosting.com/other", true, "/panel", ".dashboard"); ok {
		t.Fatal("expected failure when URL keyword missing despite selector present")
	}
	if ok, reason := EvaluateLoginSuccess("https://x10hosting.com/panel", true, "/panel", ".dashboard"); !ok {
		t.Fatalf("expected success when both match, got: %s", reason)
	}
}

func TestBugFix4_BackoffScheduleAndManualIsolation(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	n1, st1, al1 := ComputeRetrySchedule(1, now)
	if n1 == nil || !n1.Equal(now.Add(1*time.Hour)) || st1 != "retrying" || al1 {
		t.Fatalf("unexpected failure #1 schedule: next=%v st=%s alert=%v", n1, st1, al1)
	}
	n2, st2, al2 := ComputeRetrySchedule(2, now)
	if n2 == nil || !n2.Equal(now.Add(6*time.Hour)) || st2 != "retrying" || al2 {
		t.Fatalf("unexpected failure #2 schedule: next=%v st=%s alert=%v", n2, st2, al2)
	}
	n3, st3, al3 := ComputeRetrySchedule(3, now)
	if n3 != nil || st3 != "paused_alert" || !al3 {
		t.Fatalf("unexpected failure #3 schedule: next=%v st=%s alert=%v", n3, st3, al3)
	}
	if BackoffDurationForFailure(3) != 24*time.Hour {
		t.Fatal("expected 24h escalation backoff")
	}

	// Verify DB next_run_at isolation when saving a site and updating last_run_at for manual runs
	eng := newTestEngine(t)
	scheduledNext := now.Add(7 * 24 * time.Hour)
	id, err := eng.SaveSite(SiteConfig{
		Name:              "alwaysdata",
		LoginURL:          "https://admin.alwaysdata.com/login/",
		Username:          "user",
		Password:          "pass",
		SuccessURLKeyword: "admin.alwaysdata.com",
		IntervalDays:      7,
		NextRunAt:         &scheduledNext,
		Enabled:           true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = eng.store.DB().Exec(`UPDATE keepalive_sites SET last_run_at = ? WHERE id = ?`, now, id)
	sites, err := eng.ListSites()
	if err != nil || len(sites) != 1 {
		t.Fatal(err)
	}
	if sites[0].NextRunAt == nil || !sites[0].NextRunAt.Equal(scheduledNext) {
		t.Fatalf("manual run timestamp update must not alter next_run_at: got %v want %v", sites[0].NextRunAt, scheduledNext)
	}
}

func TestBugFix6_HijackWriteFilterAndTOTPBoundaryWait(t *testing.T) {
	if !ShouldBlockWriteRequest("DELETE", "https://example.com/api/service/1") {
		t.Fatal("expected DELETE blocked")
	}
	if !ShouldBlockWriteRequest("PUT", "https://example.com/api/profile") {
		t.Fatal("expected PUT blocked")
	}
	if !ShouldBlockWriteRequest("POST", "https://example.com/account/delete-server") {
		t.Fatal("expected destructive POST blocked")
	}
	if ShouldBlockWriteRequest("POST", "https://example.com/api/graphql") {
		t.Fatal("expected benign SPA GraphQL POST allowed")
	}
	if ShouldBlockWriteRequest("GET", "https://example.com/panel") {
		t.Fatal("expected GET allowed")
	}

	// TOTP < 5s boundary wait test
	secret := "JBSWY3DPEHPK3PXP"
	// Unix 28 -> remaining = 2s (< 5s), must wait 3s into Unix 31
	curTime := time.Unix(1700000008, 0).UTC() // 1700000008 % 30 = 28 -> remaining = 2
	var slept time.Duration
	code, err := WaitAndGenerateTOTP(context.Background(), secret,
		func() time.Time { return curTime },
		func(_ context.Context, d time.Duration) error {
			slept = d
			curTime = curTime.Add(d)
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if slept != 3*time.Second {
		t.Fatalf("expected 3s rollover wait, got %v", slept)
	}
	expectedNextWindowCode, _, _ := crypto.GenerateTOTPAt(secret, time.Unix(1700000011, 0).UTC())
	if code != expectedNextWindowCode {
		t.Fatalf("expected next window TOTP %s, got %s", expectedNextWindowCode, code)
	}

	// Remaining >= 5s must NOT sleep
	slept = 0
	stableTime := time.Unix(1700000015, 0).UTC() // % 30 = 5 -> remaining = 25
	_, err = WaitAndGenerateTOTP(context.Background(), secret,
		func() time.Time { return stableTime },
		func(_ context.Context, d time.Duration) error {
			slept = d
			return nil
		})
	if err != nil || slept != 0 {
		t.Fatalf("expected zero sleep when remaining >= 5s, got %v err=%v", slept, err)
	}
}

func TestBugFix5_LocalHTTPSOCKS5BridgeWithAuth(t *testing.T) {
	// 1. Target HTTP server
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("proxied-ok"))
	}))
	defer targetSrv.Close()

	// 2. Minimal RFC 1928 + RFC 1929 mock SOCKS5 server requiring user1:pass1
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go handleMockSOCKS5(c)
		}
	}()

	bridge, httpProxyAddr, err := StartSOCKS5Bridge("socks5://user1:pass1@" + ln.Addr().String())
	if err != nil {
		t.Fatalf("StartSOCKS5Bridge failed: %v", err)
	}
	defer bridge.Close()

	proxyURL, _ := url.Parse(httpProxyAddr)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	resp, err := client.Get(targetSrv.URL)
	if err != nil {
		t.Fatalf("HTTP GET via SOCKS5 bridge failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "proxied-ok" {
		t.Fatalf("unexpected body through bridge: %q", string(body))
	}
}

func handleMockSOCKS5(c net.Conn) {
	defer c.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	// Require username/password auth (0x02)
	_, _ = c.Write([]byte{0x05, 0x02})

	var authHdr [2]byte
	if _, err := io.ReadFull(c, authHdr[:]); err != nil {
		return
	}
	uBuf := make([]byte, authHdr[1])
	_, _ = io.ReadFull(c, uBuf)
	var pLen [1]byte
	_, _ = io.ReadFull(c, pLen[:])
	pBuf := make([]byte, pLen[0])
	_, _ = io.ReadFull(c, pBuf)
	if string(uBuf) != "user1" || string(pBuf) != "pass1" {
		_, _ = c.Write([]byte{0x01, 0x01})
		return
	}
	_, _ = c.Write([]byte{0x01, 0x00})

	var reqHdr [4]byte
	if _, err := io.ReadFull(c, reqHdr[:]); err != nil {
		return
	}
	var targetHost string
	switch reqHdr[3] {
	case 0x01:
		var ip [4]byte
		_, _ = io.ReadFull(c, ip[:])
		targetHost = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		_, _ = io.ReadFull(c, l[:])
		d := make([]byte, l[0])
		_, _ = io.ReadFull(c, d)
		targetHost = string(d)
	default:
		return
	}
	var portBuf [2]byte
	_, _ = io.ReadFull(c, portBuf[:])
	port := binary.BigEndian.Uint16(portBuf[:])

	dst, err := net.Dial("tcp", net.JoinHostPort(targetHost, intToPortStr(int(port))))
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer dst.Close()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})

	go func() { _, _ = io.Copy(dst, c) }()
	_, _ = io.Copy(c, dst)
}

func intToPortStr(p int) string {
	var b [10]byte
	i := len(b)
	for p > 0 {
		i--
		b[i] = byte('0' + p%10)
		p /= 10
	}
	return string(b[i:])
}

func TestComputeRunTimeoutDynamic(t *testing.T) {
	if got := ComputeRunTimeout(30); got != 4*time.Minute {
		t.Fatalf("expected floor 4m for 30s browse, got %v", got)
	}
	if got := ComputeRunTimeout(600); got != 780*time.Second {
		t.Fatalf("expected 780s timeout for 600s browse, got %v", got)
	}
}

func TestComputeNextRunAtIntervalAndCron(t *testing.T) {
	now := time.Date(2026, 5, 10, 12, 30, 0, 0, time.UTC)

	// Zero jitter -> exact interval days
	exactNext, err := ComputeNextRunAt(SiteConfig{
		ScheduleMode:        "interval",
		IntervalDays:        10,
		IntervalJitterHours: 0,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	wantExact := now.Add(10 * 24 * time.Hour)
	if !exactNext.Equal(wantExact) {
		t.Fatalf("expected exact %v, got %v", wantExact, exactNext)
	}

	// With jitter -> bounded within [base - 6h, base + 6h]
	for i := 0; i < 10; i++ {
		next, err := ComputeNextRunAt(SiteConfig{
			ScheduleMode:        "interval",
			IntervalDays:        7,
			IntervalJitterHours: 6,
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		base := now.Add(7 * 24 * time.Hour)
		if next.Before(base.Add(-6*time.Hour)) || next.After(base.Add(6*time.Hour)) {
			t.Fatalf("jittered next_run_at %v out of ±6h bounds around %v", next, base)
		}
	}

	// Cron mode: 0 3 * * * from 12:30 UTC -> next day 03:00 UTC
	cronNext, err := ComputeNextRunAt(SiteConfig{
		ScheduleMode: "cron",
		CronExpr:     "0 3 * * *",
	}, now)
	if err != nil {
		t.Fatalf("cron next run failed: %v", err)
	}
	wantCron := time.Date(2026, 5, 11, 3, 0, 0, 0, time.UTC)
	if !cronNext.Equal(wantCron) {
		t.Fatalf("expected cron next run %v, got %v", wantCron, cronNext)
	}

	// Invalid cron rejected
	if _, err := ComputeNextRunAt(SiteConfig{ScheduleMode: "cron", CronExpr: "bad"}, now); err == nil {
		t.Fatal("expected error for invalid cron expression")
	}
}

func TestSaveSiteValidationAndLoadV2Fields(t *testing.T) {
	eng := newTestEngine(t)

	// Invalid browse range rejected
	if _, err := eng.SaveSite(SiteConfig{
		Name:             "bad-range",
		LoginURL:         "https://example.com/login",
		Username:         "user1",
		Password:         "secret123",
		BrowseMinSeconds: 60,
		BrowseMaxSeconds: 20,
	}); err == nil {
		t.Fatal("expected error when browse_max_seconds < browse_min_seconds")
	}

	id, err := eng.SaveSite(SiteConfig{
		Name:                "x10",
		Template:            "x10hosting",
		LoginURL:            "https://x10hosting.com/login",
		Username:            "user1",
		Password:            "secret123",
		BrowseMinSeconds:    20,
		BrowseMaxSeconds:    90,
		ScheduleMode:        "interval",
		IntervalDays:        10,
		IntervalJitterHours: 4,
		Enabled:             true,
	})
	if err != nil {
		t.Fatalf("SaveSite valid failed: %v", err)
	}

	sites, err := eng.ListSites()
	if err != nil || len(sites) != 1 {
		t.Fatalf("ListSites failed: err=%v len=%d", err, len(sites))
	}
	got := sites[0]
	if got.ID != id || got.BrowseMinSeconds != 20 || got.BrowseMaxSeconds != 90 || got.ScheduleMode != "interval" || got.IntervalJitterHours != 4 {
		t.Fatalf("unexpected persisted v2 keepalive fields: %+v", got)
	}
}
