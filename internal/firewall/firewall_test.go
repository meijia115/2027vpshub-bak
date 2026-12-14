package firewall

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/sys"
)

type mockRunner struct {
	calls []string
}

func (m *mockRunner) Run(_ context.Context, bin string, args ...string) (sys.CommandResult, error) {
	m.calls = append(m.calls, bin+" "+strings.Join(args, " "))
	return sys.CommandResult{}, nil
}

func (m *mockRunner) RunWithStdin(_ context.Context, _ string, bin string, args ...string) (sys.CommandResult, error) {
	m.calls = append(m.calls, "stdin:"+bin+" "+strings.Join(args, " "))
	return sys.CommandResult{}, nil
}

type fakePauser struct {
	paused bool
}

func (f *fakePauser) SetPaused(p bool) {
	f.paused = p
}

func newTestStore(t *testing.T) *db.Store {
	t.Helper()
	dir := t.TempDir()
	key, err := crypto.LoadOrCreateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	store, err := db.Open(filepath.Join(dir, "test.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestAntiLockoutGuardrails(t *testing.T) {
	store := newTestStore(t)
	_ = store.SetSetting(config.SettingPanelPort, "34567", false)
	if err := SeedSystemRules(store); err != nil {
		t.Fatal(err)
	}

	// Global DROP ALL must be rejected
	if _, err := ValidateAndNormalizeRule(store, Rule{
		Protocol: "tcp", PortSpec: "ALL", Action: "DROP", Enabled: true,
	}); err == nil {
		t.Fatal("expected anti-lockout error for DROP ALL")
	}

	// DROP SSH port must be rejected
	sshPort := sys.DetectSSHPort()
	if _, err := ValidateAndNormalizeRule(store, Rule{
		Protocol: "tcp", PortSpec: strings.TrimSpace(intToStr(sshPort)), Action: "DROP", Enabled: true,
	}); err == nil {
		t.Fatal("expected anti-lockout error for DROP SSH port")
	}

	// DROP panel port must be rejected
	if _, err := ValidateAndNormalizeRule(store, Rule{
		Protocol: "tcp", PortSpec: "34567", Action: "REJECT", Enabled: true,
	}); err == nil {
		t.Fatal("expected anti-lockout error for REJECT panel port")
	}

	// Deleting system-protected rule must be rejected
	rules, err := ListRules(store)
	if err != nil || len(rules) == 0 {
		t.Fatal("expected seeded system rules")
	}
	rm := NewRollbackManager(store, &mockRunner{})
	if _, err := DeleteRule(context.Background(), store, rm, rules[0].ID); err == nil {
		t.Fatal("expected error deleting is_system rule")
	}
}

func TestDeadManRollbackAndConfirm(t *testing.T) {
	store := newTestStore(t)
	runner := &mockRunner{}
	rm := NewRollbackManager(store, runner)
	rm.SetTimeoutForTest(60 * time.Millisecond)

	// 1. Unconfirmed rule expires and rolls back automatically
	snap1, err := CreateRule(context.Background(), store, rm, Rule{
		Protocol: "tcp", PortSpec: "8080", SourceCIDR: "0.0.0.0/0", IPVersion: "both", Action: "ACCEPT", Comment: "temp", Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateRule failed: %v", err)
	}
	if snap1.Status != "pending" {
		t.Fatalf("expected pending snapshot, got %s", snap1.Status)
	}

	time.Sleep(150 * time.Millisecond)

	var st1 string
	_ = store.DB().QueryRow(`SELECT status FROM firewall_snapshots WHERE token = ?`, snap1.Token).Scan(&st1)
	if st1 != "rolled_back" {
		t.Fatalf("expected rolled_back after timeout, got %s", st1)
	}

	rulesAfterRollback, _ := ListRules(store)
	for _, r := range rulesAfterRollback {
		if r.PortSpec == "8080" {
			t.Fatal("expected 8080 rule to be removed by dead-man rollback")
		}
	}

	// 2. Confirmed rule stays intact
	rm.SetTimeoutForTest(200 * time.Millisecond)
	snap2, err := CreateRule(context.Background(), store, rm, Rule{
		Protocol: "tcp", PortSpec: "9090", SourceCIDR: "0.0.0.0/0", IPVersion: "both", Action: "ACCEPT", Comment: "kept", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rm.Confirm(snap2.Token); err != nil {
		t.Fatalf("Confirm failed: %v", err)
	}
	time.Sleep(260 * time.Millisecond)

	var st2 string
	_ = store.DB().QueryRow(`SELECT status FROM firewall_snapshots WHERE token = ?`, snap2.Token).Scan(&st2)
	if st2 != "confirmed" {
		t.Fatalf("expected confirmed status to persist, got %s", st2)
	}
}

func TestTrafficRebootAccumulationAndCircuitTrip(t *testing.T) {
	store := newTestStore(t)
	runner := &mockRunner{}
	pauser := &fakePauser{}

	if err := SaveTrafficConfig(store, TrafficConfig{
		Enabled:      true,
		Iface:        "eth0",
		LimitGB:      100,
		ResetDay:     1,
		AutoShutdown: false,
	}); err != nil {
		t.Fatal(err)
	}

	const gb = int64(1024 * 1024 * 1024)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// Baseline sample
	st, err := SampleAndEvaluate(context.Background(), store, runner, pauser, "boot-1", 10*gb, now)
	if err != nil || st.AccumulatedTxBytes != 0 {
		t.Fatalf("unexpected baseline: st=%+v err=%v", st, err)
	}

	// +40 GB within same boot
	st, err = SampleAndEvaluate(context.Background(), store, runner, pauser, "boot-1", 50*gb, now.Add(time.Minute))
	if err != nil || st.AccumulatedTxBytes != 40*gb {
		t.Fatalf("expected 40GB accumulated, got %d err=%v", st.AccumulatedTxBytes, err)
	}

	// Reboot! boot_id changes and raw counter resets to 50 GB -> total 90 GB (triggers 80% + 90%)
	st, err = SampleAndEvaluate(context.Background(), store, runner, pauser, "boot-2", 50*gb, now.Add(2*time.Minute))
	if err != nil || st.AccumulatedTxBytes != 90*gb {
		t.Fatalf("expected 90GB across reboot, got %d err=%v", st.AccumulatedTxBytes, err)
	}
	if st.TrippedAt != nil || pauser.paused {
		t.Fatal("must not trip at 90%")
	}

	// +15 GB -> 105 GB >= 100 GB -> triggers non-destructive trip
	st, err = SampleAndEvaluate(context.Background(), store, runner, pauser, "boot-2", 65*gb, now.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if st.TrippedAt == nil || !pauser.paused {
		t.Fatalf("expected circuit breaker tripped and keepalive paused, st=%+v paused=%v", st, pauser.paused)
	}

	// Manual recovery unpauses keepalive and clears tripped_at
	if err := RecoverFromTrip(context.Background(), store, runner, pauser); err != nil {
		t.Fatal(err)
	}
	if pauser.paused {
		t.Fatal("expected keepalive unpaused after recovery")
	}
}

type mockXrayCircuitCtrl struct {
	suspendCalls int
	restoreCalls int
	suspendErr   error
	restoreErr   error
}

func (m *mockXrayCircuitCtrl) SuspendProxyKeepPassthrough(_ context.Context) error {
	m.suspendCalls++
	return m.suspendErr
}

func (m *mockXrayCircuitCtrl) RestoreFromSuspend(_ context.Context) error {
	m.restoreCalls++
	return m.restoreErr
}

func TestTrafficCircuitBreakerPreserves443Panel(t *testing.T) {
	store := newTestStore(t)
	runner := &mockRunner{}
	pauser := &fakePauser{}
	xrayCtrl := &mockXrayCircuitCtrl{}

	if err := store.SetSetting(config.SettingPanelMigrated443, "true", false); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrafficConfig(store, TrafficConfig{
		Enabled:      true,
		Iface:        "eth0",
		LimitGB:      100,
		ResetDay:     1,
		AutoShutdown: false,
	}); err != nil {
		t.Fatal(err)
	}

	const gb = int64(1024 * 1024 * 1024)
	now := time.Now().UTC()

	if _, err := SampleAndEvaluateWithController(context.Background(), store, runner, pauser, xrayCtrl, "boot-1", 0, now); err != nil {
		t.Fatal(err)
	}
	st, err := SampleAndEvaluateWithController(context.Background(), store, runner, pauser, xrayCtrl, "boot-1", 105*gb, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if st.TrippedAt == nil || xrayCtrl.suspendCalls != 1 {
		t.Fatalf("expected trip with 1 suspend call, got tripped=%v suspendCalls=%d", st.TrippedAt, xrayCtrl.suspendCalls)
	}

	foundPassthrough := false
	for _, svc := range st.TrippedServices {
		if svc == "xray_passthrough" {
			foundPassthrough = true
		}
	}
	if !foundPassthrough {
		t.Fatalf("expected xray_passthrough in tripped services, got %v", st.TrippedServices)
	}
	for _, c := range runner.calls {
		if strings.Contains(c, "systemctl stop xray") {
			t.Fatalf("must not call systemctl stop xray when 443 passthrough controller is active: %v", runner.calls)
		}
	}

	if err := RecoverFromTripWithOptions(context.Background(), store, runner, pauser, xrayCtrl, RecoverOptions{BypassCurrentMonth: true}); err != nil {
		t.Fatal(err)
	}
	if xrayCtrl.restoreCalls != 1 || pauser.paused {
		t.Fatalf("expected 1 restore call and unpaused keepalive, got restoreCalls=%d paused=%v", xrayCtrl.restoreCalls, pauser.paused)
	}
}

func TestTrafficRecoverPreventsImmediateRetrip(t *testing.T) {
	store := newTestStore(t)
	runner := &mockRunner{}
	pauser := &fakePauser{}
	xrayCtrl := &mockXrayCircuitCtrl{}

	if err := SaveTrafficConfig(store, TrafficConfig{
		Enabled:      true,
		Iface:        "eth0",
		LimitGB:      100,
		ResetDay:     1,
		AutoShutdown: true,
	}); err != nil {
		t.Fatal(err)
	}

	const gb = int64(1024 * 1024 * 1024)
	now := time.Now().UTC()

	if _, err := SampleAndEvaluateWithController(context.Background(), store, runner, pauser, xrayCtrl, "boot-1", 0, now); err != nil {
		t.Fatal(err)
	}
	st, err := SampleAndEvaluateWithController(context.Background(), store, runner, pauser, xrayCtrl, "boot-1", 105*gb, now.Add(time.Minute))
	if err != nil || st.TrippedAt == nil {
		t.Fatalf("expected initial trip, st=%+v err=%v", st, err)
	}

	if err := RecoverFromTripWithOptions(context.Background(), store, runner, pauser, xrayCtrl, RecoverOptions{BypassCurrentMonth: true}); err != nil {
		t.Fatal(err)
	}

	runner.calls = nil
	xrayCtrl.suspendCalls = 0

	// Sampling more traffic in the same month must NOT re-trip or poweroff.
	st, err = SampleAndEvaluateWithController(context.Background(), store, runner, pauser, xrayCtrl, "boot-1", 115*gb, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !st.OverrideActive || st.TrippedAt != nil || xrayCtrl.suspendCalls != 0 {
		t.Fatalf("expected override active and no re-trip, got override=%v tripped=%v suspendCalls=%d", st.OverrideActive, st.TrippedAt, xrayCtrl.suspendCalls)
	}
	for _, c := range runner.calls {
		if strings.Contains(c, "poweroff") {
			t.Fatalf("must not execute poweroff during current-month bypass: %v", runner.calls)
		}
	}

	// Raising LimitGB above accumulated usage in SaveTrafficConfig clears the override.
	if err := SaveTrafficConfig(store, TrafficConfig{
		Enabled:      true,
		Iface:        "eth0",
		LimitGB:      200,
		ResetDay:     1,
		AutoShutdown: false,
	}); err != nil {
		t.Fatal(err)
	}
	stRaised, err := GetTrafficStatus(store, now)
	if err != nil || stRaised.OverrideActive {
		t.Fatalf("expected override cleared after raising limit_gb to 200GB, got override=%v err=%v", stRaised.OverrideActive, err)
	}

	// Re-arm override for current month, then verify next month automatically resumes protection.
	if err := store.SetSetting(config.SettingTrafficOverrideMonth, ComputeMonthKey(now, 1), false); err != nil {
		t.Fatal(err)
	}
	nextMonth := time.Date(now.Year(), now.Month(), 15, 12, 0, 0, 0, time.UTC).AddDate(0, 1, 0)
	if _, err := SampleAndEvaluateWithController(context.Background(), store, runner, pauser, xrayCtrl, "boot-2", 0, nextMonth); err != nil {
		t.Fatal(err)
	}
	stNext, err := SampleAndEvaluateWithController(context.Background(), store, runner, pauser, xrayCtrl, "boot-2", 205*gb, nextMonth.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if stNext.OverrideActive || stNext.TrippedAt == nil || xrayCtrl.suspendCalls != 1 {
		t.Fatalf("expected circuit breaker to resume in next month, got override=%v tripped=%v suspendCalls=%d", stNext.OverrideActive, stNext.TrippedAt, xrayCtrl.suspendCalls)
	}
}

func TestTrafficInterfaceSwitchResetsBaseline(t *testing.T) {
	store := newTestStore(t)
	runner := &mockRunner{}
	pauser := &fakePauser{}

	if err := SaveTrafficConfig(store, TrafficConfig{
		Enabled:      true,
		Iface:        "eth0",
		LimitGB:      100,
		ResetDay:     1,
		AutoShutdown: false,
	}); err != nil {
		t.Fatal(err)
	}

	const gb = int64(1024 * 1024 * 1024)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	if _, err := SampleAndEvaluate(context.Background(), store, runner, pauser, "boot-1", 10*gb, now); err != nil {
		t.Fatal(err)
	}
	st, err := SampleAndEvaluate(context.Background(), store, runner, pauser, "boot-1", 30*gb, now.Add(time.Minute))
	if err != nil || st.AccumulatedTxBytes != 20*gb {
		t.Fatalf("expected 20GB on eth0, got %d err=%v", st.AccumulatedTxBytes, err)
	}

	// Switch monitored interface from eth0 to ens3.
	if err := SaveTrafficConfig(store, TrafficConfig{
		Enabled:      true,
		Iface:        "ens3",
		LimitGB:      100,
		ResetDay:     1,
		AutoShutdown: false,
	}); err != nil {
		t.Fatal(err)
	}

	// First sample on ens3 has a huge raw tx counter; accumulated bytes must NOT jump.
	st, err = SampleAndEvaluate(context.Background(), store, runner, pauser, "boot-1", 500*gb, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if st.AccumulatedTxBytes != 20*gb || st.Iface != "ens3" || st.LastRawTxBytes != 500*gb || st.TrippedAt != nil {
		t.Fatalf("unexpected state after iface switch: %+v", st)
	}

	// Subsequent traffic on ens3 accumulates normally from the new baseline.
	st, err = SampleAndEvaluate(context.Background(), store, runner, pauser, "boot-1", 505*gb, now.Add(3*time.Minute))
	if err != nil || st.AccumulatedTxBytes != 25*gb {
		t.Fatalf("expected 25GB after +5GB on ens3, got %d err=%v", st.AccumulatedTxBytes, err)
	}
}

func TestMigrated443DoesNotReopenTempPanelPort(t *testing.T) {
	store := newTestStore(t)
	runner := &mockRunner{}
	_ = store.SetSetting(config.SettingPanelPort, "34567", false)
	_ = store.SetSetting(config.SettingPanelMigrated443, "true", false)

	if err := SeedSystemRules(store); err != nil {
		t.Fatal(err)
	}
	rules, err := ListRules(store)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.PortSpec == "34567" {
			t.Fatalf("migrated 443 panel must not seed temp panel port 34567: %+v", r)
		}
	}

	if err := ApplyChains(context.Background(), store, runner); err != nil {
		t.Fatal(err)
	}
	for _, c := range runner.calls {
		if strings.Contains(c, "--dport 34567") {
			t.Fatalf("migrated 443 panel must not reopen temp panel port 34567 in iptables: %v", runner.calls)
		}
	}
}

func TestDeadManBlocksConcurrentPendingAndRecoversExpired(t *testing.T) {
	store := newTestStore(t)
	runner := &mockRunner{}
	rm := NewRollbackManager(store, runner)
	rm.SetTimeoutForTest(5 * time.Second)

	snap1, err := CreateRule(context.Background(), store, rm, Rule{
		Protocol: "tcp", PortSpec: "8080", SourceCIDR: "0.0.0.0/0", IPVersion: "both", Action: "ACCEPT", Comment: "first", Enabled: true,
	})
	if err != nil {
		t.Fatalf("first CreateRule failed: %v", err)
	}

	// Concurrent pending rule change must be rejected instead of silently confirming snap1.
	if _, err := CreateRule(context.Background(), store, rm, Rule{
		Protocol: "tcp", PortSpec: "9090", SourceCIDR: "0.0.0.0/0", IPVersion: "both", Action: "ACCEPT", Comment: "second", Enabled: true,
	}); err == nil || !strings.Contains(err.Error(), "待确认") {
		t.Fatalf("expected concurrent pending block error, got: %v", err)
	}

	rules, _ := ListRules(store)
	for _, r := range rules {
		if r.PortSpec == "9090" {
			t.Fatal("blocked concurrent rule 9090 must not be inserted")
		}
	}

	if err := rm.Confirm(snap1.Token); err != nil {
		t.Fatalf("Confirm snap1 failed: %v", err)
	}

	// Simulate an expired pending snapshot left over from a restart.
	baselineRules, err := ListRules(store)
	if err != nil {
		t.Fatal(err)
	}
	baselineJSON, err := json.Marshal(baselineRules)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec(`
		INSERT INTO firewall_rules (protocol, port_spec, source_cidr, ip_version, action, comment, is_system, enabled, sort_order)
		VALUES ('tcp', '7070', '0.0.0.0/0', 'both', 'ACCEPT', 'unconfirmed', 0, 1, 100)
	`); err != nil {
		t.Fatal(err)
	}
	expiredAt := time.Now().UTC().Add(-1 * time.Minute)
	if _, err := store.DB().Exec(`
		INSERT INTO firewall_snapshots (token, ipv4_rules_dump, ipv6_rules_dump, db_rules_json, status, expires_at)
		VALUES ('expired-tok-1', '', '', ?, 'pending', ?)
	`, string(baselineJSON), expiredAt); err != nil {
		t.Fatal(err)
	}

	// Also insert an unexpired pending snapshot to verify timer re-arming.
	unexpiredAt := time.Now().UTC().Add(80 * time.Millisecond)
	if _, err := store.DB().Exec(`
		INSERT INTO firewall_snapshots (token, ipv4_rules_dump, ipv6_rules_dump, db_rules_json, status, expires_at)
		VALUES ('unexpired-tok-2', '', '', ?, 'pending', ?)
	`, string(baselineJSON), unexpiredAt); err != nil {
		t.Fatal(err)
	}

	if err := rm.RecoverPendingSnapshots(context.Background()); err != nil {
		t.Fatalf("RecoverPendingSnapshots failed: %v", err)
	}

	var stExpired string
	_ = store.DB().QueryRow(`SELECT status FROM firewall_snapshots WHERE token = 'expired-tok-1'`).Scan(&stExpired)
	if stExpired != "rolled_back" {
		t.Fatalf("expected expired-tok-1 rolled_back immediately, got %s", stExpired)
	}

	rulesAfter, _ := ListRules(store)
	for _, r := range rulesAfter {
		if r.PortSpec == "7070" {
			t.Fatal("expected unconfirmed port 7070 removed by RecoverPendingSnapshots")
		}
	}

	time.Sleep(160 * time.Millisecond)
	var stUnexpired string
	_ = store.DB().QueryRow(`SELECT status FROM firewall_snapshots WHERE token = 'unexpired-tok-2'`).Scan(&stUnexpired)
	if stUnexpired != "rolled_back" {
		t.Fatalf("expected unexpired-tok-2 rolled_back after re-armed timer, got %s", stUnexpired)
	}
}

func intToStr(v int) string {
	if v == 0 {
		return "0"
	}
	neg := false
	if v < 0 {
		neg = true
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
