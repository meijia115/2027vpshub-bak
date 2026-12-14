package firewall

import (
	"context"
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
