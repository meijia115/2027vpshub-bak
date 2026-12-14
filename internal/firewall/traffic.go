package firewall

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/notify"
	"github.com/meijia115/2027vpshub/internal/sys"
)

// TrafficConfig holds user-configured monthly outbound circuit-breaker parameters.
type TrafficConfig struct {
	Enabled      bool   `json:"enabled"`
	Iface        string `json:"iface"`
	LimitGB      int64  `json:"limit_gb"`
	ResetDay     int    `json:"reset_day"`
	AutoShutdown bool   `json:"auto_shutdown"`
}

// TrafficStatus combines monthly usage counters, alert/trip timestamps, and active config.
type TrafficStatus struct {
	MonthKey           string                 `json:"month_key"`
	Iface              string                 `json:"iface"`
	LastBootID         string                 `json:"last_boot_id"`
	LastRawTxBytes     int64                  `json:"last_raw_tx_bytes"`
	AccumulatedTxBytes int64                  `json:"accumulated_tx_bytes"`
	AccumulatedGB      float64                `json:"accumulated_gb"`
	LimitBytes         int64                  `json:"limit_bytes"`
	Percent            float64                `json:"percent"`
	Warn80SentAt       *time.Time             `json:"warn80_sent_at"`
	Warn90SentAt       *time.Time             `json:"warn90_sent_at"`
	TrippedAt          *time.Time             `json:"tripped_at"`
	TrippedServices    []string               `json:"tripped_services"`
	Config             TrafficConfig          `json:"config"`
	Interfaces         []sys.NetworkInterface `json:"interfaces,omitempty"`
}

// KeepalivePauser pauses/resumes the keepalive scheduler cleanly during circuit-breaker events.
type KeepalivePauser interface {
	SetPaused(paused bool)
}

// GetTrafficConfig loads monthly traffic breaker settings from SQLite settings.
func GetTrafficConfig(store *db.Store) TrafficConfig {
	enStr, _ := store.GetSettingOrDefault(config.SettingTrafficEnabled, "false")
	iface, _ := store.GetSettingOrDefault(config.SettingTrafficIface, "")
	if iface == "" {
		iface = sys.DetectDefaultInterface()
	}
	limitStr, _ := store.GetSettingOrDefault(config.SettingTrafficLimitGB, "180")
	limitGB, err := strconv.ParseInt(limitStr, 10, 64)
	if err != nil || limitGB <= 0 {
		limitGB = 180
	}
	resetStr, _ := store.GetSettingOrDefault(config.SettingTrafficResetDay, "1")
	resetDay, err := strconv.Atoi(resetStr)
	if err != nil || resetDay < 1 || resetDay > 28 {
		resetDay = 1
	}
	shutStr, _ := store.GetSettingOrDefault(config.SettingTrafficAutoShutdown, "false")

	return TrafficConfig{
		Enabled:      enStr == "true" || enStr == "1",
		Iface:        iface,
		LimitGB:      limitGB,
		ResetDay:     resetDay,
		AutoShutdown: shutStr == "true" || shutStr == "1",
	}
}

// SaveTrafficConfig persists monthly traffic circuit-breaker settings.
func SaveTrafficConfig(store *db.Store, cfg TrafficConfig) error {
	if cfg.LimitGB <= 0 {
		cfg.LimitGB = 180
	}
	if cfg.ResetDay < 1 || cfg.ResetDay > 28 {
		cfg.ResetDay = 1
	}
	cfg.Iface = strings.TrimSpace(cfg.Iface)
	if cfg.Iface == "" {
		cfg.Iface = sys.DetectDefaultInterface()
	}
	pairs := []struct {
		k, v string
	}{
		{config.SettingTrafficEnabled, strconv.FormatBool(cfg.Enabled)},
		{config.SettingTrafficIface, cfg.Iface},
		{config.SettingTrafficLimitGB, strconv.FormatInt(cfg.LimitGB, 10)},
		{config.SettingTrafficResetDay, strconv.Itoa(cfg.ResetDay)},
		{config.SettingTrafficAutoShutdown, strconv.FormatBool(cfg.AutoShutdown)},
	}
	for _, p := range pairs {
		if err := store.SetSetting(p.k, p.v, false); err != nil {
			return err
		}
	}
	return nil
}

// ComputeMonthKey computes the active billing month key (YYYY-MM) given resetDay (1-28).
func ComputeMonthKey(now time.Time, resetDay int) string {
	if resetDay < 1 || resetDay > 28 {
		resetDay = 1
	}
	u := now.UTC()
	if u.Day() >= resetDay {
		return u.Format("2006-01")
	}
	prev := time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -1, 0)
	return prev.Format("2006-01")
}

// CalculateTxDelta computes outbound byte delta across reboots using boot_id and monotonic tx_bytes.
func CalculateTxDelta(prevBootID, curBootID string, prevRaw, curRaw int64) int64 {
	if curRaw < 0 {
		return 0
	}
	if prevBootID != "" && curBootID != "" && prevBootID != curBootID {
		return curRaw
	}
	if curRaw >= prevRaw {
		return curRaw - prevRaw
	}
	return curRaw
}

// GetTrafficStatus returns the current billing month's accumulated usage and breaker state.
func GetTrafficStatus(store *db.Store, now time.Time) (TrafficStatus, error) {
	cfg := GetTrafficConfig(store)
	monthKey := ComputeMonthKey(now, cfg.ResetDay)
	st := TrafficStatus{
		MonthKey:   monthKey,
		Iface:      cfg.Iface,
		LimitBytes: cfg.LimitGB * 1024 * 1024 * 1024,
		Config:     cfg,
	}

	var warn80, warn90, tripped sql.NullTime
	var svcJSON string
	err := store.DB().QueryRow(`
		SELECT iface, last_boot_id, last_raw_tx_bytes, accumulated_tx_bytes,
		       warn80_sent_at, warn90_sent_at, tripped_at, tripped_services_json
		FROM traffic_monthly WHERE month_key = ?
	`, monthKey).Scan(&st.Iface, &st.LastBootID, &st.LastRawTxBytes, &st.AccumulatedTxBytes,
		&warn80, &warn90, &tripped, &svcJSON)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return st, err
	}
	if err == nil {
		if warn80.Valid {
			t := warn80.Time
			st.Warn80SentAt = &t
		}
		if warn90.Valid {
			t := warn90.Time
			st.Warn90SentAt = &t
		}
		if tripped.Valid {
			t := tripped.Time
			st.TrippedAt = &t
		}
		_ = json.Unmarshal([]byte(svcJSON), &st.TrippedServices)
	}
	st.AccumulatedGB = float64(st.AccumulatedTxBytes) / (1024 * 1024 * 1024)
	if st.LimitBytes > 0 {
		st.Percent = (float64(st.AccumulatedTxBytes) / float64(st.LimitBytes)) * 100
	}
	return st, nil
}

// SampleAndEvaluate records rawTxBytes for curBootID, evaluates 80%/90%/100% thresholds,
// and triggers non-destructive circuit breaking when enabled.
func SampleAndEvaluate(ctx context.Context, store *db.Store, runner sys.Runner, pauser KeepalivePauser, curBootID string, curRawTx int64, now time.Time) (TrafficStatus, error) {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	cfg := GetTrafficConfig(store)
	monthKey := ComputeMonthKey(now, cfg.ResetDay)

	var prevIface, prevBootID, svcJSON string
	var prevRaw, prevAcc int64
	var warn80, warn90, tripped sql.NullTime
	err := store.DB().QueryRow(`
		SELECT iface, last_boot_id, last_raw_tx_bytes, accumulated_tx_bytes,
		       warn80_sent_at, warn90_sent_at, tripped_at, tripped_services_json
		FROM traffic_monthly WHERE month_key = ?
	`, monthKey).Scan(&prevIface, &prevBootID, &prevRaw, &prevAcc, &warn80, &warn90, &tripped, &svcJSON)

	var newAcc int64
	if errors.Is(err, sql.ErrNoRows) {
		// First sample for this month: establish baseline without counting pre-panel boot bytes
		newAcc = 0
		_, insErr := store.DB().Exec(`
			INSERT INTO traffic_monthly (month_key, iface, last_boot_id, last_raw_tx_bytes, accumulated_tx_bytes, updated_at)
			VALUES (?, ?, ?, ?, 0, ?)
		`, monthKey, cfg.Iface, curBootID, curRawTx, now.UTC())
		if insErr != nil {
			return TrafficStatus{}, insErr
		}
	} else if err != nil {
		return TrafficStatus{}, err
	} else {
		delta := CalculateTxDelta(prevBootID, curBootID, prevRaw, curRawTx)
		newAcc = prevAcc + delta
		_, updErr := store.DB().Exec(`
			UPDATE traffic_monthly
			SET iface = ?, last_boot_id = ?, last_raw_tx_bytes = ?, accumulated_tx_bytes = ?, updated_at = ?
			WHERE month_key = ?
		`, cfg.Iface, curBootID, curRawTx, newAcc, now.UTC(), monthKey)
		if updErr != nil {
			return TrafficStatus{}, updErr
		}
	}

	limitBytes := cfg.LimitGB * 1024 * 1024 * 1024
	if cfg.Enabled && limitBytes > 0 {
		pct := (float64(newAcc) / float64(limitBytes)) * 100
		if pct >= 80 && !warn80.Valid {
			sendTrafficAlert(ctx, store, 80, newAcc, cfg.LimitGB, "达到 80% 预警线")
			_, _ = store.DB().Exec(`UPDATE traffic_monthly SET warn80_sent_at = ? WHERE month_key = ?`, now.UTC(), monthKey)
		}
		if pct >= 90 && !warn90.Valid {
			sendTrafficAlert(ctx, store, 90, newAcc, cfg.LimitGB, "达到 90% 高危预警线")
			_, _ = store.DB().Exec(`UPDATE traffic_monthly SET warn90_sent_at = ? WHERE month_key = ?`, now.UTC(), monthKey)
		}
		if pct >= 100 && !tripped.Valid {
			trippedSvcs := executeNonDestructiveTrip(ctx, store, runner, pauser)
			svcsRaw, _ := json.Marshal(trippedSvcs)
			_, _ = store.DB().Exec(`
				UPDATE traffic_monthly
				SET tripped_at = ?, tripped_services_json = ?
				WHERE month_key = ?
			`, now.UTC(), string(svcsRaw), monthKey)
			_ = store.AddAuditLog("system", "traffic_circuit_trip", monthKey,
				fmt.Sprintf("acc=%d limit=%dGB stopped=%v", newAcc, cfg.LimitGB, trippedSvcs), "127.0.0.1", "ok")
			sendTrafficAlert(ctx, store, 100, newAcc, cfg.LimitGB,
				fmt.Sprintf("已触发非破坏性熔断，暂停服务: %v（SSH 与控制面板保持在线）", trippedSvcs))

			if cfg.AutoShutdown {
				_, _ = runner.Run(ctx, "systemctl", "poweroff")
			}
		}
	}

	return GetTrafficStatus(store, now)
}

// RecoverFromTrip clears tripped state and restarts services previously paused by the circuit breaker.
func RecoverFromTrip(ctx context.Context, store *db.Store, runner sys.Runner, pauser KeepalivePauser) error {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	cfg := GetTrafficConfig(store)
	monthKey := ComputeMonthKey(time.Now().UTC(), cfg.ResetDay)

	var svcJSON string
	err := store.DB().QueryRow(`SELECT tripped_services_json FROM traffic_monthly WHERE month_key = ?`, monthKey).Scan(&svcJSON)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var svcs []string
	_ = json.Unmarshal([]byte(svcJSON), &svcs)

	sd := sys.NewSystemdManager(runner)
	for _, s := range svcs {
		switch s {
		case "xray", "hysteria-server", "dae":
			_ = sd.Start(ctx, s)
		case "keepalive":
			if pauser != nil {
				pauser.SetPaused(false)
			}
		}
	}
	_, err = store.DB().Exec(`
		UPDATE traffic_monthly SET tripped_at = NULL, tripped_services_json = '[]', updated_at = CURRENT_TIMESTAMP
		WHERE month_key = ?
	`, monthKey)
	_ = store.AddAuditLog("admin", "traffic_circuit_recover", monthKey, "manually recovered services", "127.0.0.1", "ok")
	return err
}

// StartTrafficMonitor polls sysfs tx_bytes every minute until ctx is cancelled.
func StartTrafficMonitor(ctx context.Context, store *db.Store, runner sys.Runner, pauser KeepalivePauser) {
	go func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cfg := GetTrafficConfig(store)
				if cfg.Iface == "" {
					continue
				}
				txBytes, err := sys.GetIfaceTxBytes(cfg.Iface)
				if err != nil {
					continue
				}
				bootID := sys.GetBootID()
				pCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
				_, _ = SampleAndEvaluate(pCtx, store, runner, pauser, bootID, txBytes, time.Now().UTC())
				cancel()
			}
		}
	}()
}

func executeNonDestructiveTrip(ctx context.Context, _ *db.Store, runner sys.Runner, pauser KeepalivePauser) []string {
	sd := sys.NewSystemdManager(runner)
	var stopped []string
	for _, unit := range []string{"xray", "hysteria-server", "dae"} {
		if st := sd.Status(ctx, unit); st.ActiveState == "active" {
			if err := sd.Stop(ctx, unit); err == nil {
				stopped = append(stopped, unit)
			}
		}
	}
	if pauser != nil {
		pauser.SetPaused(true)
		stopped = append(stopped, "keepalive")
	}
	return stopped
}

func sendTrafficAlert(ctx context.Context, store *db.Store, pct int, accBytes, limitGB int64, statusNote string) {
	smtpCfg, err := notify.LoadSMTPConfig(store)
	if err != nil || !smtpCfg.Enabled {
		return
	}
	accGB := float64(accBytes) / (1024 * 1024 * 1024)
	badge := "TRAFFIC WARN"
	color := "#F59E0B"
	if pct >= 100 {
		badge = "CIRCUIT TRIPPED"
		color = "#EF4444"
	}
	html := notify.RenderAlertEmail(
		fmt.Sprintf("月出站流量阈值通知 (%d%%)", pct),
		badge,
		color,
		statusNote,
		fmt.Sprintf("本月累计出站: %.2f GB / 阈值上限: %d GB (%d%%)", accGB, limitGB, pct),
	)
	_ = notify.Send(ctx, smtpCfg, notify.Message{
		Subject:  fmt.Sprintf("[VPS Hub] 月出站流量达到 %d%% (%.2f / %d GB)", pct, accGB, limitGB),
		HTMLBody: html,
	})
}
