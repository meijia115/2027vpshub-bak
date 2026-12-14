package keepalive

import (
	"context"
	crand "crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/notify"
)

// LogPublisher emits real-time keepalive progress logs via SSE.
type LogPublisher func(eventType, topic, message string)

// RunLog represents one execution log row in keepalive_logs.
type RunLog struct {
	ID             int64     `json:"id"`
	SiteID         int64     `json:"site_id"`
	TriggerType    string    `json:"trigger_type"` // "scheduled", "retry", "manual"
	Status         string    `json:"status"`       // "success", "failed"
	StepReached    string    `json:"step_reached"`
	ErrorMessage   string    `json:"error_message"`
	ScreenshotPath string    `json:"screenshot_path"`
	HasScreenshot  bool      `json:"has_screenshot"`
	DurationMs     int64     `json:"duration_ms"`
	CreatedAt      time.Time `json:"created_at"`
}

// Engine schedules and executes keepalive tasks strictly serially (max 1 Chromium at a time).
type Engine struct {
	paths   config.Paths
	store   *db.Store
	publish LogPublisher

	runMu  sync.Mutex // guarantees strict serial single-Chromium execution
	paused atomic.Bool
}

// NewEngine constructs a keepalive Engine.
func NewEngine(paths config.Paths, store *db.Store, publish LogPublisher) *Engine {
	if publish == nil {
		publish = func(_, _, _ string) {}
	}
	return &Engine{
		paths:   paths,
		store:   store,
		publish: publish,
	}
}

// SetPaused pauses or resumes scheduled keepalive execution (used by traffic circuit breaker).
func (e *Engine) SetPaused(paused bool) {
	e.paused.Store(paused)
}

// IsPaused reports whether scheduled execution is currently paused.
func (e *Engine) IsPaused() bool {
	return e.paused.Load()
}

// IsChromiumInstalled checks whether host Chromium is available.
func IsChromiumInstalled() bool {
	return findChromiumBinary() != ""
}

// ComputeRetrySchedule implements Fix #4:
//   - Failure #1 -> +1h ("retrying", no alert)
//   - Failure #2 -> +6h ("retrying", no alert)
//   - Failure #3+ -> nil next_run_at ("paused_alert", send screenshot alert)
func ComputeRetrySchedule(newConsecutiveFailures int, now time.Time) (nextRun *time.Time, status string, shouldAlert bool) {
	u := now.UTC()
	switch {
	case newConsecutiveFailures <= 1:
		t := u.Add(1 * time.Hour)
		return &t, "retrying", false
	case newConsecutiveFailures == 2:
		t := u.Add(6 * time.Hour)
		return &t, "retrying", false
	default:
		// After 24h escalation threshold (3rd failure), pause high-frequency retries and alert admin
		return nil, "paused_alert", true
	}
}

// BackoffDurationForFailure exposes the 1h -> 6h -> 24h backoff progression cleanly.
func BackoffDurationForFailure(failureCount int) time.Duration {
	switch failureCount {
	case 1:
		return 1 * time.Hour
	case 2:
		return 6 * time.Hour
	default:
		return 24 * time.Hour
	}
}

// ListSites returns all keepalive sites with encrypted secrets masked.
func (e *Engine) ListSites() ([]SiteConfig, error) {
	rows, err := e.store.DB().Query(`
		SELECT id, name, template, login_url, username, password_enc, totp_secret_enc,
		       totp_submit_selector, captcha_type, captcha_provider, captcha_api_key_enc,
		       proxy_url_enc, extra_selectors_json, success_url_keyword, success_selector,
		       browse_urls_json, browse_min_seconds, browse_max_seconds, schedule_mode,
		       interval_days, interval_jitter_hours, cron_expr,
		       consecutive_failures, next_run_at, last_run_at, last_status, enabled, created_at, updated_at
		FROM keepalive_sites
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SiteConfig
	for rows.Next() {
		s, sErr := scanKeepaliveSite(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// GetSiteTimeout computes a safe outer timeout for running siteID.
func (e *Engine) GetSiteTimeout(siteID int64) time.Duration {
	var maxSec int
	if err := e.store.DB().QueryRow(`SELECT browse_max_seconds FROM keepalive_sites WHERE id = ?`, siteID).Scan(&maxSec); err != nil {
		maxSec = 45
	}
	return ComputeRunTimeout(maxSec) + 30*time.Second
}

// ComputeNextRunAt computes the next scheduled execution timestamp in UTC based on interval+jitter or cron.
func ComputeNextRunAt(site SiteConfig, now time.Time) (time.Time, error) {
	u := now.UTC()
	mode := strings.ToLower(strings.TrimSpace(site.ScheduleMode))
	if mode == "cron" {
		return computeNextCronRun(site.CronExpr, u)
	}

	days := site.IntervalDays
	if days <= 0 {
		days = 7
	}
	base := u.Add(time.Duration(days) * 24 * time.Hour)
	jitterH := site.IntervalJitterHours
	if jitterH <= 0 {
		return base, nil
	}
	if jitterH > 24 {
		jitterH = 24
	}
	maxJitterMins := int64(jitterH * 60)
	span := maxJitterMins*2 + 1
	offsetMins := int64(0)
	if n, err := crand.Int(crand.Reader, big.NewInt(span)); err == nil {
		offsetMins = n.Int64() - maxJitterMins
	}
	next := base.Add(time.Duration(offsetMins) * time.Minute)
	minAllowed := u.Add(1 * time.Hour)
	if next.Before(minAllowed) {
		next = minAllowed
	}
	return next, nil
}

func computeNextCronRun(expr string, after time.Time) (time.Time, error) {
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return time.Time{}, errors.New("Cron 表达式必须为标准 5 段格式（分 时 日 月 周）")
	}
	mins, err := parseCronFieldSet(fields[0], 0, 59)
	if err != nil {
		return time.Time{}, fmt.Errorf("Cron 分钟字段无效: %w", err)
	}
	hours, err := parseCronFieldSet(fields[1], 0, 23)
	if err != nil {
		return time.Time{}, fmt.Errorf("Cron 小时字段无效: %w", err)
	}
	doms, err := parseCronFieldSet(fields[2], 1, 31)
	if err != nil {
		return time.Time{}, fmt.Errorf("Cron 日期字段无效: %w", err)
	}
	months, err := parseCronFieldSet(fields[3], 1, 12)
	if err != nil {
		return time.Time{}, fmt.Errorf("Cron 月份字段无效: %w", err)
	}
	dows, err := parseCronFieldSet(fields[4], 0, 6)
	if err != nil {
		return time.Time{}, fmt.Errorf("Cron 星期字段无效: %w", err)
	}

	start := after.UTC().Truncate(time.Minute).Add(time.Minute)
	startDay := time.Date(start.Year(), start.Month(), start.Day(), 0, 0, 0, 0, time.UTC)

	for dayOffset := 0; dayOffset <= 400; dayOffset++ {
		day := startDay.AddDate(0, 0, dayOffset)
		if !months[int(day.Month())] {
			continue
		}
		domMatch := doms[day.Day()]
		dowMatch := dows[int(day.Weekday())]
		if fields[2] != "*" && fields[4] != "*" {
			if !domMatch && !dowMatch {
				continue
			}
		} else if !domMatch || !dowMatch {
			continue
		}

		for h := 0; h < 24; h++ {
			if !hours[h] {
				continue
			}
			for m := 0; m < 60; m++ {
				if !mins[m] {
					continue
				}
				cand := time.Date(day.Year(), day.Month(), day.Day(), h, m, 0, 0, time.UTC)
				if !cand.Before(start) {
					return cand, nil
				}
			}
		}
	}
	return time.Time{}, errors.New("Cron 表达式在未来 400 天内无有效触发时间")
}

func parseCronFieldSet(field string, minVal, maxVal int) (map[int]bool, error) {
	set := make(map[int]bool)
	for _, part := range strings.Split(strings.TrimSpace(field), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("空字段 %q", field)
		}
		step := 1
		base := part
		if strings.Contains(part, "/") {
			halves := strings.SplitN(part, "/", 2)
			base = strings.TrimSpace(halves[0])
			s, err := strconv.Atoi(strings.TrimSpace(halves[1]))
			if err != nil || s <= 0 {
				return nil, fmt.Errorf("无效步长 %q", part)
			}
			step = s
		}
		rangeStart, rangeEnd := minVal, maxVal
		if base != "*" {
			if strings.Contains(base, "-") {
				bounds := strings.SplitN(base, "-", 2)
				a, e1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
				b, e2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
				if e1 != nil || e2 != nil || a < minVal || b > maxVal || a > b {
					return nil, fmt.Errorf("无效范围 %q", part)
				}
				rangeStart, rangeEnd = a, b
			} else {
				v, err := strconv.Atoi(base)
				if err != nil || v < minVal || v > maxVal {
					return nil, fmt.Errorf("无效数值 %q", part)
				}
				rangeStart = v
				if strings.Contains(part, "/") {
					rangeEnd = maxVal
				} else {
					rangeEnd = v
				}
			}
		}
		for v := rangeStart; v <= rangeEnd; v += step {
			set[v] = true
		}
	}
	if len(set) == 0 {
		return nil, fmt.Errorf("字段 %q 未匹配任何有效值", field)
	}
	return set, nil
}

// SaveSite creates or updates a keepalive site, preserving encrypted secrets when omitted on edit.
func (e *Engine) SaveSite(req SiteConfig) (int64, error) {
	req.Name = strings.TrimSpace(req.Name)
	req.LoginURL = strings.TrimSpace(req.LoginURL)
	req.Username = strings.TrimSpace(req.Username)
	if req.Name == "" || req.LoginURL == "" || req.Username == "" {
		return 0, errors.New("站点名称、登录地址与用户名不能为空")
	}
	if req.IntervalDays <= 0 {
		req.IntervalDays = 7
	}
	if req.BrowseMinSeconds == 0 && req.BrowseMaxSeconds == 0 {
		req.BrowseMinSeconds = 15
		req.BrowseMaxSeconds = 45
	}
	if req.BrowseMinSeconds < 5 || req.BrowseMinSeconds > 1800 {
		return 0, errors.New("最短浏览停留时间必须在 5 到 1800 秒之间")
	}
	if req.BrowseMaxSeconds < 5 || req.BrowseMaxSeconds > 3600 {
		return 0, errors.New("最长浏览停留时间必须在 5 到 3600 秒之间")
	}
	if req.BrowseMaxSeconds < req.BrowseMinSeconds {
		return 0, errors.New("最长浏览停留时间不能小于最短浏览停留时间")
	}
	req.ScheduleMode = strings.ToLower(strings.TrimSpace(req.ScheduleMode))
	if req.ScheduleMode == "" {
		req.ScheduleMode = "interval"
	}
	if req.ScheduleMode != "interval" && req.ScheduleMode != "cron" {
		return 0, errors.New("调度模式仅支持 interval 或 cron")
	}
	if req.IntervalJitterHours < 0 || req.IntervalJitterHours > 24 {
		return 0, errors.New("随机抖动小时数必须在 0 到 24 小时之间")
	}
	req.CronExpr = strings.TrimSpace(req.CronExpr)
	if req.ScheduleMode == "cron" {
		if _, err := computeNextCronRun(req.CronExpr, time.Now().UTC()); err != nil {
			return 0, err
		}
	}
	if req.Template == "" {
		req.Template = "custom"
	}
	if req.CaptchaType == "" {
		req.CaptchaType = "none"
	}
	if req.CaptchaProvider == "" {
		req.CaptchaProvider = "none"
	}

	selBytes, _ := json.Marshal(req.ExtraSelectors)
	browseBytes, _ := json.Marshal(req.BrowseURLs)

	if req.ID == 0 {
		if req.Password == "" {
			return 0, errors.New("新建保活站点必须填写登录密码")
		}
		pwdEnc, err := e.store.Encrypt(req.Password)
		if err != nil {
			return 0, err
		}
		totpEnc, err := encryptOptional(e.store, req.TOTPSecret)
		if err != nil {
			return 0, err
		}
		keyEnc, err := encryptOptional(e.store, req.CaptchaAPIKey)
		if err != nil {
			return 0, err
		}
		proxyEnc, err := encryptOptional(e.store, req.ProxyURL)
		if err != nil {
			return 0, err
		}
		var nextRun time.Time
		if req.NextRunAt != nil {
			nextRun = req.NextRunAt.UTC()
		} else {
			nextRun, err = ComputeNextRunAt(req, time.Now().UTC())
			if err != nil {
				return 0, err
			}
		}

		res, err := e.store.DB().Exec(`
			INSERT INTO keepalive_sites (
				name, template, login_url, username, password_enc, totp_secret_enc,
				totp_submit_selector, captcha_type, captcha_provider, captcha_api_key_enc,
				proxy_url_enc, extra_selectors_json, success_url_keyword, success_selector,
				browse_urls_json, browse_min_seconds, browse_max_seconds, schedule_mode,
				interval_days, interval_jitter_hours, cron_expr, next_run_at, last_status, enabled
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
		`, req.Name, req.Template, req.LoginURL, req.Username, pwdEnc, totpEnc,
			req.TOTPSubmitSelector, req.CaptchaType, req.CaptchaProvider, keyEnc,
			proxyEnc, string(selBytes), req.SuccessURLKeyword, req.SuccessSelector,
			string(browseBytes), req.BrowseMinSeconds, req.BrowseMaxSeconds, req.ScheduleMode,
			req.IntervalDays, req.IntervalJitterHours, req.CronExpr, nextRun, boolInt(req.Enabled))
		if err != nil {
			return 0, err
		}
		return res.LastInsertId()
	}

	// Update existing site while preserving blank encrypted fields
	var oldPwdEnc, oldTotpEnc, oldKeyEnc, oldProxyEnc string
	var oldSchedMode, oldCronExpr string
	var oldDays, oldJitter int
	var oldNextRun sql.NullTime
	err := e.store.DB().QueryRow(`
		SELECT password_enc, totp_secret_enc, captcha_api_key_enc, proxy_url_enc,
		       schedule_mode, interval_days, interval_jitter_hours, cron_expr, next_run_at
		FROM keepalive_sites WHERE id = ?
	`, req.ID).Scan(&oldPwdEnc, &oldTotpEnc, &oldKeyEnc, &oldProxyEnc,
		&oldSchedMode, &oldDays, &oldJitter, &oldCronExpr, &oldNextRun)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, errors.New("保活站点不存在")
	}
	if err != nil {
		return 0, err
	}

	pwdEnc := oldPwdEnc
	if req.Password != "" {
		pwdEnc, err = e.store.Encrypt(req.Password)
		if err != nil {
			return 0, err
		}
	}
	totpEnc := oldTotpEnc
	if req.TOTPSecret != "" {
		totpEnc, err = e.store.Encrypt(req.TOTPSecret)
		if err != nil {
			return 0, err
		}
	}
	keyEnc := oldKeyEnc
	if req.CaptchaAPIKey != "" {
		keyEnc, err = e.store.Encrypt(req.CaptchaAPIKey)
		if err != nil {
			return 0, err
		}
	}
	proxyEnc := oldProxyEnc
	if req.ProxyURL != "" {
		proxyEnc, err = e.store.Encrypt(req.ProxyURL)
		if err != nil {
			return 0, err
		}
	}

	var nextRunVal any
	if oldNextRun.Valid {
		t := oldNextRun.Time
		nextRunVal = t
	}
	if req.NextRunAt != nil {
		nextRunVal = req.NextRunAt.UTC()
	} else if oldSchedMode != req.ScheduleMode || oldDays != req.IntervalDays || oldJitter != req.IntervalJitterHours || oldCronExpr != req.CronExpr {
		if nr, cErr := ComputeNextRunAt(req, time.Now().UTC()); cErr == nil {
			nextRunVal = nr
		}
	}

	_, err = e.store.DB().Exec(`
		UPDATE keepalive_sites
		SET name = ?, template = ?, login_url = ?, username = ?, password_enc = ?,
		    totp_secret_enc = ?, totp_submit_selector = ?, captcha_type = ?, captcha_provider = ?,
		    captcha_api_key_enc = ?, proxy_url_enc = ?, extra_selectors_json = ?,
		    success_url_keyword = ?, success_selector = ?, browse_urls_json = ?,
		    browse_min_seconds = ?, browse_max_seconds = ?, schedule_mode = ?,
		    interval_days = ?, interval_jitter_hours = ?, cron_expr = ?, next_run_at = ?,
		    enabled = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, req.Name, req.Template, req.LoginURL, req.Username, pwdEnc,
		totpEnc, req.TOTPSubmitSelector, req.CaptchaType, req.CaptchaProvider,
		keyEnc, proxyEnc, string(selBytes),
		req.SuccessURLKeyword, req.SuccessSelector, string(browseBytes),
		req.BrowseMinSeconds, req.BrowseMaxSeconds, req.ScheduleMode,
		req.IntervalDays, req.IntervalJitterHours, req.CronExpr, nextRunVal,
		boolInt(req.Enabled), req.ID)
	return req.ID, err
}

// DeleteSite removes a keepalive site and its logs.
func (e *Engine) DeleteSite(id int64) error {
	_, err := e.store.DB().Exec(`DELETE FROM keepalive_sites WHERE id = ?`, id)
	return err
}

// ListLogs returns recent keepalive execution logs (optionally filtered by siteID).
func (e *Engine) ListLogs(siteID int64, limit int) ([]RunLog, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var rows *sql.Rows
	var err error
	if siteID > 0 {
		rows, err = e.store.DB().Query(`
			SELECT id, site_id, trigger_type, status, step_reached, error_message, screenshot_path, duration_ms, created_at
			FROM keepalive_logs WHERE site_id = ? ORDER BY id DESC LIMIT ?
		`, siteID, limit)
	} else {
		rows, err = e.store.DB().Query(`
			SELECT id, site_id, trigger_type, status, step_reached, error_message, screenshot_path, duration_ms, created_at
			FROM keepalive_logs ORDER BY id DESC LIMIT ?
		`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var logs []RunLog
	for rows.Next() {
		var l RunLog
		if err := rows.Scan(&l.ID, &l.SiteID, &l.TriggerType, &l.Status, &l.StepReached,
			&l.ErrorMessage, &l.ScreenshotPath, &l.DurationMs, &l.CreatedAt); err != nil {
			return nil, err
		}
		if l.ScreenshotPath != "" {
			if _, sErr := os.Stat(l.ScreenshotPath); sErr == nil {
				l.HasScreenshot = true
			}
		}
		logs = append(logs, l)
	}
	return logs, rows.Err()
}

// GetLogScreenshot reads a failure screenshot PNG safely after validating ownership.
func (e *Engine) GetLogScreenshot(logID int64) ([]byte, error) {
	var shotPath string
	err := e.store.DB().QueryRow(`SELECT screenshot_path FROM keepalive_logs WHERE id = ?`, logID).Scan(&shotPath)
	if errors.Is(err, sql.ErrNoRows) || shotPath == "" {
		return nil, errors.New("截图不存在")
	}
	if err != nil {
		return nil, err
	}
	shotDir := e.paths.KeepaliveShotsDir
	if shotDir == "" {
		shotDir = "/var/lib/vps-hub/keepalive-shots"
	}
	cleanShot := filepath.Clean(shotPath)
	cleanDir := filepath.Clean(shotDir)
	if !strings.HasPrefix(cleanShot, cleanDir+string(os.PathSeparator)) {
		return nil, errors.New("非法截图路径")
	}
	return os.ReadFile(cleanShot)
}

// RunSite executes siteID under strict serial mutex, honoring Fix #4 manual isolation.
func (e *Engine) RunSite(ctx context.Context, siteID int64, triggerType string) error {
	e.runMu.Lock()
	defer e.runMu.Unlock()

	site, err := e.loadDecryptedSite(siteID)
	if err != nil {
		return err
	}
	if site == nil {
		return errors.New("保活站点不存在")
	}

	topic := fmt.Sprintf("site-%d", site.ID)
	logFn := func(msg string) {
		e.publish("keepalive_log", topic, fmt.Sprintf("[%s] %s", site.Name, msg))
	}

	start := time.Now()
	step, shotPath, runErr := ExecuteKeepaliveRun(ctx, e.paths, *site, logFn)
	durMs := time.Since(start).Milliseconds()

	now := time.Now().UTC()
	statusStr := "success"
	errMsg := ""
	if runErr != nil {
		statusStr = "failed"
		errMsg = runErr.Error()
		logFn("执行失败: " + errMsg)
	} else {
		logFn(fmt.Sprintf("执行成功 (耗时 %d ms)", durMs))
	}

	_, _ = e.store.DB().Exec(`
		INSERT INTO keepalive_logs (site_id, trigger_type, status, step_reached, error_message, screenshot_path, duration_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, site.ID, triggerType, statusStr, step, errMsg, shotPath, durMs)

	// Fix #4: Manual test NEVER modifies scheduled next_run_at or consecutive_failures!
	if triggerType == "manual" {
		_, _ = e.store.DB().Exec(`
			UPDATE keepalive_sites SET last_run_at = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?
		`, now, site.ID)
		return runErr
	}

	if runErr == nil {
		nextRun, nErr := ComputeNextRunAt(*site, now)
		if nErr != nil {
			nextRun = now.Add(time.Duration(site.IntervalDays) * 24 * time.Hour)
		}
		_, _ = e.store.DB().Exec(`
			UPDATE keepalive_sites
			SET consecutive_failures = 0, last_run_at = ?, next_run_at = ?, last_status = 'success', updated_at = CURRENT_TIMESTAMP
			WHERE id = ?
		`, now, nextRun, site.ID)
		return nil
	}

	newFailCount := site.ConsecutiveFailures + 1
	nextRun, newStatus, shouldAlert := ComputeRetrySchedule(newFailCount, now)
	_, _ = e.store.DB().Exec(`
		UPDATE keepalive_sites
		SET consecutive_failures = ?, last_run_at = ?, next_run_at = ?, last_status = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, newFailCount, now, nextRun, newStatus, site.ID)

	if shouldAlert {
		e.sendFailureScreenshotEmail(ctx, *site, step, errMsg, shotPath)
	}
	return runErr
}

// RunDueScheduledSites executes due enabled sites sequentially using backoff retries.
func (e *Engine) RunDueScheduledSites(ctx context.Context) {
	if e.IsPaused() {
		return
	}
	now := time.Now().UTC()
	rows, err := e.store.DB().Query(`
		SELECT id, consecutive_failures
		FROM keepalive_sites
		WHERE enabled = 1 AND last_status != 'paused_alert' AND (next_run_at IS NULL OR next_run_at <= ?)
		ORDER BY next_run_at ASC, id ASC
	`, now)
	if err != nil {
		return
	}
	type dueItem struct {
		id       int64
		failures int
	}
	var due []dueItem
	for rows.Next() {
		var it dueItem
		if rows.Scan(&it.id, &it.failures) == nil {
			due = append(due, it)
		}
	}
	_ = rows.Close()

	for _, item := range due {
		if ctx.Err() != nil || e.IsPaused() {
			return
		}
		trig := "scheduled"
		if item.failures > 0 {
			trig = "retry"
		}
		_ = e.RunSite(ctx, item.id, trig)
	}
}

// StartScheduler starts the 1-minute keepalive polling ticker until ctx is cancelled.
func (e *Engine) StartScheduler(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if IsChromiumInstalled() {
					e.RunDueScheduledSites(ctx)
				}
			}
		}
	}()
}

func (e *Engine) sendFailureScreenshotEmail(ctx context.Context, site SiteConfig, step, reason, shotPath string) {
	smtpCfg, err := notify.LoadSMTPConfig(e.store)
	if err != nil || !smtpCfg.Enabled {
		return
	}
	var images []notify.InlineImage
	cid := ""
	if shotPath != "" {
		if data, rErr := os.ReadFile(shotPath); rErr == nil && len(data) > 0 {
			cid = "keepalive-fail-shot"
			images = append(images, notify.InlineImage{
				CID:         cid,
				Filename:    filepath.Base(shotPath),
				ContentType: "image/png",
				Data:        data,
			})
		}
	}
	html := notify.RenderKeepaliveFailureEmail(site.Name, site.LoginURL, step, reason, cid)
	_ = notify.Send(ctx, smtpCfg, notify.Message{
		Subject:      fmt.Sprintf("[VPS Hub] 网站保活连续失败告警: %s", site.Name),
		HTMLBody:     html,
		InlineImages: images,
	})
}

func (e *Engine) loadDecryptedSite(id int64) (*SiteConfig, error) {
	row := e.store.DB().QueryRow(`
		SELECT id, name, template, login_url, username, password_enc, totp_secret_enc,
		       totp_submit_selector, captcha_type, captcha_provider, captcha_api_key_enc,
		       proxy_url_enc, extra_selectors_json, success_url_keyword, success_selector,
		       browse_urls_json, browse_min_seconds, browse_max_seconds, schedule_mode,
		       interval_days, interval_jitter_hours, cron_expr,
		       consecutive_failures, next_run_at, last_run_at, last_status, enabled, created_at, updated_at
		FROM keepalive_sites WHERE id = ?
	`, id)

	var (
		s                                                      SiteConfig
		pwdEnc, totpEnc, keyEnc, proxyEnc, selJSON, browseJSON string
		nextRun, lastRun                                       sql.NullTime
		enabledInt                                             int
	)
	err := row.Scan(&s.ID, &s.Name, &s.Template, &s.LoginURL, &s.Username, &pwdEnc, &totpEnc,
		&s.TOTPSubmitSelector, &s.CaptchaType, &s.CaptchaProvider, &keyEnc,
		&proxyEnc, &selJSON, &s.SuccessURLKeyword, &s.SuccessSelector,
		&browseJSON, &s.BrowseMinSeconds, &s.BrowseMaxSeconds, &s.ScheduleMode,
		&s.IntervalDays, &s.IntervalJitterHours, &s.CronExpr,
		&s.ConsecutiveFailures, &nextRun, &lastRun, &s.LastStatus, &enabledInt, &s.CreatedAt, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s.Enabled = enabledInt == 1
	if nextRun.Valid {
		t := nextRun.Time
		s.NextRunAt = &t
	}
	if lastRun.Valid {
		t := lastRun.Time
		s.LastRunAt = &t
	}
	_ = json.Unmarshal([]byte(selJSON), &s.ExtraSelectors)
	_ = json.Unmarshal([]byte(browseJSON), &s.BrowseURLs)

	if pwdEnc != "" {
		s.Password, _ = e.store.Decrypt(pwdEnc)
		s.HasPassword = true
	}
	if totpEnc != "" {
		s.TOTPSecret, _ = e.store.Decrypt(totpEnc)
		s.HasTOTPSecret = true
	}
	if keyEnc != "" {
		s.CaptchaAPIKey, _ = e.store.Decrypt(keyEnc)
		s.HasCaptchaAPIKey = true
	}
	if proxyEnc != "" {
		s.ProxyURL, _ = e.store.Decrypt(proxyEnc)
		s.HasProxyURL = true
	}
	return &s, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanKeepaliveSite(r rowScanner) (SiteConfig, error) {
	var (
		s                                                      SiteConfig
		pwdEnc, totpEnc, keyEnc, proxyEnc, selJSON, browseJSON string
		nextRun, lastRun                                       sql.NullTime
		enabledInt                                             int
	)
	err := r.Scan(&s.ID, &s.Name, &s.Template, &s.LoginURL, &s.Username, &pwdEnc, &totpEnc,
		&s.TOTPSubmitSelector, &s.CaptchaType, &s.CaptchaProvider, &keyEnc,
		&proxyEnc, &selJSON, &s.SuccessURLKeyword, &s.SuccessSelector,
		&browseJSON, &s.BrowseMinSeconds, &s.BrowseMaxSeconds, &s.ScheduleMode,
		&s.IntervalDays, &s.IntervalJitterHours, &s.CronExpr,
		&s.ConsecutiveFailures, &nextRun, &lastRun, &s.LastStatus, &enabledInt, &s.CreatedAt, &s.UpdatedAt)
	if err != nil {
		return s, err
	}
	s.Enabled = enabledInt == 1
	s.HasPassword = pwdEnc != ""
	s.HasTOTPSecret = totpEnc != ""
	s.HasCaptchaAPIKey = keyEnc != ""
	s.HasProxyURL = proxyEnc != ""
	if nextRun.Valid {
		t := nextRun.Time
		s.NextRunAt = &t
	}
	if lastRun.Valid {
		t := lastRun.Time
		s.LastRunAt = &t
	}
	_ = json.Unmarshal([]byte(selJSON), &s.ExtraSelectors)
	_ = json.Unmarshal([]byte(browseJSON), &s.BrowseURLs)
	return s, nil
}

func encryptOptional(store *db.Store, plain string) (string, error) {
	plain = strings.TrimSpace(plain)
	if plain == "" {
		return "", nil
	}
	return store.Encrypt(plain)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
