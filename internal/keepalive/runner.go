package keepalive

import (
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/input"
	"github.com/go-rod/rod/lib/proto"
	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/crypto"
)

// SiteSelectors defines DOM CSS selectors used during automated login and optional 2FA.
type SiteSelectors struct {
	TwoStep            bool   `json:"two_step"`
	UsernameSelector   string `json:"username_selector"`
	NextButtonSelector string `json:"next_button_selector"`
	PasswordSelector   string `json:"password_selector"`
	SubmitSelector     string `json:"submit_selector"`
	TOTPInputSelector  string `json:"totp_input_selector"`
}

// SiteConfig represents a keepalive site configuration (decrypted in memory for runner).
type SiteConfig struct {
	ID                  int64         `json:"id"`
	Name                string        `json:"name"`
	Template            string        `json:"template"` // "x10hosting", "alwaysdata", "custom"
	LoginURL            string        `json:"login_url"`
	Username            string        `json:"username"`
	Password            string        `json:"password,omitempty"`
	HasPassword         bool          `json:"has_password"`
	TOTPSecret          string        `json:"totp_secret,omitempty"`
	HasTOTPSecret       bool          `json:"has_totp_secret"`
	TOTPSubmitSelector  string        `json:"totp_submit_selector"`
	CaptchaType         string        `json:"captcha_type"`     // "none", "recaptcha_v2", "turnstile", "hcaptcha"
	CaptchaProvider     string        `json:"captcha_provider"` // "none", "2captcha", "capsolver"
	CaptchaAPIKey       string        `json:"captcha_api_key,omitempty"`
	HasCaptchaAPIKey    bool          `json:"has_captcha_api_key"`
	ProxyURL            string        `json:"proxy_url,omitempty"`
	HasProxyURL         bool          `json:"has_proxy_url"`
	ExtraSelectors      SiteSelectors `json:"extra_selectors"`
	SuccessURLKeyword   string        `json:"success_url_keyword"`
	SuccessSelector     string        `json:"success_selector"`
	BrowseURLs          []string      `json:"browse_urls"`
	BrowseMinSeconds    int           `json:"browse_min_seconds"`
	BrowseMaxSeconds    int           `json:"browse_max_seconds"`
	ScheduleMode        string        `json:"schedule_mode"` // "interval" or "cron"
	IntervalDays        int           `json:"interval_days"`
	IntervalJitterHours int           `json:"interval_jitter_hours"`
	CronExpr            string        `json:"cron_expr"`
	ConsecutiveFailures int           `json:"consecutive_failures"`
	NextRunAt           *time.Time    `json:"next_run_at"`
	LastRunAt           *time.Time    `json:"last_run_at"`
	LastStatus          string        `json:"last_status"`
	Enabled             bool          `json:"enabled"`
	CreatedAt           time.Time     `json:"created_at"`
	UpdatedAt           time.Time     `json:"updated_at"`
}

// SiteTemplate describes a pre-configured hosting panel preset.
type SiteTemplate struct {
	ID                string        `json:"id"`
	Name              string        `json:"name"`
	LoginURL          string        `json:"login_url"`
	CaptchaType       string        `json:"captcha_type"`
	Selectors         SiteSelectors `json:"selectors"`
	TOTPSubmitSel     string        `json:"totp_submit_selector"`
	SuccessURLKeyword string        `json:"success_url_keyword"`
	SuccessSelector   string        `json:"success_selector"`
	BrowseURLs        []string      `json:"browse_urls"`
	IntervalDays      int           `json:"interval_days"`
}

// BuiltinTemplates returns official presets for x10Hosting and Alwaysdata.
func BuiltinTemplates() []SiteTemplate {
	return []SiteTemplate{
		{
			ID:          "x10hosting",
			Name:        "x10Hosting (两步登录 + reCAPTCHA v2)",
			LoginURL:    "https://x10hosting.com/login",
			CaptchaType: "recaptcha_v2",
			Selectors: SiteSelectors{
				TwoStep:            true,
				UsernameSelector:   `input[name="email"], input[type="email"], #email`,
				NextButtonSelector: `button[type="submit"], input[type="submit"]`,
				PasswordSelector:   `input[name="password"], input[type="password"], #password`,
				SubmitSelector:     `button[type="submit"], input[type="submit"]`,
			},
			SuccessURLKeyword: "/panel",
			SuccessSelector:   `a[href*="logout"], .services-list, .dashboard`,
			BrowseURLs:        []string{"https://x10hosting.com/panel"},
			IntervalDays:      14,
		},
		{
			ID:          "alwaysdata",
			Name:        "Alwaysdata (单步登录 + 可选 TOTP 2FA)",
			LoginURL:    "https://admin.alwaysdata.com/login/",
			CaptchaType: "none",
			Selectors: SiteSelectors{
				TwoStep:           false,
				UsernameSelector:  `#id_login, input[name="login"]`,
				PasswordSelector:  `#id_password, input[name="password"]`,
				SubmitSelector:    `button[type="submit"], input[type="submit"]`,
				TOTPInputSelector: `#id_code, input[name="code"], input[name="otp"]`,
			},
			TOTPSubmitSel:     `button[type="submit"], input[type="submit"]`,
			SuccessURLKeyword: "admin.alwaysdata.com",
			SuccessSelector:   `a[href*="logout"], .account-menu, #menu`,
			BrowseURLs:        []string{"https://admin.alwaysdata.com/"},
			IntervalDays:      30,
		},
	}
}

var blockedFailureURLTokens = []string{
	"/challenge",
	"/captcha",
	"/suspended",
	"/error",
	"/2fa",
}

var dangerousPostKeywords = []string{
	"delete", "remove", "destroy", "terminate", "cancel", "suspend",
	"reset", "password", "logout", "signout", "revoke", "billing",
	"checkout", "pay", "upgrade", "downgrade", "close-account",
}

// ShouldBlockWriteRequest enforces Fix #6: block DELETE/PUT/PATCH and high-risk POST mutations
// while allowing normal SPA heartbeats and read-only GraphQL/XHR queries.
func ShouldBlockWriteRequest(method, rawURL string) bool {
	m := strings.ToUpper(strings.TrimSpace(method))
	switch m {
	case "DELETE", "PUT", "PATCH":
		return true
	case "POST":
		u, err := url.Parse(rawURL)
		target := strings.ToLower(rawURL)
		if err == nil {
			target = strings.ToLower(u.Path + "?" + u.RawQuery)
		}
		for _, kw := range dangerousPostKeywords {
			if strings.Contains(target, kw) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// EvaluateLoginSuccess enforces Fix #3: strict blacklist & AND-logic when both URL keyword
// and DOM selector are configured. Never treats absence of /login alone as success.
func EvaluateLoginSuccess(currentURL string, hasSuccessSelector bool, urlKeyword, selector string) (bool, string) {
	lowerURL := strings.ToLower(strings.TrimSpace(currentURL))
	if lowerURL == "" {
		return false, "当前页面 URL 为空"
	}
	for _, bad := range blockedFailureURLTokens {
		if strings.Contains(lowerURL, bad) {
			return false, fmt.Sprintf("命中异常阻断路径 %s (%s)", bad, currentURL)
		}
	}

	kw := strings.ToLower(strings.TrimSpace(urlKeyword))
	sel := strings.TrimSpace(selector)
	if kw == "" && sel == "" {
		return false, "未配置 SuccessURLKeyword 或 SuccessSelector 判定条件"
	}

	if kw != "" && !strings.Contains(lowerURL, kw) {
		return false, fmt.Sprintf("URL %s 未匹配成功关键词 %q", currentURL, urlKeyword)
	}
	if sel != "" && !hasSuccessSelector {
		return false, fmt.Sprintf("页面未检测到成功标志元素 %q", selector)
	}
	return true, ""
}

// WaitAndGenerateTOTP enforces Fix #6: if remaining seconds in the 30s TOTP window < 5s,
// waits until the next window begins before generating the 6-digit code.
func WaitAndGenerateTOTP(ctx context.Context, secret string, nowFn func() time.Time, sleepFn func(context.Context, time.Duration) error) (string, error) {
	if nowFn == nil {
		nowFn = time.Now
	}
	if sleepFn == nil {
		sleepFn = sleepWithContext
	}
	code, remaining, err := crypto.GenerateTOTPAt(secret, nowFn().UTC())
	if err != nil {
		return "", err
	}
	if remaining < 5 {
		waitDur := time.Duration(remaining+1) * time.Second
		if err := sleepFn(ctx, waitDur); err != nil {
			return "", err
		}
		code, _, err = crypto.GenerateTOTPAt(secret, nowFn().UTC())
		if err != nil {
			return "", err
		}
	}
	return code, nil
}

// ComputeRunTimeout calculates dynamic execution timeout to avoid killing long human-browse sessions.
func ComputeRunTimeout(browseMaxSeconds int) time.Duration {
	minDur := 4 * time.Minute
	calc := time.Duration(browseMaxSeconds+180) * time.Second
	if calc > minDur {
		return calc
	}
	return minDur
}

// ExecuteKeepaliveRun performs one isolated Chromium login + human-like read-only browse for site.
func ExecuteKeepaliveRun(ctx context.Context, paths config.Paths, site SiteConfig, logFn func(string)) (stepReached string, screenshotPath string, err error) {
	if logFn == nil {
		logFn = func(string) {}
	}
	minBrowse, maxBrowse := normalizeBrowseRange(site.BrowseMinSeconds, site.BrowseMaxSeconds)
	runCtx, cancel := context.WithTimeout(ctx, ComputeRunTimeout(maxBrowse))
	defer cancel()

	stepReached = "launch_browser"
	logFn("正在启动隔离 Chromium (Setpgid + OOMScoreAdjust=500)...")
	bs, err := LaunchIsolatedBrowser(runCtx, site.ProxyURL)
	if err != nil {
		return stepReached, "", err
	}
	defer bs.Close()

	page := bs.Page

	captureFailShot := func(stage string) string {
		shotDir := paths.KeepaliveShotsDir
		if shotDir == "" {
			shotDir = "/var/lib/vps-hub/keepalive-shots"
		}
		_ = os.MkdirAll(shotDir, 0750)
		fn := fmt.Sprintf("fail_site%d_%d.png", site.ID, time.Now().UTC().Unix())
		fullPath := filepath.Join(shotDir, fn)
		data, sErr := page.Screenshot(true, nil)
		if sErr == nil && len(data) > 0 {
			_ = os.WriteFile(fullPath, data, 0640)
			pruneOldScreenshots(shotDir, 50)
			logFn(fmt.Sprintf("[%s] 已保存故障全页截图: %s", stage, fn))
			return fullPath
		}
		return ""
	}

	stepReached = "navigate_login"
	logFn("访问登录页: " + site.LoginURL)
	if err := page.Navigate(site.LoginURL); err != nil {
		return stepReached, captureFailShot(stepReached), fmt.Errorf("打开登录页失败: %w", err)
	}
	_ = page.WaitLoad()
	_ = sleepWithContext(runCtx, 1500*time.Millisecond)

	// Fix #1: Solve captcha on Step 1 if present (supports two-step login Step 1)
	if err := handlePageCaptcha(runCtx, page, site, "step1", logFn); err != nil {
		return "captcha_step1", captureFailShot("captcha_step1"), err
	}

	stepReached = "fill_username"
	userSel := site.ExtraSelectors.UsernameSelector
	if userSel == "" {
		userSel = `input[type="email"], input[name="username"], input[name="login"], input[name="email"]`
	}
	logFn("输入账号（原生 CDP Input）...")
	if err := cdpInputElement(runCtx, page, userSel, site.Username); err != nil {
		return stepReached, captureFailShot(stepReached), fmt.Errorf("填写账号失败: %w", err)
	}

	if site.ExtraSelectors.TwoStep {
		stepReached = "submit_step1"
		nextSel := site.ExtraSelectors.NextButtonSelector
		if nextSel == "" {
			nextSel = site.ExtraSelectors.SubmitSelector
		}
		if nextSel == "" {
			nextSel = `button[type="submit"], input[type="submit"]`
		}
		logFn("提交两步登录第一阶段...")
		if err := cdpClickElement(runCtx, page, nextSel); err != nil {
			return stepReached, captureFailShot(stepReached), fmt.Errorf("点击下一步失败: %w", err)
		}
		_ = sleepWithContext(runCtx, 2500*time.Millisecond)
		_ = page.WaitLoad()

		// Fix #1: Also detect & solve captcha on Step 2 (password page)
		if err := handlePageCaptcha(runCtx, page, site, "step2", logFn); err != nil {
			return "captcha_step2", captureFailShot("captcha_step2"), err
		}
	}

	stepReached = "fill_password"
	pwdSel := site.ExtraSelectors.PasswordSelector
	if pwdSel == "" {
		pwdSel = `input[type="password"], input[name="password"]`
	}
	logFn("输入密码（原生 CDP Input）...")
	if err := cdpInputElement(runCtx, page, pwdSel, site.Password); err != nil {
		return stepReached, captureFailShot(stepReached), fmt.Errorf("填写密码失败: %w", err)
	}

	// Re-check captcha on single-step forms right before submit
	if !site.ExtraSelectors.TwoStep {
		if err := handlePageCaptcha(runCtx, page, site, "login", logFn); err != nil {
			return "captcha_login", captureFailShot("captcha_login"), err
		}
	}

	stepReached = "submit_login"
	subSel := site.ExtraSelectors.SubmitSelector
	if subSel == "" {
		subSel = `button[type="submit"], input[type="submit"]`
	}
	logFn("提交登录表单...")
	if err := cdpClickElement(runCtx, page, subSel); err != nil {
		// Fallback: press Enter via native CDP keyboard
		if kErr := page.Keyboard.Type(input.Enter); kErr != nil {
			return stepReached, captureFailShot(stepReached), fmt.Errorf("提交登录失败: %w", err)
		}
	}
	_ = sleepWithContext(runCtx, 3500*time.Millisecond)
	_ = page.WaitLoad()

	// Optional TOTP 2FA stage (Fix #6: <5s boundary wait + independent totp_submit_selector)
	if strings.TrimSpace(site.TOTPSecret) != "" {
		totpInputSel := site.ExtraSelectors.TOTPInputSelector
		if totpInputSel == "" {
			totpInputSel = `input[name="otp"], input[name="code"], input[name="totp"], input[autocomplete="one-time-code"]`
		}
		if has, _, _ := page.Has(totpInputSel); has {
			stepReached = "totp_2fa"
			logFn("检测到 2FA 输入框，正在计算 TOTP（含 <5s 周期保护）...")
			code, tErr := WaitAndGenerateTOTP(runCtx, site.TOTPSecret, time.Now, sleepWithContext)
			if tErr != nil {
				return stepReached, captureFailShot(stepReached), fmt.Errorf("生成 TOTP 失败: %w", tErr)
			}
			if err := cdpInputElement(runCtx, page, totpInputSel, code); err != nil {
				return stepReached, captureFailShot(stepReached), fmt.Errorf("输入 2FA 验证码失败: %w", err)
			}
			totpBtn := strings.TrimSpace(site.TOTPSubmitSelector)
			if totpBtn == "" {
				totpBtn = subSel
			}
			if err := cdpClickElement(runCtx, page, totpBtn); err != nil {
				_ = page.Keyboard.Type(input.Enter)
			}
			_ = sleepWithContext(runCtx, 3500*time.Millisecond)
			_ = page.WaitLoad()
		}
	}

	stepReached = "verify_login"
	info, _ := page.Info()
	curURL := ""
	if info != nil {
		curURL = info.URL
	}
	hasSel := false
	if strings.TrimSpace(site.SuccessSelector) != "" {
		hasSel, _, _ = page.Has(site.SuccessSelector)
	}
	ok, reason := EvaluateLoginSuccess(curURL, hasSel, site.SuccessURLKeyword, site.SuccessSelector)
	if !ok {
		return stepReached, captureFailShot(stepReached), errors.New(reason)
	}
	logFn("登录校验通过: " + curURL)

	// Human-like read-only browsing with HijackRequests blocking all destructive write mutations
	stepReached = "readonly_browse"
	router := page.HijackRequests()
	_ = router.Add("*", "", func(h *rod.Hijack) {
		if ShouldBlockWriteRequest(h.Request.Method(), h.Request.URL().String()) {
			_ = h.Response.Fail(proto.NetworkErrorReasonAborted)
			return
		}
		h.ContinueRequest(&proto.FetchContinueRequest{})
	})
	go router.Run()
	defer func() { _ = router.Stop() }()

	for _, u := range site.BrowseURLs {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		logFn("打开巡检页面: " + u)
		if navErr := page.Navigate(u); navErr == nil {
			_ = page.WaitLoad()
			_ = sleepWithContext(runCtx, 1200*time.Millisecond)
		}
	}

	dwellSec := cryptoRandRangeInt(minBrowse, maxBrowse)
	logFn(fmt.Sprintf("登录成功，开始拟人随机浏览（本次随机停留 %d 秒，配置范围 %d-%d 秒）...", dwellSec, minBrowse, maxBrowse))

	actualSec, scrollCount, mouseCount, browseErr := performHumanBrowse(runCtx, page, dwellSec)
	if browseErr != nil {
		return stepReached, captureFailShot(stepReached), browseErr
	}
	summary := fmt.Sprintf("拟人浏览完成：实际停留 %d 秒，平滑滚动 %d 次，鼠标移动 %d 次", actualSec, scrollCount, mouseCount)
	logFn(summary)

	stepReached = fmt.Sprintf("completed (%ds · 滚动%d次 · 移动%d次)", actualSec, scrollCount, mouseCount)
	return stepReached, "", nil
}

func normalizeBrowseRange(minSec, maxSec int) (int, int) {
	if minSec <= 0 && maxSec <= 0 {
		return 15, 45
	}
	if minSec < 5 {
		minSec = 5
	}
	if maxSec < minSec {
		maxSec = minSec
	}
	return minSec, maxSec
}

func cryptoRandRangeInt(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	span := int64(maxVal - minVal + 1)
	n, err := crand.Int(crand.Reader, big.NewInt(span))
	if err != nil {
		return minVal
	}
	return minVal + int(n.Int64())
}

func performHumanBrowse(ctx context.Context, page *rod.Page, dwellSec int) (actualSec int, scrollCount int, mouseCount int, err error) {
	start := time.Now()
	deadline := start.Add(time.Duration(dwellSec) * time.Second)

	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return int(time.Since(start).Seconds()), scrollCount, mouseCount, ctx.Err()
		}

		// Read current viewport and scroll position safely
		vw, vh := 1366, 900
		scrollY, maxScroll := 0, 800
		if evalRes, eErr := page.Eval(`() => ({
			y: Math.round(window.scrollY || 0),
			maxY: Math.max(0, Math.round((document.documentElement.scrollHeight || 0) - (window.innerHeight || 900))),
			vw: Math.round(window.innerWidth || 1366),
			vh: Math.round(window.innerHeight || 900)
		})`); eErr == nil && evalRes != nil {
			if v := evalRes.Value.Get("vw").Int(); v > 200 {
				vw = v
			}
			if v := evalRes.Value.Get("vh").Int(); v > 200 {
				vh = v
			}
			scrollY = evalRes.Value.Get("y").Int()
			maxScroll = evalRes.Value.Get("maxY").Int()
		}

		// Smooth human-like reading scroll
		if maxScroll > 80 && scrollY >= maxScroll-40 {
			_, _ = page.Eval(`() => { window.scrollTo({ top: 0, behavior: 'smooth' }); }`)
			scrollCount++
		} else {
			delta := cryptoRandRangeInt(120, 420)
			if scrollY > 180 && cryptoRandRangeInt(1, 100) <= 20 {
				delta = -cryptoRandRangeInt(60, 140)
			}
			_, _ = page.Eval(`(dy) => { window.scrollBy({ top: dy, behavior: 'smooth' }); }`, delta)
			scrollCount++
		}

		// Multi-point segmented mouse movement inside safe viewport bounds
		segments := cryptoRandRangeInt(2, 3)
		for s := 0; s < segments; s++ {
			if ctx.Err() != nil {
				return int(time.Since(start).Seconds()), scrollCount, mouseCount, ctx.Err()
			}
			x := float64(cryptoRandRangeInt(60, maxInt(120, vw-60)))
			y := float64(cryptoRandRangeInt(60, maxInt(120, vh-60)))
			steps := cryptoRandRangeInt(5, 12)
			_ = page.Mouse.MoveLinear(proto.NewPoint(x, y), steps)
			mouseCount++
			_ = sleepWithContext(ctx, time.Duration(cryptoRandRangeInt(80, 240))*time.Millisecond)
		}

		// Pause 2-6 seconds (capped by remaining dwell deadline)
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		waitDur := time.Duration(cryptoRandRangeInt(2000, 6000)) * time.Millisecond
		if waitDur > rem {
			waitDur = rem
		}
		if sErr := sleepWithContext(ctx, waitDur); sErr != nil {
			return int(time.Since(start).Seconds()), scrollCount, mouseCount, sErr
		}
	}
	return int(time.Since(start).Round(time.Second).Seconds()), scrollCount, mouseCount, nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func handlePageCaptcha(ctx context.Context, page *rod.Page, site SiteConfig, stage string, logFn func(string)) error {
	ch, err := DetectCaptchaOnPage(page, site.CaptchaType)
	if err != nil || ch == nil {
		return nil
	}
	logFn(fmt.Sprintf("[%s] 检测到 %s 验证码 (sitekey=%s)，调用 %s 求解...", stage, ch.Type, ch.SiteKey, site.CaptchaProvider))
	sol, err := SolveCaptcha(ctx, site.CaptchaProvider, site.CaptchaAPIKey, ch)
	if err != nil {
		return fmt.Errorf("[%s] 验证码求解失败: %w", stage, err)
	}
	if err := InjectCaptchaSolution(page, ch.Type, sol); err != nil {
		return fmt.Errorf("[%s] 验证码 Token 注入失败: %w", stage, err)
	}
	logFn(fmt.Sprintf("[%s] 验证码求解与回调注入完成", stage))
	_ = sleepWithContext(ctx, 1200*time.Millisecond)
	return nil
}

// Fix #2: Native CDP input & mouse movement (never el.value + synthetic events)
func cdpInputElement(ctx context.Context, page *rod.Page, selector, value string) error {
	el, err := page.Timeout(15 * time.Second).Element(selector)
	if err != nil {
		return err
	}
	if err := moveMouseToElement(page, el); err == nil {
		_ = sleepWithContext(ctx, 150*time.Millisecond)
	}
	if err := el.SelectAllText(); err == nil {
		_ = page.Keyboard.Type(input.Backspace)
	}
	return el.Input(value)
}

func cdpClickElement(ctx context.Context, page *rod.Page, selector string) error {
	el, err := page.Timeout(12 * time.Second).Element(selector)
	if err != nil {
		return err
	}
	_ = moveMouseToElement(page, el)
	_ = sleepWithContext(ctx, 120*time.Millisecond)
	return el.Click(proto.InputMouseButtonLeft, 1)
}

func moveMouseToElement(page *rod.Page, el *rod.Element) error {
	shape, err := el.Shape()
	if err != nil || shape == nil {
		return err
	}
	pt := shape.OnePointInside()
	if pt == nil {
		return nil
	}
	return page.Mouse.MoveLinear(proto.NewPoint(pt.X, pt.Y), 6)
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func pruneOldScreenshots(dir string, keepMax int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type fileItem struct {
		path    string
		modTime time.Time
	}
	var items []fileItem
	cutoff := time.Now().Add(-14 * 24 * time.Hour)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".png") {
			continue
		}
		info, iErr := e.Info()
		if iErr != nil {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(p)
			continue
		}
		items = append(items, fileItem{path: p, modTime: info.ModTime()})
	}
	if len(items) > keepMax {
		sort.Slice(items, func(i, j int) bool {
			return items[i].modTime.After(items[j].modTime)
		})
		for i := keepMax; i < len(items); i++ {
			_ = os.Remove(items[i].path)
		}
	}
}
