package keepalive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
)

// CaptchaChallenge describes a detected captcha widget and extracted parameters.
type CaptchaChallenge struct {
	Type     string // "recaptcha_v2", "turnstile", "hcaptcha"
	SiteKey  string
	PageURL  string
	Data     string // Turnstile data-cdata
	Action   string // Turnstile data-action
	IframeID string
}

// CaptchaSolution holds the solved token and optional UserAgent returned by 2Captcha/CapSolver.
type CaptchaSolution struct {
	Token     string
	UserAgent string
}

// CaptchaHookJS must be evaluated via EvalOnNewDocument before page navigation so Turnstile/hCaptcha
// JS callbacks are captured cleanly and can be invoked when injecting solved tokens.
const CaptchaHookJS = `
(() => {
  window.__vpshubTurnstileCallbacks = [];
  window.__vpshubHCaptchaCallbacks = [];

  const origDesc = Object.getOwnPropertyDescriptor(window, 'turnstile');
  let _turnstile = window.turnstile;
  const wrapTurnstile = (ts) => {
    if (!ts || ts.__vpshubWrapped) return ts;
    const origRender = ts.render ? ts.render.bind(ts) : null;
    if (origRender) {
      ts.render = function(container, opts) {
        if (opts && typeof opts.callback === 'function') {
          window.__vpshubTurnstileCallbacks.push(opts.callback);
        }
        return origRender(container, opts);
      };
    }
    ts.__vpshubWrapped = true;
    return ts;
  };
  if (_turnstile) _turnstile = wrapTurnstile(_turnstile);
  if (!origDesc || origDesc.configurable) {
    Object.defineProperty(window, 'turnstile', {
      configurable: true,
      get() { return _turnstile; },
      set(v) { _turnstile = wrapTurnstile(v); }
    });
  }

  let _hcaptcha = window.hcaptcha;
  const wrapHCaptcha = (hc) => {
    if (!hc || hc.__vpshubWrapped) return hc;
    const origRender = hc.render ? hc.render.bind(hc) : null;
    if (origRender) {
      hc.render = function(container, opts) {
        if (opts && typeof opts.callback === 'function') {
          window.__vpshubHCaptchaCallbacks.push(opts.callback);
        }
        return origRender(container, opts);
      };
    }
    hc.__vpshubWrapped = true;
    return hc;
  };
  if (_hcaptcha) _hcaptcha = wrapHCaptcha(_hcaptcha);
  const hcDesc = Object.getOwnPropertyDescriptor(window, 'hcaptcha');
  if (!hcDesc || hcDesc.configurable) {
    Object.defineProperty(window, 'hcaptcha', {
      configurable: true,
      get() { return _hcaptcha; },
      set(v) { _hcaptcha = wrapHCaptcha(v); }
    });
  }
})();
`

var turnstileSiteKeyRe = regexp.MustCompile(`(0x[0-9A-Za-z_-]{10,})`)

// ExtractTurnstileParams extracts sitekey, data-cdata, and data-action from Turnstile DOM attributes
// or embedded challenges.cloudflare.com iframe URLs.
func ExtractTurnstileParams(iframeSrc, domSiteKey, domCData, domAction string) (siteKey, cdata, action string) {
	siteKey = strings.TrimSpace(domSiteKey)
	cdata = strings.TrimSpace(domCData)
	action = strings.TrimSpace(domAction)

	if iframeSrc != "" {
		if u, err := url.Parse(iframeSrc); err == nil {
			q := u.Query()
			if siteKey == "" {
				if k := q.Get("sitekey"); k != "" {
					siteKey = k
				} else if k := q.Get("k"); k != "" {
					siteKey = k
				} else if m := turnstileSiteKeyRe.FindStringSubmatch(u.Path); len(m) >= 2 {
					siteKey = m[1]
				}
			}
			if cdata == "" {
				cdata = q.Get("cdata")
			}
			if action == "" {
				action = q.Get("action")
			}
		}
	}
	return siteKey, cdata, action
}

// DetectCaptchaOnPage inspects the active DOM + iframes for reCAPTCHA v2, Turnstile, or hCaptcha.
func DetectCaptchaOnPage(page *rod.Page, preferredType string) (*CaptchaChallenge, error) {
	info, err := page.Info()
	pageURL := ""
	if err == nil && info != nil {
		pageURL = info.URL
	}

	res, err := page.Eval(`() => {
		const out = { recaptcha: "", turnstileKey: "", turnstileCData: "", turnstileAction: "", turnstileIframe: "", hcaptcha: "" };
		const rcEl = document.querySelector('.g-recaptcha[data-sitekey], [data-sitekey]');
		if (rcEl) {
			const sk = rcEl.getAttribute('data-sitekey') || '';
			if (rcEl.classList.contains('cf-turnstile')) {
				out.turnstileKey = sk;
				out.turnstileCData = rcEl.getAttribute('data-cdata') || '';
				out.turnstileAction = rcEl.getAttribute('data-action') || '';
			} else if (rcEl.classList.contains('h-captcha')) {
				out.hcaptcha = sk;
			} else {
				out.recaptcha = sk;
			}
		}
		for (const f of document.querySelectorAll('iframe')) {
			const src = f.getAttribute('src') || '';
			if (src.includes('challenges.cloudflare.com')) {
				out.turnstileIframe = src;
			} else if (src.includes('google.com/recaptcha') || src.includes('recaptcha.net')) {
				const m = src.match(/[?&]k=([^&]+)/);
				if (m && !out.recaptcha) out.recaptcha = decodeURIComponent(m[1]);
			} else if (src.includes('hcaptcha.com')) {
				const m = src.match(/sitekey=([^&]+)/);
				if (m && !out.hcaptcha) out.hcaptcha = decodeURIComponent(m[1]);
			}
		}
		return out;
	}`)
	if err != nil {
		return nil, err
	}

	var dom struct {
		Recaptcha       string `json:"recaptcha"`
		TurnstileKey    string `json:"turnstileKey"`
		TurnstileCData  string `json:"turnstileCData"`
		TurnstileAction string `json:"turnstileAction"`
		TurnstileIframe string `json:"turnstileIframe"`
		HCaptcha        string `json:"hcaptcha"`
	}
	if uErr := res.Value.Unmarshal(&dom); uErr != nil {
		return nil, uErr
	}

	tsKey, tsCData, tsAction := ExtractTurnstileParams(dom.TurnstileIframe, dom.TurnstileKey, dom.TurnstileCData, dom.TurnstileAction)
	if (preferredType == "turnstile" || preferredType == "none" || preferredType == "") && (tsKey != "" || dom.TurnstileIframe != "") {
		if tsKey != "" {
			return &CaptchaChallenge{Type: "turnstile", SiteKey: tsKey, PageURL: pageURL, Data: tsCData, Action: tsAction}, nil
		}
	}
	if (preferredType == "hcaptcha" || preferredType == "none" || preferredType == "") && dom.HCaptcha != "" {
		return &CaptchaChallenge{Type: "hcaptcha", SiteKey: dom.HCaptcha, PageURL: pageURL}, nil
	}
	if (preferredType == "recaptcha_v2" || preferredType == "none" || preferredType == "") && dom.Recaptcha != "" {
		return &CaptchaChallenge{Type: "recaptcha_v2", SiteKey: dom.Recaptcha, PageURL: pageURL}, nil
	}
	return nil, nil
}

// SolveCaptcha calls 2Captcha or CapSolver to solve a detected challenge.
func SolveCaptcha(ctx context.Context, provider, apiKey string, ch *CaptchaChallenge) (*CaptchaSolution, error) {
	if ch == nil {
		return nil, nil
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" || provider == "none" {
		return nil, fmt.Errorf("检测到 %s 验证码但未配置打码平台", ch.Type)
	}
	if strings.TrimSpace(apiKey) == "" {
		return nil, fmt.Errorf("已选择 %s 但未配置 API Key", provider)
	}

	switch provider {
	case "2captcha":
		return solveWithTaskAPI(ctx, "https://api.2captcha.com", apiKey, ch)
	case "capsolver":
		return solveWithTaskAPI(ctx, "https://api.capsolver.com", apiKey, ch)
	default:
		return nil, fmt.Errorf("不支持的打码平台: %s", provider)
	}
}

func solveWithTaskAPI(ctx context.Context, baseURL, apiKey string, ch *CaptchaChallenge) (*CaptchaSolution, error) {
	task := map[string]any{
		"websiteURL": ch.PageURL,
		"websiteKey": ch.SiteKey,
	}
	switch ch.Type {
	case "recaptcha_v2":
		task["type"] = "RecaptchaV2TaskProxyless"
	case "turnstile":
		task["type"] = "AntiTurnstileTaskProxyLess"
		if strings.Contains(baseURL, "2captcha") {
			task["type"] = "TurnstileTaskProxyless"
		}
		if ch.Data != "" || ch.Action != "" {
			meta := map[string]string{}
			if ch.Data != "" {
				meta["cdata"] = ch.Data
			}
			if ch.Action != "" {
				meta["action"] = ch.Action
			}
			task["metadata"] = meta
		}
	case "hcaptcha":
		task["type"] = "HCaptchaTaskProxyless"
	default:
		return nil, fmt.Errorf("unsupported captcha type: %s", ch.Type)
	}

	createBody, _ := json.Marshal(map[string]any{
		"clientKey": apiKey,
		"task":      task,
	})
	client := &http.Client{Timeout: 20 * time.Second}
	var createResp struct {
		ErrorID          int    `json:"errorId"`
		ErrorDescription string `json:"errorDescription"`
		TaskID           any    `json:"taskId"`
	}
	if err := postJSON(ctx, client, baseURL+"/createTask", createBody, &createResp); err != nil {
		return nil, err
	}
	if createResp.ErrorID != 0 {
		return nil, fmt.Errorf("captcha createTask error: %s", createResp.ErrorDescription)
	}

	pollReqBody, _ := json.Marshal(map[string]any{
		"clientKey": apiKey,
		"taskId":    createResp.TaskID,
	})

	deadline := time.Now().Add(150 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(4 * time.Second):
		}

		var pollResp struct {
			ErrorID          int    `json:"errorId"`
			ErrorDescription string `json:"errorDescription"`
			Status           string `json:"status"`
			Solution         struct {
				GRecaptchaResponse string `json:"gRecaptchaResponse"`
				Token              string `json:"token"`
				UserAgent          string `json:"userAgent"`
			} `json:"solution"`
		}
		if err := postJSON(ctx, client, baseURL+"/getTaskResult", pollReqBody, &pollResp); err != nil {
			continue
		}
		if pollResp.ErrorID != 0 {
			return nil, fmt.Errorf("captcha getTaskResult error: %s", pollResp.ErrorDescription)
		}
		if pollResp.Status == "ready" {
			tok := pollResp.Solution.Token
			if tok == "" {
				tok = pollResp.Solution.GRecaptchaResponse
			}
			if tok == "" {
				return nil, errors.New("captcha solved with empty token")
			}
			return &CaptchaSolution{
				Token:     tok,
				UserAgent: pollResp.Solution.UserAgent,
			}, nil
		}
	}
	return nil, errors.New("captcha solving timed out")
}

// InjectCaptchaSolution writes the token into hidden response inputs, triggers JS callbacks,
// and applies any returned UserAgent back to the Chromium page.
func InjectCaptchaSolution(page *rod.Page, captchaType string, sol *CaptchaSolution) error {
	if sol == nil || sol.Token == "" {
		return nil
	}
	if sol.UserAgent != "" {
		_ = proto.EmulationSetUserAgentOverride{UserAgent: sol.UserAgent}.Call(page)
	}

	_, err := page.Eval(`(ctype, token) => {
		const setInputs = (names) => {
			for (const name of names) {
				document.querySelectorAll('textarea[name="' + name + '"], input[name="' + name + '"]').forEach(el => {
					el.value = token;
					el.dispatchEvent(new Event('input', { bubbles: true }));
					el.dispatchEvent(new Event('change', { bubbles: true }));
				});
			}
		};
		if (ctype === 'turnstile') {
			setInputs(['cf-turnstile-response', 'g-recaptcha-response']);
			if (Array.isArray(window.__vpshubTurnstileCallbacks)) {
				window.__vpshubTurnstileCallbacks.forEach(cb => { try { cb(token); } catch(_) {} });
			}
			document.querySelectorAll('[data-callback]').forEach(el => {
				const fnName = el.getAttribute('data-callback');
				if (fnName && typeof window[fnName] === 'function') {
					try { window[fnName](token); } catch(_) {}
				}
			});
		} else if (ctype === 'hcaptcha') {
			setInputs(['h-captcha-response', 'g-recaptcha-response']);
			if (Array.isArray(window.__vpshubHCaptchaCallbacks)) {
				window.__vpshubHCaptchaCallbacks.forEach(cb => { try { cb(token); } catch(_) {} });
			}
		} else {
			setInputs(['g-recaptcha-response']);
			if (window.___grecaptcha_cfg && window.___grecaptcha_cfg.clients) {
				Object.values(window.___grecaptcha_cfg.clients).forEach(cl => {
					const walk = (obj, depth) => {
						if (!obj || depth > 4 || typeof obj !== 'object') return;
						for (const k of Object.keys(obj)) {
							if (k === 'callback' && typeof obj[k] === 'function') {
								try { obj[k](token); } catch(_) {}
							} else if (typeof obj[k] === 'object') {
								walk(obj[k], depth + 1);
							}
						}
					};
					walk(cl, 0);
				});
			}
		}
	}`, captchaType, sol.Token)
	return err
}

func postJSON(ctx context.Context, client *http.Client, url string, body []byte, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(raw))
	}
	return json.Unmarshal(raw, dst)
}
