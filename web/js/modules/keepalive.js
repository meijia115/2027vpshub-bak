(function (global) {
  "use strict";

  var api = global.VpsApi;
  var ui = global.VpsUI;
  var templatesCache = [];
  var sitesCache = [];

  function openGlobalKALogs(topic, msg) {
    if (global.VpsApp && global.VpsApp.logDrawer) {
      if (msg) {
        global.VpsApp.logDrawer.setRunning(true, "网站保活测试中");
        global.VpsApp.logDrawer.append(topic || "keepalive", msg);
      }
      global.VpsApp.logDrawer.open();
    }
  }

  function pad2(n) {
    return n < 10 ? "0" + n : String(n);
  }

  function formatCronLocalHint(expr) {
    var parts = String(expr || "").trim().split(/\s+/);
    if (parts.length !== 5) {
      return "请输入标准 5 段 Cron 表达式（分 时 日 月 周），例如 15 3 */3 * *";
    }
    var minPart = parts[0];
    var hourPart = parts[1];
    var domPart = parts[2];
    var dowPart = parts[4];

    if (!/^\d+$/.test(minPart) || !/^\d+$/.test(hourPart)) {
      return "服务器基于 UTC 时区调度；当前时间段包含通配/步长表达式，将按 UTC 匹配触发。";
    }
    var m = parseInt(minPart, 10);
    var h = parseInt(hourPart, 10);
    if (m < 0 || m > 59 || h < 0 || h > 23) {
      return "分钟需在 0-59、小时需在 0-23 之间。";
    }

    var utcRef = new Date(Date.UTC(2026, 0, 15, h, m, 0));
    var localH = pad2(utcRef.getHours());
    var localM = pad2(utcRef.getMinutes());
    var dayDiff = utcRef.getDate() - 15;
    var dayShift = dayDiff > 0 ? "（次日）" : (dayDiff < 0 ? "（前一日）" : "");
    var offsetMin = -utcRef.getTimezoneOffset();
    var offsetSign = offsetMin >= 0 ? "+" : "-";
    var absMin = Math.abs(offsetMin);
    var tzLabel = "UTC" + offsetSign + (absMin % 60 === 0 ? String(absMin / 60) : (Math.floor(absMin / 60) + ":" + pad2(absMin % 60)));

    var freq = "按指定日期";
    if (domPart === "*" && dowPart === "*") freq = "每天";
    else if (domPart.indexOf("*/") === 0 && dowPart === "*") freq = "每 " + domPart.slice(2) + " 天";
    else if (domPart === "*" && dowPart !== "*") freq = "每周（周 " + dowPart + "）";

    return "对应浏览器本地时间（" + tzLabel + "）：" + freq + " " + localH + ":" + localM + dayShift + "（UTC 原值 " + pad2(h) + ":" + pad2(m) + "）";
  }

  window.addEventListener("vpshub:keepalive_done", function (e) {
    var d = e.detail || {};
    try {
      var p = JSON.parse(d.message || "{}");
      api.toast(p.ok ? "手动保活测试通过" : ("保活测试失败: " + p.message), p.ok ? "success" : "error");
    } catch (_) {}
    if (document.getElementById("ka-sites-tbody")) {
      loadKeepaliveData();
    }
  });

  async function renderKeepaliveModule(container) {
    container.innerHTML =
      '<div id="ka-chromium-banner"></div>' +
      '<div class="card" style="margin-bottom:16px;">' +
      '  <div class="card-header" style="flex-wrap:wrap;">' +
      '    <div>' +
      '      <h2 class="card-title">网站保活引擎 (Rod 原生 CDP · 拟人随机浏览)</h2>' +
      '      <div class="card-sub">支持自定义随机停留时长、平滑滚屏与鼠标移动、按天随机偏移或 Cron 定时 · 故障自动截屏告警</div>' +
      '    </div>' +
      '    <div class="btn-row">' +
      '      <button id="ka-btn-logs" class="btn btn-ghost btn-sm" type="button">查看实时日志</button>' +
      '      <button id="ka-btn-add" class="btn btn-primary btn-sm" type="button">添加保活站点</button>' +
      '    </div>' +
      '  </div>' +
      '  <div class="card-body table-wrap">' +
      '    <table>' +
      '      <thead><tr><th>名称</th><th>模板</th><th>定时调度 / 浏览时长</th><th>连续失败</th><th>下次计划</th><th>状态</th><th>操作</th></tr></thead>' +
      '      <tbody id="ka-sites-tbody"><tr><td colspan="7">加载中...</td></tr></tbody>' +
      '    </table>' +
      '  </div>' +
      '</div>' +
      '<div class="card">' +
      '  <div class="card-header">' +
      '    <div><h3 class="card-title">最近执行流水与故障截图</h3><div class="card-sub">记录每次自动/手动保活的执行阶段与失败全页截图</div></div>' +
      '  </div>' +
      '  <div class="card-body table-wrap" style="max-height:360px;overflow-y:auto;">' +
      '    <table><thead><tr><th>站点</th><th>触发</th><th>阶段 / 浏览统计</th><th>状态</th><th>截图</th></tr></thead><tbody id="ka-logs-tbody"></tbody></table>' +
      '  </div>' +
      '</div>' +
      '<div id="ka-modal-host"></div>';

    document.getElementById("ka-btn-logs").addEventListener("click", function () {
      if (global.VpsApp && global.VpsApp.logDrawer) {
        global.VpsApp.logDrawer.toggle();
      }
    });
    document.getElementById("ka-btn-add").addEventListener("click", function () { openSiteModal(null); });
    await loadKeepaliveData();
  }

  async function loadKeepaliveData() {
    try {
      var st = await api.get("/api/keepalive/status");
      var logsRes = await api.get("/api/keepalive/logs");
      templatesCache = st.templates || [];
      sitesCache = st.sites || [];

      var banner = document.getElementById("ka-chromium-banner");
      if (banner) {
        if (!st.chromium_installed) {
          banner.innerHTML =
            '<div class="gh-notice dash-alert-row" style="margin-bottom:16px;">' +
            '  <div class="dash-alert-text"><strong>未检测到宿主机 Chromium：</strong>请先前往「软件商店」检测 2 GB 内存+Swap 门禁并一键安装网站保活引擎。</div>' +
            '  <button id="ka-go-store" class="btn btn-primary btn-sm" type="button">前往软件商店安装</button>' +
            '</div>';
          document.getElementById("ka-go-store").addEventListener("click", function () {
            if (global.VpsApp && typeof global.VpsApp.navigate === "function") {
              global.VpsApp.navigate("store");
            }
          });
        } else if (st.paused) {
          banner.innerHTML = '<div class="alert alert-danger" style="margin-bottom:16px;">当前月流量熔断已触发，网站保活定时调度处于暂停状态（不影响手动测试）。</div>';
        } else {
          banner.innerHTML = "";
        }
      }

      var tb = document.getElementById("ka-sites-tbody");
      if (tb) {
        if (!sitesCache.length) {
          tb.innerHTML = '<tr><td colspan="7" style="color:var(--muted);">暂无保活站点，点击右上角「添加保活站点」。</td></tr>';
        } else {
          tb.innerHTML = sitesCache.map(function (s) {
            var stCls = s.last_status === "success" ? "pill-green" : (s.last_status === "paused_alert" ? "pill-red" : (s.last_status === "retrying" ? "pill-amber" : "pill-gray"));
            var schedTxt = s.schedule_mode === "cron"
              ? ("Cron: " + (s.cron_expr || "-"))
              : ("每 " + (s.interval_days || 7) + " 天" + (s.interval_jitter_hours ? (" (±" + s.interval_jitter_hours + "h)") : ""));
            var browseTxt = (s.browse_min_seconds || 15) + "-" + (s.browse_max_seconds || 45) + " 秒";
            return '<tr>' +
              '<td><strong>' + api.esc(s.name) + '</strong><div style="font-size:11.5px;color:var(--muted);">' + api.esc(s.username) + '</div></td>' +
              '<td><span class="pill pill-blue">' + api.esc(s.template) + '</span></td>' +
              '<td><div>' + api.esc(schedTxt) + '</div><div style="font-size:11.5px;color:var(--muted);">浏览 ' + api.esc(browseTxt) + '</div></td>' +
              '<td>' + s.consecutive_failures + '</td>' +
              '<td style="font-size:12px;">' + (s.next_run_at ? api.esc(new Date(s.next_run_at).toLocaleString()) : "暂停待人工") + '</td>' +
              '<td><span class="pill ' + stCls + '">' + api.esc(s.last_status) + '</span></td>' +
              '<td><div class="btn-row">' +
              '  <button type="button" class="btn btn-primary btn-xs ka-test" data-id="' + s.id + '">测试</button>' +
              '  <button type="button" class="btn btn-ghost btn-xs ka-edit" data-id="' + s.id + '">编辑</button>' +
              '  <button type="button" class="btn btn-danger-outline btn-xs ka-del" data-id="' + s.id + '" data-name="' + api.esc(s.name) + '">删</button>' +
              '</div></td></tr>';
          }).join("");

          tb.querySelectorAll(".ka-test").forEach(function (b) {
            b.addEventListener("click", async function () {
              var id = b.getAttribute("data-id");
              ui.setButtonLoading(b, true, "...");
              try {
                await api.post("/api/keepalive/sites/" + id + "/test", {});
                openGlobalKALogs("site-" + id, "已触发手动保活测试（不影响原定调度时间）...");
                api.toast("已触发手动测试，请在实时日志抽屉查看详情");
              } catch (err) {
                api.toast(err.message, "error");
              } finally {
                if (document.body.contains(b)) ui.setButtonLoading(b, false);
              }
            });
          });
          tb.querySelectorAll(".ka-edit").forEach(function (b) {
            b.addEventListener("click", function () {
              var id = parseInt(b.getAttribute("data-id"), 10);
              var site = sitesCache.find(function (x) { return x.id === id; });
              if (site) openSiteModal(site);
            });
          });
          tb.querySelectorAll(".ka-del").forEach(function (b) {
            b.addEventListener("click", async function () {
              var ok = await api.confirm("删除保活站点", "确定删除 " + b.getAttribute("data-name") + " 及其历史日志吗？");
              if (!ok) return;
              ui.setButtonLoading(b, true, "...");
              try {
                await api.del("/api/keepalive/sites/" + b.getAttribute("data-id"));
                loadKeepaliveData();
              } catch (err) {
                api.toast(err.message, "error");
                if (document.body.contains(b)) ui.setButtonLoading(b, false);
              }
            });
          });
        }
      }

      var ltb = document.getElementById("ka-logs-tbody");
      if (ltb) {
        var logs = logsRes.logs || [];
        ltb.innerHTML = logs.map(function (l) {
          var shotBtn = l.has_screenshot
            ? '<button type="button" class="btn btn-ghost btn-xs ka-shot" data-id="' + l.id + '">查看</button>'
            : '-';
          return '<tr>' +
            '<td>#' + l.site_id + '</td>' +
            '<td>' + api.esc(l.trigger_type) + '</td>' +
            '<td class="mono" style="font-size:11.5px;">' + api.esc(l.step_reached) + '</td>' +
            '<td><span class="pill ' + (l.status === "success" ? "pill-green" : "pill-red") + '" title="' + api.esc(l.error_message || "") + '">' + api.esc(l.status) + '</span></td>' +
            '<td>' + shotBtn + '</td>' +
            '</tr>';
        }).join("") || '<tr><td colspan="5" style="color:var(--muted);">暂无执行记录</td></tr>';

        ltb.querySelectorAll(".ka-shot").forEach(function (b) {
          b.addEventListener("click", function () {
            var lid = b.getAttribute("data-id");
            var src = api.state.entryPrefix + "/api/keepalive/logs/" + lid + "/screenshot";
            ui.openModal("ka-modal-host", "故障全页截图 · 日志 #" + lid, '<img src="' + api.esc(src) + '" style="width:100%;border:1px solid var(--border);border-radius:var(--radius);">', "", 780);
          });
        });
      }
    } catch (err) {
      api.toast("加载网站保活数据失败: " + err.message, "error");
    }
  }

  function openSiteModal(existing) {
    var isEdit = !!existing;
    var s = existing || {
      name: "", template: "custom", login_url: "", username: "", captcha_type: "none", captcha_provider: "none",
      extra_selectors: {}, totp_submit_selector: "", success_url_keyword: "", success_selector: "", browse_urls: [],
      browse_min_seconds: 15, browse_max_seconds: 45, schedule_mode: "interval", interval_days: 7, interval_jitter_hours: 6, cron_expr: "15 3 */7 * *", enabled: true
    };
    var sel = s.extra_selectors || {};
    var tplOpts = '<option value="custom">自定义网站</option>' + templatesCache.map(function (t) {
      return '<option value="' + api.esc(t.id) + '">' + api.esc(t.name) + '</option>';
    }).join("");

    var body =
      '<div class="gh-section-title"><span>常用配置</span><span class="pill pill-green">推荐必填</span></div>' +
      '<div class="form-grid">' +
      '  <div class="form-group"><label>快速模板 ' + ui.tip("内置站点预设", "选择 x10Hosting / Alwaysdata 将自动填充登录网址、成功判定与常用周期，也可自建任意网页。") + '</label><select id="ka-tpl">' + tplOpts + '</select></div>' +
      '  <div class="form-group"><label>站点名称 ' + ui.tip("站点备注名称", "便于在日志与邮件告警中识别。") + '</label><input id="ka-name" type="text" placeholder="例如 my-x10hosting" value="' + api.esc(s.name) + '"></div>' +
      '  <div class="form-group"><label>登录页 URL ' + ui.tip("目标网站登录页地址", "完整 https://... 地址，任务启动后 Chromium 将首先导航到此页。") + '</label><input id="ka-url" type="text" placeholder="https://..." value="' + api.esc(s.login_url) + '"></div>' +
      '  <div class="form-group"><label>登录账号 / Email</label><input id="ka-user" type="text" value="' + api.esc(s.username) + '"></div>' +
      '</div>' +
      '<div class="form-group">' +
      '  <label>登录密码' + (s.has_password ? ' <span class="pill pill-green">已加密保存（留空不变）</span>' : '') + '</label>' +
      ui.secretField({ id: "ka-pwd", copyable: false, placeholder: s.has_password ? "留空保持当前密码" : "输入网站登录密码" }) +
      '</div>' +
      '<div class="secret-box">' +
      '  <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px;">' +
      '    <strong>拟人随机浏览停留时间（秒） ' + ui.tip("拟人随机浏览", "登录成功后在该区间内随机选择停留秒数，执行平滑滚屏与分段鼠标移动，大幅降低机器人风控概率。") + '</strong>' +
      '    <div class="btn-row">' +
      '      <button type="button" class="btn btn-ghost btn-xs ka-bpreset" data-min="8" data-max="25">快速 8-25 秒</button>' +
      '      <button type="button" class="btn btn-ghost btn-xs ka-bpreset" data-min="15" data-max="45">标准 15-45 秒</button>' +
      '      <button type="button" class="btn btn-ghost btn-xs ka-bpreset" data-min="60" data-max="180">深度 60-180 秒</button>' +
      '    </div>' +
      '  </div>' +
      '  <div class="form-grid">' +
      '    <div class="form-group" style="margin-bottom:0;"><label>最短停留 (5-1800 秒)</label><input id="ka-bmin" type="number" min="5" max="1800" value="' + (s.browse_min_seconds || 15) + '"></div>' +
      '    <div class="form-group" style="margin-bottom:0;"><label>最长停留 (5-3600 秒)</label><input id="ka-bmax" type="number" min="5" max="3600" value="' + (s.browse_max_seconds || 45) + '"></div>' +
      '  </div>' +
      '</div>' +
      '<div class="secret-box">' +
      '  <div class="form-grid">' +
      '    <div class="form-group"><label>定时调度模式 ' + ui.tip("灵活调度模式", "按天间隔模式支持随机偏移 ±N 小时，避免固定整点请求被风控；Cron 模式支持精准固定时间触发。") + '</label><select id="ka-sched-mode"><option value="interval">按天间隔 + 随机偏移（推荐）</option><option value="cron">固定定时 Cron 表达式</option></select></div>' +
      '    <div class="form-group" style="justify-content:flex-end;"><label class="checkbox-row"><input id="ka-en" type="checkbox" ' + (s.enabled !== false ? "checked" : "") + '> 启用定时保活</label></div>' +
      '  </div>' +
      '  <div id="ka-sched-interval" class="form-grid">' +
      '    <div class="form-group" style="margin-bottom:0;"><label>保活周期 (天)</label><input id="ka-days" type="number" min="1" value="' + (s.interval_days || 7) + '"></div>' +
      '    <div class="form-group" style="margin-bottom:0;"><label>随机偏移抖动 (0-24 小时) ' + ui.tip("间隔随机抖动", "每次成功后在基准周期上随机加减 0~N 小时（默认 6h）。") + '</label><input id="ka-jitter" type="number" min="0" max="24" value="' + (s.interval_jitter_hours != null ? s.interval_jitter_hours : 6) + '"></div>' +
      '  </div>' +
      '  <div id="ka-sched-cron" class="hidden">' +
      '    <div class="form-group"><label>5 段 Cron 表达式 (UTC) ' + ui.tip("Cron 定时表达式", "格式：分 时 日 月 周，按服务器 UTC 时间调度。") + '</label><input id="ka-cron" class="mono" type="text" placeholder="15 3 */3 * *" value="' + api.esc(s.cron_expr || "15 3 */7 * *") + '"></div>' +
      '    <div class="btn-row" style="margin-bottom:6px;">' +
      '      <button type="button" class="btn btn-ghost btn-xs ka-cpreset" data-cron="15 3 * * *">每天 03:15 UTC</button>' +
      '      <button type="button" class="btn btn-ghost btn-xs ka-cpreset" data-cron="20 4 */3 * *">每 3 天</button>' +
      '      <button type="button" class="btn btn-ghost btn-xs ka-cpreset" data-cron="30 3 * * 1">每周一</button>' +
      '      <button type="button" class="btn btn-ghost btn-xs ka-cpreset" data-cron="10 3 1,15 * *">每两周</button>' +
      '    </div>' +
      '    <div id="ka-cron-local-hint" class="form-hint" style="color:var(--accent);font-weight:500;"></div>' +
      '  </div>' +
      '</div>' +
      '<details class="advanced-fold">' +
      '  <summary>高级配置（自定义选择器、2FA TOTP、登录成功标志、代理与验证码服务）</summary>' +
      '  <div class="advanced-fold-body">' +
      '    <div class="form-grid">' +
      '      <div class="form-group"><label>成功 URL 关键词 (AND) ' + ui.tip("登录成功 URL 关键词", "登录后当前网址必须包含该片段。") + '</label><input id="ka-ok-url" type="text" placeholder="/panel" value="' + api.esc(s.success_url_keyword || "") + '"></div>' +
      '      <div class="form-group"><label>成功 DOM 选择器 (AND) ' + ui.tip("登录成功页面元素", "登录后页面必须存在该 CSS 元素（如 .dashboard）。") + '</label><input id="ka-ok-sel" type="text" placeholder=".dashboard" value="' + api.esc(s.success_selector || "") + '"></div>' +
      '      <div class="form-group"><label>TOTP 2FA 密钥 ' + (s.has_totp_secret ? '<span class="pill pill-green">已保存</span>' : '') + '</label>' + ui.secretField({ id: "ka-totp", copyable: false, placeholder: "可选 Base32 密钥" }) + '</div>' +
      '      <div class="form-group"><label>2FA 独立提交按钮选择器</label><input id="ka-totp-btn" type="text" value="' + api.esc(s.totp_submit_selector || "") + '"></div>' +
      '      <div class="form-group"><label>验证码类型</label><select id="ka-ctype"><option value="none">无</option><option value="recaptcha_v2">reCAPTCHA v2</option><option value="turnstile">Cloudflare Turnstile</option><option value="hcaptcha">hCaptcha</option></select></div>' +
      '      <div class="form-group"><label>打码平台</label><select id="ka-cprov"><option value="none">无</option><option value="2captcha">2Captcha</option><option value="capsolver">CapSolver</option></select></div>' +
      '      <div class="form-group"><label>打码 API Key ' + (s.has_captcha_api_key ? '<span class="pill pill-green">已保存</span>' : '') + '</label>' + ui.secretField({ id: "ka-ckey", copyable: false, placeholder: "留空保持不变" }) + '</div>' +
      '      <div class="form-group"><label>SOCKS5 代理 (可选) ' + (s.has_proxy_url ? '<span class="pill pill-green">已保存</span>' : '') + '</label><input id="ka-proxy" type="text" placeholder="socks5://user:pass@127.0.0.1:1080"></div>' +
      '    </div>' +
      '    <div class="form-group"><label>只读巡检附加 URL（逗号分隔，可选）</label><input id="ka-browse" type="text" placeholder="留空则在当前登录成功页直接拟人浏览" value="' + api.esc((s.browse_urls || []).join(",")) + '"></div>' +
      '    <label class="checkbox-row" style="margin-bottom:8px;"><input id="ka-twostep" type="checkbox" ' + (sel.two_step ? "checked" : "") + '> 两步登录流程（Step 1 邮箱页 -> Step 2 密码页）</label>' +
      '    <div class="form-grid">' +
      '      <div class="form-group" style="margin-bottom:0;"><label>账号选择器（留空自动探测）</label><input id="ka-sel-u" type="text" value="' + api.esc(sel.username_selector || "") + '"></div>' +
      '      <div class="form-group" style="margin-bottom:0;"><label>密码选择器（留空自动探测）</label><input id="ka-sel-p" type="text" value="' + api.esc(sel.password_selector || "") + '"></div>' +
      '      <div class="form-group" style="margin-bottom:0;"><label>提交选择器（留空自动探测）</label><input id="ka-sel-sub" type="text" value="' + api.esc(sel.submit_selector || "") + '"></div>' +
      '    </div>' +
      '  </div>' +
      '</details>' +
      '<button id="ka-save-btn" class="btn btn-primary" type="button">' + (isEdit ? "保存修改" : "保存站点") + '</button>';

    ui.openModal("ka-modal-host", isEdit ? ("编辑保活站点 · " + s.name) : "新建保活站点", body, "", 760);
    document.getElementById("ka-tpl").value = s.template || "custom";
    document.getElementById("ka-ctype").value = s.captcha_type || "none";
    document.getElementById("ka-cprov").value = s.captcha_provider || "none";
    document.getElementById("ka-sched-mode").value = s.schedule_mode || "interval";

    var cronInput = document.getElementById("ka-cron");
    var cronHintEl = document.getElementById("ka-cron-local-hint");
    function updateCronHint() {
      if (cronHintEl && cronInput) {
        cronHintEl.textContent = formatCronLocalHint(cronInput.value);
      }
    }

    function syncSchedMode() {
      var isCron = document.getElementById("ka-sched-mode").value === "cron";
      document.getElementById("ka-sched-interval").classList.toggle("hidden", isCron);
      document.getElementById("ka-sched-cron").classList.toggle("hidden", !isCron);
      if (isCron) updateCronHint();
    }
    syncSchedMode();
    document.getElementById("ka-sched-mode").addEventListener("change", syncSchedMode);
    cronInput.addEventListener("input", updateCronHint);

    document.querySelectorAll(".ka-bpreset").forEach(function (b) {
      b.addEventListener("click", function () {
        document.getElementById("ka-bmin").value = b.getAttribute("data-min");
        document.getElementById("ka-bmax").value = b.getAttribute("data-max");
      });
    });
    document.querySelectorAll(".ka-cpreset").forEach(function (b) {
      b.addEventListener("click", function () {
        cronInput.value = b.getAttribute("data-cron");
        updateCronHint();
      });
    });

    document.getElementById("ka-tpl").addEventListener("change", function () {
      var id = document.getElementById("ka-tpl").value;
      var t = templatesCache.find(function (x) { return x.id === id; });
      if (!t) return;
      if (!document.getElementById("ka-name").value) document.getElementById("ka-name").value = t.id;
      document.getElementById("ka-url").value = t.login_url;
      document.getElementById("ka-ctype").value = t.captcha_type;
      document.getElementById("ka-days").value = t.interval_days;
      document.getElementById("ka-ok-url").value = t.success_url_keyword;
      document.getElementById("ka-ok-sel").value = t.success_selector;
      document.getElementById("ka-totp-btn").value = t.totp_submit_selector || "";
      document.getElementById("ka-twostep").checked = !!t.selectors.two_step;
      document.getElementById("ka-sel-u").value = t.selectors.username_selector || "";
      document.getElementById("ka-sel-p").value = t.selectors.password_selector || "";
      document.getElementById("ka-sel-sub").value = t.selectors.submit_selector || "";
      document.getElementById("ka-browse").value = (t.browse_urls || []).join(",");
    });

    document.getElementById("ka-save-btn").addEventListener("click", async function () {
      var btn = document.getElementById("ka-save-btn");
      var payload = {
        name: document.getElementById("ka-name").value.trim(),
        template: document.getElementById("ka-tpl").value,
        login_url: document.getElementById("ka-url").value.trim(),
        username: document.getElementById("ka-user").value.trim(),
        password: document.getElementById("ka-pwd").value,
        totp_secret: document.getElementById("ka-totp").value.trim(),
        totp_submit_selector: document.getElementById("ka-totp-btn").value.trim(),
        captcha_type: document.getElementById("ka-ctype").value,
        captcha_provider: document.getElementById("ka-cprov").value,
        captcha_api_key: document.getElementById("ka-ckey").value.trim(),
        proxy_url: document.getElementById("ka-proxy").value.trim(),
        success_url_keyword: document.getElementById("ka-ok-url").value.trim(),
        success_selector: document.getElementById("ka-ok-sel").value.trim(),
        browse_urls: document.getElementById("ka-browse").value.split(",").map(function (x) { return x.trim(); }).filter(Boolean),
        browse_min_seconds: parseInt(document.getElementById("ka-bmin").value, 10) || 15,
        browse_max_seconds: parseInt(document.getElementById("ka-bmax").value, 10) || 45,
        schedule_mode: document.getElementById("ka-sched-mode").value,
        interval_days: parseInt(document.getElementById("ka-days").value, 10) || 7,
        interval_jitter_hours: parseInt(document.getElementById("ka-jitter").value, 10) || 0,
        cron_expr: cronInput.value.trim(),
        enabled: document.getElementById("ka-en").checked,
        extra_selectors: {
          two_step: document.getElementById("ka-twostep").checked,
          username_selector: document.getElementById("ka-sel-u").value.trim(),
          password_selector: document.getElementById("ka-sel-p").value.trim(),
          submit_selector: document.getElementById("ka-sel-sub").value.trim(),
          next_button_selector: document.getElementById("ka-sel-sub").value.trim()
        }
      };
      ui.setButtonLoading(btn, true, "保存中...");
      try {
        if (isEdit) {
          await api.put("/api/keepalive/sites/" + s.id, payload);
        } else {
          await api.post("/api/keepalive/sites", payload);
        }
        api.toast("保活站点已加密保存", "success");
        ui.closeModal("ka-modal-host");
        loadKeepaliveData();
      } catch (err) {
        api.toast(err.message, "error");
        ui.setButtonLoading(btn, false);
      }
    });
  }

  global.VpsModules = global.VpsModules || {};
  global.VpsModules.keepalive = renderKeepaliveModule;
})(window);
