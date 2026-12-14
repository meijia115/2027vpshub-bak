(function (global) {
  "use strict";

  var api = global.VpsApi;
  var kaLogs = [];
  var templatesCache = [];
  var sitesCache = [];

  function appendKALog(topic, msg) {
    var ts = new Date().toLocaleTimeString();
    kaLogs.push("[" + ts + "] [" + topic + "] " + msg);
    if (kaLogs.length > 250) kaLogs = kaLogs.slice(kaLogs.length - 250);
    var box = document.getElementById("ka-sse-console");
    if (box) {
      box.textContent = kaLogs.join("\n");
      box.scrollTop = box.scrollHeight;
    }
  }

  window.addEventListener("vpshub:keepalive_log", function (e) {
    var d = e.detail || {};
    appendKALog(d.topic || "keepalive", d.message || "");
  });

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
      '      <h2 class="card-title">网站保活引擎 (Rod 原生 CDP · 严格串行单 Chromium)</h2>' +
      '      <div class="card-sub">支持 x10Hosting / Alwaysdata / Turnstile / TOTP 2FA / 1h→6h→24h 退避重试与故障截图邮件告警</div>' +
      '    </div>' +
      '    <button id="ka-btn-add" class="btn btn-primary btn-sm" type="button">添加保活站点</button>' +
      '  </div>' +
      '  <div class="card-body table-wrap">' +
      '    <table>' +
      '      <thead><tr><th>名称</th><th>模板</th><th>账号 / 验证码</th><th>周期</th><th>连续失败</th><th>下次计划</th><th>状态</th><th>操作</th></tr></thead>' +
      '      <tbody id="ka-sites-tbody"><tr><td colspan="8">加载中...</td></tr></tbody>' +
      '    </table>' +
      '  </div>' +
      '</div>' +
      '<div class="grid-2">' +
      '  <div class="card">' +
      '    <div class="card-header"><h3 class="card-title">实时调试日志 (SSE)</h3></div>' +
      '    <div class="card-body"><pre id="ka-sse-console" class="terminal-box"></pre></div>' +
      '  </div>' +
      '  <div class="card">' +
      '    <div class="card-header"><h3 class="card-title">最近执行流水与故障截图</h3></div>' +
      '    <div class="card-body table-wrap" style="max-height:300px;overflow-y:auto;">' +
      '      <table><thead><tr><th>站点</th><th>触发</th><th>阶段</th><th>状态</th><th>截图</th></tr></thead><tbody id="ka-logs-tbody"></tbody></table>' +
      '    </div>' +
      '  </div>' +
      '</div>' +
      '<div id="ka-modal-host"></div>';

    document.getElementById("ka-sse-console").textContent = kaLogs.length ? kaLogs.join("\n") : "等待保活执行日志...";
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
            '<div class="card" style="margin-bottom:16px;border-color:#BFDBFE;background:#EFF6FF;">' +
            '  <div class="card-body" style="display:flex;justify-content:space-between;align-items:center;gap:12px;">' +
            '    <div style="color:#1E40AF;"><strong>未检测到宿主机 Chromium：</strong>请先前往「软件商店」检测 2 GB 内存+Swap 门禁并一键安装网站保活引擎。</div>' +
            '    <button id="ka-go-store" class="btn btn-primary btn-sm" type="button">前往软件商店安装</button>' +
            '  </div>' +
            '</div>';
          document.getElementById("ka-go-store").addEventListener("click", function () {
            var storeBtn = document.querySelector('#main-nav .nav-item[data-tab="store"]');
            if (storeBtn) storeBtn.click();
          });
        } else if (st.paused) {
          banner.innerHTML = '<div class="alert alert-danger">当前月流量熔断已触发，网站保活定时调度处于暂停状态（不影响手动测试）。</div>';
        } else {
          banner.innerHTML = "";
        }
      }

      var tb = document.getElementById("ka-sites-tbody");
      if (tb) {
        if (!sitesCache.length) {
          tb.innerHTML = '<tr><td colspan="8" style="color:#64748B;">暂无保活站点，点击右上角「添加保活站点」。</td></tr>';
        } else {
          tb.innerHTML = sitesCache.map(function (s) {
            var stCls = s.last_status === "success" ? "pill-green" : (s.last_status === "paused_alert" ? "pill-red" : "pill-gray");
            return '<tr>' +
              '<td><strong>' + api.esc(s.name) + '</strong></td>' +
              '<td><span class="pill pill-blue">' + api.esc(s.template) + '</span></td>' +
              '<td>' + api.esc(s.username) + '<div style="font-size:11px;color:#64748B;">' + api.esc(s.captcha_type) + (s.has_totp_secret ? " · 2FA" : "") + '</div></td>' +
              '<td>' + s.interval_days + ' 天</td>' +
              '<td>' + s.consecutive_failures + '</td>' +
              '<td style="font-size:12px;">' + (s.next_run_at ? api.esc(new Date(s.next_run_at).toLocaleString()) : "暂停待人工") + '</td>' +
              '<td><span class="pill ' + stCls + '">' + api.esc(s.last_status) + '</span></td>' +
              '<td>' +
              '  <button class="btn btn-primary btn-sm ka-test" data-id="' + s.id + '">测试</button> ' +
              '  <button class="btn btn-ghost btn-sm ka-edit" data-id="' + s.id + '">编辑</button> ' +
              '  <button class="btn btn-danger-outline btn-sm ka-del" data-id="' + s.id + '" data-name="' + api.esc(s.name) + '">删</button>' +
              '</td></tr>';
          }).join("");

          tb.querySelectorAll(".ka-test").forEach(function (b) {
            b.addEventListener("click", async function () {
              var id = b.getAttribute("data-id");
              try {
                await api.post("/api/keepalive/sites/" + id + "/test", {});
                appendKALog("site-" + id, "已触发手动测试（不影响原定调度时间）...");
              } catch (err) { api.toast(err.message, "error"); }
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
              await api.del("/api/keepalive/sites/" + b.getAttribute("data-id"));
              loadKeepaliveData();
            });
          });
        }
      }

      var ltb = document.getElementById("ka-logs-tbody");
      if (ltb) {
        var logs = logsRes.logs || [];
        ltb.innerHTML = logs.map(function (l) {
          var shotBtn = l.has_screenshot
            ? '<button class="btn btn-ghost btn-sm ka-shot" data-id="' + l.id + '">查看</button>'
            : '-';
          return '<tr>' +
            '<td>#' + l.site_id + '</td>' +
            '<td>' + api.esc(l.trigger_type) + '</td>' +
            '<td class="mono" style="font-size:11.5px;">' + api.esc(l.step_reached) + '</td>' +
            '<td><span class="pill ' + (l.status === "success" ? "pill-green" : "pill-red") + '" title="' + api.esc(l.error_message || "") + '">' + api.esc(l.status) + '</span></td>' +
            '<td>' + shotBtn + '</td>' +
            '</tr>';
        }).join("") || '<tr><td colspan="5" style="color:#64748B;">暂无执行记录</td></tr>';

        ltb.querySelectorAll(".ka-shot").forEach(function (b) {
          b.addEventListener("click", function () {
            var lid = b.getAttribute("data-id");
            var src = api.state.entryPrefix + "/api/keepalive/logs/" + lid + "/screenshot";
            showModal("故障全页截图 · 日志 #" + lid, '<img src="' + api.esc(src) + '" style="width:100%;border:1px solid #E2E8F0;border-radius:8px;">');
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
      extra_selectors: {}, totp_submit_selector: "", success_url_keyword: "", success_selector: "", browse_urls: [], interval_days: 7, enabled: true
    };
    var sel = s.extra_selectors || {};
    var tplOpts = '<option value="custom">自定义网站</option>' + templatesCache.map(function (t) {
      return '<option value="' + api.esc(t.id) + '">' + api.esc(t.name) + '</option>';
    }).join("");

    var body =
      '<div class="form-grid">' +
      '  <div class="form-group"><label>快速模板</label><select id="ka-tpl">' + tplOpts + '</select></div>' +
      '  <div class="form-group"><label>站点名称</label><input id="ka-name" type="text" value="' + api.esc(s.name) + '"></div>' +
      '  <div class="form-group"><label>登录页 URL</label><input id="ka-url" type="text" value="' + api.esc(s.login_url) + '"></div>' +
      '  <div class="form-group"><label>保活周期 (天)</label><input id="ka-days" type="number" value="' + (s.interval_days || 7) + '"></div>' +
      '  <div class="form-group"><label>登录账号 / Email</label><input id="ka-user" type="text" value="' + api.esc(s.username) + '"></div>' +
      '  <div class="form-group"><label>登录密码' + (s.has_password ? ' (留空不变)' : '') + '</label><input id="ka-pwd" type="password"></div>' +
      '  <div class="form-group"><label>TOTP 2FA 密钥' + (s.has_totp_secret ? ' (已保存)' : '') + '</label><input id="ka-totp" type="password" placeholder="可选 Base32"></div>' +
      '  <div class="form-group"><label>2FA 独立提交按钮选择器</label><input id="ka-totp-btn" type="text" value="' + api.esc(s.totp_submit_selector || "") + '"></div>' +
      '  <div class="form-group"><label>验证码类型</label><select id="ka-ctype"><option value="none">无</option><option value="recaptcha_v2">reCAPTCHA v2</option><option value="turnstile">Cloudflare Turnstile</option><option value="hcaptcha">hCaptcha</option></select></div>' +
      '  <div class="form-group"><label>打码平台</label><select id="ka-cprov"><option value="none">无</option><option value="2captcha">2Captcha</option><option value="capsolver">CapSolver</option></select></div>' +
      '  <div class="form-group"><label>打码 API Key' + (s.has_captcha_api_key ? ' (已保存)' : '') + '</label><input id="ka-ckey" type="password"></div>' +
      '  <div class="form-group"><label>SOCKS5 代理 (可选)' + (s.has_proxy_url ? ' (已保存)' : '') + '</label><input id="ka-proxy" type="text" placeholder="socks5://user:pass@127.0.0.1:1080"></div>' +
      '  <div class="form-group"><label>成功 URL 关键词 (AND)</label><input id="ka-ok-url" type="text" value="' + api.esc(s.success_url_keyword || "") + '"></div>' +
      '  <div class="form-group"><label>成功 DOM 选择器 (AND)</label><input id="ka-ok-sel" type="text" value="' + api.esc(s.success_selector || "") + '"></div>' +
      '</div>' +
      '<div class="secret-box">' +
      '  <label class="check-row" style="margin-bottom:8px;"><input id="ka-twostep" type="checkbox" ' + (sel.two_step ? "checked" : "") + '> 两步登录流程（Step 1 邮箱页 -> Step 2 密码页）</label>' +
      '  <div class="form-grid">' +
      '    <div class="form-group"><label>账号选择器</label><input id="ka-sel-u" type="text" value="' + api.esc(sel.username_selector || "") + '"></div>' +
      '    <div class="form-group"><label>密码选择器</label><input id="ka-sel-p" type="text" value="' + api.esc(sel.password_selector || "") + '"></div>' +
      '    <div class="form-group"><label>下一步/提交选择器</label><input id="ka-sel-sub" type="text" value="' + api.esc(sel.submit_selector || "") + '"></div>' +
      '    <div class="form-group"><label>只读巡检 URL（逗号分隔）</label><input id="ka-browse" type="text" value="' + api.esc((s.browse_urls || []).join(",")) + '"></div>' +
      '  </div>' +
      '</div>' +
      '<div class="form-group"><label class="check-row"><input id="ka-en" type="checkbox" ' + (s.enabled !== false ? "checked" : "") + '> 启用定时保活</label></div>' +
      '<button id="ka-save-btn" class="btn btn-primary" type="button">' + (isEdit ? "保存修改" : "保存站点") + '</button>';

    showModal(isEdit ? ("编辑保活站点 · " + s.name) : "新建保活站点", body);
    document.getElementById("ka-tpl").value = s.template || "custom";
    document.getElementById("ka-ctype").value = s.captcha_type || "none";
    document.getElementById("ka-cprov").value = s.captcha_provider || "none";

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
        interval_days: parseInt(document.getElementById("ka-days").value, 10) || 7,
        enabled: document.getElementById("ka-en").checked,
        extra_selectors: {
          two_step: document.getElementById("ka-twostep").checked,
          username_selector: document.getElementById("ka-sel-u").value.trim(),
          password_selector: document.getElementById("ka-sel-p").value.trim(),
          submit_selector: document.getElementById("ka-sel-sub").value.trim(),
          next_button_selector: document.getElementById("ka-sel-sub").value.trim()
        }
      };
      try {
        if (isEdit) {
          await api.put("/api/keepalive/sites/" + s.id, payload);
        } else {
          await api.post("/api/keepalive/sites", payload);
        }
        api.toast("保活站点已加密保存", "success");
        closeModal();
        loadKeepaliveData();
      } catch (err) { api.toast(err.message, "error"); }
    });
  }

  function showModal(title, bodyHTML) {
    var host = document.getElementById("ka-modal-host");
    host.innerHTML =
      '<div class="modal-backdrop"><div class="modal-card" style="max-width:740px;max-height:90vh;display:flex;flex-direction:column;">' +
      '  <div class="modal-header" style="display:flex;justify-content:space-between;align-items:center;"><h3>' + api.esc(title) + '</h3><button id="ka-m-close" class="btn btn-ghost btn-sm">关闭</button></div>' +
      '  <div class="modal-body" style="overflow-y:auto;">' + bodyHTML + '</div>' +
      '</div></div>';
    document.getElementById("ka-m-close").addEventListener("click", closeModal);
  }

  function closeModal() {
    var host = document.getElementById("ka-modal-host");
    if (host) host.innerHTML = "";
  }

  global.VpsModules = global.VpsModules || {};
  global.VpsModules.keepalive = renderKeepaliveModule;
})(window);
