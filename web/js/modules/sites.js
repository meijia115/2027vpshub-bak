(function (global) {
  "use strict";

  var api = global.VpsApi;
  var ui = global.VpsUI;
  var activeSub = "sites";
  var sitesData = { sites: [], fsm: {}, presets: [], panel: {} };
  var certsData = { certs: [], acme_settings: {} };

  var DNS_PRESET_FIELDS = {
    dns_cf: [
      { key: "CF_Token", label: "Cloudflare API Token (CF_Token)" },
      { key: "CF_Account_ID", label: "Account ID（可选，CF_Account_ID）" }
    ],
    dns_ali: [
      { key: "Ali_Key", label: "Aliyun AccessKey ID (Ali_Key)" },
      { key: "Ali_Secret", label: "Aliyun AccessKey Secret (Ali_Secret)" }
    ],
    dns_dp: [
      { key: "DP_Id", label: "DNSPod ID (DP_Id)" },
      { key: "DP_Key", label: "DNSPod Token (DP_Key)" }
    ],
    dns_aws: [
      { key: "AWS_ACCESS_KEY_ID", label: "AWS_ACCESS_KEY_ID" },
      { key: "AWS_SECRET_ACCESS_KEY", label: "AWS_SECRET_ACCESS_KEY" }
    ]
  };

  function normalizeSubtab(sub) {
    if (sub === "certs") return "certs";
    if (sub === "migrate") return "migrate";
    return "sites";
  }

  function openGlobalAcmeLogs(topic, msg) {
    if (global.VpsApp && global.VpsApp.logDrawer) {
      if (msg) {
        global.VpsApp.logDrawer.setRunning(true, "证书任务执行中");
        global.VpsApp.logDrawer.append(topic || "acme", msg);
      }
      global.VpsApp.logDrawer.open();
    }
  }

  window.addEventListener("vpshub:acme_done", function (e) {
    var d = e.detail || {};
    try {
      var parsed = JSON.parse(d.message || "{}");
      if (parsed.ok) {
        api.toast((parsed.topic || "证书") + ": " + (parsed.message || "完成"), "success");
      } else {
        api.toast((parsed.topic || "证书") + " 失败: " + (parsed.message || ""), "error");
      }
    } catch (_) {}
    if (document.getElementById("certs-table-body")) {
      loadCertsAndRender();
    }
  });

  function switchSubtab(sub) {
    activeSub = normalizeSubtab(sub);
    document.querySelectorAll("#sites-subtabs .subtab-btn").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-sub") === activeSub);
    });
    renderSubBody();
  }

  async function renderSitesModule(container, opts) {
    if (opts && opts.subtab) {
      activeSub = normalizeSubtab(opts.subtab);
    }

    container.innerHTML =
      '<div class="subtabs" id="sites-subtabs">' +
      '  <button type="button" class="subtab-btn ' + (activeSub === "sites" ? "active" : "") + '" data-sub="sites">站点管理 (Caddy)</button>' +
      '  <button type="button" class="subtab-btn ' + (activeSub === "certs" ? "active" : "") + '" data-sub="certs">证书管理 (acme.sh)</button>' +
      '  <button type="button" class="subtab-btn ' + (activeSub === "migrate" ? "active" : "") + '" data-sub="migrate">面板 443 隐身迁移</button>' +
      '</div>' +
      '<div id="sites-module-body"></div>' +
      '<div id="sites-modal-host"></div>';

    container.querySelectorAll("#sites-subtabs .subtab-btn").forEach(function (b) {
      b.addEventListener("click", function () {
        switchSubtab(b.getAttribute("data-sub"));
      });
    });

    await renderSubBody();
  }

  async function renderSubBody() {
    var body = document.getElementById("sites-module-body");
    if (!body) return;
    if (activeSub === "certs") {
      await renderCertsTab(body);
    } else if (activeSub === "migrate") {
      await renderMigrateTab(body);
    } else {
      await renderSitesTab(body);
    }
  }

  // ==================== TAB 1: SITES (CADDY) ====================
  async function renderSitesTab(body) {
    body.innerHTML = '<div class="card"><div class="card-body">加载站点与服务状态中...</div></div>';
    try {
      var settled = await Promise.allSettled([
        api.get("/api/sites"),
        api.get("/api/certs")
      ]);
      if (settled[0].status !== "fulfilled") {
        throw settled[0].reason || new Error("加载站点失败");
      }
      var res = settled[0].value;
      var certsRes = settled[1].status === "fulfilled" ? settled[1].value : { certs: [], acme_settings: {} };
      sitesData = res;
      certsData = certsRes;

      var fsm = res.fsm || {};
      var isCoexist443 = !!fsm.proxy_protocol_127_0_0_1_8443;
      var modeBadge = isCoexist443
        ? '<span class="pill pill-green">与 Xray Reality 共用 443 模式 ' + ui.tip("与 Xray Reality 共用 443 模式", "当前由 Xray 在 TCP 443 统一接待外网连接，识别为正常网页访客时通过本地 127.0.0.1:8443 (proxy_protocol) 转发给 Caddy，并自动透传访客真实 IP。") + '</span>'
        : '<span class="pill pill-blue">标准 HTTPS 模式 ' + ui.tip("标准 HTTPS 模式", "当前 Caddy 在 127.0.0.1:8443 使用标准 TLS 直接承接网站访问，适合单独建站或未开启 Xray 节点时使用。") + '</span>';

      body.innerHTML =
        '<div class="card">' +
        '  <div class="card-header" style="flex-wrap:wrap;">' +
        '    <div>' +
        '      <h2 class="card-title">Caddy 站点管理</h2>' +
        '      <div class="card-sub">自动配置 HTTPS 与危险路径（.env/.git/*.sqlite*）屏蔽；:80 始终保持明文 HTTP 证书续期放行</div>' +
        '    </div>' +
        '    <div class="btn-row">' + modeBadge +
        '      <button id="btn-view-caddyfile" class="btn btn-ghost btn-sm" type="button">查看 Caddyfile</button>' +
        '      <button id="btn-go-migrate-sub" class="btn btn-ghost btn-sm" type="button">面板 443 迁移</button>' +
        '      <button id="btn-new-site" class="btn btn-primary btn-sm" type="button">新建站点</button>' +
        '    </div>' +
        '  </div>' +
        '  <div class="card-body table-wrap">' +
        '    <table>' +
        '      <thead><tr><th>域名</th><th>类型</th><th>目录 / 上游目标</th><th>跨模块引用</th><th>状态</th><th>操作</th></tr></thead>' +
        '      <tbody id="sites-table-body"></tbody>' +
        '    </table>' +
        '  </div>' +
        '</div>';

      renderSitesRows();

      document.getElementById("btn-new-site").addEventListener("click", function () { openSiteModal(null); });
      document.getElementById("btn-view-caddyfile").addEventListener("click", openCaddyfileModal);
      document.getElementById("btn-go-migrate-sub").addEventListener("click", function () { switchSubtab("migrate"); });
    } catch (err) {
      body.innerHTML = '<div class="card"><div class="card-body" style="color:var(--danger);">加载失败: ' + api.esc(err.message) + '</div></div>';
    }
  }

  function renderSitesRows() {
    var tbody = document.getElementById("sites-table-body");
    if (!tbody) return;
    var list = sitesData.sites || [];
    if (list.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" style="color:var(--muted);">暂无托管站点，点击右上角「新建站点」添加。</td></tr>';
      return;
    }

    var typeLabel = { static: "静态站", php: "PHP 8.3", proxy: "反向代理", panel: "面板入口" };
    tbody.innerHTML = list.map(function (s) {
      var target = (s.site_type === "proxy" || s.site_type === "panel") ? s.upstream_url : s.root_path;
      var badges = [];
      if (s.xray_referenced) badges.push('<span class="pill pill-blue">Xray 伪装引用</span>');
      if (s.hy2_referenced) badges.push('<span class="pill pill-green">Hy2 域名绑定</span>');
      if (s.is_panel) badges.push('<span class="pill pill-gray">控制面板</span>');
      if (badges.length === 0) badges.push('<span style="color:var(--muted);">-</span>');

      var btns = '';
      if (s.site_type === "static" || s.site_type === "php") {
        btns += '<button type="button" class="btn btn-ghost btn-sm" data-sact="files" data-id="' + s.id + '">上传程序 / 文件管理</button> ';
      }
      btns += '<button type="button" class="btn btn-ghost btn-sm" data-sact="edit" data-id="' + s.id + '">编辑</button> ';
      if (!s.is_panel) {
        btns += '<button type="button" class="btn btn-danger-outline btn-sm" data-sact="del" data-id="' + s.id + '">删除</button>';
      }

      return '<tr>' +
        '<td class="mono"><strong>' + api.esc(s.domain) + '</strong></td>' +
        '<td><span class="pill pill-gray">' + api.esc(typeLabel[s.site_type] || s.site_type) + '</span></td>' +
        '<td class="mono">' + api.esc(target || "-") + '</td>' +
        '<td>' + badges.join(" ") + '</td>' +
        '<td><span class="pill ' + (s.enabled ? "pill-green" : "pill-gray") + '">' + (s.enabled ? "已启用" : "已停用") + '</span></td>' +
        '<td><div class="btn-row">' + btns + '</div></td>' +
        '</tr>';
    }).join("");

    tbody.querySelectorAll("[data-sact]").forEach(function (b) {
      b.addEventListener("click", function () {
        var id = parseInt(b.getAttribute("data-id"), 10);
        var act = b.getAttribute("data-sact");
        var site = (sitesData.sites || []).find(function (x) { return x.id === id; });
        if (act === "files" && site) openSiteFilesModal(site);
        if (act === "edit" && site) openSiteModal(site);
        if (act === "del" && site) deleteSiteConfirm(site);
      });
    });
  }

  async function deleteSiteConfirm(site) {
    if (site.xray_referenced) {
      api.toast("站点 " + site.domain + " 正被 Xray Reality 引用，请先在「节点管理」切换伪装目标后再删除！", "error");
      return;
    }
    var ok = await api.confirm("删除站点", "确定删除站点 " + site.domain + " 吗？删除后将立即执行 caddy validate 并重载生效。");
    if (!ok) return;
    try {
      await api.del("/api/sites/" + site.id);
      api.toast("站点已删除", "success");
      renderSubBody();
    } catch (err) {
      api.toast(err.message, "error");
    }
  }

  function openSiteModal(existing) {
    var isEdit = !!existing;
    var s = existing || { domain: "", site_type: "static", root_path: "", upstream_url: "", php_fpm_sock: "/run/php/php8.3-fpm.sock", cert_domain: "", extra_caddy_snippet: "", enabled: true, is_panel: false };
    var allCerts = certsData.certs || [];
    var validCerts = allCerts.filter(function (c) { return c && c.cert_exists; });

    var certs = allCerts.map(function (c) {
      return '<option value="' + api.esc(c.domain) + '">' + api.esc(c.domain) + (c.cert_exists ? "" : " (未签发)") + '</option>';
    }).join("");
    var presetBtns = (sitesData.presets || []).map(function (p) {
      return '<button type="button" class="btn btn-ghost btn-sm" data-preset="' + api.esc(p.upstream_url) + '">' + api.esc(p.label) + '</button>';
    }).join(" ");

    var noCertTip = (!isEdit && validCerts.length === 0)
      ? '<div class="alert alert-warning dash-alert-row" style="margin-bottom:12px;">' +
        '  <div class="dash-alert-text"><strong>尚未检测到可用 HTTPS 证书：</strong>建议先为域名签发免费证书，否则将临时使用自签证书。</div>' +
        '  <button type="button" id="site-modal-go-cert" class="btn btn-primary btn-xs">前往证书管理签发</button>' +
        '</div>'
      : '';

    var body =
      noCertTip +
      '<div class="form-grid">' +
      '  <div class="form-group"><label>站点域名 (FQDN)</label><input id="site-domain" type="text" placeholder="web.example.com" value="' + api.esc(s.domain) + '" ' + (s.is_panel ? "disabled" : "") + '></div>' +
      '  <div class="form-group"><label>站点类型</label><select id="site-type" ' + (s.is_panel ? "disabled" : "") + '><option value="static">静态站点</option><option value="php">PHP 8.3 站点</option><option value="proxy">反向代理</option>' + (s.is_panel ? '<option value="panel">面板入口</option>' : '') + '</select></div>' +
      '</div>' +
      '<div class="form-group"><label>绑定证书域名（留空默认同域名或使用自签兜底）</label><select id="site-cert"><option value="">自动匹配 / 自签兜底</option>' + certs + '</select></div>' +
      '<div id="site-dir-wrap" class="form-group">' +
      '  <label>网站根目录</label>' +
      '  <input id="site-root" type="text" placeholder="/var/www/example.com" value="' + api.esc(s.root_path) + '">' +
      '  <div class="form-hint">默认自动创建 <code>/var/www/&lt;域名&gt;</code></div>' +
      '</div>' +
      '<div id="site-php-wrap" class="form-group hidden"><label>PHP-FPM Unix Socket</label><input id="site-sock" type="text" value="' + api.esc(s.php_fpm_sock || "/run/php/php8.3-fpm.sock") + '"></div>' +
      '<div id="site-proxy-wrap" class="hidden">' +
      '  <div class="form-group"><label>反代上游地址</label><input id="site-upstream" type="text" placeholder="http://127.0.0.1:8080" value="' + api.esc(s.upstream_url) + '"></div>' +
      '  <div class="btn-row" style="margin-bottom:12px;">' + presetBtns + '</div>' +
      '</div>' +
      '<div class="form-group"><label>附加 Caddyfile 指令（可选）</label><textarea id="site-extra" rows="3">' + api.esc(s.extra_caddy_snippet || "") + '</textarea></div>' +
      '<div class="form-group"><label class="checkbox-row"><input id="site-enabled" type="checkbox" ' + (s.enabled ? "checked" : "") + '> 启用该站点</label></div>' +
      '<button id="site-save-btn" class="btn btn-primary" type="button">' + (isEdit ? "保存并校验重载 Caddy" : "创建并校验重载 Caddy") + '</button>';

    showModal(isEdit ? ("编辑站点 · " + s.domain) : "新建 Caddy 站点", body);
    document.getElementById("site-type").value = s.site_type;
    document.getElementById("site-cert").value = s.cert_domain || "";

    var goCertBtn = document.getElementById("site-modal-go-cert");
    if (goCertBtn) {
      goCertBtn.addEventListener("click", function () {
        closeModal();
        switchSubtab("certs");
      });
    }

    var domainInput = document.getElementById("site-domain");
    var rootInput = document.getElementById("site-root");
    var rootManuallyEdited = isEdit && s.root_path !== "";
    if (!isEdit && domainInput.value.trim() && !rootInput.value.trim()) {
      rootInput.value = "/var/www/" + domainInput.value.trim();
    }
    domainInput.addEventListener("input", function () {
      if (!isEdit && !rootManuallyEdited) {
        var dom = domainInput.value.trim();
        rootInput.value = dom ? ("/var/www/" + dom) : "";
      }
    });
    rootInput.addEventListener("input", function () {
      if (!isEdit) {
        rootManuallyEdited = rootInput.value.trim() !== "";
      }
    });

    function syncTypeVisibility() {
      var t = document.getElementById("site-type").value;
      document.getElementById("site-dir-wrap").classList.toggle("hidden", t === "proxy" || t === "panel");
      document.getElementById("site-php-wrap").classList.toggle("hidden", t !== "php");
      document.getElementById("site-proxy-wrap").classList.toggle("hidden", t !== "proxy");
    }
    syncTypeVisibility();
    document.getElementById("site-type").addEventListener("change", syncTypeVisibility);

    document.querySelectorAll("[data-preset]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        document.getElementById("site-upstream").value = btn.getAttribute("data-preset");
      });
    });

    document.getElementById("site-save-btn").addEventListener("click", async function () {
      var btn = document.getElementById("site-save-btn");
      var payload = {
        domain: document.getElementById("site-domain").value.trim(),
        site_type: document.getElementById("site-type").value,
        root_path: document.getElementById("site-root").value.trim(),
        php_fpm_sock: document.getElementById("site-sock").value.trim(),
        upstream_url: document.getElementById("site-upstream").value.trim(),
        cert_domain: document.getElementById("site-cert").value,
        extra_caddy_snippet: document.getElementById("site-extra").value,
        enabled: document.getElementById("site-enabled").checked
      };
      ui.setButtonLoading(btn, true, "校验重载中...");
      try {
        if (isEdit) {
          await api.put("/api/sites/" + s.id, payload);
          api.toast("站点已更新并通过 caddy validate 校验", "success");
        } else {
          await api.post("/api/sites", payload);
          api.toast("站点已创建并通过 caddy validate 校验", "success");
        }
        closeModal();
        renderSubBody();
      } catch (err) {
        api.toast(err.message, "error");
        ui.setButtonLoading(btn, false);
      }
    });
  }

  async function openCaddyfileModal() {
    var btn = document.getElementById("btn-view-caddyfile");
    if (btn) ui.setButtonLoading(btn, true, "读取中...");
    showModal("实时 Caddyfile 预览", '<pre id="cf-pre" class="terminal-box">加载中...</pre>');
    try {
      var res = await api.get("/api/sites/caddyfile");
      var pre = document.getElementById("cf-pre");
      if (pre) pre.textContent = res.caddyfile || "(暂无 Caddyfile 内容)";
    } catch (err) {
      var preErr = document.getElementById("cf-pre");
      if (preErr) preErr.textContent = "加载失败: " + err.message;
    } finally {
      if (btn) ui.setButtonLoading(btn, false);
    }
  }

  // ==================== TAB 2: CERTS (ACME.SH) ====================
  async function renderCertsTab(body) {
    body.innerHTML =
      '<div class="card">' +
      '  <div class="card-header" style="flex-wrap:wrap;">' +
      '    <div>' +
      '      <h2 class="card-title">acme.sh SSL/TLS 证书中心</h2>' +
      '      <div class="card-sub">支持 Google Trust Services (GTS EAB) / Let\'s Encrypt / ZeroSSL · 到期 &lt; 15 天自动续期失败邮件告警</div>' +
      '    </div>' +
      '    <div class="btn-row">' +
      '      <button id="btn-view-acme-logs" class="btn btn-ghost btn-sm" type="button">查看签发日志</button>' +
      '      <button id="btn-issue-cert" class="btn btn-primary btn-sm" type="button">申请签发新证书</button>' +
      '    </div>' +
      '  </div>' +
      '  <div class="card-body table-wrap">' +
      '    <table>' +
      '      <thead><tr><th>域名 / SAN</th><th>CA / 验证</th><th>证书路径 (0640)</th><th>剩余有效期</th><th>状态 / 错误</th><th>操作</th></tr></thead>' +
      '      <tbody id="certs-table-body"><tr><td colspan="6">加载中...</td></tr></tbody>' +
      '    </table>' +
      '  </div>' +
      '</div>';

    document.getElementById("btn-view-acme-logs").addEventListener("click", function () {
      if (global.VpsApp && global.VpsApp.logDrawer) {
        global.VpsApp.logDrawer.toggle();
      }
    });
    document.getElementById("btn-issue-cert").addEventListener("click", openIssueCertModal);
    await loadCertsAndRender();
  }

  async function loadCertsAndRender() {
    try {
      var res = await api.get("/api/certs");
      certsData = res;
      var tbody = document.getElementById("certs-table-body");
      if (!tbody) return;
      var list = res.certs || [];
      if (list.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" style="color:var(--muted);">暂无托管证书，点击右上角「申请签发新证书」。</td></tr>';
        return;
      }
      tbody.innerHTML = list.map(function (c) {
        var days = c.days_remaining || 0;
        var pct = Math.max(0, Math.min(100, Math.round((days / 90) * 100)));
        var toneCls = days < 15 ? "is-danger" : (days < 30 ? "is-warn" : "is-success");
        var errPill = c.last_renew_error
          ? '<span class="pill pill-red" title="' + api.esc(c.last_renew_error) + '">续期失败</span>'
          : (c.cert_exists ? '<span class="pill pill-green">有效</span>' : '<span class="pill pill-gray">文件缺失</span>');

        return '<tr>' +
          '<td class="mono"><strong>' + api.esc(c.domain) + '</strong>' + ((c.san_domains || []).length ? '<div style="font-size:11.5px;color:var(--muted);">SAN: ' + api.esc(c.san_domains.join(", ")) + '</div>' : '') + '</td>' +
          '<td><span class="pill pill-blue">' + api.esc(c.ca_provider.toUpperCase()) + '</span> <span class="pill pill-gray">' + api.esc(c.challenge_type.toUpperCase()) + (c.dns_provider ? " · " + api.esc(c.dns_provider) : "") + '</span></td>' +
          '<td class="mono" style="font-size:11.5px;">' + api.esc(c.cert_path) + '</td>' +
          '<td><div style="font-size:12px;font-weight:600;">' + days + ' 天</div><div class="progress-track" style="width:110px;height:6px;margin-top:4px;"><div class="progress-fill ' + toneCls + '" style="width:' + pct + '%;"></div></div></td>' +
          '<td>' + errPill + (c.last_renew_error ? '<div style="font-size:11px;color:var(--danger);max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">' + api.esc(c.last_renew_error) + '</div>' : '') + '</td>' +
          '<td><div class="btn-row"><button type="button" class="btn btn-ghost btn-sm" data-cact="renew" data-id="' + c.id + '">立即续期</button><button type="button" class="btn btn-danger-outline btn-sm" data-cact="del" data-id="' + c.id + '" data-dom="' + api.esc(c.domain) + '">删除</button></div></td>' +
          '</tr>';
      }).join("");

      tbody.querySelectorAll("[data-cact]").forEach(function (b) {
        b.addEventListener("click", async function () {
          var id = parseInt(b.getAttribute("data-id"), 10);
          var act = b.getAttribute("data-cact");
          if (act === "renew") {
            ui.setButtonLoading(b, true, "提交中...");
            try {
              await api.post("/api/certs/" + id + "/renew", {});
              openGlobalAcmeLogs("renew-" + id, "已提交手动续期任务...");
              api.toast("续期任务已提交，请在任务日志中查看实时进度");
            } catch (err) {
              api.toast(err.message, "error");
            } finally {
              if (document.body.contains(b)) ui.setButtonLoading(b, false);
            }
          } else if (act === "del") {
            var dom = b.getAttribute("data-dom");
            var ok = await api.confirm("删除证书", "确定删除证书 " + dom + " 吗？如被面板或运行中 Hysteria 2 引用将被拦截。");
            if (!ok) return;
            try {
              await api.del("/api/certs/" + id);
              api.toast("证书已删除", "success");
              loadCertsAndRender();
            } catch (err) {
              api.toast(err.message, "error");
            }
          }
        });
      });
    } catch (err) {
      api.toast("加载证书列表失败: " + err.message, "error");
    }
  }

  function openIssueCertModal() {
    var s = certsData.acme_settings || {};
    var body =
      '<div class="form-grid">' +
      '  <div class="form-group"><label>主域名 (FQDN)</label><input id="ic-domain" type="text" placeholder="example.com"></div>' +
      '  <div class="form-group"><label>备用 SAN 域名（可选，逗号分隔）</label><input id="ic-san" type="text" placeholder="www.example.com"></div>' +
      '  <div class="form-group"><label>CA 机构</label><select id="ic-ca"><option value="letsencrypt">Let\'s Encrypt</option><option value="gts">Google Trust Services (GTS)</option><option value="zerossl">ZeroSSL</option></select></div>' +
      '  <div class="form-group"><label>联系邮箱 (GTS / ZeroSSL 必填)</label><input id="ic-email" type="email" value="' + api.esc(s.email || "") + '" placeholder="admin@example.com"></div>' +
      '</div>' +
      '<div id="ic-gts-box" class="secret-box hidden">' +
      '  <div style="font-weight:600;margin-bottom:8px;">Google Trust Services EAB 一次性绑定 ' + (s.gts_registered ? '<span class="pill pill-green">已绑定</span>' : '') + '</div>' +
      '  <div class="form-grid">' +
      '    <div class="form-group" style="margin-bottom:0;"><label>EAB Key ID</label><input id="ic-eab-kid" type="text" value="' + api.esc(s.gts_eab_kid || "") + '"></div>' +
      '    <div class="form-group" style="margin-bottom:0;"><label>EAB HMAC Key</label>' + ui.secretField({ id: "ic-eab-hmac", copyable: false, placeholder: s.has_gts_eab_hmac ? "已加密保存（留空保留）" : "输入 HMAC Key" }) + '</div>' +
      '  </div>' +
      '</div>' +
      '<div class="gh-notice" style="margin-bottom:12px;">' +
      '  <strong>验证方式怎么选？</strong>' +
      '  <div style="margin-top:4px;font-size:12px;line-height:1.55;">' +
      '    • <strong>HTTP-01（新手推荐）：</strong>域名已直连解析到本机公网 IP 且 80 端口畅通时选此项，无需任何 API 密钥。<br>' +
      '    • <strong>DNS-01（泛域名 / 套 CDN 必选）：</strong>通过域名服务商 API 自动添加 TXT 解析验证，支持签发 <code>*.example.com</code> 或已开启 Cloudflare 代理的域名。' +
      '  </div>' +
      '</div>' +
      '<div class="form-grid">' +
      '  <div class="form-group"><label>验证方式</label><select id="ic-challenge"><option value="http01">HTTP-01 (复用 :80 Webroot · 无需密钥)</option><option value="dns01">DNS-01 (API 自动解析 · 支持泛域名)</option></select></div>' +
      '  <div class="form-group hidden" id="ic-dns-prov-wrap"><label>DNS 服务商</label><select id="ic-dns-prov"><option value="dns_cf">Cloudflare (dns_cf)</option><option value="dns_ali">阿里云 DNS (dns_ali)</option><option value="dns_dp">DNSPod (dns_dp)</option><option value="dns_aws">AWS Route53 (dns_aws)</option></select></div>' +
      '</div>' +
      '<div id="ic-dns-fields" class="hidden"></div>' +
      '<div class="form-group"><label class="check-row"><input id="ic-auto" type="checkbox" checked> 开启到期自动续期</label></div>' +
      '<button id="ic-submit" class="btn btn-primary" type="button">提交签发任务</button>';

    showModal("申请签发 ACME 证书", body);
    document.getElementById("ic-ca").value = s.default_ca || "letsencrypt";

    function syncCA() {
      document.getElementById("ic-gts-box").classList.toggle("hidden", document.getElementById("ic-ca").value !== "gts");
    }
    function syncChallenge() {
      var isDNS = document.getElementById("ic-challenge").value === "dns01";
      document.getElementById("ic-dns-prov-wrap").classList.toggle("hidden", !isDNS);
      document.getElementById("ic-dns-fields").classList.toggle("hidden", !isDNS);
      if (isDNS) renderDNSInputs();
    }
    function renderDNSInputs() {
      var prov = document.getElementById("ic-dns-prov").value;
      var defs = DNS_PRESET_FIELDS[prov] || [];
      document.getElementById("ic-dns-fields").innerHTML = '<div class="form-grid">' + defs.map(function (f, idx) {
        var inpId = "ic-dns-kv-" + idx;
        return '<div class="form-group" data-dns-wrap="' + api.esc(f.key) + '">' +
          '<label>' + api.esc(f.label) + '</label>' +
          ui.secretField({ id: inpId, copyable: false, placeholder: "加密存储并通过环境变量安全注入" }) +
          '</div>';
      }).join("") + '</div>';

      defs.forEach(function (f, idx) {
        var el = document.getElementById("ic-dns-kv-" + idx);
        if (el) {
          el.classList.add("ic-dns-kv");
          el.setAttribute("data-k", f.key);
        }
      });
    }

    syncCA();
    syncChallenge();
    document.getElementById("ic-ca").addEventListener("change", syncCA);
    document.getElementById("ic-challenge").addEventListener("change", syncChallenge);
    document.getElementById("ic-dns-prov").addEventListener("change", renderDNSInputs);

    document.getElementById("ic-submit").addEventListener("click", async function () {
      var btn = document.getElementById("ic-submit");
      var dnsCreds = {};
      document.querySelectorAll(".ic-dns-kv").forEach(function (inp) {
        var v = inp.value.trim();
        if (v) dnsCreds[inp.getAttribute("data-k")] = v;
      });
      var sans = document.getElementById("ic-san").value.split(",").map(function (x) { return x.trim(); }).filter(Boolean);
      var domVal = document.getElementById("ic-domain").value.trim();
      ui.setButtonLoading(btn, true, "提交中...");
      try {
        await api.post("/api/certs/issue", {
          domain: domVal,
          san_domains: sans,
          ca_provider: document.getElementById("ic-ca").value,
          challenge_type: document.getElementById("ic-challenge").value,
          dns_provider: document.getElementById("ic-dns-prov").value,
          dns_creds: dnsCreds,
          email: document.getElementById("ic-email").value.trim(),
          gts_eab_kid: document.getElementById("ic-eab-kid").value.trim(),
          gts_eab_hmac_key: document.getElementById("ic-eab-hmac").value.trim(),
          auto_renew: document.getElementById("ic-auto").checked
        });
        openGlobalAcmeLogs(domVal || "acme", "已提交证书签发任务...");
        closeModal();
      } catch (err) {
        api.toast(err.message, "error");
        ui.setButtonLoading(btn, false);
      }
    });
  }

  // ==================== TAB 3: PANEL 443 MIGRATION ====================
  async function renderMigrateTab(body) {
    body.innerHTML = '<div class="card"><div class="card-body">加载面板 443 迁移与自检状态中...</div></div>';
    try {
      var settled = await Promise.allSettled([
        api.get("/api/sites"),
        api.get("/api/certs"),
        api.get("/api/system/overview")
      ]);
      if (settled[0].status !== "fulfilled") {
        throw settled[0].reason || new Error("加载站点配置失败");
      }
      var res = settled[0].value;
      var certsRes = settled[1].status === "fulfilled" ? settled[1].value : { certs: [] };
      var ovRes = settled[2].status === "fulfilled" ? settled[2].value : null;

      sitesData = res;
      certsData = certsRes;
      var panel = res.panel || {};
      var validCerts = (certsRes.certs || []).filter(function (c) { return c && c.cert_exists; });
      var svcs = (ovRes && Array.isArray(ovRes.services)) ? ovRes.services : [];
      var caddyInstalled = svcs.some(function (s) {
        var name = String((s && (s.slug || s.name)) || "").toLowerCase();
        return name.indexOf("caddy") !== -1 && s.installed;
      });
      var hostInfo = (ovRes && ovRes.host) ? ovRes.host : {};
      var ipv4 = hostInfo.public_ipv4 || "";

      var certOptions = validCerts.map(function (c) {
        return '<option value="' + api.esc(c.domain) + '">' + api.esc(c.domain) + ' (剩余 ' + c.days_remaining + ' 天)</option>';
      }).join("");

      body.innerHTML =
        '<div class="card" style="margin-bottom:16px;">' +
        '  <div class="card-header" style="flex-wrap:wrap;">' +
        '    <div>' +
        '      <h2 class="card-title">面板 443 隐身迁移状态</h2>' +
        '      <div class="card-sub">将管理后台隐藏到您的 HTTPS 域名下，关闭裸露的临时高位端口，与网站及节点共用 443 端口</div>' +
        '    </div>' +
        (panel.migrated_443
          ? '<span class="pill pill-green">已隐身迁移: ' + api.esc(panel.domain || "") + '</span>'
          : '<span class="pill pill-amber">当前使用临时高位端口 :' + api.esc(String(panel.port || "-")) + '</span>') +
        '  </div>' +
        '  <div class="card-body">' +
        '    <div class="sites-check-list">' +
        '      <div class="sites-check-item">' +
        '        <div>' +
        '          <div class="sites-check-title">1. Caddy 网页服务已安装</div>' +
        '          <div class="sites-check-desc">由 Caddy 在本地 8443 端口承接 HTTPS 反向代理并隐藏面板后台路径。</div>' +
        '        </div>' +
        '        <div class="btn-row">' +
        (caddyInstalled
          ? '<span class="pill pill-green">已安装</span>'
          : '<span class="pill pill-red">未安装</span><button type="button" id="mig-go-store" class="btn btn-primary btn-xs">前往安装</button>') +
        '        </div>' +
        '      </div>' +
        '      <div class="sites-check-item">' +
        '        <div>' +
        '          <div class="sites-check-title">2. 至少有 1 张有效 HTTPS 域名证书</div>' +
        '          <div class="sites-check-desc">面板需绑定已签发证书的域名，迁移后支持浏览器绿锁访问。</div>' +
        '        </div>' +
        '        <div class="btn-row">' +
        (validCerts.length > 0
          ? '<span class="pill pill-green">已有 ' + validCerts.length + ' 张可用证书</span>'
          : '<span class="pill pill-amber">暂无可用证书</span><button type="button" id="mig-go-certs" class="btn btn-primary btn-xs">先去签发证书</button>') +
        '        </div>' +
        '      </div>' +
        '      <div class="sites-check-item">' +
        '        <div>' +
        '          <div class="sites-check-title">3. 域名 DNS 解析已指向本机公网 IP</div>' +
        '          <div class="sites-check-desc">请确保所选域名的 A 记录已指向本机公网 IPv4' + (ipv4 ? '（<code class="mono">' + api.esc(ipv4) + '</code>）' : '') + '，以免关闭临时端口后无法访问。</div>' +
        '        </div>' +
        '        <div class="btn-row">' +
        (ipv4 ? '<button type="button" id="mig-copy-ip" class="btn btn-ghost btn-xs">复制公网 IP</button>' : '') +
        '          <span class="pill pill-blue">请核对 DNS</span>' +
        '        </div>' +
        '      </div>' +
        '    </div>' +
        '  </div>' +
        '</div>' +

        '<div class="card">' +
        '  <div class="card-header"><h3 class="card-title">绑定域名并切换至 :443 入口</h3></div>' +
        '  <div class="card-body">' +
        '    <div class="form-grid" style="align-items:end;">' +
        '      <div class="form-group" style="margin-bottom:0;">' +
        '        <label>选择已签发证书的域名</label>' +
        '        <select id="mig-domain">' + (certOptions || '<option value="">请先在「证书管理」签发域名证书</option>') + '</select>' +
        '      </div>' +
        '      <div class="form-group" style="margin-bottom:0;">' +
        '        <label class="check-row"><input id="mig-close-port" type="checkbox" checked> 迁移后关闭临时高位端口（重启切换至 127.0.0.1 回环）</label>' +
        '      </div>' +
        '    </div>' +
        '    <div class="btn-row" style="margin-top:14px;">' +
        '      <button id="btn-migrate-panel" class="btn btn-primary btn-sm" type="button" ' + (certOptions ? '' : 'disabled') + '>绑定面板域名并迁移至 :443</button>' +
        (!certOptions ? '<button id="mig-empty-go-certs" class="btn btn-ghost btn-sm" type="button">先去签发证书</button>' : '') +
        '    </div>' +
        '    <div id="mig-result" class="preset-banner hidden" style="margin-top:14px;margin-bottom:0;"></div>' +
        '  </div>' +
        '</div>';

      if (panel.migrated_443 && panel.domain) {
        var curUrl = "https://" + panel.domain + "/";
        renderMigrateSuccessBox(curUrl, false);
      }

      var goStoreBtn = document.getElementById("mig-go-store");
      if (goStoreBtn) {
        goStoreBtn.addEventListener("click", function () {
          if (global.VpsApp && global.VpsApp.navigate) global.VpsApp.navigate("store");
        });
      }
      var goCertsBtn = document.getElementById("mig-go-certs");
      if (goCertsBtn) {
        goCertsBtn.addEventListener("click", function () { switchSubtab("certs"); });
      }
      var emptyGoCerts = document.getElementById("mig-empty-go-certs");
      if (emptyGoCerts) {
        emptyGoCerts.addEventListener("click", function () { switchSubtab("certs"); });
      }
      var copyIpBtn = document.getElementById("mig-copy-ip");
      if (copyIpBtn && ipv4) {
        copyIpBtn.addEventListener("click", function () { api.copyText(ipv4, "已复制公网 IPv4: " + ipv4); });
      }

      document.getElementById("btn-migrate-panel").addEventListener("click", runPanelMigration);
    } catch (err) {
      body.innerHTML = '<div class="card"><div class="card-body" style="color:var(--danger);">加载失败: ' + api.esc(err.message) + '</div></div>';
    }
  }

  function renderMigrateSuccessBox(url, justMigrated) {
    var box = document.getElementById("mig-result");
    if (!box || !url) return;
    box.classList.remove("hidden");
    box.innerHTML =
      '<div>' +
      '  <div class="preset-banner-title">' + (justMigrated ? '迁移成功！请使用下方新地址访问控制面板' : '当前面板隐身入口地址') + '</div>' +
      '  <div class="preset-banner-desc"><a class="mono" href="' + api.esc(url) + '" target="_blank" rel="noopener">' + api.esc(url) + '</a></div>' +
      '</div>' +
      '<div class="btn-row">' +
      '  <button type="button" id="mig-copy-url" class="btn btn-primary btn-sm">一键复制地址</button>' +
      '  <a class="btn btn-ghost btn-sm" href="' + api.esc(url) + '" target="_blank" rel="noopener">新窗口打开</a>' +
      '</div>';
    var copyBtn = document.getElementById("mig-copy-url");
    if (copyBtn) {
      copyBtn.addEventListener("click", function () {
        api.copyText(url, "已复制新面板访问地址");
      });
    }
  }

  async function runPanelMigration() {
    var domainEl = document.getElementById("mig-domain");
    var domain = domainEl ? domainEl.value : "";
    var closePort = document.getElementById("mig-close-port").checked;
    if (!domain) return;

    var ok = await api.confirm(
      "确认迁移面板入口",
      "确定将控制面板绑定至 https://" + domain + "/:443 吗？" + (closePort ? " 迁移后将自动关闭临时高位端口并重启面板。" : ""),
      { okText: "确认迁移", cancelText: "取消", variant: "primary" }
    );
    if (!ok) return;

    var btn = document.getElementById("btn-migrate-panel");
    ui.setButtonLoading(btn, true, "迁移中...");
    try {
      var res = await api.post("/api/sites/migrate-panel", {
        domain: domain,
        close_temp_port: closePort
      });
      renderMigrateSuccessBox(res.new_url || ("https://" + domain + "/"), true);
      api.toast("面板已迁移至 :443 域名", "success");
    } catch (err) {
      api.toast(err.message, "error");
    } finally {
      if (btn && document.body.contains(btn)) ui.setButtonLoading(btn, false);
    }
  }

  // ==================== FILE MANAGER MODAL ====================
  function openSiteFilesModal(site) {
    var currentSubdir = "";
    var selectedFiles = [];

    function formatSize(n) {
      n = Number(n || 0);
      if (n < 1024) return n + " B";
      if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
      return (n / 1048576).toFixed(2) + " MB";
    }

    var body =
      '<div class="gh-notice" style="margin-bottom:12px;">' +
      '  <div>目标站点目录：<code id="sf-root-disp">' + api.esc(site.root_path || ("/var/www/" + site.domain)) + '</code></div>' +
      '  <div style="font-size:12px;margin-top:4px;">安全提示：上传同名文件将会直接覆盖；若压缩包损坏或校验失败，系统会自动回滚并保留原有旧文件。</div>' +
      '</div>' +
      '<div id="sf-dropzone" class="gh-dropzone">' +
      '  <div style="font-weight:600;margin-bottom:4px;">拖拽文件或压缩包到此处，或点击选择</div>' +
      '  <div style="font-size:12px;color:var(--muted);">支持 <code>.zip</code>、<code>.tar.gz</code> / <code>.tgz</code>（自动防路径穿越与符号链接拦截）或单/多网页与 PHP 文件，单次上限 128 MiB</div>' +
      '  <input id="sf-file-input" type="file" multiple style="display:none;">' +
      '  <div id="sf-picked-info" class="mono" style="margin-top:8px;font-size:12px;color:var(--accent);"></div>' +
      '</div>' +
      '<div style="margin-top:10px;display:flex;flex-direction:column;gap:6px;">' +
      '  <label class="checkbox-row"><input id="sf-strip" type="checkbox" checked> 自动剥离顶层单文件夹（strip_top_dir，避免 /my-site/index.php 套娃目录）</label>' +
      '  <label class="checkbox-row" style="color:var(--danger);"><input id="sf-clean" type="checkbox"> 解压/上传前清空站点旧文件（需二次确认）</label>' +
      '</div>' +
      '<div id="sf-prog-wrap" class="hidden" style="margin-top:10px;">' +
      '  <div style="font-size:12px;margin-bottom:4px;">上传进度：<span id="sf-prog-txt">0%</span></div>' +
      '  <div class="progress-track"><div id="sf-prog-bar" class="progress-fill" style="width:0%;"></div></div>' +
      '</div>' +
      '<div class="btn-row" style="margin-top:12px;margin-bottom:16px;">' +
      '  <button id="sf-upload-btn" class="btn btn-primary btn-sm" type="button">上传并部署到站点目录</button>' +
      '  <button id="sf-refresh-btn" class="btn btn-ghost btn-sm" type="button">刷新文件列表</button>' +
      '  <button id="sf-fix-perm-btn" class="btn btn-ghost btn-sm" type="button">一键修复权限</button>' +
      '</div>' +
      '<div class="gh-box">' +
      '  <div class="gh-box-header">' +
      '    <div id="sf-breadcrumb" class="mono" style="font-size:12px;">/</div>' +
      '    <button id="sf-up-btn" class="btn btn-ghost btn-xs hidden" type="button">返回上级目录</button>' +
      '  </div>' +
      '  <div class="table-wrap" style="max-height:280px;overflow-y:auto;">' +
      '    <table><thead><tr><th>名称</th><th>大小</th><th>修改时间</th><th>操作</th></tr></thead><tbody id="sf-files-tbody"><tr><td colspan="4">加载中...</td></tr></tbody></table>' +
      '  </div>' +
      '</div>';

    ui.openModal("sites-modal-host", "网站程序上传与文件管理 · " + site.domain, body, "", 780);

    var dropzone = document.getElementById("sf-dropzone");
    var fileInput = document.getElementById("sf-file-input");
    var pickedEl = document.getElementById("sf-picked-info");

    function updatePickedDisplay(files) {
      selectedFiles = Array.prototype.slice.call(files || []);
      if (!selectedFiles.length) {
        pickedEl.textContent = "";
        return;
      }
      var total = selectedFiles.reduce(function (acc, f) { return acc + (f.size || 0); }, 0);
      pickedEl.textContent = "已选择 " + selectedFiles.length + " 个文件 (" + formatSize(total) + "): " + selectedFiles.map(function (f) { return f.name; }).join(", ");
    }

    dropzone.addEventListener("click", function () { fileInput.click(); });
    fileInput.addEventListener("change", function () { updatePickedDisplay(fileInput.files); });
    dropzone.addEventListener("dragover", function (e) { e.preventDefault(); dropzone.classList.add("dragover"); });
    dropzone.addEventListener("dragleave", function () { dropzone.classList.remove("dragover"); });
    dropzone.addEventListener("drop", function (e) {
      e.preventDefault();
      dropzone.classList.remove("dragover");
      if (e.dataTransfer && e.dataTransfer.files) {
        updatePickedDisplay(e.dataTransfer.files);
      }
    });

    async function loadDir(subdir) {
      currentSubdir = subdir || "";
      var tb = document.getElementById("sf-files-tbody");
      var bc = document.getElementById("sf-breadcrumb");
      var upBtn = document.getElementById("sf-up-btn");
      if (!tb) return;
      tb.innerHTML = '<tr><td colspan="4">加载中...</td></tr>';
      try {
        var r = await api.get("/api/sites/" + site.id + "/files?subdir=" + encodeURIComponent(currentSubdir));
        if (bc) bc.textContent = "/" + (r.subdir || "");
        if (upBtn) upBtn.classList.toggle("hidden", !r.subdir);
        var rootDisp = document.getElementById("sf-root-disp");
        if (rootDisp && r.root_path) rootDisp.textContent = r.root_path;

        var entries = r.entries || [];
        if (!entries.length) {
          tb.innerHTML = '<tr><td colspan="4" style="color:var(--muted);">当前目录为空</td></tr>';
          return;
        }
        tb.innerHTML = entries.map(function (ent) {
          var nameCell = ent.is_dir
            ? '<button type="button" class="btn btn-ghost btn-xs sf-cd" data-path="' + api.esc(ent.path) + '">📁 ' + api.esc(ent.name) + '/</button>'
            : '<span class="mono">' + api.esc(ent.name) + '</span>';
          return '<tr>' +
            '<td>' + nameCell + '</td>' +
            '<td class="mono">' + (ent.is_dir ? "-" : formatSize(ent.size)) + '</td>' +
            '<td style="font-size:12px;">' + api.esc(new Date(ent.mod_time).toLocaleString()) + '</td>' +
            '<td><button type="button" class="btn btn-danger-outline btn-xs sf-del" data-path="' + api.esc(ent.path) + '" data-name="' + api.esc(ent.name) + '">删除</button></td>' +
            '</tr>';
        }).join("");

        tb.querySelectorAll(".sf-cd").forEach(function (b) {
          b.addEventListener("click", function () { loadDir(b.getAttribute("data-path")); });
        });
        tb.querySelectorAll(".sf-del").forEach(function (b) {
          b.addEventListener("click", async function () {
            var p = b.getAttribute("data-path");
            var ok = await api.confirm("删除站点文件", "确定删除 " + p + " 吗？删除后不可恢复。");
            if (!ok) return;
            try {
              await api.del("/api/sites/" + site.id + "/files?path=" + encodeURIComponent(p));
              api.toast("已删除 " + b.getAttribute("data-name"), "success");
              loadDir(currentSubdir);
            } catch (err) { api.toast(err.message, "error"); }
          });
        });
      } catch (err) {
        tb.innerHTML = '<tr><td colspan="4" style="color:var(--danger);">加载失败: ' + api.esc(err.message) + '</td></tr>';
      }
    }

    document.getElementById("sf-up-btn").addEventListener("click", function () {
      var parts = currentSubdir.split("/").filter(Boolean);
      parts.pop();
      loadDir(parts.join("/"));
    });
    document.getElementById("sf-refresh-btn").addEventListener("click", function () { loadDir(currentSubdir); });

    document.getElementById("sf-fix-perm-btn").addEventListener("click", async function () {
      var btn = document.getElementById("sf-fix-perm-btn");
      ui.setButtonLoading(btn, true, "修复中...");
      try {
        var r = await api.post("/api/sites/" + site.id + "/fix-permissions", {});
        api.toast("已修正属主为 " + (r.owner || "www-data:www-data") + "，共处理 " + (r.count || 0) + " 个项目", "success");
      } catch (err) {
        api.toast("修复权限失败: " + err.message, "error");
      } finally {
        if (document.body.contains(btn)) ui.setButtonLoading(btn, false);
      }
    });

    document.getElementById("sf-upload-btn").addEventListener("click", async function () {
      if (!selectedFiles.length) {
        api.toast("请先选择或拖入要上传的文件/压缩包", "error");
        return;
      }
      var cleanBefore = document.getElementById("sf-clean").checked;
      if (cleanBefore) {
        var ok = await api.confirm("清空旧文件确认", "已勾选「上传前清空站点旧文件」，将删除 " + (site.root_path || site.domain) + " 下现有全部内容，确定继续？");
        if (!ok) return;
      }
      var fd = new FormData();
      fd.append("strip_top_dir", document.getElementById("sf-strip").checked ? "true" : "false");
      fd.append("clean_before_extract", cleanBefore ? "true" : "false");
      selectedFiles.forEach(function (f) { fd.append("files", f); });

      var btn = document.getElementById("sf-upload-btn");
      var progWrap = document.getElementById("sf-prog-wrap");
      var progBar = document.getElementById("sf-prog-bar");
      var progTxt = document.getElementById("sf-prog-txt");
      ui.setButtonLoading(btn, true, "上传部署中...");
      progWrap.classList.remove("hidden");
      progBar.style.width = "0%";
      progTxt.textContent = "0%";

      try {
        var res = await api.upload("/api/sites/" + site.id + "/upload", fd, function (pct) {
          progBar.style.width = pct + "%";
          progTxt.textContent = pct + "%";
        });
        api.toast("部署成功：共写入 " + res.file_count + " 个文件 (" + formatSize(res.total_bytes) + ")", "success");
        selectedFiles = [];
        fileInput.value = "";
        pickedEl.textContent = "";
        loadDir("");
      } catch (err) {
        api.toast("上传部署失败: " + err.message, "error");
      } finally {
        ui.setButtonLoading(btn, false);
      }
    });

    loadDir("");
  }

  function showModal(title, bodyHTML) {
    ui.openModal("sites-modal-host", title, bodyHTML, "", 680);
  }

  function closeModal() {
    ui.closeModal("sites-modal-host");
  }

  global.VpsModules = global.VpsModules || {};
  global.VpsModules.sites = renderSitesModule;
})(window);
