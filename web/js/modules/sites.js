(function (global) {
  "use strict";

  var api = global.VpsApi;
  var activeSub = "sites";
  var sitesData = { sites: [], fsm: {}, presets: [], panel: {} };
  var certsData = { certs: [], acme_settings: {} };
  var acmeLogs = [];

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

  function appendACMELog(topic, msg) {
    var ts = new Date().toLocaleTimeString();
    acmeLogs.push("[" + ts + "] [" + topic + "] " + msg);
    if (acmeLogs.length > 250) acmeLogs = acmeLogs.slice(acmeLogs.length - 250);
    var box = document.getElementById("acme-sse-console");
    if (box) {
      box.textContent = acmeLogs.join("\n");
      box.scrollTop = box.scrollHeight;
    }
  }

  window.addEventListener("vpshub:acme_log", function (e) {
    var d = e.detail || {};
    appendACMELog(d.topic || "acme", d.message || "");
  });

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

  async function renderSitesModule(container) {
    container.innerHTML =
      '<div class="subtabs">' +
      '  <button class="subtab-btn ' + (activeSub === "sites" ? "active" : "") + '" data-sub="sites">站点管理 (Caddy)</button>' +
      '  <button class="subtab-btn ' + (activeSub === "certs" ? "active" : "") + '" data-sub="certs">证书管理 (acme.sh)</button>' +
      '</div>' +
      '<div id="sites-module-body"></div>' +
      '<div id="sites-modal-host"></div>';

    var btns = container.querySelectorAll(".subtab-btn");
    btns.forEach(function (b) {
      b.addEventListener("click", function () {
        activeSub = b.getAttribute("data-sub");
        btns.forEach(function (x) { x.classList.toggle("active", x === b); });
        renderSubBody();
      });
    });

    await renderSubBody();
  }

  async function renderSubBody() {
    var body = document.getElementById("sites-module-body");
    if (!body) return;
    if (activeSub === "certs") {
      await renderCertsTab(body);
    } else {
      await renderSitesTab(body);
    }
  }

  async function renderSitesTab(body) {
    body.innerHTML = '<div class="card"><div class="card-body">加载站点与 Caddy 状态机中...</div></div>';
    try {
      var res = await api.get("/api/sites");
      var certsRes = await api.get("/api/certs");
      sitesData = res;
      certsData = certsRes;

      var fsm = res.fsm || {};
      var panel = res.panel || {};
      var isStateB = !!fsm.proxy_protocol_127_0_0_1_8443;
      var fsmBadge = isStateB
        ? '<span class="pill pill-green">状态 B · Xray Reality 回落 (127.0.0.1:8443 proxy_protocol)</span>'
        : '<span class="pill pill-blue">状态 A · 冷启动透传 (127.0.0.1:8443 标准 TLS)</span>';

      var certOptions = (certsRes.certs || []).filter(function (c) { return c.cert_exists; }).map(function (c) {
        return '<option value="' + api.esc(c.domain) + '">' + api.esc(c.domain) + ' (剩余 ' + c.days_remaining + ' 天)</option>';
      }).join("");

      body.innerHTML =
        '<div class="card" style="margin-bottom:16px;">' +
        '  <div class="card-header" style="flex-wrap:wrap;">' +
        '    <div>' +
        '      <h2 class="card-title">Caddy 站点管理 & Xray 状态机联动</h2>' +
        '      <div class="card-sub">所有站点强制绑定 127.0.0.1:8443 并屏蔽 .env/.git/*.sqlite*；:80 始终保持明文 HTTP ACME 放行</div>' +
        '    </div>' +
        '    <div class="btn-row">' + fsmBadge +
        '      <button id="btn-view-caddyfile" class="btn btn-ghost btn-sm">查看 Caddyfile</button>' +
        '      <button id="btn-new-site" class="btn btn-primary btn-sm">新建站点</button>' +
        '    </div>' +
        '  </div>' +
        '  <div class="card-body table-wrap">' +
        '    <table>' +
        '      <thead><tr><th>域名</th><th>类型</th><th>目录 / 上游目标</th><th>跨模块引用</th><th>状态</th><th>操作</th></tr></thead>' +
        '      <tbody id="sites-table-body"></tbody>' +
        '    </table>' +
        '  </div>' +
        '</div>' +
        '<div class="card">' +
        '  <div class="card-header">' +
        '    <div>' +
        '      <h3 class="card-title">面板入口迁移至 :443 域名</h3>' +
        '      <div class="card-sub">绑定已签 ACME 证书的域名后，通过 Caddy :8443 隐身反代至本机面板，并支持自动关闭临时高位端口</div>' +
        '    </div>' +
        (panel.migrated_443
          ? '<span class="pill pill-green">已迁移: ' + api.esc(panel.domain) + '</span>'
          : '<span class="pill pill-gray">当前临时高位端口: ' + api.esc(panel.port || "-") + '</span>') +
        '  </div>' +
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
        '      <button id="btn-migrate-panel" class="btn btn-primary btn-sm" ' + (certOptions ? '' : 'disabled') + '>绑定面板域名并迁移至 :443</button>' +
        '    </div>' +
        '    <div id="mig-result" class="secret-box hidden" style="margin-top:12px;"></div>' +
        '  </div>' +
        '</div>';

      renderSitesRows();

      document.getElementById("btn-new-site").addEventListener("click", function () { openSiteModal(null); });
      document.getElementById("btn-view-caddyfile").addEventListener("click", openCaddyfileModal);
      document.getElementById("btn-migrate-panel").addEventListener("click", runPanelMigration);
    } catch (err) {
      body.innerHTML = '<div class="card"><div class="card-body" style="color:#DC2626;">加载失败: ' + api.esc(err.message) + '</div></div>';
    }
  }

  function renderSitesRows() {
    var tbody = document.getElementById("sites-table-body");
    if (!tbody) return;
    var list = sitesData.sites || [];
    if (list.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" style="color:#64748B;">暂无托管站点，点击右上角「新建站点」添加。</td></tr>';
      return;
    }

    var typeLabel = { static: "静态站", php: "PHP 8.3", proxy: "反向代理", panel: "面板入口" };
    tbody.innerHTML = list.map(function (s) {
      var target = (s.site_type === "proxy" || s.site_type === "panel") ? s.upstream_url : s.root_path;
      var badges = [];
      if (s.xray_referenced) badges.push('<span class="pill pill-blue">Xray 伪装引用</span>');
      if (s.hy2_referenced) badges.push('<span class="pill pill-green">Hy2 域名绑定</span>');
      if (s.is_panel) badges.push('<span class="pill pill-gray">控制面板</span>');
      if (badges.length === 0) badges.push('<span style="color:#94A3B8;">-</span>');

      var btns = '<button class="btn btn-ghost btn-sm" data-sact="edit" data-id="' + s.id + '">编辑</button> ';
      if (!s.is_panel) {
        btns += '<button class="btn btn-danger-outline btn-sm" data-sact="del" data-id="' + s.id + '">删除</button>';
      }

      return '<tr>' +
        '<td class="mono"><strong>' + api.esc(s.domain) + '</strong></td>' +
        '<td><span class="pill pill-gray">' + api.esc(typeLabel[s.site_type] || s.site_type) + '</span></td>' +
        '<td class="mono">' + api.esc(target || "-") + '</td>' +
        '<td>' + badges.join(" ") + '</td>' +
        '<td><span class="pill ' + (s.enabled ? "pill-green" : "pill-gray") + '">' + (s.enabled ? "已启用" : "已停用") + '</span></td>' +
        '<td>' + btns + '</td>' +
        '</tr>';
    }).join("");

    tbody.querySelectorAll("[data-sact]").forEach(function (b) {
      b.addEventListener("click", function () {
        var id = parseInt(b.getAttribute("data-id"), 10);
        var act = b.getAttribute("data-sact");
        var site = (sitesData.sites || []).find(function (x) { return x.id === id; });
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
    var certs = (certsData.certs || []).map(function (c) {
      return '<option value="' + api.esc(c.domain) + '">' + api.esc(c.domain) + '</option>';
    }).join("");
    var presetBtns = (sitesData.presets || []).map(function (p) {
      return '<button type="button" class="btn btn-ghost btn-sm" data-preset="' + api.esc(p.upstream_url) + '">' + api.esc(p.label) + '</button>';
    }).join(" ");

    var body =
      '<div class="form-grid">' +
      '  <div class="form-group"><label>站点域名 (FQDN)</label><input id="site-domain" type="text" placeholder="web.example.com" value="' + api.esc(s.domain) + '" ' + (s.is_panel ? "disabled" : "") + '></div>' +
      '  <div class="form-group"><label>站点类型</label><select id="site-type" ' + (s.is_panel ? "disabled" : "") + '><option value="static">静态站点</option><option value="php">PHP 8.3 站点</option><option value="proxy">反向代理</option>' + (s.is_panel ? '<option value="panel">面板入口</option>' : '') + '</select></div>' +
      '</div>' +
      '<div class="form-group"><label>绑定证书域名（留空默认同域名或使用自签兜底）</label><select id="site-cert"><option value="">自动匹配 / 自签兜底</option>' + certs + '</select></div>' +
      '<div id="site-dir-wrap" class="form-group"><label>网站根目录</label><input id="site-root" type="text" placeholder="/var/www/example.com" value="' + api.esc(s.root_path) + '"></div>' +
      '<div id="site-php-wrap" class="form-group hidden"><label>PHP-FPM Unix Socket</label><input id="site-sock" type="text" value="' + api.esc(s.php_fpm_sock || "/run/php/php8.3-fpm.sock") + '"></div>' +
      '<div id="site-proxy-wrap" class="hidden">' +
      '  <div class="form-group"><label>反代上游地址</label><input id="site-upstream" type="text" placeholder="http://127.0.0.1:8080" value="' + api.esc(s.upstream_url) + '"></div>' +
      '  <div class="btn-row" style="margin-bottom:12px;flex-wrap:wrap;">' + presetBtns + '</div>' +
      '</div>' +
      '<div class="form-group"><label>附加 Caddyfile 指令（可选）</label><textarea id="site-extra" rows="3" style="width:100%;padding:8px;border:1px solid #E2E8F0;border-radius:7px;font-family:monospace;font-size:12px;">' + api.esc(s.extra_caddy_snippet || "") + '</textarea></div>' +
      '<div class="form-group"><label class="check-row"><input id="site-enabled" type="checkbox" ' + (s.enabled ? "checked" : "") + '> 启用该站点</label></div>' +
      '<button id="site-save-btn" class="btn btn-primary" type="button">' + (isEdit ? "保存并校验重载 Caddy" : "创建并校验重载 Caddy") + '</button>';

    showModal(isEdit ? ("编辑站点 · " + s.domain) : "新建 Caddy 站点", body);
    document.getElementById("site-type").value = s.site_type;
    document.getElementById("site-cert").value = s.cert_domain || "";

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
      }
    });
  }

  async function openCaddyfileModal() {
    showModal("实时 Caddyfile 预览", '<pre id="cf-pre" class="terminal-box">加载中...</pre>');
    try {
      var res = await api.get("/api/sites/caddyfile");
      document.getElementById("cf-pre").textContent = res.caddyfile || "(暂无 Caddyfile 内容)";
    } catch (err) {
      document.getElementById("cf-pre").textContent = "加载失败: " + err.message;
    }
  }

  async function runPanelMigration() {
    var domain = document.getElementById("mig-domain").value;
    var closePort = document.getElementById("mig-close-port").checked;
    if (!domain) return;
    var ok = await api.confirm("确认迁移面板入口", "确定将控制面板绑定至 https://" + domain + "/:443 吗？" + (closePort ? " 迁移后将自动关闭临时高位端口并重启面板。" : ""));
    if (!ok) return;
    try {
      var res = await api.post("/api/sites/migrate-panel", {
        domain: domain,
        close_temp_port: closePort
      });
      var box = document.getElementById("mig-result");
      box.classList.remove("hidden");
      box.innerHTML = '迁移成功！新面板访问地址：<a class="mono" href="' + api.esc(res.new_url) + '">' + api.esc(res.new_url) + '</a>';
      api.toast("面板已迁移至 :443 域名", "success");
      renderSubBody();
    } catch (err) {
      api.toast(err.message, "error");
    }
  }

  async function renderCertsTab(body) {
    body.innerHTML =
      '<div class="card" style="margin-bottom:16px;">' +
      '  <div class="card-header" style="flex-wrap:wrap;">' +
      '    <div>' +
      '      <h2 class="card-title">acme.sh SSL/TLS 证书中心</h2>' +
      '      <div class="card-sub">支持 Google Trust Services (GTS EAB) / Let\'s Encrypt / ZeroSSL · HTTP-01 与加密 DNS-01 · 到期 &lt; 15 天续期失败自动邮件告警</div>' +
      '    </div>' +
      '    <button id="btn-issue-cert" class="btn btn-primary btn-sm">申请签发新证书</button>' +
      '  </div>' +
      '  <div class="card-body table-wrap">' +
      '    <table>' +
      '      <thead><tr><th>域名 / SAN</th><th>CA / 验证</th><th>证书路径 (0640)</th><th>剩余有效期</th><th>状态 / 错误</th><th>操作</th></tr></thead>' +
      '      <tbody id="certs-table-body"><tr><td colspan="6">加载中...</td></tr></tbody>' +
      '    </table>' +
      '  </div>' +
      '</div>' +
      '<div class="card">' +
      '  <div class="card-header"><h3 class="card-title">证书签发与续期实时日志 (SSE)</h3></div>' +
      '  <div class="card-body"><pre id="acme-sse-console" class="terminal-box"></pre></div>' +
      '</div>';

    var consoleEl = document.getElementById("acme-sse-console");
    consoleEl.textContent = acmeLogs.length ? acmeLogs.join("\n") : "等待 acme.sh 任务日志...";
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
        tbody.innerHTML = '<tr><td colspan="6" style="color:#64748B;">暂无托管证书，点击右上角「申请签发新证书」。</td></tr>';
        return;
      }
      tbody.innerHTML = list.map(function (c) {
        var days = c.days_remaining || 0;
        var pct = Math.max(0, Math.min(100, Math.round((days / 90) * 100)));
        var barColor = days < 15 ? "#EF4444" : (days < 30 ? "#F59E0B" : "#10B981");
        var errPill = c.last_renew_error
          ? '<span class="pill pill-red" title="' + api.esc(c.last_renew_error) + '">续期失败</span>'
          : (c.cert_exists ? '<span class="pill pill-green">有效</span>' : '<span class="pill pill-gray">文件缺失</span>');

        return '<tr>' +
          '<td class="mono"><strong>' + api.esc(c.domain) + '</strong>' + ((c.san_domains || []).length ? '<div style="font-size:11.5px;color:#64748B;">SAN: ' + api.esc(c.san_domains.join(", ")) + '</div>' : '') + '</td>' +
          '<td><span class="pill pill-blue">' + api.esc(c.ca_provider.toUpperCase()) + '</span> <span class="pill pill-gray">' + api.esc(c.challenge_type.toUpperCase()) + (c.dns_provider ? " · " + api.esc(c.dns_provider) : "") + '</span></td>' +
          '<td class="mono" style="font-size:11.5px;">' + api.esc(c.cert_path) + '</td>' +
          '<td><div style="font-size:12px;font-weight:600;">' + days + ' 天</div><div style="width:110px;height:6px;background:#E2E8F0;border-radius:999px;overflow:hidden;margin-top:4px;"><div style="width:' + pct + '%;height:100%;background:' + barColor + ';"></div></div></td>' +
          '<td>' + errPill + (c.last_renew_error ? '<div style="font-size:11px;color:#DC2626;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">' + api.esc(c.last_renew_error) + '</div>' : '') + '</td>' +
          '<td><button class="btn btn-ghost btn-sm" data-cact="renew" data-id="' + c.id + '">立即续期</button> <button class="btn btn-danger-outline btn-sm" data-cact="del" data-id="' + c.id + '" data-dom="' + api.esc(c.domain) + '">删除</button></td>' +
          '</tr>';
      }).join("");

      tbody.querySelectorAll("[data-cact]").forEach(function (b) {
        b.addEventListener("click", async function () {
          var id = parseInt(b.getAttribute("data-id"), 10);
          var act = b.getAttribute("data-cact");
          if (act === "renew") {
            try {
              await api.post("/api/certs/" + id + "/renew", {});
              appendACMELog("renew-" + id, "已提交手动续期任务...");
            } catch (err) {
              api.toast(err.message, "error");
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
      '    <div class="form-group" style="margin-bottom:0;"><label>EAB HMAC Key</label><input id="ic-eab-hmac" type="password" placeholder="' + (s.has_gts_eab_hmac ? "已加密保存（留空保留）" : "输入 HMAC Key") + '"></div>' +
      '  </div>' +
      '</div>' +
      '<div class="form-grid">' +
      '  <div class="form-group"><label>验证方式</label><select id="ic-challenge"><option value="http01">HTTP-01 (复用 :80 Webroot)</option><option value="dns01">DNS-01 (API 自动解析)</option></select></div>' +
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
      document.getElementById("ic-dns-fields").innerHTML = '<div class="form-grid">' + defs.map(function (f) {
        return '<div class="form-group"><label>' + api.esc(f.label) + '</label><input type="password" class="ic-dns-kv" data-k="' + api.esc(f.key) + '" placeholder="加密存储并通过环境变量安全注入"></div>';
      }).join("") + '</div>';
    }

    syncCA();
    syncChallenge();
    document.getElementById("ic-ca").addEventListener("change", syncCA);
    document.getElementById("ic-challenge").addEventListener("change", syncChallenge);
    document.getElementById("ic-dns-prov").addEventListener("change", renderDNSInputs);

    document.getElementById("ic-submit").addEventListener("click", async function () {
      var dnsCreds = {};
      document.querySelectorAll(".ic-dns-kv").forEach(function (inp) {
        var v = inp.value.trim();
        if (v) dnsCreds[inp.getAttribute("data-k")] = v;
      });
      var sans = document.getElementById("ic-san").value.split(",").map(function (x) { return x.trim(); }).filter(Boolean);
      try {
        await api.post("/api/certs/issue", {
          domain: document.getElementById("ic-domain").value.trim(),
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
        appendACMELog(document.getElementById("ic-domain").value.trim(), "已提交证书签发任务...");
        closeModal();
      } catch (err) {
        api.toast(err.message, "error");
      }
    });
  }

  function showModal(title, bodyHTML) {
    var host = document.getElementById("sites-modal-host");
    host.innerHTML =
      '<div class="modal-backdrop">' +
      '  <div class="modal-card" style="max-width:660px;max-height:90vh;display:flex;flex-direction:column;">' +
      '    <div class="modal-header" style="display:flex;justify-content:space-between;align-items:center;">' +
      '      <h3>' + api.esc(title) + '</h3>' +
      '      <button id="sites-m-close" class="btn btn-ghost btn-sm" type="button">关闭</button>' +
      '    </div>' +
      '    <div class="modal-body" style="overflow-y:auto;">' + bodyHTML + '</div>' +
      '  </div>' +
      '</div>';
    document.getElementById("sites-m-close").addEventListener("click", closeModal);
  }

  function closeModal() {
    var host = document.getElementById("sites-modal-host");
    if (host) host.innerHTML = "";
  }

  global.VpsModules = global.VpsModules || {};
  global.VpsModules.sites = renderSitesModule;
})(window);
