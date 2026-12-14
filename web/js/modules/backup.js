(function (global) {
  "use strict";

  var api = global.VpsApi;
  var ui = global.VpsUI;
  var activeSubtab = "strategy";
  var bkLogs = [];
  var statusCache = null;
  var githubReleasesCache = [];
  var pendingUploadFile = null;

  function appendBkLog(topic, msg) {
    var ts = new Date().toLocaleTimeString();
    bkLogs.push("[" + ts + "] [" + topic + "] " + msg);
    if (bkLogs.length > 250) bkLogs = bkLogs.slice(bkLogs.length - 250);
    var box = document.getElementById("bk-sse-console");
    if (box) {
      box.textContent = bkLogs.join("\n");
      box.scrollTop = box.scrollHeight;
    }
  }

  window.addEventListener("vpshub:backup_log", function (e) {
    var d = e.detail || {};
    appendBkLog(d.topic || "backup", d.message || "");
  });

  window.addEventListener("vpshub:backup_done", function (e) {
    var d = e.detail || {};
    try {
      var p = JSON.parse(d.message || "{}");
      api.toast(p.ok ? "加密备份已完成并更新 BACKUPS.md" : ("备份失败: " + (p.message || "未知错误")), p.ok ? "success" : "error");
    } catch (_) {}
    if (document.getElementById("bk-records-tbody")) {
      loadBackupStatus();
    }
  });

  function formatBytes(n) {
    n = Number(n || 0);
    if (n < 1024) return n + " B";
    var units = ["KB", "MB", "GB", "TB"];
    var u = -1;
    do {
      n /= 1024;
      u++;
    } while (n >= 1024 && u < units.length - 1);
    return n.toFixed(2) + " " + units[u];
  }

  async function renderBackupModule(container) {
    container.innerHTML =
      '<div class="card" style="margin-bottom:16px;">' +
      '  <div class="card-header" style="flex-wrap:wrap;">' +
      '    <div>' +
      '      <h2 class="card-title">加密备份与还原中心 (Argon2id + AES-256-GCM)</h2>' +
      '      <div class="card-sub">SQLite VACUUM INTO 一致性快照 · 私有 GitHub Release 托管 · 脱敏 BACKUPS.md 台账与 SMTP 邮件报告</div>' +
      '    </div>' +
      '    <div class="btn-row">' +
      '      <button id="bk-btn-smtp" class="btn btn-ghost btn-sm" type="button">SMTP 邮件通知设置</button>' +
      '      <button id="bk-btn-run" class="btn btn-primary btn-sm" type="button">立即执行加密备份</button>' +
      '    </div>' +
      '  </div>' +
      '  <div class="card-body">' +
      '    <div class="subtabs">' +
      '      <button class="subtab-btn ' + (activeSubtab === "strategy" ? "active" : "") + '" data-bk-tab="strategy">备份策略与台账</button>' +
      '      <button class="subtab-btn ' + (activeSubtab === "restore" ? "active" : "") + '" data-bk-tab="restore">还原中心 (GitHub / 本地 .enc)</button>' +
      '    </div>' +
      '    <div id="bk-tab-body"></div>' +
      '  </div>' +
      '</div>' +
      '<div id="bk-modal-host"></div>';

    container.querySelectorAll("[data-bk-tab]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        activeSubtab = btn.getAttribute("data-bk-tab");
        container.querySelectorAll("[data-bk-tab]").forEach(function (x) {
          x.classList.toggle("active", x === btn);
        });
        renderSubtabBody();
      });
    });

    document.getElementById("bk-btn-smtp").addEventListener("click", function () {
      var settingsBtn = document.getElementById("btn-open-settings");
      if (settingsBtn) settingsBtn.click();
    });

    document.getElementById("bk-btn-run").addEventListener("click", async function () {
      var ok = await api.confirm("立即执行备份", "将打包数据库快照、配置、证书与动态感知组件并加密上传至私有 GitHub 仓库，确认立即开始？");
      if (!ok) return;
      try {
        await api.post("/api/backup/run", {});
        appendBkLog("manual", "已提交后台备份任务，等待执行日志...");
        api.toast("加密备份任务已启动");
      } catch (err) {
        api.toast(err.message, "error");
      }
    });

    await loadBackupStatus();
    renderSubtabBody();
  }

  async function loadBackupStatus() {
    try {
      statusCache = await api.get("/api/backup/status");
      if (activeSubtab === "strategy" && document.getElementById("bk-records-tbody")) {
        populateStrategyData();
      }
    } catch (err) {
      api.toast("加载备份状态失败: " + err.message, "error");
    }
  }

  function renderSubtabBody() {
    var body = document.getElementById("bk-tab-body");
    if (!body) return;
    if (activeSubtab === "strategy") {
      renderStrategyTab(body);
    } else {
      renderRestoreTab(body);
    }
  }

  function renderStrategyTab(body) {
    body.innerHTML =
      '<div class="grid-2" style="margin-bottom:16px;">' +
      '  <div class="card">' +
      '    <div class="card-header"><h3 class="card-title">私有 GitHub Release 备份策略</h3></div>' +
      '    <div class="card-body">' +
      '      <form id="bk-config-form">' +
      '        <div class="form-group">' +
      '          <label style="display:flex;align-items:center;gap:8px;cursor:pointer;">' +
      '            <input id="bk-enabled" type="checkbox" style="width:auto;" />' +
      '            <span>启用定时自动加密备份</span>' +
      '          </label>' +
      '        </div>' +
      '        <div class="form-group">' +
      '          <label>私有 GitHub 备份仓库 (owner/repo)</label>' +
      '          <input id="bk-repo" type="text" placeholder="例如 yourname/vps-backups" required />' +
      '        </div>' +
      '        <div class="form-group">' +
      '          <label>Fine-grained PAT <span id="bk-pat-badge" class="pill pill-gray">未设置</span></label>' +
      ui.secretField({ id: "bk-pat", copyable: true, placeholder: "留空表示保持当前加密存储的 PAT", hint: "需开启目标仓库 Contents: Read and write 权限" }) +
      '        </div>' +
      '        <div class="form-group">' +
      '          <label>独立备份加密口令 <span id="bk-pass-badge" class="pill pill-gray">未设置</span></label>' +
      ui.secretField({ id: "bk-pass", genProfile: "passphrase", genLabel: "生成高强度口令", copyable: true, placeholder: "用于 Argon2id 派生 AES-256-GCM 密钥，留空不变", hint: "请务必复制并离线妥善保存该口令！丢失口令将无法解密任何 .enc 备份归档。" }) +
      '        </div>' +
      '        <div class="grid-2">' +
      '          <div class="form-group">' +
      '            <label>定时策略 (5 段 Cron · UTC)</label>' +
      '            <input id="bk-cron" class="mono" type="text" placeholder="0 3 * * *" />' +
      '            <div class="btn-row" style="margin-top:6px;">' +
      '              <button type="button" class="btn btn-ghost btn-xs bk-cpreset" data-cron="0 3 * * *">每天凌晨 3 点</button>' +
      '              <button type="button" class="btn btn-ghost btn-xs bk-cpreset" data-cron="0 3 */3 * *">每 3 天</button>' +
      '              <button type="button" class="btn btn-ghost btn-xs bk-cpreset" data-cron="0 3 * * 0">每周日</button>' +
      '              <button type="button" class="btn btn-ghost btn-xs" id="bk-cron-off">关闭自动备份</button>' +
      '            </div>' +
      '            <div class="form-hint">基于服务器 UTC 时区执行（北京时间 = UTC + 8 小时）</div>' +
      '          </div>' +
      '          <div class="form-group">' +
      '            <label>GitHub Release 保留份数</label>' +
      '            <input id="bk-keep" type="number" min="1" max="100" value="7" />' +
      '          </div>' +
      '        </div>' +
      '        <button class="btn btn-primary" type="submit">保存备份策略</button>' +
      '      </form>' +
      '    </div>' +
      '  </div>' +
      '  <div class="card">' +
      '    <div class="card-header"><h3 class="card-title">动态范围感知 & 实时日志 (SSE)</h3></div>' +
      '    <div class="card-body">' +
      '      <div id="bk-scope-box" style="margin-bottom:12px;font-size:13px;color:#334155;">加载中...</div>' +
      '      <pre id="bk-sse-console" class="terminal-box" style="max-height:220px;"></pre>' +
      '    </div>' +
      '  </div>' +
      '</div>' +
      '<div class="card">' +
      '  <div class="card-header"><h3 class="card-title">历史备份台账 (最近 30 条)</h3></div>' +
      '  <div class="card-body table-wrap">' +
      '    <table>' +
      '      <thead><tr><th>Tag</th><th>触发方式</th><th>状态</th><th>大小</th><th>架构</th><th>耗时</th><th>SHA-256</th><th>时间</th></tr></thead>' +
      '      <tbody id="bk-records-tbody"><tr><td colspan="8">加载中...</td></tr></tbody>' +
      '    </table>' +
      '  </div>' +
      '</div>';

    document.getElementById("bk-sse-console").textContent = bkLogs.length ? bkLogs.join("\n") : "等待备份或还原执行日志...";

    body.querySelectorAll(".bk-cpreset").forEach(function (b) {
      b.addEventListener("click", function () {
        document.getElementById("bk-cron").value = b.getAttribute("data-cron");
        document.getElementById("bk-enabled").checked = true;
      });
    });
    var offBtn = document.getElementById("bk-cron-off");
    if (offBtn) {
      offBtn.addEventListener("click", function () {
        document.getElementById("bk-enabled").checked = false;
        api.toast("已取消勾选自动定时备份（点击保存策略生效）");
      });
    }

    document.getElementById("bk-config-form").addEventListener("submit", async function (e) {
      e.preventDefault();
      var payload = {
        enabled: document.getElementById("bk-enabled").checked,
        repo: document.getElementById("bk-repo").value.trim(),
        pat: document.getElementById("bk-pat").value.trim(),
        passphrase: document.getElementById("bk-pass").value,
        cron_expr: document.getElementById("bk-cron").value.trim() || "0 3 * * *",
        keep_count: parseInt(document.getElementById("bk-keep").value, 10) || 7
      };
      try {
        await api.put("/api/backup/config", payload);
        document.getElementById("bk-pat").value = "";
        document.getElementById("bk-pass").value = "";
        api.toast("备份策略已加密保存");
        await loadBackupStatus();
      } catch (err) {
        api.toast("保存失败: " + err.message, "error");
      }
    });

    populateStrategyData();
  }

  function populateStrategyData() {
    if (!statusCache) return;
    var cfg = statusCache.config || {};
    var scope = statusCache.scope || {};
    var records = statusCache.records || [];

    var enEl = document.getElementById("bk-enabled");
    if (enEl) enEl.checked = !!cfg.enabled;
    var repoEl = document.getElementById("bk-repo");
    if (repoEl) repoEl.value = cfg.repo || "";
    var cronEl = document.getElementById("bk-cron");
    if (cronEl) cronEl.value = cfg.cron_expr || "0 3 * * *";
    var keepEl = document.getElementById("bk-keep");
    if (keepEl) keepEl.value = cfg.keep_count || 7;

    var patBadge = document.getElementById("bk-pat-badge");
    if (patBadge) {
      patBadge.textContent = cfg.has_pat ? "已加密存储" : "未设置";
      patBadge.className = "pill " + (cfg.has_pat ? "pill-green" : "pill-amber");
    }
    var passBadge = document.getElementById("bk-pass-badge");
    if (passBadge) {
      passBadge.textContent = cfg.has_passphrase ? "已设置" : "未设置";
      passBadge.className = "pill " + (cfg.has_passphrase ? "pill-green" : "pill-amber");
    }

    var scopeBox = document.getElementById("bk-scope-box");
    if (scopeBox) {
      var coreTags = (scope.core_items || []).map(function (it) {
        return '<span class="pill pill-blue" style="margin:2px;">' + api.esc(it) + '</span>';
      }).join("");
      var pgHtml = scope.has_external_pg
        ? '<span class="pill pill-green">外部 PostgreSQL 已配置 (版本 ' + api.esc(scope.pg_version || "自动探测") + ' · ' + api.esc(scope.pg_dump_binary || "pg_dump") + ')</span>'
        : '<span class="pill pill-gray">未安装 Teldrive / 外部 PG（备份时自动跳过）</span>';
      scopeBox.innerHTML =
        '<div style="margin-bottom:6px;"><strong>必选核心归档：</strong><br/>' + coreTags + '</div>' +
        '<div style="margin-bottom:6px;"><strong>证书与保活截图：</strong>' +
        '已签域名目录 ' + (scope.cert_domains || 0) + ' 个 · 保活故障截图 ' + (scope.keepalive_shots || 0) + ' 张</div>' +
        '<div><strong>Teldrive 2.0 + Rclone + PG：</strong>' + pgHtml + '</div>';
    }

    var tb = document.getElementById("bk-records-tbody");
    if (tb) {
      if (!records.length) {
        tb.innerHTML = '<tr><td colspan="8" style="color:#64748B;">暂无备份记录</td></tr>';
      } else {
        tb.innerHTML = records.map(function (r) {
          var stCls = r.status === "success" ? "pill-green" : (r.status === "running" ? "pill-blue" : "pill-red");
          var stText = r.status + (r.failed_stage ? (" [" + r.failed_stage + "]") : "");
          var errHint = r.error_log ? (' title="' + api.esc(r.error_log) + '"') : "";
          var shaShort = r.sha256 ? (r.sha256.slice(0, 12) + "...") : "-";
          return '<tr>' +
            '<td><code>' + api.esc(r.tag) + '</code></td>' +
            '<td>' + api.esc(r.trigger_type) + '</td>' +
            '<td' + errHint + '><span class="pill ' + stCls + '">' + api.esc(stText) + '</span></td>' +
            '<td>' + (r.size_bytes > 0 ? formatBytes(r.size_bytes) : "-") + '</td>' +
            '<td>' + api.esc(r.arch || "-") + '</td>' +
            '<td>' + (r.duration_ms > 0 ? (r.duration_ms + " ms") : "-") + '</td>' +
            '<td title="' + api.esc(r.sha256 || "") + '"><code>' + api.esc(shaShort) + '</code></td>' +
            '<td style="font-size:12px;">' + api.esc(new Date(r.created_at).toLocaleString()) + '</td>' +
            '</tr>';
        }).join("");
      }
    }
  }

  function renderRestoreTab(body) {
    body.innerHTML =
      '<div class="grid-2" style="margin-bottom:16px;">' +
      '  <div class="card">' +
      '    <div class="card-header">' +
      '      <h3 class="card-title">从私有 GitHub Releases 还原</h3>' +
      '      <button id="bk-btn-fetch-gh" class="btn btn-primary btn-sm" type="button">拉取 Releases 列表</button>' +
      '    </div>' +
      '    <div class="card-body table-wrap">' +
      '      <table>' +
      '        <thead><tr><th>Tag / 归档</th><th>大小</th><th>发布时间</th><th>操作</th></tr></thead>' +
      '        <tbody id="bk-gh-tbody"><tr><td colspan="4" style="color:#64748B;">点击右上角「拉取 Releases 列表」获取可用加密备份</td></tr></tbody>' +
      '      </table>' +
      '    </div>' +
      '  </div>' +
      '  <div class="card">' +
      '    <div class="card-header"><h3 class="card-title">本地上传 .enc 归档还原</h3></div>' +
      '    <div class="card-body">' +
      '      <form id="bk-upload-form">' +
      '        <div class="form-group">' +
      '          <label>选择加密备份文件 (.enc)</label>' +
      '          <input id="bk-upload-file" type="file" accept=".enc" required />' +
      '        </div>' +
      '        <div class="form-group">' +
      '          <label>备份加密口令</label>' +
      ui.secretField({ id: "bk-upload-pass", copyable: false, placeholder: "输入打包时设置的独立加密口令" }) +
      '        </div>' +
      '        <button class="btn btn-primary" type="submit">第一步：解密预检 Manifest</button>' +
      '      </form>' +
      '      <div style="margin-top:16px;padding:10px 12px;background:#F8FAFC;border:1px solid #E2E8F0;border-radius:8px;font-size:12px;color:#475569;">' +
      '        <strong>裸机离线还原 CLI：</strong>如系统已重装或仅安装二进制，可直接运行<br/>' +
      '        <code>vps-hub restore --file /path/to/backup-xxx.enc</code>' +
      '      </div>' +
      '    </div>' +
      '  </div>' +
      '</div>';

    renderGitHubReleasesRows();

    document.getElementById("bk-btn-fetch-gh").addEventListener("click", async function () {
      var btn = this;
      btn.disabled = true;
      btn.textContent = "拉取中...";
      try {
        var res = await api.get("/api/backup/github-releases");
        githubReleasesCache = res.releases || [];
        renderGitHubReleasesRows();
        api.toast("已同步 GitHub Releases (" + githubReleasesCache.length + " 份)");
      } catch (err) {
        api.toast("拉取失败: " + err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "拉取 Releases 列表";
      }
    });

    document.getElementById("bk-upload-form").addEventListener("submit", async function (e) {
      e.preventDefault();
      var fileInput = document.getElementById("bk-upload-file");
      var pass = document.getElementById("bk-upload-pass").value;
      if (!fileInput.files || !fileInput.files.length) {
        api.toast("请选择 .enc 文件", "error");
        return;
      }
      pendingUploadFile = fileInput.files[0];
      var fd = new FormData();
      fd.append("file", pendingUploadFile);
      fd.append("passphrase", pass);
      try {
        var data = await postMultipart("/api/backup/inspect-upload", fd);
        openRestoreConfirmModal({
          source: "upload",
          passphrase: pass,
          inspect: data.inspect
        });
      } catch (err) {
        api.toast("解密预检失败: " + err.message, "error");
      }
    });
  }

  async function postMultipart(apiPath, formData) {
    var headers = { "Accept": "application/json" };
    if (api.state.csrfToken) {
      headers["X-CSRF-Token"] = api.state.csrfToken;
    }
    var resp = await fetch(api.state.entryPrefix + apiPath, {
      method: "POST",
      credentials: "same-origin",
      headers: headers,
      body: formData
    });
    var text = await resp.text();
    var data = {};
    if (text) {
      try { data = JSON.parse(text); } catch (_) { data = { error: text }; }
    }
    if (!resp.ok) {
      throw new Error(data.error || ("HTTP " + resp.status));
    }
    return data;
  }

  function renderGitHubReleasesRows() {
    var tb = document.getElementById("bk-gh-tbody");
    if (!tb) return;
    if (!githubReleasesCache.length) {
      tb.innerHTML = '<tr><td colspan="4" style="color:#64748B;">暂无已加载的 Release，请点击「拉取 Releases 列表」。</td></tr>';
      return;
    }
    tb.innerHTML = githubReleasesCache.map(function (rel) {
      return '<tr>' +
        '<td><code>' + api.esc(rel.tag_name) + '</code><div style="font-size:11px;color:#64748B;">' + api.esc(rel.asset_name) + '</div></td>' +
        '<td>' + formatBytes(rel.size_bytes) + '</td>' +
        '<td style="font-size:12px;">' + api.esc(new Date(rel.published_at).toLocaleString()) + '</td>' +
        '<td><button class="btn btn-primary btn-sm bk-gh-restore" data-asset="' + rel.asset_id + '" data-tag="' + api.esc(rel.tag_name) + '">解密预检</button></td>' +
        '</tr>';
    }).join("");

    tb.querySelectorAll(".bk-gh-restore").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var assetId = parseInt(btn.getAttribute("data-asset"), 10);
        var tag = btn.getAttribute("data-tag");
        openGitHubInspectModal(assetId, tag);
      });
    });
  }

  function openGitHubInspectModal(assetId, tag) {
    var body =
      '<div class="form-group">' +
      '  <label>输入备份加密口令</label>' +
      ui.secretField({ id: "bk-gh-pass", copyable: false, placeholder: "输入打包时设置的独立加密口令" }) +
      '</div>' +
      '<div id="bk-gh-inspect-err" class="alert alert-danger hidden"></div>';
    var footer =
      '<button id="bk-gh-cancel" class="btn btn-ghost" type="button">取消</button>' +
      '<button id="bk-gh-next" class="btn btn-primary" type="button">下载并预检</button>';
    ui.openModal("bk-modal-host", "第一步：下载并解密预检 (" + tag + ")", body, footer, 500);

    document.getElementById("bk-gh-cancel").addEventListener("click", function () { ui.closeModal("bk-modal-host"); });
    document.getElementById("bk-gh-next").addEventListener("click", async function () {
      var pass = document.getElementById("bk-gh-pass").value;
      var errEl = document.getElementById("bk-gh-inspect-err");
      var btn = this;
      if (!pass) {
        errEl.textContent = "请输入备份加密口令";
        errEl.classList.remove("hidden");
        return;
      }
      btn.disabled = true;
      btn.textContent = "下载解密中...";
      errEl.classList.add("hidden");
      try {
        var res = await api.post("/api/backup/inspect-github", { asset_id: assetId, passphrase: pass });
        openRestoreConfirmModal({
          source: "github",
          assetId: assetId,
          passphrase: pass,
          inspect: res.inspect
        });
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
      } finally {
        btn.disabled = false;
        btn.textContent = "下载并预检";
      }
    });
  }

  function openRestoreConfirmModal(ctx) {
    var host = document.getElementById("bk-modal-host");
    var ins = ctx.inspect || {};
    var m = ins.manifest || {};
    var items = m.items || [];

    var crossBanner = ins.cross_arch
      ? '<div class="alert alert-warning" style="background:#FFFBEB;border:1px solid #FCD34D;color:#92400E;padding:10px 12px;border-radius:8px;margin-bottom:12px;">' +
        '<strong>跨架构迁移提示：</strong>' + api.esc(ins.cross_arch_warning) + '</div>'
      : "";

    var pgConfirmBox = ins.has_pg_dump
      ? '<div style="padding:10px 12px;background:#FEF2F2;border:1px solid #FECACA;border-radius:8px;margin-top:12px;">' +
        '  <div style="font-weight:600;color:#991B1B;margin-bottom:6px;">外部 PostgreSQL 快照选项 (' + api.esc(ins.pg_version || "custom dump") + ')</div>' +
        '  <div style="font-size:12px;color:#7F1D1D;margin-bottom:8px;">默认仅恢复 Teldrive 2.0 连接配置而不改动远程数据库。</div>' +
        '  <label style="display:flex;align-items:center;gap:8px;cursor:pointer;color:#991B1B;font-size:13px;">' +
        '    <input id="bk-restore-pg-chk" type="checkbox" style="width:auto;" />' +
        '    <span>【高危确认】同步执行 pg_restore --clean --if-exists 覆写远程数据库</span>' +
        '  </label>' +
        '</div>'
      : "";

    var itemsRows = items.map(function (it) {
      return '<tr><td>' + api.esc(it.name) + '</td><td>' + formatBytes(it.size_bytes) + '</td><td><code>' + api.esc((it.sha256 || "").slice(0, 12)) + '</code></td></tr>';
    }).join("");

    var body =
      crossBanner +
      '<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;font-size:13px;margin-bottom:12px;background:var(--bg-subtle);border:1px solid var(--border);padding:10px;border-radius:var(--radius);">' +
      '  <div><strong>Tag：</strong><code>' + api.esc(m.tag) + '</code></div>' +
      '  <div><strong>源主机：</strong>' + api.esc(m.hostname) + ' (' + api.esc(m.arch) + ')</div>' +
      '  <div><strong>本机架构：</strong>' + api.esc(ins.host_arch) + '</div>' +
      '  <div><strong>创建时间：</strong>' + api.esc(new Date(m.created_at).toLocaleString()) + '</div>' +
      '</div>' +
      '<div class="table-wrap" style="max-height:200px;overflow-y:auto;">' +
      '  <table><thead><tr><th>包含文件</th><th>大小</th><th>SHA-256</th></tr></thead><tbody>' + itemsRows + '</tbody></table>' +
      '</div>' +
      pgConfirmBox +
      '<div id="bk-restore-err" class="alert alert-danger hidden" style="margin-top:10px;"></div>';
    var footer =
      '<button id="bk-exec-cancel" class="btn btn-ghost" type="button">取消</button>' +
      '<button id="bk-exec-ok" class="btn btn-danger" type="button">先本地应急备份并执行还原</button>';
    ui.openModal("bk-modal-host", "第二步：确认 Manifest 并执行安全还原", body, footer, 700);
    var host = document.getElementById("bk-modal-host");

    document.getElementById("bk-exec-cancel").addEventListener("click", function () { host.innerHTML = ""; });
    document.getElementById("bk-exec-ok").addEventListener("click", async function () {
      var btn = this;
      var errEl = document.getElementById("bk-restore-err");
      var pgChk = document.getElementById("bk-restore-pg-chk");
      var restorePG = !!(pgChk && pgChk.checked);
      btn.disabled = true;
      btn.textContent = "还原执行中...";
      errEl.classList.add("hidden");
      try {
        var res;
        if (ctx.source === "github") {
          res = await api.post("/api/backup/restore-github", {
            asset_id: ctx.assetId,
            passphrase: ctx.passphrase,
            restore_pg: restorePG
          });
        } else {
          var fd = new FormData();
          fd.append("file", pendingUploadFile);
          fd.append("passphrase", ctx.passphrase);
          fd.append("restore_pg", restorePG ? "true" : "false");
          res = await postMultipart("/api/backup/restore-upload", fd);
        }
        host.innerHTML = "";
        (res.logs || []).forEach(function (l) { appendBkLog("restore", l); });
        api.toast("宿主机配置与数据已安全还原！");
        activeSubtab = "strategy";
        renderSubtabBody();
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
      } finally {
        btn.disabled = false;
        btn.textContent = "先本地应急备份并执行还原";
      }
    });
  }

  global.VpsModules = global.VpsModules || {};
  global.VpsModules.backup = renderBackupModule;
})(window);
