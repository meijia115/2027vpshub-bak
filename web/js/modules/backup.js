(function (global) {
  "use strict";

  var api = global.VpsApi;
  var ui = global.VpsUI;
  var activeSubtab = "strategy";
  var statusCache = null;
  var githubReleasesCache = [];
  var pendingUploadFile = null;
  var restartTimer = null;

  var BACKUP_MODULES = [
    {
      id: "sites",
      title: "网站与证书",
      subtitle: "站点目录源码与内置数据库、Caddyfile 路由、acme.sh 证书"
    },
    {
      id: "drive",
      title: "网盘与挂载",
      subtitle: "Teldrive 配置与密钥、Rclone 配置、OpenList 配置与 data.db、Aria2 配置与会话、可选 PostgreSQL"
    },
    {
      id: "nodes",
      title: "节点与分流",
      subtitle: "Xray、Hysteria 2、dae 透明分流配置与 geoip.dat"
    },
    {
      id: "keepalive",
      title: "网站保活",
      subtitle: "保活站点任务、加密凭据与故障截图"
    },
    {
      id: "panel",
      title: "面板与防火墙",
      subtitle: "主库 vps-hub.db 快照、主密钥 master.key、面板证书、防火墙规则与系统设置"
    },
    {
      id: "apps",
      title: "已装软件清单",
      subtitle: "记录已装软件名称与版本，还原时对比环境并提示/按需补装缺失软件"
    }
  ];

  var selectedBackupModules = {
    sites: true,
    drive: true,
    nodes: true,
    keepalive: true,
    panel: true,
    apps: true
  };

  function getSelectedModulesList() {
    return BACKUP_MODULES.filter(function (m) {
      return !!selectedBackupModules[m.id];
    }).map(function (m) {
      return m.id;
    });
  }

  function getModuleLabel(id) {
    for (var i = 0; i < BACKUP_MODULES.length; i++) {
      if (BACKUP_MODULES[i].id === id) return BACKUP_MODULES[i].title;
    }
    return id;
  }

  function getModulesPresetSuffix(mods) {
    if (!mods || !mods.length || mods.length === BACKUP_MODULES.length) {
      return "整机搬家";
    }
    if (mods.length === 2 && mods.indexOf("sites") !== -1 && mods.indexOf("keepalive") !== -1) {
      return "只搬网站";
    }
    if (mods.length === 1 && mods[0] === "drive") {
      return "只搬网盘";
    }
    return mods.map(getModuleLabel).join("+");
  }

  function buildExportFilename(mods) {
    var d = new Date();
    var ts = d.getFullYear() +
      pad2(d.getMonth() + 1) +
      pad2(d.getDate()) + "-" +
      pad2(d.getHours()) +
      pad2(d.getMinutes()) +
      pad2(d.getSeconds());
    return "backup-" + ts + "-" + getModulesPresetSuffix(mods) + ".enc";
  }

  function openGlobalBkLogs(topic, msg) {
    if (global.VpsApp && global.VpsApp.logDrawer) {
      if (msg) {
        global.VpsApp.logDrawer.setRunning(true, "备份任务执行中");
        global.VpsApp.logDrawer.append(topic || "backup", msg);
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
      return "请输入标准 5 段 Cron 表达式（分 时 日 月 周），例如 0 3 * * *";
    }
    var minPart = parts[0];
    var hourPart = parts[1];
    var domPart = parts[2];
    var dowPart = parts[4];

    if (!/^\d+$/.test(minPart) || !/^\d+$/.test(hourPart)) {
      return "基于服务器 UTC 时区调度；当前表达式含通配或步长，将按 UTC 匹配触发。";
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
      '      <div class="card-sub">支持按 6 大中文分类精准搬家或整机备份 · SQLite VACUUM INTO 一致性快照 · 私有 GitHub Release / 本地 .enc 导出</div>' +
      '    </div>' +
      '    <div class="btn-row" style="flex-wrap:wrap;">' +
      '      <button id="bk-btn-logs" class="btn btn-ghost btn-sm" type="button">查看实时日志</button>' +
      '      <button id="bk-btn-smtp" class="btn btn-ghost btn-sm" type="button">SMTP 邮件通知设置</button>' +
      '      <button id="bk-btn-export" class="btn btn-ghost btn-sm" type="button">导出本地 .enc 文件</button>' +
      '      <button id="bk-btn-run" class="btn btn-primary btn-sm" type="button">立即执行加密备份</button>' +
      '    </div>' +
      '  </div>' +
      '  <div class="card-body">' +
      '    <div class="subtabs">' +
      '      <button type="button" class="subtab-btn ' + (activeSubtab === "strategy" ? "active" : "") + '" data-bk-tab="strategy">分类打包与策略台账</button>' +
      '      <button type="button" class="subtab-btn ' + (activeSubtab === "restore" ? "active" : "") + '" data-bk-tab="restore">还原中心 (GitHub / 本地 .enc)</button>' +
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

    document.getElementById("bk-btn-logs").addEventListener("click", function () {
      if (global.VpsApp && global.VpsApp.logDrawer) {
        global.VpsApp.logDrawer.toggle();
      }
    });

    document.getElementById("bk-btn-smtp").addEventListener("click", function () {
      if (global.VpsApp && typeof global.VpsApp.navigate === "function") {
        global.VpsApp.navigate("settings", "notify");
      }
    });

    document.getElementById("bk-btn-export").addEventListener("click", function () {
      handleLocalExportClick();
    });

    document.getElementById("bk-btn-run").addEventListener("click", async function () {
      var mods = getSelectedModulesList();
      if (!mods.length) {
        api.toast("请至少勾选一个备份分类", "error");
        return;
      }
      var btn = document.getElementById("bk-btn-run");
      var summary = mods.map(getModuleLabel).join("、");
      var ok = await api.confirm("立即执行加密备份", "即将打包以下分类并加密上传至私有 GitHub 仓库：\n" + summary + "\n\n确认立即开始？");
      if (!ok) return;
      ui.setButtonLoading(btn, true, "提交中...");
      try {
        await api.post("/api/backup/run", { modules: mods });
        openGlobalBkLogs("manual", "已提交后台备份任务（分类：" + summary + "），等待执行日志...");
        api.toast("加密备份任务已启动");
      } catch (err) {
        api.toast(err.message, "error");
      } finally {
        if (document.body.contains(btn)) ui.setButtonLoading(btn, false);
      }
    });

    await loadBackupStatus();
    renderSubtabBody();
  }

  async function handleLocalExportClick() {
    var mods = getSelectedModulesList();
    if (!mods.length) {
      api.toast("请至少勾选一个备份分类", "error");
      return;
    }
    var hasPass = !!(statusCache && statusCache.config && statusCache.config.has_passphrase);
    if (hasPass) {
      await downloadLocalBackup(mods, "");
      return;
    }

    var body =
      '<div class="totp-hint">当前尚未在备份策略中保存「独立备份加密口令」，请为本次导出的 .enc 文件设置加密口令（还原时需使用同一口令解密）：</div>' +
      '<div class="form-group">' +
      '  <label>本次导出加密口令</label>' +
      ui.secretField({ id: "bk-exp-pass", genProfile: "passphrase", genLabel: "生成强口令", copyable: true, placeholder: "输入或生成高强度口令" }) +
      '</div>';
    var footer =
      '<button id="bk-exp-cancel" type="button" class="btn btn-ghost">取消</button>' +
      '<button id="bk-exp-go" type="button" class="btn btn-primary">打包并下载 (' + api.esc(getModulesPresetSuffix(mods)) + ')</button>';
    ui.openModal("bk-modal-host", "导出本地加密备份 (.enc)", body, footer, 520);

    document.getElementById("bk-exp-cancel").addEventListener("click", function () {
      ui.closeModal("bk-modal-host");
    });
    document.getElementById("bk-exp-go").addEventListener("click", async function () {
      var pass = document.getElementById("bk-exp-pass").value;
      if (!pass.trim()) {
        api.toast("请输入备份加密口令", "error");
        return;
      }
      var goBtn = this;
      ui.setButtonLoading(goBtn, true, "打包导出中...");
      try {
        await downloadLocalBackup(mods, pass);
        ui.closeModal("bk-modal-host");
      } finally {
        if (document.body.contains(goBtn)) ui.setButtonLoading(goBtn, false);
      }
    });
  }

  async function downloadLocalBackup(mods, passphrase) {
    var exportBtn = document.getElementById("bk-btn-export");
    if (exportBtn) ui.setButtonLoading(exportBtn, true, "打包导出中...");
    try {
      var headers = {
        "Content-Type": "application/json",
        "Accept": "application/octet-stream"
      };
      if (api.state.csrfToken) {
        headers["X-CSRF-Token"] = api.state.csrfToken;
      }
      var resp = await fetch(api.state.entryPrefix + "/api/backup/export", {
        method: "POST",
        credentials: "same-origin",
        headers: headers,
        body: JSON.stringify({
          modules: mods,
          passphrase: passphrase || ""
        })
      });
      if (!resp.ok) {
        var errTxt = await resp.text();
        var errMsg = "HTTP " + resp.status;
        if (errTxt) {
          try {
            var parsed = JSON.parse(errTxt);
            errMsg = parsed.error || errTxt;
          } catch (_) {
            errMsg = errTxt;
          }
        }
        throw new Error(errMsg);
      }

      var filename = buildExportFilename(mods);
      var hdrName = resp.headers.get("X-Backup-Filename");
      if (hdrName) {
        try {
          filename = decodeURIComponent(hdrName);
        } catch (_) {}
      } else {
        var disp = resp.headers.get("Content-Disposition") || "";
        var match = disp.match(/filename\*=UTF-8''([^;]+)/i);
        if (match && match[1]) {
          try {
            filename = decodeURIComponent(match[1]);
          } catch (_) {}
        }
      }

      var blob = await resp.blob();
      var url = URL.createObjectURL(blob);
      var a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
      api.toast("已导出加密归档：" + filename, "success");
    } catch (err) {
      api.toast("导出失败: " + err.message, "error");
    } finally {
      if (exportBtn && document.body.contains(exportBtn)) ui.setButtonLoading(exportBtn, false);
    }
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
    var moduleCardsHTML = BACKUP_MODULES.map(function (m) {
      var checked = selectedBackupModules[m.id] ? "checked" : "";
      return (
        '<label class="secret-box" style="margin:0;cursor:pointer;display:flex;align-items:flex-start;gap:10px;padding:10px 12px;">' +
        '  <input type="checkbox" class="bk-mod-chk" data-mod="' + m.id + '" ' + checked + ' style="margin-top:3px;">' +
        '  <div style="min-width:0;">' +
        '    <div style="font-weight:600;font-size:13.5px;">' + api.esc(m.title) + '</div>' +
        '    <div style="font-size:12px;color:var(--text-secondary);margin-top:2px;line-height:1.4;">' + api.esc(m.subtitle) + '</div>' +
        '  </div>' +
        '</label>'
      );
    }).join("");

    body.innerHTML =
      '<div class="card" style="margin-bottom:16px;">' +
      '  <div class="card-header" style="flex-wrap:wrap;">' +
      '    <div>' +
      '      <h3 class="card-title">选择备份 / 导出内容（6 大分类）</h3>' +
      '      <div class="card-sub" id="bk-export-name-preview">当前导出标签：整机搬家</div>' +
      '    </div>' +
      '    <div class="btn-row" style="flex-wrap:wrap;">' +
      '      <button type="button" class="btn btn-ghost btn-sm bk-mod-preset" data-preset="sites_only">只搬网站</button>' +
      '      <button type="button" class="btn btn-ghost btn-sm bk-mod-preset" data-preset="drive_only">只搬网盘</button>' +
      '      <button type="button" class="btn btn-primary btn-sm bk-mod-preset" data-preset="full">整机搬家（全选）</button>' +
      '    </div>' +
      '  </div>' +
      '  <div class="card-body">' +
      '    <div class="grid-2" style="gap:10px;">' + moduleCardsHTML + '</div>' +
      '  </div>' +
      '</div>' +

      '<div class="grid-2" style="margin-bottom:16px;">' +
      '  <div class="card">' +
      '    <div class="card-header"><h3 class="card-title">私有 GitHub Release 备份策略</h3></div>' +
      '    <div class="card-body">' +
      '      <form id="bk-config-form">' +
      '        <div class="form-group">' +
      '          <label class="checkbox-row">' +
      '            <input id="bk-enabled" type="checkbox" />' +
      '            <span>启用定时自动加密备份（按全部 6 类整机打包）</span>' +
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
      '        <div id="bk-gh-test-result" class="hidden" style="margin-bottom:12px;"></div>' +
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
      '            <div id="bk-cron-local-hint" class="form-hint" style="color:var(--accent);font-weight:500;"></div>' +
      '          </div>' +
      '          <div class="form-group">' +
      '            <label>GitHub Release 保留份数</label>' +
      '            <input id="bk-keep" type="number" min="1" max="100" value="7" />' +
      '          </div>' +
      '        </div>' +
      '        <div class="btn-row">' +
      '          <button id="bk-test-gh" class="btn btn-ghost btn-sm" type="button">测试 GitHub 连接</button>' +
      '          <button id="bk-save-btn" class="btn btn-primary btn-sm" type="submit">保存备份策略</button>' +
      '        </div>' +
      '      </form>' +
      '    </div>' +
      '  </div>' +
      '  <div class="card">' +
      '    <div class="card-header"><h3 class="card-title">当前主机备份资产扫描</h3></div>' +
      '    <div class="card-body">' +
      '      <div id="bk-scope-box" style="font-size:13px;color:var(--text-secondary);">加载中...</div>' +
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

    function refreshModulePreview() {
      var previewEl = document.getElementById("bk-export-name-preview");
      if (!previewEl) return;
      var mods = getSelectedModulesList();
      if (!mods.length) {
        previewEl.textContent = "请至少勾选 1 个备份分类";
        return;
      }
      previewEl.textContent = "导出文件名标签：" + getModulesPresetSuffix(mods) + "（已选 " + mods.length + "/6 项）";
    }

    function syncCheckboxesFromState() {
      body.querySelectorAll(".bk-mod-chk").forEach(function (chk) {
        var mod = chk.getAttribute("data-mod");
        chk.checked = !!selectedBackupModules[mod];
      });
      refreshModulePreview();
    }

    body.querySelectorAll(".bk-mod-chk").forEach(function (chk) {
      chk.addEventListener("change", function () {
        selectedBackupModules[chk.getAttribute("data-mod")] = chk.checked;
        refreshModulePreview();
      });
    });

    body.querySelectorAll(".bk-mod-preset").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var preset = btn.getAttribute("data-preset");
        BACKUP_MODULES.forEach(function (m) {
          selectedBackupModules[m.id] = false;
        });
        if (preset === "sites_only") {
          selectedBackupModules.sites = true;
          selectedBackupModules.keepalive = true;
        } else if (preset === "drive_only") {
          selectedBackupModules.drive = true;
        } else {
          BACKUP_MODULES.forEach(function (m) {
            selectedBackupModules[m.id] = true;
          });
        }
        syncCheckboxesFromState();
      });
    });

    refreshModulePreview();

    var cronEl = document.getElementById("bk-cron");
    var cronHintEl = document.getElementById("bk-cron-local-hint");
    function updateBkCronHint() {
      if (cronHintEl && cronEl) {
        cronHintEl.textContent = formatCronLocalHint(cronEl.value);
      }
    }

    cronEl.addEventListener("input", updateBkCronHint);

    body.querySelectorAll(".bk-cpreset").forEach(function (b) {
      b.addEventListener("click", function () {
        cronEl.value = b.getAttribute("data-cron");
        document.getElementById("bk-enabled").checked = true;
        updateBkCronHint();
      });
    });
    var offBtn = document.getElementById("bk-cron-off");
    if (offBtn) {
      offBtn.addEventListener("click", function () {
        document.getElementById("bk-enabled").checked = false;
        api.toast("已取消勾选自动定时备份（点击保存策略生效）");
      });
    }

    document.getElementById("bk-test-gh").addEventListener("click", async function () {
      var btn = document.getElementById("bk-test-gh");
      var resultEl = document.getElementById("bk-gh-test-result");
      var repoVal = document.getElementById("bk-repo").value.trim();
      var patVal = document.getElementById("bk-pat").value.trim();
      if (!repoVal) {
        api.toast("请先填写 GitHub 仓库 (owner/repo)", "error");
        return;
      }
      ui.setButtonLoading(btn, true, "测试连接中...");
      try {
        var resp = await api.post("/api/backup/test-github", { repo: repoVal, pat: patVal });
        var info = (resp && resp.result) ? resp.result : (resp || {});
        var privBadge = info.private
          ? '<span class="pill pill-green">私有仓库</span>'
          : '<span class="pill pill-amber">公开仓库（建议设为私有）</span>';
        var pushBadge = info.can_push
          ? '<span class="pill pill-green">可推送 (can_push)</span>'
          : '<span class="pill pill-red">无推送权限</span>';
        resultEl.className = "secret-box";
        resultEl.style.margin = "0 0 12px 0";
        resultEl.innerHTML =
          '<div style="font-weight:600;margin-bottom:6px;">GitHub 仓库连通测试结果</div>' +
          '<div class="btn-row" style="gap:8px;flex-wrap:wrap;">' +
          '  <span>仓库：<code class="mono">' + api.esc(info.full_name || repoVal) + '</code></span>' +
          privBadge +
          pushBadge +
          '  <span class="pill pill-blue">默认分支: ' + api.esc(info.default_branch || "-") + '</span>' +
          '</div>';
        api.toast("GitHub 仓库连接测试成功", "success");
      } catch (err) {
        resultEl.className = "alert alert-danger";
        resultEl.style.margin = "0 0 12px 0";
        resultEl.textContent = "GitHub 连接测试失败：" + err.message;
        api.toast(err.message, "error");
      } finally {
        if (document.body.contains(btn)) ui.setButtonLoading(btn, false);
      }
    });

    document.getElementById("bk-config-form").addEventListener("submit", async function (e) {
      e.preventDefault();
      var saveBtn = document.getElementById("bk-save-btn");
      var payload = {
        enabled: document.getElementById("bk-enabled").checked,
        repo: document.getElementById("bk-repo").value.trim(),
        pat: document.getElementById("bk-pat").value.trim(),
        passphrase: document.getElementById("bk-pass").value,
        cron_expr: cronEl.value.trim() || "0 3 * * *",
        keep_count: parseInt(document.getElementById("bk-keep").value, 10) || 7
      };
      ui.setButtonLoading(saveBtn, true, "保存中...");
      try {
        await api.put("/api/backup/config", payload);
        document.getElementById("bk-pat").value = "";
        document.getElementById("bk-pass").value = "";
        api.toast("备份策略已加密保存", "success");
        await loadBackupStatus();
      } catch (err) {
        api.toast("保存失败: " + err.message, "error");
      } finally {
        if (document.body.contains(saveBtn)) ui.setButtonLoading(saveBtn, false);
      }
    });

    populateStrategyData();
    updateBkCronHint();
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
    if (cronEl) {
      cronEl.value = cfg.cron_expr || "0 3 * * *";
      var cronHintEl = document.getElementById("bk-cron-local-hint");
      if (cronHintEl) cronHintEl.textContent = formatCronLocalHint(cronEl.value);
    }
    var keepEl = document.getElementById("bk-keep");
    if (keepEl) keepEl.value = cfg.keep_count || 7;

    var patBadge = document.getElementById("bk-pat-badge");
    if (patBadge) {
      patBadge.textContent = cfg.has_pat ? "已加密存储" : "未设置";
      patBadge.className = "pill " + (cfg.has_pat ? "pill-green" : "pill-amber");
    }
    var patInput = document.getElementById("bk-pat");
    if (patInput) {
      patInput.setAttribute("data-ui-has-saved", cfg.has_pat ? "1" : "0");
    }
    var passBadge = document.getElementById("bk-pass-badge");
    if (passBadge) {
      passBadge.textContent = cfg.has_passphrase ? "已设置" : "未设置";
      passBadge.className = "pill " + (cfg.has_passphrase ? "pill-green" : "pill-amber");
    }
    var passInput = document.getElementById("bk-pass");
    if (passInput) {
      passInput.setAttribute("data-ui-has-saved", cfg.has_passphrase ? "1" : "0");
    }

    var scopeBox = document.getElementById("bk-scope-box");
    if (scopeBox) {
      var coreTags = (scope.core_items || []).map(function (it) {
        return '<span class="pill pill-blue" style="margin:2px;">' + api.esc(it) + '</span>';
      }).join("");
      var pgHtml = scope.has_external_pg
        ? (scope.pg_dump_binary
          ? '<span class="pill pill-green">外部 PostgreSQL 已配置 (PG ' + api.esc(scope.pg_version || "自动探测") + ' · ' + api.esc(scope.pg_dump_binary) + ')</span>'
          : '<span class="pill pill-amber">外部 PostgreSQL 已配置，但未检测到 pg_dump（备份时将跳过 PG 导出并继续打包其余模块）</span>')
        : '<span class="pill pill-gray">未安装 Teldrive / 外部 PG（备份时自动跳过）</span>';
      var appsCount = (scope.installed_apps || []).length;
      scopeBox.innerHTML =
        '<div class="secret-box" style="margin-top:0;">' +
        '  <div style="margin-bottom:8px;"><strong>可备份核心文件：</strong><div style="margin-top:6px;">' + (coreTags || '<span style="color:var(--muted);">暂无</span>') + '</div></div>' +
        '  <div style="margin-bottom:8px;"><strong>网站与证书：</strong>' +
        '    站点源码目录 <strong class="mono">' + (scope.site_dirs || 0) + '</strong> 个 · ' +
        '    已签域名证书 <strong class="mono">' + (scope.cert_domains || 0) + '</strong> 个 · ' +
        '    保活截图 <strong class="mono">' + (scope.keepalive_shots || 0) + '</strong> 张</div>' +
        '  <div style="margin-bottom:8px;"><strong>网盘组件状态：</strong>' +
        '    <span class="pill ' + (scope.has_openlist_db ? "pill-green" : "pill-gray") + '">OpenList data.db: ' + (scope.has_openlist_db ? "就绪" : "未生成") + '</span> ' +
        '    <span class="pill ' + (scope.has_aria2_session ? "pill-green" : "pill-gray") + '">Aria2 session: ' + (scope.has_aria2_session ? "就绪" : "未生成") + '</span> ' +
        '    <span class="pill pill-blue">已装软件清单: ' + appsCount + ' 项</span></div>' +
        '  <div><strong>Teldrive 2.0 + Rclone + PG：</strong>' + pgHtml + '</div>' +
        '</div>' +
        '<div class="gh-notice" style="margin-bottom:0;">每次执行加密备份或安全还原时，实时进度与终端日志会自动同步到右下角「任务日志」抽屉。</div>';
    }

    var tb = document.getElementById("bk-records-tbody");
    if (tb) {
      if (!records.length) {
        tb.innerHTML = '<tr><td colspan="8" style="color:var(--muted);">暂无备份记录</td></tr>';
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
      '        <tbody id="bk-gh-tbody"><tr><td colspan="4" style="color:var(--muted);">点击右上角「拉取 Releases 列表」获取可用加密备份</td></tr></tbody>' +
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
      '        <button id="bk-upload-submit" class="btn btn-primary" type="submit">第一步：解密预检 Manifest</button>' +
      '      </form>' +
      '      <div class="secret-box" style="margin-top:16px;margin-bottom:0;font-size:12px;color:var(--text-secondary);">' +
      '        <strong>裸机离线还原 CLI：</strong>如系统已重装或仅安装二进制，可直接运行<br/>' +
      '        <code>vps-hub restore --file /path/to/backup-xxx.enc</code>' +
      '      </div>' +
      '    </div>' +
      '  </div>' +
      '</div>';

    renderGitHubReleasesRows();

    document.getElementById("bk-btn-fetch-gh").addEventListener("click", async function () {
      var btn = this;
      ui.setButtonLoading(btn, true, "拉取中...");
      try {
        var res = await api.get("/api/backup/github-releases");
        githubReleasesCache = res.releases || [];
        renderGitHubReleasesRows();
        api.toast("已同步 GitHub Releases (" + githubReleasesCache.length + " 份)");
      } catch (err) {
        api.toast("拉取失败: " + err.message, "error");
      } finally {
        if (document.body.contains(btn)) ui.setButtonLoading(btn, false);
      }
    });

    document.getElementById("bk-upload-form").addEventListener("submit", async function (e) {
      e.preventDefault();
      var btn = document.getElementById("bk-upload-submit");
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
      ui.setButtonLoading(btn, true, "解密预检中...");
      try {
        var data = await postMultipart("/api/backup/inspect-upload", fd);
        openRestoreConfirmModal({
          source: "upload",
          passphrase: pass,
          inspect: data.inspect
        });
      } catch (err) {
        api.toast("解密预检失败: " + err.message, "error");
      } finally {
        if (document.body.contains(btn)) ui.setButtonLoading(btn, false);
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
      tb.innerHTML = '<tr><td colspan="4" style="color:var(--muted);">暂无已加载的 Release，请点击「拉取 Releases 列表」。</td></tr>';
      return;
    }
    tb.innerHTML = githubReleasesCache.map(function (rel) {
      return '<tr>' +
        '<td><code>' + api.esc(rel.tag_name) + '</code><div style="font-size:11px;color:var(--muted);">' + api.esc(rel.asset_name) + '</div></td>' +
        '<td>' + formatBytes(rel.size_bytes) + '</td>' +
        '<td style="font-size:12px;">' + api.esc(new Date(rel.published_at).toLocaleString()) + '</td>' +
        '<td><button type="button" class="btn btn-primary btn-sm bk-gh-restore" data-asset="' + rel.asset_id + '" data-tag="' + api.esc(rel.tag_name) + '">解密预检</button></td>' +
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
      ui.setButtonLoading(btn, true, "下载解密中...");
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
        ui.setButtonLoading(btn, false);
      }
    });
  }

  function openRestartGuideModal(newEntryUrl) {
    if (restartTimer) {
      clearInterval(restartTimer);
      restartTimer = null;
    }
    var targetUrl = String(newEntryUrl || "").trim();
    var sec = 5;

    var urlBox = targetUrl
      ? '<div class="preset-banner" style="margin-bottom:0;">' +
        '  <div>' +
        '    <div class="preset-banner-title">新面板入口地址</div>' +
        '    <div class="preset-banner-desc"><a id="bk-new-url-link" class="mono" href="' + api.esc(targetUrl) + '">' + api.esc(targetUrl) + '</a></div>' +
        '  </div>' +
        '  <div class="btn-row">' +
        '    <button type="button" id="bk-copy-new-url" class="btn btn-ghost btn-sm">复制地址</button>' +
        '    <a class="btn btn-primary btn-sm" href="' + api.esc(targetUrl) + '">立即前往</a>' +
        '  </div>' +
        '</div>'
      : '<div class="gh-notice" style="margin-bottom:0;">入口地址未变更，倒计时结束后请点击「刷新当前页面」重新连接控制台。</div>';

    var body =
      '<div class="alert alert-success">' +
      '  <strong>还原成功！面板正在安全重启：</strong>预计 <strong id="bk-restart-sec">' + sec + '</strong> 秒后恢复服务。' +
      '</div>' +
      urlBox;

    var footer = targetUrl
      ? '<button id="bk-restart-stay" type="button" class="btn btn-ghost">留在当前页</button>' +
        '<a href="' + api.esc(targetUrl) + '" class="btn btn-primary">立即前往新入口</a>'
      : '<button id="bk-restart-reload" type="button" class="btn btn-primary">立即刷新当前页</button>';

    ui.openModal("bk-modal-host", "面板正在安全重启", body, footer, 560);

    var copyBtn = document.getElementById("bk-copy-new-url");
    if (copyBtn && targetUrl) {
      copyBtn.addEventListener("click", function () {
        api.copyText(targetUrl, "已复制新面板入口地址");
      });
    }
    var reloadBtn = document.getElementById("bk-restart-reload");
    if (reloadBtn) {
      reloadBtn.addEventListener("click", function () {
        global.location.reload();
      });
    }
    var stayBtn = document.getElementById("bk-restart-stay");
    if (stayBtn) {
      stayBtn.addEventListener("click", function () {
        if (restartTimer) {
          clearInterval(restartTimer);
          restartTimer = null;
        }
        ui.closeModal("bk-modal-host");
      });
    }

    restartTimer = setInterval(function () {
      sec--;
      var secEl = document.getElementById("bk-restart-sec");
      if (secEl) secEl.textContent = String(Math.max(0, sec));
      if (sec <= 0) {
        clearInterval(restartTimer);
        restartTimer = null;
        if (targetUrl) {
          global.location.href = targetUrl;
        }
      }
    }, 1000);
  }

  function openRestoreConfirmModal(ctx) {
    var ins = ctx.inspect || {};
    var m = ins.manifest || {};
    var items = m.items || [];
    var availList = (Array.isArray(ins.available_modules) && ins.available_modules.length)
      ? ins.available_modules
      : (Array.isArray(m.modules) && m.modules.length ? m.modules : BACKUP_MODULES.map(function (x) { return x.id; }));
    var availMap = {};
    availList.forEach(function (id) { availMap[id] = true; });

    var crossBanner = ins.cross_arch
      ? '<div class="alert alert-warning" style="margin-bottom:12px;">' +
        '<strong>跨架构迁移提示：</strong>' + api.esc(ins.cross_arch_warning) + '</div>'
      : "";

    var notesBanner = (m.notes && m.notes.length)
      ? '<div class="gh-notice" style="margin-bottom:12px;"><strong>打包备注：</strong><ul style="margin:4px 0 0 18px;">' +
        m.notes.map(function (n) { return '<li>' + api.esc(n) + '</li>'; }).join("") +
        '</ul></div>'
      : "";

    var modCardsHTML = BACKUP_MODULES.map(function (mod) {
      var present = !!availMap[mod.id];
      var panelHint = mod.id === "panel"
        ? '<div style="font-size:11px;color:var(--warning,#d97706);margin-top:3px;">不勾选则保留当前新机面板密码、端口与防火墙</div>'
        : "";
      return (
        '<label class="secret-box" style="margin:0;padding:8px 10px;display:flex;align-items:flex-start;gap:8px;' + (present ? "cursor:pointer;" : "opacity:0.5;cursor:not-allowed;") + '">' +
        '  <input type="checkbox" class="bk-rst-mod-chk" data-mod="' + mod.id + '" ' + (present ? "checked" : "disabled") + ' style="margin-top:3px;">' +
        '  <div style="min-width:0;flex:1;">' +
        '    <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">' +
        '      <strong style="font-size:13px;">' + api.esc(mod.title) + '</strong>' +
        '      <span class="pill ' + (present ? "pill-green" : "pill-gray") + '">' + (present ? "包内包含" : "未包含") + '</span>' +
        '    </div>' +
        '    <div style="font-size:11.5px;color:var(--text-secondary);margin-top:2px;">' + api.esc(mod.subtitle) + '</div>' +
        panelHint +
        '  </div>' +
        '</label>'
      );
    }).join("");

    var appCompBox = "";
    var diffs = ins.app_comparisons || [];
    if (diffs.length) {
      var missingCount = (ins.missing_apps || []).length;
      var pills = diffs.map(function (d) {
        var isMiss = d.status === "missing";
        return '<span class="pill ' + (isMiss ? "pill-amber" : "pill-green") + '" style="margin:2px;">' +
          api.esc(d.display_name || d.slug) + ' (' + api.esc(d.backup_version || "-") + ') · ' + (isMiss ? "本机缺失" : "已安装") +
          '</span>';
      }).join("");
      var autoInstallChk = missingCount > 0
        ? '<label class="checkbox-row" style="margin-top:8px;"><input id="bk-install-missing-apps" type="checkbox"> <span>按需自动补装缺失的 ' + missingCount + ' 个软件（从软件商店快照源安装）</span></label>'
        : '<div style="font-size:12px;color:var(--text-secondary);margin-top:4px;">当前主机已具备备份记录的所有软件。</div>';
      appCompBox =
        '<div class="secret-box" style="margin-top:12px;margin-bottom:0;">' +
        '  <div style="font-weight:600;margin-bottom:6px;">已装软件环境对比</div>' +
        '  <div>' + pills + '</div>' +
        autoInstallChk +
        '</div>';
    }

    var pgConfirmBox = ins.has_pg_dump
      ? '<div class="alert alert-danger" style="margin-top:12px;margin-bottom:0;">' +
        '  <div style="font-weight:600;margin-bottom:6px;">外部 PostgreSQL 快照选项 (' + api.esc(ins.pg_version || "custom dump") + ')</div>' +
        '  <div style="font-size:12px;margin-bottom:8px;">默认仅恢复 Teldrive 2.0 连接配置而不改动远程数据库。</div>' +
        '  <label class="checkbox-row">' +
        '    <input id="bk-restore-pg-chk" type="checkbox" />' +
        '    <span>【高危确认】同步执行 pg_restore --clean --if-exists 覆写远程数据库</span>' +
        '  </label>' +
        '  <div id="bk-target-pg-dsn-wrap" class="hidden" style="margin-top:10px;">' +
        '    <label style="display:block;font-size:12.5px;font-weight:600;margin-bottom:4px;">目标 PostgreSQL DSN（留空则还原回原库）</label>' +
        '    <input id="bk-target-pg-dsn" class="mono" type="text" placeholder="postgres://user:pass@host:5432/teldrive?sslmode=require" style="width:100%;" />' +
        '    <div style="font-size:11.5px;color:var(--text-secondary);margin-top:4px;">若填写新库 DSN，导入成功后将自动加密更新面板配置、重写 /etc/teldrive/config.toml 并重启 Teldrive。</div>' +
        '  </div>' +
        '</div>'
      : "";

    var itemsRows = items.map(function (it) {
      return '<tr><td>' + api.esc(it.name) + '</td><td>' + formatBytes(it.size_bytes) + '</td><td><code>' + api.esc((it.sha256 || "").slice(0, 12)) + '</code></td></tr>';
    }).join("");

    var body =
      crossBanner +
      notesBanner +
      '<div class="form-grid" style="font-size:13px;margin-bottom:12px;background:var(--bg-subtle);border:1px solid var(--border);padding:10px;border-radius:var(--radius);">' +
      '  <div><strong>Tag：</strong><code>' + api.esc(m.tag) + '</code></div>' +
      '  <div><strong>源主机：</strong>' + api.esc(m.hostname) + ' (' + api.esc(m.arch) + ')</div>' +
      '  <div><strong>本机架构：</strong>' + api.esc(ins.host_arch) + '</div>' +
      '  <div><strong>创建时间：</strong>' + api.esc(new Date(m.created_at).toLocaleString()) + '</div>' +
      '</div>' +
      '<div style="font-weight:600;font-size:13px;margin-bottom:8px;">勾选需要还原的分类（解析自 manifest.json）</div>' +
      '<div class="grid-2" style="gap:8px;margin-bottom:12px;">' + modCardsHTML + '</div>' +
      '<details style="margin-bottom:4px;">' +
      '  <summary style="cursor:pointer;font-size:12.5px;color:var(--text-secondary);">展开归档文件明细（共 ' + items.length + ' 项）</summary>' +
      '  <div class="table-wrap" style="max-height:180px;overflow-y:auto;margin-top:8px;">' +
      '    <table><thead><tr><th>包含文件</th><th>大小</th><th>SHA-256</th></tr></thead><tbody>' + itemsRows + '</tbody></table>' +
      '  </div>' +
      '</details>' +
      appCompBox +
      pgConfirmBox +
      '<div id="bk-restore-err" class="alert alert-danger hidden" style="margin-top:10px;"></div>';
    var footer =
      '<button id="bk-exec-cancel" class="btn btn-ghost" type="button">取消</button>' +
      '<button id="bk-exec-ok" class="btn btn-danger" type="button">先本地应急备份并执行还原</button>';
    ui.openModal("bk-modal-host", "第二步：选择分类并执行安全还原", body, footer, 740);

    var restorePGChkEl = document.getElementById("bk-restore-pg-chk");
    var targetPGWrapEl = document.getElementById("bk-target-pg-dsn-wrap");
    if (restorePGChkEl && targetPGWrapEl) {
      restorePGChkEl.addEventListener("change", function () {
        targetPGWrapEl.classList.toggle("hidden", !restorePGChkEl.checked);
      });
    }

    document.getElementById("bk-exec-cancel").addEventListener("click", function () { ui.closeModal("bk-modal-host"); });
    document.getElementById("bk-exec-ok").addEventListener("click", async function () {
      var btn = this;
      var errEl = document.getElementById("bk-restore-err");
      var rstMods = [];
      document.querySelectorAll(".bk-rst-mod-chk:checked").forEach(function (chk) {
        rstMods.push(chk.getAttribute("data-mod"));
      });
      if (!rstMods.length) {
        errEl.textContent = "请至少勾选一个需要还原的分类";
        errEl.classList.remove("hidden");
        return;
      }
      var pgChk = document.getElementById("bk-restore-pg-chk");
      var restorePG = !!(pgChk && pgChk.checked);
      var targetPGInp = document.getElementById("bk-target-pg-dsn");
      var targetPGDSN = (restorePG && targetPGInp) ? targetPGInp.value.trim() : "";
      var appChk = document.getElementById("bk-install-missing-apps");
      var installMissing = !!(appChk && appChk.checked);

      ui.setButtonLoading(btn, true, "还原执行中...");
      errEl.classList.add("hidden");
      try {
        var res;
        if (ctx.source === "github") {
          res = await api.post("/api/backup/restore-github", {
            asset_id: ctx.assetId,
            passphrase: ctx.passphrase,
            restore_pg: restorePG,
            target_pg_dsn: targetPGDSN,
            modules: rstMods,
            install_missing_apps: installMissing
          });
        } else {
          var fd = new FormData();
          fd.append("file", pendingUploadFile);
          fd.append("passphrase", ctx.passphrase);
          fd.append("restore_pg", restorePG ? "true" : "false");
          if (targetPGDSN) {
            fd.append("target_pg_dsn", targetPGDSN);
          }
          fd.append("modules", JSON.stringify(rstMods));
          fd.append("install_missing_apps", installMissing ? "true" : "false");
          res = await postMultipart("/api/backup/restore-upload", fd);
        }
        (res.logs || []).forEach(function (l) {
          openGlobalBkLogs("restore", l);
        });
        api.toast("所选模块配置与数据已安全还原！", "success");
        if (res && res.restarting === true) {
          openRestartGuideModal(res.new_entry_url || "");
          return;
        }
        ui.closeModal("bk-modal-host");
        activeSubtab = "strategy";
        await loadBackupStatus();
        renderSubtabBody();
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
        ui.setButtonLoading(btn, false);
      }
    });
  }

  global.VpsModules = global.VpsModules || {};
  global.VpsModules.backup = renderBackupModule;
})(window);
