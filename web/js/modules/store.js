(function (global) {
  "use strict";

  var api = global.VpsApi;
  var ui = global.VpsUI;
  var currentCategory = "all";
  var searchQuery = "";
  var packagesCache = [];
  var updatesMap = {};
  var selectedSlugs = {};
  var panelMigrated443 = false;
  var menuDelegatesBound = false;

  var CATEGORY_LABELS = {
    all: "全部软件",
    base: "核心底座",
    web: "网站与证书",
    proxy: "代理与分流",
    drive: "网盘与下载",
    automation: "自动化工具"
  };

  function openGlobalLogs(source, line) {
    if (global.VpsApp && global.VpsApp.logDrawer) {
      if (line) {
        global.VpsApp.logDrawer.setRunning(true, "软件任务执行中");
        global.VpsApp.logDrawer.append(source || "store", line);
      }
      global.VpsApp.logDrawer.open();
    }
  }

  function closeAllActionMenus(exceptMenu) {
    document.querySelectorAll("#store-grid .action-menu.open").forEach(function (m) {
      if (m !== exceptMenu) {
        m.classList.remove("open");
        var trig = m.querySelector(".action-menu-trigger");
        if (trig) trig.setAttribute("aria-expanded", "false");
      }
    });
  }

  function ensureMenuDelegates() {
    if (menuDelegatesBound) return;
    menuDelegatesBound = true;
    document.addEventListener("click", function (ev) {
      var menu = ev.target && ev.target.closest ? ev.target.closest("#store-grid .action-menu") : null;
      if (!menu) {
        closeAllActionMenus(null);
      }
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") {
        closeAllActionMenus(null);
      }
    });
  }

  window.addEventListener("vpshub:appstore_done", function (e) {
    var d = e.detail || {};
    try {
      var parsed = JSON.parse(d.message || "{}");
      if (parsed.ok) {
        api.toast((parsed.slug || d.topic) + " 操作完成", "success");
      } else {
        api.toast((parsed.slug || d.topic) + " 失败: " + (parsed.message || ""), "error");
      }
    } catch (_) {}
    if (document.getElementById("store-grid")) {
      loadPackages(false);
    }
  });

  async function renderStore(container) {
    ensureMenuDelegates();

    container.innerHTML =
      '<div class="card" style="margin-bottom:16px;">' +
      '  <div class="card-header" style="flex-wrap:wrap;">' +
      '    <div>' +
      '      <h2 class="card-title">软件商店 & Release Registry</h2>' +
      '      <div class="card-sub" id="store-snap-meta">双轨源：默认优先拉取仓库快照并校验 SHA-256</div>' +
      '    </div>' +
      '    <div class="btn-row" style="flex-wrap:wrap;">' +
      '      <button id="btn-store-batch" class="btn btn-primary btn-sm" type="button">批量安装所选 (<span id="batch-count">0</span>)</button>' +
      '      <button id="btn-store-updates" class="btn btn-ghost btn-sm" type="button">检查上游更新</button>' +
      '      <button id="btn-store-refresh" class="btn btn-ghost btn-sm" type="button">刷新快照清单</button>' +
      '      <button id="btn-store-logs" class="btn btn-ghost btn-sm" type="button">任务日志</button>' +
      '    </div>' +
      '  </div>' +
      '  <div class="card-body store-filter-bar">' +
      '    <div class="subtabs" id="store-cats" style="margin-bottom:0;"></div>' +
      '    <div class="store-search-wrap">' +
      '      <input id="store-search" type="search" value="' + api.esc(searchQuery) + '" placeholder="搜索软件名称、标识或功能..." aria-label="搜索软件包">' +
      '    </div>' +
      '  </div>' +
      '</div>' +
      '<div id="store-grid" class="grid-2"></div>' +
      '<div id="store-modal-host"></div>';

    var catsEl = document.getElementById("store-cats");
    Object.keys(CATEGORY_LABELS).forEach(function (cat) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "subtab-btn" + (currentCategory === cat ? " active" : "");
      btn.textContent = CATEGORY_LABELS[cat];
      btn.addEventListener("click", function () {
        currentCategory = cat;
        catsEl.querySelectorAll(".subtab-btn").forEach(function (b) {
          b.classList.toggle("active", b === btn);
        });
        renderGrid();
      });
      catsEl.appendChild(btn);
    });

    var searchEl = document.getElementById("store-search");
    searchEl.addEventListener("input", function () {
      searchQuery = searchEl.value.trim().toLowerCase();
      renderGrid();
    });

    document.getElementById("btn-store-refresh").addEventListener("click", async function () {
      var btn = document.getElementById("btn-store-refresh");
      ui.setButtonLoading(btn, true, "刷新中...");
      try {
        await loadPackages(true);
      } finally {
        ui.setButtonLoading(btn, false);
      }
    });
    document.getElementById("btn-store-updates").addEventListener("click", checkUpdates);
    document.getElementById("btn-store-batch").addEventListener("click", runBatchInstall);
    document.getElementById("btn-store-logs").addEventListener("click", function () {
      if (global.VpsApp && global.VpsApp.logDrawer) {
        global.VpsApp.logDrawer.toggle();
      }
    });

    await loadPackages(false);
  }

  async function loadPackages(refresh) {
    try {
      var settled = await Promise.allSettled([
        api.get("/api/appstore/packages" + (refresh ? "?refresh=1" : "")),
        api.get("/api/sites")
      ]);
      if (settled[0].status !== "fulfilled") {
        throw settled[0].reason || new Error("无法加载软件包列表");
      }
      var res = settled[0].value;
      packagesCache = res.packages || [];

      if (settled[1].status === "fulfilled" && settled[1].value && settled[1].value.panel) {
        panelMigrated443 = !!settled[1].value.panel.migrated_443;
      }

      var metaEl = document.getElementById("store-snap-meta");
      if (metaEl) {
        var syncTxt = res.snapshot_synced
          ? (" · 快照同步于 " + new Date(res.snapshot_synced).toLocaleString())
          : " · 当前尚未同步仓库快照，安装将平滑回退上游";
        metaEl.textContent = "仓库快照 " + (res.snapshot_repo || "") + " (" + (res.snapshot_tag || "") + ")" + syncTxt;
      }
      renderGrid();
    } catch (err) {
      api.toast("加载软件列表失败: " + err.message, "error");
    }
  }

  function hasCustomRegistry(slug) {
    return slug === "teldrive" || slug === "rclone" || slug === "php83";
  }

  function buildCardActionsHTML(p) {
    var installed = p.install_status === "installed";
    var installing = p.install_status === "installing";
    var isGuard443 = panelMigrated443 && (p.slug === "xray" || p.slug === "caddy");

    if (!installed && !installing) {
      var btns = ['<button type="button" class="btn btn-primary btn-sm" data-act="install" data-slug="' + api.esc(p.slug) + '">一键安装</button>'];
      if (hasCustomRegistry(p.slug)) {
        btns.push('<button type="button" class="btn btn-ghost btn-sm" data-act="registry" data-slug="' + api.esc(p.slug) + '">源设置</button>');
      }
      return btns.join("");
    }

    if (installing) {
      return '<button type="button" class="btn btn-ghost btn-sm" data-act="open-task-log" data-slug="' + api.esc(p.slug) + '">安装进行中 · 查看实时日志</button>';
    }

    // 已安装：1 主按钮 + 1 次按钮 + 更多下拉菜单 (.action-menu)
    var primaryBtn = "";
    var primaryAct = "";
    if (p.has_config) {
      primaryAct = "config";
      primaryBtn = '<button type="button" class="btn btn-primary btn-sm" data-act="config" data-slug="' + api.esc(p.slug) + '">配置向导</button>';
    } else if (p.service_name) {
      primaryAct = "restart";
      primaryBtn = '<button type="button" class="btn btn-primary btn-sm" data-act="restart" data-slug="' + api.esc(p.slug) + '">重启</button>';
    } else if (p.supports_upgrade) {
      primaryAct = "upgrade";
      primaryBtn = '<button type="button" class="btn btn-primary btn-sm" data-act="upgrade" data-slug="' + api.esc(p.slug) + '">升级最新版</button>';
    }

    var secondaryBtn = "";
    var secondaryAct = "";
    if (p.service_name) {
      secondaryAct = "logs";
      secondaryBtn = '<button type="button" class="btn btn-ghost btn-sm" data-act="logs" data-slug="' + api.esc(p.slug) + '">日志</button>';
    } else if (hasCustomRegistry(p.slug)) {
      secondaryAct = "registry";
      secondaryBtn = '<button type="button" class="btn btn-ghost btn-sm" data-act="registry" data-slug="' + api.esc(p.slug) + '">源设置</button>';
    }

    var menuItems = [];
    if (p.service_name && primaryAct !== "restart") {
      menuItems.push('<button type="button" class="action-menu-item" data-act="restart" data-slug="' + api.esc(p.slug) + '">重启服务</button>');
    }
    if (p.service_name) {
      if (isGuard443) {
        menuItems.push(
          '<button type="button" class="action-menu-item store-menu-disabled" disabled title="面板已迁移至 443，禁止停止防失联">' +
          '<span>停止服务</span><span class="store-menu-note">面板已迁移至 443，禁止停止防失联</span>' +
          '</button>'
        );
      } else {
        menuItems.push('<button type="button" class="action-menu-item" data-act="stop" data-slug="' + api.esc(p.slug) + '">停止服务</button>');
      }
    }
    if (p.supports_upgrade && primaryAct !== "upgrade") {
      menuItems.push('<button type="button" class="action-menu-item" data-act="upgrade" data-slug="' + api.esc(p.slug) + '">升级官方最新版</button>');
    }
    if (p.can_rollback_snapshot) {
      menuItems.push('<button type="button" class="action-menu-item" data-act="rollback" data-slug="' + api.esc(p.slug) + '">回退快照版</button>');
    }
    if (hasCustomRegistry(p.slug) && secondaryAct !== "registry") {
      menuItems.push('<button type="button" class="action-menu-item" data-act="registry" data-slug="' + api.esc(p.slug) + '">源设置</button>');
    }
    if (!p.is_locked) {
      if (menuItems.length > 0) {
        menuItems.push('<div class="action-menu-divider"></div>');
      }
      menuItems.push('<button type="button" class="action-menu-item is-danger" data-act="uninstall" data-slug="' + api.esc(p.slug) + '">卸载</button>');
    }

    var moreMenuHTML = "";
    if (menuItems.length > 0) {
      moreMenuHTML =
        '<div class="action-menu">' +
        '  <button type="button" class="btn btn-ghost btn-sm action-menu-trigger" aria-haspopup="true" aria-expanded="false">更多 ▾</button>' +
        '  <div class="action-menu-list" role="menu">' + menuItems.join("") + '</div>' +
        '</div>';
    }

    return primaryBtn + secondaryBtn + moreMenuHTML;
  }

  function renderGrid() {
    var grid = document.getElementById("store-grid");
    if (!grid) return;

    var list = packagesCache.filter(function (p) {
      var catMatch = currentCategory === "all" || p.category === currentCategory;
      if (!catMatch) return false;
      if (!searchQuery) return true;
      var hay = [p.display_name, p.slug, p.repo, p.description].join(" ").toLowerCase();
      return hay.indexOf(searchQuery) !== -1;
    });

    if (!list.length) {
      grid.innerHTML = '<div class="card" style="grid-column:1 / -1;"><div class="card-body dash-empty">没有找到匹配的软件包，可尝试切换分类或清空搜索关键字。</div></div>';
      updateBatchCount();
      return;
    }

    grid.innerHTML = list.map(function (p) {
      var installed = p.install_status === "installed";
      var installing = p.install_status === "installing";
      var statusBadge = installed
        ? '<span class="pill pill-green">已安装</span>'
        : (installing ? '<span class="pill pill-blue">安装中...</span>' : '<span class="pill pill-gray">未安装</span>');

      var lockBadge = p.is_locked
        ? '<span class="pill pill-blue">底座锁定</span>'
        : (!p.supports_upgrade && p.pinned_version !== "apt" && p.pinned_version !== "8.3"
          ? '<span class="pill pill-gray">锁定 ' + api.esc(p.pinned_version) + '</span>' : '');

      var svcBadge = "";
      if (installed && p.service_status) {
        var sState = (p.service_status.active_state || "").toLowerCase();
        var sSub = (p.service_status.sub_state || "").toLowerCase();
        var sCls = "pill-gray";
        var sLabel = p.service_status.active_state || "未知";
        if (sState === "active") {
          sCls = "pill-green";
          sLabel = "运行中";
        } else if (sState === "failed" || sSub === "failed") {
          sCls = "pill-red";
          sLabel = "启动失败";
        } else if (sState === "inactive" || sSub === "dead") {
          sCls = "pill-blue";
          sLabel = "已安装(未启动)";
        }
        svcBadge = '<span class="pill ' + sCls + '">' + api.esc(p.service_name) + ": " + api.esc(sLabel) + '</span>';
      }

      var upd = updatesMap[p.slug];
      var updBadge = (upd && upd.has_update)
        ? '<span class="pill pill-blue">新版本可用: ' + api.esc(upd.upstream_version) + '</span>' : '';

      var versionLine = '<div class="store-version-line">' +
        '<span>当前版本: <strong class="mono store-version-val">' + api.esc(p.installed_version || "-") + '</strong></span>' +
        (p.snapshot_version ? ' · <span>仓库快照: <strong class="mono">' + api.esc(p.snapshot_version) + '</strong></span>' : '') +
        '</div>';

      var chkDisabled = installed || installing ? "disabled" : "";
      var chkChecked = selectedSlugs[p.slug] ? "checked" : "";

      return '<div class="card">' +
        '  <div class="card-header" style="flex-wrap:wrap;">' +
        '    <div style="display:flex;align-items:center;gap:8px;min-width:0;">' +
        '      <input type="checkbox" class="pkg-chk" data-slug="' + api.esc(p.slug) + '" ' + chkDisabled + ' ' + chkChecked + '>' +
        '      <div style="min-width:0;"><h3 class="card-title">' + api.esc(p.display_name) + '</h3><div class="card-sub mono">' + api.esc(p.repo) + '</div></div>' +
        '    </div>' +
        '    <div class="btn-row" style="gap:6px;flex-wrap:wrap;">' + statusBadge + lockBadge + svcBadge + updBadge + '</div>' +
        '  </div>' +
        '  <div class="card-body">' +
        '    <div class="store-pkg-desc">' + api.esc(p.description) + '</div>' +
        versionLine +
        '    <div class="btn-row store-card-actions">' + buildCardActionsHTML(p) + '</div>' +
        '  </div>' +
        '</div>';
    }).join("");

    grid.querySelectorAll(".pkg-chk").forEach(function (chk) {
      chk.addEventListener("change", function () {
        var slug = chk.getAttribute("data-slug");
        if (chk.checked) selectedSlugs[slug] = true;
        else delete selectedSlugs[slug];
        updateBatchCount();
      });
    });

    grid.querySelectorAll(".action-menu-trigger").forEach(function (trig) {
      trig.addEventListener("click", function (ev) {
        ev.stopPropagation();
        var menu = trig.closest(".action-menu");
        if (!menu) return;
        var willOpen = !menu.classList.contains("open");
        closeAllActionMenus(menu);
        menu.classList.toggle("open", willOpen);
        trig.setAttribute("aria-expanded", willOpen ? "true" : "false");
      });
    });

    grid.querySelectorAll("[data-act]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        closeAllActionMenus(null);
        handlePkgAction(btn.getAttribute("data-act"), btn.getAttribute("data-slug"), btn);
      });
    });
    updateBatchCount();
  }

  function updateBatchCount() {
    var el = document.getElementById("batch-count");
    if (el) el.textContent = String(Object.keys(selectedSlugs).length);
  }

  async function handlePkgAction(act, slug, triggerBtn) {
    if (act === "open-task-log") {
      openGlobalLogs();
      return;
    }
    if (act === "install") {
      await installWithPreflight(slug, "auto", triggerBtn);
    } else if (act === "upgrade") {
      var okUp = await api.confirm("升级至上游最新版", "确定直连上游 GitHub 拉取 " + slug + " 最新稳定版吗？升级后支持一键回退快照版。", { okText: "确认升级", variant: "primary" });
      if (!okUp) return;
      await triggerInstall(slug, "upstream");
    } else if (act === "rollback") {
      var okRb = await api.confirm("回退至仓库快照", "确定将 " + slug + " 回退至仓库快照 deps-snapshot-v1 版本吗？");
      if (!okRb) return;
      await triggerInstall(slug, "snapshot");
    } else if (act === "restart" || act === "stop" || act === "start") {
      if (act === "stop" && panelMigrated443 && (slug === "xray" || slug === "caddy")) {
        api.toast("面板已迁移至 443，禁止停止 " + slug + " 以防失联", "error");
        return;
      }
      var isBtn = triggerBtn && triggerBtn.classList && triggerBtn.classList.contains("btn");
      if (isBtn) ui.setButtonLoading(triggerBtn, true, "执行中...");
      try {
        await api.post("/api/appstore/packages/" + slug + "/service", { action: act });
        api.toast(slug + " 服务操作成功", "success");
        loadPackages(false);
        if (global.VpsApp && global.VpsApp.refreshOverview) global.VpsApp.refreshOverview();
      } catch (err) {
        api.toast(err.message, "error");
      } finally {
        if (isBtn && document.body.contains(triggerBtn)) ui.setButtonLoading(triggerBtn, false);
      }
    } else if (act === "logs") {
      openServiceLogsModal(slug);
    } else if (act === "uninstall") {
      var okUn = await api.confirm("卸载确认", "确定卸载 " + slug + " 吗？依赖护栏会自动检查引用并清理关联规则。");
      if (!okUn) return;
      try {
        await api.post("/api/appstore/packages/" + slug + "/uninstall", {});
        openGlobalLogs(slug, "已执行卸载: " + slug);
        api.toast(slug + " 已卸载", "success");
        loadPackages(false);
        if (global.VpsApp && global.VpsApp.refreshOverview) global.VpsApp.refreshOverview();
      } catch (err) {
        api.toast(err.message, "error");
      }
    } else if (act === "config") {
      if (slug === "teldrive" || slug === "rclone") openTeldriveWizardModal();
      if (slug === "aria2") openAria2Modal();
      if (slug === "openlist") openOpenListModal();
    } else if (act === "registry") {
      openRegistryModal(slug);
    }
  }

  async function installWithPreflight(slug, mode, triggerBtn) {
    if (triggerBtn) ui.setButtonLoading(triggerBtn, true, "预检中...");
    try {
      var pre = await api.get("/api/appstore/packages/" + slug + "/preflight");
      if (!pre.ok) {
        if (pre.need_swap) {
          openSwapGateModal(slug, pre);
          return;
        }
        api.toast("环境预检未通过: " + (pre.reasons || []).join("；"), "error");
        return;
      }
      await triggerInstall(slug, mode);
    } catch (err) {
      api.toast("预检失败: " + err.message, "error");
    } finally {
      if (triggerBtn && document.body.contains(triggerBtn)) ui.setButtonLoading(triggerBtn, false);
    }
  }

  async function triggerInstall(slug, mode) {
    try {
      await api.post("/api/appstore/packages/" + slug + "/install", { mode: mode });
      openGlobalLogs(slug, "已提交安装任务 (mode=" + mode + ")...");
      loadPackages(false);
    } catch (err) {
      api.toast(err.message, "error");
    }
  }

  async function runBatchInstall() {
    var slugs = Object.keys(selectedSlugs);
    if (slugs.length === 0) {
      api.toast("请先勾选要安装的软件包", "error");
      return;
    }
    var btn = document.getElementById("btn-store-batch");
    ui.setButtonLoading(btn, true, "提交中...");
    try {
      await api.post("/api/appstore/batch-install", { slugs: slugs, mode: "auto" });
      selectedSlugs = {};
      openGlobalLogs("batch", "已提交批量安装队列: " + slugs.join(", "));
      loadPackages(false);
    } catch (err) {
      api.toast(err.message, "error");
    } finally {
      ui.setButtonLoading(btn, false);
    }
  }

  async function checkUpdates() {
    var btn = document.getElementById("btn-store-updates");
    ui.setButtonLoading(btn, true, "检查中...");
    try {
      api.toast("正在查询上游最新版本...");
      var res = await api.post("/api/appstore/check-updates", {});
      updatesMap = {};
      (res.updates || []).forEach(function (u) { updatesMap[u.slug] = u; });
      renderGrid();
      api.toast("上游版本检查完成", "success");
    } catch (err) {
      api.toast(err.message, "error");
    } finally {
      ui.setButtonLoading(btn, false);
    }
  }

  function showCustomModal(title, bodyHTML, footerHTML) {
    ui.openModal("store-modal-host", title, bodyHTML, footerHTML || "", 680);
  }

  function closeCustomModal() {
    ui.closeModal("store-modal-host");
  }

  function openSwapGateModal(slug, pre) {
    var body =
      '<div class="alert alert-danger">' + api.esc((pre.reasons || []).join("；")) + '</div>' +
      '<p>网站保活引擎需运行宿主机 Chromium，建议确保 <strong>物理内存 + Swap ≥ 2048 MB</strong>。</p>' +
      '<p class="mono">当前物理内存: ' + pre.ram_mb + ' MB · 当前 Swap: ' + pre.swap_mb + ' MB</p>' +
      '<div class="btn-row" style="margin-top:16px;">' +
      '  <button id="btn-mk-swap" class="btn btn-primary" type="button">一键创建 2 GB Swap 并继续安装</button>' +
      '</div>';
    showCustomModal("内存门禁检测", body, "");
    document.getElementById("btn-mk-swap").addEventListener("click", async function () {
      var btn = document.getElementById("btn-mk-swap");
      ui.setButtonLoading(btn, true, "正在创建 2 GB Swap...");
      try {
        await api.post("/api/appstore/swap", {});
        api.toast("2 GB Swap 创建成功，继续安装 " + slug, "success");
        if (global.VpsApp && global.VpsApp.refreshOverview) global.VpsApp.refreshOverview();
        closeCustomModal();
        await triggerInstall(slug, "auto");
      } catch (err) {
        api.toast(err.message, "error");
        ui.setButtonLoading(btn, false);
      }
    });
  }

  async function openServiceLogsModal(slug) {
    showCustomModal("服务运行日志 · " + slug, '<pre id="svc-log-pre" class="terminal-box">加载中...</pre>', "");
    try {
      var res = await api.get("/api/appstore/packages/" + slug + "/logs");
      var pre = document.getElementById("svc-log-pre");
      if (pre) pre.textContent = res.logs || "(暂无日志输出)";
    } catch (err) {
      var preErr = document.getElementById("svc-log-pre");
      if (preErr) preErr.textContent = "读取日志失败: " + err.message;
    }
  }

  async function openTeldriveWizardModal() {
    try {
      var st = await api.get("/api/appstore/teldrive");
      var body =
        '<div class="subtabs">' +
        '  <button type="button" class="subtab-btn active" id="td-tab1">阶段 1: Teldrive 2.0 基础配置</button>' +
        '  <button type="button" class="subtab-btn" id="td-tab2">阶段 2: API Token & Rclone WebDAV</button>' +
        '</div>' +
        '<div id="td-pane1">' +
        '  <div class="form-group">' +
        '    <label>外部 PostgreSQL DSN ' + (st.has_pg_dsn ? '<span class="pill pill-green">已加密保存</span>' : '') +
        (st.pg_version ? ' <span class="pill pill-blue" id="td-pg-ver-badge">PG ' + api.esc(st.pg_version) + '</span>' : ' <span class="pill pill-gray" id="td-pg-ver-badge">未探测</span>') + '</label>' +
        '    <div class="btn-row">' +
        '      <input id="td-pg-dsn" type="text" placeholder="' + (st.has_pg_dsn ? "已加密保存（留空保留）" : "postgres://user:pass@host:5432/teldrive?sslmode=require") + '" style="flex:1;">' +
        '      <button id="td-test-pg" type="button" class="btn btn-ghost btn-sm">测试连通</button>' +
        '    </div>' +
        '  </div>' +
        '  <div class="btn-row" style="margin-bottom:10px;">' +
        '    <button id="td-gen-keys" type="button" class="btn btn-ghost btn-sm">一键随机生成 Signing / Data / Encryption 密钥</button>' +
        '  </div>' +
        '  <div class="form-grid">' +
        '    <div class="form-group"><label>[security] signing-key</label>' + ui.secretField({ id: "td-sign-key", genProfile: "hex64", genLabel: "生成", hasSaved: !!st.has_signing_key, placeholder: st.has_signing_key ? "已加密保存（留空保留）" : "必填 64 位 Hex" }) + '</div>' +
        '    <div class="form-group"><label>[security] data-key</label>' + ui.secretField({ id: "td-data-key", genProfile: "hex64", genLabel: "生成", hasSaved: !!st.has_data_key, placeholder: st.has_data_key ? "已加密保存（留空保留）" : "必填 64 位 Hex" }) + '</div>' +
        '    <div class="form-group"><label>[encryption] active-key-version</label><input id="td-enc-ver" type="text" value="' + api.esc(st.active_key_version || "1") + '"></div>' +
        '    <div class="form-group"><label>[encryption.keys] 当前版本密钥</label>' + ui.secretField({ id: "td-enc-key", genProfile: "hex64", genLabel: "生成", hasSaved: (st.key_versions || []).length > 0, placeholder: (st.key_versions || []).length ? "已加密保存（留空保留）" : "必填 64 位 Hex" }) + '</div>' +
        '    <div class="form-group"><label>[telegram] app-id</label><input id="td-app-id" type="number" value="' + (st.tg_app_id || "") + '"></div>' +
        '    <div class="form-group"><label>[telegram] app-hash</label>' + ui.secretField({ id: "td-app-hash", copyable: false, hasSaved: !!st.has_tg_app_hash, placeholder: st.has_tg_app_hash ? "已加密保存（留空保留）" : "必填" }) + '</div>' +
        '    <div class="form-group"><label>[security] allowed-users（逗号分隔）</label><input id="td-allowed" type="text" value="' + api.esc((st.allowed_users || []).join(",")) + '"></div>' +
        '    <div class="form-group"><label>[telegram] upload-threads</label><input id="td-threads" type="number" value="' + (st.upload_threads || 8) + '"></div>' +
        '  </div>' +
        '  <div class="form-group">' +
        '    <label class="check-row"><input id="td-mk-caddy" type="checkbox"> 顺带创建 Caddy 反向代理站点 (http://127.0.0.1:8080)</label>' +
        '    <input id="td-domain" type="text" placeholder="pan.example.com" style="margin-top:6px;">' +
        '  </div>' +
        '  <button id="td-save-1" class="btn btn-primary" type="button">保存阶段 1 并启动 Teldrive</button>' +
        '</div>' +
        '<div id="td-pane2" class="hidden">' +
        '  <div class="totp-hint">请先访问您的 Teldrive Web 完成 Telegram 扫码/手机号登录，并在设置中生成 API Token 后回填下方以挂载 Rclone WebDAV (127.0.0.1)。</div>' +
        '  <div class="form-group"><label>Teldrive API / Session Token</label>' + ui.secretField({ id: "td-api-token", hasSaved: !!st.has_api_token, placeholder: st.has_api_token ? "已加密保存（输入新值覆盖）" : "粘贴 API Token" }) + '</div>' +
        '  <div class="form-group"><label>Rclone WebDAV 本地端口 (仅监听 127.0.0.1)</label><input id="td-rclone-port" type="number" value="' + (st.rclone_port || 18080) + '"></div>' +
        '  <button id="td-save-2" class="btn btn-primary" type="button">保存并启动 Rclone WebDAV</button>' +
        '</div>';

      showCustomModal("Teldrive 2.0 + Rclone 两阶段向导", body, "");
      var detectedPGVer = st.pg_version || "";

      document.getElementById("td-tab1").addEventListener("click", function () {
        document.getElementById("td-tab1").classList.add("active");
        document.getElementById("td-tab2").classList.remove("active");
        document.getElementById("td-pane1").classList.remove("hidden");
        document.getElementById("td-pane2").classList.add("hidden");
      });
      document.getElementById("td-tab2").addEventListener("click", function () {
        document.getElementById("td-tab2").classList.add("active");
        document.getElementById("td-tab1").classList.remove("active");
        document.getElementById("td-pane2").classList.remove("hidden");
        document.getElementById("td-pane1").classList.add("hidden");
      });

      document.getElementById("td-test-pg").addEventListener("click", async function () {
        var btn = document.getElementById("td-test-pg");
        ui.setButtonLoading(btn, true, "测试中...");
        try {
          var res = await api.post("/api/appstore/teldrive/test-pg", { dsn: document.getElementById("td-pg-dsn").value.trim() });
          detectedPGVer = res.pg_version || "";
          var badge = document.getElementById("td-pg-ver-badge");
          badge.className = "pill pill-green";
          badge.textContent = "连通成功 · PG " + detectedPGVer;
          api.toast("PostgreSQL 连通成功 (版本 " + res.full_version + ")", "success");
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          ui.setButtonLoading(btn, false);
        }
      });

      document.getElementById("td-gen-keys").addEventListener("click", async function () {
        var btn = document.getElementById("td-gen-keys");
        ui.setButtonLoading(btn, true, "生成中...");
        try {
          var ks = await api.post("/api/appstore/teldrive/gen-keys", {});
          document.getElementById("td-sign-key").value = ks.signing_key;
          document.getElementById("td-data-key").value = ks.data_key;
          document.getElementById("td-enc-key").value = ks.enc_key_v1;
          api.toast("已生成随机 256-bit 密钥组", "success");
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          ui.setButtonLoading(btn, false);
        }
      });

      document.getElementById("td-save-1").addEventListener("click", async function () {
        var btn = document.getElementById("td-save-1");
        var encVer = document.getElementById("td-enc-ver").value.trim() || "1";
        var encKey = document.getElementById("td-enc-key").value.trim();
        var encMap = {};
        if (encKey) encMap[encVer] = encKey;
        var users = document.getElementById("td-allowed").value.split(",").map(function (s) { return s.trim(); }).filter(Boolean);
        ui.setButtonLoading(btn, true, "保存启动中...");
        try {
          await api.post("/api/appstore/teldrive/stage1", {
            pg_dsn: document.getElementById("td-pg-dsn").value.trim(),
            pg_version: detectedPGVer,
            signing_key: document.getElementById("td-sign-key").value.trim(),
            data_key: document.getElementById("td-data-key").value.trim(),
            allowed_users: users,
            active_key_version: encVer,
            encryption_keys: encMap,
            tg_app_id: parseInt(document.getElementById("td-app-id").value, 10) || 0,
            tg_app_hash: document.getElementById("td-app-hash").value.trim(),
            upload_threads: parseInt(document.getElementById("td-threads").value, 10) || 8,
            create_caddy_site: document.getElementById("td-mk-caddy").checked,
            domain: document.getElementById("td-domain").value.trim()
          });
          api.toast("阶段 1 已保存并生成 config.toml", "success");
          loadPackages(false);
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          ui.setButtonLoading(btn, false);
        }
      });

      document.getElementById("td-save-2").addEventListener("click", async function () {
        var btn = document.getElementById("td-save-2");
        ui.setButtonLoading(btn, true, "启动中...");
        try {
          var res = await api.post("/api/appstore/teldrive/stage2", {
            api_token: document.getElementById("td-api-token").value.trim(),
            rclone_port: parseInt(document.getElementById("td-rclone-port").value, 10) || 18080
          });
          api.toast("Rclone WebDAV 已启动: " + res.rclone_bind_addr, "success");
          closeCustomModal();
          loadPackages(false);
        } catch (err) {
          api.toast(err.message, "error");
          ui.setButtonLoading(btn, false);
        }
      });
    } catch (err) {
      api.toast(err.message, "error");
    }
  }

  async function openAria2Modal() {
    try {
      var cfg = await api.get("/api/appstore/aria2");
      var body =
        '<div class="form-group"><label>RPC Secret ' + (cfg.has_secret ? '<span class="pill pill-green">已加密保存</span>' : '') + '</label>' +
        ui.secretField({ id: "ar-secret", genProfile: "aria2", genLabel: "生成强密钥", hasSaved: !!cfg.has_secret, placeholder: "留空保持当前 RPC 密钥不变", hint: "官方安全建议：32 位仅含 [A-Za-z0-9_-] 字符，避免 Shell/URL/RPC 转义冲突" }) +
        '</div>' +
        '<div class="form-group"><label>默认下载目录</label><input id="ar-dir" type="text" value="' + api.esc(cfg.download_dir) + '"></div>' +
        '<button id="ar-save" class="btn btn-primary" type="button">保存并重启 Aria2</button>';
      showCustomModal("Aria2 下载配置 (127.0.0.1:6800)", body, "");
      document.getElementById("ar-save").addEventListener("click", async function () {
        var btn = document.getElementById("ar-save");
        ui.setButtonLoading(btn, true, "保存中...");
        try {
          await api.put("/api/appstore/aria2", {
            rpc_secret: document.getElementById("ar-secret").value,
            download_dir: document.getElementById("ar-dir").value.trim()
          });
          api.toast("Aria2 配置已生效", "success");
          closeCustomModal();
        } catch (err) {
          api.toast(err.message, "error");
          ui.setButtonLoading(btn, false);
        }
      });
    } catch (err) {
      api.toast(err.message, "error");
    }
  }

  async function openOpenListModal() {
    try {
      var cfg = await api.get("/api/appstore/openlist");
      var body =
        '<div class="form-group"><label>HTTP 监听端口</label><input id="ol-port" type="number" value="' + (cfg.port || 5244) + '"></div>' +
        '<div class="form-group"><label>重置管理员密码（可选）</label>' +
        ui.secretField({ id: "ol-pwd", genProfile: "admin", genLabel: "生成强密码", placeholder: "留空不修改", hint: "官方建议：>= 10 位含大小写字母、数字与安全符号，生成后请复制保存" }) +
        '</div>' +
        '<div class="form-group"><label class="checkbox-row"><input id="ol-rand" type="checkbox"> 或由 OpenList 服务端随机生成新密码并回显</label></div>' +
        '<button id="ol-save" class="btn btn-primary" type="button">保存并应用</button>' +
        '<pre id="ol-out" class="terminal-box hidden" style="margin-top:12px;"></pre>';
      showCustomModal("OpenList 配置", body, "");
      document.getElementById("ol-save").addEventListener("click", async function () {
        var btn = document.getElementById("ol-save");
        ui.setButtonLoading(btn, true, "应用中...");
        try {
          var res = await api.put("/api/appstore/openlist", {
            port: parseInt(document.getElementById("ol-port").value, 10) || 5244,
            new_password: document.getElementById("ol-pwd").value,
            randomize_password: document.getElementById("ol-rand").checked
          });
          api.toast("OpenList 配置已更新", "success");
          if (res.admin_output) {
            var out = document.getElementById("ol-out");
            out.textContent = res.admin_output;
            out.classList.remove("hidden");
            ui.setButtonLoading(btn, false);
          } else {
            closeCustomModal();
          }
        } catch (err) {
          api.toast(err.message, "error");
          ui.setButtonLoading(btn, false);
        }
      });
    } catch (err) {
      api.toast(err.message, "error");
    }
  }

  function openRegistryModal(slug) {
    var pkg = packagesCache.find(function (p) { return p.slug === slug; }) || {};
    var cur = pkg.custom_registry || {};
    var body = (slug === "php83")
      ? '<div class="form-group"><label>自定义静态 PHP 8.3 FPM Tarball URL（留空默认从 release 快照安装纯静态 PHP 8.3 FPM，无需 APT）</label><input id="reg-tar" type="text" value="' + api.esc(cur.static_tar_url || "") + '"></div>' +
        '<div class="form-group"><label>预期 SHA-256（可选）</label><input id="reg-sha" type="text" value="' + api.esc(cur.static_sha256 || "") + '"></div>'
      : '<div class="form-group"><label>自定义快照仓库 (owner/repo，留空使用默认)</label><input id="reg-repo" type="text" value="' + api.esc(cur.custom_repo || "") + '"></div>' +
        '<div class="form-group"><label>锁定 Tag（例如 v2.0.17）</label><input id="reg-tag" type="text" value="' + api.esc(cur.custom_tag || "") + '"></div>';
    body += '<button id="reg-save" class="btn btn-primary" type="button">保存 Registry 覆盖配置</button>';

    showCustomModal("Release Registry 源覆盖 · " + slug, body, "");
    document.getElementById("reg-save").addEventListener("click", async function () {
      var btn = document.getElementById("reg-save");
      var payload = (slug === "php83")
        ? { static_tar_url: document.getElementById("reg-tar").value.trim(), static_sha256: document.getElementById("reg-sha").value.trim() }
        : { custom_repo: document.getElementById("reg-repo").value.trim(), custom_tag: document.getElementById("reg-tag").value.trim() };
      ui.setButtonLoading(btn, true, "保存中...");
      try {
        await api.put("/api/appstore/packages/" + slug + "/registry", payload);
        api.toast("源配置已保存", "success");
        closeCustomModal();
        loadPackages(false);
      } catch (err) {
        api.toast(err.message, "error");
        ui.setButtonLoading(btn, false);
      }
    });
  }

  global.VpsModules = global.VpsModules || {};
  global.VpsModules.store = renderStore;
})(window);
