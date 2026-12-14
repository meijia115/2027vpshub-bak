(function (global) {
  "use strict";

  var api = global.VpsApi;
  var THEME_STORAGE_KEY = "vpshub_theme";
  var MAX_LOG_LINES = 500;

  var activeTab = "";
  var activeSubtab = undefined;
  var hasRenderedOnce = false;
  var isDirty = false;
  var suppressHashSync = false;
  var pendingPreAuthToken = "";
  var eventSource = null;
  var logLines = [];
  var isTaskRunning = false;

  var MODULE_META = {
    dashboard: {
      navTitle: "概览首页",
      title: "主机概览首页",
      desc: "查看主机资源、核心服务运行状态、公网网络与快捷运维入口。",
      phase: "概览模块尚未加载，请先通过左侧导航进入其他管理模块。"
    },
    store: {
      navTitle: "软件商店",
      title: "软件商店 (Release Registry)",
      desc: "统一管理 Xray-core、Caddy、PHP 8.3、acme.sh、Hysteria 2、dae、Teldrive 2.0 + Rclone、OpenList、Aria2 与网站保活引擎。",
      phase: "支持 SHA-256 校验安装、SSE 实时日志、Teldrive 两阶段向导与卸载护栏。"
    },
    nodes: {
      navTitle: "节点管理",
      title: "节点管理 (Xray · Hysteria 2 · dae)",
      desc: "对齐 2026 官方参数的 Xray Reality/XHTTP/gRPC、Hysteria 2 端口跳跃与纯 Go 原生 geoip.dat dae 透明分流。",
      phase: "支持实时配置预览校验、分享链接二维码与探活邮件告警。"
    },
    sites: {
      navTitle: "网站与证书",
      title: "网站管理 & 证书中心",
      desc: "管理静态 / PHP / 反向代理站点、.env/.git 危险路径屏蔽、acme.sh 多 CA 证书签发与 Caddy/Xray 状态机原子切换。",
      phase: "支持 127.0.0.1:8443 proxy_protocol 原子联动与面板 :443 域名迁移。"
    },
    keepalive: {
      navTitle: "网站保活",
      title: "网站保活引擎",
      desc: "内置 x10Hosting / Alwaysdata / 自定义模板，集成 Rod 原生 CDP、Turnstile/reCAPTCHA 求解与失败全页截图告警。",
      phase: "未安装宿主机 Chromium 时将自动引导至软件商店检测 2GB 内存门禁并安装。"
    },
    firewall: {
      navTitle: "防火墙与流量",
      title: "防火墙管理 & 月流量熔断",
      desc: "IPv4/IPv6 VPSHUB_IN 置顶链控制、30 秒死手自动回滚开关与 /sys/class/net 月出站流量优雅熔断。",
      phase: "支持规则提交 30s 确认倒计时与 80%/90% 商业风预警邮件。"
    },
    backup: {
      navTitle: "备份与还原",
      title: "备份还原中心",
      desc: "Argon2id + AES-256-GCM 加密打包上传私有 GitHub Release，动态识别 Teldrive/PG 快照并自动更新脱敏 BACKUPS.md。",
      phase: "支持 GitHub Release 在线还原、本地 .enc 上传及跨架构迁移提示。"
    },
    settings: {
      navTitle: "系统设置",
      title: "系统设置 & 安全中心",
      desc: "管理管理员密码、TOTP 双因素认证、SMTP 邮件告警与面板安全策略。",
      phase: "请检查 settings 模块是否正确加载。"
    }
  };

  function getInitialTheme() {
    try {
      var saved = global.localStorage ? global.localStorage.getItem(THEME_STORAGE_KEY) : "";
      if (saved === "dark" || saved === "light") {
        return saved;
      }
    } catch (_) {}
    if (global.matchMedia && global.matchMedia("(prefers-color-scheme: dark)").matches) {
      return "dark";
    }
    return "light";
  }

  function applyTheme(theme, persist) {
    var normalized = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", normalized);
    if (persist) {
      try {
        if (global.localStorage) {
          global.localStorage.setItem(THEME_STORAGE_KEY, normalized);
        }
      } catch (_) {}
    }
    var btn = document.getElementById("btn-theme-toggle");
    if (btn) {
      var isDark = normalized === "dark";
      btn.setAttribute("aria-pressed", isDark ? "true" : "false");
      btn.setAttribute("title", isDark ? "切换为浅色主题" : "切换为深色主题");
    }
  }

  // 页面加载即刻应用主题，避免闪烁
  applyTheme(getInitialTheme(), false);

  function getDefaultTab() {
    return (global.VpsModules && typeof global.VpsModules.dashboard === "function") ? "dashboard" : "store";
  }

  function isValidTab(tab) {
    if (!tab) return false;
    if (MODULE_META[tab]) return true;
    return !!(global.VpsModules && typeof global.VpsModules[tab] === "function");
  }

  function parseHashLocation() {
    var raw = String(global.location.hash || "").replace(/^#\/?/, "").trim();
    if (!raw) {
      return { tab: getDefaultTab(), subtab: undefined };
    }
    var parts = raw.split("/");
    var tab = decodeURIComponent(parts[0] || "");
    var subtab = parts[1] ? decodeURIComponent(parts[1]) : undefined;
    if (!isValidTab(tab)) {
      return { tab: getDefaultTab(), subtab: undefined };
    }
    return { tab: tab, subtab: subtab };
  }

  function buildHash(tab, subtab) {
    if (!tab) return "";
    return "#" + encodeURIComponent(tab) + (subtab ? "/" + encodeURIComponent(subtab) : "");
  }

  function syncHash(tab, subtab) {
    var nextHash = buildHash(tab, subtab);
    if (!nextHash || global.location.hash === nextHash) return;
    suppressHashSync = true;
    global.location.hash = nextHash;
    setTimeout(function () { suppressHashSync = false; }, 0);
  }

  function setDirty(flag) {
    isDirty = Boolean(flag);
  }

  function openMobileSidebar() {
    var sidebar = document.getElementById("app-sidebar");
    var backdrop = document.getElementById("sidebar-backdrop");
    var menuBtn = document.getElementById("btn-mobile-menu");
    if (sidebar) sidebar.classList.add("open");
    if (backdrop) backdrop.classList.remove("hidden");
    if (menuBtn) menuBtn.setAttribute("aria-expanded", "true");
  }

  function closeMobileSidebar() {
    var sidebar = document.getElementById("app-sidebar");
    var backdrop = document.getElementById("sidebar-backdrop");
    var menuBtn = document.getElementById("btn-mobile-menu");
    if (sidebar) sidebar.classList.remove("open");
    if (backdrop) backdrop.classList.add("hidden");
    if (menuBtn) menuBtn.setAttribute("aria-expanded", "false");
  }

  function formatTimestamp() {
    var d = new Date();
    function pad(n) { return n < 10 ? "0" + n : String(n); }
    return pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds());
  }

  function renderLogBody() {
    var body = document.getElementById("global-log-body");
    if (!body) return;
    body.textContent = logLines.join("\n");
    body.scrollTop = body.scrollHeight;
  }

  var logDrawer = {
    open: function () {
      var drawer = document.getElementById("global-log-drawer");
      var btn = document.getElementById("btn-toggle-logs");
      if (drawer) drawer.classList.remove("hidden");
      if (btn) btn.setAttribute("aria-expanded", "true");
      renderLogBody();
    },
    close: function () {
      var drawer = document.getElementById("global-log-drawer");
      var btn = document.getElementById("btn-toggle-logs");
      if (drawer) drawer.classList.add("hidden");
      if (btn) btn.setAttribute("aria-expanded", "false");
    },
    toggle: function () {
      var drawer = document.getElementById("global-log-drawer");
      if (!drawer) return;
      if (drawer.classList.contains("hidden")) {
        logDrawer.open();
      } else {
        logDrawer.close();
      }
    },
    append: function (source, line, level) {
      var text = String(line == null ? "" : line).replace(/\r?\n$/, "");
      if (!text) return;
      var prefix = "[" + formatTimestamp() + "]" + (source ? " [" + source + "]" : "");
      logLines.push(prefix + " " + text);
      if (logLines.length > MAX_LOG_LINES) {
        logLines = logLines.slice(logLines.length - MAX_LOG_LINES);
      }
      renderLogBody();
      if (level === "error" && !isTaskRunning) {
        var dot = document.getElementById("log-running-dot");
        if (dot) {
          dot.classList.remove("hidden", "is-running");
          dot.classList.add("is-error");
        }
      }
    },
    clear: function () {
      logLines = [];
      renderLogBody();
      if (!isTaskRunning) {
        var dot = document.getElementById("log-running-dot");
        if (dot) dot.classList.add("hidden");
        var status = document.getElementById("global-log-status");
        if (status) {
          status.className = "pill pill-gray";
          status.textContent = "空闲";
        }
      }
    },
    setRunning: function (running, label, stateKind) {
      isTaskRunning = Boolean(running);
      var dot = document.getElementById("log-running-dot");
      var status = document.getElementById("global-log-status");

      if (dot) {
        dot.classList.remove("is-running", "is-error");
        if (isTaskRunning) {
          dot.classList.remove("hidden");
          dot.classList.add("is-running");
        } else if (stateKind === "error") {
          dot.classList.remove("hidden");
          dot.classList.add("is-error");
        } else {
          dot.classList.add("hidden");
        }
      }

      if (status) {
        if (isTaskRunning) {
          status.className = "pill pill-blue";
          status.textContent = label || "运行中";
        } else if (stateKind === "error") {
          status.className = "pill pill-red";
          status.textContent = label || "执行失败";
        } else if (stateKind === "ok") {
          status.className = "pill pill-green";
          status.textContent = label || "已完成";
        } else {
          status.className = "pill pill-gray";
          status.textContent = label || "空闲";
        }
      }
    }
  };

  function setAuthInputsDisabled(disabled) {
    ["login-username", "login-password", "totp-code", "login-totp"].forEach(function (id) {
      var el = document.getElementById(id);
      if (el) el.disabled = Boolean(disabled);
    });
  }

  function showAuthView() {
    setDirty(false);
    closeMobileSidebar();
    logDrawer.close();
    setAuthInputsDisabled(false);
    var appView = document.getElementById("app-view");
    var authView = document.getElementById("auth-view");
    var loginForm = document.getElementById("login-form");
    var totpForm = document.getElementById("totp-form");
    var authAlert = document.getElementById("auth-alert");
    if (appView) appView.classList.add("hidden");
    if (authView) authView.classList.remove("hidden");
    if (loginForm) loginForm.classList.remove("hidden");
    if (totpForm) totpForm.classList.add("hidden");
    if (authAlert) authAlert.classList.add("hidden");
    if (eventSource) {
      eventSource.close();
      eventSource = null;
    }
  }

  function showAppView() {
    var authView = document.getElementById("auth-view");
    var appView = document.getElementById("app-view");
    var userPill = document.getElementById("current-user-pill");
    setAuthInputsDisabled(true);
    if (authView) authView.classList.add("hidden");
    if (appView) appView.classList.remove("hidden");
    if (userPill) userPill.textContent = api.state.username || "admin";
    loadOverview();
    connectSSE();
    var target = parseHashLocation();
    navigate(target.tab, target.subtab);
  }

  function showAuthAlert(msg) {
    var el = document.getElementById("auth-alert");
    if (!el) return;
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  async function loadOverview() {
    try {
      var ov = await api.get("/api/system/overview");
      api.state.overview = ov;
      var h = ov.host || {};

      var archEl = document.getElementById("host-arch-badge");
      if (archEl) {
        archEl.textContent = (h.arch || "linux").toUpperCase();
      }

      var ipPill = document.getElementById("topbar-ip-pill");
      var ipText = document.getElementById("topbar-ip-text");
      var ipv4 = h.public_ipv4 || "";
      if (ipPill) {
        ipPill.setAttribute("data-ip", ipv4);
        ipPill.setAttribute("title", ipv4 ? ("点击复制公网 IPv4: " + ipv4) : "暂无公网 IPv4");
      }
      if (ipText) {
        ipText.textContent = ipv4 || "-";
      }

      // 向后兼容：若存在旧概览 DOM ID 则安全更新
      var ovHost = document.getElementById("ov-host");
      if (ovHost) {
        ovHost.textContent = (h.hostname || "vps") + " · " + (h.os || "");
      }
      var ovMem = document.getElementById("ov-mem");
      if (ovMem) {
        ovMem.textContent =
          "RAM " + (h.avail_ram_mb || 0) + "/" + (h.total_ram_mb || 0) + " MB · Swap " + (h.total_swap_mb || 0) + " MB";
      }
      var ovIp = document.getElementById("ov-ip");
      if (ovIp) {
        ovIp.textContent = (ipv4 || "-") + (h.public_ipv6 ? " / " + h.public_ipv6 : "");
      }
      var ovSvcs = document.getElementById("ov-services");
      if (ovSvcs) {
        ovSvcs.innerHTML = (ov.services || []).map(function (s) {
          var state = (s.active_state || "").toLowerCase();
          var sub = (s.sub_state || "").toLowerCase();
          var cls = "pill-gray";
          var label = "未安装";
          if (state === "active") {
            cls = "pill-green";
            label = "运行中";
          } else if (s.installed) {
            if (state === "failed" || sub === "failed") {
              cls = "pill-red";
              label = "启动失败";
            } else if (state === "inactive" || sub === "dead") {
              cls = "pill-blue";
              label = "已安装(未启动)";
            } else {
              cls = "pill-gray";
              label = s.active_state || "已安装";
            }
          }
          return '<span class="pill ' + cls + '">' + api.esc(s.name) + ': ' + api.esc(label) + '</span>';
        }).join("");
      }
    } catch (err) {
      api.toast("刷新主机概览失败: " + err.message, "error");
    }
  }

  function connectSSE() {
    if (eventSource) eventSource.close();
    try {
      eventSource = new EventSource(api.state.entryPrefix + "/api/events");
      eventSource.addEventListener("toast", function (ev) {
        try {
          var payload = JSON.parse(ev.data);
          api.toast(payload.message);
        } catch (_) {}
      });

      var streamSpecs = [
        { log: "appstore_log", done: "appstore_done", label: "软件商店", refreshOverviewOnDone: true },
        { log: "acme_log", done: "acme_done", label: "证书签发" },
        { log: "keepalive_log", done: "keepalive_done", label: "网站保活" },
        { log: "backup_log", done: "backup_done", label: "备份任务" }
      ];

      streamSpecs.forEach(function (spec) {
        eventSource.addEventListener(spec.log, function (ev) {
          try {
            var d = JSON.parse(ev.data);
            global.dispatchEvent(new CustomEvent("vpshub:" + spec.log, { detail: d }));
            logDrawer.setRunning(true, spec.label + "运行中");
            logDrawer.append(d.topic || spec.label, d.message || "");
          } catch (_) {}
        });

        eventSource.addEventListener(spec.done, function (ev) {
          if (spec.refreshOverviewOnDone) {
            loadOverview();
          }
          try {
            var d = JSON.parse(ev.data);
            global.dispatchEvent(new CustomEvent("vpshub:" + spec.done, { detail: d }));
            var parsed = {};
            try {
              parsed = JSON.parse(d.message || "{}");
            } catch (_) {}
            var ok = parsed.ok !== false;
            var summary = parsed.message || (ok ? "执行完成" : "执行失败");
            logDrawer.setRunning(false, ok ? "已完成" : "执行失败", ok ? "ok" : "error");
            logDrawer.append(parsed.slug || parsed.topic || d.topic || spec.label, summary, ok ? "info" : "error");
          } catch (_) {}
        });
      });
    } catch (_) {}
  }

  async function navigate(tab, subtab) {
    var targetTab = isValidTab(tab) ? tab : getDefaultTab();
    var targetSubtab = subtab || undefined;

    if (hasRenderedOnce && isDirty && targetTab !== activeTab) {
      var ok = await api.confirm(
        "未保存的更改",
        "当前页面有尚未保存的修改，切换页面将丢失这些更改，确定继续吗？",
        { okText: "放弃修改并离开", cancelText: "留在此页", variant: "danger" }
      );
      if (!ok) {
        syncHash(activeTab, activeSubtab);
        closeMobileSidebar();
        return false;
      }
      setDirty(false);
    }

    activeTab = targetTab;
    activeSubtab = targetSubtab;
    hasRenderedOnce = true;

    document.querySelectorAll("#main-nav .nav-item").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-tab") === targetTab);
    });

    var meta = MODULE_META[targetTab] || { navTitle: targetTab, title: targetTab, desc: "", phase: "" };
    var titleEl = document.getElementById("topbar-page-title");
    if (titleEl) {
      titleEl.textContent = meta.navTitle || meta.title || targetTab;
    }

    syncHash(targetTab, targetSubtab);
    closeMobileSidebar();

    var container = document.getElementById("module-container");
    if (!container) return true;

    if (global.VpsModules && typeof global.VpsModules[targetTab] === "function") {
      global.VpsModules[targetTab](container, { subtab: targetSubtab });
      return true;
    }

    container.innerHTML =
      '<div class="card">' +
      '  <div class="card-header">' +
      '    <div><h2 class="card-title">' + api.esc(meta.title) + '</h2><div class="card-sub">' + api.esc(meta.desc) + '</div></div>' +
      '    <span class="pill pill-blue">底座就绪</span>' +
      '  </div>' +
      '  <div class="card-body">' +
      '    <p style="margin:0 0 12px 0;color:var(--text-secondary);">' + api.esc(meta.phase) + '</p>' +
      '    <div class="btn-row">' +
      '      <button type="button" class="btn btn-primary btn-sm" id="btn-go-store">前往软件商店</button>' +
      '      <button type="button" class="btn btn-ghost btn-sm" id="btn-go-settings">前往「系统设置」配置 2FA 与 SMTP 邮件通知</button>' +
      '    </div>' +
      '  </div>' +
      '</div>';

    var goStoreBtn = document.getElementById("btn-go-store");
    if (goStoreBtn) {
      goStoreBtn.addEventListener("click", function () { navigate("store"); });
    }
    var goBtn = document.getElementById("btn-go-settings");
    if (goBtn) {
      goBtn.addEventListener("click", function () { navigate("settings"); });
    }
    return true;
  }

  async function bootstrap() {
    global.onUnauthorized = showAuthView;

    global.addEventListener("beforeunload", function (ev) {
      if (isDirty) {
        ev.preventDefault();
        ev.returnValue = "";
      }
    });

    global.addEventListener("hashchange", function () {
      if (suppressHashSync) return;
      var appView = document.getElementById("app-view");
      if (!appView || appView.classList.contains("hidden")) return;
      var next = parseHashLocation();
      if (next.tab !== activeTab || next.subtab !== activeSubtab) {
        navigate(next.tab, next.subtab);
      }
    });

    var themeBtn = document.getElementById("btn-theme-toggle");
    if (themeBtn) {
      themeBtn.addEventListener("click", function () {
        var cur = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
        applyTheme(cur === "dark" ? "light" : "dark", true);
      });
    }

    var mobileMenuBtn = document.getElementById("btn-mobile-menu");
    if (mobileMenuBtn) {
      mobileMenuBtn.addEventListener("click", function () {
        var sidebar = document.getElementById("app-sidebar");
        if (sidebar && sidebar.classList.contains("open")) {
          closeMobileSidebar();
        } else {
          openMobileSidebar();
        }
      });
    }

    var sidebarBackdrop = document.getElementById("sidebar-backdrop");
    if (sidebarBackdrop) {
      sidebarBackdrop.addEventListener("click", closeMobileSidebar);
    }

    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") {
        closeMobileSidebar();
      }
    });

    var ipPill = document.getElementById("topbar-ip-pill");
    if (ipPill) {
      ipPill.addEventListener("click", function () {
        var ip = ipPill.getAttribute("data-ip") || "";
        if (!ip) {
          api.toast("暂未获取到公网 IPv4 地址", "error");
          return;
        }
        api.copyText(ip, "已复制公网 IPv4: " + ip);
      });
    }

    var toggleLogsBtn = document.getElementById("btn-toggle-logs");
    if (toggleLogsBtn) {
      toggleLogsBtn.addEventListener("click", function () {
        logDrawer.toggle();
      });
    }

    var logClearBtn = document.getElementById("btn-log-clear");
    if (logClearBtn) {
      logClearBtn.addEventListener("click", function () {
        logDrawer.clear();
      });
    }

    var logCopyBtn = document.getElementById("btn-log-copy");
    if (logCopyBtn) {
      logCopyBtn.addEventListener("click", function () {
        api.copyText(logLines.join("\n"), "已复制任务日志");
      });
    }

    var logCloseBtn = document.getElementById("btn-log-close");
    if (logCloseBtn) {
      logCloseBtn.addEventListener("click", function () {
        logDrawer.close();
      });
    }

    document.getElementById("login-form").addEventListener("submit", async function (e) {
      e.preventDefault();
      document.getElementById("auth-alert").classList.add("hidden");
      var submitBtn = document.getElementById("login-submit");
      if (global.VpsUI && global.VpsUI.setButtonLoading) {
        global.VpsUI.setButtonLoading(submitBtn, true, "正在登录...");
      }
      try {
        var res = await api.post("/api/auth/login", {
          username: document.getElementById("login-username").value.trim(),
          password: document.getElementById("login-password").value
        });
        if (res.requires_2fa) {
          pendingPreAuthToken = res.pre_auth_token;
          document.getElementById("login-form").classList.add("hidden");
          document.getElementById("totp-form").classList.remove("hidden");
          document.getElementById("totp-code").focus();
          return;
        }
        api.state.csrfToken = res.csrf_token || "";
        api.state.username = res.username || "admin";
        api.state.totpEnabled = !!res.totp_enabled;
        document.getElementById("login-password").value = "";
        showAppView();
      } catch (err) {
        showAuthAlert(err.message);
      } finally {
        if (global.VpsUI && global.VpsUI.setButtonLoading) {
          global.VpsUI.setButtonLoading(submitBtn, false);
        }
      }
    });

    document.getElementById("totp-back").addEventListener("click", function () {
      pendingPreAuthToken = "";
      document.getElementById("totp-form").classList.add("hidden");
      document.getElementById("login-form").classList.remove("hidden");
      document.getElementById("auth-alert").classList.add("hidden");
    });

    document.getElementById("totp-form").addEventListener("submit", async function (e) {
      e.preventDefault();
      document.getElementById("auth-alert").classList.add("hidden");
      var totpSubmit = document.getElementById("totp-submit");
      if (global.VpsUI && global.VpsUI.setButtonLoading) {
        global.VpsUI.setButtonLoading(totpSubmit, true, "正在验证...");
      }
      try {
        var res = await api.post("/api/auth/login/2fa", {
          pre_auth_token: pendingPreAuthToken,
          code: document.getElementById("totp-code").value.trim()
        });
        pendingPreAuthToken = "";
        api.state.csrfToken = res.csrf_token || "";
        api.state.username = res.username || "admin";
        api.state.totpEnabled = !!res.totp_enabled;
        document.getElementById("totp-code").value = "";
        showAppView();
      } catch (err) {
        showAuthAlert(err.message);
      } finally {
        if (global.VpsUI && global.VpsUI.setButtonLoading) {
          global.VpsUI.setButtonLoading(totpSubmit, false);
        }
      }
    });

    document.querySelectorAll("#main-nav .nav-item").forEach(function (btn) {
      btn.addEventListener("click", function () {
        navigate(btn.getAttribute("data-tab"));
      });
    });

    document.getElementById("btn-logout").addEventListener("click", async function () {
      if (isDirty) {
        var ok = await api.confirm(
          "未保存的更改",
          "当前页面有尚未保存的修改，退出登录将丢失这些更改，确定继续退出吗？",
          { okText: "退出登录", cancelText: "取消", variant: "danger" }
        );
        if (!ok) return;
      }
      try {
        await api.post("/api/auth/logout", {});
      } catch (_) {}
      api.state.csrfToken = "";
      showAuthView();
      api.toast("已安全退出登录");
    });

    try {
      var me = await api.get("/api/auth/me");
      if (me && me.authenticated) {
        api.state.csrfToken = me.csrf_token || "";
        api.state.username = me.username || "admin";
        api.state.totpEnabled = !!me.totp_enabled;
        showAppView();
        return;
      }
    } catch (_) {}
    showAuthView();
  }

  global.VpsApp = {
    refreshOverview: loadOverview,
    navigate: navigate,
    setDirty: setDirty,
    logDrawer: logDrawer
  };

  document.addEventListener("DOMContentLoaded", bootstrap);
})(window);
