(function (global) {
  "use strict";

  var api = global.VpsApi;
  var activeTab = "store";
  var pendingPreAuthToken = "";
  var eventSource = null;

  var MODULE_META = {
    store: {
      title: "软件商店 (Release Registry)",
      desc: "统一管理 Xray-core、Caddy、PHP 8.3、acme.sh、Hysteria 2、dae、Teldrive 2.0 + Rclone、OpenList、Aria2 与网站保活引擎。",
      phase: "Phase 2 即将上线：支持 SHA-256 校验安装、SSE 实时日志、Teldrive 两阶段向导与卸载护栏。"
    },
    sites: {
      title: "网站管理 & 证书中心",
      desc: "管理静态 / PHP / 反向代理站点、.env/.git 危险路径屏蔽、acme.sh 多 CA 证书签发与 Caddy/Xray 状态机原子切换。",
      phase: "Phase 3 即将上线：支持 127.0.0.1:8443 proxy_protocol 原子联动与面板 :443 域名迁移。"
    },
    nodes: {
      title: "节点管理 (Xray · Hysteria 2 · dae)",
      desc: "对齐 2026 官方参数的 Xray Reality/XHTTP/gRPC、Hysteria 2 端口跳跃与纯 Go 原生 geoip.dat dae 透明分流。",
      phase: "Phase 4 即将上线：支持实时配置预览校验、分享链接二维码与探活邮件告警。"
    },
    firewall: {
      title: "防火墙管理 & 月流量熔断",
      desc: "IPv4/IPv6 VPSHUB_IN 置顶链控制、30 秒死手自动回滚开关与 /sys/class/net 月出站流量优雅熔断。",
      phase: "Phase 5 即将上线：支持规则提交 30s 确认倒计时与 80%/90% 商业风预警邮件。"
    },
    keepalive: {
      title: "网站保活引擎",
      desc: "内置 x10Hosting / Alwaysdata / 自定义模板，集成 Rod 原生 CDP、Turnstile/reCAPTCHA 求解与失败全页截图告警。",
      phase: "Phase 5 即将上线：未安装宿主机 Chromium 时将自动引导至软件商店检测 2GB 内存门禁并安装。"
    },
    backup: {
      title: "备份还原中心",
      desc: "Argon2id + AES-256-GCM 加密打包上传私有 GitHub Release，动态识别 Teldrive/PG 快照并自动更新脱敏 BACKUPS.md。",
      phase: "Phase 6 即将上线：支持 GitHub Release 在线还原、本地 .enc 上传及跨架构迁移提示。"
    }
  };

  function showAuthView() {
    document.getElementById("app-view").classList.add("hidden");
    document.getElementById("auth-view").classList.remove("hidden");
    document.getElementById("login-form").classList.remove("hidden");
    document.getElementById("totp-form").classList.add("hidden");
    document.getElementById("auth-alert").classList.add("hidden");
    if (eventSource) {
      eventSource.close();
      eventSource = null;
    }
  }

  function showAppView() {
    document.getElementById("auth-view").classList.add("hidden");
    document.getElementById("app-view").classList.remove("hidden");
    document.getElementById("current-user-pill").textContent = api.state.username || "admin";
    loadOverview();
    connectSSE();
    switchTab(activeTab);
  }

  function showAuthAlert(msg) {
    var el = document.getElementById("auth-alert");
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  async function loadOverview() {
    try {
      var ov = await api.get("/api/system/overview");
      api.state.overview = ov;
      var h = ov.host || {};
      document.getElementById("host-arch-badge").textContent = (h.arch || "linux").toUpperCase();
      document.getElementById("ov-host").textContent = (h.hostname || "vps") + " · " + (h.os || "");
      document.getElementById("ov-mem").textContent =
        "RAM " + (h.avail_ram_mb || 0) + "/" + (h.total_ram_mb || 0) + " MB · Swap " + (h.total_swap_mb || 0) + " MB";
      document.getElementById("ov-ip").textContent = (h.public_ipv4 || "-") + (h.public_ipv6 ? " / " + h.public_ipv6 : "");

      var svcs = (ov.services || []).map(function (s) {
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
      document.getElementById("ov-services").innerHTML = svcs;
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
      eventSource.addEventListener("appstore_log", function (ev) {
        try {
          window.dispatchEvent(new CustomEvent("vpshub:appstore_log", { detail: JSON.parse(ev.data) }));
        } catch (_) {}
      });
      eventSource.addEventListener("appstore_done", function (ev) {
        loadOverview();
        try {
          window.dispatchEvent(new CustomEvent("vpshub:appstore_done", { detail: JSON.parse(ev.data) }));
        } catch (_) {}
      });
      eventSource.addEventListener("acme_log", function (ev) {
        try {
          window.dispatchEvent(new CustomEvent("vpshub:acme_log", { detail: JSON.parse(ev.data) }));
        } catch (_) {}
      });
      eventSource.addEventListener("acme_done", function (ev) {
        try {
          window.dispatchEvent(new CustomEvent("vpshub:acme_done", { detail: JSON.parse(ev.data) }));
        } catch (_) {}
      });
      eventSource.addEventListener("keepalive_log", function (ev) {
        try {
          window.dispatchEvent(new CustomEvent("vpshub:keepalive_log", { detail: JSON.parse(ev.data) }));
        } catch (_) {}
      });
      eventSource.addEventListener("keepalive_done", function (ev) {
        try {
          window.dispatchEvent(new CustomEvent("vpshub:keepalive_done", { detail: JSON.parse(ev.data) }));
        } catch (_) {}
      });
      eventSource.addEventListener("backup_log", function (ev) {
        try {
          window.dispatchEvent(new CustomEvent("vpshub:backup_log", { detail: JSON.parse(ev.data) }));
        } catch (_) {}
      });
      eventSource.addEventListener("backup_done", function (ev) {
        try {
          window.dispatchEvent(new CustomEvent("vpshub:backup_done", { detail: JSON.parse(ev.data) }));
        } catch (_) {}
      });
    } catch (_) {}
  }

  function switchTab(tab) {
    activeTab = tab;
    document.querySelectorAll("#main-nav .nav-item").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-tab") === tab);
    });
    var container = document.getElementById("module-container");
    if (global.VpsModules && global.VpsModules[tab]) {
      global.VpsModules[tab](container);
      return;
    }
    var meta = MODULE_META[tab] || MODULE_META.store;
    container.innerHTML =
      '<div class="card">' +
      '  <div class="card-header">' +
      '    <div><h2 class="card-title">' + api.esc(meta.title) + '</h2><div class="card-sub">' + api.esc(meta.desc) + '</div></div>' +
      '    <span class="pill pill-blue">底座就绪</span>' +
      '  </div>' +
      '  <div class="card-body">' +
      '    <p style="margin:0 0 12px 0;color:#334155;">' + api.esc(meta.phase) + '</p>' +
      '    <button class="btn btn-ghost btn-sm" id="btn-go-settings">前往「系统设置」配置 2FA 与 SMTP 邮件通知</button>' +
      '  </div>' +
      '</div>';
    var goBtn = document.getElementById("btn-go-settings");
    if (goBtn) {
      goBtn.addEventListener("click", function () { switchTab("settings"); });
    }
  }

  async function bootstrap() {
    global.onUnauthorized = showAuthView;

    document.getElementById("login-form").addEventListener("submit", async function (e) {
      e.preventDefault();
      document.getElementById("auth-alert").classList.add("hidden");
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
      }
    });

    document.querySelectorAll("#main-nav .nav-item").forEach(function (btn) {
      btn.addEventListener("click", function () {
        switchTab(btn.getAttribute("data-tab"));
      });
    });

    document.getElementById("btn-open-settings").addEventListener("click", function () {
      switchTab("settings");
    });

    document.getElementById("btn-logout").addEventListener("click", async function () {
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

  global.VpsApp = { refreshOverview: loadOverview };
  document.addEventListener("DOMContentLoaded", bootstrap);
})(window);
