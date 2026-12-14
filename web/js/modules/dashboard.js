(function (global) {
  "use strict";

  var api = global.VpsApi;
  var ui = global.VpsUI;
  var WIZARD_STORAGE_KEY = "vpshub_wizard_collapsed";

  function settledValue(res) {
    return res && res.status === "fulfilled" ? res.value : null;
  }

  function clampPct(val) {
    var n = Number(val);
    if (!isFinite(n) || n < 0) return 0;
    if (n > 100) return 100;
    return Math.round(n * 10) / 10;
  }

  function progressToneClass(pct) {
    if (pct >= 90) return "is-danger";
    if (pct >= 75) return "is-warn";
    return "is-success";
  }

  function formatUptime(sec) {
    var s = Number(sec);
    if (!isFinite(s) || s < 0) return "--";
    var totalHours = Math.floor(s / 3600);
    var days = Math.floor(totalHours / 24);
    var hours = totalHours % 24;
    if (days > 0) {
      return days + "天 " + hours + "小时";
    }
    var mins = Math.floor((s % 3600) / 60);
    return hours > 0 ? (hours + "小时 " + mins + "分钟") : (mins + "分钟");
  }

  function formatMbToGb(mb) {
    var n = Number(mb);
    if (!isFinite(n) || n < 0) return "--";
    return (n / 1024).toFixed(1);
  }

  function serviceTargetTab(name) {
    var key = String(name || "").toLowerCase();
    if (key.indexOf("xray") !== -1 || key.indexOf("hysteria") !== -1 || key.indexOf("hy2") !== -1 || key.indexOf("dae") !== -1) {
      return "nodes";
    }
    if (key.indexOf("caddy") !== -1 || key.indexOf("php") !== -1) {
      return "sites";
    }
    return "store";
  }

  function serviceStatusMeta(svc) {
    var state = String((svc && svc.active_state) || "").toLowerCase();
    var sub = String((svc && svc.sub_state) || "").toLowerCase();
    if (state === "active") {
      return { text: "运行中", cls: "pill-green" };
    }
    if (!svc || !svc.installed) {
      return { text: "未安装", cls: "pill-gray" };
    }
    if (state === "failed" || sub === "failed") {
      return { text: "启动失败", cls: "pill-red" };
    }
    return { text: "已停止", cls: "pill-amber" };
  }

  function findServiceInstalled(services, keyword) {
    if (!Array.isArray(services)) return false;
    for (var i = 0; i < services.length; i++) {
      var s = services[i];
      var name = String((s && (s.slug || s.name)) || "").toLowerCase();
      if (name.indexOf(keyword) !== -1 && s.installed) {
        return true;
      }
    }
    return false;
  }

  function getWizardCollapsedPref() {
    try {
      var raw = global.localStorage ? global.localStorage.getItem(WIZARD_STORAGE_KEY) : null;
      if (raw === "1" || raw === "true") return true;
      if (raw === "0" || raw === "false") return false;
    } catch (_) {}
    return null;
  }

  function setWizardCollapsedPref(collapsed) {
    try {
      if (global.localStorage) {
        global.localStorage.setItem(WIZARD_STORAGE_KEY, collapsed ? "1" : "0");
      }
    } catch (_) {}
  }

  function buildWizardSteps(data) {
    var ov = data.overview;
    var svcs = (ov && Array.isArray(ov.services)) ? ov.services : [];
    var certs = (data.certs && Array.isArray(data.certs.certs)) ? data.certs.certs : [];
    var xrayCfg = (data.xray && data.xray.config) ? data.xray.config : {};
    var hyCfg = (data.hysteria && data.hysteria.config) ? data.hysteria.config : {};
    var panel = (data.sites && data.sites.panel) ? data.sites.panel : {};
    var bkCfg = (data.backup && data.backup.config) ? data.backup.config : {};
    var bkRecords = (data.backup && Array.isArray(data.backup.records)) ? data.backup.records : [];

    var coreInstalled = findServiceInstalled(svcs, "xray") && findServiceInstalled(svcs, "caddy");
    var hasValidCert = certs.some(function (c) { return !!(c && c.cert_exists); });
    var nodeEnabled = !!(xrayCfg.enabled || hyCfg.enabled);
    var panelMigrated = !!panel.migrated_443;
    var hasBackupSuccess = bkRecords.some(function (r) { return r && r.status === "success"; });
    var backupReady = !!(bkCfg.enabled && bkCfg.repo && bkCfg.has_pat && bkCfg.has_passphrase) || hasBackupSuccess;

    return [
      {
        id: "store",
        title: "安装核心软件",
        desc: "安装代理内核（Xray）与网页服务（Caddy），搭建基础运行环境。",
        done: coreInstalled,
        btnText: coreInstalled ? "查看软件商店" : "前往安装",
        tab: "store"
      },
      {
        id: "certs",
        title: "签发 HTTPS 域名证书",
        desc: "为您的域名申请免费自动续期安全证书，保障网站与节点加密通信。",
        done: hasValidCert,
        btnText: hasValidCert ? "管理证书" : "前往签发",
        tab: "sites",
        subtab: "certs"
      },
      {
        id: "nodes",
        title: "一键配置代理节点",
        desc: "启用 Xray 或 Hysteria 2 代理服务，生成手机/电脑客户端连接二维码。",
        done: nodeEnabled,
        btnText: nodeEnabled ? "管理节点" : "前往配置",
        tab: "nodes"
      },
      {
        id: "migrate",
        title: "面板隐身迁移至 443",
        desc: "将管理后台隐藏到您的 HTTPS 域名下，关闭临时端口提升隐蔽安全性。",
        done: panelMigrated,
        btnText: panelMigrated ? "查看状态" : "前往迁移",
        tab: "sites"
      },
      {
        id: "backup",
        title: "开启加密自动备份",
        desc: "配置私有 GitHub 仓库与加密口令，定期自动备份全站配置防丢失。",
        done: backupReady,
        btnText: backupReady ? "查看备份" : "前往开启",
        tab: "backup"
      }
    ];
  }

  function renderAlertsHTML(data) {
    var html = [];
    var tr = data.traffic;
    if (tr && tr.tripped_at) {
      html.push(
        '<div class="alert alert-danger dash-alert-row" role="alert">' +
        '  <div class="dash-alert-text">' +
        '    <strong>月流量保护已触发：</strong>本月出站流量已达上限，高流量服务已自动暂停（SSH 与管理面板仍可正常访问）。' +
        '  </div>' +
        '  <button type="button" class="btn btn-danger btn-sm" data-dash-nav="firewall">前往解除熔断</button>' +
        '</div>'
      );
    }

    var certs = (data.certs && Array.isArray(data.certs.certs)) ? data.certs.certs : [];
    var expiring = certs.filter(function (c) {
      return c && c.cert_exists && typeof c.days_remaining === "number" && c.days_remaining <= 14;
    });
    if (expiring.length > 0) {
      var minDays = expiring.reduce(function (m, c) {
        return c.days_remaining < m ? c.days_remaining : m;
      }, expiring[0].days_remaining);
      var domains = expiring.slice(0, 3).map(function (c) { return c.domain; }).join("、");
      if (expiring.length > 3) domains += " 等 " + expiring.length + " 个域名";
      html.push(
        '<div class="alert alert-warning dash-alert-row" role="status">' +
        '  <div class="dash-alert-text">' +
        '    <strong>证书即将到期提醒：</strong>' + api.esc(domains) + ' 剩余有效期仅 ' + api.esc(String(minDays)) + ' 天，请检查自动续期状态。' +
        '  </div>' +
        '  <button type="button" class="btn btn-ghost btn-sm" data-dash-nav="sites" data-dash-sub="certs">查看证书</button>' +
        '</div>'
      );
    }

    if (!html.length) return "";
    return '<div class="dash-alert-stack">' + html.join("") + '</div>';
  }

  function renderWizardHTML(data) {
    var steps = buildWizardSteps(data);
    var doneCount = steps.filter(function (s) { return s.done; }).length;
    var allDone = doneCount === steps.length;
    var pct = Math.round((doneCount / steps.length) * 100);

    var pref = getWizardCollapsedPref();
    var collapsed = pref !== null ? pref : allDone;

    var currentIdx = -1;
    for (var i = 0; i < steps.length; i++) {
      if (!steps[i].done) {
        currentIdx = i;
        break;
      }
    }

    if (collapsed) {
      if (allDone) {
        return (
          '<div class="preset-banner wizard-banner-collapsed">' +
          '  <div>' +
          '    <div class="preset-banner-title">新手向导已完成 (5 / 5 步) · 主机运行环境已就绪</div>' +
          '    <div class="preset-banner-desc">核心软件、HTTPS 证书、代理节点、443 隐身入口与加密自动备份均已配置完成。</div>' +
          '  </div>' +
          '  <button type="button" id="dash-wizard-toggle" class="btn btn-ghost btn-sm">展开向导</button>' +
          '</div>'
        );
      }
      var nextStep = currentIdx >= 0 ? steps[currentIdx] : steps[0];
      return (
        '<div class="preset-banner wizard-banner-collapsed">' +
        '  <div>' +
        '    <div class="preset-banner-title">新手上路向导 · 已完成 ' + doneCount + ' / ' + steps.length + ' 步</div>' +
        '    <div class="preset-banner-desc">推荐下一步：' + api.esc(nextStep.title) + ' — ' + api.esc(nextStep.desc) + '</div>' +
        '  </div>' +
        '  <div class="btn-row">' +
        '    <button type="button" class="btn btn-primary btn-sm" data-dash-nav="' + api.esc(nextStep.tab) + '"' + (nextStep.subtab ? ' data-dash-sub="' + api.esc(nextStep.subtab) + '"' : '') + '>' + api.esc(nextStep.btnText) + '</button>' +
        '    <button type="button" id="dash-wizard-toggle" class="btn btn-ghost btn-sm">展开向导</button>' +
        '  </div>' +
        '</div>'
      );
    }

    var stepsHTML = steps.map(function (st, idx) {
      var isCurrent = idx === currentIdx;
      var itemCls = "wizard-step" + (st.done ? " is-done" : (isCurrent ? " is-current" : ""));
      var badge = st.done ? "✓" : String(idx + 1);
      var tag = st.done
        ? '<span class="pill pill-green">已完成</span>'
        : (isCurrent ? '<span class="pill pill-blue">推荐下一步</span>' : '<span class="pill pill-gray">待完成</span>');
      var btnCls = isCurrent ? "btn btn-primary btn-xs" : "btn btn-ghost btn-xs";

      return (
        '<div class="' + itemCls + '">' +
        '  <div class="wizard-step-badge" aria-hidden="true">' + badge + '</div>' +
        '  <div class="wizard-step-body">' +
        '    <div class="wizard-step-head">' +
        '      <span class="wizard-step-title">' + api.esc(st.title) + '</span>' +
        tag +
        '    </div>' +
        '    <div class="wizard-step-desc">' + api.esc(st.desc) + '</div>' +
        '    <div class="wizard-step-action">' +
        '      <button type="button" class="' + btnCls + '" data-dash-nav="' + api.esc(st.tab) + '"' + (st.subtab ? ' data-dash-sub="' + api.esc(st.subtab) + '"' : '') + '>' + api.esc(st.btnText) + '</button>' +
        '    </div>' +
        '  </div>' +
        '</div>'
      );
    }).join("");

    return (
      '<div class="card wizard-card">' +
      '  <div class="card-header" style="flex-wrap:wrap;">' +
      '    <div>' +
      '      <h2 class="card-title">新手 5 步快速上手向导</h2>' +
      '      <div class="card-sub">' + (allDone ? '太棒了！全部 5 步配置已完成，您可以随时收起此向导。' : '按以下 5 个步骤顺序配置，零基础也能快速安全上线。') + '</div>' +
      '    </div>' +
      '    <div class="btn-row">' +
      '      <span class="pill ' + (allDone ? "pill-green" : "pill-blue") + '">已完成 ' + doneCount + ' / ' + steps.length + ' 步</span>' +
      '      <button type="button" id="dash-wizard-toggle" class="btn btn-ghost btn-sm">收起向导</button>' +
      '    </div>' +
      '  </div>' +
      '  <div class="card-body">' +
      '    <div class="progress-track" style="margin-bottom:14px;">' +
      '      <div class="progress-fill ' + (allDone ? "is-success" : "") + '" style="width:' + pct + '%;"></div>' +
      '    </div>' +
      '    <div class="wizard-steps">' + stepsHTML + '</div>' +
      '  </div>' +
      '</div>'
    );
  }

  function renderKpisHTML(data) {
    var h = (data.overview && data.overview.host) ? data.overview.host : null;
    var tr = data.traffic || null;

    // 1. CPU 与负载
    var cpuVal = "--";
    var cpuPct = 0;
    var cpuSub = "暂未获取到处理器状态";
    if (h && typeof h.cpu_usage_pct === "number") {
      cpuPct = clampPct(h.cpu_usage_pct);
      cpuVal = cpuPct.toFixed(1) + "%";
      var load1 = (typeof h.load_avg_1 === "number") ? h.load_avg_1.toFixed(2) : "--";
      cpuSub = (h.cpu_cores || "--") + " 核 · 1 分钟负载 " + load1 + " · 已运行 " + formatUptime(h.uptime_sec);
    }

    // 2. 内存与 Swap
    var memVal = "--";
    var memPct = 0;
    var memPill = "";
    var memSub = "暂未获取到内存状态";
    if (h && typeof h.total_ram_mb === "number" && h.total_ram_mb > 0) {
      var availMb = Number(h.avail_ram_mb || 0);
      var usedMb = Math.max(0, h.total_ram_mb - availMb);
      memPct = clampPct((usedMb / h.total_ram_mb) * 100);
      memVal = usedMb + " / " + h.total_ram_mb + " MB";
      memPill = '<span class="pill pill-gray mono">' + memPct.toFixed(0) + '%</span>';
      var swapMb = Number(h.total_swap_mb || 0);
      memSub = "已使用 " + memPct.toFixed(1) + "% · " + (swapMb > 0 ? ("Swap 虚拟内存 " + swapMb + " MB") : "未开启 Swap");
    }

    // 3. 系统磁盘
    var diskVal = "--";
    var diskPct = 0;
    var diskPill = "";
    var diskSub = "暂未获取到磁盘状态";
    if (h && typeof h.disk_total_mb === "number" && h.disk_total_mb > 0) {
      var usedDisk = Number(h.disk_used_mb || 0);
      diskPct = clampPct((usedDisk / h.disk_total_mb) * 100);
      diskVal = formatMbToGb(usedDisk) + " / " + formatMbToGb(h.disk_total_mb) + " GB";
      diskPill = '<span class="pill pill-gray mono">' + diskPct.toFixed(0) + '%</span>';
      diskSub = (h.hostname || "主机") + " · " + String(h.arch || "--").toUpperCase();
    }

    // 4. 本月出站流量
    var trVal = "--";
    var trPct = 0;
    var trBadge = '<span class="pill pill-gray">--</span>';
    var trSub = "暂未获取到流量数据";
    if (tr) {
      var trCfg = tr.config || {};
      var accGb = Number(tr.accumulated_gb || 0);
      var limGb = Number(trCfg.limit_gb || 180);
      trPct = clampPct(tr.percent || (limGb > 0 ? (accGb / limGb) * 100 : 0));
      trVal = accGb.toFixed(2) + " / " + limGb + " GB";

      if (tr.tripped_at) {
        trBadge = '<span class="pill pill-red">已熔断</span>';
      } else if (tr.override_active) {
        trBadge = '<span class="pill pill-amber">本月已手动放行</span>';
      } else if (trCfg.enabled) {
        trBadge = '<span class="pill pill-green">监听中</span>';
      } else {
        trBadge = '<span class="pill pill-gray">未启用</span>';
      }
      trSub = "账期 " + api.esc(tr.month_key || "--") + " · 已用 " + trPct.toFixed(1) + "%";
    }

    return (
      '<div class="kpi-grid">' +
      '  <div class="kpi-card">' +
      '    <div class="kpi-head"><span class="kpi-label">CPU 与负载</span><span class="pill pill-blue">处理器</span></div>' +
      '    <div class="kpi-value mono">' + api.esc(cpuVal) + '</div>' +
      '    <div class="progress-track"><div class="progress-fill ' + progressToneClass(cpuPct) + '" style="width:' + cpuPct + '%;"></div></div>' +
      '    <div class="kpi-sub">' + api.esc(cpuSub) + '</div>' +
      '  </div>' +
      '  <div class="kpi-card">' +
      '    <div class="kpi-head"><span class="kpi-label">内存与 Swap</span>' + memPill + '</div>' +
      '    <div class="kpi-value mono">' + api.esc(memVal) + '</div>' +
      '    <div class="progress-track"><div class="progress-fill ' + progressToneClass(memPct) + '" style="width:' + memPct + '%;"></div></div>' +
      '    <div class="kpi-sub">' + api.esc(memSub) + '</div>' +
      '  </div>' +
      '  <div class="kpi-card">' +
      '    <div class="kpi-head"><span class="kpi-label">系统磁盘</span>' + diskPill + '</div>' +
      '    <div class="kpi-value mono">' + api.esc(diskVal) + '</div>' +
      '    <div class="progress-track"><div class="progress-fill ' + progressToneClass(diskPct) + '" style="width:' + diskPct + '%;"></div></div>' +
      '    <div class="kpi-sub">' + api.esc(diskSub) + '</div>' +
      '  </div>' +
      '  <div class="kpi-card">' +
      '    <div class="kpi-head"><span class="kpi-label">本月出站流量</span>' + trBadge + '</div>' +
      '    <div class="kpi-value mono">' + api.esc(trVal) + '</div>' +
      '    <div class="progress-track"><div class="progress-fill ' + progressToneClass(trPct) + '" style="width:' + trPct + '%;"></div></div>' +
      '    <div class="kpi-sub dash-kpi-link-row">' +
      '      <span>' + trSub + '</span>' +
      '      <button type="button" class="dash-inline-link" data-dash-nav="firewall">管理流量 →</button>' +
      '    </div>' +
      '  </div>' +
      '</div>'
    );
  }

  function renderBottomColumnsHTML(data) {
    var h = (data.overview && data.overview.host) ? data.overview.host : null;
    var svcs = (data.overview && Array.isArray(data.overview.services)) ? data.overview.services : null;
    var panel = (data.sites && data.sites.panel) ? data.sites.panel : null;

    var ipv4 = h && h.public_ipv4 ? h.public_ipv4 : "";
    var ipv6 = h && h.public_ipv6 ? h.public_ipv6 : "";
    var iface = h && h.default_iface ? h.default_iface : "--";
    var sshPort = h && h.ssh_port ? String(h.ssh_port) : "--";

    var panelHTML = '<span class="pill pill-gray">--</span>';
    if (panel) {
      if (panel.migrated_443) {
        panelHTML = '<span class="pill pill-green">已隐藏至 :443 域名' + (panel.domain ? ' (' + api.esc(panel.domain) + ')' : '') + '</span>';
      } else {
        panelHTML = '<span class="pill pill-amber">临时端口 :' + api.esc(String(panel.port || "--")) + '（建议迁移至 443）</span>';
      }
    }

    var netCard =
      '<div class="card">' +
      '  <div class="card-header">' +
      '    <div><h3 class="card-title">主机网络与高频快捷入口</h3><div class="card-sub">公网连接信息与常用操作直达</div></div>' +
      '  </div>' +
      '  <div class="card-body">' +
      '    <div class="dash-net-list">' +
      '      <div class="dash-net-row">' +
      '        <span class="dash-net-label">公网 IPv4</span>' +
      '        <div class="dash-net-val">' +
      '          <span class="mono">' + api.esc(ipv4 || "--") + '</span>' +
      (ipv4 ? ' <button type="button" class="btn btn-ghost btn-xs" data-dash-copy="' + api.esc(ipv4) + '" data-dash-copy-msg="已复制公网 IPv4">复制</button>' : '') +
      '        </div>' +
      '      </div>' +
      '      <div class="dash-net-row">' +
      '        <span class="dash-net-label">公网 IPv6</span>' +
      '        <div class="dash-net-val">' +
      '          <span class="mono dash-ip-break">' + api.esc(ipv6 || (h ? "未分配" : "--")) + '</span>' +
      (ipv6 ? ' <button type="button" class="btn btn-ghost btn-xs" data-dash-copy="' + api.esc(ipv6) + '" data-dash-copy-msg="已复制公网 IPv6">复制</button>' : '') +
      '        </div>' +
      '      </div>' +
      '      <div class="dash-net-row">' +
      '        <span class="dash-net-label">默认出口网卡</span>' +
      '        <div class="dash-net-val mono">' + api.esc(iface) + '</div>' +
      '      </div>' +
      '      <div class="dash-net-row">' +
      '        <span class="dash-net-label">SSH 登录端口</span>' +
      '        <div class="dash-net-val mono">' + api.esc(sshPort) + '</div>' +
      '      </div>' +
      '      <div class="dash-net-row">' +
      '        <span class="dash-net-label">面板入口状态</span>' +
      '        <div class="dash-net-val">' + panelHTML + '</div>' +
      '      </div>' +
      '    </div>' +
      '    <div class="dash-quick-grid">' +
      '      <button type="button" class="btn btn-ghost btn-sm" data-dash-nav="nodes">一键配置节点</button>' +
      '      <button type="button" class="btn btn-ghost btn-sm" data-dash-nav="sites" data-dash-sub="certs">签发域名证书</button>' +
      '      <button type="button" class="btn btn-ghost btn-sm" data-dash-nav="firewall">防火墙与流量</button>' +
      '      <button type="button" class="btn btn-ghost btn-sm" data-dash-nav="backup">备份与还原</button>' +
      '    </div>' +
      '  </div>' +
      '</div>';

    var svcBody = '<div class="dash-empty">暂未获取到服务运行状态，请点击右上角「刷新」重试。</div>';
    if (svcs && svcs.length > 0) {
      svcBody = '<div class="svc-health-grid">' + svcs.map(function (s) {
        var st = serviceStatusMeta(s);
        var tab = serviceTargetTab(s.slug || s.name);
        var hintMap = { nodes: "点击进入节点管理", sites: "点击进入网站与证书", store: "点击进入软件商店" };
        return (
          '<button type="button" class="svc-health-item" data-dash-nav="' + api.esc(tab) + '" title="' + api.esc(hintMap[tab] || "") + '">' +
          '  <div class="svc-health-meta">' +
          '    <span class="svc-health-name">' + api.esc(s.name || s.slug || "未知服务") + '</span>' +
          '    <span class="svc-health-hint">' + api.esc(hintMap[tab] || "") + '</span>' +
          '  </div>' +
          '  <span class="pill ' + st.cls + '">' + api.esc(st.text) + '</span>' +
          '</button>'
        );
      }).join("") + '</div>';
    } else if (svcs && svcs.length === 0) {
      svcBody = '<div class="dash-empty">暂无纳管的核心服务，请前往软件商店安装。</div>';
    }

    var svcCard =
      '<div class="card">' +
      '  <div class="card-header">' +
      '    <div><h3 class="card-title">核心服务健康看板</h3><div class="card-sub">点击任意服务卡片可快速跳转管理页面</div></div>' +
      '    <button type="button" id="dash-refresh-services" class="btn btn-ghost btn-sm">刷新</button>' +
      '  </div>' +
      '  <div class="card-body">' + svcBody + '</div>' +
      '</div>';

    return '<div class="grid-2">' + netCard + svcCard + '</div>';
  }

  async function fetchDashboardData() {
    var results = await Promise.allSettled([
      api.get("/api/system/overview"),
      api.get("/api/firewall/traffic"),
      api.get("/api/sites"),
      api.get("/api/certs"),
      api.get("/api/nodes/xray"),
      api.get("/api/nodes/hysteria"),
      api.get("/api/backup/status")
    ]);
    return {
      overview: settledValue(results[0]),
      traffic: settledValue(results[1]),
      sites: settledValue(results[2]),
      certs: settledValue(results[3]),
      xray: settledValue(results[4]),
      hysteria: settledValue(results[5]),
      backup: settledValue(results[6])
    };
  }

  function renderSnapshot(container, data) {
    container.innerHTML =
      renderAlertsHTML(data) +
      renderWizardHTML(data) +
      renderKpisHTML(data) +
      renderBottomColumnsHTML(data);

    container.querySelectorAll("[data-dash-nav]").forEach(function (el) {
      el.addEventListener("click", function () {
        var tab = el.getAttribute("data-dash-nav");
        var sub = el.getAttribute("data-dash-sub") || undefined;
        if (global.VpsApp && typeof global.VpsApp.navigate === "function") {
          global.VpsApp.navigate(tab, sub);
        }
      });
    });

    container.querySelectorAll("[data-dash-copy]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var val = btn.getAttribute("data-dash-copy") || "";
        var msg = btn.getAttribute("data-dash-copy-msg") || "已复制到剪贴板";
        api.copyText(val, msg);
      });
    });

    var wizardToggle = document.getElementById("dash-wizard-toggle");
    if (wizardToggle) {
      wizardToggle.addEventListener("click", function () {
        var steps = buildWizardSteps(data);
        var allDone = steps.every(function (s) { return s.done; });
        var pref = getWizardCollapsedPref();
        var cur = pref !== null ? pref : allDone;
        setWizardCollapsedPref(!cur);
        renderSnapshot(container, data);
      });
    }

    var refreshBtn = document.getElementById("dash-refresh-services");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", async function () {
        ui.setButtonLoading(refreshBtn, true, "刷新中...");
        try {
          var tasks = [fetchDashboardData()];
          if (global.VpsApp && typeof global.VpsApp.refreshOverview === "function") {
            tasks.push(global.VpsApp.refreshOverview());
          }
          var settled = await Promise.allSettled(tasks);
          var freshData = settled[0].status === "fulfilled" ? settled[0].value : data;
          renderSnapshot(container, freshData);
          api.toast("服务状态已刷新", "success");
        } finally {
          var liveBtn = document.getElementById("dash-refresh-services");
          if (liveBtn) ui.setButtonLoading(liveBtn, false);
        }
      });
    }
  }

  async function renderDashboardModule(container) {
    container.innerHTML =
      '<div class="kpi-grid">' +
      '  <div class="kpi-card"><div class="kpi-label">CPU 与负载</div><div class="kpi-value">--</div><div class="kpi-sub">加载中...</div></div>' +
      '  <div class="kpi-card"><div class="kpi-label">内存与 Swap</div><div class="kpi-value">--</div><div class="kpi-sub">加载中...</div></div>' +
      '  <div class="kpi-card"><div class="kpi-label">系统磁盘</div><div class="kpi-value">--</div><div class="kpi-sub">加载中...</div></div>' +
      '  <div class="kpi-card"><div class="kpi-label">本月出站流量</div><div class="kpi-value">--</div><div class="kpi-sub">加载中...</div></div>' +
      '</div>' +
      '<div class="card"><div class="card-body" style="color:var(--muted);">正在并发汇总主机、网络与服务状态...</div></div>';

    var data = await fetchDashboardData();
    if (!document.body.contains(container)) return;
    renderSnapshot(container, data);
  }

  global.VpsModules = global.VpsModules || {};
  global.VpsModules.dashboard = renderDashboardModule;
})(window);
