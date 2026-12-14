(function (global) {
  "use strict";

  var api = global.VpsApi;
  var ui = global.VpsUI;
  var activeProto = "tcp";
  var fwTimer = null;

  async function renderFirewallModule(container) {
    if (fwTimer) {
      clearInterval(fwTimer);
      fwTimer = null;
    }

    container.innerHTML =
      '<div id="fw-deadman-banner" class="hidden"></div>' +
      '<div class="card" style="margin-bottom:16px;">' +
      '  <div class="card-header" style="flex-wrap:wrap;">' +
      '    <div>' +
      '      <h2 class="card-title">防火墙管理 (IPv4 / IPv6 · VPSHUB_IN 置顶链)</h2>' +
      '      <div class="card-sub" id="fw-guard-info">优先于云厂商默认 REJECT · 每次变更启用 30 秒死手自动回滚保护</div>' +
      '    </div>' +
      '    <div class="btn-row">' +
      '      <button id="fw-btn-add" class="btn btn-primary btn-sm" type="button">添加防火墙规则</button>' +
      '    </div>' +
      '  </div>' +
      '  <div class="card-body">' +
      '    <div class="subtabs">' +
      '      <button class="subtab-btn ' + (activeProto === "tcp" ? "active" : "") + '" data-proto="tcp">TCP 规则</button>' +
      '      <button class="subtab-btn ' + (activeProto === "udp" ? "active" : "") + '" data-proto="udp">UDP 规则 (含 Hy2 跳跃)</button>' +
      '    </div>' +
      '    <div class="table-wrap">' +
      '      <table>' +
      '        <thead><tr><th>协议</th><th>端口 / 区间</th><th>来源 CIDR</th><th>IP 栈</th><th>动作</th><th>备注</th><th>状态</th><th>操作</th></tr></thead>' +
      '        <tbody id="fw-rules-tbody"><tr><td colspan="8">加载中...</td></tr></tbody>' +
      '      </table>' +
      '    </div>' +
      '  </div>' +
      '</div>' +
      '<div id="fw-traffic-card" class="card"></div>' +
      '<div id="fw-modal-host"></div>';

    container.querySelectorAll("[data-proto]").forEach(function (b) {
      b.addEventListener("click", function () {
        activeProto = b.getAttribute("data-proto");
        container.querySelectorAll("[data-proto]").forEach(function (x) {
          x.classList.toggle("active", x === b);
        });
        loadRules();
      });
    });

    document.getElementById("fw-btn-add").addEventListener("click", openAddRuleModal);
    await Promise.all([loadRules(), loadTraffic()]);
  }

  async function loadRules() {
    try {
      var res = await api.get("/api/firewall/rules");
      var infoEl = document.getElementById("fw-guard-info");
      if (infoEl) {
        infoEl.textContent = "受保护端口：SSH(" + res.ssh_port + ") · 面板(" + (res.panel_port || "-") + ") · 每次变更启用 30 秒死手自动回滚";
      }
      renderDeadManBanner(res.pending_snapshot);

      var rules = (res.rules || []).filter(function (r) {
        return r.protocol === activeProto || r.protocol === "both";
      });
      var tb = document.getElementById("fw-rules-tbody");
      if (!tb) return;
      if (!rules.length) {
        tb.innerHTML = '<tr><td colspan="8" style="color:#64748B;">暂无 ' + activeProto.toUpperCase() + ' 规则</td></tr>';
        return;
      }
      tb.innerHTML = rules.map(function (r) {
        var actBadge = r.action === "ACCEPT" ? "pill-green" : "pill-red";
        var sysTag = r.is_system ? ' <span class="pill pill-blue">系统保护</span>' : '';
        var ops = r.is_system
          ? '<span style="color:#94A3B8;font-size:12px;">防失联锁定</span>'
          : '<button class="btn btn-ghost btn-sm fw-tog" data-id="' + r.id + '" data-en="' + (!r.enabled) + '">' + (r.enabled ? "停用" : "启用") + '</button> ' +
            '<button class="btn btn-danger-outline btn-sm fw-del" data-id="' + r.id + '" data-port="' + api.esc(r.port_spec) + '">删除</button>';
        return '<tr>' +
          '<td class="mono">' + api.esc(r.protocol.toUpperCase()) + '</td>' +
          '<td class="mono"><strong>' + api.esc(r.port_spec) + '</strong></td>' +
          '<td class="mono">' + api.esc(r.source_cidr) + '</td>' +
          '<td>' + api.esc(r.ip_version) + '</td>' +
          '<td><span class="pill ' + actBadge + '">' + api.esc(r.action) + '</span></td>' +
          '<td>' + api.esc(r.comment || "-") + sysTag + '</td>' +
          '<td><span class="pill ' + (r.enabled ? "pill-green" : "pill-gray") + '">' + (r.enabled ? "生效中" : "已停用") + '</span></td>' +
          '<td>' + ops + '</td>' +
          '</tr>';
      }).join("");

      tb.querySelectorAll(".fw-tog").forEach(function (b) {
        b.addEventListener("click", async function () {
          try {
            var r = await api.post("/api/firewall/rules/" + b.getAttribute("data-id") + "/toggle", {
              enabled: b.getAttribute("data-en") === "true"
            });
            api.toast("规则已应用，请在 30 秒内确认保留");
            renderDeadManBanner(r.snapshot);
            loadRules();
          } catch (err) { api.toast(err.message, "error"); }
        });
      });
      tb.querySelectorAll(".fw-del").forEach(function (b) {
        b.addEventListener("click", async function () {
          var ok = await api.confirm("删除防火墙规则", "确定删除端口 " + b.getAttribute("data-port") + " 的规则吗？");
          if (!ok) return;
          try {
            var r = await api.del("/api/firewall/rules/" + b.getAttribute("data-id"));
            api.toast("规则已移除，请在 30 秒内确认保留");
            renderDeadManBanner(r.snapshot);
            loadRules();
          } catch (err) { api.toast(err.message, "error"); }
        });
      });
    } catch (err) {
      api.toast("加载防火墙规则失败: " + err.message, "error");
    }
  }

  function renderDeadManBanner(snap) {
    if (fwTimer) {
      clearInterval(fwTimer);
      fwTimer = null;
    }
    var banner = document.getElementById("fw-deadman-banner");
    if (!banner) return;
    if (!snap || snap.status !== "pending") {
      banner.classList.add("hidden");
      banner.innerHTML = "";
      return;
    }

    var rem = snap.remaining_sec || 30;
    banner.classList.remove("hidden");
    function draw() {
      banner.innerHTML =
        '<div class="card" style="margin-bottom:16px;border-color:#F59E0B;background:#FFFBEB;">' +
        '  <div class="card-body" style="display:flex;justify-content:space-between;align-items:center;gap:12px;padding:14px 20px;">' +
        '    <div style="color:#92400E;"><strong>防失联死手开关已激活：</strong>请在 <strong id="fw-dm-sec">' + rem + '</strong> 秒内确认当前连接正常，超时将自动回滚旧 iptables 规则！</div>' +
        '    <button id="fw-dm-confirm" class="btn btn-primary btn-sm" type="button">立即确认生效</button>' +
        '  </div>' +
        '</div>';
      document.getElementById("fw-dm-confirm").addEventListener("click", async function () {
        try {
          await api.post("/api/firewall/confirm", { token: snap.token });
          api.toast("防火墙变更已确认生效", "success");
          renderDeadManBanner(null);
        } catch (err) { api.toast(err.message, "error"); }
      });
    }
    draw();
    fwTimer = setInterval(function () {
      rem--;
      var secEl = document.getElementById("fw-dm-sec");
      if (secEl) secEl.textContent = String(Math.max(0, rem));
      if (rem <= 0) {
        clearInterval(fwTimer);
        fwTimer = null;
        api.toast("30 秒未确认，防火墙已触发自动回滚", "error");
        loadRules();
      }
    }, 1000);
  }

  function openAddRuleModal() {
    var body =
      '<div class="form-grid">' +
      '  <div class="form-group"><label>协议</label><select id="fw-n-proto"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="both">TCP + UDP</option></select></div>' +
      '  <div class="form-group"><label>端口 / 范围</label><input id="fw-n-port" type="text" placeholder="8080 或 20000:30000"></div>' +
      '  <div class="form-group"><label>来源 IP / CIDR</label><input id="fw-n-cidr" type="text" value="0.0.0.0/0"></div>' +
      '  <div class="form-group"><label>IP 协议栈</label><select id="fw-n-ipver"><option value="both">IPv4 + IPv6</option><option value="v4">仅 IPv4</option><option value="v6">仅 IPv6</option></select></div>' +
      '  <div class="form-group"><label>动作</label><select id="fw-n-act"><option value="ACCEPT">ACCEPT (放行)</option><option value="DROP">DROP (丢弃)</option></select></div>' +
      '  <div class="form-group"><label>备注</label><input id="fw-n-cmt" type="text" placeholder="用途说明"></div>' +
      '</div>' +
      '<button id="fw-n-save" class="btn btn-primary" type="button">应用规则并启动 30s 倒计时</button>';
    ui.openModal("fw-modal-host", "添加防火墙规则", body, "", 540);

    document.getElementById("fw-n-proto").value = activeProto;
    document.getElementById("fw-n-save").addEventListener("click", async function () {
      try {
        var r = await api.post("/api/firewall/rules", {
          protocol: document.getElementById("fw-n-proto").value,
          port_spec: document.getElementById("fw-n-port").value.trim(),
          source_cidr: document.getElementById("fw-n-cidr").value.trim(),
          ip_version: document.getElementById("fw-n-ipver").value,
          action: document.getElementById("fw-n-act").value,
          comment: document.getElementById("fw-n-cmt").value.trim(),
          enabled: true
        });
        ui.closeModal("fw-modal-host");
        renderDeadManBanner(r.snapshot);
        loadRules();
      } catch (err) { api.toast(err.message, "error"); }
    });
  }

  async function loadTraffic() {
    var card = document.getElementById("fw-traffic-card");
    if (!card) return;
    try {
      var st = await api.get("/api/firewall/traffic");
      var cfg = st.config || {};
      var ifaces = st.interfaces || [];
      var pct = Math.min(100, Math.round((st.percent || 0) * 10) / 10);
      var barColor = pct >= 90 ? "#cf222e" : (pct >= 80 ? "#9a6700" : "#1a7f37");
      var tripped = !!st.tripped_at;

      var curIface = cfg.iface || "";
      var matchedIface = false;
      var ifaceOpts = ifaces.map(function (ifi) {
        if (ifi.name === curIface) matchedIface = true;
        var extra = [ifi.ipv4 || "", ifi.is_default ? "默认出口" : ""].filter(Boolean).join(" · ");
        return '<option value="' + api.esc(ifi.name) + '">' + api.esc(ifi.name + (extra ? " (" + extra + ")" : "")) + '</option>';
      }).join("");
      ifaceOpts += '<option value="__custom__">手动输入自定义网卡...</option>';

      card.innerHTML =
        '<div class="card-header" style="flex-wrap:wrap;">' +
        '  <div><h3 class="card-title">月出站流量熔断护盾 (/sys/class/net · 防重启归零)</h3><div class="card-sub">账期 ' + api.esc(st.month_key) + ' · 达到 80%/90% 邮件预警，100% 非破坏性暂停耗流服务（保留 SSH 与面板）</div></div>' +
        (tripped
          ? '<button id="tr-recover" class="btn btn-danger btn-sm" type="button">手动解除熔断并恢复服务</button>'
          : '<span class="pill ' + (cfg.enabled ? "pill-green" : "pill-gray") + '">' + (cfg.enabled ? "护盾监听中" : "未启用") + '</span>') +
        '</div>' +
        '<div class="card-body">' +
        '  <div style="display:flex;justify-content:space-between;font-size:13px;font-weight:600;margin-bottom:6px;">' +
        '    <span>本月累计出站：<strong class="mono">' + (st.accumulated_gb || 0).toFixed(2) + ' GB</strong> / ' + (cfg.limit_gb || 180) + ' GB</span>' +
        '    <span class="mono">' + pct + '%</span>' +
        '  </div>' +
        '  <div style="height:8px;background:#eaeef2;border-radius:999px;overflow:hidden;margin-bottom:16px;"><div style="width:' + pct + '%;height:100%;background:' + barColor + ';"></div></div>' +
        (tripped ? '<div class="alert alert-danger">已于 ' + api.esc(new Date(st.tripped_at).toLocaleString()) + ' 触发熔断，暂停服务：' + api.esc((st.tripped_services || []).join(", ")) + '</div>' : '') +
        '  <div class="form-grid">' +
        '    <div class="form-group">' +
        '      <label>监控网卡接口 ' + ui.tip("宿主机监控网卡", "作用：读取该网卡 /sys/class/net/<iface>/statistics/tx_bytes 统计月出站流量。默认自动识别公网出口网卡。") + '</label>' +
        '      <select id="tr-iface-sel">' + ifaceOpts + '</select>' +
        '      <input id="tr-iface-custom" type="text" class="' + (matchedIface || !curIface ? "hidden" : "") + '" style="margin-top:6px;" placeholder="输入自定义网卡名，如 eth0" value="' + api.esc(curIface) + '">' +
        '    </div>' +
        '    <div class="form-group"><label>月出站熔断阈值 (GB)</label><input id="tr-limit" type="number" value="' + (cfg.limit_gb || 180) + '"></div>' +
        '    <div class="form-group"><label>每月重置日 (1-28)</label><input id="tr-reset" type="number" min="1" max="28" value="' + (cfg.reset_day || 1) + '"></div>' +
        '    <div class="form-group" style="justify-content:flex-end;">' +
        '      <label class="checkbox-row"><input id="tr-en" type="checkbox" ' + (cfg.enabled ? "checked" : "") + '> 启用流量熔断护盾</label>' +
        '      <label class="checkbox-row" style="margin-top:6px;color:var(--danger);"><input id="tr-shut" type="checkbox" ' + (cfg.auto_shutdown ? "checked" : "") + '> 超限安全关机（高危，需谨慎开启）</label>' +
        '    </div>' +
        '  </div>' +
        '  <button id="tr-save" class="btn btn-primary btn-sm" type="button">保存流量熔断策略</button>' +
        '</div>';

      var selEl = document.getElementById("tr-iface-sel");
      var customEl = document.getElementById("tr-iface-custom");
      if (matchedIface) {
        selEl.value = curIface;
      } else if (curIface) {
        selEl.value = "__custom__";
        customEl.classList.remove("hidden");
      } else if (ifaces.length > 0) {
        selEl.value = ifaces[0].name;
      } else {
        selEl.value = "__custom__";
        customEl.classList.remove("hidden");
      }
      selEl.addEventListener("change", function () {
        customEl.classList.toggle("hidden", selEl.value !== "__custom__");
      });

      document.getElementById("tr-save").addEventListener("click", async function () {
        var ifaceVal = selEl.value === "__custom__" ? customEl.value.trim() : selEl.value;
        var shut = document.getElementById("tr-shut").checked;
        if (shut) {
          var ok = await api.confirm("开启超限安全关机", "达到 100% 阈值时系统将执行关机，必须到云控制台重启。确定启用吗？");
          if (!ok) return;
        }
        try {
          await api.put("/api/firewall/traffic", {
            enabled: document.getElementById("tr-en").checked,
            iface: ifaceVal,
            limit_gb: parseInt(document.getElementById("tr-limit").value, 10) || 180,
            reset_day: parseInt(document.getElementById("tr-reset").value, 10) || 1,
            auto_shutdown: shut
          });
          api.toast("流量熔断策略已保存", "success");
          loadTraffic();
        } catch (err) { api.toast(err.message, "error"); }
      });

      var recBtn = document.getElementById("tr-recover");
      if (recBtn) {
        recBtn.addEventListener("click", async function () {
          var ok = await api.confirm("解除流量熔断", "确定清除熔断状态并重启被暂停的服务吗？");
          if (!ok) return;
          try {
            await api.post("/api/firewall/traffic/recover", {});
            api.toast("熔断已解除，服务已恢复", "success");
            loadTraffic();
          } catch (err) { api.toast(err.message, "error"); }
        });
      }
    } catch (err) {
      card.innerHTML = '<div class="card-body" style="color:#DC2626;">加载流量统计失败: ' + api.esc(err.message) + '</div>';
    }
  }

  global.VpsModules = global.VpsModules || {};
  global.VpsModules.firewall = renderFirewallModule;
})(window);
