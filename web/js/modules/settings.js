(function (global) {
  "use strict";

  var api = global.VpsApi;
  var ui = global.VpsUI;

  async function renderSettings(container) {
    container.innerHTML =
      '<div class="subtabs">' +
      '  <button class="subtab-btn active" data-sub="security">安全与 2FA / 会话</button>' +
      '  <button class="subtab-btn" data-sub="notify">SMTP 邮件与软件源</button>' +
      '  <button class="subtab-btn" data-sub="audit">安全审计日志</button>' +
      '</div>' +
      '<div id="settings-body"></div>';

    var buttons = container.querySelectorAll(".subtab-btn");
    var body = document.getElementById("settings-body");

    function activate(sub) {
      buttons.forEach(function (b) {
        b.classList.toggle("active", b.getAttribute("data-sub") === sub);
      });
      if (sub === "security") renderSecurityTab(body);
      if (sub === "notify") renderNotifyTab(body);
      if (sub === "audit") renderAuditTab(body);
    }

    buttons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        activate(btn.getAttribute("data-sub"));
      });
    });

    activate("security");
  }

  async function renderSecurityTab(container) {
    var totpEnabled = api.state.totpEnabled;
    container.innerHTML =
      '<div class="grid-2">' +
      '  <div class="card">' +
      '    <div class="card-header"><div><h3 class="card-title">修改管理员密码</h3><div class="card-sub">使用 Argon2id 哈希存储，修改后自动踢出其他会话</div></div></div>' +
      '    <div class="card-body">' +
      '      <form id="pwd-form">' +
      '        <div class="form-group"><label>当前密码</label>' + ui.secretField({ id: "pwd-current", copyable: false, placeholder: "输入当前管理员密码" }) + '</div>' +
      '        <div class="form-group"><label>新密码（至少 10 位）</label>' + ui.secretField({ id: "pwd-new", genProfile: "admin", genLabel: "生成强密码", copyable: true, placeholder: "至少 10 位安全密码", hint: "建议包含大小写字母、数字与符号；生成后请先点击「复制」保存到密码管理器。" }) + '</div>' +
      '        <button class="btn btn-primary" type="submit">更新密码</button>' +
      '      </form>' +
      '    </div>' +
      '  </div>' +
      '  <div class="card">' +
      '    <div class="card-header">' +
      '      <div><h3 class="card-title">TOTP 双因素认证 (2FA)</h3><div class="card-sub">支持 Google Authenticator / 1Password / Bitwarden</div></div>' +
      '      <span class="pill ' + (totpEnabled ? 'pill-green' : 'pill-gray') + '">' + (totpEnabled ? '已启用' : '未启用') + '</span>' +
      '    </div>' +
      '    <div class="card-body" id="tfa-box"></div>' +
      '  </div>' +
      '</div>' +
      '<div class="card" style="margin-top:18px;">' +
      '  <div class="card-header">' +
      '    <div><h3 class="card-title">活跃登录会话</h3><div class="card-sub">支持踢出除当前浏览器外的全部会话</div></div>' +
      '    <button id="btn-kick-others" class="btn btn-danger-outline btn-sm">踢出其他全部会话</button>' +
      '  </div>' +
      '  <div class="card-body table-wrap" id="sessions-table-wrap">加载中...</div>' +
      '</div>';

    document.getElementById("pwd-form").addEventListener("submit", async function (e) {
      e.preventDefault();
      var curPwd = document.getElementById("pwd-current").value;
      var newPwd = document.getElementById("pwd-new").value;
      if (!curPwd || newPwd.length < 10) {
        api.toast("请填写当前密码且新密码至少 10 位", "error");
        return;
      }
      try {
        await api.post("/api/auth/password", {
          current_password: curPwd,
          new_password: newPwd
        });
        api.toast("密码已更新，其他会话已注销", "success");
        document.getElementById("pwd-form").reset();
        loadSessions();
      } catch (err) {
        api.toast(err.message, "error");
      }
    });

    render2FABox(document.getElementById("tfa-box"), totpEnabled, function (nextState) {
      api.state.totpEnabled = nextState;
      renderSecurityTab(container);
    });

    document.getElementById("btn-kick-others").addEventListener("click", async function () {
      var ok = await api.confirm("踢出其他会话", "确定要立即销毁除当前浏览器以外的所有登录会话吗？");
      if (!ok) return;
      try {
        var res = await api.post("/api/auth/kick-others", {});
        api.toast("已踢出 " + (res.kicked || 0) + " 个其他会话", "success");
        loadSessions();
      } catch (err) {
        api.toast(err.message, "error");
      }
    });

    loadSessions();
  }

  function render2FABox(box, enabled, onChanged) {
    if (!enabled) {
      box.innerHTML =
        '<p style="margin-top:0;color:#475569;">开启后，每次登录除账号密码外还需提供 6 位动态验证码。</p>' +
        '<button id="btn-2fa-setup" class="btn btn-primary" type="button">生成 2FA 密钥</button>' +
        '<div id="tfa-setup-area" class="hidden"></div>';

      document.getElementById("btn-2fa-setup").addEventListener("click", async function () {
        try {
          var res = await api.post("/api/auth/2fa/setup", {});
          var area = document.getElementById("tfa-setup-area");
          area.classList.remove("hidden");
          area.innerHTML =
            '<div class="secret-box">' +
            '  <div><strong>Base32 密钥：</strong><span class="mono">' + api.esc(res.secret) + '</span></div>' +
            '  <div style="margin-top:6px;"><strong>OTPAuth URI：</strong><span class="mono">' + api.esc(res.otpauth_uri) + '</span></div>' +
            '</div>' +
            '<form id="tfa-enable-form" class="btn-row">' +
            '  <input id="tfa-enable-code" type="text" maxlength="6" placeholder="输入 6 位验证码确认绑定" style="flex:1;padding:8px 10px;border:1px solid #E2E8F0;border-radius:7px;" required>' +
            '  <button class="btn btn-primary" type="submit">激活 2FA</button>' +
            '</form>';

          document.getElementById("tfa-enable-form").addEventListener("submit", async function (e) {
            e.preventDefault();
            try {
              await api.post("/api/auth/2fa/enable", {
                code: document.getElementById("tfa-enable-code").value
              });
              api.toast("TOTP 2FA 已启用", "success");
              onChanged(true);
            } catch (err) {
              api.toast(err.message, "error");
            }
          });
        } catch (err) {
          api.toast(err.message, "error");
        }
      });
      return;
    }

    box.innerHTML =
      '<form id="tfa-disable-form">' +
      '  <div class="form-group"><label>当前登录密码</label><input id="tfa-dis-pwd" type="password" required></div>' +
      '  <div class="form-group"><label>当前 6 位动态验证码</label><input id="tfa-dis-code" type="text" maxlength="6" required></div>' +
      '  <button class="btn btn-danger-outline" type="submit">关闭 2FA</button>' +
      '</form>';

    document.getElementById("tfa-disable-form").addEventListener("submit", async function (e) {
      e.preventDefault();
      var ok = await api.confirm("关闭双因素认证", "关闭 2FA 会降低面板安全性，确定继续吗？");
      if (!ok) return;
      try {
        await api.post("/api/auth/2fa/disable", {
          password: document.getElementById("tfa-dis-pwd").value,
          code: document.getElementById("tfa-dis-code").value
        });
        api.toast("TOTP 2FA 已关闭", "success");
        onChanged(false);
      } catch (err) {
        api.toast(err.message, "error");
      }
    });
  }

  async function loadSessions() {
    var wrap = document.getElementById("sessions-table-wrap");
    if (!wrap) return;
    try {
      var res = await api.get("/api/sessions");
      var list = res.sessions || [];
      var cur = res.current_session_id;
      if (list.length === 0) {
        wrap.innerHTML = '<div style="color:#64748B;">暂无活跃会话</div>';
        return;
      }
      var rows = list.map(function (s) {
        var isCur = s.id === cur;
        return '<tr>' +
          '<td class="mono">' + api.esc(s.ip) + (isCur ? ' <span class="pill pill-blue">当前</span>' : '') + '</td>' +
          '<td>' + api.esc(s.user_agent || "-") + '</td>' +
          '<td>' + api.esc(new Date(s.created_at).toLocaleString()) + '</td>' +
          '<td>' + api.esc(new Date(s.last_seen_at).toLocaleString()) + '</td>' +
          '</tr>';
      }).join("");
      wrap.innerHTML = '<table><thead><tr><th>来源 IP</th><th>User-Agent</th><th>登录时间</th><th>最近活跃</th></tr></thead><tbody>' + rows + '</tbody></table>';
    } catch (err) {
      wrap.innerHTML = '<div style="color:#DC2626;">加载失败: ' + api.esc(err.message) + '</div>';
    }
  }

  async function renderNotifyTab(container) {
    container.innerHTML = '<div class="card"><div class="card-body">加载设置中...</div></div>';
    try {
      var cfg = await api.get("/api/settings");
      var smtp = cfg.smtp || {};
      container.innerHTML =
        '<form id="settings-form" class="card">' +
        '  <div class="card-header">' +
        '    <div><h3 class="card-title">邮件通知 (SMTP) 与软件源设置</h3><div class="card-sub">统一服务于备份报告、网站保活故障截图、证书告警、dae 探活及月流量熔断</div></div>' +
        '    <button class="btn btn-ghost btn-sm" id="btn-test-smtp" type="button">发送测试邮件</button>' +
        '  </div>' +
        '  <div class="card-body">' +
        '    <div class="form-group">' +
        '      <label>GitHub Release 加速前缀（留空直连 GitHub）</label>' +
        '      <input id="set-mirror" type="text" placeholder="例如 https://ghfast.top/" value="' + api.esc(cfg.github_mirror_prefix || "") + '">' +
        '    </div>' +
        '    <hr style="border:none;border-top:1px solid #E2E8F0;margin:16px 0;">' +
        '    <div class="form-group">' +
        '      <label class="check-row"><input id="smtp-enabled" type="checkbox" ' + (smtp.enabled ? "checked" : "") + '> 启用统一商业风 HTML SMTP 邮件告警</label>' +
        '    </div>' +
        '    <div class="form-grid">' +
        '      <div class="form-group"><label>SMTP 服务器</label><input id="smtp-host" type="text" placeholder="smtp.gmail.com" value="' + api.esc(smtp.host || "") + '"></div>' +
        '      <div class="form-group"><label>端口</label><input id="smtp-port" type="number" value="' + api.esc(smtp.port || 587) + '"></div>' +
        '      <div class="form-group"><label>TLS 加密方式</label><select id="smtp-tls"><option value="starttls">STARTTLS (587)</option><option value="tls">SSL/TLS (465)</option><option value="none">无加密 (25)</option></select></div>' +
        '      <div class="form-group"><label>SMTP 用户名</label><input id="smtp-user" type="text" value="' + api.esc(smtp.username || "") + '"></div>' +
        '      <div class="form-group"><label>SMTP 密码 / 授权码' + (smtp.has_password ? '（已加密保存，留空不变）' : '') + '</label>' + ui.secretField({ id: "smtp-pass", copyable: false, placeholder: smtp.has_password ? "••••••••" : "输入密码或应用专用密码" }) + '</div>' +
        '      <div class="form-group"><label>发件人地址 (From)</label><input id="smtp-from" type="text" placeholder="VPS Hub <noreply@example.com>" value="' + api.esc(smtp.from || "") + '"></div>' +
        '    </div>' +
        '    <div class="form-group"><label>默认收件人 (To，多个用逗号分隔)</label><input id="smtp-to" type="text" placeholder="admin@example.com" value="' + api.esc(smtp.to || "") + '"></div>' +
        '    <button class="btn btn-primary" type="submit">保存全局设置</button>' +
        '  </div>' +
        '</form>';

      document.getElementById("smtp-tls").value = smtp.tls_mode || "starttls";

      document.getElementById("settings-form").addEventListener("submit", async function (e) {
        e.preventDefault();
        try {
          await api.put("/api/settings", {
            github_mirror_prefix: document.getElementById("set-mirror").value.trim(),
            smtp: {
              enabled: document.getElementById("smtp-enabled").checked,
              host: document.getElementById("smtp-host").value.trim(),
              port: parseInt(document.getElementById("smtp-port").value, 10) || 587,
              tls_mode: document.getElementById("smtp-tls").value,
              username: document.getElementById("smtp-user").value.trim(),
              password: document.getElementById("smtp-pass").value,
              from: document.getElementById("smtp-from").value.trim(),
              to: document.getElementById("smtp-to").value.trim()
            }
          });
          api.toast("系统设置已加密保存", "success");
          renderNotifyTab(container);
        } catch (err) {
          api.toast(err.message, "error");
        }
      });

      document.getElementById("btn-test-smtp").addEventListener("click", async function () {
        try {
          await api.post("/api/settings/smtp/test", {
            to: document.getElementById("smtp-to").value.trim()
          });
          api.toast("测试邮件发送成功，请查收收件箱", "success");
        } catch (err) {
          api.toast(err.message, "error");
        }
      });
    } catch (err) {
      container.innerHTML = '<div class="card"><div class="card-body" style="color:#DC2626;">加载失败: ' + api.esc(err.message) + '</div></div>';
    }
  }

  async function renderAuditTab(container) {
    container.innerHTML = '<div class="card"><div class="card-body">加载审计日志中...</div></div>';
    try {
      var res = await api.get("/api/audit-logs");
      var logs = res.logs || [];
      var rows = logs.map(function (l) {
        return '<tr>' +
          '<td>' + api.esc(new Date(l.created_at).toLocaleString()) + '</td>' +
          '<td>' + api.esc(l.actor) + '</td>' +
          '<td class="mono">' + api.esc(l.action) + '</td>' +
          '<td>' + api.esc(l.target) + '</td>' +
          '<td>' + api.esc(l.detail) + '</td>' +
          '<td class="mono">' + api.esc(l.ip) + '</td>' +
          '<td><span class="pill ' + (l.status === "ok" ? "pill-green" : "pill-red") + '">' + api.esc(l.status) + '</span></td>' +
          '</tr>';
      }).join("");
      container.innerHTML =
        '<div class="card"><div class="card-header"><h3 class="card-title">最近 100 条安全审计日志</h3></div>' +
        '<div class="card-body table-wrap"><table><thead><tr><th>时间</th><th>操作者</th><th>动作</th><th>对象</th><th>详情</th><th>IP</th><th>状态</th></tr></thead><tbody>' +
        (rows || '<tr><td colspan="7" style="color:#64748B;">暂无记录</td></tr>') +
        '</tbody></table></div></div>';
    } catch (err) {
      container.innerHTML = '<div class="card"><div class="card-body" style="color:#DC2626;">加载失败: ' + api.esc(err.message) + '</div></div>';
    }
  }

  global.VpsModules = global.VpsModules || {};
  global.VpsModules.settings = renderSettings;
})(window);
