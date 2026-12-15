(function (global) {
  "use strict";

  var api = global.VpsApi;
  var ui = global.VpsUI;
  var activeSub = "security";

  function normalizeSubtab(sub) {
    if (sub === "notify") return "notify";
    if (sub === "audit") return "audit";
    return "security";
  }

  async function renderSettings(container, opts) {
    if (opts && opts.subtab) {
      activeSub = normalizeSubtab(opts.subtab);
    }

    container.innerHTML =
      '<div class="subtabs" id="settings-subtabs">' +
      '  <button type="button" class="subtab-btn ' + (activeSub === "security" ? "active" : "") + '" data-sub="security">安全与 2FA / 会话</button>' +
      '  <button type="button" class="subtab-btn ' + (activeSub === "notify" ? "active" : "") + '" data-sub="notify">SMTP 邮件与软件源</button>' +
      '  <button type="button" class="subtab-btn ' + (activeSub === "audit" ? "active" : "") + '" data-sub="audit">安全审计日志</button>' +
      '</div>' +
      '<div id="settings-body"></div>';

    var buttons = container.querySelectorAll("#settings-subtabs .subtab-btn");
    var body = document.getElementById("settings-body");

    function activate(sub) {
      activeSub = normalizeSubtab(sub);
      buttons.forEach(function (b) {
        b.classList.toggle("active", b.getAttribute("data-sub") === activeSub);
      });
      if (activeSub === "security") renderSecurityTab(body);
      else if (activeSub === "notify") renderNotifyTab(body);
      else renderAuditTab(body);
    }

    buttons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        activate(btn.getAttribute("data-sub"));
      });
    });

    activate(activeSub);
  }

  async function renderSecurityTab(container) {
    var totpEnabled = api.state.totpEnabled;
    container.innerHTML =
      '<div class="grid-2">' +
      '  <div class="card">' +
      '    <div class="card-header"><div><h3 class="card-title">修改管理员密码</h3><div class="card-sub">使用 Argon2id 哈希存储，修改后自动踢出其他会话</div></div></div>' +
      '    <div class="card-body">' +
      '      <form id="pwd-form">' +
      '        <div class="form-group"><label>当前密码</label>' + ui.secretField({ id: "pwd-current", nativePassword: true, autocomplete: "current-password", copyable: false, placeholder: "输入当前管理员密码" }) + '</div>' +
      '        <div class="form-group"><label>新密码（至少 10 位）</label>' + ui.secretField({ id: "pwd-new", nativePassword: true, autocomplete: "new-password", genProfile: "admin", genLabel: "生成强密码", copyable: true, placeholder: "至少 10 位安全密码", hint: "建议包含大小写字母、数字与符号；生成后请先点击「复制」保存到密码管理器。" }) + '</div>' +
      '        <button id="pwd-submit" class="btn btn-primary" type="submit">更新密码</button>' +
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
      '  <div class="card-header" style="flex-wrap:wrap;">' +
      '    <div><h3 class="card-title">活跃登录会话</h3><div class="card-sub">支持踢出除当前浏览器外的全部会话</div></div>' +
      '    <button id="btn-kick-others" class="btn btn-danger-outline btn-sm" type="button">踢出其他全部会话</button>' +
      '  </div>' +
      '  <div class="card-body table-wrap" id="sessions-table-wrap">加载中...</div>' +
      '</div>';

    document.getElementById("pwd-form").addEventListener("submit", async function (e) {
      e.preventDefault();
      var btn = document.getElementById("pwd-submit");
      var curPwd = document.getElementById("pwd-current").value;
      var newPwd = document.getElementById("pwd-new").value;
      if (!curPwd || newPwd.length < 10) {
        api.toast("请填写当前密码且新密码至少 10 位", "error");
        return;
      }
      ui.setButtonLoading(btn, true, "更新中...");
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
      } finally {
        if (document.body.contains(btn)) ui.setButtonLoading(btn, false);
      }
    });

    render2FABox(document.getElementById("tfa-box"), totpEnabled, function (nextState) {
      api.state.totpEnabled = nextState;
      renderSecurityTab(container);
    });

    document.getElementById("btn-kick-others").addEventListener("click", async function () {
      var btn = document.getElementById("btn-kick-others");
      var ok = await api.confirm("踢出其他会话", "确定要立即销毁除当前浏览器以外的所有登录会话吗？");
      if (!ok) return;
      ui.setButtonLoading(btn, true, "处理中...");
      try {
        var res = await api.post("/api/auth/kick-others", {});
        api.toast("已踢出 " + (res.kicked || 0) + " 个其他会话", "success");
        loadSessions();
      } catch (err) {
        api.toast(err.message, "error");
      } finally {
        if (document.body.contains(btn)) ui.setButtonLoading(btn, false);
      }
    });

    loadSessions();
  }

  function render2FABox(box, enabled, onChanged) {
    if (!enabled) {
      box.innerHTML =
        '<p style="margin-top:0;color:var(--text-secondary);">开启后，每次登录除账号密码外还需提供 6 位动态验证码。</p>' +
        '<button id="btn-2fa-setup" class="btn btn-primary" type="button">生成 2FA 密钥</button>' +
        '<div id="tfa-setup-area" class="hidden" style="margin-top:12px;"></div>';

      document.getElementById("btn-2fa-setup").addEventListener("click", async function () {
        var btn = document.getElementById("btn-2fa-setup");
        ui.setButtonLoading(btn, true, "生成中...");
        try {
          var res = await api.post("/api/auth/2fa/setup", {});
          var area = document.getElementById("tfa-setup-area");
          area.classList.remove("hidden");
          area.innerHTML =
            '<div class="secret-box">' +
            '  <div class="settings-2fa-layout">' +
            '    <div id="tfa-qr-box" class="settings-qr-box"><span style="font-size:12px;color:var(--muted);">生成二维码中...</span></div>' +
            '    <div style="flex:1;min-width:0;">' +
            '      <div style="margin-bottom:8px;"><strong>Base32 密钥：</strong>' +
            '        <div class="btn-row" style="margin-top:4px;">' +
            '          <code class="mono" style="font-size:13px;">' + api.esc(res.secret) + '</code>' +
            '          <button type="button" id="tfa-copy-secret" class="btn btn-ghost btn-xs">复制密钥</button>' +
            '        </div>' +
            '      </div>' +
            '      <div style="font-size:11.5px;color:var(--muted);word-break:break-all;"><strong>OTPAuth URI：</strong><span class="mono">' + api.esc(res.otpauth_uri) + '</span></div>' +
            '    </div>' +
            '  </div>' +
            '</div>' +
            '<form id="tfa-enable-form" class="btn-row">' +
            '  <input id="tfa-enable-code" class="settings-code-input mono" type="text" inputmode="numeric" maxlength="6" placeholder="输入手机验证器中的 6 位数字" required>' +
            '  <button id="tfa-enable-submit" class="btn btn-primary" type="submit">激活 2FA</button>' +
            '</form>';

          var copyBtn = document.getElementById("tfa-copy-secret");
          if (copyBtn) {
            copyBtn.addEventListener("click", function () {
              api.copyText(res.secret || "", "已复制 Base32 密钥");
            });
          }

          // 自动调用离线二维码渲染接口
          var qrBox = document.getElementById("tfa-qr-box");
          if (res.otpauth_uri && qrBox) {
            api.post("/api/nodes/qr", { text: res.otpauth_uri }).then(function (qr) {
              if (qrBox) {
                qrBox.innerHTML = qr.svg || '<span style="font-size:12px;color:var(--muted);">请手动输入右侧 Base32 密钥</span>';
              }
            }).catch(function () {
              if (qrBox) {
                qrBox.innerHTML = '<span style="font-size:12px;color:var(--muted);">二维码生成失败，请复制右侧密钥手动绑定</span>';
              }
            });
          }

          document.getElementById("tfa-enable-form").addEventListener("submit", async function (e) {
            e.preventDefault();
            var enBtn = document.getElementById("tfa-enable-submit");
            ui.setButtonLoading(enBtn, true, "激活中...");
            try {
              await api.post("/api/auth/2fa/enable", {
                code: document.getElementById("tfa-enable-code").value.trim()
              });
              api.toast("TOTP 2FA 已启用", "success");
              onChanged(true);
            } catch (err) {
              api.toast(err.message, "error");
              if (document.body.contains(enBtn)) ui.setButtonLoading(enBtn, false);
            }
          });
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          if (document.body.contains(btn)) ui.setButtonLoading(btn, false);
        }
      });
      return;
    }

    box.innerHTML =
      '<form id="tfa-disable-form">' +
      '  <div class="form-group"><label>当前登录密码</label><input id="tfa-dis-pwd" type="password" required></div>' +
      '  <div class="form-group"><label>当前 6 位动态验证码</label><input id="tfa-dis-code" type="text" inputmode="numeric" maxlength="6" required></div>' +
      '  <button id="tfa-disable-submit" class="btn btn-danger-outline" type="submit">关闭 2FA</button>' +
      '</form>';

    document.getElementById("tfa-disable-form").addEventListener("submit", async function (e) {
      e.preventDefault();
      var btn = document.getElementById("tfa-disable-submit");
      var ok = await api.confirm("关闭双因素认证", "关闭 2FA 会降低面板安全性，确定继续吗？");
      if (!ok) return;
      ui.setButtonLoading(btn, true, "处理中...");
      try {
        await api.post("/api/auth/2fa/disable", {
          password: document.getElementById("tfa-dis-pwd").value,
          code: document.getElementById("tfa-dis-code").value.trim()
        });
        api.toast("TOTP 2FA 已关闭", "success");
        onChanged(false);
      } catch (err) {
        api.toast(err.message, "error");
        if (document.body.contains(btn)) ui.setButtonLoading(btn, false);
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
        wrap.innerHTML = '<div style="color:var(--muted);">暂无活跃会话</div>';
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
      wrap.innerHTML = '<div style="color:var(--danger);">加载失败: ' + api.esc(err.message) + '</div>';
    }
  }

  async function renderNotifyTab(container) {
    container.innerHTML = '<div class="card"><div class="card-body">加载设置中...</div></div>';
    try {
      var cfg = await api.get("/api/settings");
      var smtp = cfg.smtp || {};
      container.innerHTML =
        '<form id="settings-form" class="card">' +
        '  <div class="card-header" style="flex-wrap:wrap;">' +
        '    <div><h3 class="card-title">邮件通知 (SMTP) 与软件源设置</h3><div class="card-sub">统一服务于备份报告、网站保活故障截图、证书告警、dae 探活及月流量熔断</div></div>' +
        '    <button class="btn btn-ghost btn-sm" id="btn-test-smtp" type="button">发送测试邮件（支持草稿直测）</button>' +
        '  </div>' +
        '  <div class="card-body">' +
        '    <div class="form-group">' +
        '      <label>GitHub Release 加速前缀（留空直连 GitHub）</label>' +
        '      <input id="set-mirror" type="text" placeholder="例如 https://ghfast.top/" value="' + api.esc(cfg.github_mirror_prefix || "") + '">' +
        '    </div>' +
        '    <div class="form-group">' +
        '      <label>锁定宿主机公网 IPv4（留空则自动探测）</label>' +
        '      <input id="set-public-ipv4" class="mono" type="text" placeholder="例如 1.2.3.4（留空则自动探测）" value="' + api.esc(cfg.host_public_ipv4_override || "") + '">' +
        '      <div class="form-hint">开启 dae 等透明代理时若探测到出口 IP，可在此锁定宿主机真实公网 IPv4，优先用于节点分享链接与面板入口展示。</div>' +
        '    </div>' +
        '    <hr class="settings-divider">' +
        '    <div class="form-group">' +
        '      <label class="check-row"><input id="smtp-enabled" type="checkbox" ' + (smtp.enabled ? "checked" : "") + '> 启用统一商业风 HTML SMTP 邮件告警</label>' +
        '    </div>' +
        '    <div class="gh-notice" style="margin-bottom:14px;">' +
        '      <strong>常见邮箱参考配置：</strong>Gmail 建议端口 <code class="mono">587</code> + <code class="mono">STARTTLS</code>（使用应用专用密码）；QQ 邮箱 / 163 邮箱建议端口 <code class="mono">465</code> + <code class="mono">SSL/TLS</code>（使用邮箱授权码）。' +
        '    </div>' +
        '    <div class="form-grid">' +
        '      <div class="form-group"><label>SMTP 服务器</label><input id="smtp-host" type="text" placeholder="smtp.gmail.com" value="' + api.esc(smtp.host || "") + '"></div>' +
        '      <div class="form-group"><label>端口</label><input id="smtp-port" type="number" value="' + (smtp.port || 587) + '"></div>' +
        '      <div class="form-group"><label>TLS 加密方式</label><select id="smtp-tls"><option value="starttls">STARTTLS (587)</option><option value="tls">SSL/TLS (465)</option><option value="none">无加密 (25)</option></select></div>' +
        '      <div class="form-group"><label>SMTP 用户名</label><input id="smtp-user" type="text" value="' + api.esc(smtp.username || "") + '"></div>' +
        '      <div class="form-group"><label>SMTP 密码 / 授权码' + (smtp.has_password ? ' <span class="pill pill-green">已加密保存，留空不变</span>' : '') + '</label>' + ui.secretField({ id: "smtp-pass", copyable: false, hasSaved: !!smtp.has_password, placeholder: smtp.has_password ? "••••••••" : "输入密码或应用专用密码" }) + '</div>' +
        '      <div class="form-group"><label>发件人地址 (From)</label><input id="smtp-from" type="text" placeholder="VPS Hub <noreply@example.com>" value="' + api.esc(smtp.from || "") + '"></div>' +
        '    </div>' +
        '    <div class="form-group"><label>默认收件人 (To，多个用逗号分隔)</label><input id="smtp-to" type="text" placeholder="admin@example.com" value="' + api.esc(smtp.to || "") + '"></div>' +
        '    <button id="settings-save-btn" class="btn btn-primary" type="submit">保存全局设置</button>' +
        '  </div>' +
        '</form>';

      document.getElementById("smtp-tls").value = smtp.tls_mode || "starttls";

      document.getElementById("settings-form").addEventListener("submit", async function (e) {
        e.preventDefault();
        var btn = document.getElementById("settings-save-btn");
        ui.setButtonLoading(btn, true, "保存中...");
        try {
          await api.put("/api/settings", {
            github_mirror_prefix: document.getElementById("set-mirror").value.trim(),
            host_public_ipv4_override: document.getElementById("set-public-ipv4").value.trim(),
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
          if (global.VpsApp && typeof global.VpsApp.refreshOverview === "function") {
            global.VpsApp.refreshOverview();
          }
          renderNotifyTab(container);
        } catch (err) {
          api.toast(err.message, "error");
          if (document.body.contains(btn)) ui.setButtonLoading(btn, false);
        }
      });

      document.getElementById("btn-test-smtp").addEventListener("click", async function () {
        var btn = document.getElementById("btn-test-smtp");
        ui.setButtonLoading(btn, true, "发送中...");
        try {
          await api.post("/api/settings/smtp/test", {
            host: document.getElementById("smtp-host").value.trim(),
            port: parseInt(document.getElementById("smtp-port").value, 10) || 587,
            tls_mode: document.getElementById("smtp-tls").value,
            username: document.getElementById("smtp-user").value.trim(),
            password: document.getElementById("smtp-pass").value,
            from: document.getElementById("smtp-from").value.trim(),
            to: document.getElementById("smtp-to").value.trim()
          });
          api.toast("测试邮件发送成功，请查收收件箱", "success");
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          if (document.body.contains(btn)) ui.setButtonLoading(btn, false);
        }
      });
    } catch (err) {
      container.innerHTML = '<div class="card"><div class="card-body" style="color:var(--danger);">加载失败: ' + api.esc(err.message) + '</div></div>';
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
        (rows || '<tr><td colspan="7" style="color:var(--muted);">暂无记录</td></tr>') +
        '</tbody></table></div></div>';
    } catch (err) {
      container.innerHTML = '<div class="card"><div class="card-body" style="color:var(--danger);">加载失败: ' + api.esc(err.message) + '</div></div>';
    }
  }

  global.VpsModules = global.VpsModules || {};
  global.VpsModules.settings = renderSettings;
})(window);
