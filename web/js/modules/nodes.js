(function (global) {
  "use strict";

  var api = global.VpsApi;
  var activeSub = "xray";

  async function renderNodesModule(container) {
    container.innerHTML =
      '<div class="subtabs">' +
      '  <button class="subtab-btn ' + (activeSub === "xray" ? "active" : "") + '" data-sub="xray">Xray-core (2026)</button>' +
      '  <button class="subtab-btn ' + (activeSub === "hy2" ? "active" : "") + '" data-sub="hy2">Hysteria 2 (2026)</button>' +
      '  <button class="subtab-btn ' + (activeSub === "dae" ? "active" : "") + '" data-sub="dae">dae 透明分流 (GCP 防 CDN)</button>' +
      '</div>' +
      '<div id="nodes-module-body"></div>' +
      '<div id="nodes-modal-host"></div>';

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
    var body = document.getElementById("nodes-module-body");
    if (!body) return;
    if (activeSub === "hy2") return renderHy2Tab(body);
    if (activeSub === "dae") return renderDaeTab(body);
    return renderXrayTab(body);
  }

  // ==================== TAB 1: XRAY 2026 ====================
  async function renderXrayTab(body) {
    body.innerHTML = '<div class="card"><div class="card-body">加载 Xray 2026 配置中...</div></div>';
    try {
      var res = await api.get("/api/nodes/xray");
      var cfg = res.config || {};
      var sites = res.sites || [];
      var users = cfg.users || [];
      var xhttp = cfg.xhttp_config || {};
      var grpc = cfg.grpc_config || {};
      var sniff = cfg.sniffing || {};
      var routing = cfg.routing || {};

      var siteOpts = '<option value="">外部域名 / 自定义目标 (xver=0)</option>' + sites.map(function (s) {
        return '<option value="' + s.id + '">' + api.esc(s.domain) + ' -> 本地 127.0.0.1:8443 (联动状态 B, xver=1)</option>';
      }).join("");

      body.innerHTML =
        '<div class="card" style="margin-bottom:16px;">' +
        '  <div class="card-header" style="flex-wrap:wrap;">' +
        '    <div><h2 class="card-title">Xray-core 2026 · VLESS Reality</h2><div class="card-sub">支持 RAW (XTLS-Vision) / XHTTP (SplitHTTP) / gRPC · 联动 Caddy 状态 A/B 自动切换</div></div>' +
        '    <div class="btn-row">' +
        '      <button id="xr-btn-links" class="btn btn-ghost btn-sm" type="button">分享链接 & 二维码</button>' +
        '      <button id="xr-btn-preview" class="btn btn-ghost btn-sm" type="button">预览 config.json</button>' +
        '      <button id="xr-btn-save" class="btn btn-primary btn-sm" type="button">校验并保存重载</button>' +
        '    </div>' +
        '  </div>' +
        '  <div class="card-body">' +
        '    <div class="form-grid">' +
        '      <div class="form-group"><label class="check-row"><input id="xr-enabled" type="checkbox" ' + (cfg.enabled ? "checked" : "") + '> 启用 Xray VLESS Reality（关闭将切回冷启动透传状态 A）</label></div>' +
        '      <div class="form-group"><label>监听端口 (TCP)</label><input id="xr-port" type="number" value="' + (cfg.listen_port || 443) + '"></div>' +
        '      <div class="form-group"><label>传输协议 (Transport)</label><select id="xr-transport"><option value="raw">RAW (XTLS-Vision)</option><option value="xhttp">XHTTP (SplitHTTP)</option><option value="grpc">gRPC</option></select></div>' +
        '      <div class="form-group"><label>快捷绑定本地站点伪装目标</label><select id="xr-site-id">' + siteOpts + '</select></div>' +
        '      <div class="form-group"><label>realitySettings.target</label><input id="xr-target" type="text" value="' + api.esc(cfg.reality_target || "127.0.0.1:8443") + '"></div>' +
        '      <div class="form-group"><label>realitySettings.xver</label><input id="xr-xver" type="number" value="' + (cfg.reality_xver || 0) + '"></div>' +
        '    </div>' +
        '    <div class="form-grid">' +
        '      <div class="form-group"><label>serverNames（逗号分隔，禁止通配符 *）</label><input id="xr-sni" type="text" placeholder="www.example.com" value="' + api.esc((cfg.server_names || []).join(",")) + '"></div>' +
        '      <div class="form-group"><label>shortIds（逗号分隔，偶数位 hex）</label><input id="xr-sids" type="text" value="' + api.esc((cfg.short_ids || [""]).join(",")) + '"></div>' +
        '    </div>' +
        '    <div class="form-group"><label class="check-row"><input id="xr-empty-sni" type="checkbox" ' + (cfg.allow_empty_sni ? "checked" : "") + '> allow_empty_sni（向 serverNames 追加 "" 空 SNI）</label></div>' +
        '    <div class="form-grid">' +
        '      <div class="form-group"><label>X25519 PrivateKey ' + (cfg.has_private_key ? '<span class="pill pill-green">已加密保存</span>' : '') + '</label><div class="btn-row"><input id="xr-priv" type="text" placeholder="' + (cfg.has_private_key ? "留空保持现有私钥" : "点击右侧生成") + '" style="flex:1;"><button id="xr-gen-keys" class="btn btn-ghost btn-sm" type="button">生成 X25519</button></div></div>' +
        '      <div class="form-group"><label>X25519 PublicKey (pbk)</label><input id="xr-pub" type="text" value="' + api.esc(cfg.public_key || "") + '"></div>' +
        '      <div class="form-group"><label>后量子 MLDSA65 Seed ' + (cfg.has_mldsa65_seed ? '<span class="pill pill-green">已保存</span>' : '') + '</label><div class="btn-row"><input id="xr-mldsa-seed" type="text" placeholder="可选" style="flex:1;"><button id="xr-gen-mldsa" class="btn btn-ghost btn-sm" type="button">生成 MLDSA65</button></div></div>' +
        '      <div class="form-group"><label>MLDSA65 Verify (pqv)</label><input id="xr-mldsa-ver" type="text" value="' + api.esc(cfg.mldsa65_verify || "") + '"></div>' +
        '      <div class="form-group"><label>VLESS Decryption (服务端)</label><input id="xr-decryption" type="text" placeholder="' + (cfg.has_vless_decryption ? "已保存（留空保留）" : "none 或 mlkem768x25519plus...") + '"></div>' +
        '      <div class="form-group"><label>VLESS Encryption (客户端分享)</label><input id="xr-encryption" type="text" placeholder="none" value="' + api.esc(cfg.vless_encryption || "") + '"></div>' +
        '      <div class="form-group"><label>minClientVer</label><input id="xr-minver" type="text" placeholder="24.9.30" value="' + api.esc(cfg.min_client_ver || "") + '"></div>' +
        '      <div class="form-group"><label>maxTimeDiff (毫秒)</label><input id="xr-maxdiff" type="number" value="' + (cfg.max_time_diff || 0) + '"></div>' +
        '      <div class="form-group"><label>limitFallbackUpload (bytes)</label><input id="xr-lim-up" type="number" value="' + (cfg.limit_fallback_upload || 0) + '"></div>' +
        '      <div class="form-group"><label>limitFallbackDownload (bytes)</label><input id="xr-lim-dn" type="number" value="' + (cfg.limit_fallback_download || 0) + '"></div>' +
        '    </div>' +
        '    <div id="xr-xhttp-box" class="secret-box hidden">' +
        '      <strong>XHTTP (SplitHTTP) 参数</strong>' +
        '      <div class="form-grid" style="margin-top:8px;">' +
        '        <div class="form-group"><label>mode</label><select id="xr-xh-mode"><option value="auto">auto</option><option value="packet-up">packet-up</option><option value="stream-up">stream-up</option><option value="stream-one">stream-one</option></select></div>' +
        '        <div class="form-group"><label>path</label><input id="xr-xh-path" type="text" value="' + api.esc(xhttp.path || "/xhttp") + '"></div>' +
        '        <div class="form-group"><label>host</label><input id="xr-xh-host" type="text" value="' + api.esc(xhttp.host || "") + '"></div>' +
        '        <div class="form-group"><label>xPaddingBytes</label><input id="xr-xh-pad" type="text" placeholder="100-1000" value="' + api.esc(xhttp.x_padding_bytes || "") + '"></div>' +
        '        <div class="form-group"><label>scMaxEachPostBytes</label><input id="xr-xh-maxpost" type="number" value="' + (xhttp.sc_max_each_post_bytes || 0) + '"></div>' +
        '        <div class="form-group"><label>scMinPostsIntervalMs</label><input id="xr-xh-minint" type="number" value="' + (xhttp.sc_min_posts_interval_ms || 0) + '"></div>' +
        '      </div>' +
        '    </div>' +
        '    <div id="xr-grpc-box" class="secret-box hidden">' +
        '      <strong>gRPC 参数</strong>' +
        '      <div class="form-grid" style="margin-top:8px;">' +
        '        <div class="form-group"><label>serviceName</label><input id="xr-gr-svc" type="text" value="' + api.esc(grpc.service_name || "grpc") + '"></div>' +
        '        <div class="form-group"><label class="check-row"><input id="xr-gr-multi" type="checkbox" ' + (grpc.multi_mode ? "checked" : "") + '> multiMode</label></div>' +
        '      </div>' +
        '    </div>' +
        '    <div class="secret-box">' +
        '      <strong>Sniffing & Routing / Freedom</strong>' +
        '      <div class="form-grid" style="margin-top:8px;">' +
        '        <div class="form-group"><label class="check-row"><input id="xr-sniff-en" type="checkbox" ' + (sniff.enabled !== false ? "checked" : "") + '> 启用 Sniffing (http/tls/quic)</label></div>' +
        '        <div class="form-group"><label class="check-row"><input id="xr-sniff-ro" type="checkbox" ' + (sniff.route_only !== false ? "checked" : "") + '> routeOnly</label></div>' +
        '        <div class="form-group"><label>routing.domainStrategy</label><select id="xr-r-strat"><option value="IPIfNonMatch">IPIfNonMatch</option><option value="AsIs">AsIs</option><option value="IPOnDemand">IPOnDemand</option></select></div>' +
        '        <div class="form-group"><label>Freedom sockopt.domainStrategy</label><select id="xr-f-strat"><option value="AsIs">AsIs</option><option value="UseIP">UseIP</option><option value="UseIPv4">UseIPv4</option><option value="UseIPv6">UseIPv6</option></select></div>' +
        '      </div>' +
        '      <div class="btn-row"><label class="check-row"><input id="xr-blk-priv" type="checkbox" ' + (routing.block_private ? "checked" : "") + '> 黑洞屏蔽 geoip:private</label><label class="check-row"><input id="xr-blk-ads" type="checkbox" ' + (routing.block_ads ? "checked" : "") + '> 黑洞屏蔽广告域名</label></div>' +
        '    </div>' +
        '  </div>' +
        '</div>' +
        '<div class="card">' +
        '  <div class="card-header"><div><h3 class="card-title">Xray 多用户列表</h3><div class="card-sub">非 RAW 协议将自动清空 flow</div></div><button id="xr-add-user" class="btn btn-ghost btn-sm" type="button">新增随机 UUID 用户</button></div>' +
        '  <div class="card-body table-wrap">' +
        '    <table><thead><tr><th>UUID</th><th>Email</th><th>Flow</th><th>Fingerprint</th><th>SpiderX</th><th>启用</th><th>操作</th></tr></thead><tbody id="xr-users-tbody"></tbody></table>' +
        '  </div>' +
        '</div>';

      document.getElementById("xr-transport").value = cfg.transport || "raw";
      document.getElementById("xr-site-id").value = cfg.reality_target_site_id ? String(cfg.reality_target_site_id) : "";
      document.getElementById("xr-xh-mode").value = xhttp.mode || "auto";
      document.getElementById("xr-r-strat").value = routing.domain_strategy || "IPIfNonMatch";
      document.getElementById("xr-f-strat").value = cfg.freedom_domain_strategy || "AsIs";

      function syncTransportBoxes() {
        var tr = document.getElementById("xr-transport").value;
        document.getElementById("xr-xhttp-box").classList.toggle("hidden", tr !== "xhttp");
        document.getElementById("xr-grpc-box").classList.toggle("hidden", tr !== "grpc");
        if (tr !== "raw") {
          users.forEach(function (u) { u.flow = ""; });
          renderXrayUsers();
        }
      }
      function renderXrayUsers() {
        var tb = document.getElementById("xr-users-tbody");
        if (!tb) return;
        tb.innerHTML = users.map(function (u, idx) {
          return '<tr>' +
            '<td><input class="xu-uuid mono" data-i="' + idx + '" value="' + api.esc(u.uuid) + '" style="width:240px;"></td>' +
            '<td><input class="xu-email" data-i="' + idx + '" value="' + api.esc(u.email) + '" style="width:120px;"></td>' +
            '<td><input class="xu-flow mono" data-i="' + idx + '" value="' + api.esc(u.flow || "") + '" style="width:130px;"></td>' +
            '<td><input class="xu-fp" data-i="' + idx + '" value="' + api.esc(u.fingerprint || "chrome") + '" style="width:90px;"></td>' +
            '<td><input class="xu-spx" data-i="' + idx + '" value="' + api.esc(u.spider_x || "/") + '" style="width:70px;"></td>' +
            '<td><input type="checkbox" class="xu-en" data-i="' + idx + '" ' + (u.enabled !== false ? "checked" : "") + '></td>' +
            '<td><button type="button" class="btn btn-danger-outline btn-sm xu-del" data-i="' + idx + '">删</button></td>' +
            '</tr>';
        }).join("") || '<tr><td colspan="7" style="color:#64748B;">暂无用户，请点击右上角新增。</td></tr>';

        tb.querySelectorAll(".xu-del").forEach(function (b) {
          b.addEventListener("click", function () {
            users.splice(parseInt(b.getAttribute("data-i"), 10), 1);
            renderXrayUsers();
          });
        });
      }
      function collectXrayUsersFromDOM() {
        var out = [];
        document.querySelectorAll("#xr-users-tbody tr").forEach(function (tr) {
          var uuidEl = tr.querySelector(".xu-uuid");
          if (!uuidEl) return;
          out.push({
            uuid: uuidEl.value.trim(),
            email: tr.querySelector(".xu-email").value.trim(),
            flow: tr.querySelector(".xu-flow").value.trim(),
            fingerprint: tr.querySelector(".xu-fp").value.trim() || "chrome",
            spider_x: tr.querySelector(".xu-spx").value.trim() || "/",
            enabled: tr.querySelector(".xu-en").checked
          });
        });
        users = out;
        return out;
      }

      syncTransportBoxes();
      renderXrayUsers();

      document.getElementById("xr-transport").addEventListener("change", function () {
        collectXrayUsersFromDOM();
        syncTransportBoxes();
      });
      document.getElementById("xr-site-id").addEventListener("change", function () {
        var val = document.getElementById("xr-site-id").value;
        if (val) {
          document.getElementById("xr-target").value = "127.0.0.1:8443";
          document.getElementById("xr-xver").value = "1";
        } else {
          document.getElementById("xr-xver").value = "0";
        }
      });
      document.getElementById("xr-gen-keys").addEventListener("click", async function () {
        try {
          var ks = await api.post("/api/nodes/xray/gen-keys", {});
          document.getElementById("xr-priv").value = ks.private_key;
          document.getElementById("xr-pub").value = ks.public_key;
          api.toast("已生成 X25519 密钥对", "success");
        } catch (err) { api.toast(err.message, "error"); }
      });
      document.getElementById("xr-gen-mldsa").addEventListener("click", async function () {
        try {
          var ks = await api.post("/api/nodes/xray/gen-mldsa65", {});
          document.getElementById("xr-mldsa-seed").value = ks.seed;
          document.getElementById("xr-mldsa-ver").value = ks.verify;
          api.toast("已生成后量子 MLDSA65 密钥", "success");
        } catch (err) { api.toast(err.message, "error"); }
      });
      document.getElementById("xr-add-user").addEventListener("click", async function () {
        collectXrayUsersFromDOM();
        try {
          var r = await api.post("/api/nodes/xray/gen-uuid", {});
          var tr = document.getElementById("xr-transport").value;
          users.push({
            uuid: r.uuid,
            email: "user" + (users.length + 1) + "@vpshub",
            flow: tr === "raw" ? "xtls-rprx-vision" : "",
            fingerprint: "chrome",
            spider_x: "/",
            enabled: true
          });
          renderXrayUsers();
        } catch (err) { api.toast(err.message, "error"); }
      });
      document.getElementById("xr-btn-save").addEventListener("click", async function () {
        var siteVal = document.getElementById("xr-site-id").value;
        var payload = {
          enabled: document.getElementById("xr-enabled").checked,
          transport: document.getElementById("xr-transport").value,
          listen_port: parseInt(document.getElementById("xr-port").value, 10) || 443,
          reality_target: document.getElementById("xr-target").value.trim(),
          reality_target_site_id: siteVal ? parseInt(siteVal, 10) : null,
          reality_xver: parseInt(document.getElementById("xr-xver").value, 10) || 0,
          server_names: document.getElementById("xr-sni").value.split(",").map(function (x) { return x.trim(); }).filter(Boolean),
          allow_empty_sni: document.getElementById("xr-empty-sni").checked,
          private_key: document.getElementById("xr-priv").value.trim(),
          public_key: document.getElementById("xr-pub").value.trim(),
          short_ids: document.getElementById("xr-sids").value.split(",").map(function (x) { return x.trim(); }),
          mldsa65_seed: document.getElementById("xr-mldsa-seed").value.trim(),
          mldsa65_verify: document.getElementById("xr-mldsa-ver").value.trim(),
          vless_decryption: document.getElementById("xr-decryption").value.trim(),
          vless_encryption: document.getElementById("xr-encryption").value.trim(),
          min_client_ver: document.getElementById("xr-minver").value.trim(),
          max_time_diff: parseInt(document.getElementById("xr-maxdiff").value, 10) || 0,
          limit_fallback_upload: parseInt(document.getElementById("xr-lim-up").value, 10) || 0,
          limit_fallback_download: parseInt(document.getElementById("xr-lim-dn").value, 10) || 0,
          xhttp_config: {
            mode: document.getElementById("xr-xh-mode").value,
            path: document.getElementById("xr-xh-path").value.trim(),
            host: document.getElementById("xr-xh-host").value.trim(),
            x_padding_bytes: document.getElementById("xr-xh-pad").value.trim(),
            sc_max_each_post_bytes: parseInt(document.getElementById("xr-xh-maxpost").value, 10) || 0,
            sc_min_posts_interval_ms: parseInt(document.getElementById("xr-xh-minint").value, 10) || 0
          },
          grpc_config: {
            service_name: document.getElementById("xr-gr-svc").value.trim(),
            multi_mode: document.getElementById("xr-gr-multi").checked
          },
          sniffing: {
            enabled: document.getElementById("xr-sniff-en").checked,
            dest_override: ["http", "tls", "quic"],
            route_only: document.getElementById("xr-sniff-ro").checked
          },
          routing: {
            domain_strategy: document.getElementById("xr-r-strat").value,
            block_private: document.getElementById("xr-blk-priv").checked,
            block_ads: document.getElementById("xr-blk-ads").checked
          },
          freedom_domain_strategy: document.getElementById("xr-f-strat").value,
          users: collectXrayUsersFromDOM()
        };
        try {
          await api.put("/api/nodes/xray", payload);
          api.toast("Xray 配置已校验并联动 Caddy 热重载", "success");
          renderXrayTab(body);
        } catch (err) { api.toast(err.message, "error"); }
      });
      document.getElementById("xr-btn-preview").addEventListener("click", async function () {
        try {
          var r = await api.get("/api/nodes/xray/preview");
          showModal("Xray config.json 预览", '<pre class="terminal-box">' + api.esc(r.config_json) + '</pre>');
        } catch (err) { api.toast(err.message, "error"); }
      });
      document.getElementById("xr-btn-links").addEventListener("click", async function () {
        try {
          var r = await api.get("/api/nodes/xray/links");
          openLinksModal("VLESS Reality 分享链接", r.links || []);
        } catch (err) { api.toast(err.message, "error"); }
      });
    } catch (err) {
      body.innerHTML = '<div class="card"><div class="card-body" style="color:#DC2626;">加载失败: ' + api.esc(err.message) + '</div></div>';
    }
  }

  // ==================== TAB 2: HYSTERIA 2 2026 ====================
  async function renderHy2Tab(body) {
    body.innerHTML = '<div class="card"><div class="card-body">加载 Hysteria 2 配置中...</div></div>';
    try {
      var res = await api.get("/api/nodes/hysteria");
      var cfg = res.config || {};
      var certs = res.certs || [];
      var masq = cfg.masquerade || {};
      var obfs = cfg.obfs_params || {};
      var bw = cfg.bandwidth || {};
      var cong = cfg.congestion || {};
      var quic = cfg.quic || {};
      var sniff = cfg.sniff || {};
      var users = cfg.users || [];

      var certOpts = '<option value="">请选择已签证书域名</option>' + certs.map(function (c) {
        return '<option value="' + api.esc(c.domain) + '">' + api.esc(c.domain) + '</option>';
      }).join("");

      body.innerHTML =
        '<div class="card" style="margin-bottom:16px;">' +
        '  <div class="card-header" style="flex-wrap:wrap;">' +
        '    <div><h2 class="card-title">Hysteria 2 (2026)</h2><div class="card-sub">UDP :443 + 端口跳跃 · 严格禁止 listenHTTP/HTTPS 以保护 Xray TCP 443</div></div>' +
        '    <div class="btn-row">' +
        '      <button id="hy-btn-links" class="btn btn-ghost btn-sm" type="button">分享链接 & 二维码</button>' +
        '      <button id="hy-btn-preview" class="btn btn-ghost btn-sm" type="button">预览 config.yaml</button>' +
        '      <button id="hy-btn-save" class="btn btn-primary btn-sm" type="button">保存并重启 Hy2</button>' +
        '    </div>' +
        '  </div>' +
        '  <div class="card-body">' +
        '    <div class="form-grid">' +
        '      <div class="form-group"><label class="check-row"><input id="hy-en" type="checkbox" ' + (cfg.enabled ? "checked" : "") + '> 启用 Hysteria 2 服务</label></div>' +
        '      <div class="form-group"><label>UDP 监听端口</label><input id="hy-port" type="number" value="' + (cfg.listen_port || 443) + '"></div>' +
        '      <div class="form-group"><label>端口跳跃区间 (自动同步防火墙 VPSHUB_HY2_HOP)</label><input id="hy-hop" type="text" placeholder="20000-30000" value="' + api.esc(cfg.hop_ports || "") + '"></div>' +
        '      <div class="form-group"><label>绑定证书域名</label><select id="hy-cert">' + certOpts + '</select></div>' +
        '      <div class="form-group"><label>tls.sniGuard</label><select id="hy-sni-guard"><option value="dns-san">dns-san</option><option value="strict">strict</option><option value="disable">disable</option></select></div>' +
        '      <div class="form-group"><label>认证模式 (auth.type)</label><select id="hy-auth"><option value="userpass">userpass (多用户)</option><option value="password">password (单密码)</option></select></div>' +
        '      <div class="form-group"><label>单密码 (auth.password)</label><input id="hy-pwd" type="password" placeholder="' + (cfg.has_password ? "已加密保存（留空保留）" : "留空自动生成") + '"></div>' +
        '      <div class="form-group"><label>混淆类型 (obfs.type)</label><select id="hy-obfs"><option value="none">none</option><option value="salamander">salamander</option><option value="gecko">gecko</option></select></div>' +
        '      <div class="form-group"><label>混淆密码</label><input id="hy-obfs-pwd" type="password" placeholder="' + (obfs.has_password ? "已加密保存（留空保留）" : "salamander/gecko 必填") + '"></div>' +
        '      <div class="form-group"><label>Gecko maxPacketSize</label><input id="hy-obfs-pkt" type="number" value="' + (obfs.max_packet_size || 0) + '"></div>' +
        '      <div class="form-group"><label>伪装模式 (masquerade，严禁监听 HTTP/S)</label><select id="hy-masq"><option value="proxy">proxy (反向代理)</option><option value="file">file (静态目录)</option><option value="string">string (固定响应)</option><option value="none">none</option></select></div>' +
        '      <div class="form-group"><label>伪装 Proxy URL / File Dir / String</label><input id="hy-masq-val" type="text" value="' + api.esc(masq.proxy_url || masq.file_dir || masq.string_content || "https://news.ycombinator.com") + '"></div>' +
        '      <div class="form-group"><label>上行带宽 (bandwidth.up)</label><input id="hy-bw-up" type="text" placeholder="100 mbps" value="' + api.esc(bw.up || "") + '"></div>' +
        '      <div class="form-group"><label>下行带宽 (bandwidth.down)</label><input id="hy-bw-dn" type="text" placeholder="500 mbps" value="' + api.esc(bw.down || "") + '"></div>' +
        '      <div class="form-group"><label>拥塞控制 (congestion.type)</label><select id="hy-cong"><option value="bbr">bbr</option><option value="reno">reno</option></select></div>' +
        '      <div class="form-group"><label>BBR Profile</label><select id="hy-bbr-prof"><option value="standard">standard</option><option value="conservative">conservative</option><option value="aggressive">aggressive</option></select></div>' +
        '      <div class="form-group"><label>Outbounds direct.mode</label><select id="hy-dir-mode"><option value="auto">auto</option><option value="64">64</option><option value="46">46</option><option value="6">6</option><option value="4">4</option></select></div>' +
        '      <div class="form-group"><label>udpIdleTimeout</label><input id="hy-udp-to" type="text" value="' + api.esc(cfg.udp_idle_timeout || "60s") + '"></div>' +
        '    </div>' +
        '    <div class="secret-box">' +
        '      <div style="display:flex;justify-content:space-between;align-items:center;"><strong>QUIC 接收窗口（强制 2:5 流/连接比例）</strong><button id="hy-scale-quic" type="button" class="btn btn-ghost btn-sm">按 2:5 自动换算 Conn 窗口</button></div>' +
        '      <div class="form-grid" style="margin-top:8px;">' +
        '        <div class="form-group"><label>initStreamReceiveWindow</label><input id="hy-q-is" type="number" value="' + (quic.init_stream_receive_window || 8388608) + '"></div>' +
        '        <div class="form-group"><label>initConnReceiveWindow</label><input id="hy-q-ic" type="number" value="' + (quic.init_conn_receive_window || 20971520) + '"></div>' +
        '        <div class="form-group"><label>maxStreamReceiveWindow</label><input id="hy-q-ms" type="number" value="' + (quic.max_stream_receive_window || 8388608) + '"></div>' +
        '        <div class="form-group"><label>maxConnReceiveWindow</label><input id="hy-q-mc" type="number" value="' + (quic.max_conn_receive_window || 20971520) + '"></div>' +
        '        <div class="form-group"><label>maxIdleTimeout</label><input id="hy-q-idle" type="text" value="' + api.esc(quic.max_idle_timeout || "30s") + '"></div>' +
        '        <div class="form-group"><label>maxIncomingStreams</label><input id="hy-q-strm" type="number" value="' + (quic.max_incoming_streams || 1024) + '"></div>' +
        '      </div>' +
        '      <div class="btn-row" style="flex-wrap:wrap;gap:14px;">' +
        '        <label class="check-row"><input id="hy-sniff-en" type="checkbox" ' + (sniff.enable !== false ? "checked" : "") + '> Sniff</label>' +
        '        <label class="check-row"><input id="hy-speed" type="checkbox" ' + (cfg.speed_test ? "checked" : "") + '> speedTest</label>' +
        '        <label class="check-row"><input id="hy-stats" type="checkbox" ' + (cfg.traffic_stats_enabled ? "checked" : "") + '> trafficStats (127.0.0.1)</label>' +
        '        <label class="check-row"><input id="hy-ign-bw" type="checkbox" ' + (bw.ignore_client_bandwidth ? "checked" : "") + '> ignoreClientBandwidth</label>' +
        '        <label class="check-row"><input id="hy-dis-udp" type="checkbox" ' + (cfg.disable_udp ? "checked" : "") + '> disableUDP</label>' +
        '      </div>' +
        '    </div>' +
        '    <div class="form-group"><label>v2.14 ACL inline 表达式规则（每行一条）</label><textarea id="hy-acl" rows="3" style="width:100%;padding:8px;border:1px solid #E2E8F0;border-radius:7px;font-family:monospace;font-size:12px;" placeholder="reject(10.0.0.0/8)">' + api.esc(cfg.acl_rules_text || "") + '</textarea></div>' +
        '  </div>' +
        '</div>' +
        '<div class="card">' +
        '  <div class="card-header"><h3 class="card-title">Hysteria 2 userpass 用户</h3><button id="hy-add-user" class="btn btn-ghost btn-sm" type="button">新增用户</button></div>' +
        '  <div class="card-body table-wrap"><table><thead><tr><th>用户名</th><th>密码</th><th>启用</th><th>操作</th></tr></thead><tbody id="hy-users-tbody"></tbody></table></div>' +
        '</div>';

      document.getElementById("hy-cert").value = cfg.cert_domain || "";
      document.getElementById("hy-sni-guard").value = cfg.sni_guard || "dns-san";
      document.getElementById("hy-auth").value = cfg.auth_mode || "userpass";
      document.getElementById("hy-obfs").value = cfg.obfs_type || "none";
      document.getElementById("hy-masq").value = masq.type || "proxy";
      document.getElementById("hy-cong").value = cong.type || "bbr";
      document.getElementById("hy-bbr-prof").value = cong.bbr_profile || "standard";
      document.getElementById("hy-dir-mode").value = cfg.direct_mode || "auto";

      function renderHyUsers() {
        var tb = document.getElementById("hy-users-tbody");
        if (!tb) return;
        tb.innerHTML = users.map(function (u, i) {
          return '<tr>' +
            '<td><input class="hu-name" value="' + api.esc(u.username) + '"></td>' +
            '<td><input class="hu-pwd" type="password" placeholder="' + (u.has_password ? "已加密保存（留空保留）" : "输入密码") + '" value="' + api.esc(u.password || "") + '"></td>' +
            '<td><input type="checkbox" class="hu-en" ' + (u.enabled !== false ? "checked" : "") + '></td>' +
            '<td><button type="button" class="btn btn-danger-outline btn-sm hu-del" data-i="' + i + '">删</button></td>' +
            '</tr>';
        }).join("") || '<tr><td colspan="4" style="color:#64748B;">暂无 userpass 用户</td></tr>';
        tb.querySelectorAll(".hu-del").forEach(function (b) {
          b.addEventListener("click", function () { users.splice(parseInt(b.getAttribute("data-i"), 10), 1); renderHyUsers(); });
        });
      }
      function collectHyUsers() {
        var out = [];
        document.querySelectorAll("#hy-users-tbody tr").forEach(function (tr) {
          var n = tr.querySelector(".hu-name");
          if (!n) return;
          out.push({
            username: n.value.trim(),
            password: tr.querySelector(".hu-pwd").value,
            enabled: tr.querySelector(".hu-en").checked
          });
        });
        users = out;
        return out;
      }
      renderHyUsers();

      document.getElementById("hy-add-user").addEventListener("click", function () {
        collectHyUsers();
        users.push({ username: "user" + (users.length + 1), password: "", enabled: true });
        renderHyUsers();
      });
      document.getElementById("hy-scale-quic").addEventListener("click", async function () {
        try {
          var r = await api.post("/api/nodes/hysteria/scale-quic", {
            init_stream: parseInt(document.getElementById("hy-q-is").value, 10) || 0,
            max_stream: parseInt(document.getElementById("hy-q-ms").value, 10) || 0
          });
          document.getElementById("hy-q-ic").value = r.init_conn;
          document.getElementById("hy-q-mc").value = r.max_conn;
          api.toast("已按 2:5 比例自动填充 Conn 接收窗口", "success");
        } catch (err) { api.toast(err.message, "error"); }
      });
      document.getElementById("hy-btn-save").addEventListener("click", async function () {
        var mt = document.getElementById("hy-masq").value;
        var mv = document.getElementById("hy-masq-val").value.trim();
        var masqObj = { type: mt, proxy_rewrite_host: true };
        if (mt === "proxy") masqObj.proxy_url = mv;
        if (mt === "file") masqObj.file_dir = mv;
        if (mt === "string") masqObj.string_content = mv;

        try {
          await api.put("/api/nodes/hysteria", {
            enabled: document.getElementById("hy-en").checked,
            listen_port: parseInt(document.getElementById("hy-port").value, 10) || 443,
            hop_ports: document.getElementById("hy-hop").value.trim(),
            cert_domain: document.getElementById("hy-cert").value,
            sni_guard: document.getElementById("hy-sni-guard").value,
            auth_mode: document.getElementById("hy-auth").value,
            password: document.getElementById("hy-pwd").value,
            masquerade: masqObj,
            obfs_type: document.getElementById("hy-obfs").value,
            obfs_params: {
              password: document.getElementById("hy-obfs-pwd").value,
              max_packet_size: parseInt(document.getElementById("hy-obfs-pkt").value, 10) || 0
            },
            bandwidth: {
              up: document.getElementById("hy-bw-up").value.trim(),
              down: document.getElementById("hy-bw-dn").value.trim(),
              ignore_client_bandwidth: document.getElementById("hy-ign-bw").checked
            },
            congestion: {
              type: document.getElementById("hy-cong").value,
              bbr_profile: document.getElementById("hy-bbr-prof").value
            },
            quic: {
              init_stream_receive_window: parseInt(document.getElementById("hy-q-is").value, 10) || 0,
              init_conn_receive_window: parseInt(document.getElementById("hy-q-ic").value, 10) || 0,
              max_stream_receive_window: parseInt(document.getElementById("hy-q-ms").value, 10) || 0,
              max_conn_receive_window: parseInt(document.getElementById("hy-q-mc").value, 10) || 0,
              max_idle_timeout: document.getElementById("hy-q-idle").value.trim(),
              max_incoming_streams: parseInt(document.getElementById("hy-q-strm").value, 10) || 0
            },
            sniff: { enable: document.getElementById("hy-sniff-en").checked, timeout: "2s" },
            direct_mode: document.getElementById("hy-dir-mode").value,
            acl_rules_text: document.getElementById("hy-acl").value,
            speed_test: document.getElementById("hy-speed").checked,
            traffic_stats_enabled: document.getElementById("hy-stats").checked,
            udp_idle_timeout: document.getElementById("hy-udp-to").value.trim(),
            disable_udp: document.getElementById("hy-dis-udp").checked,
            users: collectHyUsers()
          });
          api.toast("Hysteria 2 配置已保存并同步端口跳跃规则", "success");
          renderHy2Tab(body);
        } catch (err) { api.toast(err.message, "error"); }
      });
      document.getElementById("hy-btn-preview").addEventListener("click", async function () {
        try {
          var r = await api.get("/api/nodes/hysteria/preview");
          showModal("Hysteria 2 config.yaml 预览", '<pre class="terminal-box">' + api.esc(r.config_yaml) + '</pre>');
        } catch (err) { api.toast(err.message, "error"); }
      });
      document.getElementById("hy-btn-links").addEventListener("click", async function () {
        try {
          var r = await api.get("/api/nodes/hysteria/links");
          openLinksModal("Hysteria 2 分享链接", r.links || []);
        } catch (err) { api.toast(err.message, "error"); }
      });
    } catch (err) {
      body.innerHTML = '<div class="card"><div class="card-body" style="color:#DC2626;">加载失败: ' + api.esc(err.message) + '</div></div>';
    }
  }

  // ==================== TAB 3: DAE TRANSPARENT PROXY ====================
  async function renderDaeTab(body) {
    body.innerHTML = '<div class="card"><div class="card-body">加载 dae 透明分流配置中...</div></div>';
    try {
      var res = await api.get("/api/nodes/dae");
      var cidrsRes = await api.get("/api/nodes/dae/cdn-cidrs");
      var cfg = res.config || {};
      var nodes = cfg.nodes || [];
      var cidrs = cidrsRes.cidrs || [];

      body.innerHTML =
        '<div class="card" style="margin-bottom:16px;">' +
        '  <div class="card-header" style="flex-wrap:wrap;">' +
        '    <div><h2 class="card-title">dae 透明分流 · GCP e2-micro 防 CDN 扣费</h2><div class="card-sub">纯 Go 原生编译 /usr/local/share/dae/geoip.dat · 自动合成防失联 must_direct（TCP: ' + api.esc(cfg.auto_must_direct_tcp_ports) + ' | UDP: ' + api.esc(cfg.auto_must_direct_udp_ports) + '）</div></div>' +
        '    <div class="btn-row">' +
        '      <button id="dae-gcp-preset" class="btn btn-ghost btn-sm" type="button">GCP 防 CDN 一键预设</button>' +
        '      <button id="dae-btn-preview" class="btn btn-ghost btn-sm" type="button">预览 config.dae</button>' +
        '      <button id="dae-btn-save" class="btn btn-primary btn-sm" type="button">校验 (0600) 并重载</button>' +
        '    </div>' +
        '  </div>' +
        '  <div class="card-body">' +
        '    <div class="form-grid">' +
        '      <div class="form-group"><label class="check-row"><input id="dae-en" type="checkbox" ' + (cfg.enabled ? "checked" : "") + '> 启用 dae 透明分流</label></div>' +
        '      <div class="form-group"><label>Group 选路策略</label><select id="dae-policy"><option value="min_moving_avg">min_moving_avg (推荐)</option><option value="min">min</option><option value="random">random</option></select></div>' +
        '      <div class="form-group"><label>DNS 上游 (dns_upstream)</label><input id="dae-dns" type="text" value="' + api.esc(cfg.dns_upstream || "tcp+udp://dns.google:53") + '"></div>' +
        '      <div class="form-group"><label>wan_interface</label><input id="dae-wan" type="text" value="' + api.esc(cfg.wan_interface || "auto") + '"></div>' +
        '    </div>' +
        '    <div class="btn-row" style="flex-wrap:wrap;gap:14px;margin-bottom:12px;">' +
        '      <label class="check-row"><input id="dae-tpp" type="checkbox" ' + (cfg.tproxy_port_protect !== false ? "checked" : "") + '> tproxy_port_protect</label>' +
        '      <label class="check-row"><input id="dae-ackp" type="checkbox" ' + (cfg.auto_config_kernel_param !== false ? "checked" : "") + '> auto_config_kernel_parameter</label>' +
        '      <label class="check-row"><input id="dae-insec" type="checkbox" ' + (cfg.allow_insecure ? "checked" : "") + '> allow_insecure (默认关闭)</label>' +
        '      <label class="check-row"><input id="dae-probe-en" type="checkbox" ' + (cfg.probe_alert_enabled !== false ? "checked" : "") + '> 全部节点不可用时发 SMTP 告警</label>' +
        '    </div>' +
        '    <div class="form-grid">' +
        '      <div class="form-group"><label>附加直连规则（可选）</label><textarea id="dae-ex-dir" rows="2" style="width:100%;padding:8px;border:1px solid #E2E8F0;border-radius:7px;font-family:monospace;font-size:12px;">' + api.esc(cfg.extra_direct_rules || "") + '</textarea></div>' +
        '      <div class="form-group"><label>附加走代理规则（可选）</label><textarea id="dae-ex-prx" rows="2" style="width:100%;padding:8px;border:1px solid #E2E8F0;border-radius:7px;font-family:monospace;font-size:12px;">' + api.esc(cfg.extra_proxy_rules || "") + '</textarea></div>' +
        '    </div>' +
        '  </div>' +
        '</div>' +
        '<div class="grid-2">' +
        '  <div class="card">' +
        '    <div class="card-header"><div><h3 class="card-title">出口节点 / 订阅</h3></div><div class="btn-row"><button id="dae-probe-btn" class="btn btn-ghost btn-sm" type="button">立即探活</button><button id="dae-add-node" class="btn btn-primary btn-sm" type="button">添加</button></div></div>' +
        '    <div class="card-body table-wrap"><table><thead><tr><th>名称</th><th>类型</th><th>探活</th><th>操作</th></tr></thead><tbody>' +
        (nodes.map(function (n) {
          return '<tr><td><strong>' + api.esc(n.name) + '</strong></td><td>' + api.esc(n.kind) + '</td><td><span class="pill ' + (n.is_alive ? "pill-green" : "pill-red") + '">' + (n.is_alive ? (n.last_latency_ms ? n.last_latency_ms + "ms" : "就绪") : "不可达") + '</span></td><td><button class="btn btn-danger-outline btn-sm dae-del-node" data-id="' + n.id + '">删</button></td></tr>';
        }).join("") || '<tr><td colspan="4" style="color:#64748B;">请先添加至少一个外部出口节点或订阅</td></tr>') +
        '    </tbody></table></div>' +
        '  </div>' +
        '  <div class="card">' +
        '    <div class="card-header"><div><h3 class="card-title">CDNIP 网段库 (' + cidrs.length + ' 条)</h3><div class="card-sub">同步于: ' + (cfg.geoip_last_synced_at ? api.esc(new Date(cfg.geoip_last_synced_at).toLocaleString()) : "内置种子") + '</div></div><div class="btn-row"><button id="dae-sync-cdn" class="btn btn-ghost btn-sm" type="button">在线同步 CF/Fastly</button><button id="dae-add-cidr" class="btn btn-primary btn-sm" type="button">手动添加</button></div></div>' +
        '    <div class="card-body table-wrap" style="max-height:300px;overflow-y:auto;"><table><thead><tr><th>提供商</th><th>CIDR</th><th>来源</th><th>操作</th></tr></thead><tbody>' +
        cidrs.map(function (c) {
          return '<tr><td>' + api.esc(c.provider) + '</td><td class="mono">' + api.esc(c.cidr) + '</td><td>' + api.esc(c.source) + '</td><td><button class="btn btn-danger-outline btn-sm dae-del-cidr" data-id="' + c.id + '">删</button></td></tr>';
        }).join("") +
        '    </tbody></table></div>' +
        '  </div>' +
        '</div>';

      document.getElementById("dae-policy").value = cfg.group_policy || "min_moving_avg";

      document.getElementById("dae-btn-save").addEventListener("click", async function () {
        try {
          await api.put("/api/nodes/dae", {
            enabled: document.getElementById("dae-en").checked,
            wan_interface: document.getElementById("dae-wan").value.trim() || "auto",
            tproxy_port_protect: document.getElementById("dae-tpp").checked,
            auto_config_kernel_param: document.getElementById("dae-ackp").checked,
            allow_insecure: document.getElementById("dae-insec").checked,
            dns_upstream: document.getElementById("dae-dns").value.trim(),
            group_policy: document.getElementById("dae-policy").value,
            extra_direct_rules: document.getElementById("dae-ex-dir").value,
            extra_proxy_rules: document.getElementById("dae-ex-prx").value,
            probe_alert_enabled: document.getElementById("dae-probe-en").checked
          });
          api.toast("dae 配置已校验 (0600) 并重载", "success");
          renderDaeTab(body);
        } catch (err) { api.toast(err.message, "error"); }
      });

      document.getElementById("dae-gcp-preset").addEventListener("click", async function () {
        try {
          await api.post("/api/nodes/dae/gcp-preset", {});
          api.toast("已应用 GCP 防 CDN 扣费预设并重编 geoip.dat", "success");
          renderDaeTab(body);
        } catch (err) { api.toast(err.message, "error"); }
      });

      document.getElementById("dae-sync-cdn").addEventListener("click", async function () {
        try {
          var r = await api.post("/api/nodes/dae/sync-cdn", {});
          api.toast("已同步 " + r.synced_count + " 条官方 CDN 网段并编译 geoip.dat", "success");
          renderDaeTab(body);
        } catch (err) { api.toast(err.message, "error"); }
      });

      document.getElementById("dae-probe-btn").addEventListener("click", async function () {
        try {
          var r = await api.post("/api/nodes/dae/probe", {});
          api.toast("探活完成: " + r.alive + "/" + r.total + " 可达", r.alive > 0 ? "success" : "error");
          renderDaeTab(body);
        } catch (err) { api.toast(err.message, "error"); }
      });

      document.getElementById("dae-btn-preview").addEventListener("click", async function () {
        try {
          var r = await api.get("/api/nodes/dae/preview");
          showModal("dae config.dae 预览", '<pre class="terminal-box">' + api.esc(r.config_dae) + '</pre>');
        } catch (err) { api.toast(err.message, "error"); }
      });

      document.getElementById("dae-add-node").addEventListener("click", function () {
        showModal("添加 dae 出口节点 / 订阅",
          '<div class="form-group"><label>类型</label><select id="dn-kind"><option value="node">单节点 (node)</option><option value="subscription">订阅链接 (subscription)</option></select></div>' +
          '<div class="form-group"><label>名称</label><input id="dn-name" type="text" placeholder="oracle-jp"></div>' +
          '<div class="form-group"><label>URI 链接</label><input id="dn-uri" type="text" placeholder="vless://... 或 https://..."></div>' +
          '<button id="dn-save" class="btn btn-primary" type="button">保存</button>');
        document.getElementById("dn-save").addEventListener("click", async function () {
          try {
            await api.post("/api/nodes/dae/nodes", {
              kind: document.getElementById("dn-kind").value,
              name: document.getElementById("dn-name").value.trim(),
              uri: document.getElementById("dn-uri").value.trim(),
              enabled: true
            });
            closeModal();
            renderDaeTab(body);
          } catch (err) { api.toast(err.message, "error"); }
        });
      });

      document.getElementById("dae-add-cidr").addEventListener("click", function () {
        showModal("添加 CDN 网段",
          '<div class="form-group"><label>提供商</label><input id="dc-prov" type="text" value="custom"></div>' +
          '<div class="form-group"><label>CIDR 网段 (IPv4 / IPv6)</label><input id="dc-cidr" type="text" placeholder="1.2.3.0/24"></div>' +
          '<button id="dc-save" class="btn btn-primary" type="button">保存并重编 geoip.dat</button>');
        document.getElementById("dc-save").addEventListener("click", async function () {
          try {
            await api.post("/api/nodes/dae/cdn-cidrs", {
              provider: document.getElementById("dc-prov").value.trim(),
              cidr: document.getElementById("dc-cidr").value.trim()
            });
            closeModal();
            renderDaeTab(body);
          } catch (err) { api.toast(err.message, "error"); }
        });
      });

      document.querySelectorAll(".dae-del-node").forEach(function (b) {
        b.addEventListener("click", async function () {
          await api.del("/api/nodes/dae/nodes/" + b.getAttribute("data-id"));
          renderDaeTab(body);
        });
      });
      document.querySelectorAll(".dae-del-cidr").forEach(function (b) {
        b.addEventListener("click", async function () {
          await api.del("/api/nodes/dae/cdn-cidrs/" + b.getAttribute("data-id"));
          renderDaeTab(body);
        });
      });
    } catch (err) {
      body.innerHTML = '<div class="card"><div class="card-body" style="color:#DC2626;">加载失败: ' + api.esc(err.message) + '</div></div>';
    }
  }

  async function openLinksModal(title, links) {
    if (!links.length) {
      api.toast("暂无已启用用户的分享链接", "error");
      return;
    }
    var html = links.map(function (l, i) {
      return '<div class="secret-box">' +
        '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">' +
        '  <strong>' + api.esc(l.email || l.username || "节点") + '</strong>' +
        '  <div class="btn-row"><button class="btn btn-ghost btn-sm lnk-copy" data-i="' + i + '" type="button">复制链接</button><button class="btn btn-primary btn-sm lnk-qr" data-i="' + i + '" type="button">二维码</button></div>' +
        '</div>' +
        '<div class="mono" style="font-size:11.5px;word-break:break-all;">' + api.esc(l.uri) + '</div>' +
        '<div id="qr-slot-' + i + '" style="margin-top:10px;text-align:center;"></div>' +
        '</div>';
    }).join("");
    showModal(title, html);

    document.querySelectorAll(".lnk-copy").forEach(function (b) {
      b.addEventListener("click", function () {
        var uri = links[parseInt(b.getAttribute("data-i"), 10)].uri;
        if (navigator.clipboard) navigator.clipboard.writeText(uri);
        api.toast("已复制到剪贴板", "success");
      });
    });
    document.querySelectorAll(".lnk-qr").forEach(function (b) {
      b.addEventListener("click", async function () {
        var idx = parseInt(b.getAttribute("data-i"), 10);
        try {
          var r = await api.post("/api/nodes/qr", { text: links[idx].uri });
          document.getElementById("qr-slot-" + idx).innerHTML = r.svg || "";
        } catch (err) { api.toast(err.message, "error"); }
      });
    });
  }

  function showModal(title, bodyHTML) {
    var host = document.getElementById("nodes-modal-host");
    host.innerHTML =
      '<div class="modal-backdrop">' +
      '  <div class="modal-card" style="max-width:740px;max-height:90vh;display:flex;flex-direction:column;">' +
      '    <div class="modal-header" style="display:flex;justify-content:space-between;align-items:center;"><h3>' + api.esc(title) + '</h3><button id="nm-close" class="btn btn-ghost btn-sm" type="button">关闭</button></div>' +
      '    <div class="modal-body" style="overflow-y:auto;">' + bodyHTML + '</div>' +
      '  </div>' +
      '</div>';
    document.getElementById("nm-close").addEventListener("click", closeModal);
  }

  function closeModal() {
    var host = document.getElementById("nodes-modal-host");
    if (host) host.innerHTML = "";
  }

  global.VpsModules = global.VpsModules || {};
  global.VpsModules.nodes = renderNodesModule;
})(window);
