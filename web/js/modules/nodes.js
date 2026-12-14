(function (global) {
  "use strict";

  var api = global.VpsApi;
  var ui = global.VpsUI;
  var activeSub = "xray";
  var localDirty = false;

  var FALLBACK_EXTERNAL_TARGETS = [
    "www.microsoft.com:443",
    "addons.mozilla.org:443",
    "www.apple.com:443",
    "aws.amazon.com:443"
  ];

  function deepClone(obj) {
    try {
      return JSON.parse(JSON.stringify(obj || {}));
    } catch (_) {
      return {};
    }
  }

  function normalizeSubtab(sub) {
    if (sub === "hy2" || sub === "hysteria") return "hy2";
    if (sub === "dae") return "dae";
    return "xray";
  }

  function setDirtyState(dirty, pillId) {
    localDirty = Boolean(dirty);
    if (global.VpsApp && typeof global.VpsApp.setDirty === "function") {
      global.VpsApp.setDirty(localDirty);
    }
    if (pillId) {
      var pill = document.getElementById(pillId);
      if (pill) {
        var defCls = pill.getAttribute("data-default-cls") || "pill-gray";
        var defTxt = pill.getAttribute("data-default-text") || "已同步";
        pill.className = "pill " + (localDirty ? "pill-amber" : defCls);
        pill.textContent = localDirty ? "有未保存修改" : defTxt;
      }
    }
  }

  function bindDirtyWatchers(rootEl, pillId) {
    if (!rootEl) return;
    function onMutate(ev) {
      var t = ev.target;
      if (t && t.closest && t.closest("[data-ignore-dirty]")) return;
      setDirtyState(true, pillId);
    }
    rootEl.addEventListener("input", onMutate);
    rootEl.addEventListener("change", onMutate);
  }

  function renderUninstalledBanner(installed, name, desc) {
    if (installed !== false) return "";
    return (
      '<div class="alert alert-warning dash-alert-row" role="alert" style="margin-bottom:14px;">' +
      '  <div class="dash-alert-text">' +
      '    <strong>未检测到 ' + api.esc(name) + ' 核心：</strong>' + api.esc(desc) +
      '  </div>' +
      '  <button type="button" class="btn btn-primary btn-sm" data-nodes-go="store">前往软件商店安装</button>' +
      '</div>'
    );
  }

  function bindStoreLinks(container) {
    container.querySelectorAll("[data-nodes-go]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var tab = btn.getAttribute("data-nodes-go");
        var sub = btn.getAttribute("data-nodes-sub") || undefined;
        if (global.VpsApp && typeof global.VpsApp.navigate === "function") {
          global.VpsApp.navigate(tab, sub);
        }
      });
    });
  }

  function renderPresetFeedback(boxId, notes, warnings, extraWarningBtnHTML) {
    var box = document.getElementById(boxId);
    if (!box) return;
    var hasNotes = Array.isArray(notes) && notes.length > 0;
    var hasWarnings = Array.isArray(warnings) && warnings.length > 0;
    if (!hasNotes && !hasWarnings) {
      box.innerHTML = "";
      box.classList.add("hidden");
      return;
    }

    var parts = [];
    if (hasWarnings) {
      parts.push(
        '<div class="alert alert-warning dash-alert-row" style="margin-bottom:10px;">' +
        '  <div class="dash-alert-text"><strong>注意事项：</strong><ul class="nodes-note-list">' +
        warnings.map(function (w) { return "<li>" + api.esc(w) + "</li>"; }).join("") +
        '  </ul></div>' +
        (extraWarningBtnHTML || "") +
        '</div>'
      );
    }
    if (hasNotes) {
      parts.push(
        '<div class="gh-notice" style="margin-bottom:0;">' +
        '  <strong>已应用推荐参数说明：</strong>' +
        '  <ul class="nodes-note-list">' +
        notes.map(function (n) { return "<li>" + api.esc(n) + "</li>"; }).join("") +
        '  </ul>' +
        '</div>'
      );
    }
    box.innerHTML = parts.join("");
    box.classList.remove("hidden");
    bindStoreLinks(box);
  }

  async function renderNodesModule(container, opts) {
    if (opts && opts.subtab) {
      activeSub = normalizeSubtab(opts.subtab);
    }
    setDirtyState(false);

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
      b.addEventListener("click", async function () {
        var nextSub = b.getAttribute("data-sub");
        if (nextSub === activeSub) return;
        if (localDirty) {
          var ok = await api.confirm(
            "未保存的更改",
            "当前节点表单有尚未保存的修改，切换标签页将丢失这些更改，确定继续吗？",
            { okText: "放弃修改并切换", cancelText: "留在此页", variant: "danger" }
          );
          if (!ok) return;
        }
        setDirtyState(false);
        activeSub = nextSub;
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
    setDirtyState(false);
    body.innerHTML = '<div class="card"><div class="card-body">加载 Xray 2026 配置中...</div></div>';
    try {
      var res = await api.get("/api/nodes/xray");
      var savedSnapshot = deepClone(res.config || {});
      var sites = res.sites || [];
      var extTargets = (Array.isArray(res.recommended_external_targets) && res.recommended_external_targets.length)
        ? res.recommended_external_targets
        : FALLBACK_EXTERNAL_TARGETS;
      var users = deepClone(savedSnapshot.users || []);
      if (!Array.isArray(users)) users = [];

      var siteDomainMap = {};
      sites.forEach(function (s) { siteDomainMap[String(s.id)] = s.domain; });
      var lastAutoSNI = savedSnapshot.reality_target_site_id ? (siteDomainMap[String(savedSnapshot.reality_target_site_id)] || "") : "";

      var siteOpts = '<option value="">外部域名 / 自定义目标 (xver=0)</option>' + sites.map(function (s) {
        return '<option value="' + s.id + '">' + api.esc(s.domain) + ' -> 本地 127.0.0.1:8443 (联动状态 B, xver=1)</option>';
      }).join("");

      var extOpts = extTargets.map(function (t) {
        return '<option value="' + api.esc(t) + '">' + api.esc(t) + '</option>';
      }).join("");

      body.innerHTML =
        renderUninstalledBanner(res.xray_installed, "Xray-core", "当前尚未安装 Xray 内核，您可以先预设或生成草稿参数，安装核心后即可保存并启动节点。") +
        '<div class="preset-banner" data-ignore-dirty="1">' +
        '  <div class="nodes-preset-head">' +
        '    <div>' +
        '      <div class="preset-banner-title">官方强抗审查一键配置（只填充草稿，不直接写库或重启）</div>' +
        '      <div class="preset-banner-desc">自动生成 2026 最新抗封锁 Reality 参数、X25519 密钥对、16 位 ShortID 与防内网嗅探规则</div>' +
        '    </div>' +
        '  </div>' +
        '  <div class="nodes-preset-controls">' +
        '    <select id="xr-preset-profile" class="nodes-preset-select" aria-label="预设方案">' +
        '      <option value="vision">Vision + Reality（推荐极速）</option>' +
        '      <option value="xhttp">XHTTP + Reality（强抗断流）</option>' +
        '    </select>' +
        '    <select id="xr-preset-target-mode" class="nodes-preset-select" aria-label="伪装来源">' +
        '      <option value="auto">自动优先本地站点</option>' +
        '      <option value="local">绑定本地站点</option>' +
        '      <option value="external">外部大厂 TLS1.3</option>' +
        '    </select>' +
        '    <select id="xr-preset-ext" class="nodes-preset-select hidden" aria-label="外部推荐目标">' + extOpts + '</select>' +
        '    <label class="checkbox-row nodes-preset-check"><input id="xr-preset-pq" type="checkbox"> 附加后量子 MLDSA65 + VLESS 加密</label>' +
        '    <button id="xr-btn-preset" type="button" class="btn btn-accent btn-sm">一键填入官方推荐配置</button>' +
        '  </div>' +
        '  <div id="xr-preset-feedback" class="nodes-preset-feedback hidden"></div>' +
        '</div>' +

        '<div id="xr-form-root">' +
        '<div class="card" style="margin-bottom:16px;">' +
        '  <div class="card-header" style="flex-wrap:wrap;">' +
        '    <div><h2 class="card-title">Xray-core 2026 · VLESS Reality</h2><div class="card-sub">保存前自动使用临时 .json 预校验，通过后才写入数据库并切换 Caddy 状态机</div></div>' +
        '  </div>' +
        '  <div class="card-body">' +
        '    <div class="gh-section-title"><span>常用基础配置（新手必看）</span><span class="pill pill-green">推荐默认</span></div>' +
        '    <div class="form-grid">' +
        '      <div class="form-group">' +
        '        <label>服务开关 ' + ui.tip("启用 Xray VLESS Reality", "作用：开启后 Xray 接管 TCP 443 并提供代理服务；关闭则切回冷启动透传（直接转发给 Caddy）。") + '</label>' +
        '        <label class="checkbox-row"><input id="xr-enabled" type="checkbox"> 启用 Xray VLESS Reality</label>' +
        '      </div>' +
        '      <div class="form-group">' +
        '        <label>监听端口 (TCP) ' + ui.tip("TCP 监听端口", "默认 443，是标准 HTTPS 端口，混入正常网页流量最不易被运营商限速或识别。") + '</label>' +
        '        <input id="xr-port" type="number" min="1" max="65535" value="443">' +
        '      </div>' +
        '      <div class="form-group">' +
        '        <label>传输协议 (Transport) ' + ui.tip("底层传输协议", "RAW (XTLS-Vision) 性能最好、延迟最低，日常首选；XHTTP 抗断流和过 CDN 能力更强；gRPC 兼容性好。") + '</label>' +
        '        <select id="xr-transport"><option value="raw">RAW (XTLS-Vision · 推荐)</option><option value="xhttp">XHTTP (SplitHTTP)</option><option value="grpc">gRPC</option></select>' +
        '      </div>' +
        '      <div class="form-group">' +
        '        <label>绑定本地伪装站点 ' + ui.tip("绑定本地 Caddy 站点", "优先推荐绑定本机已签证书站点，证书、IP 与域名完全自洽，比借用外部域名更难被主动探测识破。") + '</label>' +
        '        <select id="xr-site-id">' + siteOpts + '</select>' +
        '      </div>' +
        '      <div class="form-group">' +
        '        <label>伪装域名 serverNames (SNI) ' + ui.tip("Reality serverNames", "必须与伪装目标网站的真实证书域名一致（逗号分隔，严禁通配符 *）。") + '</label>' +
        '        <input id="xr-sni" type="text" placeholder="www.example.com">' +
        '      </div>' +
        '      <div class="form-group">' +
        '        <label>配对短密钥 shortIds (偶数位 hex) ' + ui.tip("Reality shortIds", "客户端与服务端配对凭证（建议 16 位十六进制），能有效拦截未授权扫描器探测。") + '</label>' +
        '        <div class="gh-input-group">' +
        '          <input id="xr-sids" class="mono" type="text">' +
        '          <button id="xr-gen-sid" class="gh-ig-btn" type="button">随机生成</button>' +
        '          <button class="gh-ig-btn" type="button" data-ui-copy="xr-sids">复制</button>' +
        '        </div>' +
        '      </div>' +
        '      <div class="form-group">' +
        '        <label>X25519 私钥 (PrivateKey) <span id="xr-priv-saved-pill" class="pill pill-green hidden">已保存</span> ' + ui.tip("Reality X25519 私钥", "服务端解密握手的私钥，绝不可泄露。") + '</label>' +
        '        <div class="gh-input-group">' +
        '          <input id="xr-priv" class="mono secret-masked" type="text" data-ui-masked="1" autocomplete="off" data-bwignore="true" data-1p-ignore="true" data-lpignore="true" spellcheck="false" placeholder="自动生成或点击右侧生成">' +
        '          <button type="button" class="gh-ig-btn" data-ui-eye="xr-priv">显示</button>' +
        '          <button id="xr-gen-keys" type="button" class="gh-ig-btn">生成 X25519</button>' +
        '          <button type="button" class="gh-ig-btn" data-ui-copy="xr-priv">复制</button>' +
        '        </div>' +
        '      </div>' +
        '      <div class="form-group">' +
        '        <label>X25519 公钥 (PublicKey / pbk) ' + ui.tip("Reality X25519 公钥", "随分享链接提供给客户端的公钥，无法反推私钥。") + '</label>' +
        '        <div class="gh-input-group">' +
        '          <input id="xr-pub" class="mono" type="text">' +
        '          <button type="button" class="gh-ig-btn" data-ui-copy="xr-pub">复制</button>' +
        '        </div>' +
        '      </div>' +
        '    </div>' +

        '    <div id="xr-xhttp-box" class="secret-box hidden">' +
        '      <strong>XHTTP (SplitHTTP) 传输参数</strong>' +
        '      <div class="form-grid" style="margin-top:8px;">' +
        '        <div class="form-group"><label>mode ' + ui.tip("XHTTP 模式", "auto 自动协商；stream-one 延迟最低；packet-up 兼容性最好。") + '</label><select id="xr-xh-mode"><option value="auto">auto</option><option value="packet-up">packet-up</option><option value="stream-up">stream-up</option><option value="stream-one">stream-one</option></select></div>' +
        '        <div class="form-group"><label>path ' + ui.tip("XHTTP 路径", "HTTP 请求 URL 路径，建议采用普通网页/API 风格路径。") + '</label><input id="xr-xh-path" type="text"></div>' +
        '        <div class="form-group"><label>host ' + ui.tip("XHTTP Host", "伪装 HTTP Host 头，留空默认跟随 SNI。") + '</label><input id="xr-xh-host" type="text"></div>' +
        '        <div class="form-group"><label>xPaddingBytes ' + ui.tip("XHTTP 流量填充", "随机长度填充字节范围（如 100-1000），打乱包长统计特征。") + '</label><input id="xr-xh-pad" type="text" placeholder="100-1000"></div>' +
        '        <div class="form-group"><label>scMaxEachPostBytes</label><input id="xr-xh-maxpost" type="number"></div>' +
        '        <div class="form-group"><label>scMinPostsIntervalMs</label><input id="xr-xh-minint" type="number"></div>' +
        '      </div>' +
        '    </div>' +

        '    <div id="xr-grpc-box" class="secret-box hidden">' +
        '      <strong>gRPC 传输参数</strong>' +
        '      <div class="form-grid" style="margin-top:8px;">' +
        '        <div class="form-group"><label>serviceName</label><input id="xr-gr-svc" type="text"></div>' +
        '        <div class="form-group"><label>multiMode</label><label class="checkbox-row"><input id="xr-gr-multi" type="checkbox"> 启用 multiMode 多路复用</label></div>' +
        '      </div>' +
        '    </div>' +

        '    <details class="advanced-fold">' +
        '      <summary>高级参数（回落 target/xver、后量子 MLDSA65、VLESS 加解密、限速与分流路由）</summary>' +
        '      <div class="advanced-fold-body">' +
        '        <div class="form-grid">' +
        '          <div class="form-group"><label>realitySettings.target ' + ui.tip("伪装回落目标地址", "本地 Caddy 为 127.0.0.1:8443，外部网站填 域名:443。") + '</label><input id="xr-target" type="text"></div>' +
        '          <div class="form-group"><label>realitySettings.xver ' + ui.tip("PROXY protocol 版本", "本地 Caddy 为 1，外部网站必须为 0。") + '</label><input id="xr-xver" type="number"></div>' +
        '        </div>' +
        '        <div class="form-group"><label class="checkbox-row"><input id="xr-empty-sni" type="checkbox"> allow_empty_sni（允许空 SNI 探测回落，建议关闭）</label></div>' +
        '        <div class="form-grid">' +
        '          <div class="form-group">' +
        '            <label>后量子 MLDSA65 Seed <span id="xr-mldsa-saved-pill" class="pill pill-green hidden">已保存</span> ' + ui.tip("MLDSA65 抗量子签名私钥", "Xray 2026 后量子签名私钥种子，仅需最前沿抗量子场景时开启。") + '</label>' +
        '            <div class="gh-input-group"><input id="xr-mldsa-seed" class="mono secret-masked" type="text" data-ui-masked="1" autocomplete="off" data-bwignore="true" data-1p-ignore="true" data-lpignore="true" spellcheck="false" placeholder="可选"><button type="button" class="gh-ig-btn" data-ui-eye="xr-mldsa-seed">显示</button><button id="xr-gen-mldsa" type="button" class="gh-ig-btn">生成 MLDSA65</button><button type="button" class="gh-ig-btn" data-ui-copy="xr-mldsa-seed">复制</button></div>' +
        '          </div>' +
        '          <div class="form-group">' +
        '            <label>MLDSA65 Verify (pqv)</label>' +
        '            <div class="gh-input-group"><input id="xr-mldsa-ver" class="mono" type="text"><button type="button" class="gh-ig-btn" data-ui-copy="xr-mldsa-ver">复制</button></div>' +
        '          </div>' +
        '          <div class="form-group">' +
        '            <label>VLESS Decryption (服务端) <span id="xr-vless-saved-pill" class="pill pill-green hidden">已保存</span> ' + ui.tip("VLESS 内层加密", "通过 xray vlessenc 生成，为载荷增加抗量子双重加密。") + '</label>' +
        '            <div class="gh-input-group"><input id="xr-decryption" class="mono secret-masked" type="text" data-ui-masked="1" autocomplete="off" data-bwignore="true" data-1p-ignore="true" data-lpignore="true" spellcheck="false" placeholder="none 或点击一键生成"><button type="button" class="gh-ig-btn" data-ui-eye="xr-decryption">显示</button><button id="xr-gen-vlessenc" type="button" class="gh-ig-btn">一键生成配对</button><button type="button" class="gh-ig-btn" data-ui-copy="xr-decryption">复制</button></div>' +
        '          </div>' +
        '          <div class="form-group">' +
        '            <label>VLESS Encryption (客户端分享)</label>' +
        '            <div class="gh-input-group"><input id="xr-encryption" class="mono" type="text" placeholder="none"><button type="button" class="gh-ig-btn" data-ui-copy="xr-encryption">复制</button></div>' +
        '          </div>' +
        '          <div class="form-group"><label>minClientVer</label><input id="xr-minver" type="text" placeholder="24.9.30"></div>' +
        '          <div class="form-group"><label>maxTimeDiff (毫秒)</label><input id="xr-maxdiff" type="number"></div>' +
        '          <div class="form-group"><label>limitFallbackUpload (bytes)</label><input id="xr-lim-up" type="number"></div>' +
        '          <div class="form-group"><label>limitFallbackDownload (bytes)</label><input id="xr-lim-dn" type="number"></div>' +
        '        </div>' +
        '        <div class="secret-box" style="margin-bottom:0;">' +
        '          <strong>Sniffing & Routing / Freedom 策略</strong>' +
        '          <div class="form-grid" style="margin-top:8px;">' +
        '            <div class="form-group"><label class="checkbox-row"><input id="xr-sniff-en" type="checkbox"> 启用 Sniffing (http/tls/quic)</label></div>' +
        '            <div class="form-group"><label class="checkbox-row"><input id="xr-sniff-ro" type="checkbox"> routeOnly (仅用于路由判定)</label></div>' +
        '            <div class="form-group"><label>routing.domainStrategy</label><select id="xr-r-strat"><option value="IPIfNonMatch">IPIfNonMatch</option><option value="AsIs">AsIs</option><option value="IPOnDemand">IPOnDemand</option></select></div>' +
        '            <div class="form-group"><label>Freedom domainStrategy</label><select id="xr-f-strat"><option value="AsIs">AsIs</option><option value="UseIP">UseIP</option><option value="UseIPv4">UseIPv4</option><option value="UseIPv6">UseIPv6</option></select></div>' +
        '          </div>' +
        '          <div class="btn-row">' +
        '            <label class="checkbox-row"><input id="xr-blk-priv" type="checkbox"> 黑洞屏蔽 geoip:private（防内网探测）</label>' +
        '            <label class="checkbox-row"><input id="xr-blk-ads" type="checkbox"> 黑洞屏蔽广告域名</label>' +
        '          </div>' +
        '        </div>' +
        '      </div>' +
        '    </details>' +
        '  </div>' +
        '</div>' +

        '<div class="card">' +
        '  <div class="card-header" style="flex-wrap:wrap;">' +
        '    <div><h3 class="card-title">Xray 多用户列表 ' + ui.tip("VLESS 用户管理", "RAW 协议下建议保留 xtls-rprx-vision；非 RAW 协议将自动清空 flow。") + '</h3><div class="card-sub">非 RAW 协议将自动清空 flow 字段</div></div>' +
        '    <button id="xr-add-user" class="btn btn-primary btn-sm" type="button">新增随机 UUID 用户</button>' +
        '  </div>' +
        '  <div class="card-body table-wrap">' +
        '    <table><thead><tr><th>UUID</th><th>Email 备注</th><th>Flow</th><th>Fingerprint</th><th>SpiderX</th><th>启用</th><th>操作</th></tr></thead><tbody id="xr-users-tbody"></tbody></table>' +
        '  </div>' +
        '</div>' +
        '</div>' +

        '<div class="sticky-save-bar">' +
        '  <div class="btn-row">' +
        '    <span id="xr-dirty-pill" class="pill pill-gray">已同步</span>' +
        '    <span class="form-hint" style="margin:0;">未点击保存前，所有草稿修改均不会影响正在运行的线上节点</span>' +
        '  </div>' +
        '  <div class="btn-row">' +
        '    <button id="xr-btn-restore" class="btn btn-ghost btn-sm" type="button">恢复已保存</button>' +
        '    <button id="xr-btn-clear" class="btn btn-danger-outline btn-sm" type="button">一键清空表单</button>' +
        '    <button id="xr-btn-preview" class="btn btn-ghost btn-sm" type="button">预览 config.json</button>' +
        '    <button id="xr-btn-links" class="btn btn-ghost btn-sm" type="button">分享链接 & 二维码</button>' +
        '    <button id="xr-btn-save" class="btn btn-primary btn-sm" type="button">校验并保存重载</button>' +
        '  </div>' +
        '</div>';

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
        if (!users.length) {
          tb.innerHTML = '<tr><td colspan="7" style="color:var(--muted);">暂无用户，点击右上角「新增随机 UUID 用户」或 <button type="button" id="xr-quick-user" class="btn btn-ghost btn-xs">一键生成首个用户</button></td></tr>';
          var qBtn = document.getElementById("xr-quick-user");
          if (qBtn) {
            qBtn.addEventListener("click", function () {
              document.getElementById("xr-add-user").click();
            });
          }
          return;
        }
        tb.innerHTML = users.map(function (u, idx) {
          return '<tr>' +
            '<td><div class="nodes-user-uuid-wrap"><input class="xu-uuid mono nodes-table-input nodes-input-uuid" data-i="' + idx + '" value="' + api.esc(u.uuid || "") + '"><button type="button" class="btn btn-ghost btn-xs xu-copy" data-i="' + idx + '">复制</button></div></td>' +
            '<td><input class="xu-email nodes-table-input nodes-input-email" data-i="' + idx + '" value="' + api.esc(u.email || "") + '"></td>' +
            '<td><input class="xu-flow mono nodes-table-input nodes-input-flow" data-i="' + idx + '" value="' + api.esc(u.flow || "") + '"></td>' +
            '<td><input class="xu-fp nodes-table-input nodes-input-fp" data-i="' + idx + '" value="' + api.esc(u.fingerprint || "chrome") + '"></td>' +
            '<td><input class="xu-spx nodes-table-input nodes-input-spx" data-i="' + idx + '" value="' + api.esc(u.spider_x || "/") + '"></td>' +
            '<td><input type="checkbox" class="xu-en" data-i="' + idx + '" ' + (u.enabled !== false ? "checked" : "") + '></td>' +
            '<td><button type="button" class="btn btn-danger-outline btn-xs xu-del" data-i="' + idx + '">删</button></td>' +
            '</tr>';
        }).join("");

        tb.querySelectorAll(".xu-copy").forEach(function (b) {
          b.addEventListener("click", function () {
            var idx = parseInt(b.getAttribute("data-i"), 10);
            var inp = tb.querySelector('.xu-uuid[data-i="' + idx + '"]');
            ui.copyText(inp ? inp.value : "", "已复制 UUID");
          });
        });
        tb.querySelectorAll(".xu-del").forEach(function (b) {
          b.addEventListener("click", function () {
            collectXrayUsersFromDOM();
            users.splice(parseInt(b.getAttribute("data-i"), 10), 1);
            renderXrayUsers();
            setDirtyState(true, "xr-dirty-pill");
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

      function applyXrayConfig(cfg, isCleared) {
        cfg = cfg || {};
        var xhttp = cfg.xhttp_config || {};
        var grpc = cfg.grpc_config || {};
        var sniff = cfg.sniffing || {};
        var routing = cfg.routing || {};

        document.getElementById("xr-enabled").checked = !!cfg.enabled;
        document.getElementById("xr-port").value = cfg.listen_port || 443;
        document.getElementById("xr-transport").value = cfg.transport || "raw";
        document.getElementById("xr-site-id").value = cfg.reality_target_site_id ? String(cfg.reality_target_site_id) : "";
        document.getElementById("xr-sni").value = Array.isArray(cfg.server_names) ? cfg.server_names.join(",") : "";
        document.getElementById("xr-sids").value = isCleared ? "" : (Array.isArray(cfg.short_ids) ? cfg.short_ids.join(",") : "");

        document.getElementById("xr-priv").value = cfg.private_key || "";
        document.getElementById("xr-priv").placeholder = (!isCleared && cfg.has_private_key && !cfg.private_key) ? "留空保持现有私钥" : "自动生成或点击右侧生成";
        document.getElementById("xr-priv-saved-pill").classList.toggle("hidden", isCleared || !cfg.has_private_key);
        document.getElementById("xr-pub").value = cfg.public_key || "";

        document.getElementById("xr-xh-mode").value = xhttp.mode || "auto";
        document.getElementById("xr-xh-path").value = isCleared ? "/xhttp" : (xhttp.path || "/xhttp");
        document.getElementById("xr-xh-host").value = xhttp.host || "";
        document.getElementById("xr-xh-pad").value = xhttp.x_padding_bytes || "";
        document.getElementById("xr-xh-maxpost").value = xhttp.sc_max_each_post_bytes || 0;
        document.getElementById("xr-xh-minint").value = xhttp.sc_min_posts_interval_ms || 0;

        document.getElementById("xr-gr-svc").value = isCleared ? "grpc" : (grpc.service_name || "grpc");
        document.getElementById("xr-gr-multi").checked = !!grpc.multi_mode;

        document.getElementById("xr-target").value = isCleared ? "" : (cfg.reality_target || "127.0.0.1:8443");
        document.getElementById("xr-xver").value = cfg.reality_xver || 0;
        document.getElementById("xr-empty-sni").checked = !!cfg.allow_empty_sni;

        document.getElementById("xr-mldsa-seed").value = cfg.mldsa65_seed || "";
        document.getElementById("xr-mldsa-saved-pill").classList.toggle("hidden", isCleared || !cfg.has_mldsa65_seed);
        document.getElementById("xr-mldsa-ver").value = cfg.mldsa65_verify || "";

        document.getElementById("xr-decryption").value = cfg.vless_decryption || "";
        document.getElementById("xr-decryption").placeholder = (!isCleared && cfg.has_vless_decryption && !cfg.vless_decryption) ? "已保存（留空保留）" : "none 或点击一键生成";
        document.getElementById("xr-vless-saved-pill").classList.toggle("hidden", isCleared || !cfg.has_vless_decryption);
        document.getElementById("xr-encryption").value = cfg.vless_encryption || "";

        document.getElementById("xr-minver").value = cfg.min_client_ver || "";
        document.getElementById("xr-maxdiff").value = cfg.max_time_diff || 0;
        document.getElementById("xr-lim-up").value = cfg.limit_fallback_upload || 0;
        document.getElementById("xr-lim-dn").value = cfg.limit_fallback_download || 0;

        document.getElementById("xr-sniff-en").checked = isCleared ? true : (sniff.enabled !== false);
        document.getElementById("xr-sniff-ro").checked = isCleared ? true : (sniff.route_only !== false);
        document.getElementById("xr-r-strat").value = routing.domain_strategy || "IPIfNonMatch";
        document.getElementById("xr-f-strat").value = cfg.freedom_domain_strategy || "AsIs";
        document.getElementById("xr-blk-priv").checked = !!routing.block_private;
        document.getElementById("xr-blk-ads").checked = !!routing.block_ads;

        users = deepClone(cfg.users || []);
        if (!Array.isArray(users)) users = [];
        lastAutoSNI = cfg.reality_target_site_id ? (siteDomainMap[String(cfg.reality_target_site_id)] || "") : "";
        syncTransportBoxes();
        renderXrayUsers();
      }

      applyXrayConfig(savedSnapshot, false);
      bindStoreLinks(body);
      bindDirtyWatchers(document.getElementById("xr-form-root"), "xr-dirty-pill");

      // Preset mode toggles external target dropdown
      var presetTargetMode = document.getElementById("xr-preset-target-mode");
      var presetExtSel = document.getElementById("xr-preset-ext");
      function syncPresetExtVisible() {
        presetExtSel.classList.toggle("hidden", presetTargetMode.value !== "external");
      }
      presetTargetMode.addEventListener("change", syncPresetExtVisible);
      syncPresetExtVisible();

      document.getElementById("xr-btn-preset").addEventListener("click", async function () {
        var btn = document.getElementById("xr-btn-preset");
        ui.setButtonLoading(btn, true, "生成中...");
        try {
          var presetRes = await api.post("/api/nodes/xray/preset", {
            profile: document.getElementById("xr-preset-profile").value,
            target_mode: presetTargetMode.value,
            external_target: presetExtSel.value,
            enable_pq: document.getElementById("xr-preset-pq").checked
          });
          applyXrayConfig(presetRes.config || {}, false);
          renderPresetFeedback("xr-preset-feedback", presetRes.notes, presetRes.warnings, "");
          setDirtyState(true, "xr-dirty-pill");
          api.toast("已填入官方推荐配置草稿，请确认后点击底部保存生效", "success");
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          ui.setButtonLoading(btn, false);
        }
      });

      // Auto-generate X25519 keypair on first visit when empty
      if (!savedSnapshot.has_private_key && !savedSnapshot.public_key) {
        api.post("/api/nodes/xray/gen-keys", {}).then(function (ks) {
          var pEl = document.getElementById("xr-priv");
          var pubEl = document.getElementById("xr-pub");
          if (pEl && !pEl.value) pEl.value = ks.private_key || "";
          if (pubEl && !pubEl.value) pubEl.value = ks.public_key || "";
        }).catch(function () {});
      }

      document.getElementById("xr-transport").addEventListener("change", function () {
        collectXrayUsersFromDOM();
        syncTransportBoxes();
      });

      document.getElementById("xr-site-id").addEventListener("change", function () {
        var val = document.getElementById("xr-site-id").value;
        var sniInput = document.getElementById("xr-sni");
        if (val) {
          document.getElementById("xr-target").value = "127.0.0.1:8443";
          document.getElementById("xr-xver").value = "1";
          var dom = siteDomainMap[val] || "";
          var curSNI = sniInput.value.trim();
          if (dom && (curSNI === "" || curSNI === lastAutoSNI)) {
            sniInput.value = dom;
          }
          lastAutoSNI = dom;
        } else {
          document.getElementById("xr-xver").value = "0";
          lastAutoSNI = "";
        }
      });

      document.getElementById("xr-gen-sid").addEventListener("click", function () {
        var inp = document.getElementById("xr-sids");
        if (inp) {
          inp.value = ui.genSecret("hex16");
          setDirtyState(true, "xr-dirty-pill");
          api.toast("已生成 16 位随机 shortId", "success");
        }
      });

      document.getElementById("xr-gen-keys").addEventListener("click", async function () {
        var btn = document.getElementById("xr-gen-keys");
        ui.setButtonLoading(btn, true, "生成中...");
        try {
          var ks = await api.post("/api/nodes/xray/gen-keys", {});
          document.getElementById("xr-priv").value = ks.private_key;
          document.getElementById("xr-pub").value = ks.public_key;
          setDirtyState(true, "xr-dirty-pill");
          api.toast("已生成 X25519 密钥对", "success");
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          ui.setButtonLoading(btn, false);
        }
      });

      document.getElementById("xr-gen-mldsa").addEventListener("click", async function () {
        var btn = document.getElementById("xr-gen-mldsa");
        ui.setButtonLoading(btn, true, "生成中...");
        try {
          var ks = await api.post("/api/nodes/xray/gen-mldsa65", {});
          document.getElementById("xr-mldsa-seed").value = ks.seed;
          document.getElementById("xr-mldsa-ver").value = ks.verify;
          setDirtyState(true, "xr-dirty-pill");
          api.toast("已生成后量子 MLDSA65 密钥", "success");
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          ui.setButtonLoading(btn, false);
        }
      });

      document.getElementById("xr-gen-vlessenc").addEventListener("click", async function () {
        var btn = document.getElementById("xr-gen-vlessenc");
        ui.setButtonLoading(btn, true, "生成中...");
        try {
          var ks = await api.post("/api/nodes/xray/gen-vlessenc", {});
          document.getElementById("xr-decryption").value = ks.decryption || "";
          document.getElementById("xr-encryption").value = ks.encryption || "";
          setDirtyState(true, "xr-dirty-pill");
          api.toast("已调用 xray vlessenc 生成加密配对参数", "success");
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          ui.setButtonLoading(btn, false);
        }
      });

      document.getElementById("xr-add-user").addEventListener("click", async function () {
        collectXrayUsersFromDOM();
        var btn = document.getElementById("xr-add-user");
        ui.setButtonLoading(btn, true, "生成中...");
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
          setDirtyState(true, "xr-dirty-pill");
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          ui.setButtonLoading(btn, false);
        }
      });

      document.getElementById("xr-btn-restore").addEventListener("click", function () {
        applyXrayConfig(savedSnapshot, false);
        renderPresetFeedback("xr-preset-feedback", [], [], "");
        setDirtyState(false, "xr-dirty-pill");
        api.toast("已恢复为上次已保存配置");
      });

      document.getElementById("xr-btn-clear").addEventListener("click", async function () {
        var ok = await api.confirm(
          "一键清空当前表单",
          "仅清空当前页面表单与用户列表草稿，不会影响线上正在运行的节点或修改已保存配置。确定继续吗？",
          { okText: "确认清空表单", cancelText: "取消", variant: "danger" }
        );
        if (!ok) return;
        applyXrayConfig({
          enabled: false,
          listen_port: 443,
          transport: "raw",
          users: []
        }, true);
        renderPresetFeedback("xr-preset-feedback", [], [], "");
        setDirtyState(true, "xr-dirty-pill");
        api.toast("已清空表单草稿（未点击保存前不会影响线上节点）");
      });

      document.getElementById("xr-btn-save").addEventListener("click", async function () {
        var btn = document.getElementById("xr-btn-save");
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

        ui.setButtonLoading(btn, true, "保存校验中...");
        try {
          await api.put("/api/nodes/xray", payload);
          setDirtyState(false, "xr-dirty-pill");
          if (global.VpsApp && typeof global.VpsApp.refreshOverview === "function") {
            global.VpsApp.refreshOverview();
          }
          api.toast("Xray 配置已预校验并联动 Caddy 热重载", "success");
          renderXrayTab(body);
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          var liveBtn = document.getElementById("xr-btn-save");
          if (liveBtn) ui.setButtonLoading(liveBtn, false);
        }
      });

      document.getElementById("xr-btn-preview").addEventListener("click", async function () {
        var btn = document.getElementById("xr-btn-preview");
        ui.setButtonLoading(btn, true, "加载中...");
        try {
          var r = await api.get("/api/nodes/xray/preview");
          ui.openModal("nodes-modal-host", "Xray config.json 预览", '<pre class="terminal-box">' + api.esc(r.config_json) + '</pre>', "", 760);
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          ui.setButtonLoading(btn, false);
        }
      });

      document.getElementById("xr-btn-links").addEventListener("click", async function () {
        var btn = document.getElementById("xr-btn-links");
        ui.setButtonLoading(btn, true, "生成中...");
        try {
          var r = await api.get("/api/nodes/xray/links");
          openLinksModal("VLESS Reality 分享链接", "/api/nodes/xray/links", r);
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          ui.setButtonLoading(btn, false);
        }
      });
    } catch (err) {
      body.innerHTML = '<div class="card"><div class="card-body" style="color:var(--danger);">加载失败: ' + api.esc(err.message) + '</div></div>';
    }
  }

  // ==================== TAB 2: HYSTERIA 2 2026 ====================
  async function renderHy2Tab(body) {
    setDirtyState(false);
    body.innerHTML = '<div class="card"><div class="card-body">加载 Hysteria 2 配置中...</div></div>';
    try {
      var res = await api.get("/api/nodes/hysteria");
      var savedSnapshot = deepClone(res.config || {});
      var certs = res.certs || [];
      var users = deepClone(savedSnapshot.users || []);
      if (!Array.isArray(users)) users = [];

      var validCerts = certs.filter(function (c) { return c && c.cert_exists; }).sort(function (a, b) {
        return Number(b.days_remaining || 0) - Number(a.days_remaining || 0);
      });

      var certOpts = '<option value="">请选择已签证书域名</option>' + certs.map(function (c) {
        var suffix = c.cert_exists ? (" (剩余 " + c.days_remaining + " 天)") : " (未签发)";
        return '<option value="' + api.esc(c.domain) + '">' + api.esc(c.domain + suffix) + '</option>';
      }).join("");

      var presetCertOpts = '<option value="">自动选择最长有效期证书</option>' + validCerts.map(function (c) {
        return '<option value="' + api.esc(c.domain) + '">' + api.esc(c.domain + " (剩余 " + c.days_remaining + " 天)") + '</option>';
      }).join("");

      body.innerHTML =
        renderUninstalledBanner(res.hysteria_installed, "Hysteria 2", "当前尚未安装 Hysteria 2 核心，您可以先预览或准备配置草稿，安装核心后即可保存并启动服务。") +
        '<div class="preset-banner" data-ignore-dirty="1">' +
        '  <div class="nodes-preset-head">' +
        '    <div>' +
        '      <div class="preset-banner-title">官方强抗审查一键配置（只填充草稿，不直接写库或重启）</div>' +
        '      <div class="preset-banner-desc">自动配置 UDP 443 + 万端口跳跃 + Salamander 混淆 + BBR + 2:5 合规 QUIC 窗口 + 防内网 ACL</div>' +
        '    </div>' +
        '  </div>' +
        '  <div class="nodes-preset-controls">' +
        '    <select id="hy-preset-cert" class="nodes-preset-select" aria-label="预设证书">' + presetCertOpts + '</select>' +
        '    <select id="hy-preset-auth" class="nodes-preset-select" aria-label="预设认证模式">' +
        '      <option value="userpass">userpass (多用户 · 推荐)</option>' +
        '      <option value="password">password (单密码)</option>' +
        '    </select>' +
        '    <button id="hy-btn-preset" type="button" class="btn btn-accent btn-sm">一键填入官方推荐配置</button>' +
        '  </div>' +
        '  <div id="hy-preset-feedback" class="nodes-preset-feedback hidden"></div>' +
        '</div>' +

        '<div id="hy-form-root">' +
        '<div class="card" style="margin-bottom:16px;">' +
        '  <div class="card-header" style="flex-wrap:wrap;">' +
        '    <div><h2 class="card-title">Hysteria 2 (2026)</h2><div class="card-sub">UDP :443 + 端口跳跃 · 严格禁止 listenHTTP/HTTPS 以保护 Xray TCP 443</div></div>' +
        '  </div>' +
        '  <div class="card-body">' +
        '    <div class="gh-section-title"><span>常用基础配置</span><span class="pill pill-green">推荐默认</span></div>' +
        '    <div class="form-grid">' +
        '      <div class="form-group">' +
        '        <label>服务开关 ' + ui.tip("启用 Hysteria 2", "基于 QUIC/UDP 的高速抗丢包代理服务，高丢包跨境线路提速显著。") + '</label>' +
        '        <label class="checkbox-row"><input id="hy-en" type="checkbox"> 启用 Hysteria 2 服务</label>' +
        '      </div>' +
        '      <div class="form-group"><label>UDP 监听端口 ' + ui.tip("UDP 主监听端口", "默认 UDP 443，伪装为正常 HTTP/3 网站流量。") + '</label><input id="hy-port" type="number" min="1" max="65535" value="443"></div>' +
        '      <div class="form-group"><label>端口跳跃范围 ' + ui.tip("UDP 端口跳跃", "如 20000-30000，绕过运营商对单端口 UDP 的 QOS 限速。") + '</label><input id="hy-hop" type="text" placeholder="20000-30000"></div>' +
        '      <div class="form-group"><label>绑定证书域名 ' + ui.tip("TLS 证书域名", "使用正规 CA 证书可让客户端开启严格校验，彻底杜绝自签指纹。") + '</label><select id="hy-cert">' + certOpts + '</select></div>' +
        '      <div class="form-group"><label>认证模式 (auth.type) ' + ui.tip("认证模式", "userpass 支持多账号独立管理（推荐）；password 为全局单密码。") + '</label><select id="hy-auth"><option value="userpass">userpass (多用户 · 推荐)</option><option value="password">password (单密码)</option></select></div>' +
        '      <div id="hy-pwd-wrap" class="form-group"><label>全局单密码 (auth.password) <span id="hy-pwd-saved-pill" class="pill pill-green hidden">已保存</span> ' + ui.tip("全局单密码", "仅在 password 模式下生效；使用 URL 安全字符避免破坏分享链接。") + '</label>' + ui.secretField({ id: "hy-pwd", genProfile: "urlsafe", genLabel: "一键生成强密码", placeholder: "28位 URL 安全随机密码" }) + '</div>' +
        '    </div>' +

        '    <details class="advanced-fold">' +
        '      <summary>高级参数（Salamander 混淆、上下行限速、伪装、QUIC 窗口、无状态重置与流量监控密钥）</summary>' +
        '      <div class="advanced-fold-body">' +
        '        <div class="form-grid">' +
        '          <div class="form-group"><label>tls.sniGuard</label><select id="hy-sni-guard"><option value="dns-san">dns-san</option><option value="strict">strict</option><option value="disable">disable</option></select></div>' +
        '          <div class="form-group"><label>混淆类型 (obfs.type) ' + ui.tip("数据包混淆", "salamander 对 QUIC 包头加密混淆，对抗 UDP 特征阻断。") + '</label><select id="hy-obfs"><option value="none">none (无混淆)</option><option value="salamander">salamander (推荐)</option><option value="gecko">gecko</option></select></div>' +
        '          <div class="form-group"><label>混淆密码 <span id="hy-obfs-saved-pill" class="pill pill-green hidden">已保存</span></label>' + ui.secretField({ id: "hy-obfs-pwd", genProfile: "urlsafe", genLabel: "生成强密码", placeholder: "salamander/gecko 必填" }) + '</div>' +
        '          <div class="form-group"><label>Gecko maxPacketSize</label><input id="hy-obfs-pkt" type="number"></div>' +
        '          <div class="form-group"><label>上行带宽 (bandwidth.up)</label><input id="hy-bw-up" type="text" placeholder="100 mbps"></div>' +
        '          <div class="form-group"><label>下行带宽 (bandwidth.down)</label><input id="hy-bw-dn" type="text" placeholder="500 mbps"></div>' +
        '          <div class="form-group"><label>伪装模式 (masquerade)</label><select id="hy-masq"><option value="proxy">proxy (反向代理)</option><option value="file">file (静态目录)</option><option value="string">string (固定响应)</option><option value="none">none</option></select></div>' +
        '          <div class="form-group"><label>伪装目标值</label><input id="hy-masq-val" type="text"></div>' +
        '          <div class="form-group"><label>拥塞控制 (congestion.type)</label><select id="hy-cong"><option value="bbr">bbr</option><option value="reno">reno</option></select></div>' +
        '          <div class="form-group"><label>BBR Profile</label><select id="hy-bbr-prof"><option value="standard">standard</option><option value="conservative">conservative</option><option value="aggressive">aggressive</option></select></div>' +
        '          <div class="form-group"><label>Outbounds direct.mode</label><select id="hy-dir-mode"><option value="auto">auto</option><option value="64">64</option><option value="46">46</option><option value="6">6</option><option value="4">4</option></select></div>' +
        '          <div class="form-group"><label>udpIdleTimeout</label><input id="hy-udp-to" type="text"></div>' +
        '          <div class="form-group"><label>TrafficStats API Secret ' + ui.tip("本地流量统计密钥", "配合 trafficStats (127.0.0.1) 使用的 Bearer 校验密钥，防止本机其他进程读取节点实时流量。") + '</label>' + ui.secretField({ id: "hy-stats-secret", genProfile: "urlsafe", genLabel: "生成", placeholder: "127.0.0.1 TrafficStats API 密钥" }) + '</div>' +
        '          <div class="form-group"><label>QUIC 无状态重置保护 ' + ui.tip("禁用 Stateless Reset", "开启后禁止服务端发送 QUIC 无状态重置包，减少被动探针特征指纹。") + '</label><label class="checkbox-row" style="margin-top:6px;"><input id="hy-dis-reset" type="checkbox"> 禁用 QUIC 无状态重置 (disableStatelessReset)</label></div>' +
        '        </div>' +
        '        <div class="secret-box">' +
        '          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;"><strong>QUIC 接收窗口调优（强制 2:5 流/连接比例） ' + ui.tip("QUIC 流量控制窗口", "必须满足 Conn >= 2.5 * Stream。") + '</strong><button id="hy-scale-quic" type="button" class="btn btn-ghost btn-xs">按 2:5 自动换算 Conn 窗口</button></div>' +
        '          <div class="form-grid" style="margin-top:8px;">' +
        '            <div class="form-group"><label>initStreamReceiveWindow</label><input id="hy-q-is" type="number"></div>' +
        '            <div class="form-group"><label>initConnReceiveWindow</label><input id="hy-q-ic" type="number"></div>' +
        '            <div class="form-group"><label>maxStreamReceiveWindow</label><input id="hy-q-ms" type="number"></div>' +
        '            <div class="form-group"><label>maxConnReceiveWindow</label><input id="hy-q-mc" type="number"></div>' +
        '            <div class="form-group"><label>maxIdleTimeout</label><input id="hy-q-idle" type="text"></div>' +
        '            <div class="form-group"><label>maxIncomingStreams</label><input id="hy-q-strm" type="number"></div>' +
        '          </div>' +
        '          <div class="btn-row" style="gap:14px;">' +
        '            <label class="checkbox-row"><input id="hy-sniff-en" type="checkbox"> Sniff</label>' +
        '            <label class="checkbox-row"><input id="hy-speed" type="checkbox"> speedTest</label>' +
        '            <label class="checkbox-row"><input id="hy-stats" type="checkbox"> trafficStats (127.0.0.1)</label>' +
        '            <label class="checkbox-row"><input id="hy-ign-bw" type="checkbox"> ignoreClientBandwidth</label>' +
        '            <label class="checkbox-row"><input id="hy-dis-udp" type="checkbox"> disableUDP</label>' +
        '          </div>' +
        '        </div>' +
        '        <div class="form-group" style="margin-bottom:0;"><label>ACL inline 规则（每行一条）</label><textarea id="hy-acl" rows="3" placeholder="reject(10.0.0.0/8)"></textarea></div>' +
        '      </div>' +
        '    </details>' +
        '  </div>' +
        '</div>' +

        '<div id="hy-users-card" class="card">' +
        '  <div class="card-header" style="flex-wrap:wrap;">' +
        '    <div><h3 class="card-title">Hysteria 2 userpass 多用户列表 <span id="hy-users-mode-badge" class="pill pill-blue">当前生效</span></h3><div class="card-sub">自动使用 URL 安全字符集 [A-Za-z0-9_-] 避免破坏分享链接</div></div>' +
        '    <button id="hy-add-user" class="btn btn-primary btn-sm" type="button">新增用户（自动生成强密码）</button>' +
        '  </div>' +
        '  <div class="card-body table-wrap"><table><thead><tr><th>用户名</th><th>密码（URL 安全强密码）</th><th>启用</th><th>操作</th></tr></thead><tbody id="hy-users-tbody"></tbody></table></div>' +
        '</div>' +
        '</div>' +

        '<div class="sticky-save-bar">' +
        '  <div class="btn-row">' +
        '    <span id="hy-dirty-pill" class="pill pill-gray">已同步</span>' +
        '    <span class="form-hint" style="margin:0;">未点击保存前，所有草稿修改均不会影响正在运行的线上节点</span>' +
        '  </div>' +
        '  <div class="btn-row">' +
        '    <button id="hy-btn-restore" class="btn btn-ghost btn-sm" type="button">恢复已保存</button>' +
        '    <button id="hy-btn-clear" class="btn btn-danger-outline btn-sm" type="button">一键清空表单</button>' +
        '    <button id="hy-btn-preview" class="btn btn-ghost btn-sm" type="button">预览 config.yaml</button>' +
        '    <button id="hy-btn-links" class="btn btn-ghost btn-sm" type="button">分享链接 & 二维码</button>' +
        '    <button id="hy-btn-save" class="btn btn-primary btn-sm" type="button">保存并重启 Hy2</button>' +
        '  </div>' +
        '</div>';

      function syncHyAuthModeUI() {
        var mode = document.getElementById("hy-auth").value;
        var pwdWrap = document.getElementById("hy-pwd-wrap");
        var usersCard = document.getElementById("hy-users-card");
        var usersBadge = document.getElementById("hy-users-mode-badge");
        var isUserpass = mode === "userpass";

        if (pwdWrap) {
          pwdWrap.classList.toggle("hidden", isUserpass);
          pwdWrap.classList.toggle("hy-auth-highlight", !isUserpass);
        }
        if (usersCard) {
          usersCard.classList.toggle("hy-auth-highlight", isUserpass);
          usersCard.classList.toggle("hy-auth-muted", !isUserpass);
        }
        if (usersBadge) {
          usersBadge.className = "pill " + (isUserpass ? "pill-blue" : "pill-gray");
          usersBadge.textContent = isUserpass ? "当前生效" : "单密码模式下暂不生效";
        }
      }

      function renderHyUsers() {
        var tb = document.getElementById("hy-users-tbody");
        if (!tb) return;
        tb.innerHTML = users.map(function (u, i) {
          var pid = "hu-pwd-" + i;
          return '<tr>' +
            '<td><input class="hu-name nodes-table-input nodes-input-email" value="' + api.esc(u.username || "") + '"></td>' +
            '<td><div class="gh-input-group nodes-hy-pwd-group">' +
            '  <input id="' + pid + '" class="hu-pwd mono' + (u.password ? "" : " secret-masked") + '" type="text" data-ui-masked="1" autocomplete="off" data-bwignore="true" data-1p-ignore="true" data-lpignore="true" spellcheck="false" placeholder="' + (u.has_password ? "已加密保存（留空保留）" : "输入或生成密码") + '" value="' + api.esc(u.password || "") + '">' +
            '  <button type="button" class="gh-ig-btn" data-ui-eye="' + pid + '">' + (u.password ? "隐藏" : "显示") + '</button>' +
            '  <button type="button" class="gh-ig-btn hu-regen" data-i="' + i + '">生成</button>' +
            '  <button type="button" class="gh-ig-btn" data-ui-copy="' + pid + '">复制</button>' +
            '</div></td>' +
            '<td><input type="checkbox" class="hu-en" ' + (u.enabled !== false ? "checked" : "") + '></td>' +
            '<td><button type="button" class="btn btn-danger-outline btn-xs hu-del" data-i="' + i + '">删</button></td>' +
            '</tr>';
        }).join("") || '<tr><td colspan="4" style="color:var(--muted);">暂无 userpass 用户，点击右上角「新增用户」自动生成。</td></tr>';

        tb.querySelectorAll(".hu-regen").forEach(function (b) {
          b.addEventListener("click", function () {
            var idx = parseInt(b.getAttribute("data-i"), 10);
            var inp = document.getElementById("hu-pwd-" + idx);
            if (inp) {
              inp.value = ui.genSecret("urlsafe");
              inp.type = "text";
              inp.classList.remove("secret-masked");
              var eye = inp.parentNode ? inp.parentNode.querySelector("[data-ui-eye]") : null;
              if (eye) eye.textContent = "隐藏";
              setDirtyState(true, "hy-dirty-pill");
              api.toast("已生成 28 位 URL 安全强密码", "success");
            }
          });
        });
        tb.querySelectorAll(".hu-del").forEach(function (b) {
          b.addEventListener("click", function () {
            collectHyUsers();
            users.splice(parseInt(b.getAttribute("data-i"), 10), 1);
            renderHyUsers();
            setDirtyState(true, "hy-dirty-pill");
          });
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

      function applyHyConfig(cfg, isCleared) {
        cfg = cfg || {};
        var masq = cfg.masquerade || {};
        var obfs = cfg.obfs_params || {};
        var bw = cfg.bandwidth || {};
        var cong = cfg.congestion || {};
        var quic = cfg.quic || {};
        var sniff = cfg.sniff || {};

        document.getElementById("hy-en").checked = !!cfg.enabled;
        document.getElementById("hy-port").value = cfg.listen_port || 443;
        document.getElementById("hy-hop").value = cfg.hop_ports || "";
        document.getElementById("hy-cert").value = cfg.cert_domain || "";
        document.getElementById("hy-auth").value = cfg.auth_mode || "userpass";

        document.getElementById("hy-pwd").value = cfg.password || "";
        document.getElementById("hy-pwd").placeholder = (!isCleared && cfg.has_password && !cfg.password) ? "已加密保存（留空保留）" : "28位 URL 安全随机密码";
        document.getElementById("hy-pwd-saved-pill").classList.toggle("hidden", isCleared || !cfg.has_password);

        document.getElementById("hy-sni-guard").value = cfg.sni_guard || "dns-san";
        document.getElementById("hy-obfs").value = cfg.obfs_type || "none";
        document.getElementById("hy-obfs-pwd").value = obfs.password || "";
        document.getElementById("hy-obfs-pwd").placeholder = (!isCleared && obfs.has_password && !obfs.password) ? "已加密保存（留空保留）" : "salamander/gecko 必填";
        document.getElementById("hy-obfs-saved-pill").classList.toggle("hidden", isCleared || !obfs.has_password);
        document.getElementById("hy-obfs-pkt").value = obfs.max_packet_size || 0;

        document.getElementById("hy-bw-up").value = bw.up || "";
        document.getElementById("hy-bw-dn").value = bw.down || "";
        document.getElementById("hy-masq").value = masq.type || "proxy";
        document.getElementById("hy-masq-val").value = isCleared ? "" : (masq.proxy_url || masq.file_dir || masq.string_content || "https://news.ycombinator.com");
        document.getElementById("hy-cong").value = cong.type || "bbr";
        document.getElementById("hy-bbr-prof").value = cong.bbr_profile || "standard";
        document.getElementById("hy-dir-mode").value = cfg.direct_mode || "auto";
        document.getElementById("hy-udp-to").value = isCleared ? "60s" : (cfg.udp_idle_timeout || "60s");

        document.getElementById("hy-stats-secret").value = cfg.traffic_stats_secret || "";
        document.getElementById("hy-dis-reset").checked = !!cfg.disable_stateless_reset;

        document.getElementById("hy-q-is").value = quic.init_stream_receive_window || 8388608;
        document.getElementById("hy-q-ic").value = quic.init_conn_receive_window || 20971520;
        document.getElementById("hy-q-ms").value = quic.max_stream_receive_window || 8388608;
        document.getElementById("hy-q-mc").value = quic.max_conn_receive_window || 20971520;
        document.getElementById("hy-q-idle").value = quic.max_idle_timeout || "30s";
        document.getElementById("hy-q-strm").value = quic.max_incoming_streams || 1024;

        document.getElementById("hy-sniff-en").checked = isCleared ? true : (sniff.enable !== false);
        document.getElementById("hy-speed").checked = !!cfg.speed_test;
        document.getElementById("hy-stats").checked = !!cfg.traffic_stats_enabled;
        document.getElementById("hy-ign-bw").checked = !!bw.ignore_client_bandwidth;
        document.getElementById("hy-dis-udp").checked = !!cfg.disable_udp;
        document.getElementById("hy-acl").value = cfg.acl_rules_text || "";

        users = deepClone(cfg.users || []);
        if (!Array.isArray(users)) users = [];
        syncHyAuthModeUI();
        renderHyUsers();
      }

      applyHyConfig(savedSnapshot, false);
      bindStoreLinks(body);
      bindDirtyWatchers(document.getElementById("hy-form-root"), "hy-dirty-pill");

      document.getElementById("hy-auth").addEventListener("change", syncHyAuthModeUI);

      document.getElementById("hy-btn-preset").addEventListener("click", async function () {
        var btn = document.getElementById("hy-btn-preset");
        ui.setButtonLoading(btn, true, "生成中...");
        try {
          var presetRes = await api.post("/api/nodes/hysteria/preset", {
            cert_domain: document.getElementById("hy-preset-cert").value,
            auth_mode: document.getElementById("hy-preset-auth").value
          });
          applyHyConfig(presetRes.config || {}, false);
          var certBtn = presetRes.has_valid_cert === false
            ? '<button type="button" class="btn btn-primary btn-sm" data-nodes-go="sites" data-nodes-sub="certs">前往签发证书</button>'
            : "";
          renderPresetFeedback("hy-preset-feedback", presetRes.notes, presetRes.warnings, certBtn);
          setDirtyState(true, "hy-dirty-pill");
          api.toast("已填入官方推荐配置草稿，确认后点击底部保存生效", "success");
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          ui.setButtonLoading(btn, false);
        }
      });

      document.getElementById("hy-add-user").addEventListener("click", function () {
        collectHyUsers();
        users.push({ username: "user" + (users.length + 1), password: ui.genSecret("urlsafe"), enabled: true });
        renderHyUsers();
        setDirtyState(true, "hy-dirty-pill");
      });

      document.getElementById("hy-scale-quic").addEventListener("click", async function () {
        var btn = document.getElementById("hy-scale-quic");
        ui.setButtonLoading(btn, true, "换算中...");
        try {
          var r = await api.post("/api/nodes/hysteria/scale-quic", {
            init_stream: parseInt(document.getElementById("hy-q-is").value, 10) || 0,
            max_stream: parseInt(document.getElementById("hy-q-ms").value, 10) || 0
          });
          document.getElementById("hy-q-ic").value = r.init_conn;
          document.getElementById("hy-q-mc").value = r.max_conn;
          setDirtyState(true, "hy-dirty-pill");
          api.toast("已按 2:5 比例自动填充 Conn 接收窗口", "success");
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          ui.setButtonLoading(btn, false);
        }
      });

      document.getElementById("hy-btn-restore").addEventListener("click", function () {
        applyHyConfig(savedSnapshot, false);
        renderPresetFeedback("hy-preset-feedback", [], [], "");
        setDirtyState(false, "hy-dirty-pill");
        api.toast("已恢复为上次已保存配置");
      });

      document.getElementById("hy-btn-clear").addEventListener("click", async function () {
        var ok = await api.confirm(
          "一键清空当前表单",
          "仅清空当前页面表单与用户草稿，不会影响线上正在运行的 Hysteria 2 服务或修改已保存配置。确定继续吗？",
          { okText: "确认清空表单", cancelText: "取消", variant: "danger" }
        );
        if (!ok) return;
        applyHyConfig({
          enabled: false,
          listen_port: 443,
          auth_mode: "userpass",
          obfs_type: "none",
          masquerade: { type: "none" },
          users: []
        }, true);
        renderPresetFeedback("hy-preset-feedback", [], [], "");
        setDirtyState(true, "hy-dirty-pill");
        api.toast("已清空表单草稿（未点击保存前不会影响线上节点）");
      });

      document.getElementById("hy-btn-save").addEventListener("click", async function () {
        var btn = document.getElementById("hy-btn-save");
        var mt = document.getElementById("hy-masq").value;
        var mv = document.getElementById("hy-masq-val").value.trim();
        var masqObj = { type: mt, proxy_rewrite_host: true };
        if (mt === "proxy") masqObj.proxy_url = mv;
        if (mt === "file") masqObj.file_dir = mv;
        if (mt === "string") masqObj.string_content = mv;

        ui.setButtonLoading(btn, true, "保存重启中...");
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
            traffic_stats_secret: document.getElementById("hy-stats-secret").value.trim(),
            disable_stateless_reset: document.getElementById("hy-dis-reset").checked,
            udp_idle_timeout: document.getElementById("hy-udp-to").value.trim(),
            disable_udp: document.getElementById("hy-dis-udp").checked,
            users: collectHyUsers()
          });
          setDirtyState(false, "hy-dirty-pill");
          if (global.VpsApp && typeof global.VpsApp.refreshOverview === "function") {
            global.VpsApp.refreshOverview();
          }
          api.toast("Hysteria 2 配置已保存并同步端口跳跃规则", "success");
          renderHy2Tab(body);
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          var liveBtn = document.getElementById("hy-btn-save");
          if (liveBtn) ui.setButtonLoading(liveBtn, false);
        }
      });

      document.getElementById("hy-btn-preview").addEventListener("click", async function () {
        var btn = document.getElementById("hy-btn-preview");
        ui.setButtonLoading(btn, true, "加载中...");
        try {
          var r = await api.get("/api/nodes/hysteria/preview");
          ui.openModal("nodes-modal-host", "Hysteria 2 config.yaml 预览", '<pre class="terminal-box">' + api.esc(r.config_yaml) + '</pre>', "", 760);
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          ui.setButtonLoading(btn, false);
        }
      });

      document.getElementById("hy-btn-links").addEventListener("click", async function () {
        var btn = document.getElementById("hy-btn-links");
        ui.setButtonLoading(btn, true, "生成中...");
        try {
          var r = await api.get("/api/nodes/hysteria/links");
          openLinksModal("Hysteria 2 分享链接", "/api/nodes/hysteria/links", r);
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          ui.setButtonLoading(btn, false);
        }
      });
    } catch (err) {
      body.innerHTML = '<div class="card"><div class="card-body" style="color:var(--danger);">加载失败: ' + api.esc(err.message) + '</div></div>';
    }
  }

  // ==================== TAB 3: DAE TRANSPARENT PROXY ====================
  async function renderDaeTab(body) {
    setDirtyState(false);
    body.innerHTML = '<div class="card"><div class="card-body">加载 dae 透明分流配置中...</div></div>';
    try {
      var res = await api.get("/api/nodes/dae");
      var cidrsRes = await api.get("/api/nodes/dae/cdn-cidrs");
      var cfg = res.config || {};
      var ifaces = res.interfaces || [];
      var nodes = cfg.nodes || [];
      var cidrs = cidrsRes.cidrs || [];
      var svcStatus = res.service_status || {};
      var activeState = String(svcStatus.active_state || "").toLowerCase();
      var isDaeRunning = activeState === "active";
      var needStartHint = !!cfg.enabled && !isDaeRunning;
      var daePillCls = needStartHint ? "pill-amber" : "pill-gray";
      var daePillText = needStartHint
        ? "配置已启用但服务未运行，请点右侧「校验 (0600) 并重载」启动"
        : "已同步";

      var curWan = cfg.wan_interface || "auto";
      var wanOpts = '<option value="auto">auto (自动探测 · 推荐)</option>';
      var seenWan = { auto: true };
      ifaces.forEach(function (ifi) {
        seenWan[ifi.name] = true;
        var desc = [ifi.ipv4 || "", ifi.is_default ? "默认出口" : ""].filter(Boolean).join(" · ");
        wanOpts += '<option value="' + api.esc(ifi.name) + '">' + api.esc(ifi.name + (desc ? " (" + desc + ")" : "")) + '</option>';
      });
      if (!seenWan[curWan]) {
        wanOpts += '<option value="' + api.esc(curWan) + '">' + api.esc(curWan) + ' (当前配置)</option>';
      }

      body.innerHTML =
        renderUninstalledBanner(res.dae_installed, "dae", "当前尚未安装 dae 核心，请先前往软件商店安装后再启用内核级透明分流。") +
        '<div id="dae-form-root">' +
        '<div class="card" style="margin-bottom:16px;">' +
        '  <div class="card-header" style="flex-wrap:wrap;">' +
        '    <div><h2 class="card-title">dae 透明分流 · GCP e2-micro 防 CDN 扣费</h2><div class="card-sub">纯 Go 原生编译 /usr/local/share/dae/geoip.dat · 自动合成防失联 must_direct（TCP: ' + api.esc(cfg.auto_must_direct_tcp_ports) + ' | UDP: ' + api.esc(cfg.auto_must_direct_udp_ports) + '）</div></div>' +
        '    <div class="btn-row">' +
        '      <span id="dae-svc-status-pill" class="pill ' + (isDaeRunning ? "pill-green" : "pill-gray") + '">宿主机服务：' + (isDaeRunning ? "运行中" : "未运行") + '</span>' +
        '      <button id="dae-gcp-preset" class="btn btn-ghost btn-sm" type="button">GCP 防 CDN 一键预设</button>' +
        '    </div>' +
        '  </div>' +
        '  <div class="card-body">' +
        '    <div class="gh-notice">' +
        '      <strong>3 步上手说明：</strong>' +
        '      ① <strong>何时开启</strong>：仅当本机（如 GCP e2-micro）需要把宿主机出站访问 Cloudflare/Fastly CDN 的流量转发给外部代理以防高额流量扣费时开启；' +
        '      ② <strong>先加出口节点</strong>：在下方「出口节点 / 订阅」至少添加并启用一个可用代理节点；' +
        '      ③ <strong>防失联保护</strong>：系统已自动对 SSH、控制面板及本机回入流量合成 <code>must_direct</code> 放行，启用后不会失联。' +
        '    </div>' +
        '    <div class="gh-section-title"><span>常用基础配置</span><span class="pill pill-green">推荐默认</span></div>' +
        '    <div class="form-grid">' +
        '      <div class="form-group">' +
        '        <label>透明分流开关 ' + ui.tip("启用 dae 内核分流", "通过 eBPF 在宿主机网卡级别透明接管指定出站流量（需内核 >= 5.8 且开启 BTF）。") + '</label>' +
        '        <label class="checkbox-row"><input id="dae-en" type="checkbox" ' + (cfg.enabled ? "checked" : "") + '> 启用 dae 透明分流</label>' +
        '      </div>' +
        '      <div class="form-group">' +
        '        <label>绑定出站网卡 (wan_interface) ' + ui.tip("宿主机出口网卡", "指定 dae 挂载 eBPF 的公网网卡，一般选 auto 即可。") + '</label>' +
        '        <select id="dae-wan">' + wanOpts + '</select>' +
        '      </div>' +
        '    </div>' +
        '    <details class="advanced-fold">' +
        '      <summary>高级参数（选路策略、DNS 上游、内核参数与自定义直连/代理规则）</summary>' +
        '      <div class="advanced-fold-body">' +
        '        <div class="form-grid">' +
        '          <div class="form-group"><label>Group 选路策略</label><select id="dae-policy"><option value="min_moving_avg">min_moving_avg (移动平均最低延迟 · 推荐)</option><option value="min">min (最低延迟)</option><option value="random">random (随机)</option></select></div>' +
        '          <div class="form-group"><label>DNS 上游 (dns_upstream)</label><input id="dae-dns" type="text" value="' + api.esc(cfg.dns_upstream || "tcp+udp://8.8.8.8:53") + '"></div>' +
        '        </div>' +
        '        <div class="btn-row" style="gap:14px;margin-bottom:12px;">' +
        '          <label class="checkbox-row"><input id="dae-tpp" type="checkbox" ' + (cfg.tproxy_port_protect !== false ? "checked" : "") + '> tproxy_port_protect</label>' +
        '          <label class="checkbox-row"><input id="dae-ackp" type="checkbox" ' + (cfg.auto_config_kernel_param !== false ? "checked" : "") + '> auto_config_kernel_parameter</label>' +
        '          <label class="checkbox-row"><input id="dae-insec" type="checkbox" ' + (cfg.allow_insecure ? "checked" : "") + '> allow_insecure</label>' +
        '          <label class="checkbox-row"><input id="dae-probe-en" type="checkbox" ' + (cfg.probe_alert_enabled !== false ? "checked" : "") + '> 全部节点不可用时发 SMTP 告警</label>' +
        '        </div>' +
        '        <div class="form-grid">' +
        '          <div class="form-group" style="margin-bottom:0;"><label>附加直连规则（可选）</label><textarea id="dae-ex-dir" rows="2">' + api.esc(cfg.extra_direct_rules || "") + '</textarea></div>' +
        '          <div class="form-group" style="margin-bottom:0;"><label>附加走代理规则（可选）</label><textarea id="dae-ex-prx" rows="2">' + api.esc(cfg.extra_proxy_rules || "") + '</textarea></div>' +
        '        </div>' +
        '      </div>' +
        '    </details>' +
        '  </div>' +
        '</div>' +
        '</div>' +

        '<div class="grid-2">' +
        '  <div class="card nodes-dae-card">' +
        '    <div class="card-header" style="flex-wrap:wrap;">' +
        '      <div><h3 class="card-title">出口节点 / 订阅</h3><div class="card-sub">用于转发命中的 CDN 出站流量</div></div>' +
        '      <div class="btn-row"><button id="dae-probe-btn" class="btn btn-ghost btn-sm" type="button">立即探活</button><button id="dae-add-node" class="btn btn-primary btn-sm" type="button">添加</button></div>' +
        '    </div>' +
        '    <div class="card-body table-wrap nodes-dae-table-wrap"><table><thead><tr><th>名称</th><th>类型</th><th>探活</th><th>操作</th></tr></thead><tbody>' +
        (nodes.map(function (n) {
          return '<tr><td><strong>' + api.esc(n.name) + '</strong></td><td>' + api.esc(n.kind) + '</td><td><span class="pill ' + (n.is_alive ? "pill-green" : "pill-red") + '">' + (n.is_alive ? (n.last_latency_ms ? n.last_latency_ms + "ms" : "就绪") : "不可达") + '</span></td><td><button class="btn btn-danger-outline btn-xs dae-del-node" data-id="' + n.id + '">删</button></td></tr>';
        }).join("") || '<tr><td colspan="4" style="color:var(--muted);">请先添加至少一个外部出口节点或订阅</td></tr>') +
        '    </tbody></table></div>' +
        '  </div>' +
        '  <div class="card nodes-dae-card">' +
        '    <div class="card-header" style="flex-wrap:wrap;">' +
        '      <div>' +
        '        <h3 class="card-title">CDNIP 网段库 (' + cidrs.length + ' 条)</h3>' +
        '        <div class="card-sub">更新于 ' + (cfg.geoip_last_synced_at ? api.esc(new Date(cfg.geoip_last_synced_at).toLocaleString()) : "内置种子") + '</div>' +
        '      </div>' +
        '      <div class="btn-row"><button id="dae-sync-cdn" class="btn btn-ghost btn-sm" type="button">在线同步 CF/Fastly</button><button id="dae-add-cidr" class="btn btn-primary btn-sm" type="button">手动添加</button></div>' +
        '    </div>' +
        '    <div class="card-body table-wrap nodes-dae-table-wrap"><table><thead><tr><th>提供商</th><th>CIDR</th><th>来源</th><th>操作</th></tr></thead><tbody>' +
        (cidrs.map(function (c) {
          return '<tr><td>' + api.esc(c.provider) + '</td><td class="mono">' + api.esc(c.cidr) + '</td><td>' + api.esc(c.source) + '</td><td><button class="btn btn-danger-outline btn-xs dae-del-cidr" data-id="' + c.id + '">删</button></td></tr>';
        }).join("") || '<tr><td colspan="4" style="color:var(--muted);">暂无 CDN 网段</td></tr>') +
        '    </tbody></table></div>' +
        '  </div>' +
        '</div>' +

        '<div class="sticky-save-bar">' +
        '  <div class="btn-row">' +
        '    <span id="dae-dirty-pill" class="pill ' + daePillCls + '" data-default-cls="' + daePillCls + '" data-default-text="' + api.esc(daePillText) + '">' + api.esc(daePillText) + '</span>' +
        (needStartHint ? '' : '    <span class="form-hint" style="margin:0;">保存时自动合成防失联规则并以 0600 权限校验写入 config.dae</span>') +
        '  </div>' +
        '  <div class="btn-row">' +
        '    <button id="dae-btn-preview" class="btn btn-ghost btn-sm" type="button">预览 config.dae</button>' +
        '    <button id="dae-btn-save" class="btn btn-primary btn-sm" type="button">校验 (0600) 并重载</button>' +
        '  </div>' +
        '</div>';

      document.getElementById("dae-wan").value = curWan;
      document.getElementById("dae-policy").value = cfg.group_policy || "min_moving_avg";
      bindStoreLinks(body);
      bindDirtyWatchers(document.getElementById("dae-form-root"), "dae-dirty-pill");

      document.getElementById("dae-btn-save").addEventListener("click", async function () {
        var btn = document.getElementById("dae-btn-save");
        ui.setButtonLoading(btn, true, "校验重载中...");
        try {
          await api.put("/api/nodes/dae", {
            enabled: document.getElementById("dae-en").checked,
            wan_interface: document.getElementById("dae-wan").value || "auto",
            tproxy_port_protect: document.getElementById("dae-tpp").checked,
            auto_config_kernel_param: document.getElementById("dae-ackp").checked,
            allow_insecure: document.getElementById("dae-insec").checked,
            dns_upstream: document.getElementById("dae-dns").value.trim(),
            group_policy: document.getElementById("dae-policy").value,
            extra_direct_rules: document.getElementById("dae-ex-dir").value,
            extra_proxy_rules: document.getElementById("dae-ex-prx").value,
            probe_alert_enabled: document.getElementById("dae-probe-en").checked
          });
          setDirtyState(false, "dae-dirty-pill");
          if (global.VpsApp && typeof global.VpsApp.refreshOverview === "function") {
            global.VpsApp.refreshOverview();
          }
          api.toast("dae 配置已校验 (0600) 并重载", "success");
          renderDaeTab(body);
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          var liveBtn = document.getElementById("dae-btn-save");
          if (liveBtn) ui.setButtonLoading(liveBtn, false);
        }
      });

      document.getElementById("dae-gcp-preset").addEventListener("click", async function () {
        var btn = document.getElementById("dae-gcp-preset");
        ui.setButtonLoading(btn, true, "应用中...");
        try {
          await api.post("/api/nodes/dae/gcp-preset", {});
          api.toast("已应用 GCP 防 CDN 扣费预设并重编 geoip.dat", "success");
          renderDaeTab(body);
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          var liveBtn = document.getElementById("dae-gcp-preset");
          if (liveBtn) ui.setButtonLoading(liveBtn, false);
        }
      });

      document.getElementById("dae-sync-cdn").addEventListener("click", async function () {
        var btn = document.getElementById("dae-sync-cdn");
        ui.setButtonLoading(btn, true, "同步中...");
        try {
          var r = await api.post("/api/nodes/dae/sync-cdn", {});
          api.toast("已同步 " + r.synced_count + " 条官方 CDN 网段并编译 geoip.dat", "success");
          renderDaeTab(body);
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          var liveBtn = document.getElementById("dae-sync-cdn");
          if (liveBtn) ui.setButtonLoading(liveBtn, false);
        }
      });

      document.getElementById("dae-probe-btn").addEventListener("click", async function () {
        var btn = document.getElementById("dae-probe-btn");
        ui.setButtonLoading(btn, true, "探活中...");
        try {
          var r = await api.post("/api/nodes/dae/probe", {});
          api.toast("探活完成: " + r.alive + "/" + r.total + " 可达", r.alive > 0 ? "success" : "error");
          renderDaeTab(body);
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          var liveBtn = document.getElementById("dae-probe-btn");
          if (liveBtn) ui.setButtonLoading(liveBtn, false);
        }
      });

      document.getElementById("dae-btn-preview").addEventListener("click", async function () {
        var btn = document.getElementById("dae-btn-preview");
        ui.setButtonLoading(btn, true, "加载中...");
        try {
          var r = await api.get("/api/nodes/dae/preview");
          ui.openModal("nodes-modal-host", "dae config.dae 预览", '<pre class="terminal-box">' + api.esc(r.config_dae) + '</pre>', "", 760);
        } catch (err) {
          api.toast(err.message, "error");
        } finally {
          ui.setButtonLoading(btn, false);
        }
      });

      document.getElementById("dae-add-node").addEventListener("click", function () {
        ui.openModal("nodes-modal-host", "添加 dae 出口节点 / 订阅",
          '<div class="form-group"><label>类型</label><select id="dn-kind"><option value="node">单节点 (node)</option><option value="subscription">订阅链接 (subscription)</option></select></div>' +
          '<div class="form-group"><label>名称</label><input id="dn-name" type="text" placeholder="oracle-jp"></div>' +
          '<div class="form-group"><label>URI 链接</label><input id="dn-uri" type="text" placeholder="vless://... 或 https://..."></div>' +
          '<button id="dn-save" class="btn btn-primary" type="button">保存</button>', "", 540);
        document.getElementById("dn-save").addEventListener("click", async function () {
          var saveBtn = document.getElementById("dn-save");
          ui.setButtonLoading(saveBtn, true, "保存中...");
          try {
            await api.post("/api/nodes/dae/nodes", {
              kind: document.getElementById("dn-kind").value,
              name: document.getElementById("dn-name").value.trim(),
              uri: document.getElementById("dn-uri").value.trim(),
              enabled: true
            });
            ui.closeModal("nodes-modal-host");
            renderDaeTab(body);
          } catch (err) {
            api.toast(err.message, "error");
            ui.setButtonLoading(saveBtn, false);
          }
        });
      });

      document.getElementById("dae-add-cidr").addEventListener("click", function () {
        ui.openModal("nodes-modal-host", "添加 CDN 网段",
          '<div class="form-group"><label>提供商</label><input id="dc-prov" type="text" value="custom"></div>' +
          '<div class="form-group"><label>CIDR 网段 (IPv4 / IPv6)</label><input id="dc-cidr" type="text" placeholder="1.2.3.0/24"></div>' +
          '<button id="dc-save" class="btn btn-primary" type="button">保存并重编 geoip.dat</button>', "", 520);
        document.getElementById("dc-save").addEventListener("click", async function () {
          var saveBtn = document.getElementById("dc-save");
          ui.setButtonLoading(saveBtn, true, "保存中...");
          try {
            await api.post("/api/nodes/dae/cdn-cidrs", {
              provider: document.getElementById("dc-prov").value.trim(),
              cidr: document.getElementById("dc-cidr").value.trim()
            });
            ui.closeModal("nodes-modal-host");
            renderDaeTab(body);
          } catch (err) {
            api.toast(err.message, "error");
            ui.setButtonLoading(saveBtn, false);
          }
        });
      });

      document.querySelectorAll(".dae-del-node").forEach(function (b) {
        b.addEventListener("click", async function () {
          ui.setButtonLoading(b, true, "...");
          try {
            await api.del("/api/nodes/dae/nodes/" + b.getAttribute("data-id"));
            renderDaeTab(body);
          } catch (err) {
            api.toast(err.message, "error");
            ui.setButtonLoading(b, false);
          }
        });
      });

      document.querySelectorAll(".dae-del-cidr").forEach(function (b) {
        b.addEventListener("click", async function () {
          ui.setButtonLoading(b, true, "...");
          try {
            await api.del("/api/nodes/dae/cdn-cidrs/" + b.getAttribute("data-id"));
            renderDaeTab(body);
          } catch (err) {
            api.toast(err.message, "error");
            ui.setButtonLoading(b, false);
          }
        });
      });
    } catch (err) {
      body.innerHTML = '<div class="card"><div class="card-body" style="color:var(--danger);">加载失败: ' + api.esc(err.message) + '</div></div>';
    }
  }

  // ==================== SHARE LINKS & HOST SWITCHER MODAL ====================
  function renderLinksItemsHTML(links) {
    if (!links || !links.length) {
      return '<div class="alert alert-warning" style="margin-bottom:0;">暂无已启用用户的分享链接，请先在下方列表启用至少一个用户并保存配置。</div>';
    }
    return links.map(function (l, i) {
      return '<div class="secret-box">' +
        '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;gap:8px;flex-wrap:wrap;">' +
        '  <strong>' + api.esc(l.email || l.username || "节点") + '</strong>' +
        '  <div class="btn-row"><button class="btn btn-ghost btn-xs lnk-copy" data-i="' + i + '" type="button">复制链接</button><button class="btn btn-primary btn-xs lnk-qr" data-i="' + i + '" type="button">二维码</button></div>' +
        '</div>' +
        '<div class="mono" style="font-size:11.5px;word-break:break-all;">' + api.esc(l.uri) + '</div>' +
        '<div id="qr-slot-' + i + '" style="margin-top:10px;text-align:center;"></div>' +
        '</div>';
    }).join("");
  }

  function openLinksModal(title, endpoint, initialData) {
    var currentLinks = (initialData && Array.isArray(initialData.links)) ? initialData.links : [];
    var currentHost = (initialData && initialData.host) || "";
    var candidates = (initialData && Array.isArray(initialData.host_candidates)) ? initialData.host_candidates : [];

    if (!currentLinks.length) {
      api.toast("暂无已启用用户的分享链接", "error");
      return;
    }

    var candOpts = candidates.map(function (c) {
      return '<option value="' + api.esc(c) + '">' + api.esc(c) + '</option>';
    }).join("") + '<option value="__custom__">手动输入自定义 IP / 域名</option>';

    var bodyHTML =
      '<div class="gh-notice">' +
      '  <strong>连接地址提示：</strong>优先使用直连 IP 或灰云直连域名（仅 DNS 解析），请勿填写 Cloudflare 橙云代理域名，否则节点无法直连。' +
      '</div>' +
      '<div class="nodes-link-host-bar">' +
      '  <div class="form-group" style="margin-bottom:0;">' +
      '    <label>连接地址（Host）候选</label>' +
      '    <select id="lnk-host-select">' + candOpts + '</select>' +
      '  </div>' +
      '  <div class="form-group" style="margin-bottom:0;">' +
      '    <label>当前生效 / 自定义连接地址</label>' +
      '    <div class="nodes-host-input-row">' +
      '      <input id="lnk-host-input" class="mono" type="text" value="' + api.esc(currentHost) + '" placeholder="输入直连 IP 或灰云域名">' +
      '      <button id="lnk-host-refresh" type="button" class="btn btn-primary btn-sm">刷新链接</button>' +
      '    </div>' +
      '  </div>' +
      '</div>' +
      '<div id="lnk-list-body">' + renderLinksItemsHTML(currentLinks) + '</div>';

    ui.openModal("nodes-modal-host", title, bodyHTML, "", 760);

    var hostSelect = document.getElementById("lnk-host-select");
    var hostInput = document.getElementById("lnk-host-input");
    var refreshBtn = document.getElementById("lnk-host-refresh");

    if (candidates.indexOf(currentHost) !== -1) {
      hostSelect.value = currentHost;
    } else {
      hostSelect.value = "__custom__";
    }

    function bindLinksActions() {
      var listBody = document.getElementById("lnk-list-body");
      if (!listBody) return;
      listBody.querySelectorAll(".lnk-copy").forEach(function (b) {
        b.addEventListener("click", function () {
          var item = currentLinks[parseInt(b.getAttribute("data-i"), 10)];
          if (item) ui.copyText(item.uri, "已复制分享链接");
        });
      });
      listBody.querySelectorAll(".lnk-qr").forEach(function (b) {
        b.addEventListener("click", async function () {
          var idx = parseInt(b.getAttribute("data-i"), 10);
          var item = currentLinks[idx];
          if (!item) return;
          ui.setButtonLoading(b, true, "生成中...");
          try {
            var r = await api.post("/api/nodes/qr", { text: item.uri });
            var slot = document.getElementById("qr-slot-" + idx);
            if (slot) slot.innerHTML = r.svg || "";
          } catch (err) {
            api.toast(err.message, "error");
          } finally {
            ui.setButtonLoading(b, false);
          }
        });
      });
    }

    async function reloadWithHost(hostVal) {
      var trimmed = String(hostVal || "").trim();
      var url = endpoint + (trimmed ? ("?host=" + encodeURIComponent(trimmed)) : "");
      ui.setButtonLoading(refreshBtn, true, "刷新中...");
      try {
        var nextData = await api.get(url);
        currentLinks = Array.isArray(nextData.links) ? nextData.links : [];
        if (nextData.host) {
          hostInput.value = nextData.host;
          if (candidates.indexOf(nextData.host) !== -1) {
            hostSelect.value = nextData.host;
          }
        }
        var listBody = document.getElementById("lnk-list-body");
        if (listBody) {
          listBody.innerHTML = renderLinksItemsHTML(currentLinks);
          bindLinksActions();
        }
      } catch (err) {
        api.toast(err.message, "error");
      } finally {
        ui.setButtonLoading(refreshBtn, false);
      }
    }

    hostSelect.addEventListener("change", function () {
      if (hostSelect.value === "__custom__") {
        hostInput.focus();
        return;
      }
      hostInput.value = hostSelect.value;
      reloadWithHost(hostSelect.value);
    });

    hostInput.addEventListener("input", function () {
      if (candidates.indexOf(hostInput.value.trim()) === -1) {
        hostSelect.value = "__custom__";
      }
    });

    refreshBtn.addEventListener("click", function () {
      reloadWithHost(hostInput.value);
    });

    bindLinksActions();
  }

  global.VpsModules = global.VpsModules || {};
  global.VpsModules.nodes = renderNodesModule;
})(window);
