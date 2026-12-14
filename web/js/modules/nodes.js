(function (global) {
  "use strict";

  var api = global.VpsApi;
  var ui = global.VpsUI;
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

      var siteDomainMap = {};
      sites.forEach(function (s) { siteDomainMap[String(s.id)] = s.domain; });
      var lastAutoSNI = cfg.reality_target_site_id ? (siteDomainMap[String(cfg.reality_target_site_id)] || "") : "";

      var siteOpts = '<option value="">外部域名 / 自定义目标 (xver=0)</option>' + sites.map(function (s) {
        return '<option value="' + s.id + '">' + api.esc(s.domain) + ' -> 本地 127.0.0.1:8443 (联动状态 B, xver=1)</option>';
      }).join("");

      body.innerHTML =
        '<div class="card" style="margin-bottom:16px;">' +
        '  <div class="card-header" style="flex-wrap:wrap;">' +
        '    <div><h2 class="card-title">Xray-core 2026 · VLESS Reality</h2><div class="card-sub">保存前自动使用临时 .json 预校验，通过后才写入数据库并切换 Caddy 状态机</div></div>' +
        '    <div class="btn-row">' +
        '      <button id="xr-btn-links" class="btn btn-ghost btn-sm" type="button">分享链接 & 二维码</button>' +
        '      <button id="xr-btn-preview" class="btn btn-ghost btn-sm" type="button">预览 config.json</button>' +
        '      <button id="xr-btn-save" class="btn btn-primary btn-sm" type="button">校验并保存重载</button>' +
        '    </div>' +
        '  </div>' +
        '  <div class="card-body">' +
        '    <div class="gh-section-title"><span>常用配置</span><span class="pill pill-green">推荐默认</span></div>' +
        '    <div class="form-grid">' +
        '      <div class="form-group">' +
        '        <label>服务开关 ' + ui.tip("启用 Xray VLESS Reality", "作用：开启后 Xray 接管 TCP 443 并提供代理服务；关闭则切回冷启动透传（直接转发给 Caddy）。网速：开启本机代理必选。隐蔽性：Reality 通过真实 TLS 握手伪装成普通 HTTPS 网站。") + '</label>' +
        '        <label class="checkbox-row"><input id="xr-enabled" type="checkbox" ' + (cfg.enabled ? "checked" : "") + '> 启用 Xray VLESS Reality</label>' +
        '      </div>' +
        '      <div class="form-group">' +
        '        <label>监听端口 (TCP) ' + ui.tip("TCP 监听端口", "作用：对外接收代理与网站流量的 TCP 端口（默认 443，同时监听 IPv4+IPv6）。网速：443 端口 QoS 最低且最稳定。隐蔽性：443 是标准 HTTPS 端口，混入正常网页流量最不易被识别。") + '</label>' +
        '        <input id="xr-port" type="number" value="' + (cfg.listen_port || 443) + '">' +
        '      </div>' +
        '      <div class="form-group">' +
        '        <label>传输协议 (Transport) ' + ui.tip("底层传输协议", "作用：决定客户端与服务端的数据封装方式。网速：RAW (XTLS-Vision) 性能最好、延迟最低，日常首选；XHTTP 抗断流和过 CDN 能力更强；gRPC 兼容性好。隐蔽性：三者配合 Reality 均具备强伪装能力。") + '</label>' +
        '        <select id="xr-transport"><option value="raw">RAW (XTLS-Vision · 推荐)</option><option value="xhttp">XHTTP (SplitHTTP)</option><option value="grpc">gRPC</option></select>' +
        '      </div>' +
        '      <div class="form-group">' +
        '        <label>快捷绑定本地站点伪装目标 ' + ui.tip("绑定本地 Caddy 站点", "作用：当未认证探测流量到达 443 时，转交给本机 Caddy 站点返回真实网页。网速：本地回环无额外外网延迟。隐蔽性：比偷外部大厂域名更安全，证书、IP 与域名完全自洽，可自动联动填充 serverNames。") + '</label>' +
        '        <select id="xr-site-id">' + siteOpts + '</select>' +
        '      </div>' +
        '      <div class="form-group">' +
        '        <label>serverNames (SNI 域名，逗号分隔) ' + ui.tip("Reality serverNames", "作用：允许客户端握手使用的伪装域名（严禁通配符 *）。网速：无直接影响。隐蔽性：必须与下方伪装目标网站的真实证书域名一致，否则主动探测会直接暴露特征。") + '</label>' +
        '        <input id="xr-sni" type="text" placeholder="www.example.com" value="' + api.esc((cfg.server_names || []).join(",")) + '">' +
        '      </div>' +
        '      <div class="form-group">' +
        '        <label>shortIds (逗号分隔，偶数位 hex) ' + ui.tip("Reality shortIds", "作用：客户端与服务端配对的短密钥凭证（最多 16 位十六进制）。网速：无损耗。隐蔽性：务必使用随机 16 位 hex，能有效防止未授权扫描器伪造握手。") + '</label>' +
        '        <div class="gh-input-group">' +
        '          <input id="xr-sids" class="mono" type="text" value="' + api.esc((cfg.short_ids || [""]).join(",")) + '">' +
        '          <button id="xr-gen-sid" class="gh-ig-btn" type="button">随机生成</button>' +
        '          <button class="gh-ig-btn" type="button" data-ui-copy="xr-sids">复制</button>' +
        '        </div>' +
        '      </div>' +
        '      <div class="form-group">' +
        '        <label>X25519 PrivateKey ' + (cfg.has_private_key ? '<span class="pill pill-green">已保存</span>' : '') + ' ' + ui.tip("Reality X25519 私钥", "作用：服务端用于解密 Reality 认证握手的私钥。网速：X25519 极快几乎零开销。隐蔽性：绝不可泄露，首次打开为空时面板会自动生成配对密钥。") + '</label>' +
        '        <div class="gh-input-group">' +
        '          <input id="xr-priv" class="mono" type="password" placeholder="' + (cfg.has_private_key ? "留空保持现有私钥" : "自动生成或点击右侧生成") + '">' +
        '          <button type="button" class="gh-ig-btn" data-ui-eye="xr-priv">显示</button>' +
        '          <button id="xr-gen-keys" type="button" class="gh-ig-btn">生成 X25519</button>' +
        '          <button type="button" class="gh-ig-btn" data-ui-copy="xr-priv">复制</button>' +
        '        </div>' +
        '      </div>' +
        '      <div class="form-group">' +
        '        <label>X25519 PublicKey (pbk) ' + ui.tip("Reality X25519 公钥", "作用：与私钥配对并写入客户端分享链接的公钥。网速：无影响。隐蔽性：公开分发给你的客户端即可，无法反推私钥。") + '</label>' +
        '        <div class="gh-input-group">' +
        '          <input id="xr-pub" class="mono" type="text" value="' + api.esc(cfg.public_key || "") + '">' +
        '          <button type="button" class="gh-ig-btn" data-ui-copy="xr-pub">复制</button>' +
        '        </div>' +
        '      </div>' +
        '    </div>' +
        '    <div id="xr-xhttp-box" class="secret-box hidden">' +
        '      <strong>XHTTP (SplitHTTP) 传输参数</strong>' +
        '      <div class="form-grid" style="margin-top:8px;">' +
        '        <div class="form-group"><label>mode ' + ui.tip("XHTTP 模式", "作用：控制上下行 HTTP 流拆分策略。网速：auto 会自动协商最优模式；stream-one 延迟更低，packet-up 过 CDN 兼容性更好。隐蔽性：模拟标准 HTTPS 请求流。") + '</label><select id="xr-xh-mode"><option value="auto">auto</option><option value="packet-up">packet-up</option><option value="stream-up">stream-up</option><option value="stream-one">stream-one</option></select></div>' +
        '        <div class="form-group"><label>path ' + ui.tip("XHTTP 路径", "作用：HTTP 请求 URL 路径（如 /xhttp）。网速：无影响。隐蔽性：建议改为普通网页或 API 路径风格。") + '</label><input id="xr-xh-path" type="text" value="' + api.esc(xhttp.path || "/xhttp") + '"></div>' +
        '        <div class="form-group"><label>host ' + ui.tip("XHTTP Host", "作用：伪装 HTTP Host 头。网速：无影响。隐蔽性：留空或填伪装域名可增强一致性。") + '</label><input id="xr-xh-host" type="text" value="' + api.esc(xhttp.host || "") + '"></div>' +
        '        <div class="form-group"><label>xPaddingBytes ' + ui.tip("XHTTP 流量填充", "作用：为请求增加随机长度填充字节（如 100-1000）。网速：略微增加流量开销。隐蔽性：打乱包长统计特征，对抗机器学习识别。") + '</label><input id="xr-xh-pad" type="text" placeholder="100-1000" value="' + api.esc(xhttp.x_padding_bytes || "") + '"></div>' +
        '        <div class="form-group"><label>scMaxEachPostBytes ' + ui.tip("单次 POST 最大字节", "作用：限制单个上行 POST 包体积（0 为默认）。网速：过小会增加请求数，过大易触发缓冲。隐蔽性：贴近正常表单提交体积。") + '</label><input id="xr-xh-maxpost" type="number" value="' + (xhttp.sc_max_each_post_bytes || 0) + '"></div>' +
        '        <div class="form-group"><label>scMinPostsIntervalMs ' + ui.tip("POST 最小间隔 (ms)", "作用：限制连续上行请求最小时间间隔。网速：设过大可能提高延迟。隐蔽性：控制请求频次防止异常。") + '</label><input id="xr-xh-minint" type="number" value="' + (xhttp.sc_min_posts_interval_ms || 0) + '"></div>' +
        '      </div>' +
        '    </div>' +
        '    <div id="xr-grpc-box" class="secret-box hidden">' +
        '      <strong>gRPC 传输参数</strong>' +
        '      <div class="form-grid" style="margin-top:8px;">' +
        '        <div class="form-group"><label>serviceName ' + ui.tip("gRPC 服务名", "作用：HTTP/2 gRPC 路径标识。网速：无影响。隐蔽性：避免使用默认关键词，可自定义为常规微服务名。") + '</label><input id="xr-gr-svc" type="text" value="' + api.esc(grpc.service_name || "grpc") + '"></div>' +
        '        <div class="form-group"><label>multiMode ' + ui.tip("gRPC multiMode", "作用：允许单条 HTTP/2 连接承载多路数据流。网速：高并发场景吞吐更高、握手延迟更低。隐蔽性：接近标准 gRPC 表现。") + '</label><label class="checkbox-row"><input id="xr-gr-multi" type="checkbox" ' + (grpc.multi_mode ? "checked" : "") + '> 启用 multiMode 多路复用</label></div>' +
        '      </div>' +
        '    </div>' +
        '    <details class="gh-details">' +
        '      <summary>高级配置（回落目标覆盖、后量子 MLDSA65、VLESS 加密、Sniffing 与路由）</summary>' +
        '      <div class="gh-details-body">' +
        '        <div class="form-grid">' +
        '          <div class="form-group"><label>realitySettings.target ' + ui.tip("伪装回落目标地址", "作用：未认证流量转发的目标（本地 Caddy 为 127.0.0.1:8443，或填外部域名:443）。网速：本地回落极快；外部目标取决于本机到目标延迟。隐蔽性：必须对应真实可用 HTTPS 服务。") + '</label><input id="xr-target" type="text" value="' + api.esc(cfg.reality_target || "127.0.0.1:8443") + '"></div>' +
        '          <div class="form-group"><label>realitySettings.xver ' + ui.tip("PROXY protocol 版本 (xver)", "作用：向回落目标传递访客真实 IP（本地 Caddy 需为 1，外部网站必须为 0）。网速：无影响。隐蔽性：向外部网站发 xver=1 会导致回落失败并暴露特征。") + '</label><input id="xr-xver" type="number" value="' + (cfg.reality_xver || 0) + '"></div>' +
        '        </div>' +
        '        <div class="form-group"><label class="checkbox-row"><input id="xr-empty-sni" type="checkbox" ' + (cfg.allow_empty_sni ? "checked" : "") + '> allow_empty_sni（向 serverNames 追加空 SNI） ' + ui.tip("允许空 SNI", "作用：允许不带 SNI 的连接通过 Reality。网速：无影响。隐蔽性：关闭更安全！开启后任何无 SNI 探测都可能命中回落逻辑。") + '</label></div>' +
        '        <div class="form-grid">' +
        '          <div class="form-group">' +
        '            <label>后量子 MLDSA65 Seed ' + (cfg.has_mldsa65_seed ? '<span class="pill pill-green">已保存</span>' : '') + ' ' + ui.tip("MLDSA65 后量子认证种子", "作用：Xray 2026 后量子抗量子签名私钥种子（可选）。网速：轻微增加握手计算，对传输带宽无影响。隐蔽性：抵御未来量子计算伪造服务端身份。") + '</label>' +
        '            <div class="gh-input-group"><input id="xr-mldsa-seed" class="mono" type="password" placeholder="可选"><button type="button" class="gh-ig-btn" data-ui-eye="xr-mldsa-seed">显示</button><button id="xr-gen-mldsa" type="button" class="gh-ig-btn">生成 MLDSA65</button><button type="button" class="gh-ig-btn" data-ui-copy="xr-mldsa-seed">复制</button></div>' +
        '          </div>' +
        '          <div class="form-group">' +
        '            <label>MLDSA65 Verify (pqv) ' + ui.tip("MLDSA65 公钥校验值", "作用：随分享链接下发给客户端的 pqv 参数。网速：无影响。隐蔽性：与服务端 Seed 配对验证。") + '</label>' +
        '            <div class="gh-input-group"><input id="xr-mldsa-ver" class="mono" type="text" value="' + api.esc(cfg.mldsa65_verify || "") + '"><button type="button" class="gh-ig-btn" data-ui-copy="xr-mldsa-ver">复制</button></div>' +
        '          </div>' +
        '          <div class="form-group">' +
        '            <label>VLESS Decryption (服务端) ' + ui.tip("VLESS 原生加密 (Decryption)", "作用：服务端使用 `xray vlessenc` 生成的解密参数，为 VLESS 增加内层端到端加密。网速：略增 CPU 开销，0-RTT 下延迟极低。隐蔽性：提供抗量子及抗中间人双重加密。") + '</label>' +
        '            <div class="gh-input-group"><input id="xr-decryption" class="mono" type="password" placeholder="' + (cfg.has_vless_decryption ? "已保存（留空保留）" : "none 或点击一键生成") + '"><button type="button" class="gh-ig-btn" data-ui-eye="xr-decryption">显示</button><button id="xr-gen-vlessenc" type="button" class="gh-ig-btn">一键生成配对</button><button type="button" class="gh-ig-btn" data-ui-copy="xr-decryption">复制</button></div>' +
        '          </div>' +
        '          <div class="form-group">' +
        '            <label>VLESS Encryption (客户端分享) ' + ui.tip("VLESS 客户端加密参数", "作用：与服务端 Decryption 配对并写入分享链接的 encryption 参数。网速：同上。隐蔽性：客户端未配对将无法解密 VLESS 载荷。") + '</label>' +
        '            <div class="gh-input-group"><input id="xr-encryption" class="mono" type="text" placeholder="none" value="' + api.esc(cfg.vless_encryption || "") + '"><button type="button" class="gh-ig-btn" data-ui-copy="xr-encryption">复制</button></div>' +
        '          </div>' +
        '          <div class="form-group"><label>minClientVer ' + ui.tip("最低客户端版本", "作用：拒绝低于此版本的 Xray 客户端连接（如 24.9.30）。网速：无影响。隐蔽性：防止旧版客户端泄露已修复的协议特征。") + '</label><input id="xr-minver" type="text" placeholder="24.9.30" value="' + api.esc(cfg.min_client_ver || "") + '"></div>' +
        '          <div class="form-group"><label>maxTimeDiff (毫秒) ' + ui.tip("最大时间偏差容忍", "作用：允许客户端与服务端时钟最大偏差（0 为不额外放宽，建议 NTP 同步）。网速：无影响。隐蔽性：收紧时间差可有效防御重放攻击。") + '</label><input id="xr-maxdiff" type="number" value="' + (cfg.max_time_diff || 0) + '"></div>' +
        '          <div class="form-group"><label>limitFallbackUpload (bytes) ' + ui.tip("回落上行限速", "作用：限制探针回落流量在多少字节后降速/断流（0 不限制）。网速：不影响正常代理用户。隐蔽性：防止恶意探针耗尽回落带宽。") + '</label><input id="xr-lim-up" type="number" value="' + (cfg.limit_fallback_upload || 0) + '"></div>' +
        '          <div class="form-group"><label>limitFallbackDownload (bytes) ' + ui.tip("回落下行限速", "作用：限制回落返回字节上限（0 不限制）。网速：不影响正常代理。隐蔽性：防止被当作免费 CDN 反射放大。") + '</label><input id="xr-lim-dn" type="number" value="' + (cfg.limit_fallback_download || 0) + '"></div>' +
        '        </div>' +
        '        <div class="secret-box">' +
        '          <strong>Sniffing & Routing / Freedom 策略</strong>' +
        '          <div class="form-grid" style="margin-top:8px;">' +
        '            <div class="form-group"><label class="checkbox-row"><input id="xr-sniff-en" type="checkbox" ' + (sniff.enabled !== false ? "checked" : "") + '> 启用 Sniffing (http/tls/quic) ' + ui.tip("流量嗅探", "作用：识别内层流量目标域名以便分流与屏蔽。网速：极低开销，可提升域名分流精度。隐蔽性：防止客户端直连 IP 访问内网地址。") + '</label></div>' +
        '            <div class="form-group"><label class="checkbox-row"><input id="xr-sniff-ro" type="checkbox" ' + (sniff.route_only !== false ? "checked" : "") + '> routeOnly (仅用于路由) ' + ui.tip("仅路由不改写目标", "作用：嗅探到的域名只参与路由判定，不替换原始连接地址。网速：减少不必要二次 DNS 解析。隐蔽性：保持端到端真实意图。") + '</label></div>' +
        '            <div class="form-group"><label>routing.domainStrategy ' + ui.tip("路由域名解析策略", "作用：决定路由匹配 IP 规则时是否解析域名（IPIfNonMatch 推荐）。网速：IPIfNonMatch 兼顾速度与分流准确性。隐蔽性：防止内网探测。") + '</label><select id="xr-r-strat"><option value="IPIfNonMatch">IPIfNonMatch</option><option value="AsIs">AsIs</option><option value="IPOnDemand">IPOnDemand</option></select></div>' +
        '            <div class="form-group"><label>Freedom domainStrategy ' + ui.tip("出站 DNS 解析偏好", "作用：控制 VPS 出站访问目标时选择 IPv4 还是 IPv6（AsIs 保持系统默认）。网速：纯 V4 鸡或 V6 优先可按需选择。隐蔽性：无直接影响。") + '</label><select id="xr-f-strat"><option value="AsIs">AsIs</option><option value="UseIP">UseIP</option><option value="UseIPv4">UseIPv4</option><option value="UseIPv6">UseIPv6</option></select></div>' +
        '          </div>' +
        '          <div class="btn-row">' +
        '            <label class="checkbox-row"><input id="xr-blk-priv" type="checkbox" ' + (routing.block_private ? "checked" : "") + '> 黑洞屏蔽 geoip:private ' + ui.tip("屏蔽私有内网 IP", "作用：禁止代理访问 VPS 局域网/回环地址（127.0.0.1/10.x 等）。网速：无影响。隐蔽性：防止 SSRF 与云厂商元数据接口泄露。") + '</label>' +
        '            <label class="checkbox-row"><input id="xr-blk-ads" type="checkbox" ' + (routing.block_ads ? "checked" : "") + '> 黑洞屏蔽广告域名 ' + ui.tip("屏蔽广告域名", "作用：拦截 geosite:category-ads-all。网速：减少无效广告请求节省流量。隐蔽性：无负面影响。") + '</label>' +
        '          </div>' +
        '        </div>' +
        '      </div>' +
        '    </details>' +
        '  </div>' +
        '</div>' +
        '<div class="card">' +
        '  <div class="card-header">' +
        '    <div><h3 class="card-title">Xray 多用户列表 ' + ui.tip("VLESS 用户管理", "作用：管理每个独立客户端的 UUID 与流控。网速：RAW 协议下 xtls-rprx-vision 可显著降低延迟并提升吞吐；非 RAW 协议必须清空 flow。隐蔽性：建议一人一 UUID。") + '</h3><div class="card-sub">非 RAW 协议将自动清空 flow 字段</div></div>' +
        '    <button id="xr-add-user" class="btn btn-primary btn-sm" type="button">新增随机 UUID 用户</button>' +
        '  </div>' +
        '  <div class="card-body table-wrap">' +
        '    <table><thead><tr><th>UUID</th><th>Email 备注</th><th>Flow</th><th>Fingerprint</th><th>SpiderX</th><th>启用</th><th>操作</th></tr></thead><tbody id="xr-users-tbody"></tbody></table>' +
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
            '<td><div class="btn-row" style="flex-wrap:nowrap;gap:4px;"><input class="xu-uuid mono" data-i="' + idx + '" value="' + api.esc(u.uuid) + '" style="width:235px;padding:4px 8px;border:1px solid var(--border);border-radius:var(--radius);"><button type="button" class="btn btn-ghost btn-xs xu-copy" data-i="' + idx + '">复制</button></div></td>' +
            '<td><input class="xu-email" data-i="' + idx + '" value="' + api.esc(u.email) + '" style="width:120px;padding:4px 8px;border:1px solid var(--border);border-radius:var(--radius);"></td>' +
            '<td><input class="xu-flow mono" data-i="' + idx + '" value="' + api.esc(u.flow || "") + '" style="width:130px;padding:4px 8px;border:1px solid var(--border);border-radius:var(--radius);"></td>' +
            '<td><input class="xu-fp" data-i="' + idx + '" value="' + api.esc(u.fingerprint || "chrome") + '" style="width:85px;padding:4px 8px;border:1px solid var(--border);border-radius:var(--radius);"></td>' +
            '<td><input class="xu-spx" data-i="' + idx + '" value="' + api.esc(u.spider_x || "/") + '" style="width:65px;padding:4px 8px;border:1px solid var(--border);border-radius:var(--radius);"></td>' +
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

      // Auto-generate X25519 keypair on first visit when empty
      if (!cfg.has_private_key && !cfg.public_key) {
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
          api.toast("已生成 16 位随机 shortId", "success");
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

      document.getElementById("xr-gen-vlessenc").addEventListener("click", async function () {
        try {
          var ks = await api.post("/api/nodes/xray/gen-vlessenc", {});
          document.getElementById("xr-decryption").value = ks.decryption || "";
          document.getElementById("xr-encryption").value = ks.encryption || "";
          api.toast("已调用 xray vlessenc 生成加密配对参数", "success");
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
          api.toast("Xray 配置已预校验并联动 Caddy 热重载", "success");
          renderXrayTab(body);
        } catch (err) { api.toast(err.message, "error"); }
      });

      document.getElementById("xr-btn-preview").addEventListener("click", async function () {
        try {
          var r = await api.get("/api/nodes/xray/preview");
          ui.openModal("nodes-modal-host", "Xray config.json 预览", '<pre class="terminal-box">' + api.esc(r.config_json) + '</pre>', "", 760);
        } catch (err) { api.toast(err.message, "error"); }
      });

      document.getElementById("xr-btn-links").addEventListener("click", async function () {
        try {
          var r = await api.get("/api/nodes/xray/links");
          openLinksModal("VLESS Reality 分享链接", r.links || []);
        } catch (err) { api.toast(err.message, "error"); }
      });
    } catch (err) {
      body.innerHTML = '<div class="card"><div class="card-body" style="color:var(--danger);">加载失败: ' + api.esc(err.message) + '</div></div>';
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
        '    <div class="gh-section-title"><span>常用配置</span><span class="pill pill-green">推荐默认</span></div>' +
        '    <div class="form-grid">' +
        '      <div class="form-group">' +
        '        <label>服务开关 ' + ui.tip("启用 Hysteria 2", "作用：开启基于 QUIC/UDP 的高速抗丢包代理服务。网速：高丢包跨境链路提速显著。隐蔽性：配合真实证书与伪装，严禁占用 TCP 443。") + '</label>' +
        '        <label class="checkbox-row"><input id="hy-en" type="checkbox" ' + (cfg.enabled ? "checked" : "") + '> 启用 Hysteria 2 服务</label>' +
        '      </div>' +
        '      <div class="form-group"><label>UDP 监听端口 ' + ui.tip("UDP 主监听端口", "作用：Hysteria 2 接收 QUIC 连接的端口（默认 UDP 443）。网速：443 UDP 与 HTTP/3 一致。隐蔽性：伪装成普通 HTTP/3 (QUIC) 网站流量。") + '</label><input id="hy-port" type="number" value="' + (cfg.listen_port || 443) + '"></div>' +
        '      <div class="form-group"><label>端口跳跃范围 ' + ui.tip("UDP 端口跳跃", "作用：在区间（如 20000-30000）内自动设置 DNAT 转发到主端口。网速：绕过运营商对单端口 UDP 的 QOS 限速，大幅提升稳定性。隐蔽性：分散单端口长时间大流量特征。") + '</label><input id="hy-hop" type="text" placeholder="20000-30000" value="' + api.esc(cfg.hop_ports || "") + '"></div>' +
        '      <div class="form-group"><label>绑定证书域名 ' + ui.tip("TLS 证书域名", "作用：指定证书中心已签发的真实域名证书。网速：无影响。隐蔽性：使用正规 CA 证书可让客户端开启严格证书校验，彻底杜绝自签指纹。") + '</label><select id="hy-cert">' + certOpts + '</select></div>' +
        '      <div class="form-group"><label>认证模式 (auth.type) ' + ui.tip("认证模式", "作用：userpass 支持多账号独立管理（推荐）；password 为单密码全局共享。网速：无差别。隐蔽性：多用户便于按人收回凭证。") + '</label><select id="hy-auth"><option value="userpass">userpass (多用户)</option><option value="password">password (单密码)</option></select></div>' +
        '      <div class="form-group"><label>单密码 (auth.password) ' + (cfg.has_password ? '<span class="pill pill-green">已保存</span>' : '') + ' ' + ui.tip("全局单密码", "作用：auth.type=password 时使用的连接密码。网速：无影响。隐蔽性：使用 [A-Za-z0-9_-] URL 安全强密码，避免破坏 hysteria2:// 分享链接。") + '</label>' + ui.secretField({ id: "hy-pwd", genProfile: "urlsafe", genLabel: "一键生成强密码", placeholder: cfg.has_password ? "已加密保存（留空保留）" : "28位 URL 安全随机密码" }) + '</div>' +
        '    </div>' +
        '    <details class="gh-details">' +
        '      <summary>高级配置（Salamander 混淆、上下行限速、伪装模式、QUIC 窗口调优与 ACL）</summary>' +
        '      <div class="gh-details-body">' +
        '        <div class="form-grid">' +
        '          <div class="form-group"><label>tls.sniGuard ' + ui.tip("SNI 防护策略", "作用：限制客户端握手 SNI 与证书匹配（dns-san 推荐）。网速：无影响。隐蔽性：阻止错配 SNI 探测。") + '</label><select id="hy-sni-guard"><option value="dns-san">dns-san</option><option value="strict">strict</option><option value="disable">disable</option></select></div>' +
        '          <div class="form-group"><label>混淆类型 (obfs.type) ' + ui.tip("数据包混淆", "作用：salamander 对 QUIC 包头再次加密混淆；gecko 额外支持包长填充。网速：轻微增加 CPU 占用，但可对抗 UDP/QUIC 特征阻断。隐蔽性：消除 QUIC 握手明文特征。") + '</label><select id="hy-obfs"><option value="none">none (无混淆)</option><option value="salamander">salamander (推荐)</option><option value="gecko">gecko</option></select></div>' +
        '          <div class="form-group"><label>混淆密码 ' + (obfs.has_password ? '<span class="pill pill-green">已保存</span>' : '') + ' ' + ui.tip("混淆共享密钥", "作用：salamander/gecko 所需的共享密码，服务端和客户端必须一致。网速：仅影响加密开销。隐蔽性：采用 URL 安全 28 位随机字符防止客户端解析错误。") + '</label>' + ui.secretField({ id: "hy-obfs-pwd", genProfile: "urlsafe", genLabel: "生成强密码", placeholder: obfs.has_password ? "已加密保存（留空保留）" : "salamander/gecko 必填" }) + '</div>' +
        '          <div class="form-group"><label>Gecko maxPacketSize ' + ui.tip("Gecko 最大包长", "作用：gecko 混淆允许的最大 UDP 载荷字节数（0 为默认）。网速：适度可减少分片丢包。隐蔽性：规避固定长度指纹。") + '</label><input id="hy-obfs-pkt" type="number" value="' + (obfs.max_packet_size || 0) + '"></div>' +
        '          <div class="form-group"><label>上行带宽 (bandwidth.up) ' + ui.tip("服务端上行带宽上限", "作用：填写 VPS 真实上行带宽（如 100 mbps），供 Brutal 拥塞控制使用。网速：填真实值可最大化跑满带宽又不炸丢包；虚高会导致严重丢包。隐蔽性：无直接影响。") + '</label><input id="hy-bw-up" type="text" placeholder="100 mbps" value="' + api.esc(bw.up || "") + '"></div>' +
        '          <div class="form-group"><label>下行带宽 (bandwidth.down) ' + ui.tip("服务端下行带宽上限", "作用：填写 VPS 真实下行带宽（如 500 mbps）。网速：决定 Brutal 发包上限，留空则回退 BBR。隐蔽性：无直接影响。") + '</label><input id="hy-bw-dn" type="text" placeholder="500 mbps" value="' + api.esc(bw.down || "") + '"></div>' +
        '          <div class="form-group"><label>伪装模式 (masquerade) ' + ui.tip("未认证流量伪装", "作用：当未通过密码认证的探测请求访问 UDP 443 时返回的内容（严禁 listenHTTP）。网速：不影响已认证用户。隐蔽性：proxy 反代可伪装成普通网站。") + '</label><select id="hy-masq"><option value="proxy">proxy (反向代理)</option><option value="file">file (静态目录)</option><option value="string">string (固定响应)</option><option value="none">none</option></select></div>' +
        '          <div class="form-group"><label>伪装目标值 ' + ui.tip("伪装目标", "作用：proxy 填目标网站 URL（如 https://news.ycombinator.com），file 填目录路径，string 填响应文本。网速：不影响代理。隐蔽性：建议填响应稳定且无人机验证的网站。") + '</label><input id="hy-masq-val" type="text" value="' + api.esc(masq.proxy_url || masq.file_dir || masq.string_content || "https://news.ycombinator.com") + '"></div>' +
        '          <div class="form-group"><label>拥塞控制 (congestion.type) ' + ui.tip("QUIC 拥塞控制", "作用：当未配置带宽限制时使用的算法（bbr 推荐）。网速：BBR 在高延迟高丢包环境下吞吐优于 Reno。隐蔽性：无影响。") + '</label><select id="hy-cong"><option value="bbr">bbr</option><option value="reno">reno</option></select></div>' +
        '          <div class="form-group"><label>BBR Profile ' + ui.tip("BBR 激进程度", "作用：standard 均衡，aggressive 适合高丢包线路，conservative 适合小带宽共享机。网速：影响抢占带宽积极性。隐蔽性：无影响。") + '</label><select id="hy-bbr-prof"><option value="standard">standard</option><option value="conservative">conservative</option><option value="aggressive">aggressive</option></select></div>' +
        '          <div class="form-group"><label>Outbounds direct.mode ' + ui.tip("出站 IP 栈优先级", "作用：控制 VPS 出站优先走 IPv4 还是 IPv6（auto 推荐）。网速：避免双栈超时。隐蔽性：无直接影响。") + '</label><select id="hy-dir-mode"><option value="auto">auto</option><option value="64">64</option><option value="46">46</option><option value="6">6</option><option value="4">4</option></select></div>' +
        '          <div class="form-group"><label>udpIdleTimeout ' + ui.tip("UDP 会话空闲超时", "作用：超过该时间无数据包则回收 UDP 映射（默认 60s）。网速：过短可能中断游戏/语音，过长占内存。隐蔽性：无直接影响。") + '</label><input id="hy-udp-to" type="text" value="' + api.esc(cfg.udp_idle_timeout || "60s") + '"></div>' +
        '        </div>' +
        '        <div class="secret-box">' +
        '          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;"><strong>QUIC 接收窗口调优（强制 2:5 流/连接比例） ' + ui.tip("QUIC 流量控制窗口", "作用：决定单流和单连接缓冲区上限（字节）。网速：适当调大可在高延迟百兆以上链路跑满速度，必须满足 Conn >= 2.5 * Stream。隐蔽性：无影响。") + '</strong><button id="hy-scale-quic" type="button" class="btn btn-ghost btn-xs">按 2:5 自动换算 Conn 窗口</button></div>' +
        '          <div class="form-grid" style="margin-top:8px;">' +
        '            <div class="form-group"><label>initStreamReceiveWindow</label><input id="hy-q-is" type="number" value="' + (quic.init_stream_receive_window || 8388608) + '"></div>' +
        '            <div class="form-group"><label>initConnReceiveWindow</label><input id="hy-q-ic" type="number" value="' + (quic.init_conn_receive_window || 20971520) + '"></div>' +
        '            <div class="form-group"><label>maxStreamReceiveWindow</label><input id="hy-q-ms" type="number" value="' + (quic.max_stream_receive_window || 8388608) + '"></div>' +
        '            <div class="form-group"><label>maxConnReceiveWindow</label><input id="hy-q-mc" type="number" value="' + (quic.max_conn_receive_window || 20971520) + '"></div>' +
        '            <div class="form-group"><label>maxIdleTimeout</label><input id="hy-q-idle" type="text" value="' + api.esc(quic.max_idle_timeout || "30s") + '"></div>' +
        '            <div class="form-group"><label>maxIncomingStreams</label><input id="hy-q-strm" type="number" value="' + (quic.max_incoming_streams || 1024) + '"></div>' +
        '          </div>' +
        '          <div class="btn-row" style="gap:14px;">' +
        '            <label class="checkbox-row"><input id="hy-sniff-en" type="checkbox" ' + (sniff.enable !== false ? "checked" : "") + '> Sniff</label>' +
        '            <label class="checkbox-row"><input id="hy-speed" type="checkbox" ' + (cfg.speed_test ? "checked" : "") + '> speedTest</label>' +
        '            <label class="checkbox-row"><input id="hy-stats" type="checkbox" ' + (cfg.traffic_stats_enabled ? "checked" : "") + '> trafficStats (127.0.0.1)</label>' +
        '            <label class="checkbox-row"><input id="hy-ign-bw" type="checkbox" ' + (bw.ignore_client_bandwidth ? "checked" : "") + '> ignoreClientBandwidth ' + ui.tip("忽略客户端限速", "作用：强制忽略客户端声明带宽，全部改用 BBR。网速：若客户端填错限速可开启此项恢复满速。隐蔽性：无影响。") + '</label>' +
        '            <label class="checkbox-row"><input id="hy-dis-udp" type="checkbox" ' + (cfg.disable_udp ? "checked" : "") + '> disableUDP ' + ui.tip("禁止代理内层 UDP", "作用：禁止客户端通过该节点转发内层 UDP 流量（仅走 TCP）。网速：禁用后 HTTP/3 游戏语音无法走 UDP。隐蔽性：减少异常 UDP P2P 滥用。") + '</label>' +
        '          </div>' +
        '        </div>' +
        '        <div class="form-group" style="margin-bottom:0;"><label>ACL inline 规则（每行一条） ' + ui.tip("访问控制规则", "作用：按规则拒绝或直连指定目标（如 reject(10.0.0.0/8)）。网速：无损耗。隐蔽性：防止内网渗透与非法端口滥用。") + '</label><textarea id="hy-acl" rows="3" placeholder="reject(10.0.0.0/8)">' + api.esc(cfg.acl_rules_text || "") + '</textarea></div>' +
        '      </div>' +
        '    </details>' +
        '  </div>' +
        '</div>' +
        '<div class="card">' +
        '  <div class="card-header"><div><h3 class="card-title">Hysteria 2 userpass 用户 ' + ui.tip("多用户凭据", "作用：为每位用户分配独立账号与 URL 安全 28 位随机密码。网速：无差异。隐蔽性：独立凭证更安全。") + '</h3><div class="card-sub">自动使用 URL 安全字符集 [A-Za-z0-9_-] (28 位) 避免破坏分享链接</div></div><button id="hy-add-user" class="btn btn-primary btn-sm" type="button">新增用户（自动生成强密码）</button></div>' +
        '  <div class="card-body table-wrap"><table><thead><tr><th>用户名</th><th>密码（URL 安全强密码）</th><th>启用</th><th>操作</th></tr></thead><tbody id="hy-users-tbody"></tbody></table></div>' +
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
          var pid = "hu-pwd-" + i;
          return '<tr>' +
            '<td><input class="hu-name" value="' + api.esc(u.username) + '" style="min-width:120px;padding:4px 8px;border:1px solid var(--border);border-radius:var(--radius);"></td>' +
            '<td><div class="gh-input-group" style="min-width:290px;">' +
            '  <input id="' + pid + '" class="hu-pwd mono" type="' + (u.password ? "text" : "password") + '" placeholder="' + (u.has_password ? "已加密保存（留空保留）" : "输入或生成密码") + '" value="' + api.esc(u.password || "") + '" style="padding:4px 8px;">' +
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
              api.toast("已生成 28 位 URL 安全强密码", "success");
            }
          });
        });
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
        users.push({ username: "user" + (users.length + 1), password: ui.genSecret("urlsafe"), enabled: true });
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
          ui.openModal("nodes-modal-host", "Hysteria 2 config.yaml 预览", '<pre class="terminal-box">' + api.esc(r.config_yaml) + '</pre>', "", 760);
        } catch (err) { api.toast(err.message, "error"); }
      });

      document.getElementById("hy-btn-links").addEventListener("click", async function () {
        try {
          var r = await api.get("/api/nodes/hysteria/links");
          openLinksModal("Hysteria 2 分享链接", r.links || []);
        } catch (err) { api.toast(err.message, "error"); }
      });
    } catch (err) {
      body.innerHTML = '<div class="card"><div class="card-body" style="color:var(--danger);">加载失败: ' + api.esc(err.message) + '</div></div>';
    }
  }

  // ==================== TAB 3: DAE TRANSPARENT PROXY ====================
  async function renderDaeTab(body) {
    body.innerHTML = '<div class="card"><div class="card-body">加载 dae 透明分流配置中...</div></div>';
    try {
      var res = await api.get("/api/nodes/dae");
      var cidrsRes = await api.get("/api/nodes/dae/cdn-cidrs");
      var cfg = res.config || {};
      var ifaces = res.interfaces || [];
      var nodes = cfg.nodes || [];
      var cidrs = cidrsRes.cidrs || [];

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
        '    <div class="gh-notice">' +
        '      <strong>3 步上手说明：</strong>' +
        '      ① <strong>何时开启</strong>：仅当本机（如 GCP e2-micro）需要把宿主机出站访问 Cloudflare/Fastly CDN 的流量转发给外部代理以防高额流量扣费时开启；' +
        '      ② <strong>先加出口节点</strong>：在下方「出口节点 / 订阅」至少添加并启用一个可用代理节点；' +
        '      ③ <strong>防失联保护</strong>：系统已自动对 SSH、控制面板及本机回入流量合成 <code>must_direct</code> 放行，启用后不会失联。' +
        '    </div>' +
        '    <div class="gh-section-title"><span>常用配置</span><span class="pill pill-green">推荐默认</span></div>' +
        '    <div class="form-grid">' +
        '      <div class="form-group">' +
        '        <label>透明分流开关 ' + ui.tip("启用 dae 内核分流", "作用：通过 eBPF 在宿主机网卡级别透明接管指定出站流量（需内核 >= 5.8 且开启 BTF）。网速：内核态零拷贝极低开销。隐蔽性：无系统代理环境变量痕迹。") + '</label>' +
        '        <label class="checkbox-row"><input id="dae-en" type="checkbox" ' + (cfg.enabled ? "checked" : "") + '> 启用 dae 透明分流</label>' +
        '      </div>' +
        '      <div class="form-group">' +
        '        <label>绑定出站网卡 (wan_interface) ' + ui.tip("宿主机出口网卡", "作用：指定 dae 挂载 eBPF 的物理/云主机公网网卡（一般选 auto 即可）。网速：选错网卡会导致透明分流失效或环路。隐蔽性：仅用于本机路由出口选择。") + '</label>' +
        '        <select id="dae-wan">' + wanOpts + '</select>' +
        '      </div>' +
        '    </div>' +
        '    <details class="gh-details">' +
        '      <summary>高级配置（选路策略、DNS 上游、内核参数与自定义直连/代理规则）</summary>' +
        '      <div class="gh-details-body">' +
        '        <div class="form-grid">' +
        '          <div class="form-group"><label>Group 选路策略 ' + ui.tip("节点组选路算法", "作用：多个出口节点共存时的测速选路算法（min_moving_avg 推荐）。网速：自动选延迟最低且稳定的节点。隐蔽性：无影响。") + '</label><select id="dae-policy"><option value="min_moving_avg">min_moving_avg (移动平均最低延迟 · 推荐)</option><option value="min">min (最低延迟)</option><option value="random">random (随机)</option></select></div>' +
        '          <div class="form-group"><label>DNS 上游 (dns_upstream) ' + ui.tip("dae 内部 DNS 解析上游", "作用：为透明代理流量解析域名（默认 tcp+udp://dns.google:53）。网速：影响首次域名解析延迟。隐蔽性：配合出口节点避免本地 DNS 污染。") + '</label><input id="dae-dns" type="text" value="' + api.esc(cfg.dns_upstream || "tcp+udp://dns.google:53") + '"></div>' +
        '        </div>' +
        '        <div class="btn-row" style="gap:14px;margin-bottom:12px;">' +
        '          <label class="checkbox-row"><input id="dae-tpp" type="checkbox" ' + (cfg.tproxy_port_protect !== false ? "checked" : "") + '> tproxy_port_protect ' + ui.tip("TProxy 端口保护", "作用：防止未授权流量直接访问 dae 监听端口造成回环。网速：无影响。隐蔽性：防止本机 TProxy 端口被扫描利用。") + '</label>' +
        '          <label class="checkbox-row"><input id="dae-ackp" type="checkbox" ' + (cfg.auto_config_kernel_param !== false ? "checked" : "") + '> auto_config_kernel_parameter ' + ui.tip("自动调整内核转发参数", "作用：启动时自动开启 ip_forward 等 sysctl 参数。网速：保证转发正常工作。隐蔽性：无影响。") + '</label>' +
        '          <label class="checkbox-row"><input id="dae-insec" type="checkbox" ' + (cfg.allow_insecure ? "checked" : "") + '> allow_insecure ' + ui.tip("允许不安全 TLS 证书", "作用：跳过外部节点 TLS 证书校验（强烈建议关闭）。网速：无影响。隐蔽性：开启将易受中间人劫持。") + '</label>' +
        '          <label class="checkbox-row"><input id="dae-probe-en" type="checkbox" ' + (cfg.probe_alert_enabled !== false ? "checked" : "") + '> 全部节点不可用时发 SMTP 告警 ' + ui.tip("出口节点离线告警", "作用：当所有外部代理节点探测不可达时自动发送告警邮件。网速：无影响。隐蔽性：避免失联或意外走直连被计费。") + '</label>' +
        '        </div>' +
        '        <div class="form-grid">' +
        '          <div class="form-group" style="margin-bottom:0;"><label>附加直连规则（可选） ' + ui.tip("自定义直连规则", "作用：按 dae 规则语法强制某些域名/IP 走直连（如 dip(1.2.3.4) -> direct）。网速：直连免去中转。隐蔽性：仅按需要添加。") + '</label><textarea id="dae-ex-dir" rows="2">' + api.esc(cfg.extra_direct_rules || "") + '</textarea></div>' +
        '          <div class="form-group" style="margin-bottom:0;"><label>附加走代理规则（可选） ' + ui.tip("自定义代理规则", "作用：按 dae 规则语法强制指定目标走 my_group（如 domain(suffix:openai.com) -> my_group）。网速：取决于出口节点。隐蔽性：适合精准解锁分流。") + '</label><textarea id="dae-ex-prx" rows="2">' + api.esc(cfg.extra_proxy_rules || "") + '</textarea></div>' +
        '        </div>' +
        '      </div>' +
        '    </details>' +
        '  </div>' +
        '</div>' +
        '<div class="grid-2">' +
        '  <div class="card">' +
        '    <div class="card-header"><div><h3 class="card-title">出口节点 / 订阅</h3></div><div class="btn-row"><button id="dae-probe-btn" class="btn btn-ghost btn-sm" type="button">立即探活</button><button id="dae-add-node" class="btn btn-primary btn-sm" type="button">添加</button></div></div>' +
        '    <div class="card-body table-wrap"><table><thead><tr><th>名称</th><th>类型</th><th>探活</th><th>操作</th></tr></thead><tbody>' +
        (nodes.map(function (n) {
          return '<tr><td><strong>' + api.esc(n.name) + '</strong></td><td>' + api.esc(n.kind) + '</td><td><span class="pill ' + (n.is_alive ? "pill-green" : "pill-red") + '">' + (n.is_alive ? (n.last_latency_ms ? n.last_latency_ms + "ms" : "就绪") : "不可达") + '</span></td><td><button class="btn btn-danger-outline btn-xs dae-del-node" data-id="' + n.id + '">删</button></td></tr>';
        }).join("") || '<tr><td colspan="4" style="color:var(--muted);">请先添加至少一个外部出口节点或订阅</td></tr>') +
        '    </tbody></table></div>' +
        '  </div>' +
        '  <details class="gh-details" style="margin-top:0;">' +
        '    <summary>CDNIP 网段库 (' + cidrs.length + ' 条 · 同步于 ' + (cfg.geoip_last_synced_at ? api.esc(new Date(cfg.geoip_last_synced_at).toLocaleString()) : "内置种子") + ')</summary>' +
        '    <div class="gh-details-body">' +
        '      <div class="btn-row" style="margin-bottom:10px;"><button id="dae-sync-cdn" class="btn btn-ghost btn-sm" type="button">在线同步 CF/Fastly</button><button id="dae-add-cidr" class="btn btn-primary btn-sm" type="button">手动添加</button></div>' +
        '      <div class="table-wrap" style="max-height:280px;overflow-y:auto;"><table><thead><tr><th>提供商</th><th>CIDR</th><th>来源</th><th>操作</th></tr></thead><tbody>' +
        cidrs.map(function (c) {
          return '<tr><td>' + api.esc(c.provider) + '</td><td class="mono">' + api.esc(c.cidr) + '</td><td>' + api.esc(c.source) + '</td><td><button class="btn btn-danger-outline btn-xs dae-del-cidr" data-id="' + c.id + '">删</button></td></tr>';
        }).join("") +
        '      </tbody></table></div>' +
        '    </div>' +
        '  </details>' +
        '</div>';

      document.getElementById("dae-wan").value = curWan;
      document.getElementById("dae-policy").value = cfg.group_policy || "min_moving_avg";

      document.getElementById("dae-btn-save").addEventListener("click", async function () {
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
          ui.openModal("nodes-modal-host", "dae config.dae 预览", '<pre class="terminal-box">' + api.esc(r.config_dae) + '</pre>', "", 760);
        } catch (err) { api.toast(err.message, "error"); }
      });

      document.getElementById("dae-add-node").addEventListener("click", function () {
        ui.openModal("nodes-modal-host", "添加 dae 出口节点 / 订阅",
          '<div class="form-group"><label>类型</label><select id="dn-kind"><option value="node">单节点 (node)</option><option value="subscription">订阅链接 (subscription)</option></select></div>' +
          '<div class="form-group"><label>名称</label><input id="dn-name" type="text" placeholder="oracle-jp"></div>' +
          '<div class="form-group"><label>URI 链接</label><input id="dn-uri" type="text" placeholder="vless://... 或 https://..."></div>' +
          '<button id="dn-save" class="btn btn-primary" type="button">保存</button>', "", 540);
        document.getElementById("dn-save").addEventListener("click", async function () {
          try {
            await api.post("/api/nodes/dae/nodes", {
              kind: document.getElementById("dn-kind").value,
              name: document.getElementById("dn-name").value.trim(),
              uri: document.getElementById("dn-uri").value.trim(),
              enabled: true
            });
            ui.closeModal("nodes-modal-host");
            renderDaeTab(body);
          } catch (err) { api.toast(err.message, "error"); }
        });
      });

      document.getElementById("dae-add-cidr").addEventListener("click", function () {
        ui.openModal("nodes-modal-host", "添加 CDN 网段",
          '<div class="form-group"><label>提供商</label><input id="dc-prov" type="text" value="custom"></div>' +
          '<div class="form-group"><label>CIDR 网段 (IPv4 / IPv6)</label><input id="dc-cidr" type="text" placeholder="1.2.3.0/24"></div>' +
          '<button id="dc-save" class="btn btn-primary" type="button">保存并重编 geoip.dat</button>', "", 520);
        document.getElementById("dc-save").addEventListener("click", async function () {
          try {
            await api.post("/api/nodes/dae/cdn-cidrs", {
              provider: document.getElementById("dc-prov").value.trim(),
              cidr: document.getElementById("dc-cidr").value.trim()
            });
            ui.closeModal("nodes-modal-host");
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
      body.innerHTML = '<div class="card"><div class="card-body" style="color:var(--danger);">加载失败: ' + api.esc(err.message) + '</div></div>';
    }
  }

  async function openLinksModal(title, links) {
    if (!links.length) {
      api.toast("暂无已启用用户的分享链接", "error");
      return;
    }
    var html = links.map(function (l, i) {
      return '<div class="secret-box">' +
        '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;gap:8px;flex-wrap:wrap;">' +
        '  <strong>' + api.esc(l.email || l.username || "节点") + '</strong>' +
        '  <div class="btn-row"><button class="btn btn-ghost btn-xs lnk-copy" data-i="' + i + '" type="button">复制链接</button><button class="btn btn-primary btn-xs lnk-qr" data-i="' + i + '" type="button">二维码</button></div>' +
        '</div>' +
        '<div class="mono" style="font-size:11.5px;word-break:break-all;">' + api.esc(l.uri) + '</div>' +
        '<div id="qr-slot-' + i + '" style="margin-top:10px;text-align:center;"></div>' +
        '</div>';
    }).join("");
    ui.openModal("nodes-modal-host", title, html, "", 740);

    document.querySelectorAll(".lnk-copy").forEach(function (b) {
      b.addEventListener("click", function () {
        var uri = links[parseInt(b.getAttribute("data-i"), 10)].uri;
        ui.copyText(uri, "已复制分享链接");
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

  global.VpsModules = global.VpsModules || {};
  global.VpsModules.nodes = renderNodesModule;
})(window);
