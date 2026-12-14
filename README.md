# VPS Hub

面向 **Oracle Cloud ARM64 (`aarch64`)** 与 **GCP e2-micro（1 GB RAM）AMD64 (`x86_64`)** 深度优化的单二进制全栈一体化 VPS 控制面板。

- **交付形态**：纯 Go `CGO_ENABLED=0` 单二进制（`modernc.org/sqlite` + `go:embed` 纯原生 HTML/CSS/Vanilla JS 前端，零 npm/Webpack 构建链）。
- **低内存护航**：核心底座 (`vps-hub`、`xray`、`caddy`、`dae`) 配置 `OOMScoreAdjust=-500`，高耗内存的 Chromium 保活子进程组强制串行 + `OOMScoreAdjust=500` 与进程组强杀清理。
- **零命令注入与原子配置**：所有外部调用采用 `exec.Command(bin, args...)` 参数数组；Caddy / Xray / Hysteria 2 / dae 配置严格执行「写临时文件 → 原生命令校验 → 备份旧配置 → 原子 Rename → reload/restart 失败自动回滚」。

---

## 核心特性

1. **概览首页与小白体验 (`Dashboard` & 全局交互)**
   - 采用现代「左侧固定边栏 + 顶部精简栏 + 主内容区」布局，原生支持浅色/深色主题切换持久化与移动端抽屉导航。
   - **全局可折叠 SSE 任务日志抽屉**：统一承接软件安装、证书签发、保活测试与加密备份实时日志流；错误 Toast 常驻并支持一键复制排查，跨标签切换带脏表单保护。
   - **实时 KPI 与 5 步新手上路向导**：并发汇总 CPU/负载、内存/Swap、系统磁盘与本月出站流量（75%/90% 阈值变色预警），基于后端真实状态自动追踪 5 步开箱进度与异常风险提醒，支持一键折叠。

2. **软件商店 (`Store`) & 双轨依赖快照 (`sync-deps.yml`)**
   - 统一维护可配置 Release Registry 与 GitHub 加速前缀；卡片支持关键字检索并精简为「主操作 + 次操作 + 更多下拉菜单」，面板迁移至 `:443` 后自动禁用 `xray`/`caddy` 停止操作防止失联。
   - **8 款二进制/脚本软件**（Xray-core、Caddy、HyNetworks/hysteria、dae、OpenList、acme.sh、Teldrive 2.0.17、Rclone）：首次安装优先拉取本仓库 `deps-snapshot-v1` 的 `deps-manifest.json` 并强制 SHA-256 校验，未命中时平滑降级直连上游官方 Release；不锁定版本软件支持一键「升级官方最新版」或「回退至快照版」。
   - **系统软件门禁**：dae 强制预检 Linux 内核 ≥ 5.8、`BTF` 与非容器环境；网站保活 Chromium 强制检测物理内存 + Swap ≥ 2 GB（支持前端一键创建 2 GB Swap，Ubuntu 自动通过 `ppa:xtradeb/apps` 避开 Snap）。
   - **Teldrive 2.0 + Rclone 两阶段向导**：自动探测外部 PostgreSQL 主版本号（供后续 `pg_dump` 版本对齐），生成规范 `config.toml` 与本地 `127.0.0.1:18080` WebDAV 挂载服务。

3. **网站管理 & acme.sh 证书中心 (`Sites`)**
   - 支持静态、PHP 8.3 FPM、反向代理与面板域名站点；自动屏蔽 `/.env*`、`/.git*`、`*.sqlite*` 等敏感路径，文件管理器支持拖拽上传、剥离顶层目录与损坏包自动回滚。
   - **Caddy / Xray 原子状态机**：白话展示「标准 HTTPS 模式」与「与 Xray Reality 共用 443 模式」切换状态；冷启动期间 Xray (`:443`) `dokodemo-door` 透传至 Caddy (`127.0.0.1:8443`)，启用 Xray Reality 本地回落 (`xver: 1`) 时自动注入 `proxy_protocol` 包装，`:80` 始终保持明文 HTTP ACME webroot。
   - 集成 acme.sh（Google Trust Services EAB / Let's Encrypt / ZeroSSL，HTTP-01 & DNS-01 明文核对切换），证书剩余 < 15 天且续期失败发邮件告警；独立「面板 443 隐身迁移」子页提供 3 步前置自检，一键将面板迁移至 `https://<域名>:443/<随机路径>`。

4. **节点管理 (`Nodes`)**
   - **Xray-core 2026**：支持 RAW (XTLS-Vision) / XHTTP (SplitHTTP 全参数) / gRPC、X25519 纯 Go 生成、多 shortId、后量子 ML-DSA-65 / ML-KEM-768 VLESS Encryption、自定义指纹与 `vless://` 二维码。
   - **Hysteria 2 2026**：UDP `:443` + 端口跳跃 (`VPSHUB_HY2_HOP`)、2:5 QUIC 窗口校验、BBR / Brutal / obfs / v2.14 ACL、`disableStatelessReset`、`trafficStats` 密钥及 `hysteria2://` 二维码（硬约束禁止开启 `listenHTTP/listenHTTPS` 防与 Xray TCP 443 冲突）。
   - **官方强抗审查一键配置与直连主机切换**：Xray（Vision / XHTTP）与 Hysteria 2 均提供只填草稿、不直接写库的一键推荐配置生成，配合纯前端「一键清空表单」与「恢复已保存」操作；分享链接弹窗支持候选直连 IP / 灰云域名切换与自定义输入，避免误填 Cloudflare 橙云代理域名。
   - **dae 透明分流（GCP 防 CDN 扣费强化）**：纯 Go 原生手写 v2ray `GeoIPList` protobuf 生成 `/usr/local/share/dae/geoip.dat`（含 `PRIVATE` 与 `CDNIP`），一键同步 Cloudflare/Fastly 官方 CIDR，自动合成防失联 `must_direct` 规则与节点探活告警。

5. **防火墙管理 & 月出站流量熔断 (`Firewall`)**
   - 双栈 `iptables` / `ip6tables` 置顶挂载 `VPSHUB_IN`（高于 Oracle Cloud 默认 REJECT 规则），支持 `VPSHUB_HY2_HOP` 端口跳跃与常用端口预设。
   - **30 秒死手回滚开关**：任何规则变更前快照备份，30 秒内未收到前端确认自动还原旧规则，严禁封锁 SSH / 面板端口。
   - **月出站流量熔断**：按月统计网卡 `tx_bytes`（支持跨重启 `boot_id` 累加），80%/90% 发商业风 HTML 预警邮件，100% 优雅暂停高耗流服务（面板已迁移 `:443` 时自动降级透传以保 SSH 与面板在线）；解除熔断支持选择「本月临时放行不复发」或「调高本月阈值并恢复」。

6. **网站保活引擎 (`Keepalive`)**
   - 基于 `go-rod/rod` + `stealth`，内置 x10Hosting、Alwaysdata 与自定义模板，支持 2Captcha / CapSolver、本地 HTTP->SOCKS5 带鉴权转发代理、TOTP < 5s 周期保护、1h→6h→24h 退避重试、CID 全页故障截图邮件告警，Cron 调度支持浏览器本地时区实时换算预览。

7. **加密备份与还原中心 (`Backup`)、系统设置 (`Settings`) & HTML SMTP 通知**
   - SQLite `VACUUM INTO` 一致性快照 + 动态感知 Teldrive 2.0 & 匹配版本 `pg_dump --format=custom`，经 Argon2id + AES-256-GCM (`VPSHUB1\x00`) 加密上传至私有 GitHub Release；支持保存前直接测试 GitHub 仓库与 PAT 推送权限，Cron 调度同样实时换算浏览器本地时间。
   - 自动按保留份数清理旧 Release 与 Git Tag，更新仓库根目录脱敏 `BACKUPS.md` 台账，并发送商业风成功/失败 HTML 邮件；SMTP 邮件通知支持未保存草稿直测。
   - 还原支持「解密预检 -> 跨架构提醒 -> 默认不改动外部 PG（勾选高危确认方执行 `pg_restore`）」，还原后触发面板重启时自动弹窗倒计时并引导新入口地址；同时支持 `vps-hub restore` 离线裸机恢复。
   - **安全中心**：TOTP 2FA 绑定支持离线渲染 SVG 二维码与 Base32 密钥一键复制，活跃会话支持踢出其他终端。

---

## 快速冷启动安装

适配 **Debian 12/13** 与 **Ubuntu 22.04/24.04**（`amd64` / `arm64`）：

```bash
curl -fsSL https://raw.githubusercontent.com/meijia115/2027vpshub/main/deploy/install.sh | sudo bash
```

> 可选环境变量：`VPS_HUB_REPO`（默认 `meijia115/2027vpshub`）、`VPS_HUB_VERSION`（默认 `latest`）。

安装完成后，脚本将在终端输出：
- 随机高位端口与 16 位随机隐身入口 URL：`https://<VPS_IP>:<随机端口>/<16位hex>/`（访问根目录 `/` 直接返回 `404`）
- 初始随机强密码（Argon2id 存储）与 SSH 隧道备选命令
- Oracle Cloud 安全列表 / GCP 防火墙放行提醒

---

## Oracle Cloud ARM & GCP e2-micro 适配建议

- **Oracle Cloud ARM64**：系统默认带有高优先级 `INPUT REJECT` 规则；VPS Hub 通过 `-I INPUT 1 -j VPSHUB_IN` 确保控制台规则优先级高于厂商默认拦截规则。仍需在 OCI 控制台 VCN 安全列表放行 TCP `80/443/面板端口`（以及 Hy2 UDP 端口）。
- **GCP e2-micro (1 GB RAM / 200 GB 出站限制)**：
  - 启用网站保活 Chromium 前，建议在「软件商店」点击「一键创建 2 GB Swap」。
  - 在「防火墙管理 -> 月出站流量熔断」配置每月 180 GB 阈值（留足 20 GB 缓冲），避免超额扣费。
  - 在「节点管理 -> dae 透明分流」点击「一键应用 GCP 防 CDN 扣费预设」并同步 Cloudflare/Fastly CIDR。

---

## 依赖快照工作流 (`sync-deps.yml`) 与发版流程

### 1. 同步/刷新 8 款上游软件双轨快照
在 GitHub 仓库 **Actions -> Sync Dependency Snapshot (`workflow_dispatch`)** 点击运行（默认 Tag `deps-snapshot-v1`），即可自动校验官方哈希并发布统一 `deps-manifest.json` 与 `SHA256SUMS`。

### 2. GitHub Actions CI & 正式发版（Windows PowerShell 5.1 示例）

```powershell
git add . ; git commit -m "feat: release v1.0.0" ; git push origin main
git tag v1.0.0 ; git push origin v1.0.0
```

推送后，`.github/workflows/ci.yml` 自动执行 `go mod tidy`、`go vet ./...`、`CGO_ENABLED=0 go test -v ./...` 及双架构编译验证；打 `v*` Tag 时 `.github/workflows/release.yml` 自动打包 `vps-hub-linux-amd64`、`vps-hub-linux-arm64` 与无路径前缀 `SHA256SUMS` 并发布至 GitHub Releases。

---

## CLI 救砖与运维命令

```bash
vps-hub info                                  # 查看当前面板入口 URL、2FA 状态与核心服务状态
vps-hub reset-pwd                             # 重置主管理员密码（可加 --password <新密码>）并清空锁定
vps-hub reset-2fa                             # 紧急关闭 TOTP 2FA 双因素认证
vps-hub firewall-reset                        # 紧急清空自定义拦截规则，仅放行 SSH 与面板端口
vps-hub restore --file <backup.enc>           # 裸机离线交互式解密还原（可加 --restore-pg / --yes）
vps-hub version                               # 查看构建版本信息
```
