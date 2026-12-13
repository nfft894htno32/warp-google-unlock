# 🚀 VPS 系统级 WARP 智能动态解锁与防送中脚本

[![Platform](https://img.shields.io/badge/platform-Debian%20%7C%20Ubuntu%20%7C%20CentOS-orange.svg)]()
[![Cloudflare WARP](https://img.shields.io/badge/Cloudflare-WARP-f38020.svg)]()

专为 Linux VPS 打造的**系统底层智能动态分流解锁方案**。针对 Google 全家桶、Google Play 商店、谷歌学术、YouTube Premium 以及主流 AI 服务（Gemini / ChatGPT / Claude）实现**精准定向分流**。

非目标流量（如 x.com、GitHub、普通外网访问等）**100% 走 VPS 原生网络**，既完美解除限制，又保持原生速度与低延迟！

---

## 🌟 核心特色与技术优势

- 🧠 **双栈送中与 AI 探测**：运行即自动检测 IPv4 + IPv6 双栈 Google 底层、YouTube 区域接口与 Gemini 可用性，未送中提示免装。
- 🔒 **安全回环与权限加固**：Dnsmasq 严格绑定 `127.0.0.1` / `::1`（杜绝公网 Open DNS Resolver 放大风险），WireGuard 私钥与凭证强制 `0600` 权限，安全备份并可无损恢复原生 `systemd-resolved` 与软链接 DNS。
- 🌐 **RFC 8200 合规双栈防泄漏**：采用 `MTU=1280`、独立策略路由表 `51888` 与 WireGuard `FwMark 51889` 防环隔离；若宿主机缺少 `ip6table_nat` 模块，自动阻断目标 IPv6 迫使回落 IPv4 走 WARP，杜绝原生 IPv6 泄漏。
- 🎯 **动态嗅探与三档分流模式**：采用 Dnsmasq + Ipset + Fwmark 策略路由，配合 `xt_owner` 安全透明接管本机直连 53 端口请求；支持 `full`（全量含视频流）、`google`（纯谷歌全家桶）、`lite`（搜索与 AI，不含 YouTube 以防 403）三档分级，并内置 3 分钟自愈守护 `warp-watchdog.timer`。
- 🌍 **原子换新与受限区规避**：注册并校验新凭证成功后再注销旧设备（遇到 Cloudflare 429 限流不毁现有隧道），自动规避 `CN / RU / HK / MO / BY / IR` 等受限出口。
- ⚡ **原生代理出站导出**：支持一键导出 `sing-box` / `Xray-core` 原生 `wireguard` 出站 JSON 片段，高阶用户可实现零内核侵入分流。

---

## 📥 一键安装与管理命令

在您的 Linux VPS（Debian / Ubuntu / CentOS / AlmaLinux / Rocky）终端中以 `root` 用户运行：

```bash
bash <(curl -sL https://raw.githubusercontent.com/nfft894htno32/warp-google-unlock/main/warp-google.sh)
```

> **提示**：脚本自带交互式控制台及非交互式 CLI 参数，支持：
> 1. `智能运行`（双栈检测送中 + 自动安装）
> 2. `强制安装 / 修复`（`full` 全量模式）
> 3. `测试当前解锁与归属状态`（真实链路端到端验证）
> 4. `彻底卸载恢复原生网络与 DNS`
> 5. `智能刷新 WARP 出口 IP`（原子换新，规避 CN/RU/HK 等受限区）
> 6. `强制安装轻量模式`（`lite` 搜索与 AI，不含 YouTube 以避免视频流 403）
> 7. `强制安装纯谷歌模式`（`google` 仅接管谷歌全家桶 + YouTube + Google AI，非谷歌流量全原生）
> 8. `导出 sing-box / Xray 原生 WireGuard 出站配置`（含 `reserved` 字节解码）
>
> **CLI 非交互用法**：`bash warp-google.sh --install [--mode full|google|lite]`、`--force`、`--check`、`--refresh`、`--export-proxy`、`--uninstall`、`--help`

---

## 📋 完整解锁域名与服务矩阵

系统支持**根域名全自动泛解析**，凡是以对应根域名结尾的**所有前缀子域名自动全部覆盖**：

| 业务矩阵 | 覆盖范围与关键说明 | 包含的根域名（所有二级/多级子域名全自动生效） |
| :--- | :--- | :--- |
| **Google 搜索与核心基础** | 搜索主站、全部 `.google` 顶级域、全球主流区域站点、登录认证与验证码、API 与骨干节点 | `.google` 全顶级域 (`google`)<br>`google.com` / `google.co.*` / `google.com.*` (18 个主流区域)<br>`googleapis.com(.cn)` / `gstatic.com(.cn)`<br>`googleusercontent.com` / `1e100.net`<br>`gmail.com` / `recaptcha.net`<br>`goo.gl` / `g.co` / `google.dev` / `web.dev` / `chrome.com` / `withgoogle.com`<br>`idx.dev` / `cloudworkstations.dev` / `doubleclick.net` |
| **Google 学术** | 谷歌文献检索、引用文献库 | 由 `google.com` / `google.com.hk` 全自动泛解析完美覆盖 |
| **Google Play 商店生态** | 商店主页、应用与游戏安装包下载 CDN、图标图片资源、Android 底层组件 | `android.com`<br>`googleplay.com`<br>`gvt1.com` *(核心APK下载CDN)*<br>`gvt2.com`<br>`gvt3.com`<br>`ggpht.com` *(高清图标截图)*<br>`app-measurement.com` |
| **YouTube 影音全系列** | 官网主页、短链接、视频与音频流切片 CDN、缩略图服务器（解决送中与后台播放限制） | `youtube.com`<br>`youtu.be`<br>`yt.be`<br>`googlevideo.com` *(核心视频流服务器)*<br>`ytimg.com` |
| **Google AI 矩阵** | Gemini AI 对话、开发者模型平台、DeepMind、Labs、Jules、NotebookLM 等 AI 工具 | `gemini.google.com`<br>`antigravity.google`<br>`aistudio.google.com`<br>`makersuite.google.com`<br>`bard.google.com`<br>`notebooklm.google`<br>`notebooklm.google.com`<br>`generativeai.google`<br>`labs.google`<br>`ai.google`<br>`ai.google.dev`<br>`jules.google`<br>`deepmind.com`<br>`deepmind.google` |
| **AI 对话全家桶** | ChatGPT、Sora、语音 WebRTC 与 Claude 官网与认证 | `chatgpt.com`<br>`openai.com`<br>`oaistatic.com`<br>`oaiusercontent.com`<br>`auth0.openai.com`<br>`sora.com`<br>`livekit.cloud`<br>`claude.ai`<br>`claude.com`<br>`anthropic.com` |

---

## 🔍 日常状态与流量检测方法

如需验证分流是否真正生效、流量是否确实走 WARP，可使用以下检测命令：

### 1. 验证防火墙分流命中（实时计数）
```bash
iptables -t mangle -L WARP_UNLOCK -v -n
```
- **解读**：输出前两列为 `pkts`（命中包数）和 `bytes`（流量大小）。当您访问 Google 或 AI 时，该数字持续递增，证明流量被精准捕获并引流。

### 2. 检查 WireGuard 隧道回包状态
```bash
wg show warp0
```
- **解读**：重点观察 `transfer: xx KiB received, xx KiB sent`。只要 `received` 大于 0 且有持续增长，证明隧道双向互通、回包完全正常。

### 3. 查看原生公网出口 IP（验证未分流网站走直连）
```bash
curl -4 -s ip.sb
```
- **解读**：返回 VPS 本机原生公网 IP，证明普通外网流量依然保持原生极速直连。

---

## 🛠️ 常见问题解答 (FAQ)

### Q: 为什么某些网站打开提示验证码或显示受限？
- 部分机房 IP 若曾被分配到俄罗斯或受限节点可能触发验证。直接在脚本菜单中选择选项 **`[5] 智能刷新 WARP 出口 IP`**，脚本将自动轮换直至锁定干净可用的非受限出口。

### Q: 卸载后系统是否会残留垃圾规则？
- 不会。在脚本菜单中选择选项 **`[4] 彻底卸载恢复原生网络与 DNS`**（或执行 `--uninstall`），脚本将安全清理自定义 `WARP_UNLOCK` / `WARP_DNS_OUT` 防火墙链、注销独立路由表 `51888`（不影响其他 `wg0` 隧道）、销毁 `ipset` 集合，并无损恢复原生 `systemd-resolved` 与 `/etc/resolv.conf` 软链接。
