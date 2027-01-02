# AixNN

**连接你、你的 AI Agent 和你的任何设备。**

在你授权的范围内，Agent 自己完成任务，无需停下等你提供一步步配合。

AixNN 把远程桌面、异地组网、USB 映射和网络代理放进同一个开源工作台。你可以亲自操作，也可以通过 MCP 把已授权的操作交给个人 Agent。

[官网](https://aixnn.com) · [下载客户端](https://aixnn.com/download/) · [版本发布](https://github.com/aixsolo/aixnn/releases) · [English](README.md) · [目录与架构](ARCHITECTURE.zh-CN.md)

[![Discord](https://img.shields.io/badge/Discord-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/AMDPKXAGw) [![Follow on X](https://img.shields.io/badge/Follow%20on%20X-111827?style=for-the-badge&logo=x&logoColor=white)](https://x.com/aixsolocom) [![GitHub stars](https://img.shields.io/github/stars/aixsolo/aixnn?style=for-the-badge&logo=github&color=087EA4)](https://github.com/aixsolo/aixnn/stargazers)

![AixNN 连接桌面、服务器、USB 外设和 AI 工具](assets/aixnn-cover.jpg)

## 🌍 我们的愿景

我们希望你能把一整件事交给个人 Agent。你说清目标，决定它能用哪些设备和工具、能做哪些操作、授权持续多久。Agent 在这个范围内自主完成工作。需要更多权限时，它先问你。你可以随时查看进度、叫停任务或收回授权。

今天，AixNN 已经能跨网络连接桌面、无屏服务器和 AI 工具。设备优先尝试 QUIC 直连，无法直连时可以通过中继传输加密流量。你可以按需授权，设置有效期，随时撤销访问。

**下一步想实现的体验** · 睡前选好测试机，指定允许执行的命令、日志目录和截止时间。智能体在夜间跑完测试，早晨交回报告并自动归还权限。你随时能查看进度或叫停任务。这套端到端流程仍在规划中。

## 🧰 选择设备工具

打开「设备」，选择一台电脑，再选择这次工作需要的工具。接收端的权限和系统能力决定了哪些工具可用。只想看画面时，从「仅查看」开始。

<p align="center"><img src="assets/device-tools.png" width="490" alt="Windows 设备的工具选择面板"></p>

| 功能模块 | 能做什么 |
| --- | --- |
| 🖥️ 远程控制 · 仅查看 | 先看画面，需要操作时再申请键鼠权限。支持的设备还可锁屏、注销或重启。 |
| 📁 文件管理 | 取回构建产物、上传补丁。读取和写入可以分别授权。 |
| ⌨️ SSH · WebSSH | 从终端或浏览器检查服务状态，无桌面环境的 Linux 服务器可以通过 CLI 接入。 |
| 📺 无线投屏 | 把手机画面投到支持的接收端，适合演示操作、复现移动端问题。 |
| 🔀 端口映射 · 网络代理 | 把一个内网服务映射到本地端口，或让支持 SOCKS5 的应用通过已授权的设备访问网络。 |
| 🔌 远程 USB | 使用接在另一台电脑上的外设。连接前先检查两端系统与驱动的支持情况。 |
| ✨ AI 工具共享 | 在 AI Zone 选择可调用的模型或工具，按设备设置白名单和令牌额度，服务商密钥保留在主机。 |
| 🤖 智能体控制（MCP） | 按需启用 `aix-control` 组件，把设备操作提供给 MCP 客户端。授权前先查看可调用的工具。 |

## 🔗 连接云端智能体与编程工具

在云电脑里工作时，你可以让其中的工具调用另一台电脑上已授权的 AI 服务。代理和调用工具需要运行在**同一个网络命名空间**中，服务商密钥保留在主机上。

| 运行环境 | 接入方式 |
| --- | --- |
| [Muse](https://muse.ai/) | Linux 安装程序会识别 Muse 运行环境，在工作区可写时复用 `~/workspace/aixnn`。虚拟机运行期间，[会话守护进程](headless-node/src/cli/daemon/session.rs)可帮助恢复断开的连接。 |
| [Grok Bot](https://grok.com/help/products-and-models/what-is-grok-bot) | 环境允许时，在 Bot 虚拟机内运行 CLI。使用 WebSocket 的客户端可连接「Orca WS / GrokBot」通道，以代理实际输出的地址为准。 |
| [OpenAI Dots](https://help.openai.com/en/articles/20001530-getting-started-with-your-dot) | **通用接入方案，尚未实测。** 如果云电脑允许运行 CLI、对外联网，且调用工具支持自定义本地接口，就可以尝试下方代理方案。目前没有 Dots 专用连接器。 |
| Codex · Claude · Gemini · Orca | 按客户端协议选择代理显示的 OpenAI、Anthropic、Gemini 或 WebSocket 地址，主机需已授权对应工具。 |

<details>
<summary>🔌 在 Linux 云电脑或容器中连接</summary>

1. 在主机的 AI Zone 选择共享工具，授权给调用端设备，并设置令牌额度。
2. 在云端工作区登录 AixNN CLI。将示例数字换成**共享工具的主机设备 ID**，运行命令后按提示批准连接。

```sh
aixnn-cli ai-proxy --device 123456789012 --listen 127.0.0.1:18317
```

3. 保持代理运行，在同一环境的另一个终端配置调用工具。兼容 OpenAI 的客户端可使用 `OPENAI_BASE_URL=http://127.0.0.1:18317/v1`。核对授权列表后，先发一条小请求。
4. 按 Ctrl+C 停止代理。任务完成后，在主机上撤销不再需要的授权。

桌面端也可以从「设备 → AI 工具共享 → 本机转发代理」复制配置。代理仅监听本机回环地址。这些配置只影响工作区里支持自定义接口的工具，不会切换平台内置助手的模型。

</details>

## 🧩 用熟悉的工具理解 AixNN

| 🖥️ [RustDesk](https://github.com/rustdesk/rustdesk) | 🌐 [Tailscale](https://github.com/tailscale/tailscale) | 🔌 [USB/IP](https://docs.kernel.org/usb/usbip_protocol.html) | 🔀 [frp](https://github.com/fatedier/frp) |
| :---: | :---: | :---: | :---: |
| 远程桌面 | 异地组网 | 远程 USB | 端口映射与反向代理 |
| 查看画面、控制键鼠、传输文件 | 让不同网络的设备加入同一虚拟局域网 | 在本机使用接在远端电脑上的外设 | 把内网服务映射到本地，或通过中继反向代理 Orca |

**再加上 AI 工具共享与 Agent 控制。** 比如，你可以用笔记本打开办公室的开发面板，让个人 Agent 通过 MCP 操作已授权的测试机，同时把模型密钥留在主机上。

<sub>以上项目用于说明相似的使用场景。AixNN 的具体能力、协议和平台支持见下文。</sub>

## 🛠️ 三种日常工作方式

**让 Claude 自己找齐资料** · 你只需说一句「帮我查查昨晚的构建为什么失败了」。接入 AixNN 并获得授权后，Claude 就能自己去服务器查日志、到办公电脑上读项目配置，对照两边的信息排查原因，不用等你切换设备、找文件、逐个上传。

**和同事一起排查界面问题** · 先让同事仅查看桌面，跟着你走一遍操作流程。需要对方亲自复现时，再允许本次会话使用键鼠，结束后撤销授权。

**调用另一台机器上的模型** · 在主机的 AI Zone 选好工具，允许指定设备访问，设置用量额度。从客户端发起一次小请求，在主机核对用量，再决定是否运行更长的任务。

## ⚙️ 配置接收端

<img align="right" src="assets/settings.png" width="225" alt="个人中继、驱动与智能体设置">

**会话管理** · 设置登录时自动启动，并指定远程桌面空闲多久后断开，减少无人使用的长连接。

**个人流量中继** · 在设置中创建节点，生成安装命令，在自己管理的服务器上执行。之后可以修改节点名称、地址和端口。安装命令请妥善保管。

**虚拟驱动** · 查看扩展显示器、虚拟麦克风和远程 USB 的支持状态，按工作需要安装相应组件。

**智能体接入** · 按需启用控制组件，根据设置页提供的配置接入 MCP 客户端。工具授权无法隔离任意代码，运行不受信任的任务时请使用独立虚拟机或沙箱。

<br clear="all">

## 🚀 开始使用

**直接登录官方平台** · 从 GitHub Releases 安装的桌面端和 CLI 默认使用 [aixnn.com](https://aixnn.com)。全新安装后，在桌面端登录或运行 `aixnn-cli login` 即可，无需创建 `.env` 或部署服务器。已有的自托管配置和有效会话会保留。

自己部署请参阅[目录与架构](ARCHITECTURE.zh-CN.md)，按用途选择[本地开发](.env.example)、[生产控制面](backend/.env.example)或[独立中继](relay/.env.example)模板。

1. 在两台自己管理的电脑上安装[桌面端](https://aixnn.com/download/)。
2. 查看接收端的设备 ID 和访问设置。从另一台电脑发起「仅查看」请求，在接收端批准。
3. 确认画面后结束会话，检查现有授权，再按需开启其他工具。

<details>
<summary>📦 本地构建与自托管</summary>

克隆完整仓库，准备稳定版 Rust、Node.js 22、Python 3 和 [Tauri 系统依赖](https://v2.tauri.app/start/prerequisites/)。

```sh
git clone https://github.com/aixsolo/aixnn.git
cd aixnn
(cd tauri && npm ci && npm run tauri:dev)
```

[英文版构建指南](README.md#-get-started)提供 Linux CLI、网站、中继和临时 PostgreSQL 控制面的启动命令。本地开发示例会返回验证令牌，只能在回环地址使用。生产环境请关闭开发选项，配置持久数据库、邮件服务和 TLS 反向代理，通过运行环境注入密钥。

</details>

## ⭐ GitHub Star 增长趋势

[查看 GitHub 收藏者](https://github.com/aixsolo/aixnn/stargazers) · <a href="https://discord.gg/AMDPKXAGw"><img src="https://cdn.simpleicons.org/discord/5865F2" width="20" height="20" align="absmiddle" alt=""> 加入 Discord 讨论</a>

<a href="https://www.star-history.com/#aixsolo/aixnn&amp;Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=aixsolo/aixnn&amp;type=date&amp;legend=top-left&amp;theme=dark">
    <img src="https://api.star-history.com/svg?repos=aixsolo/aixnn&amp;type=date&amp;legend=top-left" width="680" alt="GitHub Star History · aixsolo/aixnn">
  </picture>
</a>

## 📜 发布与许可

[GitHub Actions](.github/workflows/release.yml) 按版本标签构建 macOS、Windows、Debian 安装包和 Linux CLI。下载后请核对 `SHA256SUMS`。GitHub 构建不含发布者签名、Apple 公证或应用内更新签名。

请通过[安全报告渠道](SECURITY.md)私下报告漏洞。

版权所有 © 2026 AixNN 贡献者。项目采用 [AGPL-3.0-or-later](LICENSE)。[Wintun](tauri/src-tauri/resources/windows/WINTUN-LICENSE.txt)、[NVIDIA 编码接口头文件](tauri/src-tauri/src/native_video/nvEncodeAPI.h)等第三方组件保留各自的许可。macOS 包含 libusb 的许可、对应源码和重建脚本。
