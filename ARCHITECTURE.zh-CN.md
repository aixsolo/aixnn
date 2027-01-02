# AixNN 目录与系统架构

[返回首页](README.zh-CN.md) · [English](ARCHITECTURE.md)

**从 GitHub Releases 下载安装包的用户**，打开桌面端登录，或在终端运行 `aixnn-cli login` 即可。全新安装默认连接 `https://aixnn.com`。使用官方平台无需准备任何环境文件，服务端密钥也不应进入安装包。

## 一次连接如何建立

```mermaid
flowchart LR
    UI["桌面端或 CLI"] -->|HTTPS / WSS| CP["控制面"]
    Web["浏览器"] -->|HTTPS| CP
    CP --> DB[("PostgreSQL")]
    Host["接收端设备"] -->|在线状态和连接协商| CP
    UI <-->|QUIC 直连| Host
    UI <-.->|加密流量回退| R["中继"]
    R <-.-> Host
    Agent["本机智能体"] -->|MCP 或回环代理| UI
```

1. **确认身份**。控制面处理账号登录、设备注册和会话授权。桌面端与 CLI 共用[默认服务地址](headless-node/src/lib.rs)。桌面端可以恢复有效的已保存会话。CLI 登录可通过 `--server` 或 `AIXNN_CONTROL_PLANE` 指定自托管服务。
2. **申请权限**。接收端根据具体操作和已有授权决定是否放行。查看屏幕、键鼠操作、传输文件、共享 AI 工具分别受控。
3. **传输数据**。设备会话优先尝试 QUIC 直连，直连失败时可通过中继转发加密数据包。上图展示典型设备会话，SSH 网关、WebSSH、Orca 和虚拟局域网各有独立的数据通路。
4. **接入智能体**。AI Zone 通过本机回环代理提供已授权的工具。MCP 可通过可选控制组件开放设备操作。请在隔离环境里执行不受信任的工作负载。停止代理与撤销长期授权是两个操作。

## 目录速查

| 目录 | 负责的功能 |
| --- | --- |
| [tauri/src](tauri/src/) | React 桌面界面、设备工具、授权弹窗、AI Zone、设置 |
| [tauri/src-tauri](tauri/src-tauri/) | Rust 原生客户端、账号凭据、屏幕和输入、USB、网络及 MCP |
| [headless-node](headless-node/) | 共享传输库、CLI、OAuth 登录、无屏接收端、SSH 和 AI 代理 |
| [clients/local-agent](clients/local-agent/) | 访问本地智能体接口的 Python 客户端 |
| [backend/src](backend/src/) · [数据库迁移](backend/migrations/) | Axum 接口、账号与设备、权限、连接协商、中继注册和 PostgreSQL 表结构 |
| [relay](relay/) | 独立中继、可选 SSH 网关、TLS 与 Orca 桥接 |
| [site](site/) | 官网、控制台、浏览器登录授权、WebSSH 和 [Linux 安装程序](site/public/install.sh) |
| [packaging](packaging/) · [发布工作流](.github/workflows/release.yml) | macOS 的 libusb 准备、Linux 桌面与 USB 集成、打包和发布 |
| [assets](assets/) | README 公开图片 |

构建时请保留完整仓库。桌面端引用节点库，Linux CLI 复用桌面端的传输模块，中继引用后端和节点的桥接代码，网站也会引用部分桌面组件。控制面启动时从工作目录读取数据库迁移。

## 按进程选择配置

| 模板 | 使用方式 |
| --- | --- |
| [本地开发](.env.example) | 在全新仓库中，确认 `backend/.env` 不存在后再复制到该位置，调整 PostgreSQL 连接信息。客户端可选项已注释，按需单独传给对应进程。 |
| [生产控制面](backend/.env.example) | 由服务管理器注入。启动前在进程环境设置 `AIXNN_LOAD_DOTENV=false`，替换示例域名、数据库和邮件凭据。 |
| [独立中继](relay/.env.example) | 程序读取进程环境变量。[Compose](relay/docker-compose.yml) 读取 `relay/.env`，覆盖部分内部监听参数，依赖已有的 `shared_app` 外部网络。 |

- **本地开发**会在响应中返回验证和重置令牌，只能用于回环地址。后端从当前工作目录向上查找环境文件，已有进程变量优先。从后端目录启动时，已有的 `backend/.env` 比根目录文件优先。
- **生产环境**需要持久数据库、TLS 反向代理，以及邮箱验证和密码重置两条投递路径。控制面只监听回环地址，远程 PostgreSQL 使用 `sslmode=verify-full`。可选配置不启用时保留注释，空字符串也可能触发校验。
- **虚拟局域网**需要双方选择相同的传输方式。使用示例中的 `legacy_wss` 时，桌面端和 CLI 也要显式设置 `AIXNN_VIRTUAL_LAN_PROVIDER=legacy_wss`。使用 `cloudflare_turn` 时，服务端需同时配置两项 TURN 凭据。DNS 管理令牌单独保管。
- **中继注册**使用独立的 32 字节随机密钥，编码为无填充的 Base64URL。仅在控制面注册表与对应中继之间共享，不与 SSH 或 MFA 共用。

## 部署前验证

分别向两个进程提供对应配置后，在仓库根目录运行以下命令。

```sh
(cd backend && cargo run --locked -- --check-config)
(cd relay && cargo run --locked -- --check-config)
```

这些命令检查格式与必要参数，不会向外部服务验证凭据。进入 `backend/` 运行 `cargo run --locked` 后，程序会执行数据库迁移。本地模板的健康检查地址为 `http://127.0.0.1:39081/healthz`，预期返回 HTTP 204。官方站点不公开该路径。

## 官方登录与发布检查

[发布工作流](.github/workflows/release.yml)会在不发送账号密码的情况下检查官方授权页和登录接口，用本地模拟服务测试 CLI 登录，然后运行各平台构建出的客户端检查首次登录地址。检查不通过时阻止发布。真实账号登录、双重验证和设备审批仍需使用获授权的账号验证。
