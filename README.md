# AixNN

**Connect with your AI agent and any of your devices.**

Within the permissions you grant, your agent completes tasks on its own without stopping to wait for your input at every step.

AixNN brings remote desktop, private networking, USB sharing and proxies into one open-source workspace. Operate a device yourself or let your personal AI agent use approved controls through MCP.

[Website](https://aixnn.com) · [Download](https://aixnn.com/download/) · [Releases](https://github.com/aixsolo/aixnn/releases) · [简体中文](README.zh-CN.md) · [Architecture](ARCHITECTURE.md)

[![Discord](https://img.shields.io/badge/Discord-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/AMDPKXAGw) [![Follow on X](https://img.shields.io/badge/Follow%20on%20X-111827?style=for-the-badge&logo=x&logoColor=white)](https://x.com/aixsolocom) [![GitHub stars](https://img.shields.io/github/stars/aixsolo/aixnn?style=for-the-badge&logo=github&color=087EA4)](https://github.com/aixsolo/aixnn/stargazers)

![AixNN connects desktops, servers, USB hardware and AI tools](assets/aixnn-cover.jpg)

## 🌍 Our vision

We want you to be able to hand an entire job to your personal AI agent. You set the goal, choose the devices and tools it can use, and decide which actions it can take and for how long. Your agent works independently within those limits and asks before going further. You can check progress, stop the job or revoke access at any time.

AixNN already connects desktops, headless servers and AI tools across networks. It tries a direct QUIC connection first and can carry encrypted traffic through a relay when the peers cannot connect directly.

**Where we’re headed** · Choose a test machine, a command, a log directory and a deadline. An agent runs the suite overnight, returns a report and relinquishes access. You can inspect progress or stop the job. This end-to-end workflow is on the roadmap.

## 🧰 Choose a device tool

Open **Devices**, select a computer and choose the tool for the job. The receiving device determines what is available. Start with **View only** if you just need to see the screen.

<p align="center"><img src="assets/device-tools.png" width="490" alt="Device tool picker on Windows"></p>

| Module | What you can do |
| --- | --- |
| 🖥️ Remote control · View only | Watch a session or request keyboard and mouse access. Lock, sign out or restart a supported computer from its power controls. |
| 📁 Files | Retrieve a build or upload a patch. Grant read and write separately. |
| ⌨️ SSH · WebSSH | Inspect a Linux service from a terminal or browser. Use the CLI on machines without a desktop. |
| 📺 Wireless cast | Show a phone screen on a supported receiver for a demo or troubleshooting session. |
| 🔀 Port forward · Network proxy | Map one private service to a local port, or route a SOCKS5-aware application through an approved host. |
| 🔌 Remote USB | Attach a peripheral connected to another machine. Check driver and platform support at both ends first. |
| ✨ AI Tool Sharing | Choose which devices can call a model or tool in AI Zone. Set token limits and keep the provider key on the host. |
| 🤖 Agent Control (MCP) | Enable the optional `aix-control` component to expose device actions to an MCP client. Review the tools before granting access. |

## 🔗 Connect a cloud agent or coding tool

AixNN lets software running in a cloud workspace call tools you approve on another computer. Run the proxy **in the same network namespace as the client**. The provider key stays on the host.

| Environment | How to connect |
| --- | --- |
| [Muse](https://muse.ai/) | The Linux installer recognizes Muse runtimes and reuses `~/workspace/aixnn` when writable. The [session watchdog](headless-node/src/cli/daemon/session.rs) helps recover from disconnects while the VM is running. |
| [Grok Bot](https://grok.com/help/products-and-models/what-is-grok-bot) | Run the CLI in the bot VM if permitted. For a WebSocket client, use the **Orca WS / GrokBot** address only when the proxy prints it. |
| [OpenAI Dots](https://help.openai.com/en/articles/20001530-getting-started-with-your-dot) | **Experimental, unverified.** A tool running on the dot’s computer could use the generic proxy if the environment allows the CLI, outbound connections and a configurable local endpoint. There is no dedicated Dots connector. |
| Codex · Claude · Gemini · Orca | Use the matching OpenAI, Anthropic, Gemini or WebSocket endpoint shown by the proxy. The host must grant a compatible tool. |

<details>
<summary>🔌 Connect from a Linux VM or container</summary>

1. In **AI Zone** on the host, share a tool with the client device and set its token budget.
2. Sign in to the AixNN CLI inside the workspace. Replace the example number with the **host’s device ID** and approve the request when prompted.

```sh
aixnn-cli ai-proxy --device 123456789012 --listen 127.0.0.1:18317
```

3. Leave the proxy running. In a second terminal, configure your tool with the printed endpoint, such as `OPENAI_BASE_URL=http://127.0.0.1:18317/v1` for an OpenAI-compatible client. Check the allowed tool list and try one small request.
4. Press Ctrl+C to stop the proxy. Revoke the grant on the host when you no longer need it.

On desktop, open **Devices → AI Tool Sharing → Local loopback proxy** and copy the configuration for your client. Keep the listener on loopback. These settings apply to configurable tools inside the workspace, not the provider’s built-in assistant.

</details>

## 🧩 AixNN in familiar terms

| 🖥️ [RustDesk](https://github.com/rustdesk/rustdesk) | 🌐 [Tailscale](https://github.com/tailscale/tailscale) | 🔌 [USB/IP](https://docs.kernel.org/usb/usbip_protocol.html) | 🔀 [frp](https://github.com/fatedier/frp) |
| :---: | :---: | :---: | :---: |
| Remote desktop | Private networking | Remote USB | Port forwarding and reverse proxying |
| View a screen, take control or transfer files | Join devices on different networks to one virtual LAN | Use a peripheral attached to a remote computer | Map a private service to a local port or reverse proxy Orca through a relay |

**Add AI tool sharing and agent control.** Open your office development dashboard on your laptop, let your agent operate an approved test machine through MCP, and keep model credentials on the host.

<sub>These projects illustrate familiar workflows. See below for the specific tools, protocols and platforms AixNN supports.</sub>

## 🛠️ Three ways to work

**Let Claude gather what it needs** · Ask “Why did last night’s build fail?” Once connected through AixNN with the right permissions, Claude can pull logs from your server and compare them with the project configuration on your work computer. It can get started without waiting for you to switch devices, hunt down files or upload them one by one.

**Pair with a teammate** · Start a view-only session so both of you can follow the same build. If your teammate needs to reproduce a UI bug, approve input for that session and revoke it when you finish.

**Use a model on another machine** · On the host, select a tool in AI Zone, allow a specific device and set a budget. Run a small request from the client and check usage on the host before allowing a longer job.

## ⚙️ Configure the host

<img align="right" src="assets/settings.png" width="225" alt="Relay, drivers and agent settings">

**Sessions** · Choose whether the app launches at sign-in and how long an idle remote desktop stays connected.

**Personal relay** · Create a node in Settings to generate an installation command. Run it on a server you manage and review its address and port. Keep the generated command private.

**Virtual drivers** · Check the status of the extended display, virtual microphone and USB support. Install only the components your workflow needs.

**Agent access** · Enable the control component on demand and connect your MCP client using the configuration shown in Settings. A tool grant does not isolate arbitrary code. Use a separate VM or sandbox for untrusted workloads.

<br clear="all">

## 🚀 Get started

**Sign in to the official service** · Fresh installs from GitHub Releases use [aixnn.com](https://aixnn.com) by default. Sign in from the desktop app or run `aixnn-cli login`. No `.env` file or server setup is required. Existing self-hosted settings and valid sessions are preserved.

For self-hosting, see the [architecture guide](ARCHITECTURE.md) and choose the [local development](.env.example), [production control plane](backend/.env.example) or [standalone relay](relay/.env.example) template.

1. Install the [desktop app](https://aixnn.com/download/) on two computers you control.
2. Check the receiving computer’s device ID and access settings. Request **View only** from the second computer and approve it on the receiver.
3. End the session and review the grants before adding another tool.

<details>
<summary>📦 Build the desktop app, Linux CLI, website and relay</summary>

Clone the full tree. The CLI, desktop, relay and website share source files. Use stable Rust, Node.js 22 with npm, Python 3 and the [Tauri 2 prerequisites](https://v2.tauri.app/start/prerequisites/) for your OS.

```sh
git clone https://github.com/aixsolo/aixnn.git
cd aixnn
# Desktop development
(cd tauri && npm ci && npm run tauri:dev)
```

Run these independently from the repository root.

```sh
# Linux CLI
cargo build --release --locked --manifest-path headless-node/Cargo.toml --features cli --bin aixnn-cli
# Website
(cd site && npm ci && npm run build)
# Standalone relay
cargo build --release --locked --manifest-path relay/Cargo.toml
```

</details>

<details>
<summary>🐘 Run a local control plane with PostgreSQL</summary>

Use a disposable PostgreSQL 16 database. The following example requires Docker and OpenSSL. It binds both services to loopback and returns development verification and reset tokens in API responses. **Never expose this instance to a network.**

```sh
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
docker run --rm -d --name aixnn-dev-db -e POSTGRES_PASSWORD -p 127.0.0.1:55432:5432 postgres:16-alpine
until docker exec aixnn-dev-db pg_isready -h 127.0.0.1 -U postgres; do sleep 1; done
(
  cd backend || exit 1
  export DATABASE_URL="postgres://postgres:$POSTGRES_PASSWORD@127.0.0.1:55432/postgres"
  export APP_ENV=development CONTROL_PLANE_BIND=127.0.0.1:39081 AIXNN_LOAD_DOTENV=false
  export AIXNN_DEV_EXPOSE_VERIFICATION_TOKEN=true AIXNN_DEV_EXPOSE_PASSWORD_RESET_TOKEN=true
  cargo run --locked
)
```

In another terminal, run `curl -i http://127.0.0.1:39081/healthz`. Expect HTTP 204. Stop the server with Ctrl+C, then run `docker stop aixnn-dev-db` to discard the database.

For production, use the [backend Dockerfile](backend/Dockerfile), persistent PostgreSQL and a TLS reverse proxy. Set `APP_ENV=production`, bind the server to loopback, disable both development flags and configure email delivery with `RESEND_API_KEY`, `RESEND_FROM_EMAIL` and `AIXNN_DOMAIN`. Inject secrets at runtime. Use `sslmode=verify-full` for a remote database. Building the clients locally does not switch their default service endpoints.

</details>

## ⭐ Star history

[View stargazers on GitHub](https://github.com/aixsolo/aixnn/stargazers) · <a href="https://discord.gg/AMDPKXAGw"><img src="https://cdn.simpleicons.org/discord/5865F2" width="20" height="20" align="absmiddle" alt=""> Join the discussion on Discord</a>

<a href="https://www.star-history.com/#aixsolo/aixnn&amp;Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=aixsolo/aixnn&amp;type=date&amp;legend=top-left&amp;theme=dark">
    <img src="https://api.star-history.com/svg?repos=aixsolo/aixnn&amp;type=date&amp;legend=top-left" width="680" alt="GitHub Star History · aixsolo/aixnn">
  </picture>
</a>

## 📜 Releases and license

The [release workflow](.github/workflows/release.yml) builds macOS, Windows and Debian installers plus a Linux CLI archive for matching version tags. Verify downloads against `SHA256SUMS`. GitHub builds do not include publisher signatures, Apple notarization or signed in-app updates.

Report vulnerabilities privately using the [security policy](SECURITY.md). Share feature requests and your first workflow on <a href="https://discord.gg/AMDPKXAGw"><img src="https://cdn.simpleicons.org/discord/5865F2" width="20" height="20" align="absmiddle" alt=""> Discord</a>.

Copyright © 2026 AixNN contributors. Licensed under [AGPL-3.0-or-later](LICENSE). Third-party components retain their own terms, including [Wintun](tauri/src-tauri/resources/windows/WINTUN-LICENSE.txt) and the [NVIDIA encode API header](tauri/src-tauri/src/native_video/nvEncodeAPI.h). The macOS bundle includes the libusb license, corresponding source and rebuild script.
