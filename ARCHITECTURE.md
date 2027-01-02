# AixNN architecture

[README](README.md) · [简体中文](ARCHITECTURE.zh-CN.md)

**Using GitHub Releases?** Open the desktop app and sign in, or run `aixnn-cli login`. Both start at `https://aixnn.com`. The examples below are for developers and operators. No server credential belongs in a client installer.

## How a connection works

```mermaid
flowchart LR
    UI["Desktop or CLI"] -->|HTTPS / WSS| CP["Control plane"]
    Web["Browser"] -->|HTTPS| CP
    CP --> DB[("PostgreSQL")]
    Host["Receiving device"] -->|Presence and signaling| CP
    UI <-->|Direct QUIC| Host
    UI <-.->|Encrypted fallback| R["Opaque relay"]
    R <-.-> Host
    Agent["Local agent"] -->|MCP or loopback proxy| UI
```

1. **Identify the user and device.** The control plane handles account login, device registration and session authorization. A fresh client uses the [shared default origin](headless-node/src/lib.rs). The desktop can restore a valid saved session. CLI login accepts an explicit `--server` or `AIXNN_CONTROL_PLANE` override.
2. **Request an action.** The receiving device evaluates the requested capability and applicable grants. Viewing a screen, sending input, transferring files and sharing AI tools have distinct permissions.
3. **Carry the work.** For peer sessions, the clients try a direct QUIC tunnel. When direct connectivity fails, an opaque relay can forward encrypted packets. SSH gateways, WebSSH, Orca routes and virtual LANs have separate transport paths. The diagram shows a typical device session.
4. **Connect an agent.** AI Zone shares approved tools through a loopback proxy. MCP can expose device actions through the optional control component. Treat local callers as trusted and isolate untrusted workloads. Ending a proxy session and revoking a persistent grant are separate actions.

## Repository map

| Path | Responsibility |
| --- | --- |
| [tauri/src](tauri/src/) | React desktop UI, device tools, authorization prompts, AI Zone and settings |
| [tauri/src-tauri](tauri/src-tauri/) | Native Rust client, account vault, screen and input capture, USB, networking and MCP |
| [headless-node](headless-node/) | Shared transport, CLI, OAuth, background receiver, SSH and AI proxy |
| [clients/local-agent](clients/local-agent/) | Python client for the local agent API |
| [backend/src](backend/src/) · [migrations](backend/migrations/) | Axum API, account and device state, grants, signaling, relay registry and PostgreSQL schema |
| [relay](relay/) | Standalone relay, optional SSH gateway, TLS and Orca bridge |
| [site](site/) | Public website, dashboard, browser login approval, WebSSH and [Linux installer](site/public/install.sh) |
| [packaging](packaging/) · [release workflow](.github/workflows/release.yml) | macOS libusb preparation, Linux desktop and USB integration, packaging and publication |
| [assets](assets/) | Public README images |

Build from the repository root. The desktop imports the node crate, the Linux CLI reuses Rust transport modules from the desktop, the relay includes bridge code from both the backend and the node, and the site imports shared desktop UI. The server loads migrations from its working directory.

## Choose one configuration per process

| Template | How it is loaded |
| --- | --- |
| [Local development](.env.example) | In a clean checkout, copy to `backend/.env` only if that file does not already exist. Adjust the PostgreSQL URL. Optional client variables are comments. Export only those needed by the client. |
| [Production control plane](backend/.env.example) | Inject values through the service manager. Set `AIXNN_LOAD_DOTENV=false` in the process environment before startup. Replace the sample domain, database and mail credentials. |
| [Standalone relay](relay/.env.example) | The binary reads process variables. [Compose](relay/docker-compose.yml) reads `relay/.env`, overrides some internal bindings and expects an external `shared_app` network. |

- **Development** returns verification and reset tokens in responses. Keep it on loopback. The backend searches the working directory and parents for dotenv files. Existing process variables take precedence. A nearer `backend/.env` takes precedence over a root file.
- **Production** needs a persistent database, TLS reverse proxy and delivery for both verification and password reset. Keep the listener on loopback. Use `sslmode=verify-full` for remote PostgreSQL. Leave unused groups commented out. Blank values can trigger validation failures.
- **Networking** requires matching virtual LAN providers. For the example `legacy_wss` server, explicitly set `AIXNN_VIRTUAL_LAN_PROVIDER=legacy_wss` on participating desktop and CLI processes. For `cloudflare_turn`, configure both TURN settings on the server. Keep DNS management tokens separate.
- **Relay registration** uses a unique 32-byte random key encoded as unpadded base64url. Put the key in the server's registration map and the corresponding relay only. Do not reuse it as an SSH seed or MFA key.

## Validate before deployment

With configuration supplied to each process, run from the repository root:

```sh
(cd backend && cargo run --locked -- --check-config)
(cd relay && cargo run --locked -- --check-config)
```

These commands validate configuration without checking credentials against live providers. Start the backend from `backend/` with `cargo run --locked` to apply migrations. The development template serves `http://127.0.0.1:39081/healthz` with HTTP 204. The public service keeps this endpoint private.

## Release checks

The [workflow](.github/workflows/release.yml) checks the official login page and API routes without sending credentials. It runs CLI authentication tests against local fixtures and checks each built client's fresh-install origin before uploading artifacts. A mismatch blocks publication. A live account login, including MFA and device approval where enabled, still requires an authorized account.
