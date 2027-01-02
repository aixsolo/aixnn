//! `aixnn-cli` — Headless AIXNN server & client CLI.
//!
//! Supports OAuth 2.0 direct login (PKCE S256 & RFC 8628 Device Flow),
//! daemon hosting (`serve`) with built-in SSH/WebSSH/full file directory RPC,
//! OpenSSH MagicDNS `ssh-proxy`, `ssh` client, `ssh-token` management, and `files`.

use aixnn_node::cli::{
    ai_proxy::{fetch_remote_catalog, parse_ai_proxy_options, run_ai_proxy_bridge},
    aix_control,
    api::{
        run_auto_oauth_login, run_device_oauth_login, run_pkce_oauth_login, CliApiClient,
        LoginOutcome,
    },
    daemon::{daemon_status, install_and_start_daemon, restart_daemon, stop_daemon, DaemonOptions},
    files::ClientFileSession,
    init_tls,
    local_agent::LocalAgent,
    server::{run_server, ServerConfig},
    ssh_link,
    ssh_proxy::{
        control_plane_host_suffix, default_ssh_config_path, install_ssh_config,
        run_ssh_proxy_command,
    },
    sshd::DEFAULT_LAN_SSH_PORT,
    state::{prompt_password, random_hex, CliStateStore, SavedSession},
    transport::connect_endpoint,
    DEFAULT_CONTROL_PLANE,
};
use std::{
    io::{self, BufRead, IsTerminal, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    init_tls();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(err) = dispatch(&args).await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

async fn dispatch(raw_args: &[String]) -> Result<(), String> {
    let (state_dir_override, args) = extract_global_state_dir(raw_args)?;
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(());
    };

    match cmd {
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        "-V" | "--version" | "version" => {
            println!("{}", format_version_banner());
            Ok(())
        }
        "install" | "setup" => cmd_install(state_dir_override.as_deref(), &args[1..]).await,
        "--check-login-origin" => {
            let api = CliApiClient::new(&default_control_plane_url(), None)?;
            if args.len() != 2 || api.base_url().as_str().trim_end_matches('/') != args[1] {
                return Err("Unexpected login origin".into());
            }
            Ok(())
        }
        "login" => cmd_login(state_dir_override.as_deref(), &args[1..]).await,
        "logout" => cmd_logout(state_dir_override.as_deref()).await,
        "status" => cmd_status(state_dir_override.as_deref(), &args[1..]).await,
        "daemon" => cmd_daemon(state_dir_override.as_deref(), &args[1..]),
        #[cfg(target_os = "linux")]
        "tun" => {
            let store = CliStateStore::resolve(state_dir_override.as_deref())?;
            aixnn_node::cli::tun::run(store, &args[1..]).await
        }
        "serve" => cmd_serve(state_dir_override.as_deref(), &args[1..]).await,
        "devices" => cmd_devices(state_dir_override.as_deref(), &args[1..]).await,
        "ssh" => cmd_ssh(state_dir_override.as_deref(), &args[1..]).await,
        "ssh-proxy" => cmd_ssh_proxy(state_dir_override.as_deref(), &args[1..]).await,
        "ssh-config" => cmd_ssh_config(state_dir_override.as_deref(), &args[1..]),
        "ssh-link" => cmd_ssh_link(state_dir_override.as_deref(), &args[1..]).await,
        "ssh-token" => cmd_ssh_token(state_dir_override.as_deref(), &args[1..]).await,
        "files" => cmd_files(state_dir_override.as_deref(), &args[1..]).await,
        "ai-proxy" => cmd_ai_proxy(state_dir_override.as_deref(), &args[1..]).await,
        "control" => cmd_control(state_dir_override.as_deref(), &args[1..]).await,
        "local-agent" => cmd_local_agent(&args[1..]).await,
        other => Err(format!(
            "Unknown command `{other}`. Run `aixnn-cli --help`."
        )),
    }
}

fn extract_global_state_dir(args: &[String]) -> Result<(Option<PathBuf>, Vec<String>), String> {
    let mut state_dir = None;
    let mut rest = Vec::with_capacity(args.len());
    let mut i = 0;
    let mut after_double_dash = false;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            after_double_dash = true;
            rest.push(arg.clone());
            i += 1;
            continue;
        }
        if !after_double_dash && arg == "--state-dir" {
            let val = args.get(i + 1).ok_or("Missing path after --state-dir")?;
            state_dir = Some(PathBuf::from(val));
            i += 2;
            continue;
        }
        rest.push(arg.clone());
        i += 1;
    }
    Ok((state_dir, rest))
}

#[derive(Debug, PartialEq, Eq)]
struct InstallOptions {
    server: String,
    mode: String,
    scope: String,
    open_browser: bool,
    install_ssh_config: bool,
    ssh_link: bool,
    install_daemon: bool,
    skip_login: bool,
    force_login: bool,
    name: Option<String>,
    root_dir: Option<PathBuf>,
    help: bool,
}

#[derive(Debug)]
struct LoginParams {
    server: String,
    mode: String,
    scope: String,
    open_browser: bool,
    email: Option<String>,
    password_stdin: bool,
}

fn format_version_banner() -> String {
    format!("aixnn-cli {}", env!("CARGO_PKG_VERSION"))
}

fn default_control_plane_url() -> String {
    std::env::var("AIXNN_CONTROL_PLANE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_CONTROL_PLANE.to_owned())
}

// Parse options for `aixnn-cli install` in a pure helper so option precedence is unit-tested.
fn parse_install_options(args: &[String]) -> Result<InstallOptions, String> {
    let mut opts = InstallOptions {
        server: default_control_plane_url(),
        mode: String::from("auto"),
        scope: String::from("cli:full"),
        open_browser: true,
        install_ssh_config: true,
        ssh_link: true,
        install_daemon: true,
        skip_login: false,
        force_login: false,
        name: None,
        root_dir: None,
        help: false,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                opts.help = true;
                return Ok(opts);
            }
            "--server" => {
                opts.server = args.get(i + 1).ok_or("Missing value for --server")?.clone();
                i += 2;
            }
            "--mode" => {
                opts.mode = args.get(i + 1).ok_or("Missing value for --mode")?.clone();
                if !matches!(opts.mode.as_str(), "auto" | "pkce" | "device") {
                    return Err(format!(
                        "Unsupported --mode `{}` (use auto|pkce|device)",
                        opts.mode
                    ));
                }
                i += 2;
            }
            "--scope" => {
                opts.scope = args.get(i + 1).ok_or("Missing value for --scope")?.clone();
                i += 2;
            }
            "--no-browser" => {
                opts.open_browser = false;
                i += 1;
            }
            "--ssh-config" => {
                opts.install_ssh_config = true;
                i += 1;
            }
            "--no-ssh-link" => {
                opts.ssh_link = false;
                i += 1;
            }
            "--no-ssh-config" => {
                opts.install_ssh_config = false;
                i += 1;
            }
            "--daemon" => {
                opts.install_daemon = true;
                i += 1;
            }
            "--no-daemon" => {
                opts.install_daemon = false;
                i += 1;
            }
            "--skip-login" => {
                opts.skip_login = true;
                i += 1;
            }
            "--force-login" => {
                opts.force_login = true;
                i += 1;
            }
            "--name" => {
                opts.name = Some(args.get(i + 1).ok_or("Missing value for --name")?.clone());
                i += 2;
            }
            "--root-dir" => {
                let raw = args.get(i + 1).ok_or("Missing value for --root-dir")?;
                opts.root_dir = Some(PathBuf::from(raw));
                i += 2;
            }
            unknown => return Err(format!("Unknown install option `{unknown}`")),
        }
    }
    Ok(opts)
}

async fn run_login_flow(
    store: &CliStateStore,
    params: &LoginParams,
) -> Result<(SavedSession, String, String), String> {
    let mut api = CliApiClient::new(&params.server, None)?;
    let session = if let Some(email_addr) = &params.email {
        let password = if params.password_stdin {
            read_secret_line()?
        } else {
            prompt_password("Password: ")?
        };
        match api.login_password(email_addr, &password).await? {
            LoginOutcome::Authenticated {
                access_token,
                account_id,
                expires_at,
            } => SavedSession {
                base_url: api.base_url().to_string(),
                access_token,
                account_id,
                email: Some(email_addr.clone()),
                scope: Some(params.scope.clone()),
                expires_at,
            },
            LoginOutcome::MfaRequired {
                challenge_token, ..
            } => {
                let code = prompt_line("TOTP / Recovery Code: ")?;
                match api.verify_mfa(&challenge_token, code.trim()).await? {
                    LoginOutcome::Authenticated {
                        access_token,
                        account_id,
                        expires_at,
                    } => SavedSession {
                        base_url: api.base_url().to_string(),
                        access_token,
                        account_id,
                        email: Some(email_addr.clone()),
                        scope: Some(params.scope.clone()),
                        expires_at,
                    },
                    LoginOutcome::MfaRequired { .. } => {
                        return Err("Unexpected nested MFA challenge".into())
                    }
                }
            }
        }
    } else {
        match params.mode.as_str() {
            // Default `auto` runs PKCE loopback + Device Flow concurrently and tries browser open
            // non-fatally so zero-flag `aixnn-cli login` works in desktops, containers, and SSH.
            "auto" => run_auto_oauth_login(&api, &params.scope, params.open_browser).await?,
            "device" => run_device_oauth_login(&api, &params.scope, params.open_browser).await?,
            "pkce" => run_pkce_oauth_login(&api, &params.scope, params.open_browser).await?,
            other => {
                return Err(format!(
                    "Unsupported --mode `{other}` (use auto|pkce|device)"
                ))
            }
        }
    };

    api.set_access_token(Some(session.access_token.clone()));
    let profile = api.account_profile().await?;
    let mut final_session = session;
    final_session.email = Some(profile.email.clone());
    store.save_session(&final_session)?;
    let email = profile.email;
    let account_id = profile.account_id.to_string();
    Ok((final_session, email, account_id))
}

async fn cmd_install(state_dir: Option<&Path>, args: &[String]) -> Result<(), String> {
    let opts = parse_install_options(args)?;
    if opts.help {
        print_install_usage();
        return Ok(());
    }

    let store = CliStateStore::resolve(state_dir)?;
    let mut base_url = opts.server.clone();

    // Reuse an already-valid session unless --force-login is passed so re-running setup is idempotent.
    if opts.skip_login {
        println!("Skipped OAuth authorization (--skip-login). Run `aixnn-cli login` later.");
    } else {
        let existing = if opts.force_login {
            None
        } else {
            store.load_session()?.filter(|s| s.is_valid())
        };
        if let Some(session) = existing {
            base_url = session.base_url.clone();
            println!(
                "Already authorized as {} (account {}).",
                session.email.as_deref().unwrap_or("unknown"),
                session.account_id
            );
        } else {
            let params = LoginParams {
                server: opts.server.clone(),
                mode: opts.mode.clone(),
                scope: opts.scope.clone(),
                open_browser: opts.open_browser,
                email: None,
                password_stdin: false,
            };
            let (session, email, account_id) = run_login_flow(&store, &params).await?;
            base_url = session.base_url.clone();
            println!("Authorized via OAuth 2.0 as {email} (account {account_id}).");
        }
    }

    if opts.install_ssh_config {
        let suffix = control_plane_host_suffix(Some(&base_url));
        let path = default_ssh_config_path()?;
        let exe =
            std::env::current_exe().map_err(|e| format!("Cannot resolve binary path: {e}"))?;
        install_ssh_config(&path, &suffix, &exe)?;
        println!(
            "Installed OpenSSH ProxyCommand in {} (*.{suffix}).",
            path.display()
        );
    }

    if opts.install_daemon {
        let exe =
            std::env::current_exe().map_err(|e| format!("Cannot resolve binary path: {e}"))?;
        let d_opts = DaemonOptions {
            name: opts.name.clone(),
            root_dir: opts.root_dir.clone(),
        };
        let d_status = install_and_start_daemon(&store, &exe, &d_opts)?;
        println!(
            "Daemon: {} ({}, pid {})",
            d_status.backend,
            if d_status.running {
                "running"
            } else {
                "installed"
            },
            d_status
                .pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "-".into())
        );
        println!("Daemon log:      {}", d_status.log_path.display());
    }

    let dashboard_url = format!("{}/dashboard/", base_url.trim_end_matches('/'));
    println!("State directory: {}", store.dir().display());
    println!("Dashboard:       {dashboard_url}");
    if opts.install_daemon && !opts.skip_login && opts.ssh_link {
        ssh_link::show_after_setup(&store).await;
    }
    Ok(())
}

async fn cmd_login(state_dir: Option<&Path>, args: &[String]) -> Result<(), String> {
    let store = CliStateStore::resolve(state_dir)?;
    let mut params = LoginParams {
        server: default_control_plane_url(),
        mode: String::from("auto"),
        scope: String::from("cli:full"),
        open_browser: true,
        email: None,
        password_stdin: false,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--server" => {
                params.server = args.get(i + 1).ok_or("Missing value for --server")?.clone();
                i += 2;
            }
            "--mode" => {
                params.mode = args.get(i + 1).ok_or("Missing value for --mode")?.clone();
                i += 2;
            }
            "--scope" => {
                params.scope = args.get(i + 1).ok_or("Missing value for --scope")?.clone();
                i += 2;
            }
            "--no-browser" => {
                params.open_browser = false;
                i += 1;
            }
            "--email" => {
                params.email = Some(args.get(i + 1).ok_or("Missing value for --email")?.clone());
                i += 2;
            }
            "--password-stdin" => {
                params.password_stdin = true;
                i += 1;
            }
            unknown => return Err(format!("Unknown login option `{unknown}`")),
        }
    }

    let (_session, email, account_id) = run_login_flow(&store, &params).await?;
    println!("Logged in as {email} (account {account_id})");
    println!("State stored in {}", store.dir().display());
    println!("When the node is online, use `aixnn-cli ssh-link` for a private OpenSSH command.");
    Ok(())
}

async fn cmd_logout(state_dir: Option<&Path>) -> Result<(), String> {
    let store = CliStateStore::resolve(state_dir)?;
    if let Some(session) = store.load_session()? {
        if let Ok(api) = CliApiClient::new(&session.base_url, Some(session.access_token.clone())) {
            let _ = api.logout().await;
        }
    }
    store.delete_session()?;
    store.delete_proxy()?;
    println!("Logged out and cleared local session.");
    Ok(())
}

async fn cmd_status(state_dir: Option<&Path>, args: &[String]) -> Result<(), String> {
    let json_mode = args.iter().any(|a| a == "--json");
    let store = CliStateStore::resolve(state_dir)?;
    let session = store.load_session()?;
    let device = store.load_device()?;
    let proxy = store.load_proxy()?;
    let health = aixnn_node::cli::daemon::runtime_health(&store);
    let daemon = daemon_status(&store).ok();
    #[cfg(unix)]
    let watchdog = aixnn_node::cli::daemon::session_watchdog_pid(&store);
    #[cfg(not(unix))]
    let watchdog: Option<u32> = None;
    #[cfg(unix)]
    let interruption = aixnn_node::cli::daemon::session_interruption(&store);
    #[cfg(not(unix))]
    let interruption: Option<&str> = None;

    if json_mode {
        let proxy_alive = match &proxy {
            Some(p) => std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], p.port)),
                std::time::Duration::from_millis(150),
            )
            .is_ok(),
            None => false,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "state_dir": store.dir(),
                "logged_in": session.as_ref().is_some_and(|s| s.is_valid()),
                "base_url": session.as_ref().map(|s| &s.base_url),
                "account_id": session.as_ref().map(|s| &s.account_id),
                "email": session.as_ref().and_then(|s| s.email.as_ref()),
                "expires_at": session.as_ref().map(|s| s.expires_at),
                "device_id": device.as_ref().map(|d| &d.device_id),
                "device_name": device.as_ref().map(|d| &d.display_name),
                "claimed": device.as_ref().is_some_and(|d| d.claimed),
                "proxy_port": proxy.as_ref().map(|p| p.port),
                "proxy_alive": proxy_alive,
                "health": health,
                "daemon": daemon,
                "session_watchdog_pid": watchdog,
                "session_interruption": interruption,
            }))
            .map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    println!("State Dir: {}", store.dir().display());
    match session {
        Some(s) if s.is_valid() => {
            println!(
                "Account:   {} ({})",
                s.email.as_deref().unwrap_or("?"),
                s.account_id
            );
            println!("Server:    {}", s.base_url);
            println!("Expires:   {}", s.expires_at);
        }
        _ => println!("Account:   not logged in"),
    }
    match device {
        Some(d) => {
            println!("Device ID: {} ({})", d.device_id, d.display_name);
            println!("Claimed:   {}", d.claimed);
        }
        None => println!("Device ID: not initialized yet (waiting for login / serve)"),
    }
    if let Some(d_st) = daemon {
        let state = if d_st.running { "running" } else { "stopped" };
        let pid_str = d_st.pid.map(|p| format!(", pid {p}")).unwrap_or_default();
        println!("Daemon:    {state} ({}{pid_str})", d_st.backend);
        if d_st.backend == "session" || store.dir().join("session.enabled").is_file() {
            match watchdog {
                Some(pid) => println!("Watchdog:  running (pid {pid})"),
                None => println!("Watchdog:  not detected"),
            }
            if let Some(reason) = interruption {
                println!("Session:   {reason}. Run aixnn-cli ssh-link --wait to resume and issue a private command.");
            }
        }
    }
    if let Some(h) = &health {
        let now_epoch = chrono::Utc::now().timestamp();
        let age = now_epoch.saturating_sub(h.updated_at_epoch).max(0);
        let relay_label = if !h.relay_configured {
            "direct-only"
        } else if h.relay_ok {
            "ok"
        } else {
            "failed"
        };
        if h.is_online() {
            println!("Health:    online (relay={relay_label}, heartbeat {age}s ago)");
            if !h.ssh_disabled {
                println!("MagicDNS:  aixnn-cli ssh-link (issue a private OpenSSH command)");
            }
        } else {
            let err_suffix = h
                .last_error
                .as_deref()
                .map(|e| format!(", err={e}"))
                .unwrap_or_default();
            println!(
                "Health:    degraded (signaling={}, relay={relay_label}, heartbeat {age}s ago, failures={}{err_suffix})",
                h.signaling_connected, h.consecutive_failures
            );
        }
    }
    if let Some(p) = proxy {
        let alive = std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], p.port)),
            std::time::Duration::from_millis(150),
        )
        .is_ok();
        if alive {
            println!("SSH Proxy: listening on 127.0.0.1:{}", p.port);
        } else {
            println!(
                "SSH Proxy: stale descriptor on port {} (daemon not running)",
                p.port
            );
        }
    }
    Ok(())
}

fn cmd_daemon(state_dir: Option<&Path>, args: &[String]) -> Result<(), String> {
    let store = CliStateStore::resolve(state_dir)?;
    let mut action = "status";
    let mut json_mode = false;
    let mut opts = DaemonOptions::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "session-watchdog" | "session" | "install" | "start" | "stop" | "restart" | "status" => {
                action = args[i].as_str();
                i += 1;
            }
            "--json" => {
                json_mode = true;
                i += 1;
            }
            "--name" => {
                opts.name = Some(args.get(i + 1).ok_or("Missing --name")?.clone());
                i += 2;
            }
            "--root-dir" => {
                opts.root_dir = Some(PathBuf::from(args.get(i + 1).ok_or("Missing --root-dir")?));
                i += 2;
            }
            unknown => return Err(format!("Unknown daemon option `{unknown}`")),
        }
    }

    let status = match action {
        "install" | "start" => {
            let exe =
                std::env::current_exe().map_err(|e| format!("Cannot resolve binary path: {e}"))?;
            install_and_start_daemon(&store, &exe, &opts)?
        }
        "restart" => {
            let exe =
                std::env::current_exe().map_err(|e| format!("Cannot resolve binary path: {e}"))?;
            restart_daemon(&store, &exe, &opts)?
        }
        #[cfg(unix)]
        "session" => aixnn_node::cli::daemon::ensure_session(&store, &opts)?,
        #[cfg(unix)]
        "session-watchdog" => return aixnn_node::cli::daemon::run_session_watchdog(&store, &opts),
        #[cfg(not(unix))]
        "session" | "session-watchdog" => return Err("Session mode requires Unix".into()),
        "stop" => stop_daemon(&store)?,
        "status" => daemon_status(&store)?,
        _ => unreachable!(),
    };

    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&status).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "Daemon {} ({}, pid {}, log {})",
            if status.running { "running" } else { "stopped" },
            status.backend,
            status
                .pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "-".into()),
            status.log_path.display()
        );
    }
    Ok(())
}

async fn cmd_serve(state_dir: Option<&Path>, args: &[String]) -> Result<(), String> {
    let store = CliStateStore::resolve(state_dir)?;
    let default_root = std::env::var_os("AIXNN_CLI_ROOT_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("/"));

    #[cfg(unix)]
    let mut session_child = false;
    let mut cfg = ServerConfig {
        display_name: None,
        root_dir: default_root,
        allow_ssh: true,
        allow_files: true,
        allow_webssh: true,
        allow_security_code: false,
        lan_ssh: false,
        lan_ssh_port: DEFAULT_LAN_SSH_PORT,
        authorized_keys_path: None,
        wait_for_login: false,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            #[cfg(unix)]
            "--session-child" => {
                session_child = true;
                i += 1;
            }
            "--wait-for-login" => {
                cfg.wait_for_login = true;
                i += 1;
            }
            "--name" => {
                cfg.display_name = Some(args.get(i + 1).ok_or("Missing --name")?.clone());
                i += 2;
            }
            "--root-dir" => {
                cfg.root_dir = PathBuf::from(args.get(i + 1).ok_or("Missing --root-dir")?);
                i += 2;
            }
            "--no-ssh" => {
                cfg.allow_ssh = false;
                i += 1;
            }
            "--no-files" => {
                cfg.allow_files = false;
                i += 1;
            }
            "--no-webssh" => {
                cfg.allow_webssh = false;
                i += 1;
            }
            "--allow-security-code" => {
                cfg.allow_security_code = true;
                i += 1;
            }
            "--lan-ssh" => {
                cfg.lan_ssh = true;
                i += 1;
            }
            "--ssh-port" => {
                cfg.lan_ssh_port = args
                    .get(i + 1)
                    .ok_or("Missing --ssh-port")?
                    .parse()
                    .map_err(|_| "Invalid --ssh-port")?;
                i += 2;
            }
            "--authorized-keys" => {
                cfg.authorized_keys_path = Some(PathBuf::from(
                    args.get(i + 1).ok_or("Missing --authorized-keys")?,
                ));
                i += 2;
            }
            unknown => return Err(format!("Unknown serve option `{unknown}`")),
        }
    }

    let _lock = aixnn_node::cli::daemon::serve_lock(&store)?
        .ok_or("Another serve process owns this state directory")?;
    store.delete_health()?;
    #[cfg(unix)]
    {
        let marker = store.dir().join("session.pid");
        if session_child {
            std::fs::write(&marker, std::process::id().to_string()).map_err(|e| e.to_string())?;
            let result = tokio::select! {
                result = run_server(store, cfg) => result,
                _ = async {
                    while marker.try_exists().unwrap_or(true) {
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    }
                } => {
                    eprintln!("{} serve pid {} stopping: session.pid removed", chrono::Utc::now(), std::process::id());
                    Ok(())
                },
            };
            eprintln!(
                "{} serve pid {} finished (success={})",
                chrono::Utc::now(),
                std::process::id(),
                result.is_ok()
            );
            let _ = std::fs::remove_file(marker);
            return result;
        }
        let _ = std::fs::remove_file(marker);
    }
    if cfg.allow_ssh && !cfg.wait_for_login && io::stdout().is_terminal() {
        let server = run_server(store.clone(), cfg);
        tokio::pin!(server);
        return tokio::select! {
            result = &mut server => result,
            _ = ssh_link::show_after_setup(&store) => server.await,
        };
    }
    run_server(store, cfg).await
}

#[derive(Debug, PartialEq, Eq)]
struct LocalAgentOptions {
    root_dir: Option<PathBuf>,
    port: u16,
    ttl_secs: u64,
    json: bool,
    help: bool,
}

/// Pure option parser for `aixnn-cli local-agent` so flag validation and defaults
/// can be unit-tested without binding sockets.
fn parse_local_agent_options(args: &[String]) -> Result<LocalAgentOptions, String> {
    let mut opts = LocalAgentOptions {
        root_dir: None,
        port: 0,
        ttl_secs: 900,
        json: false,
        help: false,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                opts.help = true;
                return Ok(opts);
            }
            "--root-dir" => {
                opts.root_dir = Some(PathBuf::from(
                    args.get(i + 1).ok_or("Missing value for --root-dir")?,
                ));
                i += 2;
            }
            "--port" => {
                opts.port = args
                    .get(i + 1)
                    .ok_or("Missing value for --port")?
                    .parse()
                    .map_err(|_| "Invalid --port (expected 0..=65535)")?;
                i += 2;
            }
            "--ttl-secs" => {
                let ttl: u64 = args
                    .get(i + 1)
                    .ok_or("Missing value for --ttl-secs")?
                    .parse()
                    .map_err(|_| "Invalid --ttl-secs (expected 1..=86400)")?;
                if !(1..=86400).contains(&ttl) {
                    return Err("Invalid --ttl-secs (expected 1..=86400)".into());
                }
                opts.ttl_secs = ttl;
                i += 2;
            }
            "--json" => {
                opts.json = true;
                i += 1;
            }
            unknown => return Err(format!("Unknown local-agent option `{unknown}`")),
        }
    }

    Ok(opts)
}

/// Wait for SIGINT or SIGTERM so foreground `local-agent` callers (and test harnesses)
/// can terminate the loopback HTTP server gracefully without leaking temp locks.
async fn wait_local_agent_shutdown() {
    #[cfg(unix)]
    {
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// Serve the opt-in loopback `/agent/v1` HTTP connector surface with an ephemeral
/// in-memory bearer token and flush readiness metadata before accepting requests.
async fn cmd_local_agent(args: &[String]) -> Result<(), String> {
    let opts = parse_local_agent_options(args)?;
    if opts.help {
        print_local_agent_usage();
        return Ok(());
    }

    let root_dir = match opts.root_dir {
        Some(dir) => dir,
        None => std::env::current_dir()
            .map_err(|e| format!("Failed resolving current directory: {e}"))?,
    };
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), opts.port))
        .await
        .map_err(|e| format!("local agent bind failed: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("local agent local_addr failed: {e}"))?;
    let agent = LocalAgent::with_token_ttl(root_dir.clone(), Duration::from_secs(opts.ttl_secs))?;
    let base_url = format!("http://{addr}");

    // Emit readiness after binding so connectors reading stdout never race the listening socket.
    if opts.json {
        let info = serde_json::json!({
            "base_url": base_url,
            "token": agent.token(),
            "root_dir": root_dir.display().to_string(),
            "ttl_secs": opts.ttl_secs,
        });
        println!("{info}");
    } else {
        println!("aixnn-cli local-agent listening on {base_url}");
        println!("  Root Dir: {}", root_dir.display());
        println!("  TTL:      {}s", opts.ttl_secs);
        println!("  Token:    {}", agent.token());
    }
    io::stdout()
        .flush()
        .map_err(|e| format!("Failed flushing stdout: {e}"))?;

    agent
        .serve_with_shutdown(listener, wait_local_agent_shutdown())
        .await
}

async fn cmd_devices(state_dir: Option<&Path>, args: &[String]) -> Result<(), String> {
    let json_mode = args.iter().any(|a| a == "--json");
    let store = CliStateStore::resolve(state_dir)?;
    let api = require_api_client(&store)?;
    let devices = api.owned_devices().await?;
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&devices).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    if devices.is_empty() {
        println!("No devices registered under this account.");
        return Ok(());
    }
    println!(
        "{:<12} {:<24} {:<8} {:<16} {}",
        "DEVICE ID", "NAME", "ONLINE", "FORM FACTOR", "STATUS"
    );
    for d in devices {
        println!(
            "{:<12} {:<24} {:<8} {:<16} {}",
            d.id,
            d.display_name,
            if d.online { "yes" } else { "no" },
            d.form_factor,
            d.status
        );
    }
    Ok(())
}

async fn cmd_ssh(state_dir: Option<&Path>, args: &[String]) -> Result<(), String> {
    let store = CliStateStore::resolve(state_dir)?;
    let mut target: Option<String> = None;
    let mut user: Option<String> = None;
    let mut code: Option<String> = None;
    let mut remote_cmd: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                remote_cmd.extend(args[i + 1..].iter().cloned());
                break;
            }
            "--user" | "-l" => {
                user = Some(args.get(i + 1).ok_or("Missing --user")?.clone());
                i += 2;
            }
            "--code" => {
                code = Some(args.get(i + 1).ok_or("Missing --code")?.clone());
                i += 2;
            }
            val if !val.starts_with('-') && target.is_none() => {
                target = Some(val.to_owned());
                i += 1;
            }
            other => {
                remote_cmd.push(other.to_owned());
                i += 1;
            }
        }
    }
    let raw_target = target
        .ok_or("Usage: aixnn-cli ssh <device_id|mdns-token|host> [--user <u >] [-- <cmd>]")?;
    let session = store.load_session()?;
    let suffix = control_plane_host_suffix(session.as_ref().map(|s| s.base_url.as_str()));

    let (parsed_user, raw_host) = match raw_target.split_once('@') {
        Some((u, h)) => (Some(u.to_owned()), h),
        None => (None, raw_target.as_str()),
    };
    let effective_user = user.or(parsed_user);
    let host = if raw_host.contains('.') {
        raw_host.to_owned()
    } else {
        format!("{raw_host}.{suffix}")
    };

    let exe =
        std::env::current_exe().map_err(|e| format!("Failed locating current binary: {e}"))?;
    let mut proxy_cmd = format!("\"{}\" ssh-proxy", exe.display());
    if let Some(dir) = state_dir {
        proxy_cmd.push_str(&format!(" --state-dir \"{}\"", dir.display()));
    }
    proxy_cmd.push_str(" %h %p");

    let mut ssh = Command::new("ssh");
    // Pass any security code via child environment rather than ProxyCommand argv
    // so secrets are never exposed in `ps` output or parsed by OpenSSH's shell.
    if let Some(sec) = code {
        ssh.env("AIXNN_SSH_SECURITY_CODE", sec);
    }
    ssh.arg("-p")
        .arg("12222")
        .arg("-o")
        .arg(format!("ProxyCommand={proxy_cmd}"))
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new");
    if let Some(u) = effective_user {
        ssh.arg("-l").arg(u);
    }
    ssh.arg(&host);
    if !remote_cmd.is_empty() {
        ssh.args(remote_cmd);
    }
    let status = ssh
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|e| format!("Failed to spawn `ssh`: {e}"))?;
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

async fn cmd_ssh_proxy(state_dir: Option<&Path>, args: &[String]) -> Result<(), String> {
    let store = CliStateStore::resolve(state_dir)?;
    let mut code: Option<String> = std::env::var("AIXNN_SSH_SECURITY_CODE")
        .ok()
        .filter(|s| !s.is_empty());
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--code" => {
                code = Some(args.get(i + 1).ok_or("Missing --code")?.clone());
                i += 2;
            }
            val => {
                positional.push(val.to_owned());
                i += 1;
            }
        }
    }
    let host = positional
        .first()
        .ok_or("Usage: aixnn-cli ssh-proxy <host> [port]")?;
    let port: u16 = positional
        .get(1)
        .map(|s| s.parse().map_err(|_| "Invalid port"))
        .transpose()?
        .unwrap_or(12222);
    run_ssh_proxy_command(&store, host, port, code.as_deref()).await
}

fn cmd_ssh_config(state_dir: Option<&Path>, args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) != Some("install") {
        return Err("Usage: aixnn-cli ssh-config install".into());
    }
    let store = CliStateStore::resolve(state_dir)?;
    let session = store.load_session()?;
    let suffix = control_plane_host_suffix(session.as_ref().map(|s| s.base_url.as_str()));
    let path = default_ssh_config_path()?;
    let exe = std::env::current_exe().map_err(|e| format!("Cannot resolve binary path: {e}"))?;
    install_ssh_config(&path, &suffix, &exe)?;
    println!("Updated {} for *.{suffix}", path.display());
    Ok(())
}

async fn cmd_ssh_link(state_dir: Option<&Path>, args: &[String]) -> Result<(), String> {
    let mut json = false;
    let mut wait = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            "--wait" => wait = true,
            "--help" | "-h" => {
                println!("aixnn-cli ssh-link [--json] [--wait]\nIssue a private one-hour OpenSSH command for this node. --wait resumes an enabled session if needed and waits up to 30s for startup.\nFor agents, append a remote command to agent_argv. Keep this output secret.");
                return Ok(());
            }
            _ => return Err(format!("Unknown ssh-link option `{arg}`")),
        }
    }
    let store = CliStateStore::resolve(state_dir)?;
    let link = ssh_link::issue(&store, wait).await?;
    if json {
        println!("{}", serde_json::to_string(&link).map_err(|e| e.to_string())?);
    } else {
        link.display();
    }
    Ok(())
}

fn display_ssh_expiry(expiry: chrono::DateTime<chrono::Utc>) -> String {
    if expiry.timestamp() == 253_402_300_799 {
        "never".into()
    } else {
        expiry.to_string()
    }
}

async fn cmd_ssh_token(state_dir: Option<&Path>, args: &[String]) -> Result<(), String> {
    let store = CliStateStore::resolve(state_dir)?;
    let api = require_api_client(&store)?;
    let sub = args
        .first()
        .map(String::as_str)
        .ok_or("Usage: aixnn-cli ssh-token <create|list|revoke> ...")?;
    let default_device = store.load_device()?.map(|d| d.device_id.clone());

    match sub {
        "create" => {
            let mut device_id = default_device;
            let mut label = None;
            let mut user = None;
            let mut ttl_hours = None;
            let mut never_expires = false;
            let mut native_ssh = true;
            let mut web_ssh = true;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--device" => {
                        device_id = Some(args.get(i + 1).ok_or("Missing --device")?.clone());
                        i += 2;
                    }
                    "--label" => {
                        label = Some(args.get(i + 1).ok_or("Missing --label")?.clone());
                        i += 2;
                    }
                    "--user" => {
                        user = Some(args.get(i + 1).ok_or("Missing --user")?.clone());
                        i += 2;
                    }
                    "--ttl-hours" => {
                        ttl_hours = Some(
                            args.get(i + 1)
                                .ok_or("Missing --ttl-hours")?
                                .parse()
                                .map_err(|_| "Invalid --ttl-hours")?,
                        );
                        i += 2;
                    }
                    "--never-expires" => {
                        never_expires = true;
                        i += 1;
                    }
                    "--no-native-ssh" => {
                        native_ssh = false;
                        i += 1;
                    }
                    "--no-webssh" => {
                        web_ssh = false;
                        i += 1;
                    }
                    other => return Err(format!("Unknown ssh-token option `{other}`")),
                }
            }
            let dev = device_id.ok_or("Specify --device <id> (or run on a registered host)")?;
            if never_expires && ttl_hours.is_some() {
                return Err("Choose either --ttl-hours or --never-expires".into());
            }
            let ttl_hours = if never_expires {
                None
            } else {
                Some(ttl_hours.unwrap_or(24))
            };
            let lbl = label.unwrap_or_else(|| "SSH".to_string());
            let created = api
                .create_ssh_token(&dev, &lbl, user.as_deref(), ttl_hours, native_ssh, web_ssh)
                .await?;
            let direct_cmd = created
                .direct_ssh_command
                .as_deref()
                .unwrap_or(&created.ssh_command);
            println!("Token ID:   {}", created.token_info.id);
            println!("Direct SSH: {direct_cmd}");
            if let Some(client_cmd) = created.client_ssh_command.as_deref() {
                println!("Client SSH: {client_cmd}");
            }
            println!("SSH Host:   {}", created.magic_dns_host);
            if created.token_info.allow_web_ssh && !created.web_url.is_empty() {
                println!("WebSSH URL: {}", created.web_url);
            }
            println!("Token:      {}", created.token);
            Ok(())
        }
        "list" => {
            let mut device_id = default_device;
            let mut all_devices = false;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--device" {
                    device_id = Some(args.get(i + 1).ok_or("Missing --device")?.clone());
                    i += 2;
                } else if args[i] == "--all" {
                    all_devices = true;
                    i += 1;
                } else {
                    return Err(format!("Unknown option `{}`", args[i]));
                }
            }
            if all_devices {
                let tokens = api.list_account_ssh_tokens().await?;
                for tok in tokens {
                    println!(
                        "{}  device={}({})  prefix={}  label={}  user={}  expires={}  revoked={}",
                        tok.id,
                        tok.device_name,
                        tok.device_id,
                        tok.token_prefix,
                        tok.label,
                        tok.allowed_username.as_deref().unwrap_or("*"),
                        display_ssh_expiry(tok.expires_at),
                        tok.revoked_at.is_some()
                    );
                }
                return Ok(());
            }
            let dev = device_id.ok_or("Specify --device <id> or --all")?;
            let tokens = api.list_ssh_tokens(&dev).await?;
            for tok in tokens {
                println!(
                    "{}  prefix={}  label={}  user={}  expires={}  revoked={}",
                    tok.id,
                    tok.token_prefix,
                    tok.label,
                    tok.allowed_username.as_deref().unwrap_or("*"),
                    display_ssh_expiry(tok.expires_at),
                    tok.revoked_at.is_some()
                );
            }
            Ok(())
        }
        "revoke" => {
            let token_id = args
                .get(1)
                .ok_or("Usage: aixnn-cli ssh-token revoke <token_id> [--device <id>]")?;
            let mut device_id = default_device;
            if args.get(2).map(String::as_str) == Some("--device") {
                device_id = Some(args.get(3).ok_or("Missing --device")?.clone());
            }
            let dev = device_id.ok_or("Specify --device <id>")?;
            api.revoke_ssh_token(&dev, token_id).await?;
            println!("Revoked SSH token {token_id}");
            Ok(())
        }
        other => Err(format!("Unknown ssh-token subcommand `{other}`")),
    }
}

async fn cmd_files(state_dir: Option<&Path>, args: &[String]) -> Result<(), String> {
    let store = CliStateStore::resolve(state_dir)?;
    let api = require_api_client(&store)?;

    let mut code: Option<String> = None;
    let mut json_mode = false;
    let mut clean_args = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--code" => {
                code = Some(args.get(i + 1).ok_or("Missing --code")?.clone());
                i += 2;
            }
            "--json" => {
                json_mode = true;
                i += 1;
            }
            _ => {
                clean_args.push(args[i].clone());
                i += 1;
            }
        }
    }

    let op = clean_args
        .first()
        .map(String::as_str)
        .ok_or("Usage: aixnn-cli files <ls|mkdir|mv|rm|get|put> <device_id> ...")?;
    let device_id = clean_args.get(1).ok_or("Missing <device_id>")?.clone();

    let nonce = random_hex(24)?;
    let explicit = code.as_deref().map(|sec| (sec, "security_code"));
    let (wire, credential) = api
        .authorize_temporary_connection(&device_id, explicit, "files", &nonce, || {
            eprintln!("Waiting for primary device approval on your primary device...");
        })
        .await?;
    let direct_session_id = wire.direct_session_id.clone();
    let connected = connect_endpoint(&wire, &nonce).await?;

    let client = ClientFileSession {
        connection: &connected.connection,
        binding: &connected.binding,
    };

    let result = match op {
        "ls" => {
            let remote = clean_args.get(2).map(String::as_str).unwrap_or("/");
            let entries = client.list(remote).await?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&entries).map_err(|e| e.to_string())?
                );
            } else {
                for entry in entries {
                    let size_display = if entry.is_dir {
                        "-".to_owned()
                    } else {
                        entry.size.to_string()
                    };
                    println!(
                        "{:<5} {:>12}  {}",
                        if entry.is_dir { "DIR" } else { "FILE" },
                        size_display,
                        entry.name
                    );
                }
            }
            Ok(())
        }
        "mkdir" => {
            let remote = clean_args
                .get(2)
                .ok_or("Usage: files mkdir <device> <path>")?;
            client.mkdir(remote).await?;
            println!("Created {remote}");
            Ok(())
        }
        "mv" => {
            let src = clean_args
                .get(2)
                .ok_or("Usage: files mv <device> <src> <dst>")?;
            let dst = clean_args
                .get(3)
                .ok_or("Usage: files mv <device> <src> <dst>")?;
            client.rename(src, dst).await?;
            println!("Moved {src} -> {dst}");
            Ok(())
        }
        "rm" => {
            let remote = clean_args.get(2).ok_or("Usage: files rm <device> <path>")?;
            client.delete(remote).await?;
            println!("Deleted {remote}");
            Ok(())
        }
        "get" => {
            let remote = clean_args
                .get(2)
                .ok_or("Usage: files get <device> <remote> [local]")?;
            let default_name = Path::new(remote)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("download.bin");
            let local = clean_args
                .get(3)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(default_name));
            let bytes = client.download_to_file(remote, &local).await?;
            println!("Downloaded {bytes} bytes to {}", local.display());
            Ok(())
        }
        "put" => {
            let local = Path::new(
                clean_args
                    .get(2)
                    .ok_or("Usage: files put <device> <local> <remote>")?,
            );
            let remote = clean_args
                .get(3)
                .ok_or("Usage: files put <device> <local> <remote>")?;
            let bytes = client.upload_from_file(local, remote).await?;
            println!("Uploaded {bytes} bytes to {remote}");
            Ok(())
        }
        other => Err(format!("Unknown files subcommand `{other}`")),
    };

    connected.close();
    let _ = api
        .disconnect_temporary_access(&device_id, &direct_session_id, &nonce, &credential)
        .await;
    result
}

async fn cmd_ai_proxy(state_dir: Option<&Path>, args: &[String]) -> Result<(), String> {
    let opts = parse_ai_proxy_options(args)?;
    if opts.help {
        println!(
            "Usage: aixnn-cli ai-proxy --device <device_id> [--listen 127.0.0.1:18317] [--credential <secret>] [--mode auto|security_code|password|invitation] [--json]"
        );
        return Ok(());
    }
    let store = CliStateStore::resolve(state_dir)?;
    let api = require_api_client(&store)?;

    let nonce = random_hex(24)?;
    let explicit_mode = if opts.mode == "auto" {
        "security_code"
    } else {
        opts.mode.as_str()
    };
    let explicit = opts.credential.as_deref().map(|sec| (sec, explicit_mode));
    let (wire, credential) = api
        .authorize_temporary_connection(&opts.device_id, explicit, "ai_share", &nonce, || {
            eprintln!("Waiting for primary device approval on your primary device...");
        })
        .await?;
    let direct_session_id = wire.direct_session_id.clone();
    let connected = connect_endpoint(&wire, &nonce).await?;

    let catalog = fetch_remote_catalog(&connected.connection, &connected.binding).await?;
    let listener = TcpListener::bind(opts.listen)
        .await
        .map_err(|e| format!("Failed to bind {}: {e}", opts.listen))?;
    let bound = listener.local_addr().map_err(|e| e.to_string())?;

    if opts.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "listen": bound.to_string(),
                "openai_base_url": format!("http://{bound}/v1"),
                "anthropic_base_url": format!("http://{bound}"),
                "gemini_base_url": format!("http://{bound}/v1beta"),
                "orca_ws_url": catalog.orca_ws_label.as_ref().map(|_| format!("ws://{bound}/ws")),
                "allowed_tools": catalog.allowed_tools,
            }))
            .map_err(|e| e.to_string())?
        );
    } else {
        println!("AI Tool Sharing proxy active at http://{bound}");
        println!("  OPENAI_BASE_URL=http://{bound}/v1");
        println!("  ANTHROPIC_BASE_URL=http://{bound}");
        println!("  GEMINI_API_BASE=http://{bound}/v1beta");
        if catalog.orca_ws_label.is_some() {
            println!("  ORCA_WS_URL=ws://{bound}/ws");
        }
        println!("Allowed AI tools on host {}:", opts.device_id);
        for t in &catalog.allowed_tools {
            let rem = t
                .remaining_tokens
                .map(|r| r.to_string())
                .unwrap_or_else(|| "unlimited".into());
            println!("  - {} ({}) · used {} · remaining {}", t.id, t.protocols.join(","), t.used_tokens, rem);
        }
        println!("Press Ctrl+C to stop.");
    }

    let res = run_ai_proxy_bridge(
        connected.connection.clone(),
        connected.binding.clone(),
        catalog,
        listener,
    )
    .await;
    connected.close();
    let _ = api
        .disconnect_temporary_access(&opts.device_id, &direct_session_id, &nonce, &credential)
        .await;
    res
}

fn require_api_client(store: &CliStateStore) -> Result<CliApiClient, String> {
    let session = store
        .load_session()?
        .filter(|s| s.is_valid())
        .ok_or("Not logged in or session expired. Run `aixnn-cli login` first.")?;
    let mut api = CliApiClient::new(&session.base_url, Some(session.access_token.clone()))?;
    if let Ok(Some(device)) = store.load_device() {
        if device.registered && device.claimed {
            api = api.with_device_identity(device.device_id.clone(), device.install_proof.clone());
        }
    }
    Ok(api)
}

fn prompt_line(prompt: &str) -> Result<String, String> {
    print!("{prompt}");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("Failed reading input: {e}"))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

fn read_secret_line() -> Result<String, String> {
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("Failed reading password from stdin: {e}"))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

fn print_install_usage() {
    println!(
        "aixnn-cli install — Auto-detecting OAuth 2.0 + resident daemon & SSH setup

USAGE:
  aixnn-cli install [OPTIONS]

OPTIONS:
  --server <url>        Control plane origin (default: $AIXNN_CONTROL_PLANE or https://aixnn.com)
  --name <alias>        Optional node display alias
  --root-dir <path>     Optional file sharing root directory
  --skip-login          Skip OAuth login step (daemon stays resident waiting for login)
  --force-login         Re-authenticate even if an active session already exists
  --no-daemon           Skip installing and starting the resident background daemon
  --no-ssh-config       Skip writing ~/.ssh/config
  --no-ssh-link         Skip issuing a private one-hour SSH command
  --no-browser          Do not try opening a local browser"
    );
}

fn print_local_agent_usage() {
    println!(
        "aixnn-cli local-agent — Opt-in loopback /agent/v1 HTTP connector server

USAGE:
  aixnn-cli local-agent [OPTIONS]

OPTIONS:
  --root-dir <path>     Workspace root directory (default: current directory)
  --port <port>         Loopback TCP port (default: 0 for ephemeral port)
  --ttl-secs <seconds>  In-memory bearer token TTL in seconds (1..=86400, default: 900)
  --json                Emit single-line readiness JSON to stdout before serving"
    );
}

/// 管理本机 `aix-control` 按需组件或连接远端设备透传 MCP JSON-RPC。
async fn cmd_control(state_dir: Option<&Path>, args: &[String]) -> Result<(), String> {
    let store = CliStateStore::resolve(state_dir)?;
    let sub = args.first().map(String::as_str).unwrap_or("status");
    match sub {
        "enable" => {
            let status = aix_control::set_enabled(store.dir(), true).await?;
            println!("{}", serde_json::to_string_pretty(&status).unwrap_or_default());
            Ok(())
        }
        "disable" => {
            let status = aix_control::set_enabled(store.dir(), false).await?;
            println!("{}", serde_json::to_string_pretty(&status).unwrap_or_default());
            Ok(())
        }
        "status" => {
            let status = aix_control::remote_status_summary(store.dir());
            println!("{}", serde_json::to_string_pretty(&status).unwrap_or_default());
            Ok(())
        }
        "update" => {
            let check_only = args.iter().any(|a| a == "--check" || a == "check");
            let res = aix_control::run_self_update(store.dir(), !check_only)?;
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            Ok(())
        }
        "provider" => {
            // 透传给 aix-control provider，并在 run_managed_cli 内将 --api-key 转为环境变量防止泄露
            let mut forwarded = Vec::with_capacity(args.len());
            forwarded.push("provider".to_owned());
            forwarded.extend(args.iter().skip(1).cloned());
            let res = aix_control::run_managed_cli(store.dir(), &forwarded)?;
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            Ok(())
        }
        "ask" => {
            let mut forwarded = Vec::with_capacity(args.len() + 1);
            forwarded.push("desktop".to_owned());
            forwarded.push("ask".to_owned());
            forwarded.extend(args.iter().skip(1).cloned());
            let res = aix_control::run_managed_cli(store.dir(), &forwarded)?;
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            Ok(())
        }
        "mcp" => {
            let mut device_id: Option<String> = None;
            let mut listen: Option<SocketAddr> = None;
            let mut credential: Option<String> = None;
            let mut mode = String::from("auto");
            let mut stdio_mode = false;
            let mut json_output = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--device" => {
                        device_id = args.get(i + 1).cloned();
                        i += 2;
                    }
                    "--listen" => {
                        let raw = args.get(i + 1).ok_or("Missing value after --listen")?;
                        listen = Some(
                            raw.parse::<SocketAddr>()
                                .map_err(|_| format!("Invalid --listen address `{raw}`"))?,
                        );
                        i += 2;
                    }
                    "--credential" | "--code" => {
                        credential = args.get(i + 1).cloned();
                        i += 2;
                    }
                    "--mode" => {
                        mode = args.get(i + 1).ok_or("Missing value after --mode")?.clone();
                        i += 2;
                    }
                    "--stdio" => {
                        stdio_mode = true;
                        i += 1;
                    }
                    "--json" => {
                        json_output = true;
                        i += 1;
                    }
                    other => {
                        return Err(format!("Unknown `control mcp` flag `{other}`"));
                    }
                }
            }
            let device_id = device_id
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .ok_or("Usage: aixnn-cli control mcp --device <device_id> [--stdio | --listen 127.0.0.1:18892]")?;
            let api = require_api_client(&store)?;
            let explicit_mode = if mode == "auto" {
                "security_code"
            } else {
                mode.as_str()
            };
            let explicit = credential.as_deref().map(|sec| (sec, explicit_mode));
            let nonce = random_hex(24)?;
            let (wire, _cred) = api
                .authorize_temporary_connection(&device_id, explicit, "control_mcp", &nonce, || {
                    eprintln!("Waiting for primary device approval on your primary device...");
                })
                .await?;
            let connected = connect_endpoint(&wire, &nonce).await?;
            aix_control::run_remote_mcp_bridge(
                &device_id,
                connected.connection,
                connected.binding,
                listen,
                stdio_mode,
                json_output,
            )
            .await
        }
        other => Err(format!(
            "Unsupported `control` subcommand `{other}` (use enable|disable|status|update|provider|ask|mcp)"
        )),
    }
}

fn print_usage() {
    println!(
        "aixnn-cli — Auto-resident AIXNN server & client CLI

USAGE:
  aixnn-cli <COMMAND> [OPTIONS]

COMMANDS:
  login        Zero-flag dual-mode OAuth 2.0 login (browser callback + device code simultaneously)
  install      One-step OAuth + ~/.ssh/config + resident daemon setup
  daemon       Auto-detect and manage the daemon (install | start | stop | restart | status) [--json]
  status       Show account, device, daemon, and SSH proxy status [--json]
  tun          Linux TUN (urelay /ws/orca): tun join <network-uuid> or tun run <network-uuid> [--orca-port <port>]
  serve        Run headless server in foreground (SSH + WebSSH + Files + MagicDNS ssh-proxy)
  local-agent  Run opt-in loopback /agent/v1 connector service
  devices      List devices under your account [--json]
  ssh          Connect via CTUN to a device ID or MagicDNS token
  ssh-proxy    OpenSSH ProxyCommand bridge
  ssh-config   Install managed *.aixnn.com block in ~/.ssh/config
  ssh-link     Issue a private MagicDNS command for plain OpenSSH [--json] [--wait]
  ssh-token    Manage MagicDNS/WebSSH access tokens (create [--ttl-hours N | --never-expires])
  files        Browse and transfer remote files
  ai-proxy     Expose host-shared AI tokens (Orca/Muse/Grokbot/Claude/Codex) on loopback
  control      Manage aix-control component (enable|disable|status|update|provider|ask|mcp) via dive.aixuc.com
  logout       Revoke current session and clear local credentials

FLAGS:
  -V, --version  Print aixnn-cli version
  -h, --help     Print this help message"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_options_defaults_and_flags() {
        let defaults = parse_install_options(&[]).expect("defaults parse");
        assert_eq!(defaults.mode, "auto");
        assert_eq!(defaults.scope, "cli:full");
        assert!(defaults.open_browser);
        assert!(defaults.install_ssh_config);
        assert!(defaults.ssh_link);
        assert!(defaults.install_daemon);
        assert!(!defaults.skip_login);
        assert!(!defaults.force_login);

        let custom_args: Vec<String> = [
            "--server",
            "https://example.test",
            "--mode",
            "device",
            "--no-browser",
            "--no-ssh-config",
            "--no-ssh-link",
            "--no-daemon",
            "--force-login",
            "--scope",
            "cli:ssh",
            "--name",
            "prod-edge",
            "--root-dir",
            "/srv/share",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let parsed = parse_install_options(&custom_args).expect("custom flags parse");
        assert_eq!(parsed.server, "https://example.test");
        assert_eq!(parsed.mode, "device");
        assert!(!parsed.open_browser);
        assert!(!parsed.install_ssh_config);
        assert!(!parsed.ssh_link);
        assert!(!parsed.install_daemon);
        assert!(parsed.force_login);
        assert_eq!(parsed.scope, "cli:ssh");
        assert_eq!(parsed.name.as_deref(), Some("prod-edge"));
        assert_eq!(parsed.root_dir.as_deref(), Some(Path::new("/srv/share")));
    }

    #[test]
    fn install_options_rejects_invalid_mode_or_unknown_flag() {
        let bad_mode = vec![String::from("--mode"), String::from("implicit")];
        assert!(parse_install_options(&bad_mode).is_err());

        let bad_flag = vec![String::from("--unknown")];
        assert!(parse_install_options(&bad_flag).is_err());
    }

    #[test]
    fn version_banner_matches_crate_version() {
        assert_eq!(
            format_version_banner(),
            format!("aixnn-cli {}", env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn local_agent_options_defaults_and_validation() {
        let defaults = parse_local_agent_options(&[]).expect("defaults parse");
        assert_eq!(defaults.root_dir, None);
        assert_eq!(defaults.port, 0);
        assert_eq!(defaults.ttl_secs, 900);
        assert!(!defaults.json);
        assert!(!defaults.help);

        let custom_args: Vec<String> = [
            "--root-dir",
            "/tmp/work",
            "--port",
            "8123",
            "--ttl-secs",
            "120",
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let parsed = parse_local_agent_options(&custom_args).expect("custom flags parse");
        assert_eq!(parsed.root_dir.as_deref(), Some(Path::new("/tmp/work")));
        assert_eq!(parsed.port, 8123);
        assert_eq!(parsed.ttl_secs, 120);
        assert!(parsed.json);

        let bad_ttl_zero = vec![String::from("--ttl-secs"), String::from("0")];
        assert!(parse_local_agent_options(&bad_ttl_zero).is_err());

        let bad_port = vec![String::from("--port"), String::from("70000")];
        assert!(parse_local_agent_options(&bad_port).is_err());

        let bad_flag = vec![String::from("--bogus")];
        assert!(parse_local_agent_options(&bad_flag).is_err());
    }
}
