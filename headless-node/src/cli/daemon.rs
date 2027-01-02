//! Cross-platform resident daemon provisioning and supervision for `aixnn-cli`.
//!
//! Automatically selects the host's native service manager without manual flags:
//! - macOS: LaunchAgent (`~/Library/LaunchAgents/com.aixnn.cli.plist`)
//! - Linux with root systemd: `/etc/systemd/system/aixnn-cli.service`
//! - Linux with user systemd: `~/.config/systemd/user/aixnn-cli.service`
//! - Containers, `tini` sandboxes, or non-systemd hosts: a self-healing background
//!   guardian script with `flock` mutual exclusion and idempotent shell-profile hooks.

use crate::cli::state::CliStateStore;
use serde::Serialize;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const LAUNCHD_LABEL: &str = "com.aixnn.cli";
#[cfg(windows)]
const WINDOWS_TASK_NAME: &str = "AIXNN-CLI-Daemon";
const DAEMON_BLOCK_BEGIN: &str = "# >>> aixnn-cli managed daemon begin >>>";
const DAEMON_BLOCK_END: &str = "# <<< aixnn-cli managed daemon end <<<";
const CRON_MARKER: &str = "# aixnn-cli-managed-daemon";
const SYSTEMD_PROXY_DROPIN_HEADER: &str = "# Managed by aixnn-cli: proxy environment inherited at daemon install";
const SYSTEMD_PROXY_DROPIN_FILE: &str = "10-aixnn-proxy.conf";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaemonBackend {
    LaunchdUser,
    SystemdSystem,
    SystemdUser,
    BackgroundGuardian,
    WindowsTask,
}

impl DaemonBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            DaemonBackend::LaunchdUser => "launchd-user",
            DaemonBackend::SystemdSystem => "systemd-system",
            DaemonBackend::SystemdUser => "systemd-user",
            DaemonBackend::BackgroundGuardian => "background-guardian",
            DaemonBackend::WindowsTask => "windows-task",
        }
    }
}

#[derive(Clone, Debug, Default, serde::Deserialize, Serialize)]
pub struct DaemonOptions {
    pub name: Option<String>,
    pub root_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DaemonStatus {
    pub backend: &'static str,
    pub running: bool,
    pub pid: Option<u32>,
    pub service_path: PathBuf,
    pub log_path: PathBuf,
}

/// A runtime may outlive its service manager, or disappear without cleaning up health.json.
pub fn runtime_health(store: &CliStateStore) -> Option<crate::cli::state::DaemonHealth> {
    let mut h = store.load_health().ok().flatten()?;
    let age = chrono::Utc::now()
        .timestamp()
        .saturating_sub(h.updated_at_epoch);
    #[cfg(unix)]
    let dead = h.pid == 0 || !pid_is_alive(h.pid);
    #[cfg(windows)]
    let dead = !windows_pid_is_alive(h.pid);
    #[cfg(not(any(unix, windows)))]
    let dead = false;
    // A VM may reuse the previous PID while the persistent workspace still
    // contains the old marker. The kernel lock does not survive a VM reset.
    #[cfg(unix)]
    let dead = dead
        || (store.dir().join("session.pid").exists()
            && serve_lock(store).is_ok_and(|lock| lock.is_some()));
    if dead || !(-5..=75).contains(&age) {
        h.signaling_connected = false;
        h.relay_ok = false;
        let reason = if dead {
            "serve process exited"
        } else {
            "stale heartbeat"
        };
        h.last_error = Some(match h.last_error {
            Some(err) => format!("{reason}: {err}"),
            None => reason.to_owned(),
        });
    }
    Some(h)
}

pub fn serve_lock(store: &CliStateStore) -> Result<Option<fs::File>, String> {
    try_lock_file(store, "serve.lock")
}

fn try_lock_file(store: &CliStateStore, name: &str) -> Result<Option<fs::File>, String> {
    let file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(store.dir().join(name))
        .map_err(|e| e.to_string())?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(e) => Err(format!("Cannot lock serve state: {e}")),
    }
}

#[cfg(unix)]
mod session;
#[cfg(unix)]
pub use session::{ensure_session, run_session_watchdog, session_interruption, session_watchdog_pid};
#[cfg(unix)]
pub(super) use session::resume_enabled_session;
#[cfg(unix)]
use session::status as session_status;

/// Detects the appropriate resident daemon backend for the current host/container environment.
pub fn detect_daemon_backend() -> DaemonBackend {
    #[cfg(target_os = "macos")]
    {
        return DaemonBackend::LaunchdUser;
    }
    #[cfg(target_os = "linux")]
    {
        if Path::new("/run/systemd/system").is_dir() {
            // SAFETY: `geteuid` has no preconditions or pointer arguments.
            if unsafe { libc::geteuid() } == 0 {
                return DaemonBackend::SystemdSystem;
            }
            let user_bus_ok = Command::new("systemctl")
                .args(["--user", "show-environment"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if user_bus_ok {
                return DaemonBackend::SystemdUser;
            }
        }
        return DaemonBackend::BackgroundGuardian;
    }
    #[cfg(windows)]
    {
        return DaemonBackend::WindowsTask;
    }
    #[allow(unreachable_code)]
    DaemonBackend::BackgroundGuardian
}

#[cfg(any(unix, test))]
fn muse_environment(hostname: &str, vars: &[(String, String)]) -> bool {
    hostname == "htch-runtime"
        || vars.iter().any(|(key, value)| {
            if key.eq_ignore_ascii_case("no_proxy") {
                return false;
            }
            let authority = value
                .split_once("://")
                .map_or(value.as_str(), |(_, rest)| rest);
            let authority = authority.split(['/', '?', '#']).next().unwrap_or_default();
            let host = authority.rsplit('@').next().unwrap_or_default();
            host.split(':').next() == Some("hatch-egress-proxy")
        })
}

#[cfg(unix)]
pub(crate) fn is_muse_runtime() -> bool {
    cfg!(target_os = "linux")
        && muse_environment(&crate::cli::state::default_hostname(), &collect_proxy_env())
}

#[cfg(unix)]
fn install_muse_session(
    store: &CliStateStore,
    cli_bin: &Path,
    opts: &DaemonOptions,
) -> Result<DaemonStatus, String> {
    // Only migrate a CLI-generated unit bound to this exact state directory.
    let backend = detect_daemon_backend();
    if matches!(
        backend,
        DaemonBackend::SystemdSystem | DaemonBackend::SystemdUser
    ) {
        let user = backend == DaemonBackend::SystemdUser;
        let unit = systemd_unit_path(user)?;
        let binding = format!(
            "Environment=AIXNN_CLI_STATE_DIR={}",
            systemd_quote(&store.dir().display().to_string())
        );
        if fs::read_to_string(&unit).is_ok_and(|text| {
            text.contains("Description=AIXNN CLI Resident Daemon")
                && text.lines().any(|line| line == binding)
        }) {
            run_systemctl(user, &["disable", "--now", "aixnn-cli.service"])?;
            sync_systemd_proxy_dropin(&unit, &[])?;
        }
    }

    // Replacing the on-disk executable alone leaves the old watchdog and
    // worker in memory, so a successful reinstall could still run old code.
    if session::needs_upgrade(store) {
        session::stop(store)?;
    }
    let hook = store.dir().join("ensure-session.sh");
    install_session_hook(store, cli_bin, opts, &hook, home_dir_opt().as_deref())?;
    if !store.load_session()?.is_some_and(|s| s.is_valid()) {
        return Ok(DaemonStatus {
            backend: "session",
            running: false,
            pid: None,
            service_path: hook,
            log_path: store.dir().join("session.log"),
        });
    }
    ensure_session(store, opts)
}

// Run asynchronously on shell entry with the new shell's proxy, never cron's.
#[cfg(unix)]
fn install_session_hook(
    store: &CliStateStore,
    cli_bin: &Path,
    opts: &DaemonOptions,
    hook: &Path,
    home: Option<&Path>,
) -> Result<(), String> {
    let mut args = serve_args_vec(store, opts, false);
    args.splice(2..3, ["daemon".to_string(), "session".to_string()]);
    let cmd = std::iter::once(cli_bin.display().to_string())
        .chain(args)
        .map(|arg| shell_single_quote(&arg))
        .collect::<Vec<_>>()
        .join(" ");
    write_executable_script(
        hook,
        &format!("#!/bin/sh\nnohup {cmd} </dev/null >/dev/null 2>&1 &\n"),
    )?;
    if let Some(home) = home {
        for name in [".profile", ".bashrc", ".bash_profile", ".zshrc"] {
            let path = home.join(name);
            if name == ".profile" || name == ".bashrc" || path.exists() {
                upsert_managed_shell_hook(&path, hook)?;
            }
        }
    }
    Ok(())
}

pub fn install_and_start_daemon(
    store: &CliStateStore,
    cli_bin: &Path,
    opts: &DaemonOptions,
) -> Result<DaemonStatus, String> {
    #[cfg(unix)]
    if is_muse_runtime() {
        return install_muse_session(store, cli_bin, opts);
    }
    #[cfg(unix)]
    if session_status(store).is_some() {
        return Err("Run daemon stop before installing a resident service".into());
    }
    match detect_daemon_backend() {
        DaemonBackend::LaunchdUser => install_launchd_agent(store, cli_bin, opts),
        DaemonBackend::SystemdSystem => install_systemd_system(store, cli_bin, opts),
        DaemonBackend::SystemdUser => install_systemd_user(store, cli_bin, opts),
        DaemonBackend::BackgroundGuardian => {
            install_guardian_daemon(store, cli_bin, opts, home_dir_opt().as_deref())
        }
        DaemonBackend::WindowsTask => install_windows_task(store, cli_bin, opts),
    }
}

pub fn stop_daemon(store: &CliStateStore) -> Result<DaemonStatus, String> {
    #[cfg(unix)]
    if store.dir().join("ensure-session.sh").exists() {
        fs::remove_file(store.dir().join("ensure-session.sh")).map_err(|e| e.to_string())?;
    }
    #[cfg(unix)]
    if let Some(status) = session::stop(store)? {
        return Ok(status);
    }
    match detect_daemon_backend() {
        DaemonBackend::LaunchdUser => stop_launchd_agent(store),
        DaemonBackend::SystemdSystem => stop_systemd_unit(store, false),
        DaemonBackend::SystemdUser => stop_systemd_unit(store, true),
        DaemonBackend::BackgroundGuardian => stop_guardian_daemon(store),
        DaemonBackend::WindowsTask => stop_windows_task(store),
    }
}

pub fn restart_daemon(
    store: &CliStateStore,
    cli_bin: &Path,
    opts: &DaemonOptions,
) -> Result<DaemonStatus, String> {
    let _ = stop_daemon(store);
    install_and_start_daemon(store, cli_bin, opts)
}

pub fn daemon_status(store: &CliStateStore) -> Result<DaemonStatus, String> {
    #[cfg(unix)]
    if let Some(status) = session_status(store) {
        return Ok(status);
    }
    match detect_daemon_backend() {
        DaemonBackend::LaunchdUser => launchd_status(store),
        DaemonBackend::SystemdSystem => systemd_status(store, false),
        DaemonBackend::SystemdUser => systemd_status(store, true),
        DaemonBackend::BackgroundGuardian => Ok(guardian_status(store)),
        DaemonBackend::WindowsTask => Ok(windows_task_status(store)),
    }
}

fn home_dir_opt() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn home_dir_required() -> Result<PathBuf, String> {
    home_dir_opt().ok_or_else(|| "HOME is not set".to_owned())
}

fn serve_args_vec(store: &CliStateStore, opts: &DaemonOptions, wait: bool) -> Vec<String> {
    let mut args = vec![
        "--state-dir".to_owned(),
        store.dir().display().to_string(),
        "serve".to_owned(),
    ];
    if wait {
        args.push("--wait-for-login".to_owned());
    }
    if let Some(name) = &opts.name {
        args.push("--name".to_owned());
        args.push(name.clone());
    }
    if let Some(root) = &opts.root_dir {
        args.push("--root-dir".to_owned());
        args.push(root.display().to_string());
    }
    args
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\"'\"'"))
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn systemd_quote(raw: &str) -> String {
    let escaped = raw.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn systemd_env_quote(raw: &str) -> String {
    // systemd Environment="..." 会解析 `%` 说明符（例如 URL 编码里的 `%20`），需转义为 `%%`。
    let escaped = raw
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    format!("\"{escaped}\"")
}

/// 从给定环境变量读取器收集标准代理配置（含大小写镜像），并过滤含换行或空字符的非法值。
pub fn collect_proxy_env_from<F>(lookup: F) -> Vec<(String, String)>
where
    F: Fn(&str) -> Option<String>,
{
    const PAIRS: [(&str, &str); 4] = [
        ("http_proxy", "HTTP_PROXY"),
        ("https_proxy", "HTTPS_PROXY"),
        ("all_proxy", "ALL_PROXY"),
        ("no_proxy", "NO_PROXY"),
    ];
    let clean = |name: &str| -> Option<String> {
        lookup(name).and_then(|v| {
            let trimmed = v.trim();
            if trimmed.is_empty()
                || trimmed.contains('\r')
                || trimmed.contains('\n')
                || trimmed.contains('\0')
            {
                None
            } else {
                Some(trimmed.to_owned())
            }
        })
    };

    let mut vars = Vec::new();
    for (lower_key, upper_key) in PAIRS {
        let lower_val = clean(lower_key);
        let upper_val = clean(upper_key);
        match (lower_val, upper_val) {
            (Some(l), Some(u)) => {
                vars.push((lower_key.to_owned(), l));
                vars.push((upper_key.to_owned(), u));
            }
            (Some(v), None) | (None, Some(v)) => {
                // 若只配置了单侧大小写，镜像补全另一侧，确保所有子进程与库行为一致。
                vars.push((lower_key.to_owned(), v.clone()));
                vars.push((upper_key.to_owned(), v));
            }
            (None, None) => {}
        }
    }
    vars
}

pub fn collect_proxy_env() -> Vec<(String, String)> {
    collect_proxy_env_from(|name| std::env::var(name).ok())
}

// ---------- macOS LaunchAgent ----------

fn launchd_plist_path() -> Result<PathBuf, String> {
    Ok(home_dir_required()?
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LAUNCHD_LABEL}.plist")))
}

fn launchd_log_path(store: &CliStateStore) -> PathBuf {
    home_dir_opt()
        .map(|h| {
            h.join("Library")
                .join("Logs")
                .join("aixnn-cli")
                .join("serve.log")
        })
        .unwrap_or_else(|| store.dir().join("serve.log"))
}

fn render_launchd_plist(
    cli_bin: &Path,
    store: &CliStateStore,
    opts: &DaemonOptions,
    log_path: &Path,
) -> String {
    render_launchd_plist_with_env(cli_bin, store, opts, log_path, &collect_proxy_env())
}

fn render_launchd_plist_with_env(
    cli_bin: &Path,
    store: &CliStateStore,
    opts: &DaemonOptions,
    log_path: &Path,
    proxy_vars: &[(String, String)],
) -> String {
    let mut program_args = String::new();
    program_args.push_str(&format!(
        "    <string>{}</string>\n",
        xml_escape(&cli_bin.display().to_string())
    ));
    for arg in serve_args_vec(store, opts, true) {
        program_args.push_str(&format!("    <string>{}</string>\n", xml_escape(&arg)));
    }
    let env_section = if proxy_vars.is_empty() {
        String::new()
    } else {
        let mut entries = String::from("  <key>EnvironmentVariables</key>\n  <dict>\n");
        for (key, val) in proxy_vars {
            entries.push_str(&format!(
                "    <key>{}</key>\n    <string>{}</string>\n",
                xml_escape(key),
                xml_escape(val)
            ));
        }
        entries.push_str("  </dict>\n");
        entries
    };
    let log_esc = xml_escape(&log_path.display().to_string());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
{program_args}  </array>
{env_section}  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>3</integer>
  <key>StandardOutPath</key>
  <string>{log_esc}</string>
  <key>StandardErrorPath</key>
  <string>{log_esc}</string>
</dict>
</plist>
"#
    )
}

#[cfg(unix)]
fn current_uid() -> u32 {
    // SAFETY: `getuid` has no preconditions or pointer arguments.
    unsafe { libc::getuid() }
}

#[cfg(not(unix))]
fn current_uid() -> u32 {
    0
}

fn run_launchctl(args: &[&str]) -> Result<String, String> {
    let output = Command::new("launchctl")
        .args(args)
        .output()
        .map_err(|e| format!("Failed to invoke launchctl: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        Err(format!(
            "launchctl {} failed: {}{}",
            args.join(" "),
            stdout,
            stderr
        ))
    }
}

fn install_launchd_agent(
    store: &CliStateStore,
    cli_bin: &Path,
    opts: &DaemonOptions,
) -> Result<DaemonStatus, String> {
    let plist_path = launchd_plist_path()?;
    let log_path = launchd_log_path(store);
    if let Some(parent) = plist_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed creating LaunchAgents dir: {e}"))?;
    }
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed creating log dir: {e}"))?;
    }
    let plist = render_launchd_plist(cli_bin, store, opts, &log_path);
    fs::write(&plist_path, plist)
        .map_err(|e| format!("Failed writing {}: {e}", plist_path.display()))?;

    let domain = format!("gui/{}", current_uid());
    let service = format!("{domain}/{LAUNCHD_LABEL}");
    let plist_str = plist_path.display().to_string();

    // Unload any prior registration first so binary/args upgrades take effect cleanly.
    let _ = run_launchctl(&["bootout", &service]);
    if run_launchctl(&["bootstrap", &domain, &plist_str]).is_err() {
        let _ = run_launchctl(&["unload", &plist_str]);
        run_launchctl(&["load", "-w", &plist_str])?;
    } else {
        let _ = run_launchctl(&["kickstart", "-k", &service]);
    }
    launchd_status(store)
}

fn stop_launchd_agent(store: &CliStateStore) -> Result<DaemonStatus, String> {
    let plist_path = launchd_plist_path()?;
    let domain = format!("gui/{}", current_uid());
    let service = format!("{domain}/{LAUNCHD_LABEL}");
    let plist_str = plist_path.display().to_string();
    if run_launchctl(&["bootout", &service]).is_err() {
        let _ = run_launchctl(&["unload", &plist_str]);
    }
    launchd_status(store)
}

fn launchd_status(store: &CliStateStore) -> Result<DaemonStatus, String> {
    let plist_path = launchd_plist_path()?;
    let log_path = launchd_log_path(store);
    let service = format!("gui/{}/{LAUNCHD_LABEL}", current_uid());
    let mut running = false;
    let mut pid = None;
    if let Ok(out) = run_launchctl(&["print", &service]) {
        running = out.contains("state = running");
        for line in out.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("pid = ") {
                if let Ok(parsed) = rest.trim().parse::<u32>() {
                    pid = Some(parsed);
                    running = true;
                }
            }
        }
    }
    Ok(DaemonStatus {
        backend: DaemonBackend::LaunchdUser.as_str(),
        running,
        pid,
        service_path: plist_path,
        log_path,
    })
}

// ---------- Linux systemd (system / user) ----------

fn systemd_unit_path(user_mode: bool) -> Result<PathBuf, String> {
    if user_mode {
        Ok(home_dir_required()?
            .join(".config")
            .join("systemd")
            .join("user")
            .join("aixnn-cli.service"))
    } else {
        Ok(PathBuf::from("/etc/systemd/system/aixnn-cli.service"))
    }
}

fn parse_systemd_major_version(version_output: &str) -> Option<u32> {
    let first_line = version_output.lines().next()?.trim();
    let rest = first_line.strip_prefix("systemd ")?;
    rest.split(|c: char| !c.is_ascii_digit())
        .find(|s| !s.is_empty())?
        .parse::<u32>()
        .ok()
}

fn detect_systemd_major_version() -> Option<u32> {
    let out = Command::new("systemctl").arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    parse_systemd_major_version(&String::from_utf8_lossy(&out.stdout))
}

fn render_systemd_unit(
    cli_bin: &Path,
    store: &CliStateStore,
    opts: &DaemonOptions,
    user_mode: bool,
) -> String {
    render_systemd_unit_with_version(
        cli_bin,
        store,
        opts,
        user_mode,
        detect_systemd_major_version(),
    )
}

fn render_systemd_unit_with_version(
    cli_bin: &Path,
    store: &CliStateStore,
    opts: &DaemonOptions,
    user_mode: bool,
    systemd_major: Option<u32>,
) -> String {
    let mut exec_parts = vec![systemd_quote(&cli_bin.display().to_string())];
    for arg in serve_args_vec(store, opts, true) {
        exec_parts.push(systemd_quote(&arg));
    }
    let exec_start = exec_parts.join(" ");
    let wanted_by = if user_mode {
        "default.target"
    } else {
        "multi-user.target"
    };
    let state_esc = systemd_quote(&store.dir().display().to_string());
    // systemd >= 254（如 Ubuntu 24.04 的 255）原生支持指数退避重启参数，避免服务端异常时 3s 固定高频打爆注册接口。
    let backoff_lines = if systemd_major.is_some_and(|v| v >= 254) {
        "RestartSteps=5\nRestartMaxDelaySec=60s\n"
    } else {
        ""
    };
    format!(
        "[Unit]\n\
Description=AIXNN CLI Resident Daemon (SSH / WebSSH / File Directory)\n\
After=network-online.target\n\
Wants=network-online.target\n\
StartLimitIntervalSec=0\n\n\
[Service]\n\
Type=simple\n\
UMask=0077\n\
Environment=AIXNN_CLI_STATE_DIR={state_esc}\n\
ExecStart={exec_start}\n\
Restart=always\n\
RestartSec=3\n\
{backoff_lines}\
KillSignal=SIGTERM\n\
TimeoutStopSec=15\n\n\
[Install]\n\
WantedBy={wanted_by}\n"
    )
}

pub fn render_systemd_proxy_dropin(proxy_vars: &[(String, String)]) -> Option<String> {
    if proxy_vars.is_empty() {
        return None;
    }
    let mut out = format!("{SYSTEMD_PROXY_DROPIN_HEADER}\n[Service]\n");
    for (key, val) in proxy_vars {
        let pair = format!("{key}={val}");
        out.push_str(&format!("Environment={}\n", systemd_env_quote(&pair)));
    }
    Some(out)
}

fn systemd_proxy_dropin_path(unit_path: &Path) -> PathBuf {
    let file_name = unit_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("aixnn-cli.service");
    unit_path
        .parent()
        .unwrap_or_else(|| Path::new("/etc/systemd/system"))
        .join(format!("{file_name}.d"))
        .join(SYSTEMD_PROXY_DROPIN_FILE)
}

/// 将安装环境中的代理配置同步写入独立的 `10-aixnn-proxy.conf` drop-in（0600 权限），
/// 不覆盖运维手工维护的其它 drop-in（如 `proxy.conf`）。
pub fn sync_systemd_proxy_dropin(
    unit_path: &Path,
    proxy_vars: &[(String, String)],
) -> Result<(), String> {
    let dropin_path = systemd_proxy_dropin_path(unit_path);
    match render_systemd_proxy_dropin(proxy_vars) {
        Some(content) => {
            if let Some(dir) = dropin_path.parent() {
                fs::create_dir_all(dir)
                    .map_err(|e| format!("Failed creating systemd drop-in dir {}: {e}", dir.display()))?;
            }
            fs::write(&dropin_path, content)
                .map_err(|e| format!("Failed writing {}: {e}", dropin_path.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&dropin_path, fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("Failed setting permissions on {}: {e}", dropin_path.display()))?;
            }
        }
        None => {
            // 仅当 drop-in 由 aixnn-cli 生成时才清理，绝不删除管理员自定义文件。
            if let Ok(existing) = fs::read_to_string(&dropin_path) {
                if existing.starts_with(SYSTEMD_PROXY_DROPIN_HEADER) {
                    let _ = fs::remove_file(&dropin_path);
                }
            }
        }
    }
    Ok(())
}

fn run_systemctl(user_mode: bool, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new("systemctl");
    if user_mode {
        cmd.arg("--user");
    }
    cmd.args(args);
    let output = cmd
        .output()
        .map_err(|e| format!("Failed to execute systemctl: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        Err(format!(
            "systemctl {} failed: {}{}",
            args.join(" "),
            stdout,
            stderr
        ))
    }
}

fn install_systemd_system(
    store: &CliStateStore,
    cli_bin: &Path,
    opts: &DaemonOptions,
) -> Result<DaemonStatus, String> {
    let unit_path = systemd_unit_path(false)?;
    if let Some(parent) = unit_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed creating systemd dir: {e}"))?;
    }
    let unit = render_systemd_unit(cli_bin, store, opts, false);
    fs::write(&unit_path, unit)
        .map_err(|e| format!("Failed writing {}: {e}", unit_path.display()))?;
    sync_systemd_proxy_dropin(&unit_path, &collect_proxy_env())?;
    run_systemctl(false, &["daemon-reload"])?;
    run_systemctl(false, &["enable", "--now", "aixnn-cli.service"])?;
    run_systemctl(false, &["restart", "aixnn-cli.service"])?;
    systemd_status(store, false)
}

fn install_systemd_user(
    store: &CliStateStore,
    cli_bin: &Path,
    opts: &DaemonOptions,
) -> Result<DaemonStatus, String> {
    let unit_path = systemd_unit_path(true)?;
    if let Some(parent) = unit_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed creating user systemd dir: {e}"))?;
    }
    let unit = render_systemd_unit(cli_bin, store, opts, true);
    fs::write(&unit_path, unit)
        .map_err(|e| format!("Failed writing {}: {e}", unit_path.display()))?;
    sync_systemd_proxy_dropin(&unit_path, &collect_proxy_env())?;
    run_systemctl(true, &["daemon-reload"])?;
    run_systemctl(true, &["enable", "--now", "aixnn-cli.service"])?;
    run_systemctl(true, &["restart", "aixnn-cli.service"])?;
    // Best-effort linger so the user daemon stays running after SSH logout.
    let _ = Command::new("loginctl")
        .arg("enable-linger")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    systemd_status(store, true)
}

fn stop_systemd_unit(store: &CliStateStore, user_mode: bool) -> Result<DaemonStatus, String> {
    let _ = run_systemctl(user_mode, &["stop", "aixnn-cli.service"]);
    systemd_status(store, user_mode)
}

fn systemd_status(_store: &CliStateStore, user_mode: bool) -> Result<DaemonStatus, String> {
    let unit_path = systemd_unit_path(user_mode)?;
    let backend = if user_mode {
        DaemonBackend::SystemdUser.as_str()
    } else {
        DaemonBackend::SystemdSystem.as_str()
    };
    let active = run_systemctl(user_mode, &["is-active", "aixnn-cli.service"])
        .is_ok_and(|out| out.trim() == "active");
    let pid = run_systemctl(
        user_mode,
        &["show", "-p", "MainPID", "--value", "aixnn-cli.service"],
    )
    .ok()
    .and_then(|s| s.trim().parse::<u32>().ok())
    .filter(|&p| p > 0);
    Ok(DaemonStatus {
        backend,
        running: active,
        pid,
        service_path: unit_path,
        log_path: PathBuf::from(if user_mode {
            "journalctl --user -u aixnn-cli.service"
        } else {
            "journalctl -u aixnn-cli.service"
        }),
    })
}

// ---------- Container / Sandbox Background Guardian ----------

fn guardian_script_path(store: &CliStateStore) -> PathBuf {
    store.dir().join("daemon-guardian.sh")
}

fn ensure_script_path(store: &CliStateStore) -> PathBuf {
    store.dir().join("ensure-daemon.sh")
}

fn guardian_pid_path(store: &CliStateStore) -> PathBuf {
    store.dir().join("guardian.pid")
}

fn child_pid_path(store: &CliStateStore) -> PathBuf {
    store.dir().join("daemon.pid")
}

fn guardian_lock_path(store: &CliStateStore) -> PathBuf {
    store.dir().join("daemon.lock")
}

fn guardian_log_path(store: &CliStateStore) -> PathBuf {
    store.dir().join("serve.log")
}

fn render_guardian_script(cli_bin: &Path, store: &CliStateStore, opts: &DaemonOptions) -> String {
    render_guardian_script_with_env(cli_bin, store, opts, &collect_proxy_env())
}

fn render_guardian_script_with_env(
    cli_bin: &Path,
    store: &CliStateStore,
    opts: &DaemonOptions,
    proxy_vars: &[(String, String)],
) -> String {
    let state_q = shell_single_quote(&store.dir().display().to_string());
    let lock_q = shell_single_quote(&guardian_lock_path(store).display().to_string());
    let gpid_q = shell_single_quote(&guardian_pid_path(store).display().to_string());
    let cpid_q = shell_single_quote(&child_pid_path(store).display().to_string());
    let log_q = shell_single_quote(&guardian_log_path(store).display().to_string());

    let mut proxy_exports = String::new();
    for (key, val) in proxy_vars {
        // 仅允许标准代理变量名，使用 `:=` 避免覆盖运行时显式注入的代理配置。
        if key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            let val_q = shell_single_quote(val);
            proxy_exports.push_str(&format!(
                ": \"${{{key}:={val_q}}}\"\nexport {key}\n"
            ));
        }
    }

    let mut cmd_parts = vec![shell_single_quote(&cli_bin.display().to_string())];
    for arg in serve_args_vec(store, opts, true) {
        cmd_parts.push(shell_single_quote(&arg));
    }
    let serve_cmd = cmd_parts.join(" ");

    format!(
        r#"#!/usr/bin/env bash
# Managed by aixnn-cli: single-instance supervising watchdog for non-systemd hosts/sandboxes.
# Mirrors Tailscale watchdog behavior: closes flock FD 9 before execing the child and polls
# atomic health.json heartbeats so stuck post-hibernation or degraded relay processes restart.
set -u
STATE_DIR={state_q}
LOCK_FILE={lock_q}
GUARDIAN_PID_FILE={gpid_q}
CHILD_PID_FILE={cpid_q}
LOG_FILE={log_q}
HEALTH_FILE="$STATE_DIR/health.json"
SESSION_FILE="$STATE_DIR/session.json"
CHECK_INTERVAL="${{AIXNN_GUARDIAN_CHECK_INTERVAL:-20}}"
STARTUP_GRACE="${{AIXNN_GUARDIAN_GRACE_SECS:-35}}"
STALE_SECS="${{AIXNN_GUARDIAN_STALE_SECS:-75}}"
FAIL_THRESHOLD="${{AIXNN_GUARDIAN_FAIL_THRESHOLD:-2}}"
{proxy_exports}
mkdir -p "$STATE_DIR"
chmod 700 "$STATE_DIR" 2>/dev/null || true

if command -v flock >/dev/null 2>&1; then
  exec 9>"$LOCK_FILE"
  if ! flock -n 9; then
    exit 0
  fi
elif [ -f "$GUARDIAN_PID_FILE" ]; then
  existing_pid="$(tr -d '[:space:]' < "$GUARDIAN_PID_FILE" 2>/dev/null || true)"
  if [ -n "$existing_pid" ] && kill -0 "$existing_pid" 2>/dev/null; then
    exit 0
  fi
fi

json_val() {{
  [ -f "$HEALTH_FILE" ] || return 1
  sed -n "s/^[[:space:]]*\"$1\":[[:space:]]*\([^,}}[:space:]]*\).*/\1/p" "$HEALTH_FILE" 2>/dev/null | head -n 1 | tr -d '"[:space:]'
}}

printf '%s\n' "$$" > "$GUARDIAN_PID_FILE"
child_pid=""
sleep_pid=""
cleanup() {{
  if [ -n "$sleep_pid" ] && kill -0 "$sleep_pid" 2>/dev/null; then
    kill -TERM "$sleep_pid" 2>/dev/null || true
  fi
  if [ -n "$child_pid" ] && kill -0 "$child_pid" 2>/dev/null; then
    kill -TERM "$child_pid" 2>/dev/null || true
    wait "$child_pid" 2>/dev/null || true
  fi
  rm -f "$CHILD_PID_FILE" "$GUARDIAN_PID_FILE"
  exit 0
}}
trap cleanup TERM INT HUP

restart_streak=0
while :; do
  if [ -f "$LOG_FILE" ]; then
    sz="$(wc -c < "$LOG_FILE" 2>/dev/null || echo 0)"
    if [ "${{sz:-0}}" -gt 5242880 ]; then
      mv -f "$LOG_FILE" "${{LOG_FILE}}.1" 2>/dev/null || true
    fi
  fi
  started_at="$(date -u +%s 2>/dev/null || echo 0)"
  unhealthy_streak=0
  # Close lock FD 9 and stdin so child `serve` cannot retain `daemon.lock` if restarted.
  {serve_cmd} >> "$LOG_FILE" 2>&1 </dev/null 9>&- &
  child_pid=$!
  printf '%s\n' "$child_pid" > "$CHILD_PID_FILE"

  while kill -0 "$child_pid" 2>/dev/null; do
    sleep "$CHECK_INTERVAL" &
    sleep_pid=$!
    wait "$sleep_pid" 2>/dev/null || true
    sleep_pid=""
    kill -0 "$child_pid" 2>/dev/null || break

    [ -f "$SESSION_FILE" ] || continue
    now="$(date -u +%s 2>/dev/null || echo 0)"
    age_started=$(( now - started_at ))
    if [ "$age_started" -lt "$STARTUP_GRACE" ]; then
      continue
    fi

    reason=""
    h_updated=0
    if [ ! -f "$HEALTH_FILE" ]; then
      reason="health-missing"
    else
      h_pid="$(json_val pid || true)"
      h_updated="$(json_val updated_at_epoch || echo 0)"
      h_sig="$(json_val signaling_connected || true)"
      h_relay_cfg="$(json_val relay_configured || true)"
      h_relay_ok="$(json_val relay_ok || true)"
      case "$h_updated" in ''|*[!0-9]*) h_updated=0 ;; esac
      hb_age=$(( now - h_updated ))
      if [ "$h_pid" != "$child_pid" ]; then
        reason="pid-mismatch"
      elif [ "$hb_age" -gt "$STALE_SECS" ]; then
        reason="heartbeat-stale"
      elif [ "$h_sig" != "true" ]; then
        reason="signaling-offline"
      elif [ "$h_relay_cfg" = "true" ] && [ "$h_relay_ok" != "true" ]; then
        reason="relay-unhealthy"
      fi
    fi

    if [ -z "$reason" ]; then
      unhealthy_streak=0
      restart_streak=0
      continue
    fi

    unhealthy_streak=$(( unhealthy_streak + 1 ))
    double_stale=$(( STALE_SECS * 2 ))
    if [ "$unhealthy_streak" -ge "$FAIL_THRESHOLD" ] || {{ [ "$h_updated" -gt 0 ] && [ $(( now - h_updated )) -gt "$double_stale" ]; }}; then
      restart_streak=$(( restart_streak + 1 ))
      printf '%s watchdog: aixnn-cli serve pid %s unhealthy (%s); restarting\n' "$(date -u '+%F %T')" "$child_pid" "$reason" >> "$LOG_FILE"
      kill -TERM "$child_pid" 2>/dev/null || true
      for _ in 1 2 3 4 5; do
        kill -0 "$child_pid" 2>/dev/null || break
        sleep 1
      done
      if kill -0 "$child_pid" 2>/dev/null; then
        kill -KILL "$child_pid" 2>/dev/null || true
      fi
      break
    fi
  done

  wait "$child_pid" 2>/dev/null || true
  child_pid=""
  rm -f "$CHILD_PID_FILE"
  # 连续崩溃/重启时采用指数退避（3 -> 6 -> 12 -> 24 -> 48 -> 60s），健康运行满宽限期后清零。
  uptime_secs=$(( $(date -u +%s 2>/dev/null || echo 0) - started_at ))
  if [ "$uptime_secs" -ge "$STARTUP_GRACE" ]; then
    restart_streak=0
  fi
  delay=3
  i=0
  while [ "$i" -lt "$restart_streak" ] && [ "$delay" -lt 60 ]; do
    delay=$(( delay * 2 ))
    i=$(( i + 1 ))
  done
  if [ "$delay" -gt 60 ]; then
    delay=60
  fi
  restart_streak=$(( restart_streak + 1 ))
  sleep "$delay"
done
"#
    )
}

fn render_ensure_script(cli_bin: &Path, store: &CliStateStore) -> String {
    let bin_q = shell_single_quote(&cli_bin.display().to_string());
    let state_q = shell_single_quote(&store.dir().display().to_string());
    let guardian_q = shell_single_quote(&guardian_script_path(store).display().to_string());
    let lock_q = shell_single_quote(&guardian_lock_path(store).display().to_string());
    let gpid_q = shell_single_quote(&guardian_pid_path(store).display().to_string());
    format!(
        r#"#!/usr/bin/env bash
# Managed by aixnn-cli: restores symlink/SSH config after sandbox resets and starts daemon-guardian.sh.
set -u
BIN={bin_q}
STATE_DIR={state_q}
GUARDIAN={guardian_q}
LOCK_FILE={lock_q}
GUARDIAN_PID_FILE={gpid_q}

# Restore ~/.local/bin/aixnn-cli symlink and ~/.ssh/config after sandbox root refreshes.
if [ -n "${{HOME:-}}" ] && [ -x "$BIN" ]; then
  local_bin="$HOME/.local/bin"
  link_target="$local_bin/aixnn-cli"
  if [ "$BIN" != "$link_target" ] && {{ [ ! -e "$link_target" ] || [ "$(readlink "$link_target" 2>/dev/null || true)" != "$BIN" ]; }}; then
    mkdir -p "$local_bin" 2>/dev/null || true
    ln -sf "$BIN" "$link_target" 2>/dev/null || true
  fi
  if ! grep -q '^# >>> aixnn-cli managed ssh begin >>>$' "$HOME/.ssh/config" 2>/dev/null; then
    "$BIN" --state-dir "$STATE_DIR" ssh-config install >/dev/null 2>&1 || true
  fi
fi

[ -x "$GUARDIAN" ] || exit 0
if command -v flock >/dev/null 2>&1; then
  if [ -e "$LOCK_FILE" ] && ! flock -n "$LOCK_FILE" true 2>/dev/null; then
    exit 0
  fi
elif [ -f "$GUARDIAN_PID_FILE" ]; then
  existing_pid="$(tr -d '[:space:]' < "$GUARDIAN_PID_FILE" 2>/dev/null || true)"
  if [ -n "$existing_pid" ] && kill -0 "$existing_pid" 2>/dev/null; then
    exit 0
  fi
fi

if command -v setsid >/dev/null 2>&1; then
  setsid nohup /bin/bash "$GUARDIAN" >/dev/null 2>&1 </dev/null 9>&- &
else
  nohup /bin/bash "$GUARDIAN" >/dev/null 2>&1 </dev/null 9>&- &
fi
"#
    )
}

fn write_executable_script(path: &Path, content: &str) -> Result<(), String> {
    fs::write(path, content).map_err(|e| format!("Failed writing {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Failed setting permissions on {}: {e}", path.display()))?;
    }
    Ok(())
}

/// Idempotently inserts or updates the managed daemon auto-start hook inside shell RC files.
pub fn upsert_managed_shell_hook(rc_path: &Path, ensure_script: &Path) -> Result<(), String> {
    let existing = fs::read_to_string(rc_path).unwrap_or_default();
    let ensure_q = shell_single_quote(&ensure_script.display().to_string());
    let block = format!(
        "{DAEMON_BLOCK_BEGIN}\ncase \":$PATH:\" in *\":$HOME/.local/bin:\"*) ;; *) export PATH=\"$HOME/.local/bin:$PATH\" ;; esac\n[ -x {ensure_q} ] && {ensure_q} >/dev/null 2>&1 || true\n{DAEMON_BLOCK_END}\n"
    );

    let updated = if let (Some(start), Some(end_rel)) = (
        existing.find(DAEMON_BLOCK_BEGIN),
        existing.find(DAEMON_BLOCK_END),
    ) {
        if end_rel >= start {
            let end_line = existing[end_rel..]
                .find('\n')
                .map(|off| end_rel + off + 1)
                .unwrap_or(existing.len());
            let mut out = String::new();
            out.push_str(&existing[..start]);
            out.push_str(&block);
            out.push_str(&existing[end_line..]);
            out
        } else {
            append_block_with_newline(&existing, &block)
        }
    } else {
        append_block_with_newline(&existing, &block)
    };

    if updated != existing {
        fs::write(rc_path, updated)
            .map_err(|e| format!("Failed writing {}: {e}", rc_path.display()))?;
    }
    Ok(())
}

/// Idempotently writes `<home>/.config/autostart/aixnn-cli.desktop` so desktop/noVNC
/// sandboxes auto-heal and start `aixnn-cli` at GUI boot even with zero SSH logins.
pub fn upsert_xdg_autostart(home: &Path, ensure_script: &Path) -> Result<PathBuf, String> {
    let autostart_dir = home.join(".config").join("autostart");
    fs::create_dir_all(&autostart_dir)
        .map_err(|e| format!("Failed creating {}: {e}", autostart_dir.display()))?;
    let desktop_path = autostart_dir.join("aixnn-cli.desktop");
    let ensure_q = shell_single_quote(&ensure_script.display().to_string());
    let content = format!(
        "[Desktop Entry]\n\
Type=Application\n\
Version=1.0\n\
Name=AIXNN CLI Daemon\n\
Comment=Self-healing resident AIXNN CLI daemon\n\
Exec=/bin/bash {ensure_q}\n\
Terminal=false\n\
Hidden=false\n\
NoDisplay=true\n\
X-GNOME-Autostart-enabled=true\n"
    );
    let existing = fs::read_to_string(&desktop_path).unwrap_or_default();
    if existing != content {
        fs::write(&desktop_path, content)
            .map_err(|e| format!("Failed writing {}: {e}", desktop_path.display()))?;
    }
    Ok(desktop_path)
}

/// Pure helper that inserts or replaces `@reboot` and `*/2 * * * *` crontab entries for
/// `ensure-daemon.sh` while keeping all user-defined cron jobs intact.
pub fn upsert_crontab_lines(existing: &str, ensure_script: &Path) -> String {
    let ensure_q = shell_single_quote(&ensure_script.display().to_string());
    let mut kept: Vec<&str> = existing
        .lines()
        .filter(|line| !line.contains(CRON_MARKER))
        .collect();
    while kept.last().is_some_and(|l| l.trim().is_empty()) {
        kept.pop();
    }
    let mut out = if kept.is_empty() {
        String::new()
    } else {
        format!("{}\n", kept.join("\n"))
    };
    out.push_str(&format!(
        "@reboot [ -x {ensure_q} ] && {ensure_q} >/dev/null 2>&1 {CRON_MARKER}\n"
    ));
    out.push_str(&format!(
        "*/2 * * * * [ -x {ensure_q} ] && {ensure_q} >/dev/null 2>&1 {CRON_MARKER}\n"
    ));
    out
}

#[cfg(target_os = "linux")]
fn install_user_crontab_hook(ensure_script: &Path) {
    // Best-effort only: minimal containers often omit cron or forbid user crontabs.
    let Ok(out) = Command::new("crontab").arg("-l").output() else {
        return;
    };
    let existing = if out.status.success() {
        String::from_utf8_lossy(&out.stdout).into_owned()
    } else {
        let err = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
        if err.contains("no crontab") {
            String::new()
        } else {
            return;
        }
    };
    let updated = upsert_crontab_lines(&existing, ensure_script);
    if updated == existing {
        return;
    }
    if let Ok(mut child) = Command::new("crontab")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(updated.as_bytes());
        }
        let _ = child.wait();
    }
}

#[cfg(not(target_os = "linux"))]
fn install_user_crontab_hook(_ensure_script: &Path) {}

fn append_block_with_newline(existing: &str, block: &str) -> String {
    let mut out = existing.to_owned();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(block);
    out
}

fn install_guardian_daemon(
    store: &CliStateStore,
    cli_bin: &Path,
    opts: &DaemonOptions,
    home_opt: Option<&Path>,
) -> Result<DaemonStatus, String> {
    // Stop any previous guardian first so a binary or argument upgrade takes effect immediately.
    let _ = stop_guardian_daemon(store);

    let guardian = guardian_script_path(store);
    let ensure = ensure_script_path(store);
    write_executable_script(&guardian, &render_guardian_script(cli_bin, store, opts))?;
    write_executable_script(&ensure, &render_ensure_script(cli_bin, store))?;

    if let Some(home) = home_opt {
        for rc_name in [".profile", ".bashrc"] {
            let rc_path = home.join(rc_name);
            let _ = upsert_managed_shell_hook(&rc_path, &ensure);
        }
        // Only update .bash_profile / .zshrc when they already exist so we never create a new
        // .bash_profile that would shadow Ubuntu/Debian's ~/.profile login initialization.
        for optional_rc in [".bash_profile", ".zshrc"] {
            let rc_path = home.join(optional_rc);
            if rc_path.exists() {
                let _ = upsert_managed_shell_hook(&rc_path, &ensure);
            }
        }
        let _ = upsert_xdg_autostart(home, &ensure);
        // Only register real user crontab when installing into the process's actual $HOME
        // so unit tests with temporary home directories never touch developer crontabs.
        if std::env::var_os("HOME").is_some_and(|real_home| Path::new(&real_home) == home) {
            install_user_crontab_hook(&ensure);
        }
    }

    let mut ensure_cmd = Command::new("/bin/bash");
    ensure_cmd
        .arg(&ensure)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(home) = home_opt {
        ensure_cmd.env("HOME", home);
    }
    let status = ensure_cmd
        .status()
        .map_err(|e| format!("Failed starting daemon guardian: {e}"))?;
    if !status.success() {
        return Err(format!("Daemon launcher exited with {status}"));
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let st = guardian_status(store);
        if st.running {
            return Ok(st);
        }
        if Instant::now() >= deadline {
            return Err("Timed out waiting for background daemon guardian to start".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn read_pid_file(path: &Path) -> Option<u32> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&p| p > 0)
}

#[cfg(unix)]
fn pid_is_alive(pid: u32) -> bool {
    let Ok(raw_pid) = i32::try_from(pid) else {
        return false;
    };
    // SAFETY: `kill(pid, 0)` checks process existence without delivering a signal.
    if unsafe { libc::kill(raw_pid, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(not(unix))]
fn pid_is_alive(_pid: u32) -> bool {
    false
}

#[cfg(unix)]
fn send_signal(pid: u32, sig: i32) {
    if let Ok(raw_pid) = i32::try_from(pid) {
        // SAFETY: `raw_pid` is strictly positive; signal delivery errors are ignored cleanly.
        if raw_pid > 0 {
            unsafe {
                libc::kill(raw_pid, sig);
            }
        }
    }
}

fn stop_guardian_daemon(store: &CliStateStore) -> Result<DaemonStatus, String> {
    let _g_pid = read_pid_file(&guardian_pid_path(store));
    let _c_pid = read_pid_file(&child_pid_path(store));

    #[cfg(unix)]
    {
        if let Some(pid) = _g_pid.filter(|&p| pid_is_alive(p)) {
            send_signal(pid, libc::SIGTERM);
        }
        if let Some(pid) = _c_pid.filter(|&p| pid_is_alive(p)) {
            send_signal(pid, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let g_alive = _g_pid.is_some_and(pid_is_alive);
            let c_alive = _c_pid.is_some_and(pid_is_alive);
            if !g_alive && !c_alive {
                break;
            }
            std::thread::sleep(Duration::from_millis(80));
        }
        if let Some(pid) = _g_pid.filter(|&p| pid_is_alive(p)) {
            send_signal(pid, libc::SIGKILL);
        }
        if let Some(pid) = _c_pid.filter(|&p| pid_is_alive(p)) {
            send_signal(pid, libc::SIGKILL);
        }
    }
    let _ = fs::remove_file(guardian_pid_path(store));
    let _ = fs::remove_file(child_pid_path(store));
    Ok(guardian_status(store))
}

fn guardian_status(store: &CliStateStore) -> DaemonStatus {
    let c_pid = read_pid_file(&child_pid_path(store)).filter(|&p| pid_is_alive(p));
    let g_pid = read_pid_file(&guardian_pid_path(store)).filter(|&p| pid_is_alive(p));
    let active_pid = c_pid.or(g_pid);
    DaemonStatus {
        backend: DaemonBackend::BackgroundGuardian.as_str(),
        running: active_pid.is_some(),
        pid: active_pid,
        service_path: guardian_script_path(store),
        log_path: guardian_log_path(store),
    }
}

// ---------- Windows Scheduled Task + PowerShell Guardian ----------

fn windows_guardian_script_path(store: &CliStateStore) -> PathBuf {
    store.dir().join("daemon-guardian.ps1")
}

fn powershell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "''"))
}

/// 生成 Windows PowerShell 守护脚本：使用文件独占锁保证单实例、继承代理环境变量、
/// 轮转超过 5 MiB 的 serve.log，并在进程异常退出时按 3 -> 6 -> 12 -> 24 -> 48 -> 60s 指数退避重启。
pub fn render_windows_guardian_script_with_env(
    cli_bin: &Path,
    store: &CliStateStore,
    opts: &DaemonOptions,
    proxy_vars: &[(String, String)],
) -> String {
    let state_ps = powershell_single_quote(&store.dir().display().to_string());
    let lock_ps = powershell_single_quote(&guardian_lock_path(store).display().to_string());
    let gpid_ps = powershell_single_quote(&guardian_pid_path(store).display().to_string());
    let cpid_ps = powershell_single_quote(&child_pid_path(store).display().to_string());
    let log_ps = powershell_single_quote(&guardian_log_path(store).display().to_string());
    let bin_ps = powershell_single_quote(&cli_bin.display().to_string());

    let arg_list = serve_args_vec(store, opts, true)
        .into_iter()
        .map(|a| powershell_single_quote(&a))
        .collect::<Vec<_>>()
        .join(", ");

    let mut proxy_lines = String::new();
    for (key, val) in proxy_vars {
        if key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            let val_ps = powershell_single_quote(val);
            proxy_lines.push_str(&format!(
                "if (-not $env:{key}) {{ $env:{key} = {val_ps} }}\n"
            ));
        }
    }

    format!(
        r#"# Managed by aixnn-cli: single-instance PowerShell guardian for Windows hosts.
$ErrorActionPreference = 'SilentlyContinue'
$StateDir = {state_ps}
$LockFile = {lock_ps}
$GuardianPidFile = {gpid_ps}
$ChildPidFile = {cpid_ps}
$LogFile = {log_ps}
$CliBin = {bin_ps}
$CliArgs = @({arg_list})
$env:AIXNN_CLI_STATE_DIR = $StateDir
{proxy_lines}
New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
try {{
  $LockStream = [System.IO.File]::Open($LockFile, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
}} catch {{
  exit 0
}}

Set-Content -Path $GuardianPidFile -Value "$PID" -Encoding ascii
$RestartStreak = 0
$StartupGrace = 35

try {{
  while ($true) {{
    if (Test-Path $LogFile) {{
      $info = Get-Item $LogFile
      if ($info.Length -gt 5242880) {{
        Move-Item -Force $LogFile "$LogFile.1"
      }}
    }}
    $StartedAt = [DateTime]::UtcNow
    $ErrLog = "$LogFile.err"
    $Proc = Start-Process -FilePath $CliBin -ArgumentList $CliArgs -WindowStyle Hidden -RedirectStandardOutput $LogFile -RedirectStandardError $ErrLog -PassThru
    Set-Content -Path $ChildPidFile -Value "$($Proc.Id)" -Encoding ascii
    $Proc.WaitForExit()
    Remove-Item -Force $ChildPidFile
    $Uptime = ([DateTime]::UtcNow - $StartedAt).TotalSeconds
    if ($Uptime -ge $StartupGrace) {{
      $RestartStreak = 0
    }}
    $Delay = [Math]::Min(60, [int](3 * [Math]::Pow(2, [Math]::Min(5, $RestartStreak))))
    $RestartStreak = $RestartStreak + 1
    Start-Sleep -Seconds $Delay
  }}
}} finally {{
  Remove-Item -Force $ChildPidFile
  Remove-Item -Force $GuardianPidFile
  $LockStream.Dispose()
}}
"#
    )
}

#[cfg(windows)]
fn windows_pid_is_alive(pid: u32) -> bool {
    Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/NH"])
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout).contains(&pid.to_string())
        })
}

#[cfg(windows)]
fn install_windows_task(
    store: &CliStateStore,
    cli_bin: &Path,
    opts: &DaemonOptions,
) -> Result<DaemonStatus, String> {
    let _ = stop_windows_task(store);
    let script_path = windows_guardian_script_path(store);
    let content = render_windows_guardian_script_with_env(
        cli_bin,
        store,
        opts,
        &collect_proxy_env(),
    );
    fs::write(&script_path, content)
        .map_err(|e| format!("Failed writing {}: {e}", script_path.display()))?;

    let task_cmd = format!(
        "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File \"{}\"",
        script_path.display()
    );
    // 尽力注册开机/登录自启计划任务（普通用户权限下 ONLOGON 通常可用；无权限时仍直接拉起后台守护进程）。
    let _ = Command::new("schtasks")
        .args([
            "/Create",
            "/F",
            "/SC",
            "ONLOGON",
            "/TN",
            WINDOWS_TASK_NAME,
            "/TR",
            &task_cmd,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &script_path.display().to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed starting Windows daemon guardian: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let st = windows_task_status(store);
        if st.running {
            return Ok(st);
        }
        if Instant::now() >= deadline {
            return Err("Timed out waiting for Windows daemon guardian to start".into());
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

#[cfg(not(windows))]
fn install_windows_task(
    _store: &CliStateStore,
    _cli_bin: &Path,
    _opts: &DaemonOptions,
) -> Result<DaemonStatus, String> {
    Err("Windows task backend is only available on Windows".into())
}

#[cfg(windows)]
fn stop_windows_task(store: &CliStateStore) -> Result<DaemonStatus, String> {
    for pid_path in [child_pid_path(store), guardian_pid_path(store)] {
        if let Some(pid) = read_pid_file(&pid_path) {
            let _ = Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/T", "/F"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = fs::remove_file(pid_path);
    }
    Ok(windows_task_status(store))
}

#[cfg(not(windows))]
fn stop_windows_task(store: &CliStateStore) -> Result<DaemonStatus, String> {
    Ok(windows_task_status(store))
}

fn windows_task_status(store: &CliStateStore) -> DaemonStatus {
    #[cfg(windows)]
    let active_pid = read_pid_file(&child_pid_path(store))
        .filter(|&p| windows_pid_is_alive(p))
        .or_else(|| read_pid_file(&guardian_pid_path(store)).filter(|&p| windows_pid_is_alive(p)));
    #[cfg(not(windows))]
    let active_pid: Option<u32> = None;

    DaemonStatus {
        backend: DaemonBackend::WindowsTask.as_str(),
        running: active_pid.is_some(),
        pid: active_pid,
        service_path: windows_guardian_script_path(store),
        log_path: guardian_log_path(store),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[cfg(unix)]
    #[test]
    fn muse_hook_reuses_state_and_inherits_each_shell_proxy() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let store = CliStateStore::open(home.join("saved state")).unwrap();
        let hook = store.dir().join("ensure-session.sh");
        let bin = home.join("cli stub");
        write_executable_script(
            &bin,
            r#"#!/bin/sh
printf '%s %s' "$https_proxy" "$*" > "$HOME/result"
"#,
        )
        .unwrap();
        for value in ["first", "second"] {
            install_session_hook(&store, &bin, &DaemonOptions::default(), &hook, Some(home))
                .unwrap();
            let result = home.join("result");
            let _ = fs::remove_file(&result);
            assert!(Command::new("/bin/sh")
                .arg(home.join(".profile"))
                .env("HOME", home)
                .env("https_proxy", value)
                .status()
                .unwrap()
                .success());
            let expected = format!(
                "{value} --state-dir {} daemon session",
                store.dir().display()
            );
            let deadline = Instant::now() + Duration::from_secs(3);
            while fs::read_to_string(&result).unwrap_or_default() != expected {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        let profile = fs::read_to_string(home.join(".profile")).unwrap();
        assert_eq!(profile.matches(DAEMON_BLOCK_BEGIN).count(), 1);
    }

    #[test]
    fn muse_detection_distinguishes_proxy_hosts_from_credentials_and_bypass_lists() {
        assert!(muse_environment("htch-runtime", &[]));
        for (key, value, expected) in [
            (
                "HTTPS_PROXY",
                "http://agent:token@hatch-egress-proxy:3128",
                true,
            ),
            ("http_proxy", "http://hatch-egress-proxy:3128", true),
            ("all_proxy", "http://hatch-egress-proxy.example.org", false),
            (
                "https_proxy",
                "http://hatch-egress-proxy@corp.example",
                false,
            ),
            (
                "http_proxy",
                "http://corp.example/hatch-egress-proxy",
                false,
            ),
            ("no_proxy", "hatch-egress-proxy", false),
        ] {
            assert_eq!(
                muse_environment("server", &[(key.into(), value.into())]),
                expected
            );
        }
    }

    #[test]
    fn serve_lock_releases_on_exit_and_health_expires() {
        let tmp = TempDir::new().unwrap();
        let store = CliStateStore::open(tmp.path().into()).unwrap();
        let lock = serve_lock(&store).unwrap().unwrap();
        assert!(serve_lock(&store).unwrap().is_none());
        drop(lock);
        // A concurrent fork can retain the open description briefly until exec.
        let deadline = Instant::now() + Duration::from_secs(1);
        while serve_lock(&store).unwrap().is_none() {
            assert!(Instant::now() < deadline, "serve lock was not released");
            std::thread::sleep(Duration::from_millis(10));
        }
        let now = chrono::Utc::now().timestamp();
        let mut h = crate::cli::state::DaemonHealth {
            pid: std::process::id(),
            updated_at_epoch: now,
            signaling_connected: true,
            ssh_disabled: false,
            relay_configured: true,
            relay_ok: true,
            last_publish_ok_epoch: Some(now),
            consecutive_failures: 0,
            last_error: None,
        };
        store.save_health(&h).unwrap();
        assert_eq!(runtime_health(&store).unwrap(), h);
        h.updated_at_epoch -= 76;
        store.save_health(&h).unwrap();
        assert!(!runtime_health(&store).unwrap().signaling_connected);
        #[cfg(unix)]
        {
            h.pid = u32::MAX;
            h.updated_at_epoch = now;
            store.save_health(&h).unwrap();
            let dead = runtime_health(&store).unwrap();
            assert!(!dead.signaling_connected && !dead.relay_ok);
            assert_eq!(dead.last_error.as_deref(), Some("serve process exited"));
        }
    }

    #[test]
    fn launchd_plist_renders_escaped_args_and_keepalive() {
        let tmp = TempDir::new().unwrap();
        let store = CliStateStore::open(tmp.path().join("state")).unwrap();
        let plist = render_launchd_plist(
            Path::new("/usr/local/bin/aixnn-cli"),
            &store,
            &DaemonOptions {
                name: Some("dev & test".into()),
                root_dir: Some(PathBuf::from("/srv/<root>")),
            },
            &tmp.path().join("serve.log"),
        );
        assert!(plist.contains("<string>com.aixnn.cli</string>"));
        assert!(plist.contains("<key>KeepAlive</key>\n  <true/>"));
        assert!(plist.contains("<string>--wait-for-login</string>"));
        assert!(plist.contains("<string>dev &amp; test</string>"));
        assert!(plist.contains("<string>/srv/&lt;root&gt;</string>"));
    }

    #[test]
    fn systemd_unit_renders_restart_always_and_wait_for_login() {
        let tmp = TempDir::new().unwrap();
        let store = CliStateStore::open(tmp.path().join("state")).unwrap();
        let unit = render_systemd_unit(
            Path::new("/home/box/.local/bin/aixnn-cli"),
            &store,
            &DaemonOptions {
                name: Some("gqbot".into()),
                root_dir: None,
            },
            true,
        );
        assert!(unit.contains("Restart=always"));
        assert!(unit.contains("\"--wait-for-login\""));
        assert!(unit.contains("\"--name\" \"gqbot\""));
        assert!(unit.contains("WantedBy=default.target"));
    }

    #[test]
    fn shell_hook_insertion_is_idempotent_and_preserves_existing_lines() {
        let tmp = TempDir::new().unwrap();
        let rc = tmp.path().join(".bashrc");
        fs::write(&rc, "export PATH=\"$HOME/.local/bin:$PATH\"\n").unwrap();

        let ensure1 = tmp.path().join("ensure-daemon.sh");
        upsert_managed_shell_hook(&rc, &ensure1).unwrap();
        upsert_managed_shell_hook(&rc, &ensure1).unwrap();

        let content = fs::read_to_string(&rc).unwrap();
        assert_eq!(content.matches(DAEMON_BLOCK_BEGIN).count(), 1);
        assert!(content.contains("export PATH=\"$HOME/.local/bin:$PATH\""));

        let ensure2 = tmp.path().join("new path/ensure-daemon.sh");
        upsert_managed_shell_hook(&rc, &ensure2).unwrap();
        let updated = fs::read_to_string(&rc).unwrap();
        assert_eq!(updated.matches(DAEMON_BLOCK_BEGIN).count(), 1);
        assert!(updated.contains("new path/ensure-daemon.sh"));
    }

    #[test]
    fn background_guardian_start_status_and_stop_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let store = CliStateStore::open(tmp.path().join("state")).unwrap();
        let dummy_bin = tmp.path().join("dummy-cli.sh");
        write_executable_script(&dummy_bin, "#!/usr/bin/env bash\nsleep 30\n").unwrap();

        let st = install_guardian_daemon(
            &store,
            &dummy_bin,
            &DaemonOptions::default(),
            Some(tmp.path()),
        )
        .expect("guardian started");
        assert_eq!(st.backend, "background-guardian");
        assert!(st.running);
        assert!(st.pid.is_some());

        // Second status check agrees it stays alive and shell rc hook was written.
        let st2 = guardian_status(&store);
        assert!(st2.running);
        assert!(tmp.path().join(".bashrc").exists());
        assert!(tmp.path().join(".profile").exists());
        assert!(tmp
            .path()
            .join(".config/autostart/aixnn-cli.desktop")
            .exists());

        let stopped = stop_guardian_daemon(&store).expect("guardian stops cleanly");
        assert!(!stopped.running);
    }

    #[test]
    fn ensure_script_restores_workspace_symlink_and_ssh_config_on_refresh() {
        let tmp = TempDir::new().unwrap();
        let ws_bin_dir = tmp.path().join("workspace/aixnn-cli/bin");
        let ws_state_dir = tmp.path().join("workspace/aixnn-cli/state");
        let fake_home = tmp.path().join("home");
        fs::create_dir_all(&ws_bin_dir).unwrap();
        fs::create_dir_all(&fake_home).unwrap();

        let store = CliStateStore::open(ws_state_dir).unwrap();
        let ws_bin = ws_bin_dir.join("aixnn-cli");
        // Dummy CLI records ssh-config install invocation and sleeps in foreground serve mode.
        write_executable_script(
            &ws_bin,
            "#!/usr/bin/env bash\nif [ \"${3:-}\" = \"ssh-config\" ]; then\n  mkdir -p \"$HOME/.ssh\"\n  printf '# >>> aixnn-cli managed ssh begin >>>\\n# <<< aixnn-cli managed ssh end <<<\\n' > \"$HOME/.ssh/config\"\n  exit 0\nfi\nsleep 30\n",
        )
        .unwrap();

        let guardian = guardian_script_path(&store);
        let ensure = ensure_script_path(&store);
        write_executable_script(
            &guardian,
            &render_guardian_script(&ws_bin, &store, &DaemonOptions::default()),
        )
        .unwrap();
        write_executable_script(&ensure, &render_ensure_script(&ws_bin, &store)).unwrap();

        let rc = fake_home.join(".bashrc");
        upsert_managed_shell_hook(&rc, &ensure).unwrap();
        assert!(fs::read_to_string(&rc)
            .unwrap()
            .contains("export PATH=\"$HOME/.local/bin:$PATH\""));

        let st = Command::new("/bin/bash")
            .arg(&ensure)
            .env("HOME", &fake_home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("ensure runs cleanly");
        assert!(st.success());

        let symlink_path = fake_home.join(".local/bin/aixnn-cli");
        assert_eq!(fs::read_link(&symlink_path).unwrap(), ws_bin);
        assert!(fs::read_to_string(fake_home.join(".ssh/config"))
            .unwrap()
            .contains("# >>> aixnn-cli managed ssh begin >>>"));

        // `ensure-daemon.sh` 以 `nohup ... &` 异步拉起 guardian 后即退出，需等待 `guardian.pid` 落盘，
        // 避免立即清理时找不到 PID 而遗留孤儿 `daemon-guardian.sh` 进程。
        let wait_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < wait_deadline {
            if guardian_status(&store).running {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let stopped = stop_guardian_daemon(&store).expect("guardian stops cleanly");
        assert!(!stopped.running);
    }

    #[test]
    fn xdg_autostart_entry_renders_and_updates_idempotently() {
        let tmp = TempDir::new().unwrap();
        let ensure1 = tmp.path().join("state/ensure-daemon.sh");
        let desktop_path = upsert_xdg_autostart(tmp.path(), &ensure1).unwrap();
        let body1 = fs::read_to_string(&desktop_path).unwrap();
        assert!(body1.contains("X-GNOME-Autostart-enabled=true"));
        assert!(body1.contains("Exec=/bin/bash '"));

        let ensure2 = tmp.path().join("workspace/state/ensure-daemon.sh");
        upsert_xdg_autostart(tmp.path(), &ensure2).unwrap();
        let body2 = fs::read_to_string(&desktop_path).unwrap();
        assert!(body2.contains(&ensure2.display().to_string()));
        assert!(!body2.contains(&ensure1.display().to_string()));
    }

    #[test]
    fn crontab_hook_insertion_is_idempotent_and_preserves_existing_jobs() {
        let ensure1 = Path::new("/workspace/aixnn-cli/state/ensure-daemon.sh");
        let initial = "0 * * * * /usr/local/bin/backup.sh\n";
        let once = upsert_crontab_lines(initial, ensure1);
        let twice = upsert_crontab_lines(&once, ensure1);
        assert_eq!(once, twice);
        assert!(twice.contains("0 * * * * /usr/local/bin/backup.sh"));
        assert_eq!(twice.matches(CRON_MARKER).count(), 2);
        assert!(twice.contains("@reboot "));
        assert!(twice.contains("*/2 * * * * "));
    }

    #[test]
    fn guardian_watchdog_restarts_unhealthy_stuck_child() {
        let tmp = TempDir::new().unwrap();
        let store = CliStateStore::open(tmp.path().join("state")).unwrap();
        fs::write(store.dir().join("session.json"), "{}").unwrap();
        let starts_log = tmp.path().join("starts.log");
        let mock_bin = tmp.path().join("mock-serve.sh");
        // Mock serve appends its PID, writes an unhealthy `signaling_connected: false` snapshot,
        // and hangs as a zombie/stuck post-hibernation process until killed by the watchdog.
        let mock_script = format!(
            "#!/usr/bin/env bash\necho \"$$\" >> '{}'\ncat > '{}' <<JSON\n{{\n  \"pid\": $$,\n  \"updated_at_epoch\": $(date -u +%s),\n  \"signaling_connected\": false,\n  \"relay_configured\": true,\n  \"relay_ok\": false\n}}\nJSON\ntrap 'exit 0' TERM INT\nsleep 60 & wait $!\n",
            starts_log.display(),
            store.health_path().display()
        );
        write_executable_script(&mock_bin, &mock_script).unwrap();

        let guardian_path = guardian_script_path(&store);
        let rendered = render_guardian_script(&mock_bin, &store, &DaemonOptions::default());
        assert!(rendered.contains("9>&-"));
        assert!(rendered.contains("health.json"));
        assert!(rendered.contains("session.json"));
        assert!(rendered.contains("watchdog:"));
        write_executable_script(&guardian_path, &rendered).unwrap();

        let mut child = Command::new("/bin/bash")
            .arg(&guardian_path)
            .env("AIXNN_GUARDIAN_CHECK_INTERVAL", "1")
            .env("AIXNN_GUARDIAN_GRACE_SECS", "1")
            .env("AIXNN_GUARDIAN_STALE_SECS", "2")
            .env("AIXNN_GUARDIAN_FAIL_THRESHOLD", "2")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn guardian");

        let deadline = Instant::now() + Duration::from_secs(12);
        let mut restarts = 0usize;
        while Instant::now() < deadline {
            let lines = fs::read_to_string(&starts_log)
                .unwrap_or_default()
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count();
            if lines >= 2 {
                restarts = lines;
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }

        let _ = stop_guardian_daemon(&store);
        let _ = child.kill();
        let _ = child.wait();

        assert!(
            restarts >= 2,
            "expected watchdog to restart unhealthy stuck child at least once, starts={restarts}"
        );
        let serve_log = fs::read_to_string(guardian_log_path(&store)).unwrap_or_default();
        assert!(
            serve_log.contains("watchdog:"),
            "expected serve.log to record watchdog restart, got: {serve_log}"
        );
    }

    #[test]
    fn collect_proxy_env_mirrors_cases_and_rejects_control_chars() {
        let vars = collect_proxy_env_from(|k| match k {
            "https_proxy" => Some("http://hatch-egress-proxy:3128".to_owned()),
            "NO_PROXY" => Some("localhost,127.0.0.1".to_owned()),
            "http_proxy" => Some("http://bad\nproxy:3128".to_owned()),
            _ => None,
        });
        assert!(vars.contains(&("https_proxy".into(), "http://hatch-egress-proxy:3128".into())));
        assert!(vars.contains(&("HTTPS_PROXY".into(), "http://hatch-egress-proxy:3128".into())));
        assert!(vars.contains(&("no_proxy".into(), "localhost,127.0.0.1".into())));
        assert!(vars.contains(&("NO_PROXY".into(), "localhost,127.0.0.1".into())));
        assert!(!vars.iter().any(|(k, _)| k == "http_proxy"));
    }

    #[test]
    fn systemd_proxy_dropin_renders_escaped_percent_and_syncs_safely() {
        assert!(render_systemd_proxy_dropin(&[]).is_none());
        let dropin = render_systemd_proxy_dropin(&[(
            "https_proxy".into(),
            "http://user%20name:p@proxy:3128".into(),
        )])
        .unwrap();
        assert!(dropin.contains(SYSTEMD_PROXY_DROPIN_HEADER));
        assert!(dropin.contains("Environment=\"https_proxy=http://user%%20name:p@proxy:3128\""));

        let tmp = TempDir::new().unwrap();
        let unit_path = tmp.path().join("aixnn-cli.service");
        let dropin_path = systemd_proxy_dropin_path(&unit_path);
        let manual_path = dropin_path.parent().unwrap().join("proxy.conf");
        fs::create_dir_all(manual_path.parent().unwrap()).unwrap();
        fs::write(&manual_path, "[Service]\n# manual\n").unwrap();

        sync_systemd_proxy_dropin(
            &unit_path,
            &[("http_proxy".into(), "http://proxy:3128".into())],
        )
        .unwrap();
        assert!(dropin_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dropin_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 清空代理后仅删除受管 drop-in，保留运维手工配置 proxy.conf。
        sync_systemd_proxy_dropin(&unit_path, &[]).unwrap();
        assert!(!dropin_path.exists());
        assert!(manual_path.exists());
    }

    #[test]
    fn systemd_unit_adds_exponential_backoff_on_systemd_254_plus() {
        let tmp = TempDir::new().unwrap();
        let store = CliStateStore::open(tmp.path().join("state")).unwrap();
        let v255 = render_systemd_unit_with_version(
            Path::new("/usr/bin/aixnn-cli"),
            &store,
            &DaemonOptions::default(),
            false,
            Some(255),
        );
        assert!(v255.contains("StartLimitIntervalSec=0"));
        assert!(v255.contains("RestartSteps=5"));
        assert!(v255.contains("RestartMaxDelaySec=60s"));

        let v249 = render_systemd_unit_with_version(
            Path::new("/usr/bin/aixnn-cli"),
            &store,
            &DaemonOptions::default(),
            false,
            Some(249),
        );
        assert!(v249.contains("StartLimitIntervalSec=0"));
        assert!(!v249.contains("RestartSteps="));
        assert_eq!(parse_systemd_major_version("systemd 255 (255.4-1ubuntu8.4)\n"), Some(255));
    }

    #[test]
    fn launchd_and_guardian_embed_proxy_vars_and_backoff() {
        let tmp = TempDir::new().unwrap();
        let store = CliStateStore::open(tmp.path().join("state")).unwrap();
        let proxies = vec![("https_proxy".into(), "http://proxy:3128".into())];
        let plist = render_launchd_plist_with_env(
            Path::new("/usr/local/bin/aixnn-cli"),
            &store,
            &DaemonOptions::default(),
            &tmp.path().join("serve.log"),
            &proxies,
        );
        assert!(plist.contains("<key>EnvironmentVariables</key>"));
        assert!(plist.contains("<key>https_proxy</key>\n    <string>http://proxy:3128</string>"));

        let guardian = render_guardian_script_with_env(
            Path::new("/usr/local/bin/aixnn-cli"),
            &store,
            &DaemonOptions::default(),
            &proxies,
        );
        assert!(guardian.contains(": \"${https_proxy:='http://proxy:3128'}\""));
        assert!(guardian.contains("export https_proxy"));
        assert!(guardian.contains("delay=$(( delay * 2 ))"));
    }

    #[test]
    fn windows_guardian_script_embeds_proxy_vars_and_backoff() {
        let tmp = TempDir::new().unwrap();
        let store = CliStateStore::open(tmp.path().join("state")).unwrap();
        let proxies = vec![("https_proxy".into(), "http://corp-proxy:3128".into())];
        let ps = render_windows_guardian_script_with_env(
            Path::new(r"C:\Program Files\aixnn\aixnn-cli.exe"),
            &store,
            &DaemonOptions {
                name: Some("win-box".into()),
                root_dir: None,
            },
            &proxies,
        );
        assert!(ps.contains("if (-not $env:https_proxy) { $env:https_proxy = 'http://corp-proxy:3128' }"));
        assert!(ps.contains("'--wait-for-login'"));
        assert!(ps.contains("'--name', 'win-box'"));
        assert!(ps.contains("[Math]::Pow(2, [Math]::Min(5, $RestartStreak))"));
    }
}
