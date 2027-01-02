//! Muse has no resident service manager. Keep a separate watchdog in the
//! login shell's network context, without persisting its proxy credentials.
use super::{
    daemon_status, pid_is_alive, read_pid_file, runtime_health, serve_args_vec, serve_lock,
    try_lock_file, CliStateStore, DaemonOptions, DaemonStatus,
};
use std::{
    fs, io,
    os::unix::{fs::OpenOptionsExt, process::CommandExt},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

const POLL: Duration = Duration::from_millis(500);
const WATCHDOG_LOCK: &str = "session.watchdog.lock";
const ENABLED: &str = "session.enabled";
const WATCHDOG_RECORD: &str = "session.watchdog.json";

// Kept only while the supervisor owns the lock. If it is killed without
// cleanup, the next shell can distinguish a changed Linux boot from a
// supervisor disappearing within the same boot. Never signal this PID.
#[derive(serde::Deserialize, serde::Serialize)]
struct WatchdogRecord {
    pid: u32,
    boot_id: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

impl WatchdogRecord {
    fn read(store: &CliStateStore) -> Option<Self> {
        serde_json::from_slice(&fs::read(store.dir().join(WATCHDOG_RECORD)).ok()?).ok()
    }
}

pub fn session_watchdog_pid(store: &CliStateStore) -> Option<u32> {
    let record = WatchdogRecord::read(store)?;
    (pid_is_alive(record.pid) && try_lock_file(store, WATCHDOG_LOCK).ok()?.is_none())
        .then_some(record.pid)
}

fn boot_id() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_owned())
}

pub(super) fn needs_upgrade(store: &CliStateStore) -> bool {
    session_watchdog_pid(store).is_some()
        && WatchdogRecord::read(store)
            .is_some_and(|r| r.version.as_deref() != Some(env!("CARGO_PKG_VERSION")))
}

/// Diagnostic only. A network error in health.json can precede loss of the
/// entire runtime and is not evidence that it caused a process exit.
pub fn session_interruption(store: &CliStateStore) -> Option<&'static str> {
    if !store.dir().join(ENABLED).is_file() || try_lock_file(store, WATCHDOG_LOCK).ok()?.is_none() {
        return None;
    }
    let Some(previous) = WatchdogRecord::read(store) else {
        return Some("supervisor_stopped");
    };
    Some(match (previous.boot_id, boot_id()) {
        (Some(a), Some(b)) if a != b => "boot_changed",
        (Some(_), Some(_)) => "unclean_same_boot",
        _ => "unclean_unknown_boot",
    })
}

fn enabled(store: &CliStateStore) -> bool {
    // A workspace I/O error is not a stop request.
    store.dir().join(ENABLED).try_exists().unwrap_or(true)
}

pub(super) fn status(store: &CliStateStore) -> Option<DaemonStatus> {
    let path = store.dir().join("session.pid");
    let pid = read_pid_file(&path)
        .filter(|&pid| pid_is_alive(pid) && matches!(serve_lock(store), Ok(None)));
    // During restart backoff the supervisor is alive, but there is no serve PID.
    if pid.is_none() && (!enabled(store) || try_lock_file(store, WATCHDOG_LOCK).ok()?.is_some()) {
        return None;
    }
    Some(DaemonStatus {
        backend: "session",
        running: true,
        pid,
        service_path: path,
        log_path: store.dir().join("session.log"),
    })
}

pub fn ensure_session(store: &CliStateStore, opts: &DaemonOptions) -> Result<DaemonStatus, String> {
    let mut watchdog = start_watchdog(store, opts, true)?;
    let log_path = store.dir().join("session.log");
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(proc) = watchdog.as_mut() {
            if proc.try_wait().map_err(|e| e.to_string())?.is_some() {
                if try_lock_file(store, WATCHDOG_LOCK)?.is_some() {
                    return Err(format!(
                        "Session watchdog exited. Check {}",
                        log_path.display()
                    ));
                }
                watchdog = None;
            }
        }
        if let Some(h) = runtime_health(store) {
            if h.is_online() {
                if let Some(st) = status(store).filter(|st| st.pid == Some(h.pid)) {
                    return Ok(st);
                }
            }
        }
        if !enabled(store) {
            return Err("Session stopped".into());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "Session not online after 60s. Check {}. To refresh credentials run daemon restart",
                log_path.display()
            ));
        }
        thread::sleep(Duration::from_millis(250));
    }
}

/// Called by an explicit ssh-link --wait in a new shell. Reuse the original
/// file root and device name, never execute a script from a restored workspace,
/// and never recreate the enable marker after an explicit stop.
pub(crate) fn resume_enabled_session(store: &CliStateStore) -> Result<(), String> {
    if session_interruption(store).is_none() {
        return Ok(());
    }
    let marker = fs::read(store.dir().join(ENABLED)).map_err(|err| err.to_string())?;
    // Pre-0.3.6 markers did not preserve options. Do not guess the file root.
    let opts: DaemonOptions = serde_json::from_slice(&marker).map_err(|_| {
        "Missing saved session options. Run daemon install with your original options."
    })?;
    start_watchdog(store, &opts, false)?;
    Ok(())
}

fn start_watchdog(
    store: &CliStateStore,
    opts: &DaemonOptions,
    enable: bool,
) -> Result<Option<Child>, String> {
    let current = daemon_status(store)?;
    if current.running && current.backend != "session" {
        return Err("Stop the resident daemon before starting a session".into());
    }
    let log_path = store.dir().join("session.log");
    let mut watchdog = None;
    if try_lock_file(store, WATCHDOG_LOCK)?.is_some() {
        if !current.running && serve_lock(store)?.is_none() {
            return Err("A different serve process is active. Stop it first.".into());
        }
        let log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&log_path)
            .map_err(|e| e.to_string())?;
        let mut args = serve_args_vec(store, opts, false);
        args.splice(2..3, ["daemon".to_string(), "session-watchdog".to_string()]);
        let mut cmd = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(log.try_clone().map_err(|e| e.to_string())?)
            .stderr(log);
        // Detach from the launching terminal, including for a bare install.sh.
        // SAFETY: setsid is async-signal-safe, with no arguments or shared state.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        if enable {
            let mut saved = opts.clone();
            let root = saved
                .root_dir
                .clone()
                .or_else(|| {
                    std::env::var_os("AIXNN_CLI_ROOT_DIR")
                        .filter(|v| !v.is_empty())
                        .map(Into::into)
                })
                .or_else(|| std::env::var_os("HOME").map(Into::into))
                .unwrap_or_else(|| "/".into());
            saved.root_dir = Some(std::path::absolute(root).map_err(|e| e.to_string())?);
            crate::cli::state::save_private_json(&store.dir().join(ENABLED), &saved)?;
        } else if !store.dir().join(ENABLED).is_file() {
            return Ok(None);
        }
        watchdog = Some(
            cmd.spawn()
                .map_err(|e| format!("Cannot launch session watchdog: {e}"))?,
        );
    }
    Ok(watchdog)
}

fn stop_child(child: &mut Child, store: &CliStateStore) -> io::Result<()> {
    if read_pid_file(&store.dir().join("session.pid")) == Some(child.id()) {
        let _ = fs::remove_file(store.dir().join("session.pid"));
    }
    for _ in 0..10 {
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    // Only signal our own unreaped child, never a PID from a restored workspace.
    child.kill()?;
    child.wait()?;
    Ok(())
}

fn monitor(
    store: &CliStateStore,
    child: &mut Child,
    stale: Duration,
    stopping: &AtomicBool,
) -> io::Result<()> {
    let mut heartbeat = None;
    let mut progress = Instant::now();
    loop {
        if let Some(exit) = child.try_wait()? {
            eprintln!(
                "{} session watchdog: serve pid {} exited ({exit})",
                chrono::Utc::now(),
                child.id()
            );
            return Ok(());
        }
        if stopping.load(Ordering::Acquire) || !enabled(store) {
            return stop_child(child, store);
        }
        // A failed network attempt is progress too. Compare changes using a
        // monotonic clock so a VM clock adjustment cannot cause a restart storm.
        if let Ok(Some(h)) = store.load_health() {
            if h.pid == child.id() && heartbeat != Some(h.updated_at_epoch) {
                progress = Instant::now();
                heartbeat = Some(h.updated_at_epoch);
            }
        }
        if progress.elapsed() >= stale {
            if store
                .load_session()
                .is_ok_and(|s| s.is_some_and(|s| s.is_valid()))
            {
                eprintln!(
                    "{} session watchdog: serve pid {} heartbeat stalled",
                    chrono::Utc::now(),
                    child.id()
                );
                return stop_child(child, store);
            }
            progress = Instant::now();
        }
        thread::sleep(POLL);
    }
}

pub fn run_session_watchdog(store: &CliStateStore, opts: &DaemonOptions) -> Result<(), String> {
    let Some(_lock) = try_lock_file(store, WATCHDOG_LOCK)? else {
        return Ok(());
    };
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    let stopping = Arc::new(AtomicBool::new(false));
    let flag = stopping.clone();
    let signals = tokio::spawn(async move {
        let name = tokio::select! {
            _ = term.recv() => "SIGTERM",
            _ = interrupt.recv() => "SIGINT",
        };
        eprintln!(
            "{} session watchdog pid {} received {name}",
            chrono::Utc::now(),
            std::process::id()
        );
        flag.store(true, Ordering::Release);
    });
    let record = WatchdogRecord {
        pid: std::process::id(),
        boot_id: boot_id(),
        version: Some(env!("CARGO_PKG_VERSION").into()),
    };
    if let Some(previous) = WatchdogRecord::read(store) {
        let boot = match (&previous.boot_id, &record.boot_id) {
            (Some(a), Some(b)) if a != b => "changed",
            (Some(_), Some(_)) => "unchanged",
            _ => "unknown",
        };
        eprintln!(
            "{} previous session watchdog pid {} left no clean shutdown record (boot={boot})",
            chrono::Utc::now(),
            previous.pid
        );
    }
    let path = store.dir().join(WATCHDOG_RECORD);
    if let Err(err) = crate::cli::state::save_private_json(&path, &record) {
        eprintln!("Cannot record session watchdog PID: {err}");
    }
    eprintln!(
        "{} session watchdog pid {} started (version={})",
        chrono::Utc::now(),
        record.pid,
        env!("CARGO_PKG_VERSION")
    );
    let result = supervise(store, opts, &stopping);
    signals.abort();
    eprintln!(
        "{} session watchdog pid {} finished (success={}, enabled={})",
        chrono::Utc::now(),
        record.pid,
        result.is_ok(),
        enabled(store)
    );
    let _ = fs::remove_file(path);
    result
}

fn supervise(
    store: &CliStateStore,
    opts: &DaemonOptions,
    stopping: &AtomicBool,
) -> Result<(), String> {
    let running = || !stopping.load(Ordering::Acquire) && enabled(store);
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = Command::new(exe);
    cmd.args(serve_args_vec(store, opts, true))
        .arg("--session-child")
        // Keep the watchdog out of the worker's process group. A worker
        // group shutdown must not also remove its restart mechanism.
        .process_group(0)
        .stdin(Stdio::null());
    let mut delay = Duration::from_secs(1);
    // Leave room for bootstrap, backoff and multi-request relay publication.
    let stale = Duration::from_secs(180);
    while running() {
        // Allow a still-running session from an older installation to finish.
        match serve_lock(store) {
            Ok(Some(_)) => {}
            Ok(None) => {
                thread::sleep(POLL);
                continue;
            }
            Err(err) => {
                eprintln!(
                    "{} session watchdog: cannot check serve lock: {err}",
                    chrono::Utc::now()
                );
                thread::sleep(Duration::from_secs(1));
                continue;
            }
        }
        let start = Instant::now();
        match cmd.spawn() {
            Ok(mut child) => {
                eprintln!(
                    "{} session watchdog: started serve pid {}",
                    chrono::Utc::now(),
                    child.id()
                );
                monitor(store, &mut child, stale, stopping).map_err(|e| e.to_string())?;
            }
            Err(e) => eprintln!(
                "{} session watchdog: cannot launch serve: {e}",
                chrono::Utc::now()
            ),
        }
        if start.elapsed() >= Duration::from_secs(60) {
            delay = Duration::from_secs(1);
        }
        if !running() {
            break;
        }
        eprintln!(
            "{} session watchdog: restarting serve in {}s",
            chrono::Utc::now(),
            delay.as_secs()
        );
        let deadline = Instant::now() + delay;
        while running() && Instant::now() < deadline {
            thread::sleep(POLL);
        }
        delay = (delay * 2).min(Duration::from_secs(30));
    }
    Ok(())
}

pub(super) fn stop(store: &CliStateStore) -> Result<Option<DaemonStatus>, String> {
    let current = status(store);
    match fs::remove_file(store.dir().join(ENABLED)) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.to_string()),
    }
    let Some(mut current) = current else {
        return Ok(None);
    };
    // Also stop legacy sessions without a watchdog.
    if current.pid.is_some() {
        let _ = fs::remove_file(&current.service_path);
    }
    for _ in 0..50 {
        if try_lock_file(store, WATCHDOG_LOCK)?.is_some() && serve_lock(store)?.is_some() {
            current.running = false;
            current.pid = None;
            return Ok(Some(current));
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err("Timed out stopping session".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::state::SavedSession;

    #[test]
    fn watchdog_reaps_stalled_child_with_missing_heartbeat() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CliStateStore::open(tmp.path().to_owned()).unwrap();
        fs::write(store.dir().join(ENABLED), []).unwrap();
        store
            .save_session(&SavedSession {
                account_id: "owner".into(),
                base_url: "http://127.0.0.1/".into(),
                access_token: "test".into(),
                expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
                email: None,
                scope: None,
            })
            .unwrap();
        let mut child = Command::new("sleep").arg("10").spawn().unwrap();
        monitor(
            &store,
            &mut child,
            Duration::from_millis(100),
            &AtomicBool::new(false),
        )
        .unwrap();
        assert!(!child.try_wait().unwrap().unwrap().success());
    }
}
