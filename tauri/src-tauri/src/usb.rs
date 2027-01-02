//! Local USB diagnostic boundary.
//!
//! This module deliberately has no API for `adb shell`, flashing, port writes,
//! or opening a serial device.  It can only inventory locally attached ADB and
//! CDC endpoints after the caller has passed a capability check at the Tauri
//! boundary.  Commands are fixed (not supplied by a webview), bounded, and
//! their output never enters the audit log.
use serde::{Deserialize, Serialize};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::fs;
use std::{
    collections::{HashMap, HashSet},
    env,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

const MAX_OPERATIONS: usize = 8;
const MAX_OUTPUT_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbDiagnosticKind {
    Adb,
    SerialCdc,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UsbDevice {
    /// An identifier reported by the host tool or OS. It is returned to the
    /// authorized caller but intentionally must not be copied into audit data.
    pub id: String,
    pub label: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UsbDiagnostic {
    pub kind: UsbDiagnosticKind,
    pub platform_supported: bool,
    pub tool_available: bool,
    pub operation_id: String,
    pub status: UsbOperationStatus,
    pub devices: Vec<UsbDevice>,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbOperationStatus {
    Running,
    Completed,
    Cancelled,
    TimedOut,
    Backpressured,
    Denied,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UsbDenial {
    ExclusiveBusy,
    Backpressured,
    OperationMissing,
}
impl std::fmt::Display for UsbDenial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for UsbDenial {}

#[derive(Default)]
struct ManagerInner {
    next_id: u64,
    active_keys: HashSet<String>,
    operations: HashMap<String, UsbOperationStatus>,
}

/// Tracks a short, exclusive diagnostic operation for a physical endpoint.
/// It is intentionally independent from policy: policy must be checked before
/// calling `begin`, so callers cannot learn USB state through a lock side path.
#[derive(Default)]
pub struct UsbManager {
    inner: Mutex<ManagerInner>,
}
impl UsbManager {
    pub fn begin(&self, endpoint: &str) -> Result<String, UsbDenial> {
        let mut inner = self.inner.lock().map_err(|_| UsbDenial::Backpressured)?;
        // Backpressure bounds concurrent child work, not the small retained
        // status history. Completed diagnostics must not permanently exhaust
        // the ability to run a later read-only inventory.
        if inner.active_keys.len() >= MAX_OPERATIONS {
            return Err(UsbDenial::Backpressured);
        }
        if !inner.active_keys.insert(endpoint.to_owned()) {
            return Err(UsbDenial::ExclusiveBusy);
        }
        let id = format!("usb-op-{}", inner.next_id);
        inner.next_id += 1;
        inner
            .operations
            .insert(id.clone(), UsbOperationStatus::Running);
        Ok(id)
    }

    pub fn cancel(&self, id: &str) -> Result<(), UsbDenial> {
        let mut inner = self.inner.lock().map_err(|_| UsbDenial::OperationMissing)?;
        let state = inner
            .operations
            .get_mut(id)
            .ok_or(UsbDenial::OperationMissing)?;
        if *state == UsbOperationStatus::Running {
            *state = UsbOperationStatus::Cancelled;
        }
        Ok(())
    }

    pub fn status(&self, id: &str) -> Result<UsbOperationStatus, UsbDenial> {
        self.inner
            .lock()
            .map_err(|_| UsbDenial::OperationMissing)?
            .operations
            .get(id)
            .cloned()
            .ok_or(UsbDenial::OperationMissing)
    }

    fn finish(&self, endpoint: &str, id: &str, state: UsbOperationStatus) {
        if let Ok(mut inner) = self.inner.lock() {
            // A cancellation wins a race with command completion.
            if inner.operations.get(id) == Some(&UsbOperationStatus::Running) {
                inner.operations.insert(id.to_owned(), state);
            }
            inner.active_keys.remove(endpoint);
        }
    }
}

pub fn executable_on_path(program: &str) -> Option<PathBuf> {
    let paths = env::var_os("PATH")?;
    let extensions: &[&str] = if cfg!(windows) {
        &[".exe", ".cmd", ".bat", ""]
    } else {
        &[""]
    };
    env::split_paths(&paths).find_map(|dir| {
        extensions
            .iter()
            .map(|suffix| dir.join(format!("{program}{suffix}")))
            .find(|candidate| candidate.is_file())
    })
}

/// Executes only the fixed, read-only `adb devices -l` inventory command.
/// The child is killed on cancellation or deadline. Output is size bounded.
pub fn adb_inventory(manager: &UsbManager, timeout: Duration) -> Result<UsbDiagnostic, UsbDenial> {
    let endpoint = "adb-inventory";
    let operation_id = manager.begin(endpoint)?;
    let Some(adb) = executable_on_path("adb") else {
        manager.finish(endpoint, &operation_id, UsbOperationStatus::Completed);
        return Ok(UsbDiagnostic {
            kind: UsbDiagnosticKind::Adb,
            platform_supported: true,
            tool_available: false,
            operation_id,
            status: UsbOperationStatus::Completed,
            devices: vec![],
            message: "Android platform tools (adb) were not found on PATH; no device action was attempted.".into(),
        });
    };
    let result = run_bounded(&adb, &["devices", "-l"], manager, &operation_id, timeout);
    let (status, devices, message) = match result {
        Ok(text) => (
            UsbOperationStatus::Completed,
            parse_adb_devices(&text),
            "ADB inventory completed; no debug command was sent.".into(),
        ),
        Err(RunOutcome::Cancelled) => (
            UsbOperationStatus::Cancelled,
            vec![],
            "ADB inventory cancelled before completion.".into(),
        ),
        Err(RunOutcome::TimedOut) => (
            UsbOperationStatus::TimedOut,
            vec![],
            "ADB inventory timed out and its child process was stopped.".into(),
        ),
        Err(RunOutcome::Unsupported) => (
            UsbOperationStatus::Failed,
            vec![],
            "ADB inventory is unsupported on this platform.".into(),
        ),
        Err(RunOutcome::Failed(reason)) => (UsbOperationStatus::Failed, vec![], reason),
    };
    manager.finish(endpoint, &operation_id, status.clone());
    Ok(UsbDiagnostic {
        kind: UsbDiagnosticKind::Adb,
        platform_supported: true,
        tool_available: true,
        operation_id,
        status,
        devices,
        message,
    })
}

/// Enumerates serial/USB CDC *paths* without opening them. macOS and Linux
/// use their device namespaces; Windows uses the read-only CIM provider.
pub fn serial_cdc_inventory(
    manager: &UsbManager,
    timeout: Duration,
) -> Result<UsbDiagnostic, UsbDenial> {
    let endpoint = "serial-cdc-inventory";
    let operation_id = manager.begin(endpoint)?;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let _ = timeout;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let result: Result<Vec<UsbDevice>, RunOutcome> = Ok(serial_paths());
    #[cfg(target_os = "windows")]
    let result = windows_serial_paths(manager, &operation_id, timeout);
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    let result: Result<Vec<UsbDevice>, RunOutcome> = Err(RunOutcome::Unsupported);
    let (supported, status, devices, message) = match result {
        Ok(devices) => (
            true,
            UsbOperationStatus::Completed,
            devices,
            "Serial/USB CDC paths inventoried; no endpoint was opened.".into(),
        ),
        Err(RunOutcome::Cancelled) => (
            true,
            UsbOperationStatus::Cancelled,
            vec![],
            "Serial inventory cancelled before completion.".into(),
        ),
        Err(RunOutcome::TimedOut) => (
            true,
            UsbOperationStatus::TimedOut,
            vec![],
            "Serial inventory timed out and its child process was stopped.".into(),
        ),
        Err(RunOutcome::Unsupported) => (
            false,
            UsbOperationStatus::Failed,
            vec![],
            "Serial/USB CDC inventory is unsupported on this platform.".into(),
        ),
        Err(RunOutcome::Failed(reason)) => (true, UsbOperationStatus::Failed, vec![], reason),
    };
    manager.finish(endpoint, &operation_id, status.clone());
    Ok(UsbDiagnostic {
        kind: UsbDiagnosticKind::SerialCdc,
        platform_supported: supported,
        tool_available: supported,
        operation_id,
        status,
        devices,
        message,
    })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn serial_paths() -> Vec<UsbDevice> {
    let Ok(entries) = fs::read_dir("/dev") else {
        return vec![];
    };
    let mut devices: Vec<_> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let matched = if cfg!(target_os = "macos") {
                name.starts_with("cu.usb") || name.starts_with("tty.usb")
            } else {
                name.starts_with("ttyUSB") || name.starts_with("ttyACM")
            };
            matched.then(|| UsbDevice {
                id: entry.path().display().to_string(),
                label: name,
            })
        })
        .collect();
    devices.sort_by(|a, b| a.id.cmp(&b.id));
    devices
}

#[cfg(target_os = "windows")]
fn windows_serial_paths(
    manager: &UsbManager,
    operation_id: &str,
    timeout: Duration,
) -> Result<Vec<UsbDevice>, RunOutcome> {
    let powershell = executable_on_path("powershell")
        .or_else(|| executable_on_path("pwsh"))
        .ok_or_else(|| {
            RunOutcome::Failed(
                "PowerShell is unavailable, so Windows serial ports cannot be safely enumerated."
                    .into(),
            )
        })?;
    let text = run_bounded(
        &powershell,
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-CimInstance Win32_SerialPort | ForEach-Object { $_.DeviceID + '|' + $_.Name }",
        ],
        manager,
        operation_id,
        timeout,
    )?;
    Ok(text
        .lines()
        .filter_map(|line| {
            line.split_once('|').map(|(id, label)| UsbDevice {
                id: id.trim().into(),
                label: label.trim().into(),
            })
        })
        .collect())
}

#[derive(Debug)]
enum RunOutcome {
    Cancelled,
    TimedOut,
    #[allow(dead_code)]
    Unsupported,
    Failed(String),
}

fn run_bounded(
    program: &Path,
    args: &[&str],
    manager: &UsbManager,
    operation_id: &str,
    timeout: Duration,
) -> Result<String, RunOutcome> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // Prevent powershell.exe / adb.exe diagnostics from flashing a console window on Windows.
    crate::configure_background_command(&mut command);
    let mut child = command
        .spawn()
        .map_err(|e| RunOutcome::Failed(format!("Could not start local diagnostic: {e}")))?;
    let started = Instant::now();
    loop {
        if manager.status(operation_id).ok() == Some(UsbOperationStatus::Cancelled) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(RunOutcome::Cancelled);
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(RunOutcome::TimedOut);
        }
        if child
            .try_wait()
            .map_err(|e| RunOutcome::Failed(format!("Diagnostic status read failed: {e}")))?
            .is_some()
        {
            let output = child
                .wait_with_output()
                .map_err(|e| RunOutcome::Failed(format!("Diagnostic output read failed: {e}")))?;
            if output.stdout.len() > MAX_OUTPUT_BYTES {
                return Err(RunOutcome::Failed(
                    "Diagnostic output exceeded the safety limit.".into(),
                ));
            }
            return String::from_utf8(output.stdout)
                .map_err(|_| RunOutcome::Failed("Diagnostic returned non-text output.".into()));
        }
        thread::sleep(Duration::from_millis(15));
    }
}

fn parse_adb_devices(text: &str) -> Vec<UsbDevice> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let id = fields.next()?;
            let state = fields.next()?;
            Some(UsbDevice {
                id: id.into(),
                label: state.into(),
            })
        })
        .collect()
}

/// Audit-safe summary: deliberately contains no device identifier, command
/// output, serial data, or request payload.
pub fn audit_summary(kind: UsbDiagnosticKind, result: &UsbDiagnostic) -> String {
    format!(
        "usb {:?} status={:?} device_count={}",
        kind,
        result.status,
        result.devices.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exclusive_endpoint_is_enforced() {
        let m = UsbManager::default();
        let a = m.begin("same").unwrap();
        assert_eq!(m.begin("same"), Err(UsbDenial::ExclusiveBusy));
        m.finish("same", &a, UsbOperationStatus::Completed);
        assert!(m.begin("same").is_ok());
    }
    #[test]
    fn cancellation_wins_completion_race() {
        let m = UsbManager::default();
        let id = m.begin("a").unwrap();
        m.cancel(&id).unwrap();
        m.finish("a", &id, UsbOperationStatus::Completed);
        assert_eq!(m.status(&id).unwrap(), UsbOperationStatus::Cancelled);
    }
    #[test]
    fn bounded_operation_backpressures_after_capacity() {
        let m = UsbManager::default();
        for index in 0..MAX_OPERATIONS {
            m.begin(&format!("endpoint-{index}")).unwrap();
        }
        assert_eq!(m.begin("one-too-many"), Err(UsbDenial::Backpressured));
    }
    #[cfg(unix)]
    #[test]
    fn fixed_child_is_killed_on_timeout() {
        let m = UsbManager::default();
        let id = m.begin("timeout-test").unwrap();
        assert!(matches!(
            run_bounded(
                Path::new("/bin/sleep"),
                &["1"],
                &m,
                &id,
                Duration::from_millis(10)
            ),
            Err(RunOutcome::TimedOut)
        ));
        m.finish("timeout-test", &id, UsbOperationStatus::TimedOut);
        assert_eq!(m.status(&id).unwrap(), UsbOperationStatus::TimedOut);
    }
    #[test]
    fn audit_summary_has_no_payload_or_device_identifier() {
        let d = UsbDiagnostic {
            kind: UsbDiagnosticKind::Adb,
            platform_supported: true,
            tool_available: true,
            operation_id: "op-secret".into(),
            status: UsbOperationStatus::Completed,
            devices: vec![UsbDevice {
                id: "SERIAL-SECRET".into(),
                label: "device".into(),
            }],
            message: "payload secret".into(),
        };
        let summary = audit_summary(UsbDiagnosticKind::Adb, &d);
        assert!(!summary.contains("SECRET"));
        assert!(!summary.contains("payload"));
        assert!(!summary.contains("op-secret"));
    }
    #[test]
    fn adb_parser_omits_header_and_preserves_actual_rows() {
        let values =
            parse_adb_devices("List of devices attached\nabc device product:x\ndef offline\n");
        assert_eq!(values.len(), 2);
        assert_eq!(values[0].id, "abc");
    }
}
