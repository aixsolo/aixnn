//! Narrow debug-execution boundary.
//!
//! This is deliberately not a shell. Callers choose an opaque target minted
//! from a fresh ADB inventory and one of a few read-only diagnostic actions.
//! Neither an executable, a command string, an argument vector, nor payload
//! data can cross this boundary.
use crate::usb::{executable_on_path, UsbOperationStatus};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    process::{Command, Stdio},
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

const MAX_OPERATIONS: usize = 4;
const MAX_OUTPUT_BYTES: usize = 16 * 1024;
const TARGET_TTL: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DebugAction {
    DeviceState,
    ProductModel,
    AndroidVersion,
}

/// This operation has no additional options. A free-form parameter map is
/// intentionally not accepted because it would become an argument-injection
/// channel.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DebugParameters {
    #[default]
    None,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DebugTarget {
    /// Opaque, short-lived handle. It deliberately is not an ADB serial.
    pub handle: String,
    pub label: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DebugTargetInventory {
    pub operation_id: String,
    pub status: UsbOperationStatus,
    pub targets: Vec<DebugTarget>,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DebugResult {
    pub operation_id: String,
    pub action: DebugAction,
    pub status: UsbOperationStatus,
    /// Validated diagnostic text is returned only to the authorized caller and
    /// is never reused in audit data.
    pub output: String,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DebugDenial {
    ExclusiveBusy,
    Backpressured,
    OperationMissing,
    TargetMissing,
}
impl std::fmt::Display for DebugDenial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for DebugDenial {}

struct ApprovedTarget {
    serial: String,
    label: String,
    discovered_at: Instant,
}
#[derive(Default)]
struct Inner {
    next_id: u64,
    active_keys: HashSet<String>,
    operations: HashMap<String, UsbOperationStatus>,
    targets: HashMap<String, ApprovedTarget>,
    serials: HashMap<String, Instant>,
}
#[derive(Default)]
pub struct DebugManager {
    inner: Mutex<Inner>,
}
impl DebugManager {
    fn begin(&self, key: &str) -> Result<String, DebugDenial> {
        let mut inner = self.inner.lock().map_err(|_| DebugDenial::Backpressured)?;
        if inner.active_keys.len() >= MAX_OPERATIONS {
            return Err(DebugDenial::Backpressured);
        }
        if !inner.active_keys.insert(key.to_owned()) {
            return Err(DebugDenial::ExclusiveBusy);
        }
        let id = format!("debug-op-{}", inner.next_id);
        inner.next_id += 1;
        inner
            .operations
            .insert(id.clone(), UsbOperationStatus::Running);
        Ok(id)
    }
    pub fn cancel(&self, id: &str) -> Result<(), DebugDenial> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| DebugDenial::OperationMissing)?;
        let state = inner
            .operations
            .get_mut(id)
            .ok_or(DebugDenial::OperationMissing)?;
        if *state == UsbOperationStatus::Running {
            *state = UsbOperationStatus::Cancelled;
        }
        Ok(())
    }
    pub fn status(&self, id: &str) -> Result<UsbOperationStatus, DebugDenial> {
        self.inner
            .lock()
            .map_err(|_| DebugDenial::OperationMissing)?
            .operations
            .get(id)
            .cloned()
            .ok_or(DebugDenial::OperationMissing)
    }
    fn finish(&self, key: &str, id: &str, status: UsbOperationStatus) {
        if let Ok(mut inner) = self.inner.lock() {
            if inner.operations.get(id) == Some(&UsbOperationStatus::Running) {
                inner.operations.insert(id.to_owned(), status);
            }
            inner.active_keys.remove(key);
        }
    }
    fn record_targets(&self, targets: Vec<(String, String)>) -> Vec<DebugTarget> {
        let Ok(mut inner) = self.inner.lock() else {
            return vec![];
        };
        let now = Instant::now();
        inner
            .targets
            .retain(|_, target| now.duration_since(target.discovered_at) <= TARGET_TTL);
        targets
            .into_iter()
            .map(|(serial, label)| {
                let handle = format!("debug-target-{}", inner.next_id);
                inner.next_id += 1;
                inner.targets.insert(
                    handle.clone(),
                    ApprovedTarget {
                        serial,
                        label: label.clone(),
                        discovered_at: now,
                    },
                );
                DebugTarget { handle, label }
            })
            .collect()
    }
    fn target(&self, handle: &str) -> Result<ApprovedTarget, DebugDenial> {
        let mut inner = self.inner.lock().map_err(|_| DebugDenial::Backpressured)?;
        let now = Instant::now();
        inner
            .targets
            .retain(|_, target| now.duration_since(target.discovered_at) <= TARGET_TTL);
        let target = inner
            .targets
            .get(handle)
            .ok_or(DebugDenial::TargetMissing)?;
        Ok(ApprovedTarget {
            serial: target.serial.clone(),
            label: target.label.clone(),
            discovered_at: target.discovered_at,
        })
    }

    fn record_serials(&self, serials: impl IntoIterator<Item = String>) -> Option<Vec<String>> {
        let mut inner = self.inner.lock().ok()?;
        let now = Instant::now();
        inner
            .serials
            .retain(|_, seen| now.duration_since(*seen) <= TARGET_TTL);
        inner
            .serials
            .extend(serials.into_iter().map(|serial| (serial, now)));
        Some(
            inner
                .serials
                .keys()
                .cloned()
                .chain(inner.targets.values().map(|target| target.serial.clone()))
                .collect(),
        )
    }
}

fn action_args(action: DebugAction) -> &'static [&'static str] {
    match action {
        DebugAction::DeviceState => &["get-state"],
        DebugAction::ProductModel => &["shell", "getprop", "ro.product.model"],
        DebugAction::AndroidVersion => &["shell", "getprop", "ro.build.version.release"],
    }
}

pub fn list_adb_targets(
    manager: &DebugManager,
    timeout: Duration,
) -> Result<DebugTargetInventory, DebugDenial> {
    let key = "adb-target-inventory";
    let operation_id = manager.begin(key)?;
    let Some(adb) = executable_on_path("adb") else {
        manager.finish(key, &operation_id, UsbOperationStatus::Completed);
        return Ok(DebugTargetInventory { operation_id, status: UsbOperationStatus::Completed, targets: vec![], message: "Android platform tools (adb) were not found on PATH; no debug action was attempted.".into() });
    };
    let result =
        run_bounded(&adb, &["devices"], manager, &operation_id, timeout).and_then(|text| {
            let inventory = debug_adb_inventory(&text)?;
            manager
                .record_serials(inventory.iter().map(|(serial, _)| serial.to_string()))
                .ok_or(RunOutcome::Failed("ADB target inventory is unavailable."))?;
            Ok(inventory
                .into_iter()
                .filter(|(_, state)| *state == "device")
                .map(|(serial, state)| (serial.to_string(), state.to_string()))
                .collect())
        });
    let (status, targets, message) = match result {
        Ok(discovered) => (
            UsbOperationStatus::Completed,
            manager.record_targets(discovered),
            "ADB targets inventoried; no debug action was sent.".into(),
        ),
        Err(RunOutcome::Cancelled) => (
            UsbOperationStatus::Cancelled,
            vec![],
            "ADB target inventory was cancelled.".into(),
        ),
        Err(RunOutcome::TimedOut) => (
            UsbOperationStatus::TimedOut,
            vec![],
            "ADB target inventory timed out and its child process was stopped.".into(),
        ),
        Err(RunOutcome::Failed(reason)) => (UsbOperationStatus::Failed, vec![], reason.into()),
    };
    manager.finish(key, &operation_id, status.clone());
    Ok(DebugTargetInventory {
        operation_id,
        status,
        targets,
        message,
    })
}

pub fn execute(
    manager: &DebugManager,
    target_handle: &str,
    action: DebugAction,
    _parameters: DebugParameters,
    timeout: Duration,
) -> Result<DebugResult, DebugDenial> {
    let adb = executable_on_path("adb");
    execute_with_adb(manager, target_handle, action, timeout, adb.as_deref())
}

fn execute_with_adb(
    manager: &DebugManager,
    target_handle: &str,
    action: DebugAction,
    timeout: Duration,
    adb: Option<&Path>,
) -> Result<DebugResult, DebugDenial> {
    let target = manager.target(target_handle)?;
    let key = format!("adb-debug:{}", target_handle);
    let operation_id = manager.begin(&key)?;
    let Some(adb) = adb else {
        manager.finish(&key, &operation_id, UsbOperationStatus::Failed);
        return Ok(DebugResult { operation_id, action, status: UsbOperationStatus::Failed, output: String::new(), message: "Android platform tools (adb) were not found on PATH; no debug action was attempted.".into() });
    };
    let result = (|| {
        let started = Instant::now();
        let inventory = run_bounded(adb, &["devices"], manager, &operation_id, timeout)?;
        let discovered = debug_adb_inventory(&inventory)?;
        let mut serials = manager
            .record_serials(
                discovered
                    .into_iter()
                    .map(|(serial, _)| serial.to_string())
                    .chain(std::iter::once(target.serial.clone())),
            )
            .ok_or(RunOutcome::Failed("ADB target inventory is unavailable."))?;
        let mut args = vec!["-s", target.serial.as_str()];
        args.extend(action_args(action));
        let output = run_bounded(
            adb,
            &args,
            manager,
            &operation_id,
            timeout.saturating_sub(started.elapsed()),
        )?;
        // Include serials from other authorized inventories that completed while ADB ran.
        serials.extend(
            manager
                .record_serials([])
                .ok_or(RunOutcome::Failed("ADB target inventory is unavailable."))?,
        );
        validate_debug_output(action, &output, &serials).ok_or(RunOutcome::Failed(
            "Debug action returned unexpected output.",
        ))
    })();
    let (status, output, message) = match result {
        Ok(output) => (
            UsbOperationStatus::Completed,
            output,
            "Declared debug action completed.".into(),
        ),
        Err(RunOutcome::Cancelled) => (
            UsbOperationStatus::Cancelled,
            String::new(),
            "Debug action was cancelled and its child process was stopped.".into(),
        ),
        Err(RunOutcome::TimedOut) => (
            UsbOperationStatus::TimedOut,
            String::new(),
            "Debug action timed out and its child process was stopped.".into(),
        ),
        Err(RunOutcome::Failed(reason)) => {
            (UsbOperationStatus::Failed, String::new(), reason.into())
        }
    };
    manager.finish(&key, &operation_id, status.clone());
    Ok(DebugResult {
        operation_id,
        action,
        status,
        output,
        message,
    })
}

#[derive(Debug)]
enum RunOutcome {
    Cancelled,
    TimedOut,
    Failed(&'static str),
}
fn run_bounded(
    program: &Path,
    args: &[&str],
    manager: &DebugManager,
    operation_id: &str,
    timeout: Duration,
) -> Result<String, RunOutcome> {
    run_adb(program, args, timeout, &|| {
        manager.status(operation_id).ok() == Some(UsbOperationStatus::Running)
    })
}

fn debug_adb_inventory(text: &str) -> Result<Vec<(&str, &str)>, RunOutcome> {
    let invalid = || RunOutcome::Failed("ADB target inventory is unavailable.");
    let mut lines = text.lines();
    if lines.next().map(str::trim_end) != Some("List of devices attached") {
        return Err(invalid());
    }
    lines
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let mut fields = line.split_whitespace();
            Ok((
                fields.next().ok_or_else(invalid)?,
                fields.next().ok_or_else(invalid)?,
            ))
        })
        .collect()
}

fn usb_safe_text(text: &str, serials: &[String]) -> Option<String> {
    let text = text.trim();
    let normalized = text.to_lowercase();
    (!text.is_empty()
        && text.len() <= 256
        && !text.chars().any(char::is_control)
        && !serials.iter().any(|serial| {
            let serial = serial.to_lowercase();
            normalized.contains(&serial)
                || (serial.contains('_') && normalized.contains(&serial.replace('_', " ")))
        }))
    .then(|| text.to_owned())
}

fn validate_debug_output(action: DebugAction, output: &str, serials: &[String]) -> Option<String> {
    // ADB emits a trailing LF (or CRLF). Other control characters, including
    // extra lines, are rejected before trimming any printable spaces.
    let output = output
        .strip_suffix("\r\n")
        .or_else(|| output.strip_suffix('\n'))
        .unwrap_or(output);
    if output.chars().any(char::is_control) {
        return None;
    }
    let text = usb_safe_text(output, serials)?;
    let valid = match action {
        DebugAction::DeviceState => matches!(
            text.as_str(),
            "device"
                | "offline"
                | "bootloader"
                | "recovery"
                | "sideload"
                | "rescue"
                | "unauthorized"
        ),
        DebugAction::ProductModel => {
            text.len() <= 128
                && text.chars().any(char::is_alphanumeric)
                && text
                    .chars()
                    .all(|ch| ch.is_alphanumeric() || " -_+.,()/&".contains(ch))
        }
        DebugAction::AndroidVersion => {
            text.len() <= 32
                && text
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        }
    };
    valid.then_some(text)
}
/// Audit summary never contains target handles, serials, output, parameters,
/// or error text (which can contain tool-controlled sensitive data).
pub fn audit_summary(result: &DebugResult) -> String {
    format!(
        "debug action={:?} status={:?}; content=omitted",
        result.action, result.status
    )
}

fn run_adb(
    adb: &Path,
    args: &[&str],
    timeout: Duration,
    allowed: &impl Fn() -> bool,
) -> Result<String, RunOutcome> {
    use std::io::Read;
    let started = Instant::now();
    let remaining = || {
        if !allowed() {
            return Err(RunOutcome::Cancelled);
        }
        let time = timeout.saturating_sub(started.elapsed());
        if time.is_zero() {
            return Err(RunOutcome::TimedOut);
        }
        Ok(time.min(Duration::from_millis(10)))
    };
    remaining()?;
    let mut command = Command::new(adb);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // Suppress Windows console allocation when probing adb.exe from the GUI app (e.g. Devices refresh).
    crate::configure_background_command(&mut command);
    let mut child = command
        .spawn()
        .map_err(|_| RunOutcome::Failed("Could not start ADB."))?;
    let output = child.stdout.take().expect("piped ADB stdout");
    let (sender, reader) = std::sync::mpsc::sync_channel(1);
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = output
            .take((MAX_OUTPUT_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map(|_| bytes);
        let _ = sender.send(result);
    });
    loop {
        let pending = remaining().and_then(|time| match child.try_wait() {
            Ok(Some(status)) if status.success() => Ok(None),
            Ok(Some(_)) => Err(RunOutcome::Failed("ADB exited unsuccessfully.")),
            Ok(None) => Ok(Some(time)),
            Err(_) => Err(RunOutcome::Failed("Could not read ADB process status.")),
        });
        match pending {
            Ok(None) => break,
            Ok(Some(time)) => thread::sleep(time),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        }
    }
    loop {
        match reader.recv_timeout(remaining()?) {
            Ok(Ok(bytes)) if bytes.len() <= MAX_OUTPUT_BYTES => {
                remaining()?;
                return String::from_utf8(bytes)
                    .map_err(|_| RunOutcome::Failed("ADB returned non-text output."));
            }
            Ok(Ok(_)) => return Err(RunOutcome::Failed("ADB output exceeded the safety limit.")),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            _ => return Err(RunOutcome::Failed("Could not read ADB output.")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_accepts_only_the_declared_action_format() {
        for (action, valid, invalid) in [
            (
                DebugAction::DeviceState,
                "device",
                "List of devices attached",
            ),
            (DebugAction::ProductModel, "moto g(8) power", "<model>"),
            (DebugAction::AndroidVersion, "8.1.0", "version=8.1.0"),
        ] {
            assert_eq!(
                validate_debug_output(action, &format!("{valid}\r\n"), &[]).as_deref(),
                Some(valid)
            );
            for rejected in [invalid.into(), format!("{valid}\n\n"), format!("\t{valid}")] {
                assert!(validate_debug_output(action, &rejected, &[]).is_none());
            }
        }
        assert!(validate_debug_output(DebugAction::AndroidVersion, "8..1", &[]).is_none());
        assert!(validate_debug_output(DebugAction::ProductModel, &"P".repeat(129), &[]).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn public_debug_result_never_contains_known_or_discovered_serials() {
        use std::{fs, io::Write, os::unix::fs::OpenOptionsExt};

        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let adb = std::env::temp_dir().join(format!(
            "aixnn-debug-fixture-{:x}",
            u128::from_ne_bytes(nonce)
        ));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&adb)
            .unwrap();
        file.write_all(
            br#"#!/bin/sh
case "$1 $2" in
  'devices ') printf 'List of devices attached\nPRIVATE_FRESH\tunauthorized\n\n';;
  '-s SELECTED-PRIVATE') printf 'Pixel %s\n' "$2";;
  '-s selected-other') printf 'Pixel private fresh\n';;
  '-s selected-known') printf 'Pixel PRIVATE-CACHED\n';;
  '-s selected-valid') printf 'Pixel 8 Pro\n';;
  '-s selected-failure') printf 'Pixel 8 Pro\n'; exit 1;;
  *) exit 1;;
esac
"#,
        )
        .unwrap();
        drop(file);

        let manager = DebugManager::default();
        manager.record_serials(["PRIVATE-CACHED".into()]).unwrap();
        let results: Vec<_> = [
            "SELECTED-PRIVATE",
            "selected-other",
            "selected-known",
            "selected-valid",
            "selected-failure",
        ]
        .iter()
        .map(|serial| {
            let target = manager
                .record_targets(vec![(serial.to_string(), "device".into())])
                .pop()
                .unwrap();
            execute_with_adb(
                &manager,
                &target.handle,
                DebugAction::ProductModel,
                Duration::from_secs(2),
                Some(&adb),
            )
        })
        .collect();
        fs::remove_file(adb).unwrap();

        for (index, result) in results.into_iter().enumerate() {
            let result = result.unwrap();
            if index == 3 {
                assert_eq!(result.status, UsbOperationStatus::Completed);
                assert_eq!(result.output, "Pixel 8 Pro");
            } else {
                assert_eq!(result.status, UsbOperationStatus::Failed);
                assert!(result.output.is_empty());
                assert!(!serde_json::to_string(&result)
                    .unwrap()
                    .to_ascii_lowercase()
                    .contains("private"));
            }
        }
    }

    #[test]
    fn only_declared_actions_have_fixed_argument_shapes() {
        assert_eq!(action_args(DebugAction::DeviceState), ["get-state"]);
        assert_eq!(
            action_args(DebugAction::ProductModel),
            ["shell", "getprop", "ro.product.model"]
        );
    }
    #[test]
    fn targets_are_opaque_and_expire_from_the_manager_boundary() {
        let manager = DebugManager::default();
        let target = manager
            .record_targets(vec![("SERIAL-SECRET".into(), "device".into())])
            .pop()
            .unwrap();
        assert!(!target.handle.contains("SERIAL-SECRET"));
        assert!(matches!(
            manager.target("SERIAL-SECRET"),
            Err(DebugDenial::TargetMissing)
        ));
        assert_eq!(
            manager.target(&target.handle).unwrap().serial,
            "SERIAL-SECRET"
        );
    }
    #[test]
    fn debug_operations_apply_backpressure_and_cancellation() {
        let manager = DebugManager::default();
        let first = manager.begin("one").unwrap();
        manager.cancel(&first).unwrap();
        manager.finish("one", &first, UsbOperationStatus::Completed);
        assert_eq!(
            manager.status(&first).unwrap(),
            UsbOperationStatus::Cancelled
        );
        for n in 0..MAX_OPERATIONS {
            manager.begin(&format!("k-{n}")).unwrap();
        }
        assert_eq!(manager.begin("too-many"), Err(DebugDenial::Backpressured));
    }
    #[test]
    fn audit_summary_omits_payload_target_and_output() {
        let summary = audit_summary(&DebugResult {
            operation_id: "debug-op-secret".into(),
            action: DebugAction::ProductModel,
            status: UsbOperationStatus::Completed,
            output: "token=secret".into(),
            message: "SERIAL-SECRET".into(),
        });
        assert!(!summary.contains("secret"));
        assert!(!summary.contains("SERIAL"));
        assert!(!summary.contains("debug-op"));
    }
}
