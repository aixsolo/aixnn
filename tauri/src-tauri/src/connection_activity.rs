//! Bounded local transfer and sensitive-operation notifications. No paths, grants or file bytes reach the panel.
use crate::device_files::{FileAction, FileRequest, FileResponse};
use serde::Serialize;
use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const RETENTION_WINDOW: Duration = Duration::from_secs(15 * 60);
const SENSITIVE_POPUP_TTL: Duration = Duration::from_secs(5);
const USB_LOCK_POPUP_TTL: Duration = Duration::from_secs(90);
const MAX_ENTRIES: usize = 32;
const MAX_USB_LOCK_ALERTS: usize = 8;

#[derive(Clone, Serialize)]
pub(crate) struct TransferNotice {
    pub id: String,
    pub name: String,
    pub direction: String,
    pub state: String,
    pub offset: u64,
    pub total: u64,
}

/// 敏感操作提醒条目：用于向被控端右下角悬浮层推送跳动告警，并记录近期敏感行为历史。
#[derive(Clone, Debug, Serialize)]
pub(crate) struct SensitiveAlert {
    pub id: String,
    pub session_id: String,
    pub requester: Option<String>,
    pub kind: String,
    pub severity: String,
    pub target: Option<String>,
    pub occurred_at_ms: u64,
    pub active: bool,
}

struct AlertEntry {
    alert: SensitiveAlert,
    recorded_at: Instant,
    popup_until: Instant,
}

/// 远程 USB 锁盘确认提醒：当 usbipd-win 因盘符被占用或安全软件拦截返回 `CR_REMOVE_VETOED` 时，
/// 在被控端右下角连接浮窗持久闪动提示，必须经由被控端用户显式点击确认后才尝试解除锁盘。
#[derive(Clone, Debug, Serialize)]
pub(crate) struct UsbLockAlert {
    pub id: String,
    pub session_id: String,
    pub requester: Option<String>,
    pub busid: String,
    pub device_instance_id: Option<String>,
    pub drive_letter: Option<String>,
    pub blocker_process: Option<String>,
    pub blocker_pid: Option<u32>,
    pub reboot_required: bool,
    /// "pending" | "resolving" | "resolved" | "needs_manual"
    pub state: String,
    pub result_message: Option<String>,
    pub occurred_at_ms: u64,
    pub active: bool,
}

struct UsbLockAlertEntry {
    alert: UsbLockAlert,
    recorded_at: Instant,
    popup_until: Instant,
}

#[derive(Default)]
struct Journal {
    entries: Vec<(String, TransferNotice, Instant)>,
    alerts: Vec<AlertEntry>,
    usb_lock_alerts: Vec<UsbLockAlertEntry>,
    last_alert_at: HashMap<(String, String, Option<String>), Instant>,
    revision: u64,
}
static JOURNAL: OnceLock<Mutex<Journal>> = OnceLock::new();
fn journal() -> &'static Mutex<Journal> {
    JOURNAL.get_or_init(Default::default)
}
#[derive(Serialize)]
pub(crate) struct Snapshot {
    pub transfers: Vec<TransferNotice>,
    pub alerts: Vec<SensitiveAlert>,
    pub active_alerts: Vec<SensitiveAlert>,
    pub usb_lock_alerts: Vec<UsbLockAlert>,
    pub revision: u64,
}

/// 对外暴露目标名称时仅提取文件名本身并过滤控制字符，防止完整本地目录结构泄漏到悬浮面板。
fn sanitize_target(raw: Option<&str>) -> Option<String> {
    let raw = raw?.trim();
    if raw.is_empty() {
        return None;
    }
    let basename = raw.rsplit(['/', '\\']).next().unwrap_or(raw).trim();
    let cleaned: String = basename
        .chars()
        .filter(|ch| !ch.is_control())
        .take(120)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn prune_journal(data: &mut Journal, now: Instant) {
    data.entries
        .retain(|(_, _, at)| now.saturating_duration_since(*at) < RETENTION_WINDOW);
    data.alerts
        .retain(|entry| now.saturating_duration_since(entry.recorded_at) < RETENTION_WINDOW);
    data.usb_lock_alerts
        .retain(|entry| now.saturating_duration_since(entry.recorded_at) < RETENTION_WINDOW);
    data.last_alert_at
        .retain(|_, at| now.saturating_duration_since(*at) < RETENTION_WINDOW);
    let mut expired_active = false;
    for entry in &mut data.alerts {
        if entry.alert.active && now >= entry.popup_until {
            entry.alert.active = false;
            expired_active = true;
        }
    }
    for entry in &mut data.usb_lock_alerts {
        if entry.alert.active && now >= entry.popup_until {
            entry.alert.active = false;
            expired_active = true;
        }
    }
    if expired_active {
        data.revision = data.revision.wrapping_add(1);
    }
}

pub(crate) fn snapshot() -> Snapshot {
    let Ok(mut data) = journal().lock() else {
        return Snapshot {
            transfers: vec![],
            alerts: vec![],
            active_alerts: vec![],
            usb_lock_alerts: vec![],
            revision: 0,
        };
    };
    prune_journal(&mut data, Instant::now());
    let alerts: Vec<SensitiveAlert> = data
        .alerts
        .iter()
        .rev()
        .map(|entry| entry.alert.clone())
        .collect();
    let active_alerts: Vec<SensitiveAlert> = alerts
        .iter()
        .filter(|alert| alert.active)
        .cloned()
        .collect();
    let usb_lock_alerts: Vec<UsbLockAlert> = data
        .usb_lock_alerts
        .iter()
        .rev()
        .filter(|entry| entry.alert.active)
        .map(|entry| entry.alert.clone())
        .collect();
    Snapshot {
        transfers: data
            .entries
            .iter()
            .rev()
            .map(|(_, item, _)| item.clone())
            .collect(),
        alerts,
        active_alerts,
        usb_lock_alerts,
        revision: data.revision,
    }
}

pub(crate) fn clear_finished() {
    if let Ok(mut data) = journal().lock() {
        data.entries.retain(|(_, item, _)| item.state == "running");
        data.alerts.retain(|entry| entry.alert.active);
        data.usb_lock_alerts.retain(|entry| entry.alert.active);
        data.revision = data.revision.wrapping_add(1);
    }
}

/// 记录一条被控端 USB 锁盘确认提醒；若同一 busid 已有活跃记录则就地覆盖刷新，避免重复堆积。
/// 阻塞进程路径仅保留 basename，防止把完整本地磁盘路径暴露到悬浮 UI。
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_usb_lock_alert(
    session_id: &str,
    requester: Option<&str>,
    busid: &str,
    device_instance_id: Option<&str>,
    drive_letter: Option<&str>,
    blocker_process: Option<&str>,
    blocker_pid: Option<u32>,
    reboot_required: bool,
) -> String {
    let Ok(mut data) = journal().lock() else {
        return String::new();
    };
    record_usb_lock_alert_inner(
        &mut data,
        session_id,
        requester,
        busid,
        device_instance_id,
        drive_letter,
        blocker_process,
        blocker_pid,
        reboot_required,
        Instant::now(),
        unix_now_ms(),
    )
}

#[allow(clippy::too_many_arguments)]
fn record_usb_lock_alert_inner(
    data: &mut Journal,
    session_id: &str,
    requester: Option<&str>,
    busid: &str,
    device_instance_id: Option<&str>,
    drive_letter: Option<&str>,
    blocker_process: Option<&str>,
    blocker_pid: Option<u32>,
    reboot_required: bool,
    now: Instant,
    occurred_at_ms: u64,
) -> String {
    prune_journal(data, now);
    // 同一个物理 busid 只保留一条最新活跃锁盘提示，避免控制端连续重试时堆叠多个相同弹窗。
    data.usb_lock_alerts
        .retain(|entry| !(entry.alert.active && entry.alert.busid == busid));
    data.revision = data.revision.wrapping_add(1);
    let id = format!("usb-lock-{}", data.revision);
    let sanitized_blocker = sanitize_target(blocker_process);
    let sanitized_drive = drive_letter
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.chars().take(4).collect::<String>());
    let alert = UsbLockAlert {
        id: id.clone(),
        session_id: session_id.to_owned(),
        requester: requester
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        busid: busid.to_owned(),
        device_instance_id: device_instance_id
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        drive_letter: sanitized_drive,
        blocker_process: sanitized_blocker,
        blocker_pid,
        reboot_required,
        state: "pending".to_owned(),
        result_message: None,
        occurred_at_ms,
        active: true,
    };
    if data.usb_lock_alerts.len() >= MAX_USB_LOCK_ALERTS {
        data.usb_lock_alerts.remove(0);
    }
    data.usb_lock_alerts.push(UsbLockAlertEntry {
        alert,
        recorded_at: now,
        popup_until: now + USB_LOCK_POPUP_TTL,
    });
    id
}

/// 按 ID 读取当前 USB 锁盘提醒元数据，供用户点击“确认解除锁盘”后执行校验与诊断操作。
pub(crate) fn get_usb_lock_alert(alert_id: &str) -> Option<UsbLockAlert> {
    let data = journal().lock().ok()?;
    data.usb_lock_alerts
        .iter()
        .find(|entry| entry.alert.id == alert_id && entry.alert.active)
        .map(|entry| entry.alert.clone())
}

/// 更新指定 USB 锁盘提醒的处理状态与结果文案，并刷新展示存活时间。
pub(crate) fn update_usb_lock_alert(
    alert_id: &str,
    state: &str,
    result_message: Option<String>,
    keep_visible_for: Duration,
) -> bool {
    let Ok(mut data) = journal().lock() else {
        return false;
    };
    update_usb_lock_alert_inner(
        &mut data,
        alert_id,
        state,
        result_message,
        keep_visible_for,
        Instant::now(),
    )
}

fn update_usb_lock_alert_inner(
    data: &mut Journal,
    alert_id: &str,
    state: &str,
    result_message: Option<String>,
    keep_visible_for: Duration,
    now: Instant,
) -> bool {
    for entry in &mut data.usb_lock_alerts {
        if entry.alert.id == alert_id {
            entry.alert.state = state.to_owned();
            entry.alert.result_message = result_message;
            entry.alert.active = true;
            entry.popup_until = now + keep_visible_for;
            data.revision = data.revision.wrapping_add(1);
            return true;
        }
    }
    false
}

/// 关闭指定或全部活跃 USB 锁盘提醒。
pub(crate) fn dismiss_usb_lock_alert(alert_id: Option<&str>) {
    if let Ok(mut data) = journal().lock() {
        dismiss_usb_lock_alert_inner(&mut data, alert_id);
    }
}

fn dismiss_usb_lock_alert_inner(data: &mut Journal, alert_id: Option<&str>) {
    let mut changed = false;
    for entry in &mut data.usb_lock_alerts {
        if entry.alert.active && alert_id.is_none_or(|id| entry.alert.id == id) {
            entry.alert.active = false;
            changed = true;
        }
    }
    if changed {
        data.revision = data.revision.wrapping_add(1);
    }
}

/// 记录一条被控端敏感操作（带节流去重），返回是否新增并触发弹窗提醒。
pub(crate) fn record_sensitive_operation(
    session_id: &str,
    requester: Option<&str>,
    kind: &str,
    severity: &str,
    target: Option<&str>,
    throttle: Duration,
) -> bool {
    let Ok(mut data) = journal().lock() else {
        return false;
    };
    record_sensitive_inner(
        &mut data,
        session_id,
        requester,
        kind,
        severity,
        target,
        throttle,
        Instant::now(),
        unix_now_ms(),
    )
}

#[allow(clippy::too_many_arguments)]
fn record_sensitive_inner(
    data: &mut Journal,
    session_id: &str,
    requester: Option<&str>,
    kind: &str,
    severity: &str,
    target: Option<&str>,
    throttle: Duration,
    now: Instant,
    occurred_at_ms: u64,
) -> bool {
    prune_journal(data, now);
    let sanitized = sanitize_target(target);
    let dedupe_key = (session_id.to_owned(), kind.to_owned(), sanitized.clone());
    if data
        .last_alert_at
        .get(&dedupe_key)
        .is_some_and(|last| now.saturating_duration_since(*last) < throttle)
    {
        return false;
    }
    data.last_alert_at.insert(dedupe_key, now);
    data.revision = data.revision.wrapping_add(1);
    let alert = SensitiveAlert {
        id: format!("alert-{}", data.revision),
        session_id: session_id.to_owned(),
        requester: requester
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        kind: kind.to_owned(),
        severity: severity.to_owned(),
        target: sanitized,
        occurred_at_ms,
        active: true,
    };
    if data.alerts.len() >= MAX_ENTRIES {
        data.alerts.remove(0);
    }
    data.alerts.push(AlertEntry {
        alert,
        recorded_at: now,
        popup_until: now + SENSITIVE_POPUP_TTL,
    });
    true
}

/// 关闭指定的敏感操作弹窗提醒；传入 `None` 时清除所有当前活跃弹窗。
pub(crate) fn dismiss_alert(alert_id: Option<&str>) {
    if let Ok(mut data) = journal().lock() {
        dismiss_alert_inner(&mut data, alert_id);
    }
}

fn dismiss_alert_inner(data: &mut Journal, alert_id: Option<&str>) {
    let mut changed = false;
    for entry in &mut data.alerts {
        if entry.alert.active && alert_id.is_none_or(|id| entry.alert.id == id) {
            entry.alert.active = false;
            changed = true;
        }
    }
    if changed {
        data.revision = data.revision.wrapping_add(1);
    }
}

/// 当连接被撤销或断开时，立即收起该会话遗留的活跃弹窗，避免断开后仍继续跳动提醒。
pub(crate) fn deactivate_session_alerts(session_id: &str) {
    if let Ok(mut data) = journal().lock() {
        deactivate_session_alerts_inner(&mut data, session_id);
    }
}

fn deactivate_session_alerts_inner(data: &mut Journal, session_id: &str) {
    let mut changed = false;
    for entry in &mut data.alerts {
        if entry.alert.active && entry.alert.session_id == session_id {
            entry.alert.active = false;
            changed = true;
        }
    }
    if changed {
        data.revision = data.revision.wrapping_add(1);
    }
}
pub(crate) fn stop_scope(scope: &str, receiving: bool) {
    let prefix = format!("{}:{scope}:", if receiving { "receiver" } else { "sender" });
    if let Ok(mut data) = journal().lock() {
        let mut changed = false;
        for (key, item, at) in &mut data.entries {
            if key.starts_with(&prefix) && item.state == "running" {
                item.state = "cancelled".into();
                *at = Instant::now();
                changed = true;
            }
        }
        if changed {
            data.revision = data.revision.wrapping_add(1);
        }
    }
}
pub(crate) fn observe(
    scope: &str,
    request: &FileRequest,
    response: &FileResponse,
    receiving: bool,
) {
    if let Ok(mut data) = journal().lock() {
        record(&mut data, scope, request, response, receiving);
    }
}
fn record(
    data: &mut Journal,
    scope: &str,
    request: &FileRequest,
    response: &FileResponse,
    receiving: bool,
) {
    let task_id =
        response
            .task
            .as_ref()
            .map(|task| task.task_id.as_str())
            .or(match &request.action {
                FileAction::UploadChunk { task_id, .. }
                | FileAction::DownloadChunk { task_id, .. }
                | FileAction::Status { task_id }
                | FileAction::Finish { task_id }
                | FileAction::Cancel { task_id } => Some(task_id.as_str()),
                _ => None,
            });
    let Some(task_id) = task_id else {
        return;
    };
    let key = format!(
        "{}:{scope}:{task_id}",
        if receiving { "receiver" } else { "sender" }
    );
    let existing = data.entries.iter().position(|(id, _, _)| id == &key);
    let mut notice = if let Some(index) = existing {
        data.entries[index].1.clone()
    } else {
        let Some(task) = &response.task else {
            return;
        };
        TransferNotice {
            id: format!("transfer-{}", data.revision.wrapping_add(1)),
            name: task
                .path
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or("File")
                .chars()
                .take(255)
                .collect(),
            direction: if (task.direction == "upload") == receiving {
                "receiving"
            } else {
                "sending"
            }
            .into(),
            state: "running".into(),
            offset: 0,
            total: task.total_bytes,
        }
    };
    if let Some(task) = &response.task {
        notice.offset = task.offset.min(task.total_bytes);
        notice.total = task.total_bytes;
        if task.completed {
            notice.state = "completed".into();
        }
    }
    if response.error.is_some() {
        notice.state = "failed".into();
    } else if matches!(request.action, FileAction::Cancel { .. }) {
        notice.state = "cancelled".into();
    }
    if existing.is_none_or(|index| data.entries[index].1.state != notice.state) {
        data.revision = data.revision.wrapping_add(1);
    }
    if let Some(index) = existing {
        data.entries[index] = (key, notice, Instant::now());
    } else {
        if data.entries.len() >= 32 {
            data.entries.remove(0);
        }
        data.entries.push((key, notice, Instant::now()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_files::TransferProgress;
    #[test]
    fn notifications_are_scoped_bounded_and_progress_does_not_reopen_panel() {
        let mut data = Journal::default();
        let request = FileRequest {
            request_id: "request".into(),
            action: FileAction::Status {
                task_id: "task".into(),
            },
        };
        let mut response = FileResponse {
            task: Some(TransferProgress {
                task_id: "task".into(),
                path: "/private/folder/report.pdf".into(),
                direction: "upload".into(),
                offset: 0,
                total_bytes: 100,
                completed: false,
            }),
            ..Default::default()
        };
        record(&mut data, "peer-a", &request, &response, true);
        assert_eq!(data.entries[0].1.name, "report.pdf");
        assert_eq!(data.entries[0].1.direction, "receiving");
        let revision = data.revision;
        response.task.as_mut().unwrap().offset = 50;
        record(&mut data, "peer-a", &request, &response, true);
        assert_eq!(data.revision, revision);
        assert_eq!(data.entries[0].1.offset, 50);
        record(&mut data, "peer-b", &request, &response, false);
        assert_eq!(data.entries.len(), 2);
        assert_eq!(data.entries[1].1.direction, "sending");
        response.task.as_mut().unwrap().completed = true;
        record(&mut data, "peer-a", &request, &response, true);
        assert_eq!(data.entries[0].1.state, "completed");
        assert_eq!(data.entries[1].1.state, "running");
        for index in 0..100 {
            record(
                &mut data,
                &format!("peer-{index}"),
                &request,
                &response,
                true,
            );
        }
        assert_eq!(data.entries.len(), 32);
    }

    #[test]
    fn sensitive_alerts_sanitize_paths_throttle_expire_and_deactivate() {
        let mut data = Journal::default();
        let start = Instant::now();
        assert_eq!(
            sanitize_target(Some("  /Users/alice/docs/secret\n.pdf  ")),
            Some("secret.pdf".to_owned())
        );
        assert_eq!(
            sanitize_target(Some("C:\\temp\\notes.txt")),
            Some("notes.txt".to_owned())
        );
        assert_eq!(sanitize_target(Some("   \n\t ")), None);

        assert!(record_sensitive_inner(
            &mut data,
            "sess-1",
            Some("alice@example.com"),
            "file_delete",
            "high",
            Some("/tmp/private/report.docx"),
            Duration::from_secs(5),
            start,
            1000,
        ));
        assert_eq!(data.alerts.len(), 1);
        assert_eq!(data.alerts[0].alert.target.as_deref(), Some("report.docx"));
        assert!(data.alerts[0].alert.active);

        // 节流窗口内的重复同目标操作不会重复弹窗刷屏。
        assert!(!record_sensitive_inner(
            &mut data,
            "sess-1",
            Some("alice@example.com"),
            "file_delete",
            "high",
            Some("/tmp/private/report.docx"),
            Duration::from_secs(5),
            start + Duration::from_secs(2),
            1002,
        ));

        // 超过节流窗口后允许重新弹出提醒。
        assert!(record_sensitive_inner(
            &mut data,
            "sess-1",
            Some("alice@example.com"),
            "file_delete",
            "high",
            Some("/tmp/private/report.docx"),
            Duration::from_secs(5),
            start + Duration::from_secs(6),
            1006,
        ));
        assert_eq!(data.alerts.len(), 2);

        let first_id = data.alerts[0].alert.id.clone();
        dismiss_alert_inner(&mut data, Some(&first_id));
        assert!(!data.alerts[0].alert.active);
        assert!(data.alerts[1].alert.active);

        // 会话断开时自动收起该会话遗留弹窗。
        deactivate_session_alerts_inner(&mut data, "sess-1");
        assert!(!data.alerts[1].alert.active);

        // 弹窗在 5 秒 TTL 内保持活跃，超时后会被 prune_journal 标记为非活跃并自动退出提示。
        assert!(record_sensitive_inner(
            &mut data,
            "sess-2",
            None,
            "ssh_command",
            "high",
            None,
            Duration::from_secs(1),
            start + Duration::from_secs(7),
            1007,
        ));
        prune_journal(&mut data, start + Duration::from_secs(11));
        assert!(data.alerts.last().unwrap().alert.active);
        prune_journal(&mut data, start + Duration::from_secs(13));
        assert!(!data.alerts.last().unwrap().alert.active);

        // 上限 32 条有界裁剪。
        for index in 0..50 {
            record_sensitive_inner(
                &mut data,
                &format!("sess-{index}"),
                None,
                "clipboard_read",
                "high",
                None,
                Duration::from_secs(1),
                start + Duration::from_secs(30),
                2000 + index,
            );
        }
        assert_eq!(data.alerts.len(), 32);
    }

    #[test]
    fn usb_lock_alerts_sanitize_blocker_dedupe_busid_update_and_survive_session_close() {
        let mut data = Journal::default();
        let start = Instant::now();
        let id1 = record_usb_lock_alert_inner(
            &mut data,
            "usb-sess-1",
            Some("test-pc"),
            "3-8",
            Some("USB\\VID_14CD&PID_1212\\TEST00000001"),
            Some("F:"),
            Some("\\Device\\HarddiskVolume1\\Program Files\\Example\\ExampleTool.exe"),
            Some(12345),
            true,
            start,
            1000,
        );
        assert_eq!(data.usb_lock_alerts.len(), 1);
        assert_eq!(
            data.usb_lock_alerts[0].alert.blocker_process.as_deref(),
            Some("ExampleTool.exe")
        );
        assert_eq!(data.usb_lock_alerts[0].alert.state, "pending");

        // 一次性 usb.control 会话在返回 status=2 后会立即关闭，不能连带清掉待确认锁盘提示。
        deactivate_session_alerts_inner(&mut data, "usb-sess-1");
        assert!(data.usb_lock_alerts[0].alert.active);

        // 同一 busid 再次上报锁盘时就地替换旧活跃记录。
        let id2 = record_usb_lock_alert_inner(
            &mut data,
            "usb-sess-2",
            Some("test-pc"),
            "3-8",
            Some("USB\\VID_14CD&PID_1212\\TEST00000001"),
            Some("F:"),
            Some("C:\\Program Files\\LockApp\\Locker.exe"),
            Some(2222),
            false,
            start + Duration::from_secs(5),
            5000,
        );
        assert_ne!(id1, id2);
        assert_eq!(data.usb_lock_alerts.len(), 1);
        assert_eq!(
            data.usb_lock_alerts[0].alert.blocker_process.as_deref(),
            Some("Locker.exe")
        );

        assert!(update_usb_lock_alert_inner(
            &mut data,
            &id2,
            "needs_manual",
            Some("protected_blocker".to_owned()),
            Duration::from_secs(30),
            start + Duration::from_secs(10),
        ));
        assert_eq!(data.usb_lock_alerts[0].alert.state, "needs_manual");
        assert_eq!(
            data.usb_lock_alerts[0].alert.result_message.as_deref(),
            Some("protected_blocker")
        );

        prune_journal(&mut data, start + Duration::from_secs(41));
        assert!(!data.usb_lock_alerts[0].alert.active);

        let id3 = record_usb_lock_alert_inner(
            &mut data,
            "usb-sess-3",
            None,
            "1-4",
            None,
            None,
            None,
            None,
            false,
            start + Duration::from_secs(42),
            42000,
        );
        dismiss_usb_lock_alert_inner(&mut data, Some(&id3));
        assert!(!data.usb_lock_alerts.last().unwrap().alert.active);
    }
}
