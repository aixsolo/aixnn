//! Global user-assigned device remarks persisted in app config dir across views and windows.
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
};
#[cfg(desktop)]
use tauri::Emitter;
use tauri::Manager;

const REMARKS_FILE: &str = "device-remarks.json";
const MAX_REMARKS: usize = 2000;
const MAX_DEVICE_ID_CHARS: usize = 128;
const MAX_REMARK_CHARS: usize = 80;

static REMARKS_IO_LOCK: Mutex<()> = Mutex::new(());

/// Validates that a device identifier is non-empty, bounded, and free of control characters.
fn validate_device_id(device_id: &str) -> Result<String, String> {
    let trimmed = device_id.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_DEVICE_ID_CHARS
        || trimmed.chars().any(char::is_control)
    {
        return Err("Invalid device ID".into());
    }
    Ok(trimmed.to_owned())
}

/// Validates and trims a device remark (empty string clears the remark).
fn validate_remark(remark: &str) -> Result<String, String> {
    let trimmed = remark.trim();
    if trimmed.chars().count() > MAX_REMARK_CHARS || trimmed.chars().any(char::is_control) {
        return Err("Remark must be at most 80 characters without control characters".into());
    }
    Ok(trimmed.to_owned())
}

fn remarks_path(dir: &Path) -> PathBuf {
    dir.join(REMARKS_FILE)
}

/// Loads persisted device remarks from the given config directory, discarding corrupt entries.
pub(crate) fn load_from_dir(dir: &Path) -> Result<HashMap<String, String>, String> {
    let _guard = REMARKS_IO_LOCK
        .lock()
        .map_err(|_| "Device remarks storage unavailable")?;
    read_unlocked(&remarks_path(dir))
}

fn read_unlocked(path: &Path) -> Result<HashMap<String, String>, String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(_) => return Err("Unable to read device remarks".into()),
    };
    let parsed: HashMap<String, String> =
        serde_json::from_slice(&bytes).unwrap_or_default();
    Ok(parsed
        .into_iter()
        .filter_map(|(id, remark)| {
            let valid_id = validate_device_id(&id).ok()?;
            let valid_remark = validate_remark(&remark).ok()?;
            (!valid_remark.is_empty()).then_some((valid_id, valid_remark))
        })
        .take(MAX_REMARKS)
        .collect())
}

/// Atomically updates or clears a device remark in the given config directory.
pub(crate) fn set_in_dir(
    dir: &Path,
    device_id: &str,
    remark: &str,
) -> Result<HashMap<String, String>, String> {
    let id = validate_device_id(device_id)?;
    let remark = validate_remark(remark)?;
    let _guard = REMARKS_IO_LOCK
        .lock()
        .map_err(|_| "Device remarks storage unavailable")?;
    fs::create_dir_all(dir).map_err(|_| "Unable to prepare device remarks directory")?;
    let path = remarks_path(dir);
    let mut map = read_unlocked(&path)?;
    if remark.is_empty() {
        map.remove(&id);
    } else {
        if !map.contains_key(&id) && map.len() >= MAX_REMARKS {
            return Err("Too many device remarks saved".into());
        }
        map.insert(id, remark);
    }
    atomic_write(&path, &serde_json::to_vec(&map).map_err(|e| e.to_string())?)?;
    Ok(map)
}

/// Writes remarks via a private temp file + fsync + rename to avoid truncated JSON on crash.
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("Invalid device remarks path")?;
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temp = parent.join(format!(
        ".device-remarks-{}-{seq}.tmp",
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|_| "Unable to save device remarks")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| "Unable to secure device remarks file")?;
    }
    if file.write_all(bytes).is_err() || file.sync_all().is_err() {
        let _ = fs::remove_file(&temp);
        return Err("Unable to write device remarks".into());
    }
    fs::rename(&temp, path).map_err(|_| {
        let _ = fs::remove_file(&temp);
        "Unable to finalize device remarks".to_owned()
    })
}

/// Returns all saved device remarks (`device_id -> remark`).
#[tauri::command]
pub(crate) fn list_device_remarks(app: tauri::AppHandle) -> Result<HashMap<String, String>, String> {
    #[cfg(not(desktop))]
    {
        let dir = app.path().app_config_dir().map_err(|e| e.to_string())?;
        return load_from_dir(&dir);
    }
    #[cfg(desktop)]
    {
        let dir = app.path().app_config_dir().map_err(|e| e.to_string())?;
        load_from_dir(&dir)
    }
}

/// Saves or clears a device remark and broadcasts the updated map to all open windows.
#[tauri::command]
pub(crate) fn set_device_remark(
    device_id: String,
    remark: String,
    app: tauri::AppHandle,
) -> Result<HashMap<String, String>, String> {
    let dir = app.path().app_config_dir().map_err(|e| e.to_string())?;
    let updated = set_in_dir(&dir, &device_id, &remark)?;
    #[cfg(desktop)]
    {
        // 同步广播给主窗口与所有已打开的远程控制/工具窗口，确保备注修改即时全局生效。
        let _ = app.emit("aixnn-device-remarks-changed", &updated);
    }
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("aixnn-remarks-{tag}-{}-{unique}", std::process::id()))
    }

    #[test]
    fn remarks_persist_update_and_clear_cleanly() {
        let dir = temp_dir("crud");
        assert!(load_from_dir(&dir).unwrap().is_empty());

        let saved = set_in_dir(&dir, "123456789", "  Office Win11  ").unwrap();
        assert_eq!(saved.get("123456789").map(String::as_str), Some("Office Win11"));
        assert_eq!(
            load_from_dir(&dir).unwrap().get("123456789").map(String::as_str),
            Some("Office Win11")
        );

        let updated = set_in_dir(&dir, "123456789", "Home PC").unwrap();
        assert_eq!(updated.get("123456789").map(String::as_str), Some("Home PC"));

        let cleared = set_in_dir(&dir, "123456789", "   ").unwrap();
        assert!(!cleared.contains_key("123456789"));
        assert!(load_from_dir(&dir).unwrap().is_empty());

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn remarks_reject_invalid_ids_control_chars_and_overlong_text() {
        let dir = temp_dir("validation");
        assert!(set_in_dir(&dir, "  ", "Valid").is_err());
        assert!(set_in_dir(&dir, "123456789", "bad\nremark").is_err());
        assert!(set_in_dir(&dir, "123\x00456", "Valid").is_err());
        let too_long = "a".repeat(81);
        assert!(set_in_dir(&dir, "123456789", &too_long).is_err());
        let exact_max = "a".repeat(80);
        assert!(set_in_dir(&dir, "123456789", &exact_max).is_ok());
        let _ = fs::remove_dir_all(dir);
    }
}
