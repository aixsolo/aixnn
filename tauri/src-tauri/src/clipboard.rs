//! Native, text-only clipboard access for the explicitly authorized endpoint.
//!
//! Clipboard contents never enter the control plane, audit log, or persisted
//! state.  The arboard adapter is created for each operation so a stale native
//! clipboard handle cannot survive a revoked CTUN session.

const MAX_TEXT_BYTES: usize = 64 * 1024;

pub fn read_text() -> Result<String, String> {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        // Android/iOS 沙箱后台服务不直接持有桌面剪贴板访问权
        return Err("Native clipboard is unavailable on mobile".to_owned());
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let mut clipboard =
            arboard::Clipboard::new().map_err(|_| "Native clipboard is unavailable".to_owned())?;
        let text = clipboard
            .get_text()
            .map_err(|_| "Native clipboard does not contain readable text".to_owned())?;
        validate_text(&text)?;
        Ok(text)
    }
}

pub fn write_text(text: &str) -> Result<(), String> {
    validate_text(text)?;
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        return Err("Native clipboard is unavailable on mobile".to_owned());
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let mut clipboard =
            arboard::Clipboard::new().map_err(|_| "Native clipboard is unavailable".to_owned())?;
        clipboard
            .set_text(text.to_owned())
            .map_err(|_| "Native clipboard rejected text".to_owned())
    }
}

fn validate_text(text: &str) -> Result<(), String> {
    if text.len() > MAX_TEXT_BYTES || text.contains('\0') {
        return Err("Clipboard text must be 0-65536 bytes and contain no NUL".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_text_is_bounded_and_nul_free() {
        assert!(validate_text("hello").is_ok());
        assert!(validate_text("").is_ok());
        assert!(validate_text("bad\0text").is_err());
        assert!(validate_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }
}

/// Volatile hashes prevent echo loops; contents are never persisted or logged.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct SyncCursor {
    pub local: String,
    pub remote: String,
}
impl SyncCursor {
    pub fn new(local: &str, remote: &str) -> Self {
        use sha2::Digest;
        let hash = |text: &str| format!("{:x}", sha2::Sha256::digest(text.as_bytes()));
        Self {
            local: hash(local),
            remote: hash(remote),
        }
    }
    pub fn direction(&self, next: &Self) -> i8 {
        if next.local == next.remote {
            0
        } else if self.local != next.local {
            1
        } else if self.remote != next.remote {
            -1
        } else {
            0
        }
    }
}
#[cfg(test)]
mod sync_tests {
    use super::SyncCursor;
    #[test]
    fn clipboard_sync_detects_changes_without_echo_and_local_wins_conflicts() {
        let previous = SyncCursor::new("a", "b");
        assert_eq!(previous.direction(&SyncCursor::new("a", "b")), 0);
        assert_eq!(previous.direction(&SyncCursor::new("c", "b")), 1);
        assert_eq!(previous.direction(&SyncCursor::new("a", "c")), -1);
        assert_eq!(previous.direction(&SyncCursor::new("c", "d")), 1);
        assert_eq!(previous.direction(&SyncCursor::new("c", "c")), 0);
    }
}
