//! Shared workspace filename validation rules for device file transfers.
//!
//! Retained from the retired AgentMesh module so `headless-node/src/cli/files.rs`
//! and `tauri/src-tauri/src/device_files.rs` continue sharing identical path-component
//! safety guards across platforms.

/// Prefix reserved for internal atomic staging directories/files inside a workspace.
pub const PRIVATE_WORKSPACE_PREFIX: &str = ".aixnn-transfer-";

/// Validates a single path segment (file or directory name) against traversal,
/// control characters, internal staging prefixes, and Windows reserved device names.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.starts_with(PRIVATE_WORKSPACE_PREFIX)
        && !name.ends_with(['.', ' '])
        && !name.chars().any(|c| {
            c.is_control() || matches!(c, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
        })
        && !matches!(
            name.split('.')
                .next()
                .unwrap_or("")
                .trim_end_matches(' ')
                .to_ascii_uppercase()
                .as_str(),
            "CON"
                | "CONIN$"
                | "CONOUT$"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "COM¹"
                | "COM²"
                | "COM³"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
                | "LPT¹"
                | "LPT²"
                | "LPT³"
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_name_rejects_traversal_reserved_and_private_names() {
        assert!(valid_name("report.txt"));
        assert!(!valid_name(""));
        assert!(!valid_name("."));
        assert!(!valid_name(".."));
        assert!(!valid_name("sub/file.txt"));
        assert!(!valid_name("CON.txt"));
        assert!(!valid_name("file."));
        assert!(!valid_name(".aixnn-transfer-staging"));
    }
}
