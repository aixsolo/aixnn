//! Content-free errors for a single tool RPC. They never close other tools.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ToolFailure {
    PermissionDenied = 1,
    ScreenPermission = 2,
    DisplayUnavailable = 3,
    InvalidFrame = 4,
    ClipboardUnavailable = 5,
    ClipboardNoText = 6,
    ClipboardTooLarge = 7,
    Unsupported = 8,
}
impl ToolFailure {
    pub fn encode(self) -> Vec<u8> {
        vec![b'A', b'X', b'E', b'R', 1, self as u8]
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 6 || &bytes[..5] != b"AXER\x01" {
            return None;
        }
        Some(match bytes[5] {
            1 => Self::PermissionDenied,
            2 => Self::ScreenPermission,
            3 => Self::DisplayUnavailable,
            4 => Self::InvalidFrame,
            5 => Self::ClipboardUnavailable,
            6 => Self::ClipboardNoText,
            7 => Self::ClipboardTooLarge,
            8 => Self::Unsupported,
            _ => return None,
        })
    }
    pub fn message(self) -> &'static str {
        match self {
            Self::PermissionDenied => "The device owner has disabled this tool",
            Self::ScreenPermission => {
                "Screen recording permission is unavailable on the target device"
            }
            Self::DisplayUnavailable => {
                "The selected display is unavailable; refresh the display list"
            }
            Self::InvalidFrame => "The target could not produce a valid screen frame",
            Self::ClipboardUnavailable => "Native clipboard is temporarily unavailable",
            Self::ClipboardNoText => "Native clipboard does not contain readable text",
            Self::ClipboardTooLarge => "Clipboard text exceeds the supported text limit",
            Self::Unsupported => "This tool is not supported by the target device",
        }
    }
}
pub(crate) fn check(bytes: &[u8]) -> Result<(), String> {
    if let Some(error) = ToolFailure::decode(bytes) {
        return Err(error.message().into());
    }
    if bytes == b"permission-denied-v1" {
        return Err(ToolFailure::PermissionDenied.message().into());
    }
    if bytes == b"screen-capture-unavailable-v1" {
        return Err(ToolFailure::ScreenPermission.message().into());
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn errors_are_bounded_content_free_and_distinct() {
        for error in [
            ToolFailure::PermissionDenied,
            ToolFailure::ScreenPermission,
            ToolFailure::DisplayUnavailable,
            ToolFailure::InvalidFrame,
            ToolFailure::ClipboardUnavailable,
            ToolFailure::ClipboardNoText,
            ToolFailure::ClipboardTooLarge,
            ToolFailure::Unsupported,
        ] {
            assert_eq!(ToolFailure::decode(&error.encode()), Some(error));
            assert_eq!(check(&error.encode()), Err(error.message().to_owned()));
        }
        assert_eq!(ToolFailure::decode(b"AXER\x01\x00"), None);
        assert_eq!(ToolFailure::decode(b"AXER\x01\x01secret"), None);
        assert!(check(b"normal tool response").is_ok());
    }
}
