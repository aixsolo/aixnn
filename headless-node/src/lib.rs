//! Shared AIXNN device transport, relay validation, and headless CLI library.

/// Fresh desktop and CLI installs share the same account service.
pub const DEFAULT_CONTROL_PLANE: &str = "https://aixnn.com";

pub mod actions;
#[cfg(feature = "cli")]
pub mod cli;
pub mod ctun;
pub mod opaque_relay;
pub mod opaque_relay_ws;
pub mod signal;
pub mod ws_proxy;

// Use the desktop wire protocol, route checks and interface lifecycle verbatim.
#[cfg(all(feature = "cli", any(target_os = "linux", all(test, target_os = "macos"))))]
#[allow(dead_code)]
#[path = "../../tauri/src-tauri/src/turn.rs"]
mod turn;
#[cfg(all(feature = "cli", any(target_os = "linux", all(test, target_os = "macos"))))]
#[allow(dead_code)]
#[path = "../../tauri/src-tauri/src/virtual_lan.rs"]
mod virtual_lan;

pub mod orca_host;
