//! Remembered device codes are scoped to the control plane, account and device.
//! They are never stored in web storage or returned to the browser.
use crate::credential_vault::{Entry, Error};
use sha2::{Digest, Sha256};
fn entry(base: &str, account: &str, device: &str) -> Result<Entry, String> {
    let identity = format!("{base}\n{account}\n{device}");
    let name = format!("{:x}", Sha256::digest(identity.as_bytes()));
    Entry::new(
        &format!("{}.device-security-code", crate::build_identity::IDENTIFIER),
        &name,
    )
    .map_err(|_| "Device credential vault is unavailable".to_owned())
}
pub fn load(base: &str, account: &str, device: &str) -> Result<Option<String>, String> {
    match entry(base, account, device)?.get_password() {
        Ok(value) => Ok(Some(value)),
        Err(Error::NoEntry) => Ok(None),
        Err(_) => Err("Device credential vault is unavailable".into()),
    }
}
pub fn save(base: &str, account: &str, device: &str, code: &str) -> Result<(), String> {
    entry(base, account, device)?
        .set_password(code)
        .map_err(|_| "Unable to remember the device code securely".into())
}
pub fn forget(base: &str, account: &str, device: &str) -> Result<(), String> {
    match entry(base, account, device)?.delete_credential() {
        Ok(()) | Err(Error::NoEntry) => Ok(()),
        Err(_) => Err("Unable to remove the saved device code".into()),
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct RecentDevice {
    pub id: String,
    pub display_name: String,
    pub last_connected_at: chrono::DateTime<chrono::Utc>,
}
fn history_entry(base: &str, account: &str) -> Result<Entry, String> {
    let key = format!(
        "{:x}",
        Sha256::digest(format!("{base}\n{account}").as_bytes())
    );
    Entry::new(
        &format!("{}.recent-devices", crate::build_identity::IDENTIFIER),
        &key,
    )
    .map_err(|_| "Recent devices unavailable".into())
}
pub fn recent(base: &str, account: &str) -> Result<Vec<RecentDevice>, String> {
    match history_entry(base, account)?.get_password() {
        Ok(value) => serde_json::from_str(&value).map_err(|_| "Recent devices unavailable".into()),
        Err(Error::NoEntry) => Ok(Vec::new()),
        Err(_) => Err("Recent devices unavailable".into()),
    }
}
pub fn remove_recent(base: &str, account: &str, device: &str) -> Result<(), String> {
    let mut devices = recent(base, account)?;
    let count = devices.len();
    devices.retain(|item| item.id != device);
    if devices.len() != count {
        history_entry(base, account)?
            .set_password(&serde_json::to_string(&devices).map_err(|_| "Recent devices unavailable")?)
            .map_err(|_| "Unable to remove recent device")?;
    }
    Ok(())
}
pub fn record(base: &str, account: &str, device: &str, name: &str) -> Result<(), String> {
    let mut devices = recent(base, account)?;
    devices.retain(|item| item.id != device);
    devices.insert(
        0,
        RecentDevice {
            id: device.into(),
            display_name: name.into(),
            last_connected_at: chrono::Utc::now(),
        },
    );
    devices.truncate(100);
    history_entry(base, account)?
        .set_password(&serde_json::to_string(&devices).map_err(|_| "Recent devices unavailable")?)
        .map_err(|_| "Unable to remember device".into())
}
