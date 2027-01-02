//! Private, metadata-only control-plane directory.
//!
//! Entries are not credentials and never imply health or reachability.  The
//! directory keeps official and user-managed nodes separate so an imported
//! custom entry cannot replace a trusted seed.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs, io::Write, path::PathBuf, sync::Mutex};

const SCHEMA_VERSION: u32 = 1;
const FILE_NAME: &str = "control-plane-directory.json";
const MAX_ENTRIES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeSource {
    Official,
    Custom,
    Unverified,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeEntry {
    pub id: String,
    pub origin: String,
    pub display_name: String,
    pub environment: String,
    pub region: String,
    pub source: NodeSource,
    pub public_key_pin: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    schema_version: u32,
    entries: Vec<NodeEntry>,
    checksum: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NodeDirectoryError {
    #[error("node directory is unavailable")]
    Io,
    #[error("node directory is corrupt or has been modified")]
    Corrupt,
    #[error("node directory is full")]
    Full,
    #[error("invalid node entry")]
    InvalidEntry,
    #[error("local confirmation is required")]
    LocalConfirmationRequired,
    #[error("official entries cannot be changed by custom management")]
    OfficialEntry,
}

pub struct NodeDirectoryStore {
    path: PathBuf,
    entries: Mutex<Vec<NodeEntry>>,
}

impl NodeDirectoryStore {
    pub fn at_app_data_dir(app_data_dir: PathBuf) -> Result<Self, NodeDirectoryError> {
        fs::create_dir_all(&app_data_dir).map_err(|_| NodeDirectoryError::Io)?;
        set_private_dir(&app_data_dir)?;
        let path = app_data_dir.join(FILE_NAME);
        let entries = if path.exists() {
            load(&path)?
        } else {
            Vec::new()
        };
        Ok(Self {
            path,
            entries: Mutex::new(entries),
        })
    }

    pub fn list(&self) -> Result<Vec<NodeEntry>, NodeDirectoryError> {
        self.entries
            .lock()
            .map(|entries| entries.clone())
            .map_err(|_| NodeDirectoryError::Io)
    }

    pub fn add_custom(
        &self,
        mut entry: NodeEntry,
        locally_confirmed: bool,
    ) -> Result<NodeEntry, NodeDirectoryError> {
        if !locally_confirmed {
            return Err(NodeDirectoryError::LocalConfirmationRequired);
        }
        entry.source = NodeSource::Custom;
        validate(&entry)?;
        let mut entries = self.entries.lock().map_err(|_| NodeDirectoryError::Io)?;
        if let Some(existing) = entries.iter_mut().find(|existing| existing.id == entry.id) {
            if existing.source == NodeSource::Official {
                return Err(NodeDirectoryError::OfficialEntry);
            }
            *existing = entry.clone();
        } else {
            if entries.len() >= MAX_ENTRIES {
                return Err(NodeDirectoryError::Full);
            }
            entries.push(entry.clone());
        }
        save(&self.path, &entries)?;
        Ok(entry)
    }

    pub fn remove_custom(
        &self,
        id: &str,
        locally_confirmed: bool,
    ) -> Result<(), NodeDirectoryError> {
        if !locally_confirmed {
            return Err(NodeDirectoryError::LocalConfirmationRequired);
        }
        let mut entries = self.entries.lock().map_err(|_| NodeDirectoryError::Io)?;
        let Some(index) = entries.iter().position(|entry| entry.id == id) else {
            return Err(NodeDirectoryError::InvalidEntry);
        };
        if entries[index].source == NodeSource::Official {
            return Err(NodeDirectoryError::OfficialEntry);
        }
        entries.remove(index);
        save(&self.path, &entries)
    }
}

pub fn validate(entry: &NodeEntry) -> Result<(), NodeDirectoryError> {
    if !safe_token(&entry.id, 1, 80)
        || !safe_label(&entry.display_name, 160)
        || !safe_label(&entry.environment, 40)
        || !safe_label(&entry.region, 80)
        || !safe_origin(&entry.origin)
        || entry
            .public_key_pin
            .as_deref()
            .is_some_and(|pin| pin.len() != 64 || !pin.bytes().all(|byte| byte.is_ascii_hexdigit()))
        || entry
            .expires_at
            .is_some_and(|expires| expires <= Utc::now())
    {
        return Err(NodeDirectoryError::InvalidEntry);
    }
    Ok(())
}

fn load(path: &PathBuf) -> Result<Vec<NodeEntry>, NodeDirectoryError> {
    ensure_private_file(path)?;
    let bytes = fs::read(path).map_err(|_| NodeDirectoryError::Io)?;
    let envelope: Envelope =
        serde_json::from_slice(&bytes).map_err(|_| NodeDirectoryError::Corrupt)?;
    if envelope.schema_version != SCHEMA_VERSION
        || envelope.entries.len() > MAX_ENTRIES
        || envelope.checksum != checksum(&envelope.entries)?
    {
        return Err(NodeDirectoryError::Corrupt);
    }
    for entry in &envelope.entries {
        validate(entry)?;
    }
    Ok(envelope.entries)
}

fn save(path: &PathBuf, entries: &[NodeEntry]) -> Result<(), NodeDirectoryError> {
    let envelope = Envelope {
        schema_version: SCHEMA_VERSION,
        entries: entries.to_vec(),
        checksum: checksum(entries)?,
    };
    let encoded = serde_json::to_vec_pretty(&envelope).map_err(|_| NodeDirectoryError::Corrupt)?;
    let temporary = path.with_extension(format!("json.{}.tmp", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|_| NodeDirectoryError::Io)?;
    set_private_file(&file)?;
    if file.write_all(&encoded).is_err() || file.sync_all().is_err() {
        let _ = fs::remove_file(&temporary);
        return Err(NodeDirectoryError::Io);
    }
    fs::rename(&temporary, path).map_err(|_| NodeDirectoryError::Io)
}

fn checksum(entries: &[NodeEntry]) -> Result<String, NodeDirectoryError> {
    let bytes = serde_json::to_vec(entries).map_err(|_| NodeDirectoryError::Corrupt)?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn safe_token(value: &str, min: usize, max: usize) -> bool {
    value.len() >= min
        && value.len() <= max
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
}

fn safe_label(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && !value
            .chars()
            .any(|character| character == '\0' || character == '\n' || character == '\r')
}

fn safe_origin(value: &str) -> bool {
    if value.len() > 512 || value.chars().any(char::is_whitespace) {
        return false;
    }
    let Some(authority) = value
        .strip_prefix("https://")
        .and_then(|rest| rest.split('/').next())
    else {
        return false;
    };
    !authority.is_empty()
        && !authority.contains('@')
        && authority.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | ':')
        })
}

fn set_private_dir(path: &PathBuf) -> Result<(), NodeDirectoryError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|_| NodeDirectoryError::Io)?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn ensure_private_file(path: &PathBuf) -> Result<(), NodeDirectoryError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)
            .map_err(|_| NodeDirectoryError::Io)?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(NodeDirectoryError::Corrupt);
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn set_private_file(file: &fs::File) -> Result<(), NodeDirectoryError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| NodeDirectoryError::Io)?;
    }
    #[cfg(not(unix))]
    let _ = file;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str) -> NodeEntry {
        NodeEntry {
            id: id.into(),
            origin: "https://control.example".into(),
            display_name: "Control".into(),
            environment: "production".into(),
            region: "us".into(),
            source: NodeSource::Custom,
            public_key_pin: None,
            expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
        }
    }

    #[test]
    fn custom_nodes_require_confirmation_and_are_persistent() {
        let path = std::env::temp_dir().join(format!("aixnn-node-dir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        let store = NodeDirectoryStore::at_app_data_dir(path.clone()).unwrap();
        assert_eq!(
            store.add_custom(entry("node-1"), false),
            Err(NodeDirectoryError::LocalConfirmationRequired)
        );
        store.add_custom(entry("node-1"), true).unwrap();
        assert_eq!(store.list().unwrap().len(), 1);
        let restored = NodeDirectoryStore::at_app_data_dir(path.clone()).unwrap();
        assert_eq!(restored.list().unwrap()[0].id, "node-1");
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn arbitrary_or_expired_origins_are_rejected() {
        let mut value = entry("node-2");
        value.origin = "https://user:pass@example".into();
        assert_eq!(validate(&value), Err(NodeDirectoryError::InvalidEntry));
        value.origin = "https://example".into();
        value.expires_at = Some(Utc::now() - chrono::Duration::seconds(1));
        assert_eq!(validate(&value), Err(NodeDirectoryError::InvalidEntry));
    }
}
