//! Account bearers are persisted only in the platform credential vault.
use chrono::{DateTime, Utc};
use crate::credential_vault::{Entry, Error};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub(crate) struct SavedSession {
    pub base_url: String,
    pub access_token: String,
    pub account_id: String,
    pub email: Option<String>,
    pub expires_at: DateTime<Utc>,
}

impl SavedSession {
    pub fn is_valid_at(&self, now: DateTime<Utc>) -> bool {
        self.expires_at > now
            && self.access_token.len() == 43
            && self
                .access_token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && self.account_id.len() == 36
            && self.account_id.bytes().enumerate().all(|(index, b)| {
                if [8, 13, 18, 23].contains(&index) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
    }
}

fn entry() -> Result<Entry, String> {
    Entry::new(
        &format!("{}.account-session", crate::build_identity::IDENTIFIER),
        "active-v1",
    )
    .map_err(|_| "Saved sign-in credential vault is unavailable".to_owned())
}

pub(crate) fn load() -> Result<Option<SavedSession>, String> {
    match entry()?.get_password() {
        Ok(value) => serde_json::from_str(&value)
            .map(Some)
            .map_err(|_| "Saved sign-in is invalid; sign in again".to_owned()),
        Err(Error::NoEntry) => Ok(None),
        Err(_) => Err("Saved sign-in credential vault is unavailable".to_owned()),
    }
}
pub(crate) fn save(session: &SavedSession) -> Result<(), String> {
    let value =
        serde_json::to_string(session).map_err(|_| "Unable to save sign-in securely".to_owned())?;
    entry()?
        .set_password(&value)
        .map_err(|_| "Unable to save sign-in securely in the credential vault".to_owned())
}
pub(crate) fn delete() -> Result<(), String> {
    match entry()?.delete_credential() {
        Ok(()) | Err(Error::NoEntry) => Ok(()),
        Err(_) => Err("Unable to remove saved sign-in from the credential vault".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restoring_never_extends_expiry_and_rejects_invalid_credentials() {
        let now = Utc::now();
        let mut session = SavedSession {
            base_url: "https://aixnn.com/".into(),
            access_token: "a".repeat(43),
            account_id: "11111111-1111-4111-8111-111111111111".into(),
            email: None,
            expires_at: now + chrono::Duration::days(30),
        };
        let serialized = serde_json::to_string(&session).unwrap();
        let restored: SavedSession = serde_json::from_str(&serialized).unwrap();
        assert_eq!(restored.expires_at, session.expires_at);
        assert!(restored.is_valid_at(now));
        assert!(!restored.is_valid_at(now + chrono::Duration::days(30)));
        session.access_token = "untrusted\r\nheader".into();
        assert!(!session.is_valid_at(now));
    }
}
