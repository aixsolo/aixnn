//! macOS can require new authorization after an app update. Show the window
//! first and only allow Keychain UI in response to a main-window user action.
use crate::{account_session, child_process_guard, installation_identity, local_state};
use security_framework::os::macos::keychain::SecKeychain;
use std::{path::PathBuf, sync::Mutex};
use tauri::Manager;

#[derive(Default)]
struct Startup {
    checked: bool,
    ready: bool,
}

impl Startup {
    fn attempt(
        &mut self,
        interactive: bool,
        start: impl FnOnce() -> Result<(), &'static str>,
    ) -> &'static str {
        if self.ready {
            return "ready";
        }
        if !interactive && self.checked {
            return "locked";
        }
        self.checked = true;
        match start() {
            Ok(()) => {
                self.ready = true;
                "ready"
            }
            Err(reason) => reason,
        }
    }
}

// The Security framework setting is process-wide. Serialize the short reads
// and let the framework restore interaction on all return paths. Never hold
// this guard across network operations or an await.
pub(crate) fn silent<T>(read: impl FnOnce() -> T) -> Option<T> {
    static PROBE: Mutex<()> = Mutex::new(());
    let _lock = PROBE.lock().ok()?;
    let _guard = if SecKeychain::user_interaction_allowed().ok()? {
        Some(SecKeychain::disable_user_interaction().ok()?)
    } else {
        None
    };
    Some(read())
}

pub(super) struct PendingAccount(pub(super) crate::ControlPlaneState);

fn restore_account(
    app: &tauri::AppHandle,
    interactive: bool,
) -> Result<crate::ControlPlaneState, &'static str> {
    if let Some(account) = app.try_state::<PendingAccount>() {
        return Ok(account.0.clone());
    }
    let read = || {
        account_session::load()
            .map(crate::ControlPlaneClient::from_saved_session)
            .map_err(|_| "locked")
    };
    let client = if interactive {
        read()?
    } else {
        silent(read).ok_or("locked")??
    };
    let state = crate::ControlPlaneState(std::sync::Arc::new(tokio::sync::Mutex::new(client)));
    app.manage(PendingAccount(state.clone()));
    Ok(state)
}

fn read_startup_identity(
    data: &std::path::Path,
    interactive: bool,
) -> Result<Option<installation_identity::InstallationIdentity>, &'static str> {
    let persistence = local_state::LocalStateStore::at_app_data_dir(data.to_owned())
        .map_err(|_| "unavailable")?;
    let id = match persistence.existing_device_id() {
        Ok(id) if id.len() == 12 && id.bytes().all(|b| b.is_ascii_digit()) => Some(id),
        Ok(_) | Err(local_state::LocalStateError::NotInitialized) if interactive => None,
        Ok(_) | Err(local_state::LocalStateError::NotInitialized) => return Err("locked"),
        Err(_) => return Err("unavailable"),
    };
    let read = || {
        if let Some(device_id) = id {
            let proof = installation_identity::existing_proof(&device_id).map_err(|_| "locked")?;
            Ok(Some(installation_identity::InstallationIdentity {
                device_id,
                proof,
                is_new_install: false,
            }))
        } else {
            Ok(None)
        }
    };
    if interactive {
        read()
    } else {
        silent(read).ok_or("locked")?
    }
}

fn initialize(
    app: &tauri::AppHandle,
    data: PathBuf,
    interactive: bool,
) -> Result<(), &'static str> {
    let account = restore_account(app, interactive)?;
    let identity = read_startup_identity(&data, interactive)?;
    let (state, identity) = if let Some(identity) = identity {
        let store = local_state::LocalStateStore::at_app_data_dir(data.clone())
            .map_err(|_| "unavailable")?;
        crate::load_device_policy(data.clone(), store, identity).map_err(|_| "unavailable")?
    } else {
        // First run, migration or recovery via the original Keychain index.
        // No provisioning, migration or credential writes in a silent probe.
        crate::bootstrap_local_state(data.clone()).map_err(|_| "locked")?
    };
    if child_process_guard::is_app_shutting_down() {
        return Err("unavailable");
    }
    {
        let mut client = account.0.blocking_lock();
        client.set_local_device_id(identity.device_id.clone());
        client.reuse_startup_identity(identity);
    }
    crate::start_device_services(app, data, state, account).map_err(|_| "unavailable")
}

pub(super) fn start(app: &tauri::AppHandle, interactive: bool) -> &'static str {
    static STARTUP: Mutex<Startup> = Mutex::new(Startup {
        checked: false,
        ready: false,
    });
    let Ok(mut gate) = STARTUP.lock() else {
        return "unavailable";
    };
    let result = gate.attempt(interactive, || {
        let data = app.path().app_data_dir().map_err(|_| "unavailable")?;
        initialize(app, data, interactive)
    });
    if result == "locked" && app.try_state::<PendingAccount>().is_some() {
        "account_ready"
    } else {
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_unlock_only_retries_on_another_user_action() {
        let mut state = Startup::default();
        assert_eq!(state.attempt(false, || Err("locked")), "locked");
        assert_eq!(
            state.attempt(false, || panic!("duplicate background read")),
            "locked"
        );
        assert_eq!(state.attempt(true, || Err("locked")), "locked");
        assert_eq!(
            state.attempt(false, || panic!("background retry")),
            "locked"
        );
        assert_eq!(state.attempt(true, || Ok(())), "ready");
        assert_eq!(
            state.attempt(true, || panic!("duplicate service startup")),
            "ready"
        );
    }

    #[test]
    fn silent_restore_starts_services_once() {
        let mut state = Startup::default();
        assert_eq!(state.attempt(false, || Ok(())), "ready");
        assert_eq!(state.attempt(false, || panic!("remount")), "ready");
    }

    #[test]
    fn fresh_silent_launch_never_provisions_an_identity() {
        let path = std::env::temp_dir().join(format!("aixnn-startup-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        assert!(matches!(read_startup_identity(&path, false), Err("locked")));
        assert!(matches!(
            local_state::LocalStateStore::at_app_data_dir(path.clone())
                .unwrap()
                .existing_device_id(),
            Err(local_state::LocalStateError::NotInitialized)
        ));
        std::fs::remove_dir_all(path).unwrap();
    }
}
