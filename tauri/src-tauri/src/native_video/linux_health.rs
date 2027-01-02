//! Only fixed classifications cross CTUN. Never export paths, user names,
//! driver messages, package-manager output or executable command strings.
#[cfg(target_os = "linux")]
use std::sync::{Condvar, Mutex};
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, serde::Serialize)]
pub(crate) struct Health {
    pub status: &'static str,
    pub family: &'static str,
    pub elements: u32,
    pub gpu: &'static str,
}

fn family(release: &str) -> &'static str {
    let mut ids = release
        .lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(key, _)| matches!(*key, "ID" | "ID_LIKE"))
        .flat_map(|(_, value)| value.trim_matches(['"', '\'']).split_whitespace());
    ids.find_map(|id| match id {
        "debian" | "ubuntu" => Some("deb"),
        "fedora" => Some("fedora"),
        "arch" | "archlinux" => Some("arch"),
        _ => None,
    })
    .unwrap_or("other")
}

fn classify(mask: i32, gpu: &'static str, family: &'static str) -> Health {
    let status = match mask {
        -1 => "runtime",
        n if n < 0 => "incompatible",
        n if n & 15 != 15 => "plugins",
        n if n & 0x1f0 != 0 => "detected",
        _ if gpu == "denied" => "permission",
        _ if gpu == "absent" => "no_device",
        _ => "no_encoder",
    };
    Health {
        status,
        family,
        elements: mask.max(0) as u32,
        gpu,
    }
}

#[cfg(target_os = "linux")]
fn gpu_access() -> &'static str {
    use std::os::unix::ffi::OsStrExt;
    let mut state = "absent";
    for (dir, prefix) in [
        ("/dev/dri", "renderD"),
        ("/dev", "nvidia"),
        ("/dev", "video"),
    ] {
        let list = match std::fs::read_dir(dir) {
            Ok(list) => list,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    state = "denied"
                }
                continue;
            }
        };
        for entry in list.flatten() {
            let name = entry.file_name();
            let Some(id) = name.to_str().and_then(|s| s.strip_prefix(prefix)) else {
                continue;
            };
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(path) = std::ffi::CString::new(entry.path().as_os_str().as_bytes()) else {
                continue;
            };
            if unsafe { libc::access(path.as_ptr(), libc::R_OK | libc::W_OK) } == 0 {
                // A video node may be just a webcam, not a GPU.
                if prefix != "video" {
                    return "accessible";
                }
                if state == "absent" {
                    state = "unknown"
                }
            } else if prefix != "video"
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::PermissionDenied
            {
                state = "denied";
            }
        }
    }
    state
}

// A slow plugin scanner must never stall CTUN keepalives or start a new
// scanner for every connected viewer.
#[cfg(target_os = "linux")]
pub(crate) fn check(force: bool) -> Health {
    extern "C" {
        fn ax_gst_probe(refresh: i32) -> i32;
    }
    #[derive(Default)]
    struct Cache {
        value: Option<(Instant, Health)>,
        busy: bool,
    }
    static CACHE: Mutex<Cache> = Mutex::new(Cache {
        value: None,
        busy: false,
    });
    static READY: Condvar = Condvar::new();
    let pending = Health {
        status: "checking",
        elements: 0,
        family: "other",
        gpu: "unknown",
    };
    let Ok(mut guard) = CACHE.lock() else {
        return pending;
    };
    if let Some((time, report)) = guard.value {
        let ttl = if force {
            1
        } else if report.status == "detected" {
            60
        } else {
            10
        };
        if time.elapsed() < Duration::from_secs(ttl) {
            return report;
        }
    }
    if !guard.busy {
        guard.busy = true;
        let refresh = force
            || guard
                .value
                .is_some_and(|(_, report)| report.status != "detected");
        let worker = std::thread::Builder::new()
            .name("gst-preflight".into())
            .spawn(move || {
                let release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
                let mask = unsafe { ax_gst_probe(refresh as i32) };
                let report = classify(mask, gpu_access(), family(&release));
                if let Ok(mut cache) = CACHE.lock() {
                    cache.value = Some((Instant::now(), report));
                    cache.busy = false;
                    READY.notify_all();
                }
            });
        if worker.is_err() {
            guard.busy = false;
            return pending;
        }
    }
    let delay = Duration::from_millis(if force { 1200 } else { 180 });
    let Ok((cache, _)) = READY.wait_timeout_while(guard, delay, |c| c.busy) else {
        return pending;
    };
    cache.value.map_or(pending, |(_, report)| report)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn distinguishes_missing_components_and_device_failures() {
        for (mask, gpu, status) in [
            (-1, "unknown", "runtime"),
            (-2, "unknown", "incompatible"),
            (7, "accessible", "plugins"),
            (15, "denied", "permission"),
            (15, "absent", "no_device"),
            (15, "accessible", "no_encoder"),
            (31, "accessible", "detected"),
            (271, "absent", "detected"),
        ] {
            assert_eq!(classify(mask, gpu, "deb").status, status);
        }
    }
    #[test]
    fn package_families_are_allowlisted() {
        assert_eq!(family("ID=linuxmint\nID_LIKE=\"ubuntu debian\""), "deb");
        assert_eq!(family("ID=arch"), "arch");
        assert_eq!(family("ID=fedora"), "fedora");
        assert_eq!(family("NAME=ubuntu\nID=unknown"), "other");
    }
}
