//! Device metadata stays local until an authenticated device connection requests it.
use serde_json::{json, Value};
use std::{
    net::IpAddr,
    sync::Mutex,
};
static PUBLIC_IP: Mutex<Option<IpAddr>> = Mutex::new(None);
pub fn observe_public_ip(ip: IpAddr) {
    if is_public(ip) {
        if let Ok(mut value) = PUBLIC_IP.lock() {
            *value = Some(ip);
        }
    }
}
fn refresh_public_ip() {
    use std::time::{Duration, Instant};
    static LAST_PROBE: Mutex<Option<Instant>> = Mutex::new(None);
    let Ok(mut last) = LAST_PROBE.lock() else {
        return;
    };
    if last.is_some_and(|at| at.elapsed() < Duration::from_secs(60)) {
        return;
    }
    *last = Some(Instant::now());
    std::thread::spawn(|| {
        use std::net::{ToSocketAddrs, UdpSocket};
        // Cloudflare documents this public STUN service at:
        // https://developers.cloudflare.com/realtime/turn/
        let server = std::env::var("AIXNN_STUN_SERVER")
            .unwrap_or_else(|_| "stun.cloudflare.com:3478".into());
        let result = server
            .to_socket_addrs()
            .ok()
            .and_then(|mut addresses| addresses.find(|address| address.is_ipv4()))
            .and_then(|address| {
                let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
                crate::stun_probe::discover(&socket, address)
                    .ok()
                    .map(|address| address.ip())
            });
        if let Ok(mut value) = PUBLIC_IP.lock() {
            *value = result.filter(|ip| is_public(*ip));
        }
    });
}
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && ip.octets()[0] != 0
                && !(ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1]))
        }
        IpAddr::V6(ip) => {
            !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && (ip.segments()[0] & 0xe000) == 0x2000
        }
    }
}
/// Filters out empty or generic loopback hostnames (e.g. `localhost` inside Android sandboxes).
fn is_generic_hostname(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.is_empty()
        || matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "localhost" | "localhost.localdomain" | "localhost6" | "localhost6.localdomain6"
        )
}

/// Validates and trims a candidate device display label before using it as hostname.
fn clean_device_label(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if is_generic_hostname(trimmed)
        || trimmed.chars().count() > 120
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Chooses the best user-facing Android device name from system properties.
/// Prefers user-customized `persist.sys.device_name`, then marketing/model names,
/// so Android devices never register as `localhost`.
#[cfg(any(target_os = "android", test))]
fn select_android_device_name(
    persist_name: Option<&str>,
    market_name: Option<&str>,
    model: Option<&str>,
    manufacturer: Option<&str>,
    device: Option<&str>,
) -> String {
    if let Some(name) = clean_device_label(persist_name) {
        return name;
    }
    if let Some(name) = clean_device_label(market_name) {
        return name;
    }
    if let Some(model_name) = clean_device_label(model) {
        if let Some(mfr) = clean_device_label(manufacturer) {
            let model_lower = model_name.to_ascii_lowercase();
            let mfr_lower = mfr.to_ascii_lowercase();
            // Prefix compact hardware model codes (no whitespace, e.g. `SM-S928B`)
            // with manufacturer while leaving descriptive names like `Pixel 8 Pro` intact.
            if !model_name.contains(' ') && !model_lower.starts_with(&mfr_lower) {
                return format!("{mfr} {model_name}");
            }
        }
        return model_name;
    }
    if let Some(dev) = clean_device_label(device) {
        return dev;
    }
    "Android Device".into()
}

/// Reads an Android system property via `/system/bin/getprop`, avoiding `settings get`
/// which requires privileged `INTERACT_ACROSS_USERS` inside `untrusted_app` sandboxes.
#[cfg(target_os = "android")]
fn read_android_prop(key: &str) -> Option<String> {
    let output = std::process::Command::new("/system/bin/getprop")
        .arg(key)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout)
        .ok()
        .and_then(|value| clean_device_label(Some(&value)))
}

/// Reads a hardware model identifier on iOS when `gethostname()` returns a generic name.
#[cfg(target_os = "ios")]
fn read_ios_device_name() -> Option<String> {
    for key in [c"hw.machine", c"hw.model"] {
        let mut buf = [0u8; 64];
        let mut len = buf.len();
        let rc = unsafe {
            libc::sysctlbyname(
                key.as_ptr(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 && len > 0 {
            let end = buf[..len.min(buf.len())]
                .iter()
                .position(|b| *b == 0)
                .unwrap_or(len.min(buf.len()));
            if let Some(clean) = std::str::from_utf8(&buf[..end])
                .ok()
                .and_then(|value| clean_device_label(Some(value)))
            {
                return Some(clean);
            }
        }
    }
    None
}

pub fn hostname() -> String {
    let env = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .and_then(|value| clean_device_label(Some(&value)));
    if let Some(name) = env {
        return name;
    }
    #[cfg(target_os = "android")]
    {
        // Android sandboxes report `localhost` from gethostname(); resolve the real model name instead.
        let persist = read_android_prop("persist.sys.device_name");
        let market = read_android_prop("ro.product.marketname");
        let model = read_android_prop("ro.product.model");
        let manufacturer = read_android_prop("ro.product.manufacturer");
        let device = read_android_prop("ro.product.device");
        return select_android_device_name(
            persist.as_deref(),
            market.as_deref(),
            model.as_deref(),
            manufacturer.as_deref(),
            device.as_deref(),
        );
    }
    #[cfg(all(unix, not(target_os = "android")))]
    {
        let mut bytes = [0u8; 256];
        if unsafe { libc::gethostname(bytes.as_mut_ptr().cast(), bytes.len()) } == 0 {
            let end = bytes
                .iter()
                .position(|value| *value == 0)
                .unwrap_or(bytes.len());
            if let Some(name) = clean_device_label(Some(&String::from_utf8_lossy(&bytes[..end]))) {
                return name;
            }
        }
        #[cfg(target_os = "ios")]
        return read_ios_device_name().unwrap_or_else(|| "iOS Device".into());
    }
    #[cfg(not(target_os = "android"))]
    {
        "Device".into()
    }
}
fn alias_entry() -> Result<crate::credential_vault::Entry, String> {
    crate::credential_vault::Entry::new(
        &format!("{}.device-information", crate::build_identity::IDENTIFIER),
        "alias",
    )
    .map_err(|error| error.to_string())
}
fn read_alias() -> String {
    let read = || alias_entry().and_then(|entry| entry.get_password().map_err(|error| error.to_string())).unwrap_or_default();
    #[cfg(target_os = "macos")]
    return crate::mac_startup::silent(read).unwrap_or_default();
    #[cfg(not(target_os = "macos"))]
    read()
}

pub fn set_alias(alias: &str) -> Result<(), String> {
    let alias = alias.trim();
    if !valid_alias(alias) {
        return Err("Alias must be at most 80 characters without control characters".into());
    }
    // Serialize vault changes separately from the summary reader.
    static ALIAS_WRITE: Mutex<()> = Mutex::new(());
    let _write = ALIAS_WRITE
        .lock()
        .map_err(|_| "Alias storage unavailable")?;
    let entry = alias_entry()?;
    if alias.is_empty() {
        match entry.delete_credential() {
            Ok(()) | Err(crate::credential_vault::Error::NoEntry) => Ok(()),
            Err(error) => Err(error.to_string()),
        }
    } else {
        entry.set_password(alias).map_err(|error| error.to_string())
    }?;
    Ok(())
}

fn valid_alias(alias: &str) -> bool {
    alias.chars().count() <= 80 && !alias.chars().any(char::is_control)
}
pub fn snapshot() -> Value {
    refresh_public_ip();
    let mut addresses = get_if_addrs::get_if_addrs().unwrap_or_default().into_iter().map(|interface| {
        let ip = interface.ip();
        json!({"interface":interface.name,"ip":ip.to_string(),"scope":if ip.is_loopback() {"loopback"} else if is_public(ip) {"public"} else {"local"}})
    }).collect::<Vec<_>>();
    addresses.sort_by_key(|value| format!("{}:{}", value["interface"], value["ip"]));
    addresses.dedup();
    let mut public_ips = addresses
        .iter()
        .filter(|value| value["scope"] == "public")
        .filter_map(|value| value["ip"].as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    if let Some(ip) = PUBLIC_IP.lock().ok().and_then(|value| *value) {
        public_ips.push(ip.to_string());
    }
    public_ips.sort();
    public_ips.dedup();
    json!({"permissions":{"desktop":false,"clipboard":false,"files":false,"ssh":false},"name":hostname(),"alias":read_alias(),"os":std::env::consts::OS,"architecture":std::env::consts::ARCH,"addresses":addresses,"public_ips":public_ips})
}
#[cfg(test)]
mod tests {
    #[test]
    fn public_addresses_exclude_private_virtual_and_loopback() {
        for value in [
            "127.0.0.1",
            "192.168.1.1",
            "100.64.0.10",
            "::1",
            "fd7a:115c:a1e0::1",
            "fe80::1",
        ] {
            assert!(!super::is_public(value.parse().unwrap()));
        }
        for value in ["8.8.8.8", "2606:4700:4700::1111"] {
            assert!(super::is_public(value.parse().unwrap()));
        }
    }

    #[test]
    fn generic_hostnames_and_android_device_names_resolve_cleanly() {
        assert!(super::is_generic_hostname(""));
        assert!(super::is_generic_hostname(" localhost "));
        assert!(super::is_generic_hostname("LOCALHOST.LOCALDOMAIN"));
        assert!(!super::is_generic_hostname("Pixel 8 Pro"));

        assert_eq!(
            super::select_android_device_name(
                Some("My Phone"),
                Some("Marketing"),
                Some("Pixel 8 Pro"),
                Some("Google"),
                Some("husky"),
            ),
            "My Phone"
        );
        assert_eq!(
            super::select_android_device_name(
                Some("localhost"),
                Some(""),
                Some("Pixel 8 Pro"),
                Some("Google"),
                Some("husky"),
            ),
            "Pixel 8 Pro"
        );
        assert_eq!(
            super::select_android_device_name(
                None,
                None,
                Some("SM-S928B"),
                Some("Samsung"),
                Some("e3q"),
            ),
            "Samsung SM-S928B"
        );
        assert_eq!(
            super::select_android_device_name(
                None,
                None,
                Some("localhost"),
                Some("Google"),
                None,
            ),
            "Android Device"
        );
    }
}
