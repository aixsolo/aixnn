//! Virtual-device adapters and user-reviewed official driver setup. No automatic elevation.
//! BetterDisplay CLI: https://betterdisplay.pro/guide/integration/cli-examples/
//! XRandR: https://www.x.org/releases/X11R7.5/doc/man/man1/xrandr.1.html
//! USB/IP: https://www.kernel.org/doc/html/latest/usb/usbip_protocol.html
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
#[cfg(any(target_os = "windows", test))]
#[path = "system_devices_windows_installer.rs"]
mod windows_usb_installer;
#[derive(Clone, Debug, Serialize)]
pub struct DriverCapability {
    pub available: bool,
    pub backend: String,
    pub detail: String,
    pub installed: bool,
    pub status: String,
    pub install_action: Option<String>,
    pub install_mode: Option<String>,
    pub setup_action: Option<String>,
}
#[derive(Clone, Debug, Serialize)]
pub struct SystemDeviceEndpoint {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub owned: bool,
}
#[derive(Clone, Debug, Serialize)]
pub struct SystemDeviceInventory {
    pub platform: String,
    pub virtual_display: DriverCapability,
    pub virtual_microphone: DriverCapability,
    pub remote_usb: DriverCapability,
    pub endpoints: Vec<SystemDeviceEndpoint>,
    pub notice: Option<String>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum SystemDeviceAction {
    InstallVirtualDisplay {},
    InstallVirtualMicrophone {},
    InstallRemoteUsb {},
    OpenVirtualDisplay {},
    OpenVirtualMicrophone {},
    #[serde(rename = "create_virtual_display")]
    Create,
    #[serde(rename = "remove_virtual_display")]
    Remove {
        id: String,
    },
    #[serde(rename = "extend_virtual_display")]
    Extend {
        id: String,
    },
}
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalMediaPanel {
    #[cfg(target_os = "macos")]
    ScreenCapture,
    #[cfg(target_os = "macos")]
    Accessibility,
    Display,
    Sound,
}

pub fn open_media_settings(panel: LocalMediaPanel) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let url = match panel {
            LocalMediaPanel::ScreenCapture => "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture",
            LocalMediaPanel::Accessibility => "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility",
            LocalMediaPanel::Display => {
                "x-apple.systempreferences:com.apple.Displays-Settings.extension"
            }
            LocalMediaPanel::Sound => {
                "x-apple.systempreferences:com.apple.Sound-Settings.extension"
            }
        };
        run(Path::new("/usr/bin/open"), &[url])?;
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    {
        return open_windows_target(match panel {
            LocalMediaPanel::Display => WindowsSetupTarget::DisplaySettings,
            LocalMediaPanel::Sound => WindowsSetupTarget::AudioSettings,
        });
    }
    #[cfg(target_os = "linux")]
    {
        let (candidates, args): (&[&str], &[&str]) = match panel {
            LocalMediaPanel::Display => (&["/usr/bin/gnome-control-center"], &["display"]),
            LocalMediaPanel::Sound => (&["/usr/bin/gnome-control-center"], &["sound"]),
        };
        let path = tool(candidates)
            .ok_or("Open display or sound settings from your desktop system settings")?;
        Command::new(path)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    #[allow(unreachable_code)]
    Err("System settings are unavailable on this platform".into())
}

#[derive(Clone, Default)]
pub struct SystemDevicesManager {
    owned: Arc<Mutex<HashSet<String>>>,
    operation: Arc<Mutex<()>>,
}
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn tool(candidates: &[&str]) -> Option<PathBuf> {
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_absolute() && p.is_file())
}
/// Bound execution and output, including a broken third-party CLI. No shell evaluation.
fn run(path: &Path, args: &[&str]) -> Result<String, String> {
    run_with_timeout(path, args, Duration::from_secs(8))
}
fn run_with_timeout(path: &Path, args: &[&str], timeout: Duration) -> Result<String, String> {
    let output = std::env::temp_dir().join(format!("aixnn-driver-{}.out", unique()?));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&output).map_err(|e| e.to_string())?;
    let result = (|| {
        let mut command = Command::new(path);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(file.try_clone().map_err(|e| e.to_string())?)
            .stderr(file);
        // A GUI parent otherwise allocates a console for powershell.exe, so the
        // settings-page driver probe flashes a window. CREATE_NO_WINDOW keeps
        // the redirected output handles and never shows that console.
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000);
        }
        let mut child = command.spawn().map_err(|e| e.to_string())?;
        let deadline = Instant::now() + timeout;
        loop {
            if std::fs::metadata(&output).map_err(|e| e.to_string())?.len() > 1024 * 1024 {
                let _ = child.kill();
                let _ = child.wait();
                return Err("Driver command output exceeds limit".into());
            }
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                let value = std::fs::read_to_string(&output).map_err(|e| e.to_string())?;
                return if status.success() {
                    Ok(value)
                } else {
                    Err(format!(
                        "Driver command failed: {}",
                        value.chars().take(500).collect::<String>()
                    ))
                };
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err("Driver command timed out".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    })();
    let _ = std::fs::remove_file(output);
    result
}
fn unique() -> Result<String, String> {
    let mut bytes = [0u8; 12];
    getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
fn capability(available: bool, backend: &str, detail: impl Into<String>) -> DriverCapability {
    DriverCapability {
        available,
        backend: backend.into(),
        detail: detail.into(),
        installed: available,
        status: if available { "ready" } else { "unsupported" }.into(),
        install_action: None,
        install_mode: None,
        setup_action: None,
    }
}
#[cfg(target_os = "macos")]
fn display_tool() -> Option<PathBuf> {
    tool(&[
        "/opt/homebrew/bin/betterdisplaycli",
        "/usr/local/bin/betterdisplaycli",
        "/Applications/BetterDisplay.app/Contents/MacOS/BetterDisplay",
    ])
}
#[cfg(target_os = "linux")]
fn display_tool() -> Option<PathBuf> {
    tool(&["/usr/bin/xrandr", "/bin/xrandr"])
}
#[cfg(target_os = "windows")]
fn display_tool() -> Option<PathBuf> {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .map(|p| p.join("System32/DisplaySwitch.exe"))
        .filter(|p| p.is_file())
}
#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn display_tool() -> Option<PathBuf> {
    None
}

#[cfg(target_os = "macos")]
fn configure_setup(cap: &mut DriverCapability, installed: bool, kind: &str, native: bool) {
    cap.installed = installed;
    cap.status = if cap.available {
        "ready"
    } else if installed {
        "inactive"
    } else {
        "missing"
    }
    .into();
    cap.setup_action = installed.then(|| format!("open_{kind}"));
    cap.install_action = (!installed).then(|| format!("install_{kind}"));
    cap.install_mode =
        (!installed).then(|| if native { "installer" } else { "download_page" }.into());
}
#[cfg(target_os = "macos")]
fn betterdisplay_native_installer() -> bool {
    // The current BetterDisplay release requires macOS 26.3+. Older systems use
    // the vendor's compatibility picker rather than receiving an incompatible DMG.
    run(Path::new("/usr/bin/sw_vers"), &["-productVersion"])
        .ok()
        .is_some_and(|version| {
            let mut parts = version
                .trim()
                .split('.')
                .filter_map(|s| s.parse::<u32>().ok());
            let major = parts.next().unwrap_or(0);
            major > 26 || (major == 26 && parts.next().unwrap_or(0) >= 3)
        })
}
#[cfg(target_os = "macos")]
fn open_betterdisplay_installer() -> Result<(), String> {
    let metadata = run(
        Path::new("/usr/bin/curl"),
        &[
            "--fail",
            "--silent",
            "--show-error",
            "--proto",
            "=https",
            "--max-time",
            "7",
            "--user-agent",
            "Aixnn-driver-setup",
            "https://api.github.com/repos/waydabber/BetterDisplay/releases/tags/v5.1.1",
        ],
    )?;
    let release: serde_json::Value =
        serde_json::from_str(&metadata).map_err(|_| "Invalid official release metadata")?;
    let asset = release["assets"]
        .as_array()
        .and_then(|assets| {
            assets.iter().find(|a| {
                a["name"]
                    .as_str()
                    .is_some_and(|n| n.starts_with("BetterDisplay-") && n.ends_with(".dmg"))
            })
        })
        .ok_or("Official BetterDisplay installer unavailable")?;
    let url = asset["browser_download_url"]
        .as_str()
        .filter(|url| {
            url.starts_with("https://github.com/waydabber/BetterDisplay/releases/download/v5.1.1/")
        })
        .ok_or("Unexpected installer source")?;
    open_driver_installer(url, "BetterDisplay.dmg", None)
}
#[cfg(target_os = "macos")]
fn open_driver_installer(
    url: &str,
    filename: &str,
    expected_sha256: Option<&str>,
) -> Result<(), String> {
    let directory = std::env::temp_dir().join(format!("aixnn-installer-{}", unique()?));
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .map_err(|e| e.to_string())?;
    let image = directory.join(filename);
    let result = (|| {
        let image_path = image.to_str().ok_or("Invalid installer path")?;
        run_with_timeout(
            Path::new("/usr/bin/curl"),
            &[
                "--fail",
                "--silent",
                "--show-error",
                "--location",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--max-time",
                "90",
                "--max-filesize",
                "268435456",
                "--output",
                image_path,
                url,
            ],
            Duration::from_secs(95),
        )?;
        if let Some(expected) = expected_sha256 {
            use sha2::{Digest, Sha256};
            let bytes = std::fs::read(&image).map_err(|e| e.to_string())?;
            if format!("{:x}", Sha256::digest(&bytes)) != expected {
                return Err("Official driver package checksum did not match".into());
            }
            run(
                Path::new("/usr/sbin/pkgutil"),
                &["--check-signature", image_path],
            )?;
        }
        // Retain Gatekeeper review, including when downloaded outside a browser.
        run(
            Path::new("/usr/bin/xattr"),
            &[
                "-w",
                "com.apple.quarantine",
                "0083;00000000;Aixnn;",
                image_path,
            ],
        )?;
        if filename.ends_with(".pkg") {
            run_with_timeout(
                Path::new("/usr/sbin/spctl"),
                &["--assess", "--type", "install", image_path],
                Duration::from_secs(30),
            )?;
        } else {
            run_with_timeout(
                Path::new("/usr/sbin/spctl"),
                &[
                    "--assess",
                    "--type",
                    "open",
                    "--context",
                    "context:primary-signature",
                    image_path,
                ],
                Duration::from_secs(30),
            )?;
        }
        run(Path::new("/usr/bin/open"), &[image_path])?;
        Ok(())
    })();
    // Finder needs the disk image after this call. Failed downloads are discarded.
    if result.is_err() {
        let _ = std::fs::remove_dir_all(directory);
    }
    result
}

impl SystemDevicesManager {
    pub fn inventory(&self) -> Result<SystemDeviceInventory, String> {
        #[cfg(target_os = "macos")]
        let owned = self
            .owned
            .lock()
            .map_err(|_| "Driver ownership unavailable")?
            .clone();
        let mut inventory=SystemDeviceInventory{platform:std::env::consts::OS.into(),virtual_display:capability(false,"none","No supported installed virtual-display backend detected"),virtual_microphone:capability(false,"none","Install a loopback audio driver, then configure native audio output routing. A speaker playback stream is not a system microphone."),remote_usb:capability(false,"none","USB/IP requires an installed server/client driver and a dedicated authenticated CTUN transport. No USB devices are attached or exported."),endpoints:vec![],notice:None};
        #[cfg(target_os = "macos")]
        {
            if let Some(path) = display_tool() {
                match run(&path,&["get","-identifiers"]){Ok(_)=>{inventory.virtual_display=capability(true,"BetterDisplay","BetterDisplay is responding. Create a real virtual screen, then select it in remote screen sharing. BetterDisplay must remain running with CLI access enabled.");},Err(e)=>inventory.virtual_display=capability(false,"BetterDisplay",format!("Installed backend unavailable: {e}. Start BetterDisplay and enable CLI access."))}
            } else {
                inventory.virtual_display.detail="Install and start BetterDisplay with CLI access enabled to create a real macOS virtual screen.".into();
            }
            for id in &owned {
                inventory.endpoints.push(SystemDeviceEndpoint {
                    id: id.clone(),
                    name: id.clone(),
                    kind: "virtual_display".into(),
                    owned: true,
                });
            }
            if let Some(path) = tool(&["/usr/sbin/system_profiler"]) {
                if let Ok(output) = run(&path, &["SPAudioDataType", "-json"]) {
                    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&output) {
                        collect_audio(&value, &mut inventory.endpoints);
                    }
                }
            }
            inventory.remote_usb.detail="macOS has no built-in USB/IP client. A supported signed USB redirection driver and authenticated CTUN transport are required; USB inventory alone does not redirect a device.".into();
        }
        #[cfg(target_os = "linux")]
        {
            if std::env::var("XDG_SESSION_TYPE").unwrap_or_default() == "wayland" {
                inventory.virtual_display.detail="Wayland needs a compositor-supported virtual-output backend. XRandR cannot create a real Wayland output.".into();
            } else if let Some(path) = display_tool() {
                match run(&path, &["--query"]) {
                    Ok(output) => {
                        let outputs = parse_xrandr(&output);
                        inventory.virtual_display = capability(
                            outputs.iter().any(|e| e.kind == "virtual_display"),
                            "XRandR",
                            if outputs.iter().any(|e| e.kind == "virtual_display") {
                                "Installed virtual outputs detected. Extend one beside the primary output."
                            } else {
                                "XRandR is available but no connected VIRTUAL output exists. Configure a virtual-display driver first; a monitor rectangle does not create a display."
                            },
                        );
                        inventory.endpoints.extend(outputs);
                    }
                    Err(e) => inventory.virtual_display.detail = e,
                }
            }
            if let Some(path) = tool(&["/usr/bin/pactl", "/bin/pactl"]) {
                if let Ok(output) = run(&path, &["-f", "json", "list", "sinks"]) {
                    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&output) {
                        collect_audio(&value, &mut inventory.endpoints);
                    }
                }
            }
            if tool(&["/usr/sbin/usbip", "/usr/bin/usbip"]).is_some() {
                inventory.remote_usb.backend = "usbip".into();
                inventory.remote_usb.detail=format!("usbip installed; vhci_hcd {}. Encrypted CTUN USB transport and a privileged socket-import helper are required before attach.",if Path::new("/sys/module/vhci_hcd").exists(){"loaded"}else{"not loaded"});
            }
            collect_linux_usb(&mut inventory.endpoints);
        }
        #[cfg(target_os = "windows")]
        {
            if let Some(path) = powershell() {
                if let Ok(output) = run(
                    &path,
                    &[
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        windows_inventory_script(),
                    ],
                ) {
                    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&output) {
                        collect_windows(&value, &mut inventory.endpoints);
                    }
                }
            }
            inventory.virtual_display=capability(display_tool().is_some()&&inventory.endpoints.iter().any(|e|e.kind=="virtual_display"),"Windows IDD","An installed virtual display driver is required. Extend uses Windows display topology; it never installs a driver or creates a fake canvas.");
            let readiness = crate::remote_usb_windows::readiness();
            configure_windows_usb(
                &mut inventory.remote_usb,
                crate::remote_usb_windows::installation_present(),
                readiness.ready,
            );
            inventory.remote_usb.detail = if readiness.ready {
                readiness.detail
            } else {
                format!(
                    "{} Check: {}",
                    inventory.remote_usb.detail, readiness.detail
                )
            };
        }
        if let Ok(outputs) = crate::audio_playback::list_outputs() {
            for output in outputs.into_iter().filter(|output| output.virtual_loopback) {
                if !inventory
                    .endpoints
                    .iter()
                    .any(|endpoint| endpoint.name == output.name)
                {
                    inventory.endpoints.push(SystemDeviceEndpoint {
                        id: output.id,
                        name: output.name,
                        kind: "virtual_audio".into(),
                        owned: false,
                    });
                }
                inventory.virtual_microphone.available = true;
            }
        }
        #[cfg(target_os = "linux")]
        {
            let status = crate::remote_usb_helper::readiness();
            inventory.remote_usb=capability(status.ready,"linux_vhci_ctun",format!("{} Target sharing also requires an existing loopback USB/IP exporter and an explicitly approved bus ID. Transport uses a dedicated encrypted usb.control CTUN session.",status.detail));
        }
        if inventory.virtual_microphone.available {
            inventory.virtual_microphone.installed = true;
            inventory.virtual_microphone.status = "ready".into();
            inventory.virtual_microphone.backend = "native_pcm_loopback".into();
            inventory.virtual_microphone.detail="An installed loopback audio output is available. Select it under Audio output when receiving microphone audio, then choose the matching microphone input in the receiving application.".into();
        }
        #[cfg(target_os = "macos")]
        {
            let display_installed = display_tool().is_some();
            configure_setup(
                &mut inventory.virtual_display,
                display_installed,
                "virtual_display",
                betterdisplay_native_installer(),
            );
            let audio_installed = inventory.virtual_microphone.available
                || [
                    "BlackHole2ch.driver",
                    "BlackHole16ch.driver",
                    "BlackHole64ch.driver",
                ]
                .iter()
                .any(|name| Path::new("/Library/Audio/Plug-Ins/HAL").join(name).exists());
            configure_setup(
                &mut inventory.virtual_microphone,
                audio_installed,
                "virtual_microphone",
                true,
            );
        }
        #[cfg(target_os = "windows")]
        {
            let vd_installed = inventory
                .endpoints
                .iter()
                .any(|e| e.kind == "virtual_display");
            configure_windows_virtual_display(&mut inventory.virtual_display, vd_installed);
            let installed = inventory.virtual_microphone.available
                || inventory
                    .endpoints
                    .iter()
                    .any(|e| e.kind == "virtual_audio");
            configure_windows_audio(&mut inventory.virtual_microphone, installed);
        }
        Ok(inventory)
    }
    pub fn act(&self, request: SystemDeviceAction) -> Result<SystemDeviceInventory, String> {
        // A queued second Install must not start fresh setup after the first
        // download fails or the user cancels UAC. Refuse it while the action
        // lock is held; the installer's global guard covers its later lifetime.
        let _operation = if matches!(&request, SystemDeviceAction::InstallRemoteUsb {}) {
            self.operation
                .try_lock()
                .map_err(|_| "Windows USB setup is already in progress")?
        } else {
            self.operation
                .lock()
                .map_err(|_| "Driver action unavailable")?
        };
        match request {
            SystemDeviceAction::InstallRemoteUsb {} => {
                #[cfg(target_os = "windows")]
                {
                    if crate::remote_usb_windows::readiness().ready {
                        return Err("The native USB receiving driver is already ready".into());
                    }
                    windows_usb_installer::open()?;
                    let mut inventory = self.inventory()?;
                    inventory.notice = Some("installer_opened".into());
                    return Ok(inventory);
                }
                #[cfg(not(target_os = "windows"))]
                return Err("USB driver installation is not supported on this platform".into());
            }
            SystemDeviceAction::InstallVirtualDisplay {}
            | SystemDeviceAction::InstallVirtualMicrophone {}
            | SystemDeviceAction::OpenVirtualDisplay {}
            | SystemDeviceAction::OpenVirtualMicrophone {} => {
                #[cfg(target_os = "macos")]
                {
                    let notice = match request {
                        SystemDeviceAction::InstallVirtualDisplay {} => {
                            if display_tool().is_some() {
                                return Err(
                                    "BetterDisplay is already installed; open it to finish setup"
                                        .into(),
                                );
                            }
                            if betterdisplay_native_installer() {
                                open_betterdisplay_installer()?;
                                "installer_opened"
                            } else {
                                run(Path::new("/usr/bin/open"), &["https://betterdisplay.pro/"])?;
                                "download_page_opened"
                            }
                        }
                        SystemDeviceAction::InstallVirtualMicrophone {} => {
                            if self.inventory()?.virtual_microphone.installed {
                                return Err(
                                    "A loopback driver is already installed; finish audio setup"
                                        .into(),
                                );
                            }
                            // Vendor package; checksum pinned from Homebrew's blackhole-2ch cask.
                            open_driver_installer("https://existential.audio/downloads/BlackHole2ch-0.7.1.pkg", "BlackHole2ch.pkg", Some("57b540f27a3e29c37e310e01bee0fdfab76733087e47f997ef9dccf851400dcf"))?;
                            "installer_opened"
                        }
                        SystemDeviceAction::OpenVirtualDisplay {} => {
                            run(Path::new("/usr/bin/open"), &["-a", "BetterDisplay"])?;
                            if self.inventory()?.virtual_display.available {
                                "settings_opened"
                            } else {
                                "betterdisplay_setup_opened"
                            }
                        }
                        SystemDeviceAction::OpenVirtualMicrophone {} => {
                            run(
                                Path::new("/usr/bin/open"),
                                &["/System/Applications/Utilities/Audio MIDI Setup.app"],
                            )?;
                            "settings_opened"
                        }
                        _ => unreachable!(),
                    };
                    let mut inventory = self.inventory()?;
                    inventory.notice = Some(notice.into());
                    return Ok(inventory);
                }
                #[cfg(target_os = "windows")]
                {
                    let (target, notice) = match request {
                        SystemDeviceAction::InstallVirtualDisplay {} => {
                            if self.inventory()?.virtual_display.installed {
                                return Err(
                                    "A virtual display driver is already installed; finish display setup"
                                        .into(),
                                );
                            }
                            (
                                WindowsSetupTarget::VirtualDisplayDownload,
                                "download_page_opened",
                            )
                        }
                        SystemDeviceAction::OpenVirtualDisplay {} => {
                            (WindowsSetupTarget::DisplaySettings, "settings_opened")
                        }
                        SystemDeviceAction::InstallVirtualMicrophone {} => {
                            if self.inventory()?.virtual_microphone.installed {
                                return Err(
                                    "A loopback driver is already installed; finish audio setup"
                                        .into(),
                                );
                            }
                            (WindowsSetupTarget::AudioDownload, "download_page_opened")
                        }
                        SystemDeviceAction::OpenVirtualMicrophone {} => {
                            (WindowsSetupTarget::AudioSettings, "settings_opened")
                        }
                        _ => unreachable!(),
                    };
                    open_windows_target(target)?;
                    let mut inventory = self.inventory()?;
                    inventory.notice = Some(notice.into());
                    return Ok(inventory);
                }
                #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                return Err("Driver installation is not supported on this platform".into());
            }

            SystemDeviceAction::Create => {
                #[cfg(target_os = "macos")]
                {
                    let path =
                        display_tool().ok_or("Install BetterDisplay and enable CLI access")?;
                    if !self.inventory()?.virtual_display.available {
                        return Err("BetterDisplay is not ready".into());
                    }
                    let name = format!("Aixnn-{}", unique()?);
                    let name_arg = format!("-virtualScreenName={name}");
                    run(
                        &path,
                        &[
                            "create",
                            "-deviceType=virtualScreen",
                            &name_arg,
                            "-aspectWidth=16",
                            "-aspectHeight=9",
                        ],
                    )?;
                    self.owned
                        .lock()
                        .map_err(|_| "Driver ownership unavailable")?
                        .insert(name.clone());
                    let selector = format!("-name={name}");
                    if let Err(error) = run(&path, &["set", &selector, "-connected=on"]) {
                        if run(&path, &["discard", &selector]).is_ok() {
                            self.owned
                                .lock()
                                .map_err(|_| "Driver ownership unavailable")?
                                .remove(&name);
                        }
                        return Err(error);
                    }
                }
                #[cfg(not(target_os="macos"))] return Err("Create a virtual display using the installed OS driver first, then extend its detected output".into());
            }
            SystemDeviceAction::Remove { id } => {
                if !self
                    .owned
                    .lock()
                    .map_err(|_| "Driver ownership unavailable")?
                    .contains(&id)
                {
                    return Err("Only Aixnn-owned virtual screens may be removed".into());
                }
                #[cfg(target_os = "macos")]
                {
                    let path=display_tool().ok_or("BetterDisplay unavailable; remove the Aixnn virtual screen in BetterDisplay")?;
                    run(&path, &["discard", &format!("-name={id}")])?;
                    self.owned
                        .lock()
                        .map_err(|_| "Driver ownership unavailable")?
                        .remove(&id);
                }
                #[cfg(not(target_os = "macos"))]
                return Err("No Aixnn-owned virtual screen exists on this platform".into());
            }
            SystemDeviceAction::Extend { id } => {
                let inventory = self.inventory()?;
                if !inventory.virtual_display.available
                    || !inventory
                        .endpoints
                        .iter()
                        .any(|e| e.id == id && e.kind == "virtual_display")
                {
                    return Err("Select an available installed virtual output".into());
                }
                #[cfg(target_os = "windows")]
                {
                    run(
                        &display_tool().ok_or("DisplaySwitch unavailable")?,
                        &["/extend"],
                    )?;
                }
                #[cfg(target_os = "linux")]
                {
                    let path = display_tool().ok_or("XRandR unavailable")?;
                    let query = run(&path, &["--query"])?;
                    let primary =
                        primary_output(&query).ok_or("A connected primary output is required")?;
                    run(&path, &["--output", &id, "--auto", "--right-of", &primary])?;
                }
                #[cfg(not(any(target_os = "windows", target_os = "linux")))]
                return Err("Connect the virtual screen in BetterDisplay".into());
            }
        }
        self.inventory()
    }
    pub fn cleanup(&self) {
        #[cfg(target_os = "macos")]
        {
            if let Some(path) = display_tool() {
                if let Ok(mut owned) = self.owned.lock() {
                    owned.retain(|id| run(&path, &["discard", &format!("-name={id}")]).is_err());
                }
            }
        }
    }
}
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows", test))]
fn is_virtual_audio(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    [
        "blackhole",
        "vb-audio",
        "vb audio",
        "cable input",
        "cable output",
        "loopback",
        "virtual cable",
        "virtual sink",
        "aixnn_virtual",
    ]
    .iter()
    .any(|item| name.contains(item))
}
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn collect_audio(value: &serde_json::Value, endpoints: &mut Vec<SystemDeviceEndpoint>) {
    match value {
        serde_json::Value::Array(values) => {
            for v in values {
                collect_audio(v, endpoints)
            }
        }
        serde_json::Value::Object(values) => {
            let name = values
                .get("_name")
                .or_else(|| values.get("description"))
                .or_else(|| values.get("name"))
                .and_then(|v| v.as_str());
            if let Some(name) = name.filter(|n| is_virtual_audio(n)) {
                if !endpoints.iter().any(|e| e.name == name) {
                    endpoints.push(SystemDeviceEndpoint {
                        id: values
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or(name)
                            .into(),
                        name: name.into(),
                        kind: "virtual_audio".into(),
                        owned: false,
                    });
                }
            }
            for v in values.values() {
                collect_audio(v, endpoints);
            }
        }
        _ => (),
    }
}
#[cfg(any(target_os = "linux", test))]
fn parse_xrandr(output: &str) -> Vec<SystemDeviceEndpoint> {
    output
        .lines()
        .filter_map(|line| {
            if line.starts_with(char::is_whitespace) {
                return None;
            }
            let mut words = line.split_whitespace();
            let id = words.next()?;
            if words.next()? != "connected"
                || id.starts_with('-')
                || id.len() > 128
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            {
                return None;
            }
            Some(SystemDeviceEndpoint {
                id: id.into(),
                name: id.into(),
                kind: if id.to_ascii_lowercase().starts_with("virtual") {
                    "virtual_display"
                } else {
                    "display"
                }
                .into(),
                owned: false,
            })
        })
        .collect()
}
#[cfg(any(target_os = "linux", test))]
fn primary_output(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        let words: Vec<_> = line.split_whitespace().collect();
        if words.len() > 2
            && words[1] == "connected"
            && words[2] == "primary"
            && words[0]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            Some(words[0].into())
        } else {
            None
        }
    })
}
#[cfg(target_os = "linux")]
fn collect_linux_usb(endpoints: &mut Vec<SystemDeviceEndpoint>) {
    if let Ok(entries) = std::fs::read_dir("/sys/bus/usb/devices") {
        for entry in entries.flatten().take(256) {
            let path = entry.path();
            if !path.join("idVendor").is_file() {
                continue;
            }
            let id = entry.file_name().to_string_lossy().into_owned();
            let name = std::fs::read_to_string(path.join("product"))
                .unwrap_or_else(|_| "USB device".into());
            endpoints.push(SystemDeviceEndpoint {
                id,
                name: name.trim().into(),
                kind: "usb".into(),
                owned: false,
            });
        }
    }
}
/// 配置 Windows 虚拟显示器驱动引导状态（未安装时指引至官方 Virtual-Display-Driver 发布页，不静默提权）。
#[cfg(any(target_os = "windows", test))]
fn configure_windows_virtual_display(cap: &mut DriverCapability, installed: bool) {
    cap.installed = installed;
    cap.backend = "Windows IDD".into();
    cap.status = if cap.available {
        "ready"
    } else if installed {
        "inactive"
    } else {
        "missing"
    }
    .into();
    if !cap.available {
        cap.detail = if installed {
            "A Windows virtual display driver was detected. Open Display settings to extend or enable the virtual output."
        } else {
            "Install the official Virtual-Display-Driver (IDD) package to enable real Windows virtual screens, then return to Aixnn."
        }
        .into();
    }
    cap.install_action = (!installed).then(|| "install_virtual_display".into());
    cap.install_mode = (!installed).then(|| "download_page".into());
    cap.setup_action = installed.then(|| "open_virtual_display".into());
}

// Vendor instructions: https://vb-audio.com/Cable/ (extract, install, reboot).
// usbipd-win exports Windows devices; it does not add native Windows CTUN import.
// https://github.com/dorssel/usbipd-win#how-to-install
#[cfg(any(target_os = "windows", test))]
fn configure_windows_audio(cap: &mut DriverCapability, installed: bool) {
    cap.installed = installed;
    cap.status = if cap.available {
        "ready"
    } else if installed {
        "inactive"
    } else {
        "missing"
    }
    .into();
    if !cap.available {
        cap.backend = "VB-CABLE".into();
        cap.detail = if installed {
            "A loopback audio driver is installed. Enable its playback endpoint in Windows Sound settings and restart Aixnn after any required reboot."
        } else {
            "Install VB-CABLE from the official download page, extract all files, run its setup, and reboot. Then select CABLE Input as audio output and CABLE Output as microphone input."
        }.into();
    }
    cap.install_action = (!installed).then(|| "install_virtual_microphone".into());
    cap.install_mode = (!installed).then(|| "download_page".into());
    cap.setup_action = installed.then(|| "open_virtual_microphone".into());
}
#[cfg(any(target_os = "windows", test))]
fn configure_windows_usb(cap: &mut DriverCapability, installed: bool, ready: bool) {
    // File presence only distinguishes an existing installation from missing
    // setup. Only the signed native client/running-driver probe permits import.
    cap.available = ready;
    cap.installed = installed || ready;
    cap.backend = "usbip-win2".into();
    cap.status = if ready {
        "ready"
    } else if installed {
        "inactive"
    } else {
        "missing"
    }
    .into();
    // An existing but untrusted/stopped/incompatible installation can be
    // repaired with the same verified interactive installer.
    cap.install_action = (!ready).then(|| "install_remote_usb".into());
    cap.install_mode = (!ready).then(|| "installer".into());
    cap.setup_action = None;
    cap.detail = if ready {
        "The signed native Windows USB receiving driver is ready. Imports use a dedicated grant-scoped encrypted channel and the local Windows USB stack."
    } else if installed {
        "A usbip-win2 installation was detected but is not ready. Complete its setup or restart Windows if requested. Install can repair it with the verified official 0.9.8.1 package."
    } else {
        "Click Install to download and verify the official usbip-win2 0.9.8.1 installer. Complete the Windows setup and administrator prompt, then return to Aixnn. usbipd-win is a separate sharing service."
    }.into();
}
#[cfg(any(target_os = "windows", test))]
enum WindowsSetupTarget {
    AudioDownload,
    AudioSettings,
    DisplaySettings,
    VirtualDisplayDownload,
}
#[cfg(any(target_os = "windows", test))]
fn windows_setup_script(target: WindowsSetupTarget) -> &'static str {
    // Closed targets only: no caller-supplied URLs, paths, commands, or elevation.
    match target {
        WindowsSetupTarget::DisplaySettings => "$ErrorActionPreference = 'Stop'; Start-Process -FilePath 'ms-settings:display'",
        WindowsSetupTarget::VirtualDisplayDownload => "$ErrorActionPreference = 'Stop'; Start-Process -FilePath 'https://github.com/VirtualDrivers/Virtual-Display-Driver/releases'",
        WindowsSetupTarget::AudioDownload => "$ErrorActionPreference = 'Stop'; Start-Process -FilePath 'https://vb-audio.com/Cable/'",
        WindowsSetupTarget::AudioSettings => "$ErrorActionPreference = 'Stop'; Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\\control.exe') -ArgumentList 'mmsys.cpl'",
    }
}
#[cfg(target_os = "windows")]
fn open_windows_target(target: WindowsSetupTarget) -> Result<(), String> {
    run(
        &powershell().ok_or("Windows PowerShell unavailable")?,
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            windows_setup_script(target),
        ],
    )?;
    Ok(())
}

// Windows PowerShell 5.1 otherwise emits redirected console output in the
// current OEM code page. The bounded runner and serde both require UTF-8.
#[cfg(any(target_os = "windows", test))]
fn windows_inventory_script() -> &'static str {
    concat!(
        "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); ",
        "$OutputEncoding = [Console]::OutputEncoding; ",
        "$vc = @{}; Get-CimInstance Win32_VideoController | ForEach-Object { if ($_.PNPDeviceID) { $vc[$_.PNPDeviceID] = $_.Availability } }; ",
        "Get-CimInstance Win32_PnPEntity | ",
        "Where-Object { $_.PNPClass -eq 'Display' -or $_.PNPClass -eq 'AudioEndpoint' -or $_.PNPClass -eq 'USB' } | ",
        "Select-Object Name,PNPDeviceID,PNPClass,Status,@{N='Availability';E={if ($_.PNPClass -eq 'Display' -and $vc.ContainsKey($_.PNPDeviceID)) { $vc[$_.PNPDeviceID] } else { $null }}} | ",
        "ConvertTo-Json -Compress"
    )
}
#[cfg(target_os = "windows")]
fn powershell() -> Option<PathBuf> {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .map(|p| p.join("System32/WindowsPowerShell/v1.0/powershell.exe"))
        .filter(|p| p.is_file())
}
#[cfg(any(target_os = "windows", test))]
fn collect_windows(value: &serde_json::Value, endpoints: &mut Vec<SystemDeviceEndpoint>) {
    if let Some(values) = value.as_array() {
        for v in values {
            collect_windows(v, endpoints);
        }
        return;
    }
    let Some(name) = value.get("Name").and_then(|v| v.as_str()) else {
        return;
    };
    let id = value
        .get("PNPDeviceID")
        .and_then(|v| v.as_str())
        .unwrap_or(name);
    let class = value.get("PNPClass").and_then(|v| v.as_str()).unwrap_or("");
    let kind = if class == "Display" && name.to_ascii_lowercase().contains("virtual") {
        // 过滤离线或未激活的虚拟显示适配器（如 Availability=8 的幽灵驱动节点），避免误触发无效扩展切换。
        let status_ok = value
            .get("Status")
            .and_then(|v| v.as_str())
            .is_none_or(|status| status.eq_ignore_ascii_case("OK"));
        let availability_ok = value
            .get("Availability")
            .and_then(|v| v.as_u64())
            .is_none_or(|avail| avail == 3);
        if !status_ok || !availability_ok {
            return;
        }
        "virtual_display"
    } else if class == "AudioEndpoint" && is_virtual_audio(name) {
        "virtual_audio"
    } else if class == "USB" {
        "usb"
    } else {
        return;
    };
    endpoints.push(SystemDeviceEndpoint {
        id: id.into(),
        name: name.into(),
        kind: kind.into(),
        owned: false,
    });
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn usb_install_action_rejects_immediately_instead_of_queuing() {
        let manager = SystemDevicesManager::default();
        let other_window = manager.clone();
        let operation = manager.operation.lock().unwrap();
        let (send, receive) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            send.send(other_window.act(SystemDeviceAction::InstallRemoteUsb {}))
                .unwrap();
        });
        let result = receive.recv_timeout(Duration::from_secs(1));
        drop(operation);
        worker.join().unwrap();
        assert_eq!(
            result.unwrap().unwrap_err(),
            "Windows USB setup is already in progress"
        );
    }
    #[test]
    fn xrandr_requires_real_connected_virtual_outputs() {
        let outputs=parse_xrandr("Screen 0: current 1920 x 1080\nHDMI-1 connected primary 1920x1080+0+0\nVIRTUAL1 connected 1920x1080+1920+0\nVIRTUAL2 disconnected\n   1920x1080 60.0\n--bad connected\n");
        assert_eq!(outputs.len(), 2);
        assert_eq!(
            outputs
                .iter()
                .filter(|e| e.kind == "virtual_display")
                .count(),
            1
        );
        assert_eq!(
            primary_output("HDMI-1 connected primary 1920x1080"),
            Some("HDMI-1".into())
        );
    }
    #[test]
    fn audio_inventory_does_not_label_speakers_virtual() {
        assert!(!is_virtual_audio("MacBook Speakers"));
        assert!(is_virtual_audio("BlackHole 2ch"));
        let mut endpoints = vec![];
        collect_audio(
            &serde_json::json!([{"_name":"BlackHole 2ch"},{"_name":"Speakers"}]),
            &mut endpoints,
        );
        assert_eq!(endpoints.len(), 1);
    }
    #[test]
    fn windows_inventory_declares_utf8_and_preserves_non_ascii_device_names() {
        let script = windows_inventory_script();
        assert!(script
            .starts_with("[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); "));
        assert!(
            script
                .find("$OutputEncoding = [Console]::OutputEncoding;")
                .unwrap()
                < script.find("Get-CimInstance").unwrap()
        );
        assert!(script.ends_with("ConvertTo-Json -Compress"));
        let output = r#"[{"Name":"USB 摄像头 – Café","PNPDeviceID":"USB\\VID_1234","PNPClass":"USB"},{"Name":"Virtual 显示器","PNPDeviceID":"ROOT\\DISPLAY","PNPClass":"Display"}]"#;
        let json: serde_json::Value = serde_json::from_slice(output.as_bytes()).unwrap();
        let mut endpoints = Vec::new();
        collect_windows(&json, &mut endpoints);
        assert_eq!(endpoints.len(), 2);
        assert_eq!(endpoints[0].name, "USB 摄像头 – Café");
        assert_eq!(endpoints[1].kind, "virtual_display");
    }

    #[test]
    fn installer_actions_accept_only_fixed_targets() {
        assert!(matches!(
            serde_json::from_value::<SystemDeviceAction>(
                serde_json::json!({"action":"install_virtual_microphone"})
            )
            .unwrap(),
            SystemDeviceAction::InstallVirtualMicrophone {}
        ));
        assert!(serde_json::from_value::<SystemDeviceAction>(serde_json::json!({"action":"install_virtual_display", "url":"https://example.com/untrusted.dmg"})).is_err());
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn setup_contract_distinguishes_missing_inactive_and_ready() {
        let mut cap = capability(false, "BetterDisplay", "");
        configure_setup(&mut cap, false, "virtual_display", true);
        assert_eq!(cap.status, "missing");
        assert_eq!(cap.install_mode.as_deref(), Some("installer"));
        configure_setup(&mut cap, true, "virtual_display", true);
        assert_eq!(cap.status, "inactive");
        assert!(cap.install_action.is_none());
        assert_eq!(cap.setup_action.as_deref(), Some("open_virtual_display"));
        cap.available = true;
        configure_setup(&mut cap, true, "virtual_display", true);
        assert_eq!(cap.status, "ready");
    }
    #[test]
    fn windows_setup_requires_a_verified_native_client_not_just_an_exporter() {
        let mut audio = capability(false, "none", "");
        configure_windows_audio(&mut audio, false);
        assert_eq!(audio.status, "missing");
        assert_eq!(audio.install_mode.as_deref(), Some("download_page"));
        configure_windows_audio(&mut audio, true);
        assert_eq!(audio.status, "inactive");
        assert!(audio.install_action.is_none());
        audio.available = true;
        configure_windows_audio(&mut audio, true);
        assert_eq!(audio.status, "ready");
        let mut usb = capability(true, "none", "");
        configure_windows_usb(&mut usb, false, false);
        assert_eq!(usb.status, "missing");
        assert_eq!(usb.install_action.as_deref(), Some("install_remote_usb"));
        assert_eq!(usb.install_mode.as_deref(), Some("installer"));
        configure_windows_usb(&mut usb, true, false);
        assert_eq!(usb.status, "inactive");
        assert!(usb.installed);
        assert!(!usb.available);
        assert_eq!(usb.install_action.as_deref(), Some("install_remote_usb"));
        configure_windows_usb(&mut usb, true, true);
        assert_eq!(usb.status, "ready");
        assert!(usb.installed);
        assert!(usb.available);
        assert!(usb.install_action.is_none());
        assert!(usb.install_mode.is_none());
    }
    #[test]
    fn windows_setup_uses_only_official_download_pages_and_native_audio_settings() {
        assert!(windows_setup_script(WindowsSetupTarget::AudioDownload)
            .contains("https://vb-audio.com/Cable/"));
        assert!(windows_setup_script(WindowsSetupTarget::VirtualDisplayDownload)
            .contains("https://github.com/VirtualDrivers/Virtual-Display-Driver/releases"));
        assert!(windows_setup_script(WindowsSetupTarget::AudioSettings).contains("mmsys.cpl"));
        assert!(windows_setup_script(WindowsSetupTarget::DisplaySettings)
            .contains("ms-settings:display"));
        let mut vd = capability(false, "none", "");
        configure_windows_virtual_display(&mut vd, false);
        assert_eq!(vd.status, "missing");
        assert_eq!(vd.install_action.as_deref(), Some("install_virtual_display"));
        assert_eq!(vd.install_mode.as_deref(), Some("download_page"));
        configure_windows_virtual_display(&mut vd, true);
        assert_eq!(vd.status, "inactive");
        assert_eq!(vd.setup_action.as_deref(), Some("open_virtual_display"));
        vd.available = true;
        configure_windows_virtual_display(&mut vd, true);
        assert_eq!(vd.status, "ready");
        assert!(serde_json::from_value::<SystemDeviceAction>(
            serde_json::json!({"action":"install_remote_usb"})
        )
        .is_ok());
        assert!(serde_json::from_value::<SystemDeviceAction>(
            serde_json::json!({"action":"install_remote_usb", "url":"https://example.com"})
        )
        .is_err());
        assert!(is_virtual_audio("CABLE Output (VB-Audio Virtual Cable)"));
    }
    #[test]
    fn windows_inventory_skips_offline_virtual_display_adapters() {
        let json = serde_json::json!([
            {
                "Name": "Todesk Virtual Display Adapter",
                "PNPDeviceID": "ROOT\\DISPLAY\\0000",
                "PNPClass": "Display",
                "Status": "OK",
                "Availability": 8
            },
            {
                "Name": "Broken Virtual Display",
                "PNPDeviceID": "ROOT\\DISPLAY\\0002",
                "PNPClass": "Display",
                "Status": "Error",
                "Availability": 3
            },
            {
                "Name": "ToDesk(R) Virtual Display Device",
                "PNPDeviceID": "ROOT\\DISPLAY\\0001",
                "PNPClass": "Display",
                "Status": "OK",
                "Availability": 3
            }
        ]);
        let mut endpoints = Vec::new();
        collect_windows(&json, &mut endpoints);
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].id, r"ROOT\DISPLAY\0001");
        assert_eq!(endpoints[0].kind, "virtual_display");
    }

    #[test]
    fn removal_requires_ownership() {
        assert!(SystemDevicesManager::default()
            .act(SystemDeviceAction::Remove {
                id: "Built-in Display".into()
            })
            .is_err());
    }
}
