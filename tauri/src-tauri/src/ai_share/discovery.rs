//! Cross-platform installed AI tool detector (ported from `cc-switch` & `ecpa-agents`).
//!
//! Only tools that are actually installed on this host (executable on PATH / well-known
//! package manager bins, desktop `.app`/Registry bundle, or active tool config/data directory)
//! are returned in the AI Zone list. Tools cannot be manually "added" by hand.

use crate::ai_share::types::AiToolId;
use std::{
    env, fs,
    path::{Path, PathBuf},
};

/// Result of probing a single supported AI tool on the local machine.
#[derive(Clone, Debug)]
pub struct ToolDiscoveryEntry {
    pub tool_id: AiToolId,
    pub installed: bool,
    pub version: Option<String>,
    pub executable_path: Option<PathBuf>,
    pub config_dir: Option<PathBuf>,
}

/// Resolves the user's real home directory safely across macOS, Linux, and Windows.
pub fn resolve_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                let drive = env::var_os("HOMEDRIVE")?;
                let path = env::var_os("HOMEPATH")?;
                Some(PathBuf::from(format!(
                    "{}{}",
                    drive.to_string_lossy(),
                    path.to_string_lossy()
                )))
            })
            .or_else(|| env::var_os("HOME").filter(|v| !v.is_empty()).map(PathBuf::from))
    }
    #[cfg(not(windows))]
    {
        env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
}

/// Returns platform AppData/Application Support directory for desktop apps.
pub(crate) fn platform_app_data_dir(home: &Path, folder: &str) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData").join("Roaming"))
            .join(folder)
    }
    #[cfg(target_os = "macos")]
    {
        home.join("Library").join("Application Support").join(folder)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let in_flatpak = Path::new("/.flatpak-info").is_file();
        let base = if !in_flatpak {
            env::var_os("XDG_CONFIG_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join(".config"))
        } else {
            home.join(".config")
        };
        base.join(folder)
    }
}

/// Scans all supported AI tools for the current OS user.
pub fn scan_installed_tools() -> Vec<ToolDiscoveryEntry> {
    let Some(home) = resolve_home_dir() else {
        return Vec::new();
    };
    scan_installed_tools_at(&home, true)
}

/// Scans all supported AI tools under `home`. `include_system_bins` is disabled in
/// isolated unit tests so tests do not pick up the host developer's `/Applications` or `PATH`.
pub fn scan_installed_tools_at(home: &Path, include_system_bins: bool) -> Vec<ToolDiscoveryEntry> {
    AiToolId::ALL
        .iter()
        .copied()
        .filter_map(|tool_id| {
            let entry = probe_tool(tool_id, home, include_system_bins);
            entry.installed.then_some(entry)
        })
        .collect()
}

fn probe_tool(tool_id: AiToolId, home: &Path, include_system_bins: bool) -> ToolDiscoveryEntry {
    let config_dir = detect_config_dir(tool_id, home, include_system_bins);
    let executable_path = detect_executable(tool_id, home, include_system_bins);
    let desktop_installed = detect_desktop_bundle(tool_id, home, include_system_bins);
    let installed = config_dir.is_some() || executable_path.is_some() || desktop_installed;
    // Keep scanning non-blocking by reporting config/binary presence cleanly;
    // optional version probes can be enriched when inspecting a specific executable.
    let version = executable_path
        .as_ref()
        .and_then(|_| None::<String>);

    ToolDiscoveryEntry {
        tool_id,
        installed,
        version,
        executable_path,
        config_dir,
    }
}

fn first_existing_dir(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates.iter().find(|p| p.is_dir()).cloned()
}

fn detect_config_dir(tool_id: AiToolId, home: &Path, include_env: bool) -> Option<PathBuf> {
    let env_dir = |var: &str| -> Option<PathBuf> {
        if !include_env {
            return None;
        }
        env::var_os(var)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.exists())
    };
    match tool_id {
        AiToolId::Orca => {
            let orca_dir = home.join(".orca");
            if orca_dir.is_dir() || platform_app_data_dir(home, "orca").is_dir() {
                Some(if orca_dir.is_dir() {
                    orca_dir
                } else {
                    platform_app_data_dir(home, "orca")
                })
            } else {
                None
            }
        }
        AiToolId::Claude => env_dir("CLAUDE_CONFIG_DIR").or_else(|| {
            let claude_dir = home.join(".claude");
            if claude_dir.is_dir() || home.join(".claude.json").is_file() {
                Some(claude_dir)
            } else {
                None
            }
        }),
        AiToolId::Codex => env_dir("CODEX_HOME").or_else(|| first_existing_dir(&[home.join(".codex")])),
        AiToolId::Kimi => env_dir("KIMI_CODE_HOME")
            .or_else(|| env_dir("KIMI_SHARE_DIR"))
            .or_else(|| first_existing_dir(&[home.join(".kimi-code"), home.join(".kimi")])),
        AiToolId::Antigravity => {
            let gemini_dir = home.join(".gemini");
            let agy_cli = gemini_dir.join("antigravity-cli");
            let agy_desktop = platform_app_data_dir(home, "Antigravity");
            if agy_cli.is_dir()
                || agy_desktop.is_dir()
                || gemini_dir.join("jetski-standalone-oauth-token").is_file()
                || gemini_dir.join("oauth_creds.json").is_file()
                || gemini_dir.is_dir()
            {
                Some(if agy_cli.is_dir() { agy_cli } else { gemini_dir })
            } else {
                None
            }
        }
        AiToolId::Deepseek => env_dir("DSH_HOME")
            .or_else(|| first_existing_dir(&[home.join(".dsh"), home.join(".deepseek")])),
        AiToolId::Workbuddy => env_dir("WORKBUDDY_CONFIG_DIR")
            .or_else(|| env_dir("WORKBUDDY_AI_CONFIG_DIR"))
            .or_else(|| {
                let wb_info = platform_app_data_dir(home, "WorkBuddy").join("workbuddy-desktop.info");
                let wbai_info =
                    platform_app_data_dir(home, "WorkBuddy AI").join("workbuddy-desktop-ai.info");
                if wb_info.is_file() {
                    wb_info.parent().map(Path::to_path_buf)
                } else if wbai_info.is_file() {
                    wbai_info.parent().map(Path::to_path_buf)
                } else {
                    first_existing_dir(&[home.join(".workbuddy"), home.join(".workbuddy-ai")])
                }
            }),
        AiToolId::Grokbot => first_existing_dir(&[home.join(".grok")]),
        AiToolId::Muse => env_dir("MINIMAX_DATA_DIR")
            .or_else(|| env_dir("MAVIS_DATA_DIR"))
            .or_else(|| {
                first_existing_dir(&[
                    home.join(".muse"),
                    home.join(".muselink"),
                    home.join(".minimax"),
                    platform_app_data_dir(home, "MuseLink"),
                ])
            }),
        AiToolId::Copilot => env_dir("COPILOT_HOME").or_else(|| {
            first_existing_dir(&[home.join(".copilot"), home.join(".config/github-copilot")])
        }),
        AiToolId::Opencode => env_dir("OPENCODE_CONFIG_DIR").or_else(|| {
            first_existing_dir(&[
                home.join(".config/opencode"),
                home.join(".local/share/opencode"),
            ])
        }),
        AiToolId::Codebuddy => env_dir("CODEBUDDY_CONFIG_DIR")
            .or_else(|| first_existing_dir(&[home.join(".codebuddy")])),
        AiToolId::Zcode => first_existing_dir(&[home.join(".zcode")]),
    }
}

fn executable_names(tool_id: AiToolId) -> &'static [&'static str] {
    match tool_id {
        AiToolId::Orca => &["orca"],
        AiToolId::Claude => &["claude"],
        AiToolId::Codex => &["codex"],
        AiToolId::Kimi => &["kimi"],
        AiToolId::Antigravity => &["agy", "antigravity", "gemini"],
        AiToolId::Deepseek => &["dsh", "deepseek"],
        AiToolId::Workbuddy => &["workbuddy"],
        AiToolId::Grokbot => &["grok", "grokbot"],
        AiToolId::Muse => &["muse", "muselink", "mcode"],
        AiToolId::Copilot => &["copilot", "github-copilot-cli"],
        AiToolId::Opencode => &["opencode"],
        AiToolId::Codebuddy => &["codebuddy"],
        AiToolId::Zcode => &["zcode"],
    }
}

fn detect_executable(
    tool_id: AiToolId,
    home: &Path,
    include_system_bins: bool,
) -> Option<PathBuf> {
    let mut dirs = build_search_dirs(tool_id, home, include_system_bins);
    if include_system_bins {
        if let Some(path_var) = env::var_os("PATH") {
            dirs.extend(env::split_paths(&path_var));
        }
    }
    let names = executable_names(tool_id);
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        for name in names {
            #[cfg(windows)]
            let candidates = [
                dir.join(format!("{name}.exe")),
                dir.join(format!("{name}.cmd")),
                dir.join(format!("{name}.bat")),
                dir.join(name),
            ];
            #[cfg(not(windows))]
            let candidates = [dir.join(name)];
            for cand in candidates {
                if is_executable_file(&cand) {
                    return Some(cand);
                }
            }
        }
    }
    None
}

fn build_search_dirs(tool_id: AiToolId, home: &Path, include_system_bins: bool) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    // Tool-specific install directories come first (matching cc-switch tool_discovery.rs).
    match tool_id {
        AiToolId::Kimi => dirs.push(home.join(".kimi-code/bin")),
        AiToolId::Grokbot => dirs.push(home.join(".grok/bin")),
        AiToolId::Muse => {
            dirs.push(home.join(".minimax/bin"));
            dirs.push(home.join(".muse/bin"));
        }
        AiToolId::Antigravity => dirs.push(home.join(".gemini/bin")),
        AiToolId::Opencode => dirs.push(home.join(".opencode/bin")),
        _ => {}
    }

    dirs.extend([
        home.join(".local/bin"),
        home.join(".npm-global/bin"),
        home.join(".bun/bin"),
        home.join(".volta/bin"),
        home.join("bin"),
        home.join("n/bin"),
        home.join(".local/share/pnpm"),
    ]);

    // Check nvm/mise versioned node bin directories without spawning a login shell.
    if let Ok(entries) = fs::read_dir(home.join(".nvm/versions/node")) {
        for entry in entries.flatten() {
            dirs.push(entry.path().join("bin"));
        }
    }
    if let Ok(entries) = fs::read_dir(home.join(".local/share/mise/installs/node")) {
        for entry in entries.flatten() {
            dirs.push(entry.path().join("bin"));
        }
    }

    if include_system_bins {
        #[cfg(target_os = "macos")]
        dirs.extend([
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr/local/bin"),
        ]);
        #[cfg(target_os = "linux")]
        dirs.extend([
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/usr/bin"),
        ]);
        #[cfg(target_os = "windows")]
        {
            // Windows GUI 进程未必继承完整交互式 PATH，补充 npm/pnpm/cargo/scoop 与常见安装目录。
            dirs.push(home.join(".cargo/bin"));
            dirs.push(home.join("scoop/shims"));
            if let Some(app_data) = env::var_os("APPDATA").map(PathBuf::from) {
                dirs.push(app_data.join("npm"));
            }
            if let Some(local_app) = env::var_os("LOCALAPPDATA").map(PathBuf::from) {
                dirs.push(local_app.join("pnpm"));
                dirs.push(local_app.join("Programs/OpenAI/Codex/bin"));
                dirs.push(local_app.join("Programs/claude"));
                dirs.push(local_app.join("Programs/agy/bin"));
            }
            if let Some(program_files) = env::var_os("ProgramFiles").map(PathBuf::from) {
                dirs.push(program_files.join("nodejs"));
            }
        }
    }
    dirs
}

fn is_executable_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn detect_desktop_bundle(
    tool_id: AiToolId,
    home: &Path,
    include_system_bins: bool,
) -> bool {
    let app_names: &[&str] = match tool_id {
        AiToolId::Claude => &["Claude.app"],
        AiToolId::Codex => &["Codex.app"],
        AiToolId::Antigravity => &["Antigravity.app"],
        AiToolId::Deepseek => &["DeepSeek.app"],
        AiToolId::Workbuddy => &["WorkBuddy.app", "WorkBuddy AI.app"],
        AiToolId::Muse => &["MuseLink.app", "Muse.app"],
        AiToolId::Zcode => &["ZCode.app"],
        AiToolId::Orca => &["Orca.app"],
        _ => &[],
    };
    if app_names.is_empty() {
        return false;
    }
    for name in app_names {
        if home.join("Applications").join(name).exists() {
            return true;
        }
        if include_system_bins && Path::new("/Applications").join(name).exists() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_only_installed_tools_under_home() {
        let home = std::env::temp_dir().join(format!("aixnn-disc-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::create_dir_all(home.join(".orca")).unwrap();

        let found = scan_installed_tools_at(&home, false);
        let ids: Vec<&str> = found.iter().map(|t| t.tool_id.as_str()).collect();
        assert!(ids.contains(&"claude"));
        assert!(ids.contains(&"codex"));
        assert!(ids.contains(&"orca"));
        assert!(!ids.contains(&"kimi"));
        assert!(!ids.contains(&"grokbot"));

        let _ = fs::remove_dir_all(&home);
    }
}
