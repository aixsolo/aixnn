// Prevents an additional console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(allowed) = aixnn_lib::restricted_usb_helper_invocation(&args) {
        if !allowed {
            std::process::exit(2);
        }
        std::process::exit(aixnn_lib::run_remote_usb_helper(&args[2..]));
    }
    if args.len() == 3 && args[1] == "lan" && args[2] == "status" {
        if let Err(error) = aixnn_lib::print_lan_status() {
            eprintln!("LAN status: {error}");
            std::process::exit(1);
        }
        return;
    }
    if args.len() == 3 && args[1] == "--check-login-origin" {
        if aixnn_lib::default_login_origin() != args[2] {
            std::process::exit(1);
        }
        return;
    }
    #[cfg(windows)]
    if args.len() == 2 && args[1] == "--benchmark-video" {
        std::process::exit(aixnn_lib::benchmark_video());
    }
    if args.get(1).map(String::as_str) == Some("--usb-helper") {
        std::process::exit(aixnn_lib::run_remote_usb_helper(&args[2..]));
    }
    if args.get(1).map(String::as_str) == Some("--virtual-lan-helper") {
        std::process::exit(aixnn_lib::run_virtual_lan_helper(&args[2..]));
    }
    if args.len() == 5 && args[1] == "mcp" && args[2] == "serve" && args[3] == "--profile" {
        if let Err(error) = aixnn_lib::run_mcp_stdio(&args[4]) {
            eprintln!("aixnn mcp serve failed: {error}");
            std::process::exit(1);
        }
        return;
    }
    if args.len() == 3 && args[1] == "mcp" && args[2] == "control" {
        if let Err(error) = aixnn_lib::run_aix_control_mcp_stdio() {
            eprintln!("aixnn mcp control failed: {error}");
            std::process::exit(1);
        }
        return;
    }
    if args.get(1).map(String::as_str) == Some("ssh-proxy") {
        if let Err(error) = aixnn_lib::run_ssh_proxy(&args[2..]) {
            eprintln!("aixnn ssh-proxy failed: {error}");
            std::process::exit(1);
        }
        return;
    }
    aixnn_lib::run()
}
