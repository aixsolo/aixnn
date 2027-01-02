mod build_video;
#[path = "build_audio.rs"]
mod build_audio;
#[path = "build_camera.rs"]
mod build_camera;

fn main() {
    build_video::build();
    build_audio::build();
    build_camera::build();
    // The CLI merges --config into TAURI_CONFIG before invoking Cargo. Keep
    // native credential names in the same installation namespace as the bundle.
    println!("cargo:rerun-if-changed=tauri.conf.json");
    println!("cargo:rerun-if-env-changed=TAURI_CONFIG");
    let base: serde_json::Value = serde_json::from_slice(
        &std::fs::read("tauri.conf.json").expect("read Tauri configuration"),
    )
    .expect("parse Tauri configuration");
    let override_config: Option<serde_json::Value> = std::env::var("TAURI_CONFIG")
        .ok()
        .map(|json| serde_json::from_str(&json).expect("parse merged Tauri CLI configuration"));
    let identifier = override_config
        .as_ref()
        .and_then(|config| config.get("identifier"))
        .or_else(|| base.get("identifier"))
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty() && !value.contains(['\n', '\r']))
        .expect("Tauri configuration needs a valid identifier");
    println!("cargo:rustc-env=AIXNN_BUILD_IDENTIFIER={identifier}");
    // Windows 默认主线程栈仅 1 MB（远小于 macOS/Linux 的 8 MB），Tauri 命令分发与 WebView2
    // 回调在非优化或深层异步 Future 场景下极易触发 0xc00000fd 栈溢出，显式提升至 8 MB。
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
            println!("cargo:rustc-link-arg-bin=aixnn=/STACK:8388608");
        } else {
            println!("cargo:rustc-link-arg-bin=aixnn=-Wl,--stack,8388608");
        }
    }
    tauri_build::build()
}
