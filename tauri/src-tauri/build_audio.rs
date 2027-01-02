//! Compile the small ScreenCaptureKit audio bridge only for macOS targets.
use std::{env, path::PathBuf, process::Command};
pub fn build() {
    println!("cargo:rerun-if-changed=src/remote_audio/macos.m");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86_64") => "x86_64",
        _ => panic!("Unsupported macOS audio architecture"),
    };
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let object = out.join("aix_system_audio.o");
    let status = Command::new("xcrun")
        .args([
            "clang",
            "-x",
            "objective-c",
            "-fobjc-arc",
            "-fblocks",
            "-Werror",
            "-Wno-deprecated-declarations",
            "-arch",
            arch,
            "-mmacosx-version-min=10.15",
            "-c",
            "src/remote_audio/macos.m",
            "-o",
        ])
        .arg(&object)
        .status()
        .expect("Xcode clang is required for the macOS audio bridge");
    assert!(
        status.success(),
        "Unable to compile macOS system audio bridge"
    );
    let status = Command::new("xcrun")
        .args(["ar", "crs"])
        .arg(out.join("libaix_system_audio.a"))
        .arg(object)
        .status()
        .expect("Xcode ar");
    assert!(status.success(), "Unable to archive macOS audio bridge");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=aix_system_audio");
    for framework in [
        "AVFoundation",
        "Foundation",
        "CoreMedia",
        "AudioToolbox",
        "CoreGraphics",
    ] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
    // Older macOS must still launch the app; the bridge returns unavailable.
    println!("cargo:rustc-link-arg=-Wl,-weak_framework,ScreenCaptureKit");
}
