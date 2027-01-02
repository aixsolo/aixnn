use std::env;
pub fn build() {
    println!("cargo:rerun-if-changed=src/native_video");
    let mut native = cc::Build::new();
    native.include("src/native_video").opt_level(3);
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    match os.as_str() {
        "windows" => {
            native.cpp(true).file("src/native_video/nvenc.cpp");
            for lib in [
                "runtimeobject", "winmm", "d3d11", "dxgi", "mfplat", "mf", "mfuuid", "ole32", "uuid", "strmiids",
            ] {
                println!("cargo:rustc-link-lib={lib}");
            }
        }
        "macos" | "ios" => {
            native
                .file("src/native_video/apple.m")
                .flag("-fobjc-arc")
                .flag("-fblocks");
            for framework in ["Foundation", "VideoToolbox", "CoreMedia", "CoreVideo"] {
                println!("cargo:rustc-link-lib=framework={framework}");
            }
            if os == "ios" {
                native.file("src/native_video/replay.m");
                for framework in ["UIKit", "CoreImage", "ReplayKit"] {
                    println!("cargo:rustc-link-lib=framework={framework}");
                }
            }
        }
        "linux" => {
            native.file("src/native_video/linux.c");
            println!("cargo:rustc-link-lib=dl");
        }
        "android" => {
            native.file("src/native_video/android.c");
            println!("cargo:rustc-link-lib=mediandk");
        }
        _ => return,
    }
    native.compile("aix_native_video");
}
