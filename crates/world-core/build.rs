use std::{env, process::Command};

fn main() {
    println!("cargo:rustc-check-cfg=cfg(world_clients)");
    if env::var_os("CARGO_FEATURE_NATIVE_CLIENTS").is_none() {
        return;
    }
    let target = env::var("TARGET").unwrap();
    assert!(
        matches!(
            target.as_str(),
            "x86_64-unknown-linux-musl" | "x86_64-unknown-linux-gnu"
        ),
        "native-clients currently targets x86_64 Linux"
    );
    println!("cargo:rerun-if-changed=native");
    for key in [
        "GO",
        "GOPROXY",
        "GOTOOLCHAIN",
        "CC_x86_64_unknown_linux_musl",
    ] {
        println!("cargo:rerun-if-env-changed={key}");
    }
    let out = env::var("OUT_DIR").unwrap();
    let mut build = Command::new("bash");
    build.arg("native/build.sh").arg(&out).arg(&target);
    if target.ends_with("-musl") {
        build.env(
            "CC",
            env::var("CC_x86_64_unknown_linux_musl").unwrap_or_else(|_| "musl-gcc".into()),
        );
    }
    assert!(
        build.status().expect("start native client build").success(),
        "native client build failed"
    );
    println!("cargo:rustc-cfg=world_clients");
    println!("cargo:rustc-link-search=native={out}");
    println!("cargo:rustc-link-lib=static=worldclients");
}
