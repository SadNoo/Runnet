//! Builds go/ (a wrapper around tailscale.com/tsnet) as a C archive with the
//! Go toolchain and links it. Needs `go` on PATH (or `RUNNET_GO`); the Go
//! version in go/go.mod is fetched automatically (GOTOOLCHAIN=auto).

use std::env;
use std::path::PathBuf;
use std::process::Command;

/// Tailscale features we never use; leaving them out shrinks the binary.
/// `ts_omit_logtail` also guarantees no logs are uploaded to Tailscale.
const OMIT: &[&str] = &[
    "logtail",
    "ssh",
    "taildrop",
    "drive",
    "aws",
    "kube",
    "tap",
    "tpm",
    "webclient",
    "capture",
    "clientupdate",
    "systray",
    "synology",
    "bird",
    "wakeonlan",
];

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let go_dir = manifest.join("go");
    for f in ["bridge.go", "go.mod", "go.sum"] {
        println!("cargo:rerun-if-changed={}", go_dir.join(f).display());
    }
    println!("cargo:rerun-if-env-changed=RUNNET_GO");

    let os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let goos = match os.as_str() {
        "macos" => "darwin",
        other => other,
    };
    let goarch = match arch.as_str() {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    let tags: Vec<String> = OMIT.iter().map(|t| format!("ts_omit_{t}")).collect();
    let lib = out.join("librunnet_tsgo.a");
    let go = env::var("RUNNET_GO").unwrap_or_else(|_| "go".into());
    let mut cmd = Command::new(&go);
    cmd.current_dir(&go_dir)
        .args(["build", "-buildmode=c-archive", "-trimpath", "-ldflags=-s -w"])
        .arg(format!("-tags={}", tags.join(",")))
        .arg("-o")
        .arg(&lib)
        .arg(".")
        .env("CGO_ENABLED", "1")
        .env("GOOS", goos)
        .env("GOARCH", goarch);
    if goos == "darwin" {
        let min = env::var("MACOSX_DEPLOYMENT_TARGET").unwrap_or_else(|_| "13.0".into());
        let flags = format!("-mmacosx-version-min={min}");
        cmd.env("CGO_CFLAGS", &flags).env("CGO_LDFLAGS", &flags).env("MACOSX_DEPLOYMENT_TARGET", &min);
    }
    // Cargo's cross-compilers, if set, are the right C compiler for cgo too.
    if let Ok(cc) = env::var(format!("CC_{}", env::var("TARGET").unwrap().replace('-', "_"))) {
        cmd.env("CC", cc);
    }
    let status = cmd.status().unwrap_or_else(|e| panic!("running `{go}` (install Go, or set RUNNET_GO): {e}"));
    assert!(status.success(), "building the Tailscale bridge (crates/runnet-tailscale/go) failed");

    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=runnet_tsgo");
    match goos {
        "darwin" => {
            for fw in ["CoreFoundation", "Security", "IOKit", "SystemConfiguration"] {
                println!("cargo:rustc-link-lib=framework={fw}");
            }
            println!("cargo:rustc-link-lib=resolv");
        }
        "linux" => {
            println!("cargo:rustc-link-lib=pthread");
            println!("cargo:rustc-link-lib=resolv");
        }
        _ => {}
    }
}
