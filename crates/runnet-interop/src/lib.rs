//! Test-only crate: interop tests against third-party servers (sing-box,
//! Xray, Hysteria) started as separate processes. See `tests/`.
//!
//! Each test is skipped unless the server binary is given by environment
//! variable: `SING_BOX_BIN`, `XRAY_BIN`, `HYSTERIA_BIN`.
