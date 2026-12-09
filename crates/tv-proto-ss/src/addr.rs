//! SOCKS5-style address encoding used inside Shadowsocks headers
//! (shared implementation in tv-core).

pub use tv_core::address::socks::{decode, encode, encoded_len};
