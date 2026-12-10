//! SOCKS5-style address encoding used inside Shadowsocks headers
//! (shared implementation in runnet-core).

pub use runnet_core::address::socks::{decode, encode, encoded_len};
