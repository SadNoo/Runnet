//! runnet core: routing engine, outbound abstraction and inbounds.
//!
//! Protocol crates (`runnet-proto-*`) implement [`Outbound`]; the binary wires them
//! into an [`Engine`] together with the rules from `runnet-config`.

pub mod address;
pub mod api;
pub mod dns;
pub mod engine;
pub mod fetch;
pub mod geoip;
pub mod group;
pub mod inbound;
pub mod logs;
pub mod net;
pub mod outbound;
pub mod probe;
pub mod process;
pub mod providers;
pub mod router;
pub mod ruleset;
pub mod sniff;
pub mod srs;
pub mod stats;
pub mod tailnet;
pub mod tls;
#[cfg(unix)]
pub mod tun;
pub mod udp;

pub use address::Address;
pub use dns::Dns;
pub use engine::Engine;
pub use outbound::{BoxStream, Outbound, ProxyStream};
pub use udp::{BoxUdp, UdpSession};
