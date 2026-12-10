//! Which local process owns a connection, for PROCESS-NAME / PROCESS-PATH
//! rules: found by the connection's source address (the app socket's local
//! address and port), as seen by the SOCKS / HTTP inbound or the TUN stack.
//!
//! * macOS: libproc (`proc_listpids` / `proc_pidfdinfo`), all processes when
//!   running as root (the Network Extension is a system extension);
//! * Linux: `/proc/net/{tcp,udp}[6]` for the socket inode, then
//!   `/proc/<pid>/fd` for its owner;
//! * elsewhere (iOS, ...): unknown, so process rules never match.

use std::net::SocketAddr;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    /// Full executable path.
    pub path: String,
}

impl ProcessInfo {
    /// File name of the executable.
    pub fn name(&self) -> &str {
        Path::new(&self.path).file_name().and_then(|n| n.to_str()).unwrap_or(&self.path)
    }

    /// PROCESS-NAME: case-insensitive, `.exe` optional.
    pub fn name_matches(&self, want: &str) -> bool {
        let name = self.name();
        let strip = |s: &str| -> String {
            let l = s.to_ascii_lowercase();
            l.strip_suffix(".exe").map(str::to_string).unwrap_or(l)
        };
        strip(name) == strip(want)
    }

    pub fn path_matches(&self, want: &str) -> bool {
        self.path == want || (cfg!(target_os = "macos") && self.path.eq_ignore_ascii_case(want))
    }
}

/// Looks up the owner of the local socket `local` (blocking: scans the
/// process table; call from a blocking-capable thread).
pub fn find(network: Network, local: SocketAddr) -> Option<ProcessInfo> {
    imp::find(network, local)
}

/// Async wrapper running the scan on the blocking pool.
pub async fn lookup(network: Network, local: SocketAddr) -> Option<ProcessInfo> {
    tokio::task::spawn_blocking(move || find(network, local)).await.ok().flatten()
}

/// A socket bound to `bound` accepts `local` if the ports match and the
/// address is the same or a wildcard.
#[allow(dead_code)]
fn addr_matches(bound: SocketAddr, local: SocketAddr) -> bool {
    if bound.port() != local.port() {
        return false;
    }
    let canon = |a: std::net::IpAddr| match a {
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map(std::net::IpAddr::V4).unwrap_or(a),
        v4 => v4,
    };
    let (b, l) = (canon(bound.ip()), canon(local.ip()));
    b == l || b.is_unspecified()
}

#[cfg(target_os = "linux")]
mod imp {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::{Network, ProcessInfo, addr_matches};

    pub fn find(network: Network, local: SocketAddr) -> Option<ProcessInfo> {
        let tables: &[&str] = match network {
            Network::Tcp => &["/proc/net/tcp", "/proc/net/tcp6"],
            Network::Udp => &["/proc/net/udp", "/proc/net/udp6"],
        };
        // Exact address first; a wildcard-bound socket only if nothing else.
        let mut wildcard = None;
        let mut exact = None;
        for t in tables {
            let Ok(text) = std::fs::read_to_string(t) else { continue };
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                let (Some(addr), Some(inode)) = (cols.get(1).and_then(|a| parse_addr(a)), cols.get(9)) else {
                    continue;
                };
                let Ok(inode) = inode.parse::<u64>() else { continue };
                if inode == 0 || !addr_matches(addr, local) {
                    continue;
                }
                if addr.ip().is_unspecified() {
                    wildcard.get_or_insert(inode);
                } else {
                    exact.get_or_insert(inode);
                }
            }
        }
        owner(exact.or(wildcard)?)
    }

    /// `0100007F:1F90` (IPv4) or 32 hex digits (IPv6): each 32-bit word is
    /// the native-endian value of 4 network-order bytes, printed in hex.
    pub(super) fn parse_addr(s: &str) -> Option<SocketAddr> {
        let (ip, port) = s.split_once(':')?;
        let port = u16::from_str_radix(port, 16).ok()?;
        if ip.len() % 8 != 0 {
            return None;
        }
        let mut bytes = Vec::with_capacity(16);
        for i in 0..ip.len() / 8 {
            bytes.extend_from_slice(&u32::from_str_radix(&ip[i * 8..i * 8 + 8], 16).ok()?.to_ne_bytes());
        }
        let ip = match bytes.len() {
            4 => IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])),
            16 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?)),
            _ => return None,
        };
        Some(SocketAddr::new(ip, port))
    }

    fn owner(inode: u64) -> Option<ProcessInfo> {
        let want = format!("socket:[{inode}]");
        for entry in std::fs::read_dir("/proc").ok()?.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
            let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else { continue };
            for fd in fds.flatten() {
                if std::fs::read_link(fd.path()).is_ok_and(|l| l.as_os_str() == want.as_str()) {
                    let path = std::fs::read_link(entry.path().join("exe")).ok()?;
                    return Some(ProcessInfo { pid, path: path.to_string_lossy().into_owned() });
                }
            }
        }
        None
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::{Network, ProcessInfo, addr_matches};

    // From <sys/proc_info.h>.
    const PROC_ALL_PIDS: u32 = 1;
    const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
    const PROX_FDTYPE_SOCKET: u32 = 2;
    const SOCKINFO_IN: i32 = 1;
    const SOCKINFO_TCP: i32 = 2;
    const INI_IPV4: u8 = 0x1;
    const INI_IPV6: u8 = 0x2;

    /// Byte offsets inside `struct socket_fdinfo` (`pfi` is 24 bytes, then
    /// `struct socket_info psi`). Checked against the SDK in a test.
    pub(super) mod off {
        pub const SOI_PROTOCOL: usize = 24 + 156;
        pub const SOI_KIND: usize = 24 + 232;
        /// `soi_proto.pri_in` (also the start of `pri_tcp.tcpsi_ini`).
        pub const PRI_IN: usize = 24 + 240;
        pub const INSI_LPORT: usize = 4;
        pub const INSI_VFLAG: usize = 24;
        pub const INSI_LADDR: usize = 48;
        /// Large enough for `struct socket_fdinfo` on every macOS so far.
        pub const BUF: usize = 1024;
    }

    fn i32_at(b: &[u8], o: usize) -> i32 {
        i32::from_ne_bytes(b[o..o + 4].try_into().unwrap())
    }

    pub fn find(network: Network, local: SocketAddr) -> Option<ProcessInfo> {
        let proto = match network {
            Network::Tcp => libc::IPPROTO_TCP,
            Network::Udp => libc::IPPROTO_UDP,
        };
        let mut wildcard = None;
        for pid in pids() {
            for fd in socket_fds(pid) {
                let Some(bound) = socket_local(pid, fd, proto) else { continue };
                if !addr_matches(bound, local) {
                    continue;
                }
                if !bound.ip().is_unspecified() {
                    return info(pid);
                }
                wildcard.get_or_insert(pid);
            }
        }
        info(wildcard?)
    }

    fn pids() -> Vec<i32> {
        // SAFETY: a null buffer asks for the size; then fill a buffer of it.
        unsafe {
            let n = libc::proc_listpids(PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0);
            if n <= 0 {
                return Vec::new();
            }
            let mut v = vec![0i32; n as usize / 4 + 64];
            let n = libc::proc_listpids(PROC_ALL_PIDS, 0, v.as_mut_ptr().cast(), (v.len() * 4) as libc::c_int);
            v.truncate(n.max(0) as usize / 4);
            v.retain(|&p| p > 0);
            v
        }
    }

    fn socket_fds(pid: i32) -> Vec<i32> {
        let size = std::mem::size_of::<libc::proc_fdinfo>();
        // SAFETY: as above, size query then fill.
        unsafe {
            let n = libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0);
            if n <= 0 {
                return Vec::new();
            }
            let cap = n as usize / size + 16;
            let mut v: Vec<libc::proc_fdinfo> = Vec::with_capacity(cap);
            let n =
                libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, v.as_mut_ptr().cast(), (cap * size) as libc::c_int);
            if n <= 0 {
                return Vec::new();
            }
            v.set_len((n as usize / size).min(cap));
            v.into_iter().filter(|f| f.proc_fdtype == PROX_FDTYPE_SOCKET).map(|f| f.proc_fd).collect()
        }
    }

    fn socket_local(pid: i32, fd: i32, proto: i32) -> Option<SocketAddr> {
        let mut buf = vec![0u8; off::BUF];
        // SAFETY: the kernel writes at most `buf.len()` bytes.
        let n = unsafe {
            libc::proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, buf.as_mut_ptr().cast(), buf.len() as libc::c_int)
        };
        if n <= 0 || (n as usize) < off::PRI_IN + 80 {
            return None;
        }
        let kind = i32_at(&buf, off::SOI_KIND);
        if !(kind == SOCKINFO_IN || kind == SOCKINFO_TCP) || i32_at(&buf, off::SOI_PROTOCOL) != proto {
            return None;
        }
        let ini = &buf[off::PRI_IN..];
        // insi_lport holds the port in network byte order.
        let port = u16::from_be(i32_at(ini, off::INSI_LPORT) as u16);
        let vflag = ini[off::INSI_VFLAG];
        let laddr = &ini[off::INSI_LADDR..off::INSI_LADDR + 16];
        let ip = if vflag & INI_IPV4 != 0 {
            IpAddr::V4(Ipv4Addr::new(laddr[12], laddr[13], laddr[14], laddr[15]))
        } else if vflag & INI_IPV6 != 0 {
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(laddr).unwrap()))
        } else {
            return None;
        };
        Some(SocketAddr::new(ip, port))
    }

    fn info(pid: i32) -> Option<ProcessInfo> {
        let mut buf = vec![0u8; 4 * libc::MAXPATHLEN as usize];
        // SAFETY: the kernel writes at most `buf.len()` bytes.
        let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n <= 0 {
            return None;
        }
        buf.truncate(n as usize);
        Some(ProcessInfo { pid: pid as u32, path: String::from_utf8_lossy(&buf).into_owned() })
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod imp {
    use std::net::SocketAddr;

    use super::{Network, ProcessInfo};

    pub fn find(_: Network, _: SocketAddr) -> Option<ProcessInfo> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_matching() {
        let p = ProcessInfo { pid: 1, path: "/Applications/Telegram.app/Contents/MacOS/Telegram".into() };
        assert_eq!(p.name(), "Telegram");
        assert!(p.name_matches("telegram"));
        assert!(p.name_matches("Telegram.exe"));
        assert!(!p.name_matches("Tele"));
        assert!(p.path_matches("/Applications/Telegram.app/Contents/MacOS/Telegram"));
    }

    #[test]
    fn wildcard_and_mapped() {
        let l: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        assert!(addr_matches("0.0.0.0:5000".parse().unwrap(), l));
        assert!(addr_matches("[::]:5000".parse().unwrap(), l));
        assert!(addr_matches("[::ffff:127.0.0.1]:5000".parse().unwrap(), l));
        assert!(!addr_matches("127.0.0.2:5000".parse().unwrap(), l));
        assert!(!addr_matches("127.0.0.1:5001".parse().unwrap(), l));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_net_addresses() {
        if cfg!(target_endian = "little") {
            assert_eq!(imp::parse_addr("0100007F:1F90"), Some("127.0.0.1:8080".parse().unwrap()));
            assert_eq!(imp::parse_addr("00000000000000000000000001000000:0050"), Some("[::1]:80".parse().unwrap()));
            assert_eq!(
                imp::parse_addr("0000000000000000FFFF00000100007F:0050"),
                Some("[::ffff:127.0.0.1]:80".parse().unwrap())
            );
        }
    }

    /// Our own sockets must be found, with our own executable.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn finds_own_sockets() {
        let me = std::env::current_exe().unwrap();
        let me = std::fs::canonicalize(&me).unwrap_or(me);
        let check = |p: Option<ProcessInfo>| {
            let p = p.expect("own socket found");
            assert_eq!(p.pid, std::process::id());
            let got = std::fs::canonicalize(&p.path).unwrap_or_else(|_| p.path.clone().into());
            assert_eq!(got, me);
        };
        // TCP: the client side of a loopback connection.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        check(find(Network::Tcp, c.local_addr().unwrap()));
        // UDP: a socket bound to the wildcard address.
        let u = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let port = u.local_addr().unwrap().port();
        check(find(Network::Udp, SocketAddr::from(([127, 0, 0, 1], port))));
        // Nobody: a port we just released.
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        assert_eq!(find(Network::Tcp, free), None);
    }

    /// The offsets above against the SDK headers, when a C compiler is there.
    #[cfg(target_os = "macos")]
    #[test]
    fn socket_fdinfo_layout() {
        let dir = std::env::temp_dir().join(format!("runnet-procinfo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("o.c");
        std::fs::write(
            &src,
            r#"#include <stdio.h>
#include <stddef.h>
#include <sys/proc_info.h>
int main(void) {
  printf("%zu %zu %zu %zu %zu %zu %zu\n",
    offsetof(struct socket_fdinfo, psi.soi_protocol),
    offsetof(struct socket_fdinfo, psi.soi_kind),
    offsetof(struct socket_fdinfo, psi.soi_proto.pri_in),
    offsetof(struct in_sockinfo, insi_lport),
    offsetof(struct in_sockinfo, insi_vflag),
    offsetof(struct in_sockinfo, insi_laddr),
    sizeof(struct socket_fdinfo));
  return 0;
}
"#,
        )
        .unwrap();
        let exe = dir.join("o");
        let Ok(st) = std::process::Command::new("cc").arg(&src).arg("-o").arg(&exe).status() else {
            eprintln!("no C compiler; skipping layout check");
            return;
        };
        assert!(st.success());
        let out = std::process::Command::new(&exe).output().unwrap();
        let v: Vec<usize> =
            String::from_utf8(out.stdout).unwrap().split_whitespace().map(|x| x.parse().unwrap()).collect();
        use imp::off;
        assert_eq!(
            v[..6],
            [off::SOI_PROTOCOL, off::SOI_KIND, off::PRI_IN, off::INSI_LPORT, off::INSI_VFLAG, off::INSI_LADDR]
        );
        assert!(v[6] <= off::BUF, "socket_fdinfo is {} bytes", v[6]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
