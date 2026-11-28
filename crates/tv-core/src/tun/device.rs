//! TUN device I/O on a raw file descriptor. One `read` returns one IP packet,
//! one `write` sends one IP packet.
//!
//! * macOS: utun prefixes every packet with a 4-byte address family header,
//!   stripped on read and added on write. The fd either comes from the
//!   Network Extension ([`find_ne_utun_fd`]) or is created as root ([`create_utun`]).
//! * Linux: `/dev/net/tun` with `IFF_NO_PI`, created by [`create_linux`].

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct TunDevice {
    fd: AsyncFd<OwnedFd>,
    /// macOS utun 4-byte AF header.
    af_header: bool,
    rbuf: Vec<u8>,
    wbuf: Vec<u8>,
}

impl TunDevice {
    /// Wraps a copy (`dup`) of `fd`; the caller keeps ownership of `fd`.
    pub fn from_fd(fd: RawFd, af_header: bool, mtu: u16) -> io::Result<Self> {
        // SAFETY: dup of a caller-provided fd; we own the duplicate.
        let dup = unsafe { libc::dup(fd) };
        if dup < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dup` is a fresh, valid fd owned by us.
        Self::from_owned(unsafe { OwnedFd::from_raw_fd(dup) }, af_header, mtu)
    }

    fn from_owned(fd: OwnedFd, af_header: bool, mtu: u16) -> io::Result<Self> {
        set_nonblocking(fd.as_raw_fd())?;
        let cap = mtu as usize + 64;
        // SAFETY: `fd` is an OwnedFd moved into the AsyncFd, so it stays open
        // and refers to the same file for the AsyncFd's whole lifetime.
        let fd = unsafe { AsyncFd::register(fd) }.map_err(|e| io::Error::other(e.to_string()))?;
        Ok(Self { fd, af_header, rbuf: vec![0u8; cap], wbuf: Vec::with_capacity(cap) })
    }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: plain fcntl on a valid fd.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

impl AsyncRead for TunDevice {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            let mut guard = ready!(this.fd.poll_read_ready(cx))?;
            let rbuf = &mut this.rbuf;
            let res = guard.try_io(|fd| {
                // SAFETY: reading into our own buffer of the given length.
                let n = unsafe { libc::read(fd.as_raw_fd(), rbuf.as_mut_ptr().cast(), rbuf.len()) };
                if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
            });
            match res {
                Ok(Ok(n)) => {
                    let skip = if this.af_header { 4 } else { 0 };
                    if n <= skip {
                        continue;
                    }
                    let pkt = &this.rbuf[skip..n];
                    let len = pkt.len().min(buf.remaining());
                    buf.put_slice(&pkt[..len]);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                Err(_would_block) => continue,
            }
        }
    }
}

impl AsyncWrite for TunDevice {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        this.wbuf.clear();
        if this.af_header {
            let af = if buf[0] >> 4 == 6 { libc::AF_INET6 } else { libc::AF_INET };
            this.wbuf.extend_from_slice(&(af as u32).to_be_bytes());
        }
        this.wbuf.extend_from_slice(buf);
        loop {
            let mut guard = ready!(this.fd.poll_write_ready(cx))?;
            let wbuf = &this.wbuf;
            let res = guard.try_io(|fd| {
                // SAFETY: writing our own initialized buffer.
                let n = unsafe { libc::write(fd.as_raw_fd(), wbuf.as_ptr().cast(), wbuf.len()) };
                if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
            });
            match res {
                Ok(Ok(_)) => return Poll::Ready(Ok(buf.len())),
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                Err(_would_block) => continue,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------- Linux

#[cfg(target_os = "linux")]
pub fn create_linux(name: &str, mtu: u16) -> io::Result<TunDevice> {
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;

    #[repr(C)]
    struct IfReq {
        name: [libc::c_char; libc::IFNAMSIZ],
        flags: libc::c_short,
        _pad: [u8; 22],
    }

    if name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "interface name too long"));
    }
    // SAFETY: open() with a valid C string.
    let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is valid and owned from here.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut req = IfReq { name: [0; libc::IFNAMSIZ], flags: IFF_TUN | IFF_NO_PI, _pad: [0; 22] };
    for (d, s) in req.name.iter_mut().zip(name.as_bytes()) {
        *d = *s as libc::c_char;
    }
    // SAFETY: TUNSETIFF takes a pointer to struct ifreq.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as _, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    TunDevice::from_owned(fd, false, mtu)
}

// ---------------------------------------------------------------- macOS

/// Finds the utun fd that NEPacketTunnelProvider opened in this process
/// (the same technique WireGuard and sing-box use on Apple platforms).
#[cfg(target_vendor = "apple")]
pub fn find_ne_utun_fd() -> Option<RawFd> {
    for fd in 0..1024 {
        let mut name = [0u8; libc::IFNAMSIZ];
        let mut len = name.len() as libc::socklen_t;
        // SAFETY: getsockopt with a correctly sized output buffer.
        let rc = unsafe {
            libc::getsockopt(fd, libc::SYSPROTO_CONTROL, libc::UTUN_OPT_IFNAME, name.as_mut_ptr().cast(), &mut len)
        };
        if rc == 0 && name.starts_with(b"utun") {
            return Some(fd);
        }
    }
    None
}

/// Creates a new utun interface (needs root). Returns the device and its name.
#[cfg(target_vendor = "apple")]
pub fn create_utun(mtu: u16) -> io::Result<(TunDevice, String)> {
    // SAFETY: standard utun creation sequence; all structs are zeroed and sized.
    unsafe {
        let fd = libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let mut info: libc::ctl_info = std::mem::zeroed();
        for (d, s) in info.ctl_name.iter_mut().zip(b"com.apple.net.utun_control") {
            *d = *s as libc::c_char;
        }
        if libc::ioctl(fd.as_raw_fd(), libc::CTLIOCGINFO, &mut info) < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut addr: libc::sockaddr_ctl = std::mem::zeroed();
        addr.sc_len = std::mem::size_of::<libc::sockaddr_ctl>() as u8;
        addr.sc_family = libc::AF_SYSTEM as u8;
        addr.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
        addr.sc_id = info.ctl_id;
        addr.sc_unit = 0; // let the kernel pick utunN
        if libc::connect(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_ctl).cast(),
            std::mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
        ) < 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut name = [0u8; libc::IFNAMSIZ];
        let mut len = name.len() as libc::socklen_t;
        if libc::getsockopt(
            fd.as_raw_fd(),
            libc::SYSPROTO_CONTROL,
            libc::UTUN_OPT_IFNAME,
            name.as_mut_ptr().cast(),
            &mut len,
        ) < 0
        {
            return Err(io::Error::last_os_error());
        }
        let name = String::from_utf8_lossy(&name[..(len as usize).saturating_sub(1)]).into_owned();
        Ok((TunDevice::from_owned(fd, true, mtu)?, name))
    }
}
