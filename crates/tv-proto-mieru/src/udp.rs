//! mieru over UDP (`transport: udp`).
//!
//! Every datagram is one segment carrying its own nonce:
//!
//! ```text
//! nonce(24) | meta(32)+tag | padding 1 | payload+tag | padding 2
//! ```
//!
//! The metadata and the payload are sealed with the same nonce. A session
//! is a reliable, ordered byte stream on top of that (the same stream the
//! TCP underlay carries: a SOCKS5 request in the open request, the SOCKS5
//! reply as the first data). Reliability follows what the official client
//! and server do on the wire (docs/protocol.md plus black-box observation):
//!
//! * open / close requests and data segments consume a sequence number
//!   (per direction, from 0); pure acks reuse the last one sent;
//! * `unack` is cumulative: the next sequence expected from the peer;
//!   `window` is the number of free receive slots, in segments;
//! * `fragment` counts the segments of one write still to come;
//! * an idle session sends a bare ack every 4-6 s as keepalive;
//! * close: closeSessionRequest, answered by closeSessionResponse (neither
//!   is acked).
//!
//! Retransmission timing and congestion control are ours: RTO from smoothed
//! RTT, fast retransmit after three duplicate acks, AIMD window.
//!
//! One UDP socket per session; the session runs in a task and the caller
//! gets the other end of an in-memory duplex stream.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep_until};

use crate::proto::*;

/// Datagram size limit (mieru's default MTU).
const MTU: usize = 1400;
const OVERHEAD: usize = NONCE_LEN + META_FRAME + TAG_LEN;
/// Largest payload per segment.
pub const MAX_PAYLOAD: usize = MTU - OVERHEAD;
/// Receive window, in segments.
const RECV_WINDOW: usize = WINDOW as usize;
const INITIAL_CWND: f64 = 32.0;
const MAX_CWND: f64 = 2048.0;
const INITIAL_RTO: Duration = Duration::from_millis(500);
const MIN_RTO: Duration = Duration::from_millis(100);
const MAX_RTO: Duration = Duration::from_secs(4);
/// A segment sent this many times without an ack ends the session.
const MAX_SENDS: u32 = 12;
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
/// No datagram from the server for this long ends the session (it sends
/// keepalives every few seconds).
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSE_RETRY: Duration = Duration::from_secs(1);
const CLOSE_TRIES: u32 = 3;
/// In-memory buffer between the session task and the caller.
const DUPLEX_BUF: usize = 256 * 1024;

fn other(msg: impl Into<String>) -> io::Error {
    io::Error::other(format!("mieru udp: {}", msg.into()))
}

/// Opens a session over `sock` (connected to the server) and returns the
/// caller's end of the stream. `socks_request` goes in the open request.
pub fn open(sock: UdpSocket, username: &str, password: &str, socks_request: &[u8]) -> DuplexStream {
    assert!(socks_request.len() <= MAX_SESSION_PAYLOAD);
    let (app, ours) = tokio::io::duplex(DUPLEX_BUF);
    let mut s = Session::new(Arc::new(sock), username, password);
    let req = socks_request.to_vec();
    tokio::spawn(async move {
        if let Err(e) = s.run(ours, req).await {
            tracing::debug!("mieru udp session {:08x}: {e}", s.sid);
        }
    });
    app
}

struct Out {
    ty: u8,
    payload: Vec<u8>,
    frag: u8,
    sent: Instant,
    sends: u32,
}

/// Keys for sealing (current time) and opening (now and the neighbours),
/// refreshed every few seconds.
struct Keys {
    hashed: [u8; 32],
    at: Instant,
    current: [u8; 32],
    candidates: [[u8; 32]; 3],
    /// Index of the candidate that last worked.
    last: usize,
}

impl Keys {
    fn new(hashed: [u8; 32]) -> Self {
        Self { hashed, at: Instant::now(), current: current_key(&hashed), candidates: candidate_keys(&hashed), last: 0 }
    }

    fn refresh(&mut self) {
        if self.at.elapsed() > Duration::from_secs(5) {
            self.at = Instant::now();
            self.current = current_key(&self.hashed);
            self.candidates = candidate_keys(&self.hashed);
        }
    }
}

struct Session {
    sock: Arc<UdpSocket>,
    username: String,
    keys: Keys,
    sid: u32,
    started: Instant,
    // sending
    next_seq: u32,
    inflight: BTreeMap<u32, Out>,
    peer_una: u32,
    peer_win: usize,
    cwnd: f64,
    ssthresh: f64,
    srtt: Option<Duration>,
    rttvar: Duration,
    rto: Duration,
    dups: u32,
    // receiving
    rcv_next: u32,
    ooo: BTreeMap<u32, (u8, Vec<u8>)>,
    /// In-order bytes waiting for the caller.
    deliver: VecDeque<u8>,
    /// The server's SOCKS5 reply, until complete.
    reply: Option<Vec<u8>>,
    ack_due: bool,
    last_recv: Instant,
    next_keepalive: Instant,
    // lifecycle
    opened: bool,
    app_eof: bool,
    close_sent: Option<(Instant, u32, u32)>,
    peer_closed: bool,
    done: bool,
}

/// What a received segment asks the session to do with the stream.
enum Item {
    Open,
    Data,
    Close,
}

impl Session {
    fn new(sock: Arc<UdpSocket>, username: &str, password: &str) -> Self {
        let now = Instant::now();
        let mut sid = 0;
        while sid == 0 {
            sid = rand::random();
        }
        Self {
            sock,
            username: username.to_string(),
            keys: Keys::new(hashed_password(username, password)),
            sid,
            started: now,
            next_seq: 0,
            inflight: BTreeMap::new(),
            peer_una: 0,
            peer_win: RECV_WINDOW,
            cwnd: INITIAL_CWND,
            ssthresh: MAX_CWND,
            srtt: None,
            rttvar: Duration::ZERO,
            rto: INITIAL_RTO,
            dups: 0,
            rcv_next: 0,
            ooo: BTreeMap::new(),
            deliver: VecDeque::new(),
            reply: Some(Vec::new()),
            ack_due: false,
            last_recv: now,
            next_keepalive: now + keepalive_delay(),
            opened: false,
            app_eof: false,
            close_sent: None,
            peer_closed: false,
            done: false,
        }
    }

    async fn run(&mut self, app: DuplexStream, socks_request: Vec<u8>) -> io::Result<()> {
        let (mut app_r, mut app_w) = tokio::io::split(app);
        let sock = self.sock.clone();
        self.push(OPEN_SESSION_REQUEST, socks_request, 0).await?;
        let mut buf = vec![0u8; 65536];
        let mut abuf = vec![0u8; MAX_PAYLOAD * 16];
        let result = loop {
            if self.done && self.deliver.is_empty() {
                break Ok(());
            }
            let room = self.send_limit().saturating_sub(self.inflight.len());
            let can_read = self.opened && !self.app_eof && !self.peer_closed && self.close_sent.is_none() && room > 0;
            let read_len = (room * MAX_PAYLOAD).min(abuf.len());
            let deadline = self.deadline();
            tokio::select! {
                r = sock.recv(&mut buf) => {
                    let n = match r {
                        Ok(n) => n,
                        // ICMP errors (e.g. port unreachable) surface here;
                        // retransmission or the idle timeout decide.
                        Err(_) => continue,
                    };
                    if let Err(e) = self.on_datagram(&buf[..n]).await {
                        break Err(e);
                    }
                    let mut failed = None;
                    while let Ok(n) = sock.try_recv(&mut buf) {
                        if let Err(e) = self.on_datagram(&buf[..n]).await {
                            failed = Some(e);
                            break;
                        }
                    }
                    if let Some(e) = failed {
                        break Err(e);
                    }
                    if self.ack_due
                        && let Err(e) = self.send_ack().await
                    {
                        break Err(e);
                    }
                }
                r = app_r.read(&mut abuf[..read_len]), if can_read => {
                    match r {
                        Ok(0) | Err(_) => self.app_eof = true,
                        Ok(n) => {
                            let chunks: Vec<Vec<u8>> = abuf[..n].chunks(MAX_PAYLOAD).map(<[u8]>::to_vec).collect();
                            let total = chunks.len();
                            for (i, c) in chunks.into_iter().enumerate() {
                                let frag = (total - 1 - i).min(255) as u8;
                                if let Err(e) = self.push(DATA_CLIENT_TO_SERVER, c, frag).await {
                                    return self.finish(&mut app_w, Err(e)).await;
                                }
                            }
                        }
                    }
                }
                r = app_w.write(self.deliver.as_slices().0), if !self.deliver.is_empty() => {
                    match r {
                        Ok(n) => {
                            self.deliver.drain(..n);
                        }
                        // The caller dropped its end: stop reading.
                        Err(_) => {
                            self.deliver.clear();
                            self.app_eof = true;
                        }
                    }
                }
                _ = sleep_until(deadline) => {
                    if let Err(e) = self.on_timer().await {
                        break Err(e);
                    }
                }
            }
            if let Err(e) = self.maybe_close().await {
                break Err(e);
            }
        };
        self.finish(&mut app_w, result).await
    }

    async fn finish(
        &mut self,
        app_w: &mut tokio::io::WriteHalf<DuplexStream>,
        result: io::Result<()>,
    ) -> io::Result<()> {
        let _ = app_w.shutdown().await;
        result
    }

    fn send_limit(&self) -> usize {
        (self.cwnd as usize).min(self.peer_win).clamp(1, RECV_WINDOW)
    }

    fn free_window(&self) -> u16 {
        let used = self.ooo.len() + self.deliver.len().div_ceil(MAX_PAYLOAD);
        RECV_WINDOW.saturating_sub(used) as u16
    }

    fn deadline(&self) -> Instant {
        let mut d = self.next_keepalive.min(self.last_recv + IDLE_TIMEOUT);
        if let Some(o) = self.inflight.values().next() {
            d = d.min(o.sent + self.rto);
        }
        if !self.opened {
            d = d.min(self.started + OPEN_TIMEOUT);
        }
        if let Some((at, _, _)) = self.close_sent {
            d = d.min(at + CLOSE_RETRY);
        }
        d
    }

    /// Seals one segment into a datagram.
    fn seal(&mut self, ty: u8, seq: u32, payload: &[u8], frag: u8) -> Vec<u8> {
        self.keys.refresh();
        let nonce = new_nonce(&self.username);
        let session = is_session_type(ty);
        let data_len = if payload.is_empty() { 0 } else { payload.len() + TAG_LEN };
        let room = MTU - NONCE_LEN - META_FRAME - data_len;
        let prefix = if session || payload.is_empty() || room == 0 { 0 } else { rand::random_range(0..=1usize) };
        let suffix = rand::random_range(0..=(room - prefix).min(192));
        let mut meta = if session {
            Meta::session(ty, self.sid, seq, payload.len() as u16, suffix as u8)
        } else {
            Meta::data(ty, self.sid, seq, prefix as u8, payload.len() as u16, suffix as u8)
        };
        meta.unack = self.rcv_next;
        meta.window = self.free_window();
        meta.frag = frag;
        let cipher = Cipher::new(&self.keys.current, nonce);
        let mut pkt = Vec::with_capacity(MTU);
        pkt.extend_from_slice(&nonce);
        cipher.clone().seal_into(&meta.encode(), &mut pkt);
        if !payload.is_empty() {
            random_padding(&mut pkt, prefix);
            cipher.clone().seal_into(payload, &mut pkt);
        }
        random_padding(&mut pkt, suffix);
        pkt
    }

    async fn send_raw(&mut self, pkt: &[u8]) -> io::Result<()> {
        self.sock.send(pkt).await?;
        self.next_keepalive = Instant::now() + keepalive_delay();
        Ok(())
    }

    /// Sends a new sequenced segment and keeps it for retransmission.
    async fn push(&mut self, ty: u8, payload: Vec<u8>, frag: u8) -> io::Result<()> {
        let seq = self.next_seq;
        self.next_seq += 1;
        let pkt = self.seal(ty, seq, &payload, frag);
        self.ack_due = false;
        self.send_raw(&pkt).await?;
        self.inflight.insert(seq, Out { ty, payload, frag, sent: Instant::now(), sends: 1 });
        Ok(())
    }

    async fn retransmit(&mut self, seq: u32) -> io::Result<()> {
        let Some(o) = self.inflight.get(&seq) else { return Ok(()) };
        if o.sends >= MAX_SENDS {
            return Err(other("server stopped acknowledging"));
        }
        let (ty, payload, frag) = (o.ty, o.payload.clone(), o.frag);
        let pkt = self.seal(ty, seq, &payload, frag);
        self.ack_due = false;
        self.send_raw(&pkt).await?;
        if let Some(o) = self.inflight.get_mut(&seq) {
            o.sends += 1;
            o.sent = Instant::now();
        }
        Ok(())
    }

    async fn send_ack(&mut self) -> io::Result<()> {
        let seq = self.next_seq.saturating_sub(1);
        let pkt = self.seal(ACK_CLIENT_TO_SERVER, seq, &[], 0);
        self.ack_due = false;
        self.send_raw(&pkt).await
    }

    async fn send_close(&mut self, ty: u8, seq: u32) -> io::Result<()> {
        let pkt = self.seal(ty, seq, &[], 0);
        self.send_raw(&pkt).await
    }

    async fn on_timer(&mut self) -> io::Result<()> {
        let now = Instant::now();
        if !self.opened && now >= self.started + OPEN_TIMEOUT {
            return Err(other("no answer to the open request"));
        }
        if now >= self.last_recv + IDLE_TIMEOUT {
            return Err(other("server silent"));
        }
        if let Some((at, seq, tries)) = self.close_sent
            && now >= at + CLOSE_RETRY
        {
            if tries >= CLOSE_TRIES {
                self.done = true;
                return Ok(());
            }
            self.send_close(CLOSE_SESSION_REQUEST, seq).await?;
            self.close_sent = Some((now, seq, tries + 1));
        }
        // Retransmit what timed out (oldest first), then back off.
        let rto = self.rto;
        let expired: Vec<u32> =
            self.inflight.iter().filter(|(_, o)| now >= o.sent + rto).map(|(s, _)| *s).take(64).collect();
        if !expired.is_empty() {
            for seq in expired {
                self.retransmit(seq).await?;
            }
            self.ssthresh = (self.cwnd / 2.0).max(4.0);
            self.cwnd = self.ssthresh;
            self.rto = (self.rto * 2).min(MAX_RTO);
        }
        if now >= self.next_keepalive {
            self.send_ack().await?;
        }
        Ok(())
    }

    async fn maybe_close(&mut self) -> io::Result<()> {
        if self.app_eof && self.inflight.is_empty() && self.close_sent.is_none() && !self.peer_closed && self.opened {
            let seq = self.next_seq;
            self.next_seq += 1;
            self.send_close(CLOSE_SESSION_REQUEST, seq).await?;
            self.close_sent = Some((Instant::now(), seq, 1));
        }
        Ok(())
    }

    async fn on_datagram(&mut self, pkt: &[u8]) -> io::Result<()> {
        let Some((meta, payload)) = self.open_datagram(pkt) else { return Ok(()) };
        if meta.session_id != self.sid {
            return Ok(());
        }
        self.last_recv = Instant::now();
        match meta.ty {
            OPEN_SESSION_RESPONSE => {
                if meta.status != 0 {
                    return Err(other(format!("open refused (status {})", meta.status)));
                }
                self.on_ack(1, None, false);
                self.receive(meta.seq, Item::Open, payload).await?;
            }
            DATA_SERVER_TO_CLIENT => {
                self.on_ack(meta.unack, Some(meta.window), true);
                self.receive(meta.seq, Item::Data, payload).await?;
            }
            ACK_SERVER_TO_CLIENT => self.on_ack(meta.unack, Some(meta.window), true),
            CLOSE_SESSION_REQUEST => self.receive(meta.seq, Item::Close, payload).await?,
            CLOSE_SESSION_RESPONSE => self.done = true,
            _ => {}
        }
        Ok(())
    }

    fn open_datagram(&mut self, pkt: &[u8]) -> Option<(Meta, Vec<u8>)> {
        if pkt.len() < NONCE_LEN + META_FRAME {
            return None;
        }
        let nonce: [u8; NONCE_LEN] = pkt[..NONCE_LEN].try_into().ok()?;
        self.keys.refresh();
        let order = [self.keys.last, (self.keys.last + 1) % 3, (self.keys.last + 2) % 3];
        for i in order {
            let cipher = Cipher::new(&self.keys.candidates[i], nonce);
            let mut m = pkt[NONCE_LEN..NONCE_LEN + META_FRAME].to_vec();
            if cipher.clone().open_in_place(&mut m).is_err() {
                continue;
            }
            self.keys.last = i;
            let meta = Meta::decode(&m)?;
            let plen = meta.payload_len as usize;
            if plen == 0 {
                return Some((meta, Vec::new()));
            }
            let start = NONCE_LEN + META_FRAME + meta.prefix_len as usize;
            let mut body = pkt.get(start..start + plen + TAG_LEN)?.to_vec();
            let n = cipher.clone().open_in_place(&mut body).ok()?;
            body.truncate(n);
            return Some((meta, body));
        }
        None
    }

    /// Cumulative ack: `una` is the next sequence the server expects.
    fn on_ack(&mut self, una: u32, window: Option<u16>, count_dups: bool) {
        if let Some(w) = window {
            self.peer_win = w as usize;
        }
        if una > self.peer_una {
            let now = Instant::now();
            let mut sample = None;
            let acked: Vec<u32> = self.inflight.range(..una).map(|(s, _)| *s).collect();
            for seq in acked {
                if let Some(o) = self.inflight.remove(&seq) {
                    if o.sends == 1 {
                        sample = Some(now - o.sent);
                    }
                    self.cwnd = if self.cwnd < self.ssthresh { self.cwnd + 1.0 } else { self.cwnd + 1.0 / self.cwnd };
                    self.cwnd = self.cwnd.min(MAX_CWND);
                }
            }
            if let Some(rtt) = sample {
                self.update_rtt(rtt);
            }
            self.peer_una = una;
            self.dups = 0;
        } else if count_dups && una == self.peer_una && !self.inflight.is_empty() {
            self.dups += 1;
            if self.dups == 3 {
                // Fast retransmit happens on the next timer tick: mark the
                // oldest segment as expired.
                if let Some(o) = self.inflight.values_mut().next() {
                    o.sent = Instant::now() - self.rto;
                }
                self.ssthresh = (self.cwnd / 2.0).max(4.0);
                self.cwnd = self.ssthresh;
            }
        }
    }

    fn update_rtt(&mut self, rtt: Duration) {
        match self.srtt {
            None => {
                self.srtt = Some(rtt);
                self.rttvar = rtt / 2;
            }
            Some(srtt) => {
                let diff = srtt.abs_diff(rtt);
                self.rttvar = (self.rttvar * 3 + diff) / 4;
                self.srtt = Some((srtt * 7 + rtt) / 8);
            }
        }
        self.rto = (self.srtt.unwrap() + self.rttvar * 4).clamp(MIN_RTO, MAX_RTO);
    }

    /// A sequenced segment from the server: apply in order.
    async fn receive(&mut self, seq: u32, item: Item, payload: Vec<u8>) -> io::Result<()> {
        if seq < self.rcv_next {
            self.ack_due = true; // duplicate: our ack was lost
            return Ok(());
        }
        if seq > self.rcv_next {
            if ((seq - self.rcv_next) as usize) < RECV_WINDOW {
                let ty = match item {
                    Item::Open => OPEN_SESSION_RESPONSE,
                    Item::Data => DATA_SERVER_TO_CLIENT,
                    Item::Close => CLOSE_SESSION_REQUEST,
                };
                self.ooo.insert(seq, (ty, payload));
            }
            self.ack_due = true;
            return Ok(());
        }
        self.apply(item, payload).await?;
        self.rcv_next += 1;
        while let Some((ty, p)) = self.ooo.remove(&self.rcv_next) {
            let item = match ty {
                OPEN_SESSION_RESPONSE => Item::Open,
                CLOSE_SESSION_REQUEST => Item::Close,
                _ => Item::Data,
            };
            self.apply(item, p).await?;
            self.rcv_next += 1;
        }
        Ok(())
    }

    async fn apply(&mut self, item: Item, payload: Vec<u8>) -> io::Result<()> {
        match item {
            Item::Open => self.opened = true,
            Item::Data => {
                self.ack_due = true;
                self.take_data(payload)?;
            }
            Item::Close => {
                self.peer_closed = true;
                let seq = self.next_seq;
                self.next_seq += 1;
                self.send_close(CLOSE_SESSION_RESPONSE, seq).await?;
                self.inflight.clear();
                self.done = true;
            }
        }
        Ok(())
    }

    /// Strips the server's SOCKS5 reply, then queues data for the caller.
    fn take_data(&mut self, data: Vec<u8>) -> io::Result<()> {
        let Some(reply) = &mut self.reply else {
            self.deliver.extend(data);
            return Ok(());
        };
        reply.extend_from_slice(&data);
        let Some(len) = socks_reply_len(reply) else { return Ok(()) };
        if reply.len() < len {
            return Ok(());
        }
        if reply[1] != 0 {
            return Err(other(format!("server could not connect (SOCKS5 reply {})", reply[1])));
        }
        let rest = reply.split_off(len);
        self.reply = None;
        self.deliver.extend(rest);
        Ok(())
    }
}

/// Length of a SOCKS5 reply, once the header says.
fn socks_reply_len(b: &[u8]) -> Option<usize> {
    if b.len() < 5 {
        return None;
    }
    Some(match b[3] {
        1 => 4 + 4 + 2,
        4 => 4 + 16 + 2,
        3 => 4 + 1 + b[4] as usize + 2,
        _ => 4 + 4 + 2,
    })
}

fn keepalive_delay() -> Duration {
    Duration::from_millis(rand::random_range(4000..6000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_length() {
        assert_eq!(socks_reply_len(&[5, 0, 0, 1, 127]), Some(10));
        assert_eq!(socks_reply_len(&[5, 0, 0, 3, 5]), Some(12));
        assert_eq!(socks_reply_len(&[5, 0, 0, 4, 0]), Some(22));
        assert_eq!(socks_reply_len(&[5, 0, 0]), None);
    }

    #[test]
    fn full_segment_fits_mtu() {
        assert_eq!(MAX_PAYLOAD, 1312);
    }
}
