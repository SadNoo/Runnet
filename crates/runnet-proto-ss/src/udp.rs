//! Shadowsocks UDP packets (AEAD and AEAD-2022), client side plus the
//! server side used by tests.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use runnet_core::Address;

use crate::addr;
use crate::crypto::{
    Keys, Method, NONCE_LEN, aes_decrypt_block, aes_encrypt_block, open_once, random_bytes, seal_once, session_subkey,
    udp_identity_headers, xchacha_open, xchacha_seal,
};

const MAX_TIME_DIFF: u64 = 30;

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("ss udp: {msg}"))
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Client state for one UDP session.
pub struct ClientCodec {
    keys: std::sync::Arc<Keys>,
    /// SS-2022: random, non-zero; identifies the session to the server.
    session_id: u64,
    packet_id: AtomicU64,
}

impl ClientCodec {
    pub fn new(keys: std::sync::Arc<Keys>) -> Self {
        let mut id = 0u64;
        while id == 0 {
            id = rand::random();
        }
        Self { keys, session_id: id, packet_id: AtomicU64::new(0) }
    }

    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    pub fn encode(&self, target: &Address, payload: &[u8]) -> Vec<u8> {
        let m = self.keys.method;
        if !m.is_2022() {
            return encode_legacy(&self.keys, target, payload);
        }
        let packet_id = self.packet_id.fetch_add(1, Ordering::Relaxed);
        let mut body = Vec::with_capacity(1 + 8 + 2 + addr::encoded_len(target) + payload.len());
        body.push(0); // client
        body.extend_from_slice(&now().to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes()); // no padding
        addr::encode(target, &mut body);
        body.extend_from_slice(payload);
        encode_2022(&self.keys, self.session_id, packet_id, &body, true)
    }

    /// Returns the source address and payload of a server packet.
    pub fn decode(&self, pkt: &mut [u8]) -> io::Result<(Address, Vec<u8>)> {
        let m = self.keys.method;
        if !m.is_2022() {
            return decode_legacy(&self.keys, pkt);
        }
        let (_server_session, body) = decode_2022(&self.keys.key, m, pkt)?;
        if body.len() < 1 + 8 + 8 + 2 || body[0] != 1 {
            return Err(bad("bad response header"));
        }
        check_time(&body[1..9])?;
        let client_session = u64::from_be_bytes(body[9..17].try_into().unwrap());
        if client_session != self.session_id {
            return Err(bad("response for another session"));
        }
        parse_addr_payload(&body[17..])
    }
}

fn check_time(b: &[u8]) -> io::Result<()> {
    let ts = u64::from_be_bytes(b.try_into().unwrap());
    if now().abs_diff(ts) > MAX_TIME_DIFF {
        return Err(bad("timestamp out of range (check the clock)"));
    }
    Ok(())
}

/// `padding_len(2) | padding | address | payload`.
fn parse_addr_payload(b: &[u8]) -> io::Result<(Address, Vec<u8>)> {
    if b.len() < 2 {
        return Err(bad("truncated"));
    }
    let pad = u16::from_be_bytes([b[0], b[1]]) as usize;
    let rest = b.get(2 + pad..).ok_or_else(|| bad("bad padding"))?;
    let (a, used) = addr::decode(rest).ok_or_else(|| bad("bad address"))?;
    Ok((a, rest[used..].to_vec()))
}

fn encode_legacy(keys: &Keys, target: &Address, payload: &[u8]) -> Vec<u8> {
    let m = keys.method;
    let mut out = vec![0u8; m.salt_len()];
    random_bytes(&mut out);
    let subkey = session_subkey(m, &keys.key, &out);
    let start = out.len();
    addr::encode(target, &mut out);
    out.extend_from_slice(payload);
    seal_once(m, &subkey, &[0; NONCE_LEN], &mut out, start);
    out
}

fn decode_legacy(keys: &Keys, pkt: &mut [u8]) -> io::Result<(Address, Vec<u8>)> {
    let m = keys.method;
    if pkt.len() < m.salt_len() + 16 {
        return Err(bad("packet too short"));
    }
    let (salt, rest) = pkt.split_at_mut(m.salt_len());
    let subkey = session_subkey(m, &keys.key, salt);
    let n = open_once(m, &subkey, &[0; NONCE_LEN], rest).map_err(|_| bad("decryption failed"))?;
    let (a, used) = addr::decode(&rest[..n]).ok_or_else(|| bad("bad address"))?;
    Ok((a, rest[used..n].to_vec()))
}

/// SS-2022 packet. `client`: the sender is a client (identity headers apply).
fn encode_2022(keys: &Keys, session_id: u64, packet_id: u64, body: &[u8], client: bool) -> Vec<u8> {
    let m = keys.method;
    let mut header = [0u8; 16];
    header[..8].copy_from_slice(&session_id.to_be_bytes());
    header[8..].copy_from_slice(&packet_id.to_be_bytes());

    if m == Method::Blake3Chacha20Poly1305 {
        let mut nonce = [0u8; 24];
        random_bytes(&mut nonce);
        let mut out = Vec::with_capacity(24 + 16 + body.len() + 16);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&header);
        out.extend_from_slice(body);
        xchacha_seal(&keys.key, &nonce, &mut out, 24);
        return out;
    }

    let subkey = session_subkey(m, &keys.key, &header[..8]);
    let nonce: [u8; NONCE_LEN] = header[4..16].try_into().unwrap();
    let mut out = Vec::with_capacity(16 + 16 * keys.identity_keys.len() + body.len() + 16);
    let mut enc_header = header;
    // Separate header: encrypted with the first key of the chain.
    let header_key = if client { keys.identity_keys.first().unwrap_or(&keys.key) } else { &keys.key };
    aes_encrypt_block(header_key, &mut enc_header);
    out.extend_from_slice(&enc_header);
    if client {
        out.extend_from_slice(&udp_identity_headers(keys, &header));
    }
    let start = out.len();
    out.extend_from_slice(body);
    seal_once(m, &subkey, &nonce, &mut out, start);
    out
}

/// Returns (session id of the sender, decrypted body). Single-key only
/// (servers in our tests and responses to our client).
fn decode_2022(key: &[u8], m: Method, pkt: &mut [u8]) -> io::Result<(u64, Vec<u8>)> {
    if m == Method::Blake3Chacha20Poly1305 {
        if pkt.len() < 24 + 16 + 16 {
            return Err(bad("packet too short"));
        }
        let (nonce, rest) = pkt.split_at_mut(24);
        let nonce: [u8; 24] = (&*nonce).try_into().unwrap();
        let n = xchacha_open(key, &nonce, rest).map_err(|_| bad("decryption failed"))?;
        let session = u64::from_be_bytes(rest[..8].try_into().unwrap());
        return Ok((session, rest[16..n].to_vec()));
    }
    if pkt.len() < 16 + 16 {
        return Err(bad("packet too short"));
    }
    let (h, rest) = pkt.split_at_mut(16);
    let mut header: [u8; 16] = (&*h).try_into().unwrap();
    aes_decrypt_block(key, &mut header);
    let session = u64::from_be_bytes(header[..8].try_into().unwrap());
    let subkey = session_subkey(m, key, &header[..8]);
    let nonce: [u8; NONCE_LEN] = header[4..16].try_into().unwrap();
    let n = open_once(m, &subkey, &nonce, rest).map_err(|_| bad("decryption failed"))?;
    Ok((session, rest[..n].to_vec()))
}

// ---------------------------------------------------------------- server side (tests)

/// A decoded client packet, as seen by a server.
#[derive(Debug)]
pub struct ServerRequest {
    pub client_session: u64,
    pub packet_id: u64,
    pub target: Address,
    pub payload: Vec<u8>,
}

/// Server: decode a client packet (single-user servers).
pub fn server_decode(keys: &Keys, pkt: &mut [u8]) -> io::Result<ServerRequest> {
    let m = keys.method;
    if !m.is_2022() {
        let (target, payload) = decode_legacy(keys, pkt)?;
        return Ok(ServerRequest { client_session: 0, packet_id: 0, target, payload });
    }
    // Recover the packet id too (needed for replay checks in tests).
    let packet_id = if m == Method::Blake3Chacha20Poly1305 {
        None
    } else {
        let mut h: [u8; 16] = pkt.get(..16).ok_or_else(|| bad("short"))?.try_into().unwrap();
        aes_decrypt_block(&keys.key, &mut h);
        Some(u64::from_be_bytes(h[8..].try_into().unwrap()))
    };
    let (session, body) = decode_2022(&keys.key, m, pkt)?;
    if body.len() < 1 + 8 + 2 || body[0] != 0 {
        return Err(bad("bad request header"));
    }
    check_time(&body[1..9])?;
    let (target, payload) = parse_addr_payload(&body[9..])?;
    Ok(ServerRequest { client_session: session, packet_id: packet_id.unwrap_or(0), target, payload })
}

/// Server: encode a reply from `source` to the client session.
pub fn server_encode(
    keys: &Keys,
    server_session: u64,
    packet_id: u64,
    client_session: u64,
    source: &Address,
    payload: &[u8],
) -> Vec<u8> {
    if !keys.method.is_2022() {
        return encode_legacy(keys, source, payload);
    }
    let mut body = Vec::new();
    body.push(1);
    body.extend_from_slice(&now().to_be_bytes());
    body.extend_from_slice(&client_session.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    addr::encode(source, &mut body);
    body.extend_from_slice(payload);
    encode_2022(keys, server_session, packet_id, &body, false)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn roundtrip_all_methods() {
        let cases = [
            ("aes-128-gcm", "pw"),
            ("chacha20-ietf-poly1305", "pw"),
            ("2022-blake3-aes-128-gcm", "KXjU/wu5xCpZ+AHKBRGerw=="),
            ("2022-blake3-aes-256-gcm", "WkNs8ui2MqnUQqsNoS2K2TRf/A203aShVM/QYvIu8Rs="),
            ("2022-blake3-chacha20-poly1305", "WkNs8ui2MqnUQqsNoS2K2TRf/A203aShVM/QYvIu8Rs="),
        ];
        let target = Address::Domain("example.com".into(), 53);
        for (m, pw) in cases {
            let keys = Arc::new(Keys::new(Method::parse(m).unwrap(), pw).unwrap());
            let c = ClientCodec::new(keys.clone());
            let mut pkt = c.encode(&target, b"query");
            let req = server_decode(&keys, &mut pkt).unwrap();
            assert_eq!((req.target.clone(), req.payload.as_slice()), (target.clone(), &b"query"[..]), "{m}");
            if keys.method.is_2022() {
                assert_eq!(req.client_session, c.session_id());
            }
            let mut reply = server_encode(&keys, 42, 0, req.client_session, &target, b"answer");
            let (from, data) = c.decode(&mut reply).unwrap();
            assert_eq!((from, data.as_slice()), (target.clone(), &b"answer"[..]), "{m}");
            // A reply for another session is rejected (2022).
            if keys.method.is_2022() {
                let mut other = server_encode(&keys, 42, 1, req.client_session ^ 1, &target, b"x");
                assert!(c.decode(&mut other).is_err());
            }
            // Tampering is detected.
            let mut t = c.encode(&target, b"q");
            let last = t.len() - 1;
            t[last] ^= 1;
            assert!(server_decode(&keys, &mut t).is_err());
        }
    }
}
