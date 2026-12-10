//! mieru wire format (TCP underlay), implemented from the public protocol
//! description (enfein/mieru docs/protocol.md) and black-box observation of
//! the official client and server. No code of the GPL implementation was
//! read or used.

use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use sha2::{Digest, Sha256};

pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const META_LEN: usize = 32;
/// Encrypted metadata + tag.
pub const META_FRAME: usize = META_LEN + TAG_LEN;
/// Largest payload of a data segment.
pub const MAX_DATA: usize = 32768;
/// Largest payload of a session segment.
pub const MAX_SESSION_PAYLOAD: usize = 1024;
/// Window size the official implementation advertises over TCP.
pub const WINDOW: u16 = 4096;

pub const OPEN_SESSION_REQUEST: u8 = 2;
pub const OPEN_SESSION_RESPONSE: u8 = 3;
pub const CLOSE_SESSION_REQUEST: u8 = 4;
pub const CLOSE_SESSION_RESPONSE: u8 = 5;
pub const DATA_CLIENT_TO_SERVER: u8 = 6;
pub const DATA_SERVER_TO_CLIENT: u8 = 7;
pub const ACK_CLIENT_TO_SERVER: u8 = 8;
pub const ACK_SERVER_TO_CLIENT: u8 = 9;

pub fn is_session_type(t: u8) -> bool {
    (OPEN_SESSION_REQUEST..=CLOSE_SESSION_RESPONSE).contains(&t)
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// sha256(password || 0x00 || username)
pub fn hashed_password(username: &str, password: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(password.as_bytes());
    h.update([0u8]);
    h.update(username.as_bytes());
    h.finalize().into()
}

/// PBKDF2-SHA256(hashed password, sha256(u64 BE of `unix_time` rounded to
/// 2 minutes), 64 rounds, 32 bytes).
pub fn key_at(hashed: &[u8; 32], unix_time: u64) -> [u8; 32] {
    let rounded = (unix_time + 60) / 120 * 120;
    let salt: [u8; 32] = Sha256::digest(rounded.to_be_bytes()).into();
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(hashed, &salt, 64, &mut key);
    key
}

/// Key for now, and the neighbours (a peer's clock may be up to 4 minutes off).
pub fn candidate_keys(hashed: &[u8; 32]) -> [[u8; 32]; 3] {
    let t = unix_now();
    [key_at(hashed, t), key_at(hashed, t.saturating_sub(120)), key_at(hashed, t + 120)]
}

pub fn current_key(hashed: &[u8; 32]) -> [u8; 32] {
    key_at(hashed, unix_now())
}

/// A fresh nonce whose last 4 bytes let the server find the user quickly:
/// sha256(username || nonce[..16])[..4].
pub fn new_nonce(username: &str) -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    rand::fill(&mut n[..]);
    let mut h = Sha256::new();
    h.update(username.as_bytes());
    h.update(&n[..16]);
    n[20..].copy_from_slice(&h.finalize()[..4]);
    n
}

/// XChaCha20-Poly1305 with a 24-byte nonce incremented (big endian) after
/// every operation.
#[derive(Clone)]
pub struct Cipher {
    aead: XChaCha20Poly1305,
    nonce: [u8; NONCE_LEN],
}

#[derive(Debug)]
pub struct DecryptError;

impl Cipher {
    pub fn new(key: &[u8; 32], nonce: [u8; NONCE_LEN]) -> Self {
        Self { aead: XChaCha20Poly1305::new_from_slice(key).expect("32-byte key"), nonce }
    }

    fn bump(&mut self) {
        for b in self.nonce.iter_mut().rev() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
    }

    pub fn seal_into(&mut self, plain: &[u8], out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(plain);
        let tag = self
            .aead
            .encrypt_inout_detached((&self.nonce).into(), &[], (&mut out[start..]).into())
            .expect("in-range length");
        out.extend_from_slice(&tag);
        self.bump();
    }

    /// `buf` = ciphertext || tag; decrypts in place, returns plaintext length.
    pub fn open_in_place(&mut self, buf: &mut [u8]) -> Result<usize, DecryptError> {
        if buf.len() < TAG_LEN {
            return Err(DecryptError);
        }
        let n = buf.len() - TAG_LEN;
        let (data, tag) = buf.split_at_mut(n);
        let tag = (&*tag).try_into().map_err(|_| DecryptError)?;
        self.aead.decrypt_inout_detached((&self.nonce).into(), &[], data.into(), tag).map_err(|_| DecryptError)?;
        self.bump();
        Ok(n)
    }
}

/// Decoded 32-byte metadata (session and data layouts share the header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    pub ty: u8,
    pub session_id: u32,
    pub seq: u32,
    pub status: u8,
    /// Data segments only.
    pub prefix_len: u8,
    pub payload_len: u16,
    pub suffix_len: u8,
    /// Data / ack segments: next sequence expected from the peer (UDP).
    pub unack: u32,
    /// Data / ack segments: free receive slots, in segments.
    pub window: u16,
    /// Data segments: fragments of the same write still to come.
    pub frag: u8,
}

fn minutes_now() -> u32 {
    (unix_now() / 60) as u32
}

impl Meta {
    pub fn session(ty: u8, session_id: u32, seq: u32, payload_len: u16, suffix_len: u8) -> Meta {
        Meta { ty, session_id, seq, status: 0, prefix_len: 0, payload_len, suffix_len, unack: 0, window: 0, frag: 0 }
    }

    pub fn data(ty: u8, session_id: u32, seq: u32, prefix_len: u8, payload_len: u16, suffix_len: u8) -> Meta {
        Meta { ty, session_id, seq, status: 0, prefix_len, payload_len, suffix_len, unack: 0, window: WINDOW, frag: 0 }
    }

    pub fn encode(&self) -> [u8; META_LEN] {
        let mut b = [0u8; META_LEN];
        b[0] = self.ty;
        b[2..6].copy_from_slice(&minutes_now().to_be_bytes());
        b[6..10].copy_from_slice(&self.session_id.to_be_bytes());
        b[10..14].copy_from_slice(&self.seq.to_be_bytes());
        if is_session_type(self.ty) {
            b[14] = self.status;
            b[15..17].copy_from_slice(&self.payload_len.to_be_bytes());
            b[17] = self.suffix_len;
        } else {
            // Over TCP: unack 0 and a constant window (the official
            // implementation does not use ACK-based flow control there).
            b[14..18].copy_from_slice(&self.unack.to_be_bytes());
            b[18..20].copy_from_slice(&self.window.to_be_bytes());
            b[20] = self.frag;
            b[21] = self.prefix_len;
            b[22..24].copy_from_slice(&self.payload_len.to_be_bytes());
            b[24] = self.suffix_len;
        }
        b
    }

    pub fn decode(b: &[u8]) -> Option<Meta> {
        if b.len() < META_LEN {
            return None;
        }
        let ty = b[0];
        let session_id = u32::from_be_bytes(b[6..10].try_into().ok()?);
        let seq = u32::from_be_bytes(b[10..14].try_into().ok()?);
        if is_session_type(ty) {
            Some(Meta {
                ty,
                session_id,
                seq,
                status: b[14],
                prefix_len: 0,
                payload_len: u16::from_be_bytes([b[15], b[16]]),
                suffix_len: b[17],
                unack: 0,
                window: 0,
                frag: 0,
            })
        } else if (DATA_CLIENT_TO_SERVER..=ACK_SERVER_TO_CLIENT).contains(&ty) {
            Some(Meta {
                ty,
                session_id,
                seq,
                status: 0,
                prefix_len: b[21],
                payload_len: u16::from_be_bytes([b[22], b[23]]),
                suffix_len: b[24],
                unack: u32::from_be_bytes(b[14..18].try_into().ok()?),
                window: u16::from_be_bytes([b[18], b[19]]),
                frag: b[20],
            })
        } else {
            // Low-entropy segments (10/11) are only sent after the client
            // asks for them, which we never do.
            None
        }
    }
}

pub fn random_padding(out: &mut Vec<u8>, n: usize) {
    let start = out.len();
    out.resize(start + n, 0);
    rand::fill(&mut out[start..]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_hint_and_key_rounding() {
        let n = new_nonce("alice");
        let h: [u8; 32] = Sha256::digest([b"alice".as_slice(), &n[..16]].concat()).into();
        assert_eq!(n[20..], h[..4]);
        let hp = hashed_password("alice", "pw");
        // Rounded to the nearest 2 minutes.
        assert_eq!(key_at(&hp, 1200), key_at(&hp, 1259));
        assert_ne!(key_at(&hp, 1200), key_at(&hp, 1260));
        assert_eq!(key_at(&hp, 1260), key_at(&hp, 1379));
    }

    #[test]
    fn cipher_nonce_is_big_endian() {
        let mut n = [0u8; NONCE_LEN];
        n[23] = 0xff;
        let mut c = Cipher::new(&[1; 32], n);
        c.bump();
        assert_eq!(&c.nonce[22..], &[1, 0]);
    }

    #[test]
    fn meta_roundtrip() {
        for m in
            [Meta::session(OPEN_SESSION_REQUEST, 7, 0, 10, 33), Meta::data(DATA_CLIENT_TO_SERVER, 7, 5, 2, 32768, 9)]
        {
            assert_eq!(Meta::decode(&m.encode()), Some(m));
        }
        let mut low = [0u8; META_LEN];
        low[0] = 10;
        assert_eq!(Meta::decode(&low), None);
    }
}
