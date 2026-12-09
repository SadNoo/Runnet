//! Shadowsocks cryptography: key derivation and the AEAD primitives used by
//! the stream (TCP) and packet (UDP) formats.
//!
//! Specs: SIP004 / AEAD (https://shadowsocks.org/doc/aead.html) and
//! SIP022 / Shadowsocks 2022 (https://github.com/Shadowsocks-NET/shadowsocks-specs).

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use base64::Engine as _;
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::AeadInOut;
use md5::{Digest, Md5};
use ring::aead::{AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};

pub const TAG_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;

const SUBKEY_2022: &str = "shadowsocks 2022 session subkey";
const IDENTITY_SUBKEY_2022: &str = "shadowsocks 2022 identity subkey";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
    Blake3Aes128Gcm,
    Blake3Aes256Gcm,
    Blake3Chacha20Poly1305,
}

impl Method {
    pub fn parse(s: &str) -> Option<Method> {
        Some(match s.to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Method::Aes128Gcm,
            "aes-256-gcm" => Method::Aes256Gcm,
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Method::Chacha20Poly1305,
            "2022-blake3-aes-128-gcm" => Method::Blake3Aes128Gcm,
            "2022-blake3-aes-256-gcm" => Method::Blake3Aes256Gcm,
            "2022-blake3-chacha20-poly1305" => Method::Blake3Chacha20Poly1305,
            _ => return None,
        })
    }

    pub fn is_2022(self) -> bool {
        matches!(self, Method::Blake3Aes128Gcm | Method::Blake3Aes256Gcm | Method::Blake3Chacha20Poly1305)
    }

    pub fn key_len(self) -> usize {
        match self {
            Method::Aes128Gcm | Method::Blake3Aes128Gcm => 16,
            _ => 32,
        }
    }

    /// Salt length equals key length for every supported method.
    pub fn salt_len(self) -> usize {
        self.key_len()
    }

    /// Largest payload in one chunk.
    pub fn max_payload(self) -> usize {
        if self.is_2022() { 0xFFFF } else { 0x3FFF }
    }

    /// Multi-user identity headers exist only for the AES 2022 methods.
    pub fn supports_eih(self) -> bool {
        matches!(self, Method::Blake3Aes128Gcm | Method::Blake3Aes256Gcm)
    }
}

/// Keys of a configured server.
#[derive(Clone)]
pub struct Keys {
    pub method: Method,
    /// Legacy: EVP_BytesToKey(password). 2022: the user PSK (last of the chain).
    pub key: Vec<u8>,
    /// 2022 multi-user: identity PSKs before the user PSK (`iPSK:...:uPSK`).
    pub identity_keys: Vec<Vec<u8>>,
}

impl Keys {
    pub fn new(method: Method, password: &str) -> Result<Keys, String> {
        if !method.is_2022() {
            return Ok(Keys {
                method,
                key: evp_bytes_to_key(password.as_bytes(), method.key_len()),
                identity_keys: vec![],
            });
        }
        let mut psks = Vec::new();
        for part in password.split(':') {
            let k = base64::engine::general_purpose::STANDARD
                .decode(part.trim())
                .map_err(|_| "2022 password must be base64 (multi-user: iPSK:uPSK)".to_string())?;
            if k.len() != method.key_len() {
                return Err(format!("2022 key must be {} bytes, got {}", method.key_len(), k.len()));
            }
            psks.push(k);
        }
        if psks.len() > 1 && !method.supports_eih() {
            return Err("multi-user keys (iPSK:uPSK) need a 2022-blake3-aes method".into());
        }
        let key = psks.pop().ok_or("empty password")?;
        Ok(Keys { method, key, identity_keys: psks })
    }

    /// Per-connection (TCP) or per-session (UDP) subkey.
    pub fn session_subkey(&self, salt_or_session: &[u8]) -> Vec<u8> {
        session_subkey(self.method, &self.key, salt_or_session)
    }
}

pub fn session_subkey(method: Method, key: &[u8], salt: &[u8]) -> Vec<u8> {
    if method.is_2022() {
        let mut material = Vec::with_capacity(key.len() + salt.len());
        material.extend_from_slice(key);
        material.extend_from_slice(salt);
        blake3::derive_key(SUBKEY_2022, &material)[..method.key_len()].to_vec()
    } else {
        let hk = hkdf::Hkdf::<sha1::Sha1>::new(Some(salt), key);
        let mut okm = vec![0u8; method.key_len()];
        hk.expand(b"ss-subkey", &mut okm).expect("valid HKDF length");
        okm
    }
}

/// OpenSSL EVP_BytesToKey with MD5, as used by legacy Shadowsocks.
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while key.len() < key_len {
        let mut h = Md5::new();
        h.update(&prev);
        h.update(password);
        prev = h.finalize().to_vec();
        key.extend_from_slice(&prev);
    }
    key.truncate(key_len);
    key
}

/// TCP: identity headers for `iPSK_0..iPSK_n-1` followed by the user key
/// (SIP022 extensible identity headers).
pub fn tcp_identity_headers(keys: &Keys, salt: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, ipsk) in keys.identity_keys.iter().enumerate() {
        let next = keys.identity_keys.get(i + 1).unwrap_or(&keys.key);
        let mut material = ipsk.clone();
        material.extend_from_slice(salt);
        let subkey = &blake3::derive_key(IDENTITY_SUBKEY_2022, &material)[..keys.method.key_len()];
        let mut block: [u8; 16] = blake3::hash(next).as_bytes()[..16].try_into().unwrap();
        aes_encrypt_block(subkey, &mut block);
        out.extend_from_slice(&block);
    }
    out
}

/// UDP: identity headers (plaintext = hash(next key)[..16] XOR separate header).
pub fn udp_identity_headers(keys: &Keys, separate_header: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, ipsk) in keys.identity_keys.iter().enumerate() {
        let next = keys.identity_keys.get(i + 1).unwrap_or(&keys.key);
        let mut block: [u8; 16] = blake3::hash(next).as_bytes()[..16].try_into().unwrap();
        for (b, h) in block.iter_mut().zip(separate_header) {
            *b ^= h;
        }
        aes_encrypt_block(ipsk, &mut block);
        out.extend_from_slice(&block);
    }
    out
}

pub fn aes_encrypt_block(key: &[u8], block: &mut [u8; 16]) {
    let b = block.into();
    match key.len() {
        16 => Aes128::new_from_slice(key).expect("16-byte key").encrypt_block(b),
        _ => Aes256::new_from_slice(key).expect("32-byte key").encrypt_block(b),
    }
}

pub fn aes_decrypt_block(key: &[u8], block: &mut [u8; 16]) {
    let b = block.into();
    match key.len() {
        16 => Aes128::new_from_slice(key).expect("16-byte key").decrypt_block(b),
        _ => Aes256::new_from_slice(key).expect("32-byte key").decrypt_block(b),
    }
}

/// AEAD cipher for one direction of one connection, with the little-endian
/// counter nonce both specs use. Backed by ring (assembly AES-GCM /
/// ChaCha20-Poly1305).
pub struct Aead {
    key: LessSafeKey,
    nonce: [u8; NONCE_LEN],
}

#[derive(Debug)]
pub struct DecryptError;

impl Aead {
    pub fn new(method: Method, subkey: &[u8]) -> Aead {
        let alg = match method {
            Method::Aes128Gcm | Method::Blake3Aes128Gcm => &AES_128_GCM,
            Method::Aes256Gcm | Method::Blake3Aes256Gcm => &AES_256_GCM,
            Method::Chacha20Poly1305 | Method::Blake3Chacha20Poly1305 => &CHACHA20_POLY1305,
        };
        let key = LessSafeKey::new(UnboundKey::new(alg, subkey).expect("key length matches the method"));
        Aead { key, nonce: [0; NONCE_LEN] }
    }

    fn bump(&mut self) {
        for b in self.nonce.iter_mut() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
    }

    /// Encrypts `plain` and appends ciphertext + tag to `out`; advances the nonce.
    pub fn seal_into(&mut self, plain: &[u8], out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(plain);
        let tag = self.seal_in_place(&mut out[start..]);
        out.extend_from_slice(&tag);
    }

    pub fn seal_in_place(&mut self, buf: &mut [u8]) -> [u8; TAG_LEN] {
        let nonce = Nonce::assume_unique_for_key(self.nonce);
        let tag = self.key.seal_in_place_separate_tag(nonce, Aad::empty(), buf).expect("in-range length");
        self.bump();
        tag.as_ref().try_into().expect("16-byte tag")
    }

    /// Decrypts `buf` = ciphertext || tag in place; returns the plaintext length.
    pub fn open_in_place(&mut self, buf: &mut [u8]) -> Result<usize, DecryptError> {
        if buf.len() < TAG_LEN {
            return Err(DecryptError);
        }
        let nonce = Nonce::assume_unique_for_key(self.nonce);
        let n = self.key.open_in_place(nonce, Aad::empty(), buf).map_err(|_| DecryptError)?.len();
        self.bump();
        Ok(n)
    }
}

/// One-shot AEAD with an explicit nonce (UDP packets).
pub fn seal_once(method: Method, key: &[u8], nonce: &[u8; NONCE_LEN], buf: &mut Vec<u8>, start: usize) {
    let mut a = Aead::new(method, key);
    a.nonce = *nonce;
    let tag = a.seal_in_place(&mut buf[start..]);
    buf.extend_from_slice(&tag);
}

pub fn open_once(method: Method, key: &[u8], nonce: &[u8; NONCE_LEN], buf: &mut [u8]) -> Result<usize, DecryptError> {
    let mut a = Aead::new(method, key);
    a.nonce = *nonce;
    a.open_in_place(buf)
}

/// XChaCha20-Poly1305 for 2022-blake3-chacha20-poly1305 UDP.
pub fn xchacha_seal(key: &[u8], nonce: &[u8; 24], buf: &mut Vec<u8>, start: usize) {
    let c = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    let tag = c.encrypt_inout_detached(nonce.into(), &[], (&mut buf[start..]).into()).expect("in range");
    buf.extend_from_slice(&tag);
}

pub fn xchacha_open(key: &[u8], nonce: &[u8; 24], buf: &mut [u8]) -> Result<usize, DecryptError> {
    if buf.len() < TAG_LEN {
        return Err(DecryptError);
    }
    let n = buf.len() - TAG_LEN;
    let (data, tag) = buf.split_at_mut(n);
    let tag = (&*tag).try_into().map_err(|_| DecryptError)?;
    let c = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    c.decrypt_inout_detached(nonce.into(), &[], data.into(), tag).map_err(|_| DecryptError)?;
    Ok(n)
}

pub fn random_bytes(buf: &mut [u8]) {
    rand::fill(buf);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evp_known_answer() {
        // EVP_BytesToKey(MD5, "foobar", 32): MD5("foobar") || MD5(MD5("foobar") || "foobar").
        let k = evp_bytes_to_key(b"foobar", 32);
        assert_eq!(hex(&k[..16]), "3858f62230ac3c915f300c664312c63f");
        assert_eq!(k.len(), 32);
        assert_eq!(evp_bytes_to_key(b"foobar", 16), k[..16]);
    }

    #[test]
    fn aead_roundtrip_and_nonce() {
        for m in [Method::Aes128Gcm, Method::Aes256Gcm, Method::Chacha20Poly1305, Method::Blake3Aes256Gcm] {
            let key = vec![7u8; m.key_len()];
            let (mut enc, mut dec) = (Aead::new(m, &key), Aead::new(m, &key));
            for msg in [&b"hello"[..], b"", &[9u8; 1000]] {
                let mut out = Vec::new();
                enc.seal_into(msg, &mut out);
                assert_eq!(out.len(), msg.len() + TAG_LEN);
                let n = dec.open_in_place(&mut out).unwrap();
                assert_eq!(&out[..n], msg);
            }
            // Out-of-order (replayed) chunk fails because nonces advance.
            let mut a = Vec::new();
            enc.seal_into(b"x", &mut a);
            let mut b = Vec::new();
            enc.seal_into(b"y", &mut b);
            assert!(dec.open_in_place(&mut b).is_err());
        }
    }

    #[test]
    fn nonce_carries() {
        let mut a = Aead::new(Method::Aes128Gcm, &[0; 16]);
        a.nonce = [0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        a.bump();
        assert_eq!(a.nonce[..3], [0, 0, 1]);
    }

    #[test]
    fn keys() {
        assert!(Keys::new(Method::Blake3Aes128Gcm, "KXjU/wu5xCpZ+AHKBRGerw==").is_ok());
        assert!(Keys::new(Method::Blake3Aes128Gcm, "short").is_err());
        assert!(Keys::new(Method::Blake3Aes256Gcm, "KXjU/wu5xCpZ+AHKBRGerw==").is_err(), "wrong length");
        let k = Keys::new(Method::Blake3Aes128Gcm, "KXjU/wu5xCpZ+AHKBRGerw==:AAAAAAAAAAAAAAAAAAAAAA==").unwrap();
        assert_eq!(k.identity_keys.len(), 1);
        assert_eq!(k.key, vec![0u8; 16]);
        assert!(
            Keys::new(
                Method::Blake3Chacha20Poly1305,
                &format!("{0}:{0}", "WkNs8ui2MqnUQqsNoS2K2TRf/A203aShVM/QYvIu8Rs=")
            )
            .is_err()
        );
        let mut b = [5u8; 16];
        aes_encrypt_block(&[1u8; 16], &mut b);
        aes_decrypt_block(&[1u8; 16], &mut b);
        assert_eq!(b, [5u8; 16]);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
