//! "Salamander" obfuscation: every UDP packet is `salt(8) | payload ^
//! BLAKE2b-256(key | salt)` (repeating the 32-byte hash).

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};

const SALT: usize = 8;

fn mask(key: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut h = Blake2b::<U32>::new();
    h.update(key);
    h.update(salt);
    h.finalize().into()
}

/// Obfuscates `payload` into `out` (salt + masked payload).
pub fn obfuscate(key: &[u8], payload: &[u8], out: &mut Vec<u8>) {
    let salt: [u8; SALT] = rand::random();
    let m = mask(key, &salt);
    out.clear();
    out.extend_from_slice(&salt);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ m[i % 32]));
}

/// Deobfuscates a packet in place; returns the payload length (moved to
/// the start of `buf`), or None if the packet is too short.
pub fn deobfuscate(key: &[u8], buf: &mut [u8]) -> Option<usize> {
    if buf.len() <= SALT {
        return None;
    }
    let m = mask(key, &buf[..SALT]);
    let n = buf.len() - SALT;
    for i in 0..n {
        buf[i] = buf[i + SALT] ^ m[i % 32];
    }
    Some(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let key = b"secret";
        let data: Vec<u8> = (0..1300u32).map(|i| i as u8).collect();
        let mut out = Vec::new();
        obfuscate(key, &data, &mut out);
        assert_eq!(out.len(), data.len() + 8);
        assert_ne!(&out[8..], &data[..]);
        let n = deobfuscate(key, &mut out).unwrap();
        assert_eq!(&out[..n], &data[..]);
        assert!(deobfuscate(key, &mut [0u8; 8]).is_none());
    }
}
