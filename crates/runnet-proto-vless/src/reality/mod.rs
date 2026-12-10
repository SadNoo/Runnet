//! REALITY client.
//!
//! The client hides an authentication tag in the TLS session id: the first
//! 16 bytes (client version, time, short id) are AES-GCM sealed with a key
//! derived from X25519(our key share, server public key), using the rest
//! of the ClientHello as associated data. A REALITY server that accepts it
//! answers with a temporary ed25519 certificate whose signature field is
//! HMAC-SHA512(auth key, public key); anything else means we reached the
//! real website, and the connection is dropped.
//!
//! Behaviour follows Xray-core's REALITY client (MPL-2.0); the TLS 1.3
//! client underneath is our own (see `tls13`).

pub mod hello;
pub mod tls13;

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use ml_kem::kem::{Decapsulate, KeyExport};
use ring::{aead, digest, hkdf, signature};
use runnet_config::RealityConfig;
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};

use self::hello::{GROUP_X25519, GROUP_X25519_MLKEM768, HelloParams, MLKEM768_CT, SESSION_ID_OFFSET};
use self::tls13::{CT_CCS, CT_HANDSHAKE, Keys, Suite, TlsStream, bad};

/// Client version announced in the session id (servers may enforce a
/// minimum). Matches the Xray release we test against.
const CLIENT_VERSION: [u8; 3] = [26, 11, 9];

pub struct RealityClient {
    server_name: String,
    public_key: [u8; 32],
    short_id: [u8; 8],
}

fn decode_key(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    let engines = [
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::STANDARD,
        base64::engine::general_purpose::STANDARD_NO_PAD,
    ];
    engines.iter().find_map(|e| e.decode(s).ok()).and_then(|v| v.try_into().ok())
}

impl RealityClient {
    pub fn new(cfg: &RealityConfig, server_name: &str) -> io::Result<Self> {
        let public_key = decode_key(&cfg.public_key).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "reality public-key must be 32 bytes (base64)")
        })?;
        let mut short_id = [0u8; 8];
        let sid = cfg.short_id.trim();
        if sid.len() > 16 || !sid.len().is_multiple_of(2) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "reality short-id must be up to 16 hex chars"));
        }
        for (i, b) in short_id.iter_mut().enumerate().take(sid.len() / 2) {
            *b = u8::from_str_radix(&sid[2 * i..2 * i + 2], 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "reality short-id is not hex"))?;
        }
        Ok(Self { server_name: server_name.to_string(), public_key, short_id })
    }

    pub async fn connect(&self, mut io: TcpStream) -> io::Result<TlsStream> {
        let random: [u8; 32] = rand::random();
        let x_secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let x_pub = PublicKey::from(&x_secret);
        let mut seed = [0u8; 64];
        rand::fill(&mut seed[..]);
        let dk = ml_kem::DecapsulationKey768::from_seed(seed.into());
        let ek = dk.encapsulation_key().to_bytes();

        let mut ch = hello::client_hello(&HelloParams {
            server_name: &self.server_name,
            random,
            x25519_pub: x_pub.to_bytes(),
            mlkem_ek: &ek,
            alpn: &["h2", "http/1.1"],
        });

        // REALITY session id.
        let shared = x_secret.diffie_hellman(&PublicKey::from(self.public_key));
        let mut auth_key = [0u8; 32];
        hkdf::Salt::new(hkdf::HKDF_SHA256, &random[..20])
            .extract(shared.as_bytes())
            .expand(&[b"REALITY"], hkdf::HKDF_SHA256)
            .and_then(|okm| okm.fill(&mut auth_key))
            .map_err(|_| bad("hkdf"))?;
        let mut sid = [0u8; 16];
        sid[..3].copy_from_slice(&CLIENT_VERSION);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as u32;
        sid[4..8].copy_from_slice(&now.to_be_bytes());
        sid[8..].copy_from_slice(&self.short_id);
        let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &auth_key).map_err(|_| bad("key"))?);
        let nonce = aead::Nonce::try_assume_unique_for_key(&random[20..]).map_err(|_| bad("nonce"))?;
        let tag = key.seal_in_place_separate_tag(nonce, aead::Aad::from(&ch[..]), &mut sid).map_err(|_| bad("seal"))?;
        ch[SESSION_ID_OFFSET..SESSION_ID_OFFSET + 16].copy_from_slice(&sid);
        ch[SESSION_ID_OFFSET + 16..SESSION_ID_OFFSET + 32].copy_from_slice(tag.as_ref());

        let mut out = Vec::new();
        tls13::plain_record(CT_HANDSHAKE, 0x0301, &ch, &mut out);
        tls13::send(&mut io, &out).await?;

        // ServerHello (plaintext).
        let mut hs = Vec::new();
        let sh = loop {
            if let Some((t, m)) = tls13::next_message(&mut hs) {
                if t != tls13::HS_SERVER_HELLO {
                    return Err(bad(format!("expected ServerHello, got {t}")));
                }
                break m;
            }
            let (ct, _, body) = tls13::read_record(&mut io).await?;
            match ct {
                CT_HANDSHAKE => hs.extend_from_slice(&body),
                tls13::CT_ALERT => return Err(bad(format!("server alert {body:?}"))),
                _ => return Err(bad(format!("unexpected record {ct} before ServerHello"))),
            }
        };
        if !hs.is_empty() {
            return Err(bad("data after ServerHello in the same record"));
        }
        let sh_info = parse_server_hello(&sh)?;
        let suite = Suite::from_id(sh_info.suite).ok_or_else(|| bad(format!("cipher suite {:#06x}", sh_info.suite)))?;
        tracing::debug!("reality: suite {:#06x}, group {:#06x}", sh_info.suite, sh_info.group);
        let ecdhe = match sh_info.group {
            GROUP_X25519 => {
                let p: [u8; 32] = sh_info.share.as_slice().try_into().map_err(|_| bad("x25519 share"))?;
                x_secret.diffie_hellman(&PublicKey::from(p)).as_bytes().to_vec()
            }
            GROUP_X25519_MLKEM768 => {
                if sh_info.share.len() != MLKEM768_CT + 32 {
                    return Err(bad("X25519MLKEM768 share length"));
                }
                let ct = ml_kem::ml_kem_768::Ciphertext::try_from(&sh_info.share[..MLKEM768_CT])
                    .map_err(|_| bad("ml-kem ciphertext"))?;
                let p: [u8; 32] = sh_info.share[MLKEM768_CT..].try_into().unwrap();
                let mut ss = dk.decapsulate(&ct).to_vec();
                ss.extend_from_slice(x_secret.diffie_hellman(&PublicKey::from(p)).as_bytes());
                ss
            }
            g => return Err(bad(format!("server chose group {g:#06x}"))),
        };

        let mut transcript = digest::Context::new(suite.hash);
        transcript.update(&ch);
        transcript.update(&sh);
        let th = |t: &digest::Context| t.clone().finish().as_ref().to_vec();

        let zeros = vec![0u8; suite.hash_len()];
        let early = suite.extract(&zeros, &zeros);
        let derived = suite.derive_secret(&early, "derived", &suite.empty_hash());
        let hs_secret = suite.extract(&derived, &ecdhe);
        let c_hs = suite.derive_secret(&hs_secret, "c hs traffic", &th(&transcript));
        let s_hs = suite.derive_secret(&hs_secret, "s hs traffic", &th(&transcript));
        let mut s_keys = Keys::new(suite, s_hs.clone());
        let mut c_keys = Keys::new(suite, c_hs.clone());

        let mut buf = Vec::new();
        let mut verified_key: Option<Vec<u8>> = None;
        loop {
            let (t, msg) = tls13::read_handshake(&mut io, &mut s_keys, &mut buf).await?;
            match t {
                tls13::HS_ENCRYPTED_EXTENSIONS => transcript.update(&msg),
                tls13::HS_CERTIFICATE => {
                    let cert = first_certificate(&msg[4..])?;
                    verified_key = Some(verify_reality_cert(&cert, &auth_key).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "reality: server sent a real certificate (wrong public-key / short-id / \
                             server name, or not a REALITY server)",
                        )
                    })?);
                    transcript.update(&msg);
                }
                tls13::HS_CERTIFICATE_VERIFY => {
                    let key = verified_key.as_ref().ok_or_else(|| bad("CertificateVerify before Certificate"))?;
                    let b = &msg[4..];
                    if b.len() < 4 {
                        return Err(bad("CertificateVerify too short"));
                    }
                    let scheme = u16::from_be_bytes([b[0], b[1]]);
                    let slen = u16::from_be_bytes([b[2], b[3]]) as usize;
                    let sig = b.get(4..4 + slen).ok_or_else(|| bad("CertificateVerify length"))?;
                    if scheme != 0x0807 {
                        return Err(bad(format!("unexpected signature scheme {scheme:#06x}")));
                    }
                    let mut content = vec![0x20u8; 64];
                    content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                    content.extend_from_slice(&th(&transcript));
                    signature::UnparsedPublicKey::new(&signature::ED25519, key)
                        .verify(&content, sig)
                        .map_err(|_| bad("bad CertificateVerify signature"))?;
                    transcript.update(&msg);
                }
                tls13::HS_FINISHED => {
                    let fk = suite.expand_label(&s_hs, "finished", &[], suite.hash_len());
                    let expect = suite.hmac(&fk, &th(&transcript));
                    if !ct_eq(&expect, &msg[4..]) {
                        return Err(bad("bad server Finished"));
                    }
                    transcript.update(&msg);
                    break;
                }
                tls13::HS_CERTIFICATE_REQUEST => return Err(bad("server asked for a client certificate")),
                t => return Err(bad(format!("unexpected handshake message {t}"))),
            }
        }
        if verified_key.is_none() {
            return Err(bad("server sent no certificate"));
        }

        let after_server_fin = th(&transcript);
        let derived2 = suite.derive_secret(&hs_secret, "derived", &suite.empty_hash());
        let master = suite.extract(&derived2, &zeros);
        let c_ap = suite.derive_secret(&master, "c ap traffic", &after_server_fin);
        let s_ap = suite.derive_secret(&master, "s ap traffic", &after_server_fin);

        let fk = suite.expand_label(&c_hs, "finished", &[], suite.hash_len());
        let verify = suite.hmac(&fk, &after_server_fin);
        let mut fin = vec![tls13::HS_FINISHED, 0, 0, verify.len() as u8];
        fin.extend_from_slice(&verify);
        let mut out = Vec::new();
        tls13::plain_record(CT_CCS, 0x0303, &[1], &mut out);
        c_keys.seal(CT_HANDSHAKE, &fin, &mut out);
        tls13::send(&mut io, &out).await?;

        if !buf.is_empty() {
            return Err(bad("unexpected handshake data after Finished"));
        }
        Ok(TlsStream::new(io, Keys::new(suite, s_ap), Keys::new(suite, c_ap), Vec::new()))
    }
}

struct ServerHelloInfo {
    suite: u16,
    group: u16,
    share: Vec<u8>,
}

const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11,
    0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn parse_server_hello(m: &[u8]) -> io::Result<ServerHelloInfo> {
    let short = || bad("ServerHello too short");
    let b = m.get(4..).ok_or_else(short)?;
    let random = b.get(2..34).ok_or_else(short)?;
    if random == HRR_RANDOM {
        return Err(bad("server sent HelloRetryRequest"));
    }
    let sid_len = *b.get(34).ok_or_else(short)? as usize;
    let mut p = 35 + sid_len;
    let suite = u16::from_be_bytes([*b.get(p).ok_or_else(short)?, *b.get(p + 1).ok_or_else(short)?]);
    p += 3; // suite + compression
    let ext_len = u16::from_be_bytes([*b.get(p).ok_or_else(short)?, *b.get(p + 1).ok_or_else(short)?]) as usize;
    p += 2;
    let mut exts = b.get(p..p + ext_len).ok_or_else(short)?;
    let (mut version, mut group, mut share) = (0u16, 0u16, Vec::new());
    while exts.len() >= 4 {
        let t = u16::from_be_bytes([exts[0], exts[1]]);
        let l = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        let d = exts.get(4..4 + l).ok_or_else(short)?;
        match t {
            43 if d.len() == 2 => version = u16::from_be_bytes([d[0], d[1]]),
            51 if d.len() >= 4 => {
                group = u16::from_be_bytes([d[0], d[1]]);
                let kl = u16::from_be_bytes([d[2], d[3]]) as usize;
                share = d.get(4..4 + kl).ok_or_else(short)?.to_vec();
            }
            _ => {}
        }
        exts = &exts[4 + l..];
    }
    if version != 0x0304 {
        return Err(bad("server did not negotiate TLS 1.3"));
    }
    Ok(ServerHelloInfo { suite, group, share })
}

/// First certificate (DER) of a TLS 1.3 Certificate message body.
fn first_certificate(b: &[u8]) -> io::Result<Vec<u8>> {
    let short = || bad("Certificate message too short");
    let ctx_len = *b.first().ok_or_else(short)? as usize;
    let p = 1 + ctx_len + 3; // context + list length
    let len_bytes = b.get(p..p + 3).ok_or_else(short)?;
    let len = u32::from_be_bytes([0, len_bytes[0], len_bytes[1], len_bytes[2]]) as usize;
    Ok(b.get(p + 3..p + 3 + len).ok_or_else(short)?.to_vec())
}

/// Returns the ed25519 public key if the certificate is REALITY's
/// temporary one for this auth key.
fn verify_reality_cert(der: &[u8], auth_key: &[u8; 32]) -> Option<Vec<u8>> {
    let (pubkey, sig) = der::ed25519_cert(der)?;
    let mac = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA512, auth_key), &pubkey);
    ct_eq(mac.as_ref(), &sig).then_some(pubkey)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Just enough DER to read an ed25519 certificate.
mod der {
    /// (tag, content, rest)
    fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let tag = *b.first()?;
        let first = *b.get(1)? as usize;
        let (len, hl) = if first < 0x80 {
            (first, 2)
        } else {
            let n = first & 0x7f;
            if n == 0 || n > 4 {
                return None;
            }
            let mut l = 0usize;
            for i in 0..n {
                l = (l << 8) | *b.get(2 + i)? as usize;
            }
            (l, 2 + n)
        };
        let content = b.get(hl..hl + len)?;
        Some((tag, content, &b[hl + len..]))
    }

    const SEQ: u8 = 0x30;
    const BIT_STRING: u8 = 0x03;
    const OID: u8 = 0x06;
    const ED25519_OID: &[u8] = &[0x2b, 0x65, 0x70];

    /// (public key, signature) of an ed25519-keyed certificate.
    pub fn ed25519_cert(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        let (t, cert, _) = tlv(der)?;
        if t != SEQ {
            return None;
        }
        let (t, tbs, rest) = tlv(cert)?;
        if t != SEQ {
            return None;
        }
        let (_, _alg, rest) = tlv(rest)?;
        let (t, sig, _) = tlv(rest)?;
        if t != BIT_STRING || sig.first() != Some(&0) {
            return None;
        }
        // Find SubjectPublicKeyInfo: SEQ { SEQ { OID ed25519 }, BIT STRING }.
        let mut items = tbs;
        while !items.is_empty() {
            let (t, content, rest) = tlv(items)?;
            items = rest;
            if t != SEQ {
                continue;
            }
            let Some((SEQ, alg, after)) = tlv(content) else { continue };
            let Some((OID, oid, _)) = tlv(alg) else { continue };
            if oid != ED25519_OID {
                continue;
            }
            let (t, key, _) = tlv(after)?;
            if t != BIT_STRING || key.len() != 33 || key[0] != 0 {
                return None;
            }
            return Some((key[1..].to_vec(), sig[1..].to_vec()));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_and_short_ids() {
        let cfg = |pk: &str, sid: &str| RealityConfig { public_key: pk.into(), short_id: sid.into() };
        // `xray x25519` style key (base64url, no padding).
        let pk = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0";
        let c = RealityClient::new(&cfg(pk, "0123abcd"), "example.com").unwrap();
        assert_eq!(c.short_id, [0x01, 0x23, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0][..8]);
        assert!(RealityClient::new(&cfg(pk, "abc"), "x").is_err());
        assert!(RealityClient::new(&cfg("short", ""), "x").is_err());
    }

    #[test]
    fn hello_has_zero_session_id_slot() {
        let ek = vec![7u8; hello::MLKEM768_EK];
        let ch = hello::client_hello(&HelloParams {
            server_name: "www.example.com",
            random: [1; 32],
            x25519_pub: [2; 32],
            mlkem_ek: &ek,
            alpn: &["h2", "http/1.1"],
        });
        assert_eq!(ch[0], 1);
        assert_eq!(ch[38], 32);
        assert_eq!(&ch[SESSION_ID_OFFSET..SESSION_ID_OFFSET + 32], &[0u8; 32]);
        let len = u32::from_be_bytes([0, ch[1], ch[2], ch[3]]) as usize;
        assert_eq!(len + 4, ch.len());
    }
}
