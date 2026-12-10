//! A Chrome-like TLS 1.3 ClientHello.
//!
//! Layout follows what current Chrome sends (GREASE values, shuffled
//! extension order, X25519MLKEM768 + X25519 key shares, GREASE ECH, ALPS,
//! certificate compression). Both key shares use the same X25519 key, so
//! the REALITY auth key is the same whichever share the server reads.

pub const GROUP_X25519: u16 = 0x001d;
pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;
pub const MLKEM768_EK: usize = 1184;
pub const MLKEM768_CT: usize = 1088;

/// Offset of the 32-byte session id in the handshake message
/// (type 1 + length 3 + version 2 + random 32 + id length 1).
pub const SESSION_ID_OFFSET: usize = 39;

const CIPHER_SUITES: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f,
    0x0035,
];
const SIGNATURE_ALGORITHMS: &[u16] = &[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];

fn grease() -> u16 {
    let n: u16 = rand::random_range(0..16);
    0x0a0a + n * 0x1010
}

/// Writes `body` with a `len`-byte length prefix.
fn vec(len: usize, body: &[u8], out: &mut Vec<u8>) {
    let n = body.len();
    out.extend_from_slice(&n.to_be_bytes()[std::mem::size_of::<usize>() - len..]);
    out.extend_from_slice(body);
}

fn ext(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut e = Vec::with_capacity(4 + body.len());
    e.extend_from_slice(&kind.to_be_bytes());
    vec(2, body, &mut e);
    e
}

pub struct HelloParams<'a> {
    pub server_name: &'a str,
    pub random: [u8; 32],
    pub x25519_pub: [u8; 32],
    pub mlkem_ek: &'a [u8],
    pub alpn: &'a [&'a str],
}

/// Builds the ClientHello handshake message (with its 4-byte header) and a
/// zeroed 32-byte session id.
pub fn client_hello(p: &HelloParams<'_>) -> Vec<u8> {
    let (g_cipher, g_ext1, g_ext2, g_group, g_version) = (grease(), grease(), grease(), grease(), grease());
    let g_ext2 = if g_ext2 == g_ext1 { g_ext2 ^ 0x1010 } else { g_ext2 };

    // Extensions in the shuffled middle part.
    let mut mid: Vec<Vec<u8>> = Vec::new();
    // server_name
    if !p.server_name.is_empty() && p.server_name.parse::<std::net::IpAddr>().is_err() {
        let mut name = vec![0u8];
        vec(2, p.server_name.as_bytes(), &mut name);
        let mut list = Vec::new();
        vec(2, &name, &mut list);
        mid.push(ext(0, &list));
    }
    mid.push(ext(23, &[])); // extended_master_secret
    mid.push(ext(0xff01, &[0])); // renegotiation_info
    {
        let mut g = Vec::new();
        for v in [g_group, GROUP_X25519_MLKEM768, GROUP_X25519, 0x0017, 0x0018] {
            g.extend_from_slice(&v.to_be_bytes());
        }
        let mut b = Vec::new();
        vec(2, &g, &mut b);
        mid.push(ext(10, &b)); // supported_groups
    }
    mid.push(ext(11, &[1, 0])); // ec_point_formats
    mid.push(ext(35, &[])); // session_ticket
    if !p.alpn.is_empty() {
        let mut l = Vec::new();
        for a in p.alpn {
            vec(1, a.as_bytes(), &mut l);
        }
        let mut b = Vec::new();
        vec(2, &l, &mut b);
        mid.push(ext(16, &b)); // ALPN
    }
    mid.push(ext(5, &[1, 0, 0, 0, 0])); // status_request (OCSP)
    {
        let mut s = Vec::new();
        for v in SIGNATURE_ALGORITHMS {
            s.extend_from_slice(&v.to_be_bytes());
        }
        let mut b = Vec::new();
        vec(2, &s, &mut b);
        mid.push(ext(13, &b)); // signature_algorithms
    }
    mid.push(ext(18, &[])); // signed_certificate_timestamp
    {
        let mut ks = Vec::new();
        ks.extend_from_slice(&g_group.to_be_bytes());
        vec(2, &[0], &mut ks);
        ks.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
        let mut hybrid = p.mlkem_ek.to_vec();
        hybrid.extend_from_slice(&p.x25519_pub);
        vec(2, &hybrid, &mut ks);
        ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
        vec(2, &p.x25519_pub, &mut ks);
        let mut b = Vec::new();
        vec(2, &ks, &mut b);
        mid.push(ext(51, &b)); // key_share
    }
    mid.push(ext(45, &[1, 1])); // psk_key_exchange_modes: psk_dhe_ke
    {
        let mut v = Vec::new();
        for x in [g_version, 0x0304, 0x0303] {
            v.extend_from_slice(&x.to_be_bytes());
        }
        let mut b = Vec::new();
        vec(1, &v, &mut b);
        mid.push(ext(43, &b)); // supported_versions
    }
    mid.push(ext(27, &[2, 0, 2])); // compress_certificate: brotli
    if p.alpn.contains(&"h2") {
        // application_settings (new code point), protocols: h2
        let mut l = Vec::new();
        vec(1, b"h2", &mut l);
        let mut b = Vec::new();
        vec(2, &l, &mut b);
        mid.push(ext(0x44cd, &b));
    }
    {
        // GREASE ECH: outer hello, HKDF-SHA256 / AES-128-GCM, random
        // config id, random encapsulated key and payload.
        let mut b = vec![0, 0, 1, 0, 1, rand::random()];
        let enc: [u8; 32] = rand::random();
        vec(2, &enc, &mut b);
        let plen = [144usize, 176, 208, 240][rand::random_range(0..4)] + 16;
        let mut payload = vec![0u8; plen];
        rand::fill(&mut payload[..]);
        vec(2, &payload, &mut b);
        mid.push(ext(0xfe0d, &b));
    }
    // Chrome shuffles everything between the leading and trailing GREASE.
    for i in (1..mid.len()).rev() {
        let j = rand::random_range(0..=i);
        mid.swap(i, j);
    }

    let mut exts = ext(g_ext1, &[]);
    for e in mid {
        exts.extend_from_slice(&e);
    }
    exts.extend_from_slice(&ext(g_ext2, &[0]));

    let mut body = Vec::with_capacity(512 + exts.len());
    body.extend_from_slice(&[3, 3]);
    body.extend_from_slice(&p.random);
    vec(1, &[0u8; 32], &mut body);
    let mut suites = g_cipher.to_be_bytes().to_vec();
    for s in CIPHER_SUITES {
        suites.extend_from_slice(&s.to_be_bytes());
    }
    vec(2, &suites, &mut body);
    vec(1, &[0], &mut body); // compression: null
    vec(2, &exts, &mut body);

    let mut msg = vec![1u8];
    vec(3, &body, &mut msg);
    debug_assert_eq!(&msg[SESSION_ID_OFFSET..SESSION_ID_OFFSET + 32], &[0u8; 32]);
    msg
}
