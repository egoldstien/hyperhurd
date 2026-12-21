//! A just-enough OpenPGP reader for the sample data of RFC 9980 appendix A (`tests/data/rfc9980/`): base64, the packet
//! framing of RFC 9580 section 4, and the v6 key, PKESK and signature packets. It is test code: it assumes the samples'
//! shape (v6 packets, unencrypted secret keys) and panics on anything else.
//!
//! The `.b64` files are the armored blocks of the RFC with the armor lines and the line breaks removed (extracted
//! mechanically from the RFC text; nothing was produced by this crate). `expected.txt` holds the hexadecimal values the RFC
//! prints next to the messages.

#![allow(dead_code)]

pub fn data(name: &str) -> String {
    let path = format!("{}/tests/data/rfc9980/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path).expect("sample file")
}

pub fn base64(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\n' | b'\r' | b' ' => continue,
            other => panic!("not base64: {other}"),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

pub fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// `tag.name=hex` from `expected.txt`.
pub fn expected(key: &str) -> Vec<u8> {
    let text = data("expected.txt");
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if k == key {
                return unhex(v);
            }
        }
    }
    panic!("no {key} in expected.txt");
}

pub struct Packet {
    pub tag: u8,
    pub body: Vec<u8>,
}

/// Splits a binary OpenPGP message into packets (new and old format headers; stops at a partial body length).
pub fn packets(mut data: &[u8]) -> Vec<Packet> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let b0 = data[0];
        assert!(b0 & 0x80 != 0, "not a packet header");
        let (tag, len, header) = if b0 & 0x40 != 0 {
            let tag = b0 & 0x3f;
            match data[1] {
                n @ 0..=191 => (tag, usize::from(n), 2),
                n @ 192..=223 => (
                    tag,
                    ((usize::from(n) - 192) << 8) + usize::from(data[2]) + 192,
                    3,
                ),
                255 => (
                    tag,
                    u32::from_be_bytes(data[2..6].try_into().unwrap()) as usize,
                    6,
                ),
                // a partial body length starts the data packet of a message, which no test here reads
                _ => break,
            }
        } else {
            let tag = (b0 >> 2) & 0x0f;
            match b0 & 3 {
                0 => (tag, usize::from(data[1]), 2),
                1 => (tag, usize::from(u16::from_be_bytes([data[1], data[2]])), 3),
                2 => (
                    tag,
                    u32::from_be_bytes(data[1..5].try_into().unwrap()) as usize,
                    5,
                ),
                _ => panic!("indeterminate length"),
            }
        };
        out.push(Packet {
            tag,
            body: data[header..header + len].to_vec(),
        });
        data = &data[header + len..];
    }
    out
}

/// A v6 key packet: the algorithm, the public material and, for a secret key, the octets after the S2K usage octet.
pub struct KeyPacket {
    pub algorithm: u8,
    pub public: Vec<u8>,
    pub secret: Option<Vec<u8>>,
}

pub fn key_packet(p: &Packet) -> KeyPacket {
    let b = &p.body;
    assert_eq!(b[0], 6, "a v6 key");
    let algorithm = b[5];
    let n = u32::from_be_bytes(b[6..10].try_into().unwrap()) as usize;
    let public = b[10..10 + n].to_vec();
    let secret = if p.tag == 5 || p.tag == 7 {
        assert_eq!(b[10 + n], 0, "S2K usage 0: an unencrypted secret key");
        Some(b[10 + n + 1..].to_vec())
    } else {
        None
    };
    KeyPacket {
        algorithm,
        public,
        secret,
    }
}

/// A v6 PKESK: the algorithm and the algorithm-specific fields.
pub fn pkesk(p: &Packet) -> (u8, Vec<u8>) {
    let b = &p.body;
    assert_eq!(b[0], 6, "a v6 PKESK");
    let fp = usize::from(b[1]);
    (b[2 + fp], b[3 + fp..].to_vec())
}

pub struct Signature {
    pub sig_type: u8,
    pub algorithm: u8,
    pub hash: u8,
    /// version .. hashed subpackets, the part the trailer hashes.
    pub hashed_fields: Vec<u8>,
    pub left16: [u8; 2],
    pub salt: Vec<u8>,
    pub material: Vec<u8>,
}

pub fn signature(p: &Packet) -> Signature {
    let b = &p.body;
    assert_eq!(b[0], 6, "a v6 signature");
    let hashed_len = u32::from_be_bytes(b[4..8].try_into().unwrap()) as usize;
    let hashed_end = 8 + hashed_len;
    let unhashed_len =
        u32::from_be_bytes(b[hashed_end..hashed_end + 4].try_into().unwrap()) as usize;
    let mut at = hashed_end + 4 + unhashed_len;
    let left16 = [b[at], b[at + 1]];
    at += 2;
    let salt_len = usize::from(b[at]);
    at += 1;
    let salt = b[at..at + salt_len].to_vec();
    at += salt_len;
    Signature {
        sig_type: b[1],
        algorithm: b[2],
        hash: b[3],
        hashed_fields: b[..hashed_end].to_vec(),
        left16,
        salt,
        material: b[at..].to_vec(),
    }
}

/// The hash of RFC 9580 section 5.2.4 for a v6 signature over `data`: salt, data, the hashed fields, then
/// `0x06 0xFF` and the length of the hashed fields.
pub fn data_digest(sig: &Signature, data: &[u8]) -> Vec<u8> {
    let mut input = sig.salt.clone();
    input.extend_from_slice(data);
    input.extend_from_slice(&sig.hashed_fields);
    input.extend_from_slice(&[6, 0xff]);
    input.extend_from_slice(&(sig.hashed_fields.len() as u32).to_be_bytes());
    match sig.hash {
        8 => cryptokit::sha2::sha256(&input).to_vec(),
        9 => cryptokit::sha2::sha384(&input).to_vec(),
        10 => cryptokit::sha2::sha512(&input).to_vec(),
        12 => cryptokit::sha3::sha3_256(&input).to_vec(),
        14 => cryptokit::sha3::sha3_512(&input).to_vec(),
        other => panic!("hash algorithm {other} not wired in the test"),
    }
}
