//! The record layer: TLS 1.2 (AEAD and CBC), TLS 1.3, DTLS 1.2 and the handshake reassembly buffer.
//!
//! Known answers: the TLS 1.3 records are the byte-for-byte records of RFC 8448 section 3 (simple 1-RTT handshake).
//! There is no published record vector for TLS 1.2 AES-GCM (RFC 5288), ChaCha20-Poly1305 (RFC 7905), CBC (RFC 5246)
//! or DTLS 1.2 (RFC 6347): those rows are checked against independent constructions in this file, written from the
//! RFC text with the crate's own AES, GCM, ChaCha20-Poly1305, CBC and HMAC primitives, plus round trips and
//! corruption sweeps. The row texts in `ROADMAP.md` say so.

#![allow(
    clippy::too_many_lines,
    reason = "each test is one matrix row and sweeps several suites"
)]
#![allow(
    clippy::doc_markdown,
    reason = "docs name protocol messages such as CertificateVerify"
)]

mod common;

use common::{hex, unhex};
use std::collections::BTreeSet;
use tlskit::aead::Aead;
use tlskit::aes::Aes;
use tlskit::cbc;
use tlskit::chacha::ChaCha20Poly1305;
use tlskit::gcm::{Aes128Gcm, Aes256Gcm};
use tlskit::hash::Hash;
use tlskit::hkdf::expand_label;
use tlskit::hmac::Hmac;
use tlskit::record::{
    ContentType, DTLS_HEADER_LEN, DiscardReason, DtlsReceiver, DtlsSender, Endpoint, Entropy,
    HandshakeBuffer, MAX_PLAINTEXT_LEN, MacAlg, RecordVersionPolicy, ReplayCheck, ReplayWindow,
    TLS_HEADER_LEN, TLS12_MAX_CIPHERTEXT_LEN, TLS13_MAX_CIPHERTEXT_LEN, Tls12Protection,
    Tls12Receiver, Tls12Sender, Tls12Suite, Tls12WriteKeys, Tls13Receiver, Tls13Sender, Tls13Suite,
    parse_dtls_header, parse_tls_header, split_datagram,
};
use tlskit::sha1::Sha1;
use tlskit::sha2::{Sha256, Sha384};
use tlskit::{Alert, Error};

const BAD_MAC: Error = Error::Alert(Alert::BadRecordMac);
const UNEXPECTED: Error = Error::Alert(Alert::UnexpectedMessage);
const OVERFLOW: Error = Error::Alert(Alert::RecordOverflow);

/// A small deterministic generator (xorshift64*), so the tests need no randomness source.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            *b = u8::try_from(self.next() >> 56).unwrap();
        }
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.fill(&mut v);
        v
    }
}

fn entropy(seed: u64) -> Box<dyn Entropy + Send> {
    let mut g = Lcg(seed);
    Box::new(move |out: &mut [u8]| g.fill(out))
}

fn cbc_prot(aes_key_len: usize, mac: MacAlg) -> Tls12Protection {
    Tls12Protection::AesCbcHmac { aes_key_len, mac }
}

fn aead_protections() -> Vec<Tls12Protection> {
    vec![
        Tls12Protection::AesGcm128,
        Tls12Protection::AesGcm256,
        Tls12Protection::ChaCha20Poly1305,
    ]
}

fn cbc_protections() -> Vec<Tls12Protection> {
    vec![
        cbc_prot(16, MacAlg::Sha1),
        cbc_prot(32, MacAlg::Sha1),
        cbc_prot(16, MacAlg::Sha256),
        cbc_prot(32, MacAlg::Sha256),
        cbc_prot(32, MacAlg::Sha384),
    ]
}

/// The raw key block and the (client, server) keys split from it by the crate.
fn key_block(p: Tls12Protection, seed: u64) -> (Vec<u8>, Tls12WriteKeys, Tls12WriteKeys) {
    let kb = Lcg(seed).bytes(p.key_block_len());
    let blk = p.split_key_block(&kb).unwrap();
    (kb, blk.client, blk.server)
}

/// A connected pair of TLS 1.2 halves with the client write keys, both protected, plus the raw key block.
fn tls12_pair(p: Tls12Protection) -> (Tls12Sender, Tls12Receiver, Vec<u8>) {
    let (kb, c1, _) = key_block(p, 7);
    let (_, c2, _) = key_block(p, 7);
    let mut tx = Tls12Sender::new();
    tx.set_entropy(entropy(99));
    tx.install(&c1).unwrap();
    let mut rx = Tls12Receiver::new();
    rx.install(&c2).unwrap();
    (tx, rx, kb)
}

fn read_all(rx: &mut Tls12Receiver, mut wire: &[u8]) -> Vec<(ContentType, Vec<u8>)> {
    let mut out = Vec::new();
    while !wire.is_empty() {
        let (r, n) = rx.read(wire).unwrap();
        out.push((r.content_type, r.data));
        wire = &wire[n..];
    }
    out
}

fn hmac_by(mac: MacAlg, key: &[u8], data: &[u8]) -> Vec<u8> {
    match mac {
        MacAlg::Sha1 => Hmac::<Sha1>::mac(key, data).as_bytes().to_vec(),
        MacAlg::Sha256 => Hmac::<Sha256>::mac(key, data).as_bytes().to_vec(),
        MacAlg::Sha384 => Hmac::<Sha384>::mac(key, data).as_bytes().to_vec(),
        _ => unreachable!(),
    }
}

/// `seq_num + type + version + length` (RFC 5246 sections 6.2.3.1 and 6.2.3.3), written out here independently.
fn aad13(seq: u64, ct: u8, ver: u16, len: usize) -> Vec<u8> {
    let mut a = seq.to_be_bytes().to_vec();
    a.push(ct);
    a.extend_from_slice(&ver.to_be_bytes());
    a.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
    a
}

/// The fragment an AEAD suite must produce, built from the RFC text with the primitives directly. `kb` is the key
/// block; the client write key and IV are cut out by the RFC 5246 section 6.3 order.
fn aead_oracle(p: Tls12Protection, kb: &[u8], seq: u64, ct: u8, ver: u16, pt: &[u8]) -> Vec<u8> {
    let (_, e, i) = p.key_lengths();
    let key = &kb[..e];
    let iv = &kb[2 * e..2 * e + i];
    let aad = aad13(seq, ct, ver, pt.len());
    let mut out = Vec::new();
    let mut nonce = [0u8; 12];
    let cipher: Box<dyn Aead> = match p {
        Tls12Protection::AesGcm128 => Box::new(Aes128Gcm::new(key).unwrap()),
        Tls12Protection::AesGcm256 => Box::new(Aes256Gcm::new(key).unwrap()),
        Tls12Protection::ChaCha20Poly1305 => Box::new(ChaCha20Poly1305::new(key).unwrap()),
        _ => unreachable!(),
    };
    if p == Tls12Protection::ChaCha20Poly1305 {
        // RFC 7905 section 2: the 8-octet sequence number padded on the left with four zero octets, XOR the IV.
        nonce.copy_from_slice(iv);
        for (n, s) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
            *n ^= s;
        }
    } else {
        // RFC 5288 section 3: salt (4) then nonce_explicit (8), here the sequence number.
        nonce[..4].copy_from_slice(iv);
        nonce[4..].copy_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&seq.to_be_bytes());
    }
    let mut buf = pt.to_vec();
    buf.extend_from_slice(&[0u8; 16]);
    cipher.seal(&nonce, &aad, &mut buf).unwrap();
    out.extend_from_slice(&buf);
    out
}

/// Where to damage a hand-built CBC record before it is encrypted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Damage {
    None,
    Mac,
    PadByte(usize),
    PadLength(u8),
    Both,
}

/// A CBC-HMAC fragment built by hand from RFC 5246 section 6.2.3.2: IV, then CBC of content, MAC, padding.
#[allow(clippy::too_many_arguments)]
fn cbc_oracle(
    p: Tls12Protection,
    kb: &[u8],
    seq: u64,
    ct: u8,
    ver: u16,
    iv: [u8; 16],
    content: &[u8],
    pad_len: usize,
    damage: Damage,
) -> Vec<u8> {
    let Tls12Protection::AesCbcHmac { aes_key_len, mac } = p else {
        unreachable!()
    };
    let m = mac.len();
    let mac_key = &kb[..m];
    let enc_key = &kb[2 * m..2 * m + aes_key_len];
    let mut input = aad13(seq, ct, ver, content.len());
    input.extend_from_slice(content);
    let mut tag = hmac_by(mac, mac_key, &input);
    if matches!(damage, Damage::Mac | Damage::Both) {
        tag[0] ^= 0x01;
    }
    let mut plain = content.to_vec();
    plain.extend_from_slice(&tag);
    plain.extend(std::iter::repeat_n(
        u8::try_from(pad_len).unwrap(),
        pad_len + 1,
    ));
    assert_eq!(plain.len() % 16, 0, "oracle padding must fill a block");
    let n = plain.len();
    let idx = match damage {
        Damage::PadByte(i) => Some(i),
        Damage::Both => Some(0),
        _ => None,
    };
    if let Some(i) = idx.filter(|_| pad_len > 0) {
        plain[n - 2 - (i % pad_len)] ^= 0x01;
    }
    if let Damage::PadLength(v) = damage {
        plain[n - 1] = v;
    }
    let aes = Aes::new(enc_key).unwrap();
    cbc::encrypt_in_place(&aes, &iv, &mut plain).unwrap();
    let mut frag = iv.to_vec();
    frag.extend_from_slice(&plain);
    frag
}

fn wrap(ct: u8, ver: u16, frag: &[u8]) -> Vec<u8> {
    plain_record(ct, ver.to_be_bytes(), frag)
}

fn plain_record(ct: u8, ver: [u8; 2], body: &[u8]) -> Vec<u8> {
    let mut v = vec![ct, ver[0], ver[1]];
    v.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    v.extend_from_slice(body);
    v
}

// ------------------------------------------------------------------ suites and key block

#[test]
fn suite_code_points_and_key_block() {
    // Code points as read from RFC 5289 section 3, RFC 7905 section 2 and RFC 8422 section 6.
    let table: [(Tls12Suite, u16); 14] = [
        (Tls12Suite::EcdheEcdsaAes128GcmSha256, 0xC02B),
        (Tls12Suite::EcdheEcdsaAes256GcmSha384, 0xC02C),
        (Tls12Suite::EcdheRsaAes128GcmSha256, 0xC02F),
        (Tls12Suite::EcdheRsaAes256GcmSha384, 0xC030),
        (Tls12Suite::EcdheRsaChaCha20Poly1305Sha256, 0xCCA8),
        (Tls12Suite::EcdheEcdsaChaCha20Poly1305Sha256, 0xCCA9),
        (Tls12Suite::EcdheEcdsaAes128CbcSha, 0xC009),
        (Tls12Suite::EcdheEcdsaAes256CbcSha, 0xC00A),
        (Tls12Suite::EcdheRsaAes128CbcSha, 0xC013),
        (Tls12Suite::EcdheRsaAes256CbcSha, 0xC014),
        (Tls12Suite::EcdheEcdsaAes128CbcSha256, 0xC023),
        (Tls12Suite::EcdheEcdsaAes256CbcSha384, 0xC024),
        (Tls12Suite::EcdheRsaAes128CbcSha256, 0xC027),
        (Tls12Suite::EcdheRsaAes256CbcSha384, 0xC028),
    ];
    assert_eq!(Tls12Suite::ALL.len(), table.len());
    for (s, c) in table {
        assert_eq!(s.code(), c);
        assert_eq!(Tls12Suite::from_code(c), Some(s));
    }
    assert_eq!(
        Tls12Suite::from_code(0x009C),
        None,
        "RSA key transport is not offered"
    );
    assert_eq!(
        Tls12Suite::EcdheRsaAes256CbcSha384.protection(),
        cbc_prot(32, MacAlg::Sha384)
    );
    assert_eq!(
        Tls12Suite::EcdheEcdsaAes128GcmSha256.protection(),
        Tls12Protection::AesGcm128
    );
    for (c, s) in [
        (0x1301, Tls13Suite::Aes128GcmSha256),
        (0x1302, Tls13Suite::Aes256GcmSha384),
        (0x1303, Tls13Suite::ChaCha20Poly1305Sha256),
    ] {
        assert_eq!(s.code(), c);
        assert_eq!(Tls13Suite::from_code(c), Some(s));
    }
    assert_eq!(
        Tls13Suite::from_code(0x1304),
        None,
        "CCM is not implemented"
    );

    // RFC 5246 section 6.3 order: client MAC, server MAC, client key, server key, client IV, server IV; the
    // section's implementation note gives 128 octets for AES_256_CBC_SHA256.
    assert_eq!(cbc_prot(32, MacAlg::Sha256).key_block_len(), 128);
    let p = Tls12Protection::AesGcm128;
    assert_eq!(p.key_block_len(), 40);
    let kb: Vec<u8> = (0..40).collect();
    let blk = p.split_key_block(&kb).unwrap();
    assert_eq!(blk.client.protection(), p);
    assert!(p.split_key_block(&kb[..39]).is_err());
    assert!(Tls12WriteKeys::new(p, &[], &[0; 15], &[0; 4]).is_err());
    assert!(Tls12WriteKeys::new(cbc_prot(24, MacAlg::Sha1), &[0; 20], &[0; 24], &[]).is_err());
    // The client and server halves of the block really differ in the order given: a record sealed with the
    // client key must not open under the server key.
    let (_, c, s) = key_block(p, 3);
    let mut tx = Tls12Sender::new();
    tx.install(&c).unwrap();
    let mut wire = Vec::new();
    tx.write(ContentType::ApplicationData, b"x", &mut wire)
        .unwrap();
    let mut rx = Tls12Receiver::new();
    rx.install(&s).unwrap();
    assert_eq!(rx.read(&wire).unwrap_err(), BAD_MAC);
    assert!(!format!("{c:?}").contains("redacted") || !format!("{c:?}").contains("0x"));
}

// ------------------------------------------------------------------ limits and fragmentation

#[test]
fn record_limits_and_fragmentation() {
    // Fragmentation boundaries on send: 0, 1, 2^14 and 2^14 + 1 octets of application data, plaintext and
    // protected, TLS 1.2 and TLS 1.3.
    for (len, records) in [
        (0usize, 1usize),
        (1, 1),
        (MAX_PLAINTEXT_LEN, 1),
        (MAX_PLAINTEXT_LEN + 1, 2),
        (2 * MAX_PLAINTEXT_LEN, 2),
        (2 * MAX_PLAINTEXT_LEN + 1, 3),
    ] {
        let data: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        // TLS 1.2 plaintext.
        // Handshake records, because the receiver refuses plaintext application data and a zero-length handshake
        // fragment (RFC 5246 section 6.2.1; see tests/record_version.rs).
        if len == 0 {
            assert_eq!(
                Tls12Receiver::new().read(&[22, 3, 3, 0, 0]),
                Err(Error::Alert(Alert::UnexpectedMessage)),
                "a zero-length handshake fragment is refused"
            );
        } else {
            let mut wire = Vec::new();
            Tls12Sender::new()
                .write(ContentType::Handshake, &data, &mut wire)
                .unwrap();
            let got = read_all(&mut Tls12Receiver::new(), &wire);
            assert_eq!(got.len(), records, "TLS 1.2 plaintext, {len} octets");
            let joined: Vec<u8> = got.iter().flat_map(|(_, d)| d.clone()).collect();
            assert_eq!(joined, data);
            assert!(got.iter().all(|(_, d)| d.len() <= MAX_PLAINTEXT_LEN));
        }
        // TLS 1.2 protected (AES-128-GCM).
        let (mut tx, mut rx, _) = tls12_pair(Tls12Protection::AesGcm128);
        let mut wire = Vec::new();
        tx.write(ContentType::ApplicationData, &data, &mut wire)
            .unwrap();
        let got = read_all(&mut rx, &wire);
        assert_eq!(got.len(), records, "TLS 1.2 GCM, {len} octets");
        let joined: Vec<u8> = got.iter().flat_map(|(_, d)| d.clone()).collect();
        assert_eq!(joined, data);
        // TLS 1.3 protected.
        let mut tx13 = Tls13Sender::new();
        tx13.install(Tls13Suite::Aes128GcmSha256, &[3; 32]).unwrap();
        let mut rx13 = Tls13Receiver::new();
        rx13.install(Tls13Suite::Aes128GcmSha256, &[3; 32]).unwrap();
        let mut wire = Vec::new();
        tx13.write(ContentType::ApplicationData, &data, &mut wire)
            .unwrap();
        let mut joined = Vec::new();
        let mut n_records = 0;
        let mut rest = &wire[..];
        while !rest.is_empty() {
            let (r, n) = rx13.read(rest).unwrap();
            joined.extend_from_slice(&r.unwrap().data);
            rest = &rest[n..];
            n_records += 1;
        }
        assert_eq!(
            (n_records, joined),
            (records, data),
            "TLS 1.3, {len} octets"
        );
    }

    // A smaller maximum fragment length is honoured, and bad values are refused.
    let mut tx = Tls12Sender::new();
    tx.set_max_fragment(100).unwrap();
    let mut wire = Vec::new();
    tx.write(ContentType::Handshake, &[7; 250], &mut wire)
        .unwrap();
    let sizes: Vec<usize> = read_all(&mut Tls12Receiver::new(), &wire)
        .iter()
        .map(|(_, d)| d.len())
        .collect();
    assert_eq!(sizes, [100, 100, 50]);
    assert!(tx.set_max_fragment(0).is_err());
    assert!(tx.set_max_fragment(MAX_PLAINTEXT_LEN + 1).is_err());
    assert!(
        Tls13Sender::new()
            .set_max_fragment(MAX_PLAINTEXT_LEN + 1)
            .is_err()
    );

    // Zero-length fragments: allowed for application data only (RFC 5246 section 6.2.1, RFC 9846 section 5.1).
    let mut wire = Vec::new();
    assert!(
        Tls12Sender::new()
            .write(ContentType::Handshake, &[], &mut wire)
            .is_err()
    );
    assert!(
        Tls12Sender::new()
            .write(ContentType::Alert, &[], &mut wire)
            .is_err()
    );
    assert_eq!(wire, Vec::<u8>::new(), "nothing is appended on error");
    assert!(
        Tls13Sender::new()
            .write(ContentType::Handshake, &[], &mut wire)
            .is_err()
    );

    // Receive side: an over-long length is refused as soon as the header is in, before the body is awaited.
    let header = |ct: u8, len: usize| {
        let mut h = vec![ct, 3, 3];
        h.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        h
    };
    let mut rx = Tls12Receiver::new();
    assert_eq!(
        rx.read(&header(22, MAX_PLAINTEXT_LEN + 1)).unwrap_err(),
        OVERFLOW
    );
    assert_eq!(rx.read(&[]).unwrap_err(), OVERFLOW, "the failure is sticky");
    let mut rx = Tls12Receiver::new();
    assert_eq!(
        rx.read(&header(22, MAX_PLAINTEXT_LEN)).unwrap_err(),
        Error::Truncated
    );
    let (_, mut rx, _) = tls12_pair(Tls12Protection::AesGcm128);
    assert_eq!(
        rx.read(&header(23, TLS12_MAX_CIPHERTEXT_LEN + 1))
            .unwrap_err(),
        OVERFLOW
    );
    let (_, mut rx, _) = tls12_pair(Tls12Protection::AesGcm128);
    assert_eq!(
        rx.read(&header(23, TLS12_MAX_CIPHERTEXT_LEN)).unwrap_err(),
        Error::Truncated
    );
    let mut rx13 = Tls13Receiver::new();
    assert_eq!(
        rx13.read(&header(22, MAX_PLAINTEXT_LEN + 1)).unwrap_err(),
        OVERFLOW
    );
    let mut rx13 = Tls13Receiver::new();
    rx13.install(Tls13Suite::Aes128GcmSha256, &[1; 32]).unwrap();
    assert_eq!(
        rx13.read(&header(23, TLS13_MAX_CIPHERTEXT_LEN + 1))
            .unwrap_err(),
        OVERFLOW
    );
    let mut rx13 = Tls13Receiver::new();
    rx13.install(Tls13Suite::Aes128GcmSha256, &[1; 32]).unwrap();
    assert_eq!(
        rx13.read(&header(23, TLS13_MAX_CIPHERTEXT_LEN))
            .unwrap_err(),
        Error::Truncated
    );

    // Header parsing: Truncated until five octets, bad type and bad major version are alerts.
    for n in 0..TLS_HEADER_LEN {
        assert_eq!(
            parse_tls_header(&header(22, 5)[..n]).unwrap_err(),
            Error::Truncated
        );
    }
    let h = parse_tls_header(&header(22, 513)).unwrap();
    assert_eq!(
        (h.content_type, h.version, h.length),
        (ContentType::Handshake, 0x0303, 513)
    );
    assert_eq!(parse_tls_header(&header(99, 5)).unwrap_err(), UNEXPECTED);
    assert_eq!(
        parse_tls_header(&[22, 2, 0, 0, 5]).unwrap_err(),
        Error::Alert(Alert::ProtocolVersion)
    );

    // Truncation at every length, plaintext and protected: Truncated each time, nothing consumed or poisoned,
    // and the whole record then reads.
    let (mut tx, mut rx, _) = tls12_pair(Tls12Protection::AesGcm256);
    let mut wire = Vec::new();
    tx.write(ContentType::ApplicationData, b"truncate me", &mut wire)
        .unwrap();
    for n in 0..wire.len() {
        assert_eq!(
            rx.read(&wire[..n]).unwrap_err(),
            Error::Truncated,
            "TLS 1.2 prefix {n}"
        );
    }
    assert_eq!(rx.read(&wire).unwrap().1, wire.len());
    let mut tx13 = Tls13Sender::new();
    tx13.install(Tls13Suite::ChaCha20Poly1305Sha256, &[5; 32])
        .unwrap();
    let mut rx13 = Tls13Receiver::new();
    rx13.install(Tls13Suite::ChaCha20Poly1305Sha256, &[5; 32])
        .unwrap();
    let mut wire = Vec::new();
    tx13.write(ContentType::Handshake, b"truncate me", &mut wire)
        .unwrap();
    for n in 0..wire.len() {
        assert_eq!(
            rx13.read(&wire[..n]).unwrap_err(),
            Error::Truncated,
            "TLS 1.3 prefix {n}"
        );
    }
    assert_eq!(rx13.read(&wire).unwrap().1, wire.len());

    // Two records back to back: the consumed count lets the caller walk the stream.
    let mut stream = plain_record(22, [3, 3], b"abc");
    stream.extend(plain_record(21, [3, 3], &[1, 0]));
    stream.extend_from_slice(&[22, 3]);
    let mut rx = Tls12Receiver::new();
    let (a, n1) = rx.read(&stream).unwrap();
    assert_eq!(
        (a.content_type, a.data, n1),
        (ContentType::Handshake, b"abc".to_vec(), 8)
    );
    let (b, n2) = rx.read(&stream[n1..]).unwrap();
    assert_eq!(
        (b.content_type, b.data, n2),
        (ContentType::Alert, vec![1, 0], 7)
    );
    assert_eq!(rx.read(&stream[n1 + n2..]).unwrap_err(), Error::Truncated);
}

#[test]
fn handshake_buffer_reassembly() {
    fn msg(t: u8, body_len: usize) -> Vec<u8> {
        let mut m = vec![t];
        m.extend_from_slice(&u32::try_from(body_len).unwrap().to_be_bytes()[1..]);
        m.extend((0..body_len).map(|i| u8::try_from(i % 200).unwrap()));
        m
    }
    let a = msg(1, 300);
    let b = msg(2, 0);
    let c = msg(11, 1000);
    let all = [a.clone(), b.clone(), c.clone()].concat();
    // Every way of cutting the stream into two records yields the same three messages.
    for cut in 0..=all.len() {
        let mut hb = HandshakeBuffer::new();
        let mut got = Vec::new();
        for part in [&all[..cut], &all[cut..]] {
            hb.push(part).unwrap();
            while let Some(m) = hb.next_message().unwrap() {
                got.push(m);
            }
        }
        assert_eq!(got.len(), 3, "cut at {cut}");
        assert_eq!(
            got.iter().map(|m| m.encoded.clone()).collect::<Vec<_>>(),
            [a.clone(), b.clone(), c.clone()]
        );
        assert_eq!(got[1].msg_type, 2);
        assert_eq!(got[1].body(), b"");
        assert!(hb.is_aligned());
    }
    // One byte at a time.
    let mut hb = HandshakeBuffer::new();
    let mut n = 0;
    for byte in &all {
        hb.push(&[*byte]).unwrap();
        while hb.next_message().unwrap().is_some() {
            n += 1;
        }
    }
    assert_eq!(n, 3);
    // Several messages in one record.
    let mut hb = HandshakeBuffer::new();
    hb.push(&all).unwrap();
    assert_eq!(hb.next_message().unwrap().unwrap().encoded, a);
    assert_eq!(hb.buffered(), b.len() + c.len());
    assert!(!hb.is_aligned());
    assert_eq!(hb.require_aligned(), Err(UNEXPECTED));
    assert_eq!(hb.reject_interleaving(ContentType::Alert), Err(UNEXPECTED));
    assert_eq!(hb.reject_interleaving(ContentType::Handshake), Ok(()));
    hb.next_message().unwrap().unwrap();
    hb.next_message().unwrap().unwrap();
    assert_eq!(hb.require_aligned(), Ok(()));
    assert_eq!(hb.reject_interleaving(ContentType::ApplicationData), Ok(()));
    // The cap: an announced oversize message is refused at its header, an oversize pile of fragments at the push.
    let mut hb = HandshakeBuffer::with_limit(100);
    assert!(
        hb.push(&[1, 0, 1, 0]).is_err(),
        "announces 256 octets over a limit of 100"
    );
    let mut hb = HandshakeBuffer::with_limit(100);
    hb.push(&msg(1, 90)[..50]).unwrap();
    assert!(matches!(hb.push(&[0; 60]), Err(Error::TooLong(_))));
    let mut hb = HandshakeBuffer::with_limit(100);
    hb.push(&msg(1, 96)).unwrap();
    assert!(
        hb.next_message().unwrap().is_some(),
        "exactly the limit is accepted"
    );
    // The default cap bounds memory even for a 16 MiB announcement.
    let mut hb = HandshakeBuffer::new();
    assert!(matches!(
        hb.push(&[1, 0xff, 0xff, 0xff]),
        Err(Error::TooLong(_))
    ));
}

// ------------------------------------------------------------------ TLS 1.2 AEAD

#[test]
fn tls12_gcm_chacha_record() {
    for p in aead_protections() {
        let (mut tx, mut rx, kb) = tls12_pair(p);
        let lens = [0usize, 1, 15, 16, 17, 255, 1000, MAX_PLAINTEXT_LEN];
        for (i, len) in lens.into_iter().enumerate() {
            let pt: Vec<u8> = (0..len)
                .map(|j| u8::try_from((j * 3 + i) % 256).unwrap())
                .collect();
            let mut wire = Vec::new();
            tx.write(ContentType::ApplicationData, &pt, &mut wire)
                .unwrap();
            let seq = u64::try_from(i).unwrap();
            // Wire format against the independent construction (RFC 5246 6.2.3.3, RFC 5288 3, RFC 7905 2).
            let frag = aead_oracle(p, &kb, seq, 23, 0x0303, &pt);
            assert_eq!(frag.len(), p.fragment_len(len));
            assert_eq!(wire, wrap(23, 0x0303, &frag), "{p:?} seq {seq} len {len}");
            if p != Tls12Protection::ChaCha20Poly1305 {
                assert_eq!(
                    &wire[5..13],
                    &seq.to_be_bytes(),
                    "explicit nonce is the sequence number"
                );
            }
            assert_eq!(tx.next_sequence(), seq + 1);
            let (r, n) = rx.read(&wire).unwrap();
            assert_eq!(
                (r.content_type, r.data, n),
                (ContentType::ApplicationData, pt, wire.len())
            );
            assert_eq!(rx.next_sequence(), seq + 1);
        }
        // Other content types are protected the same way and keep their type in the header.
        let mut wire = Vec::new();
        tx.write(ContentType::Handshake, b"hs", &mut wire).unwrap();
        tx.write(ContentType::Alert, &[2, 20], &mut wire).unwrap();
        let got = read_all(&mut rx, &wire);
        assert_eq!(
            got,
            [
                (ContentType::Handshake, b"hs".to_vec()),
                (ContentType::Alert, vec![2, 20])
            ]
        );
        // The ciphertext limit is not crossed by the largest record.
        let mut wire = Vec::new();
        tx.write(
            ContentType::ApplicationData,
            &vec![0; MAX_PLAINTEXT_LEN],
            &mut wire,
        )
        .unwrap();
        assert!(wire.len() - TLS_HEADER_LEN <= TLS12_MAX_CIPHERTEXT_LEN);
    }

    // The ChaCha20-Poly1305 suites have no explicit nonce (RFC 7905 section 2), GCM has eight octets.
    assert_eq!(Tls12Protection::ChaCha20Poly1305.fragment_len(10), 26);
    assert_eq!(Tls12Protection::AesGcm128.fragment_len(10), 34);

    for p in aead_protections() {
        // Every bit of a record flipped, on a fresh receiver each time: never accepted; every flip in the fragment
        // (explicit nonce, ciphertext, tag) is the one bad_record_mac error.
        let (mut tx, _, _) = tls12_pair(p);
        let mut wire = Vec::new();
        tx.write(
            ContentType::ApplicationData,
            b"flip every bit of me",
            &mut wire,
        )
        .unwrap();
        for bit in 0..wire.len() * 8 {
            let mut bad = wire.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            let (_, mut rx, _) = tls12_pair(p);
            let r = rx.read(&bad);
            assert!(r.is_err(), "{p:?}: bit {bit} accepted");
            if bit / 8 >= TLS_HEADER_LEN {
                assert_eq!(r.unwrap_err(), BAD_MAC, "{p:?}: fragment bit {bit}");
            }
        }
        // A fragment too short for the nonce and tag is the same error as a bad tag.
        for short in 0..p.fragment_len(0) {
            let (_, mut rx, _) = tls12_pair(p);
            assert_eq!(
                rx.read(&wrap(23, 0x0303, &vec![0; short])).unwrap_err(),
                BAD_MAC
            );
        }
        // The sequence number is authenticated: replay and reordering fail, and the failure is sticky.
        let (mut tx, mut rx, _) = tls12_pair(p);
        let mut r0 = Vec::new();
        let mut r1 = Vec::new();
        tx.write(ContentType::ApplicationData, b"zero", &mut r0)
            .unwrap();
        tx.write(ContentType::ApplicationData, b"one", &mut r1)
            .unwrap();
        let mut reordered = rx_clone_state(p);
        assert_eq!(
            reordered.read(&r1).unwrap_err(),
            BAD_MAC,
            "{p:?}: record 1 first"
        );
        rx.read(&r0).unwrap();
        assert_eq!(
            rx.read(&r0).unwrap_err(),
            BAD_MAC,
            "{p:?}: replayed record 0"
        );
        assert_eq!(
            rx.read(&r1).unwrap_err(),
            BAD_MAC,
            "{p:?}: no recovery after a failure"
        );
        // The record's type, version and length are authenticated too.
        for (ct, ver) in [(22u8, 0x0303u16), (23, 0x0302), (23, 0x0304)] {
            let (_, mut rx, _) = tls12_pair(p);
            let mut forged = r0.clone();
            forged[0] = ct;
            forged[1..3].copy_from_slice(&ver.to_be_bytes());
            assert!(
                rx.read(&forged).is_err() || (ct, ver) == (23, 0x0303),
                "{p:?}: header ({ct}, {ver:#x})"
            );
        }
        // Wrong keys.
        let (_, other, _) = key_block(p, 8);
        let mut rx = Tls12Receiver::new();
        rx.install(&other).unwrap();
        assert_eq!(rx.read(&r0).unwrap_err(), BAD_MAC);
    }
}

fn rx_clone_state(p: Tls12Protection) -> Tls12Receiver {
    tls12_pair(p).1
}

#[test]
fn tls12_cbc_hmac_record() {
    for p in cbc_protections() {
        let Tls12Protection::AesCbcHmac { mac, .. } = p else {
            unreachable!()
        };
        let m = mac.len();
        // Round trip through the crate's own sender and receiver, and the sender's output checked by hand.
        let (mut tx, mut rx, kb) = tls12_pair(p);
        let mut seen_ivs = BTreeSet::new();
        for (i, len) in [0usize, 1, 15, 16, 17, 100, 1000, MAX_PLAINTEXT_LEN]
            .into_iter()
            .enumerate()
        {
            let pt: Vec<u8> = (0..len)
                .map(|j| u8::try_from((j * 5 + i) % 256).unwrap())
                .collect();
            let mut wire = Vec::new();
            tx.write(ContentType::ApplicationData, &pt, &mut wire)
                .unwrap();
            let frag = &wire[5..];
            assert_eq!(frag.len(), p.fragment_len(len), "{p:?} {len}");
            assert!(frag.len() <= TLS12_MAX_CIPHERTEXT_LEN);
            assert!(
                seen_ivs.insert(frag[..16].to_vec()),
                "explicit IVs must differ"
            );
            // Decrypt by hand and check the MAC and the minimal padding (RFC 5246 section 6.2.3.2).
            let Tls12Protection::AesCbcHmac { aes_key_len, .. } = p else {
                unreachable!()
            };
            let aes = Aes::new(&kb[2 * m..2 * m + aes_key_len]).unwrap();
            let iv: [u8; 16] = frag[..16].try_into().unwrap();
            let mut plain = frag[16..].to_vec();
            cbc::decrypt_in_place(&aes, &iv, &mut plain).unwrap();
            let pad = usize::from(*plain.last().unwrap());
            assert_eq!(pad, cbc::tls12_min_padding_len(len + m, 16));
            assert!(
                plain[plain.len() - 1 - pad..]
                    .iter()
                    .all(|&b| usize::from(b) == pad)
            );
            assert_eq!(plain.len(), len + m + pad + 1);
            assert_eq!(&plain[..len], &pt[..]);
            let mut input = aad13(u64::try_from(i).unwrap(), 23, 0x0303, len);
            input.extend_from_slice(&pt);
            assert_eq!(&plain[len..len + m], &hmac_by(mac, &kb[..m], &input)[..]);
            let (r, n) = rx.read(&wire).unwrap();
            assert_eq!((r.data, n), (pt, wire.len()));
        }
        // CBC needs an entropy source for the explicit IV.
        let (_, c, _) = key_block(p, 7);
        let mut bare = Tls12Sender::new();
        bare.install(&c).unwrap();
        let mut wire = Vec::new();
        assert!(matches!(
            bare.write(ContentType::ApplicationData, b"x", &mut wire),
            Err(Error::Invalid(_))
        ));
        assert_eq!(wire, Vec::<u8>::new());

        // Hand-built records are accepted at every legal padding length, 0 up to 255 in steps of a block.
        let min = cbc::tls12_min_padding_len(50 + m, 16);
        let content: Vec<u8> = (0..50u8).collect();
        for pad in (min..=255).step_by(16) {
            let frag = cbc_oracle(
                p,
                &kb,
                0,
                22,
                0x0303,
                [u8::try_from(pad).unwrap(); 16],
                &content,
                pad,
                Damage::None,
            );
            let (_, mut rx, _) = tls12_pair(p);
            let (r, _) = rx.read(&wrap(22, 0x0303, &frag)).unwrap();
            assert_eq!(r.data, content, "{p:?}: padding {pad}");
        }

        // Padding and MAC failures are one error. Every variant below, over several content lengths, must give
        // exactly bad_record_mac, and the undamaged record must be accepted.
        // `zero` is the content length for which no padding is needed at all (`padding_length` 0): there the
        // record with a wrong length byte is valid under the zero-padding assumption of RFC 5246 section 6.2.3.2,
        // so only the padding verdict can reject it.
        let zero = (16 - (m + 1) % 16) % 16;
        // The full sweeps (every padding byte, every bit) run for the shortest and the longest MAC; the other
        // suites take a sample of them, to keep the suite fast in a debug build.
        let heavy = matches!(mac, MacAlg::Sha1) && p.key_lengths().1 == 16 || mac == MacAlg::Sha384;
        for clen in [0usize, 1, 7, 20, 100, 300, zero, zero + 16, zero + 48] {
            let content: Vec<u8> = (0..clen).map(|j| u8::try_from(j % 251).unwrap()).collect();
            let min = cbc::tls12_min_padding_len(clen + m, 16);
            let pads: Vec<usize> = [min, min + 16, min + 64]
                .into_iter()
                .filter(|&x| x <= 255)
                .collect();
            for &pad in &pads {
                let ok = cbc_oracle(p, &kb, 0, 23, 0x0303, [3; 16], &content, pad, Damage::None);
                let (_, mut rx, _) = tls12_pair(p);
                assert_eq!(rx.read(&wrap(23, 0x0303, &ok)).unwrap().0.data, content);
                let mut damages = vec![Damage::Mac, Damage::Both];
                damages.extend(
                    [255u8, 5, 1, 0]
                        .into_iter()
                        .filter(|&v| usize::from(v) != pad)
                        .map(Damage::PadLength),
                );
                if pad > 0 {
                    if heavy {
                        damages.extend((0..pad).map(Damage::PadByte));
                    } else {
                        damages.extend([Damage::PadByte(0), Damage::PadByte(pad - 1)]);
                    }
                    damages.push(Damage::PadLength(u8::try_from(pad - 1).unwrap()));
                }
                for d in damages {
                    let frag = cbc_oracle(p, &kb, 0, 23, 0x0303, [3; 16], &content, pad, d);
                    let (_, mut rx, _) = tls12_pair(p);
                    assert_eq!(
                        rx.read(&wrap(23, 0x0303, &frag)).unwrap_err(),
                        BAD_MAC,
                        "{p:?}: content {clen}, padding {pad}, {d:?}"
                    );
                }
            }
        }
        // Wrong lengths (not a block multiple, too short for a MAC) are the same error.
        for bad_len in [0usize, 1, 15, 16, 17, 31, 32 + 1, 16 + m] {
            let (_, mut rx, _) = tls12_pair(p);
            assert_eq!(
                rx.read(&wrap(23, 0x0303, &vec![9; bad_len])).unwrap_err(),
                BAD_MAC,
                "len {bad_len}"
            );
        }
        // Every bit of IV and ciphertext flipped: always bad_record_mac. Header flips: never accepted.
        let (mut tx, _, _) = tls12_pair(p);
        let mut wire = Vec::new();
        tx.write(
            ContentType::ApplicationData,
            b"sweep the whole record",
            &mut wire,
        )
        .unwrap();
        for bit in 0..wire.len() * 8 {
            if !heavy && bit % 7 != 0 {
                continue;
            }
            let mut bad = wire.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            let (_, mut rx, _) = tls12_pair(p);
            let r = rx.read(&bad);
            assert!(r.is_err(), "{p:?}: bit {bit} accepted");
            if bit / 8 >= TLS_HEADER_LEN {
                assert_eq!(r.unwrap_err(), BAD_MAC, "{p:?}: bit {bit}");
            }
        }
        // The sequence number is in the MAC.
        let (mut tx, mut rx, _) = tls12_pair(p);
        let mut r0 = Vec::new();
        let mut r1 = Vec::new();
        tx.write(ContentType::ApplicationData, b"a", &mut r0)
            .unwrap();
        tx.write(ContentType::ApplicationData, b"b", &mut r1)
            .unwrap();
        assert_eq!(rx_clone_state(p).read(&r1).unwrap_err(), BAD_MAC);
        rx.read(&r0).unwrap();
        rx.read(&r1).unwrap();
    }
}

fn _unused(_: &[u8]) -> String {
    hex(&unhex("00"))
}

// ------------------------------------------------------------------ TLS 1.3

/// RFC 8448 section 3, traffic secrets (the "PRK" input of each "derive write traffic keys" step).
const S_HS_SECRET: &str = "b6 7b 7d 69 0c c1 6c 4e 75 e5 42 13 cb 2d 37 b4 e9 c9 12 bc de d9 10 5d 42 be fd 59 d3 91 ad 38";
const C_HS_SECRET: &str = "b3 ed db 12 6e 06 7f 35 a7 80 b3 ab f4 5e 2d 8f 3b 1a 95 07 38 f5 2e 96 00 74 6a 0e 27 a5 5a 21";
const S_AP_SECRET: &str = "a1 1a f9 f0 55 31 f8 56 ad 47 11 6b 45 a9 50 32 82 04 b4 f4 4b fb 6b 3a 4b 4f 1f 3f cb 63 16 43";
const C_AP_SECRET: &str = "9e 40 64 6c e7 9a 7f 9d c0 5a f8 88 9b ce 65 52 87 5a fa 0b 06 df 00 87 f7 92 eb b7 c1 75 04 a5";

/// `{server} send handshake record`: EncryptedExtensions, Certificate, CertificateVerify, Finished (679 octets).
const S_HS_RECORD: &str = "17 03 03 02 a2 d1 ff 33 4a 56 f5 bf f6 59 4a 07 cc 87 b5 80 23 3f 50 0f 45 e4 89 e7 f3 3a f3 5e df
78 69 fc f4 0a a4 0a a2 b8 ea 73 f8 48 a7 ca 07 61 2e f9 f9 45 cb 96 0b 40 68 90 51 23 ea 78 b1 11 b4 29 ba 91 91 cd 05 d2 a3
89 28 0f 52 61 34 aa dc 7f c7 8c 4b 72 9d f8 28 b5 ec f7 b1 3b d9 ae fb 0e 57 f2 71 58 5b 8e a9 bb 35 5c 7c 79 02 07 16 cf b9
b1 18 3e f3 ab 20 e3 7d 57 a6 b9 d7 47 76 09 ae e6 e1 22 a4 cf 51 42 73 25 25 0c 7d 0e 50 92 89 44 4c 9b 3a 64 8f 1d 71 03 5d
2e d6 5b 0e 3c dd 0c ba e8 bf 2d 0b 22 78 12 cb b3 60 98 72 55 cc 74 41 10 c4 53 ba a4 fc d6 10 92 8d 80 98 10 e4 b7 ed 1a 8f
d9 91 f0 6a a6 24 82 04 79 7e 36 a6 a7 3b 70 a2 55 9c 09 ea d6 86 94 5b a2 46 ab 66 e5 ed d8 04 4b 4c 6d e3 fc f2 a8 94 41 ac
66 27 2f d8 fb 33 0e f8 19 05 79 b3 68 45 96 c9 60 bd 59 6e ea
52 0a 56 a8 d6 50 f5 63 aa d2 74 09 96 0d ca 63 d3 e6 88 61 1e a5 e2 2f 44 15 cf 95 38 d5 1a 20 0c 27 03 42 72 96 8a 26 4e d6
54 0c 84 83 8d 89 f7 2c 24 46 1a ad 6d 26 f5 9e ca ba 9a cb bb 31 7b 66 d9 02 f4 f2 92 a3 6a c1 b6 39 c6 37 ce 34 31 17 b6 59
62 22 45 31 7b 49 ee da 0c 62 58 f1 00 d7 d9 61 ff b1 38 64 7e 92 ea 33 0f ae ea 6d fa 31 c7 a8 4d c3 bd 7e 1b 7a 6c 71 78 af
36 87 90 18 e3 f2 52 10 7f 24 3d 24 3d c7 33 9d 56 84 c8 b0 37 8b f3 02 44 da 8c 87 c8 43 f5 e5 6e b4 c5 e8 28 0a 2b 48 05 2c
f9 3b 16 49 9a 66 db 7c ca 71 e4 59 94 26 f7 d4 61 e6 6f 99 88 2b d8 9f c5 08 00 be cc a6 2d 6c 74 11 6d bd 29 72 fd a1 fa 80
f8 5d f8 81 ed be 5a 37 66 89 36 b3 35 58 3b 59 91 86 dc 5c 69 18 a3 96 fa 48 a1 81 d6 b6 fa 4f 9d 62 d5 13 af bb 99 2f 2b 99
2f 67 f8 af e6 7f 76 91 3f a3 88 cb 56 30 c8 ca 01 e0 c6 5d 11 c6 6a 1e 2a c4 c8 59 77 b7 c7 a6 99 9b bf 10 dc 35 ae 69 f5 51
56 14 63 6c 0b 9b 68 c1 9e d2 e3 1c 0b 3b 66 76 30 38 eb ba 42 f3 b3 8e dc 03 99 f3 a9 f2 3f aa 63 97 8c 31 7f c9 fa 66 a7 3f
60 f0 50 4d e9 3b 5b 84 5e 27 55 92 c1 23 35 ee 34 0b bc 4f dd d5 02 78 40 16 e4 b3 be 7e f0 4d da 49 f4 b4 40 a3 0c b5 d2 af
93 98 28 fd 4a e3 79 4e 44 f9 4d f5 a6 31 ed e4 2c 17 19 bf da bf 02 53 fe 51 75 be 89 8e 75 0e dc 53 37 0d 2b";
/// The Finished `verify_data` the server's handshake record ends with.
const S_FINISHED: &str = "9b 9b 14 1d 90 63 37 fb d2 cb dc e7 1d f4 de da 4a b4 2c 30 95 72 cb 7f ff ee 54 54 b7 8f 07 18";
/// `{client} send handshake record` (Finished, 58 octets) and its payload.
const C_FINISHED_RECORD: &str = "17 03 03 00 35 75 ec 4d c2 38 cc e6 0b 29 80 44 a7 1e 21 9c 56 cc 77 b0 51 7f e9 b9 3c 7a 4b fc 44
d8 7f 38 f8 03 38 ac 98 fc 46 de b3 84 bd 1c ae ac ab 68 67 d7 26 c4 05 46";
const C_FINISHED_PAYLOAD: &str = "14 00 00 20 a8 ec 43 6d 67 76 34 ae 52 5a c1 fc eb e1 1a 03 9e c1 76 94 fa c6 e9 85 27 b6 42 f2 ed d5 ce 61";
/// `{server} send handshake record` (NewSessionTicket, 227 octets) under the server application keys, sequence 0.
const S_NST_RECORD: &str = "17 03 03 00 de 3a 6b 8f 90 41 4a 97 d6 95 9c 34 87 68 0d e5 13 4a 2b 24 0e 6c ff ac 11 6e 95 d4 1d
6a f8 f6 b5 80 dc f3 d1 1d 63 c7 58 db 28 9a 01 59 40 25 2f 55 71 3e 06 1d c1 3e 07 88 91 a3 8e fb cf 57 53 ad 8e f1 70 ad 3c
73 53 d1 6d 9d a7 73 b9 ca 7f 2b 9f a1 b6 c0 d4 a3 d0 3f 75 e0 9c 30 ba 1e 62 97 2a c4 6f 75 f7 b9 81 be 63 43 9b 29 99 ce 13
06 46 15 13 98 91 d5 e4 c5 b4 06 f1 6e 3f c1 81 a7 7c a4 75 84 00 25 db 2f 0a 77 f8 1b 5a b0 5b 94 c0 13 46 75 5f 69 23 2c 86
51 9d 86 cb ee ac 87 aa c3 47 d1 43 f9 60 5d 64 f6 50 db 4d 02 3e 70 e9 52 ca 49 fe 51 37 12 1c 74 bc 26 97 68 7e 24 87 46 d6
df 35 30 05 f3 bc e1 86 96 12 9c 81 53 55 6b 3b 6c 67 79 b3 7b f1 59 85 68 4f";
/// Application data records carrying the payload 00 01 .. 31 (72 octets each), and alert records carrying 01 00.
const S_APP_RECORD: &str = "17 03 03 00 43 2e 93 7e 11 ef 4a c7 40 e5 38 ad 36 00 5f c4 a4 69 32 fc 32 25 d0 5f 82 aa 1b 36 e3
0e fa f9 7d 90 e6 df fc 60 2d cb 50 1a 59 a8 fc c4 9c 4b f2 e5 f0 a2 1c 00 47 c2 ab f3 32 54 0d d0 32 e1 67 c2 95 5d";
const S_ALERT_RECORD: &str =
    "17 03 03 00 13 b5 8f d6 71 66 eb f5 99 d2 47 20 cf be 7e fa 7a 88 64 a9";
const C_APP_RECORD: &str = "17 03 03 00 43 a2 3f 70 54 b6 2c 94 d0 af fa fe 82 28 ba 55 cb ef ac ea 42 f9 14 aa 66 bc ab 3f 2b
98 19 a8 a5 b4 6b 39 5b d5 4a 9a 20 44 1e 2b 62 97 4e 1f 5a 62 92 a2 97 70 14 bd 1e 3d ea e6 3a ee bb 21 69 49 15 e4";
const C_ALERT_RECORD: &str =
    "17 03 03 00 13 c9 87 27 60 65 56 66 b7 4d 7f f1 15 3e fd 6d b6 d0 b0 e3";

fn t13_rx(secret: &str) -> Tls13Receiver {
    let mut rx = Tls13Receiver::new();
    rx.install(Tls13Suite::Aes128GcmSha256, &unhex(secret))
        .unwrap();
    rx
}

fn t13_tx(secret: &str) -> Tls13Sender {
    let mut tx = Tls13Sender::new();
    tx.install(Tls13Suite::Aes128GcmSha256, &unhex(secret))
        .unwrap();
    tx
}

/// Reads one record and returns its content type and plaintext.
fn t13_read(rx: &mut Tls13Receiver, wire: &[u8]) -> (ContentType, Vec<u8>) {
    let (r, n) = rx.read(wire).unwrap();
    assert_eq!(n, wire.len());
    let r = r.unwrap();
    (r.content_type, r.data)
}

fn t13_write(tx: &mut Tls13Sender, ct: ContentType, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    tx.write(ct, data, &mut out).unwrap();
    out
}

fn t13_key_iv<H: Hash>(secret: &[u8], key_len: usize) -> (Vec<u8>, [u8; 12]) {
    let mut key = vec![0u8; key_len];
    let mut iv = [0u8; 12];
    expand_label::<H>(secret, b"key", b"", &mut key).unwrap();
    expand_label::<H>(secret, b"iv", b"", &mut iv).unwrap();
    (key, iv)
}

fn t13_aead(suite: Tls13Suite, secret: &[u8]) -> (Box<dyn Aead>, [u8; 12]) {
    match suite {
        Tls13Suite::Aes128GcmSha256 => {
            let (k, iv) = t13_key_iv::<Sha256>(secret, 16);
            (Box::new(Aes128Gcm::new(&k).unwrap()), iv)
        }
        Tls13Suite::Aes256GcmSha384 => {
            let (k, iv) = t13_key_iv::<Sha384>(secret, 32);
            (Box::new(Aes256Gcm::new(&k).unwrap()), iv)
        }
        Tls13Suite::ChaCha20Poly1305Sha256 => {
            let (k, iv) = t13_key_iv::<Sha256>(secret, 32);
            (Box::new(ChaCha20Poly1305::new(&k).unwrap()), iv)
        }
        _ => unreachable!(),
    }
}

/// An independent TLS 1.3 record seal (RFC 9846 sections 5.2, 5.3 and 7.3): `inner` is the whole
/// `TLSInnerPlaintext`.
fn t13_oracle(suite: Tls13Suite, secret: &[u8], seq: u64, inner: &[u8]) -> Vec<u8> {
    let (aead, mut nonce) = t13_aead(suite, secret);
    for (n, s) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
        *n ^= s;
    }
    let mut buf = inner.to_vec();
    buf.extend_from_slice(&[0; 16]);
    let header = [
        23,
        3,
        3,
        u8::try_from(buf.len() >> 8).unwrap(),
        u8::try_from(buf.len() & 0xff).unwrap(),
    ];
    aead.seal(&nonce, &header, &mut buf).unwrap();
    [header.to_vec(), buf].concat()
}

fn app_payload() -> Vec<u8> {
    (0u8..50).collect()
}

#[test]
fn tls13_record_protection() {
    // ---- RFC 8448 section 3, byte for byte -------------------------------------------------------------------
    // The server's handshake flight: decrypt, split into messages, then protect the same plaintext again.
    let wire = unhex(S_HS_RECORD);
    assert_eq!(wire.len(), 679);
    let mut rx = t13_rx(S_HS_SECRET);
    let (ct, flight) = t13_read(&mut rx, &wire);
    assert_eq!((ct, flight.len()), (ContentType::Handshake, 657));
    let mut hb = HandshakeBuffer::new();
    hb.push(&flight).unwrap();
    let mut msgs = Vec::new();
    while let Some(m) = hb.next_message().unwrap() {
        msgs.push((m.msg_type, m.encoded.len()));
        if m.msg_type == 20 {
            assert_eq!(m.body(), &unhex(S_FINISHED)[..]);
        }
    }
    // EncryptedExtensions (8), Certificate (11), CertificateVerify (15), Finished (20).
    assert_eq!(msgs, [(8, 40), (11, 445), (15, 136), (20, 36)]);
    assert_eq!(rx.next_sequence(), 1);
    assert_eq!(
        t13_write(&mut t13_tx(S_HS_SECRET), ContentType::Handshake, &flight),
        wire
    );

    // The client's Finished under the client handshake keys.
    let mut tx = t13_tx(C_HS_SECRET);
    let payload = unhex(C_FINISHED_PAYLOAD);
    assert_eq!(
        t13_write(&mut tx, ContentType::Handshake, &payload),
        unhex(C_FINISHED_RECORD)
    );
    assert_eq!(
        t13_read(&mut t13_rx(C_HS_SECRET), &unhex(C_FINISHED_RECORD)),
        (ContentType::Handshake, payload)
    );

    // The server's application keys: NewSessionTicket (sequence 0), application data (1), alert (2).
    let mut rx = t13_rx(S_AP_SECRET);
    let (ct, nst) = t13_read(&mut rx, &unhex(S_NST_RECORD));
    assert_eq!((ct, nst.len(), nst[0]), (ContentType::Handshake, 205, 4));
    assert_eq!(
        t13_read(&mut rx, &unhex(S_APP_RECORD)),
        (ContentType::ApplicationData, app_payload())
    );
    assert_eq!(
        t13_read(&mut rx, &unhex(S_ALERT_RECORD)),
        (ContentType::Alert, vec![1, 0])
    );
    assert_eq!(rx.next_sequence(), 3);
    let mut tx = t13_tx(S_AP_SECRET);
    assert_eq!(
        t13_write(&mut tx, ContentType::Handshake, &nst),
        unhex(S_NST_RECORD)
    );
    assert_eq!(
        t13_write(&mut tx, ContentType::ApplicationData, &app_payload()),
        unhex(S_APP_RECORD)
    );
    assert_eq!(
        t13_write(&mut tx, ContentType::Alert, &[1, 0]),
        unhex(S_ALERT_RECORD)
    );
    assert_eq!(tx.next_sequence(), 3);

    // The client's application keys: application data (sequence 0), alert (1).
    let mut rx = t13_rx(C_AP_SECRET);
    assert_eq!(
        t13_read(&mut rx, &unhex(C_APP_RECORD)),
        (ContentType::ApplicationData, app_payload())
    );
    assert_eq!(
        t13_read(&mut rx, &unhex(C_ALERT_RECORD)),
        (ContentType::Alert, vec![1, 0])
    );
    let mut tx = t13_tx(C_AP_SECRET);
    assert_eq!(
        t13_write(&mut tx, ContentType::ApplicationData, &app_payload()),
        unhex(C_APP_RECORD)
    );
    assert_eq!(
        t13_write(&mut tx, ContentType::Alert, &[1, 0]),
        unhex(C_ALERT_RECORD)
    );

    // The wrong sequence number, wrong key, or a record of the other direction is bad_record_mac.
    assert_eq!(
        t13_rx(S_AP_SECRET).read(&unhex(S_APP_RECORD)).unwrap_err(),
        BAD_MAC,
        "sequence 1 at 0"
    );
    assert_eq!(
        t13_rx(C_AP_SECRET).read(&unhex(S_APP_RECORD)).unwrap_err(),
        BAD_MAC
    );
    let mut rx = t13_rx(S_AP_SECRET);
    rx.read(&unhex(S_NST_RECORD)).unwrap();
    assert_eq!(
        rx.read(&unhex(S_NST_RECORD)).unwrap_err(),
        BAD_MAC,
        "a replayed record"
    );
    assert_eq!(
        rx.read(&unhex(S_APP_RECORD)).unwrap_err(),
        BAD_MAC,
        "and the failure is sticky"
    );

    // Every bit of an RFC 8448 record flipped: never accepted; every bit after the header is bad_record_mac.
    let rec = unhex(S_ALERT_RECORD);
    for bit in 0..rec.len() * 8 {
        let mut bad = rec.clone();
        bad[bit / 8] ^= 1 << (bit % 8);
        let mut rx = t13_rx(S_AP_SECRET);
        // The alert is sequence 2 under these keys; advance to it with the two real records first.
        rx.read(&unhex(S_NST_RECORD)).unwrap();
        rx.read(&unhex(S_APP_RECORD)).unwrap();
        let r = rx.read(&bad);
        assert!(r.is_err(), "bit {bit} accepted");
        if bit / 8 >= TLS_HEADER_LEN {
            assert_eq!(r.unwrap_err(), BAD_MAC, "bit {bit}");
        }
    }

    // ---- structure, against the independent construction ---------------------------------------------------------
    let secret = [0x42u8; 32];
    let mut tx = Tls13Sender::new();
    tx.install(Tls13Suite::Aes128GcmSha256, &secret).unwrap();
    let mut wire = Vec::new();
    tx.write_padded(ContentType::ApplicationData, b"hello", 10, &mut wire)
        .unwrap();
    let mut inner = b"hello".to_vec();
    inner.push(23);
    inner.extend_from_slice(&[0; 10]);
    assert_eq!(
        wire,
        t13_oracle(Tls13Suite::Aes128GcmSha256, &secret, 0, &inner)
    );
    assert_eq!(
        &wire[..3],
        &[23, 3, 3],
        "opaque_type 23, legacy_record_version 0x0303"
    );
    // A handshake record is also sent as opaque_type 23, and the real type is inside.
    let mut wire = Vec::new();
    tx.write(ContentType::Handshake, b"\x01\x00\x00\x00", &mut wire)
        .unwrap();
    let mut inner = b"\x01\x00\x00\x00".to_vec();
    inner.push(22);
    assert_eq!(
        wire,
        t13_oracle(Tls13Suite::Aes128GcmSha256, &secret, 1, &inner)
    );
    let mut rx = Tls13Receiver::new();
    rx.install(Tls13Suite::Aes128GcmSha256, &secret).unwrap();
    // The receiver accepts padding of any length, and empty application data.
    for (seq, pad) in [0usize, 1, 255, 3000].into_iter().enumerate() {
        let mut inner = b"data".to_vec();
        inner.push(23);
        inner.extend(std::iter::repeat_n(0, pad));
        let rec = t13_oracle(
            Tls13Suite::Aes128GcmSha256,
            &secret,
            u64::try_from(seq).unwrap(),
            &inner,
        );
        assert_eq!(
            t13_read(&mut rx, &rec),
            (ContentType::ApplicationData, b"data".to_vec()),
            "pad {pad}"
        );
    }
    let rec = t13_oracle(Tls13Suite::Aes128GcmSha256, &secret, 4, &[23]);
    assert_eq!(
        t13_read(&mut rx, &rec),
        (ContentType::ApplicationData, vec![])
    );

    // Inner plaintexts the receiver must refuse (RFC 9846 sections 5.1, 5.2, 5.4), each on a fresh receiver.
    let big = vec![7u8; MAX_PLAINTEXT_LEN + 1];
    let cases: Vec<(&str, Vec<u8>, Error)> = vec![
        ("all zeros, no content type", vec![0; 20], UNEXPECTED),
        ("empty inner plaintext", vec![], UNEXPECTED),
        ("protected change_cipher_spec", vec![1, 20], UNEXPECTED),
        ("undefined inner type", vec![1, 2, 99, 0, 0], UNEXPECTED),
        ("zero-length handshake", vec![22, 0, 0], UNEXPECTED),
        ("zero-length alert", vec![21], UNEXPECTED),
        (
            "content over 2^14",
            [big.clone(), vec![23]].concat(),
            OVERFLOW,
        ),
    ];
    for (name, inner, want) in cases {
        let rec = t13_oracle(Tls13Suite::Aes128GcmSha256, &secret, 0, &inner);
        let mut rx = Tls13Receiver::new();
        rx.install(Tls13Suite::Aes128GcmSha256, &secret).unwrap();
        assert_eq!(rx.read(&rec).unwrap_err(), want, "{name}");
    }
    // Content of exactly 2^14 with a content type is the largest legal inner plaintext.
    let largest = [vec![7u8; MAX_PLAINTEXT_LEN], vec![23]].concat();
    let rec = t13_oracle(Tls13Suite::Aes128GcmSha256, &secret, 0, &largest);
    assert_eq!(
        rec.len() - TLS_HEADER_LEN,
        TLS13_MAX_CIPHERTEXT_LEN - 256 + 1 + 16
    );
    let mut rx = Tls13Receiver::new();
    rx.install(Tls13Suite::Aes128GcmSha256, &secret).unwrap();
    assert_eq!(t13_read(&mut rx, &rec).1.len(), MAX_PLAINTEXT_LEN);
    // The sender: the same record, and refusal of content plus padding over 2^14 + 1.
    let mut tx = Tls13Sender::new();
    tx.install(Tls13Suite::Aes128GcmSha256, &secret).unwrap();
    assert_eq!(
        t13_write(
            &mut tx,
            ContentType::ApplicationData,
            &largest[..MAX_PLAINTEXT_LEN]
        ),
        rec
    );
    let mut out = Vec::new();
    assert!(matches!(
        tx.write_padded(
            ContentType::ApplicationData,
            &largest[..MAX_PLAINTEXT_LEN],
            1,
            &mut out
        ),
        Err(Error::TooLong(_))
    ));
    assert_eq!(out, Vec::<u8>::new());

    // ---- plaintext before keys, refusal of plaintext after ---------------------------------------------------------
    let hs_plain = plain_record(22, [3, 3], b"\x02\x00\x00\x00");
    let mut rx = Tls13Receiver::new();
    let (r, n) = rx.read(&hs_plain).unwrap();
    assert_eq!(
        (r.unwrap().data, n),
        (b"\x02\x00\x00\x00".to_vec(), hs_plain.len())
    );
    assert_eq!(
        Tls13Receiver::new()
            .read(&plain_record(23, [3, 3], b"x"))
            .unwrap_err(),
        UNEXPECTED
    );
    for ct in [21u8, 22] {
        let mut rx = Tls13Receiver::new();
        rx.install(Tls13Suite::Aes128GcmSha256, &secret).unwrap();
        assert_eq!(
            rx.read(&plain_record(ct, [3, 3], b"\x01\x00\x00\x00"))
                .unwrap_err(),
            UNEXPECTED,
            "plaintext type {ct} after keys"
        );
    }
    let mut out = Vec::new();
    assert!(
        Tls13Sender::new()
            .write(ContentType::ApplicationData, b"x", &mut out)
            .is_err()
    );
    assert!(
        out.is_empty(),
        "application data is never written unprotected"
    );
    // The initial ClientHello may carry 0x0301; protected records never do.
    let mut tx = Tls13Sender::new();
    tx.set_plaintext_version(0x0301);
    let ch = t13_write(&mut tx, ContentType::Handshake, b"\x01\x00\x00\x00");
    assert_eq!(&ch[..3], &[22, 3, 1]);
    let mut server_rx = Tls13Receiver::new();
    server_rx.set_endpoint(Endpoint::Server);
    assert_eq!(
        server_rx.read(&ch).unwrap().0.unwrap().version,
        0x0301,
        "a server-side receiver accepts the initial ClientHello version"
    );
    let mut lenient = Tls13Receiver::new();
    lenient.set_version_policy(RecordVersionPolicy::Lenient);
    assert_eq!(
        lenient.read(&ch).unwrap().0.unwrap().version,
        0x0301,
        "Lenient ignores the version"
    );

    // The dummy change_cipher_spec of the compatibility mode (RFC 9846 section 5, appendix E.4).
    let mut ccs = Vec::new();
    Tls13Sender::new().write_compat_change_cipher_spec(&mut ccs);
    assert_eq!(ccs, [20, 3, 3, 0, 1, 1]);
    assert!(
        Tls13Sender::new()
            .write(ContentType::ChangeCipherSpec, &[1], &mut out)
            .is_err()
    );
    for keyed in [false, true] {
        let mk = |allow: bool| {
            let mut rx = Tls13Receiver::new();
            if keyed {
                rx.install(Tls13Suite::Aes128GcmSha256, &secret).unwrap();
            }
            rx.set_compat_ccs_allowed(allow);
            rx
        };
        assert_eq!(
            mk(true).read(&ccs).unwrap(),
            (None, 6),
            "dropped (keys installed: {keyed})"
        );
        assert_eq!(
            mk(false).read(&ccs).unwrap_err(),
            UNEXPECTED,
            "not allowed yet or any more"
        );
        assert_eq!(
            mk(true).read(&[20, 3, 3, 0, 1, 2]).unwrap_err(),
            UNEXPECTED,
            "wrong value"
        );
        assert_eq!(
            mk(true).read(&[20, 3, 3, 0, 2, 1, 1]).unwrap_err(),
            UNEXPECTED,
            "wrong length"
        );
    }
    // The dummy record does not disturb the sequence numbers.
    let mut rx = Tls13Receiver::new();
    rx.install(Tls13Suite::Aes128GcmSha256, &secret).unwrap();
    rx.set_compat_ccs_allowed(true);
    rx.read(&ccs).unwrap();
    assert_eq!(rx.next_sequence(), 0);

    // ---- all three suites: round trip, wire form, sequence numbers ---------------------------------------------
    for (suite, sec_len) in [
        (Tls13Suite::Aes128GcmSha256, 32usize),
        (Tls13Suite::Aes256GcmSha384, 48),
        (Tls13Suite::ChaCha20Poly1305Sha256, 32),
    ] {
        let secret = Lcg(11).bytes(sec_len);
        assert!(
            Tls13Sender::new()
                .install(suite, &secret[..sec_len - 1])
                .is_err()
        );
        let mut tx = Tls13Sender::new();
        tx.install(suite, &secret).unwrap();
        let mut rx = Tls13Receiver::new();
        rx.install(suite, &secret).unwrap();
        for (i, len) in [0usize, 1, 17, 1000, MAX_PLAINTEXT_LEN]
            .into_iter()
            .enumerate()
        {
            let data = Lcg(len as u64 + 1).bytes(len);
            let wire = t13_write(&mut tx, ContentType::ApplicationData, &data);
            let mut inner = data.clone();
            inner.push(23);
            assert_eq!(
                wire,
                t13_oracle(suite, &secret, u64::try_from(i).unwrap(), &inner),
                "{suite:?} {len}"
            );
            assert_eq!(
                t13_read(&mut rx, &wire),
                (ContentType::ApplicationData, data)
            );
        }
        assert_eq!((tx.next_sequence(), rx.next_sequence()), (5, 5));
    }
}

#[test]
fn tls13_key_update() {
    for (suite, sec_len) in [
        (Tls13Suite::Aes128GcmSha256, 32usize),
        (Tls13Suite::Aes256GcmSha384, 48),
        (Tls13Suite::ChaCha20Poly1305Sha256, 32),
    ] {
        let secret = Lcg(5).bytes(sec_len);
        // RFC 9846 section 7.2: next = HKDF-Expand-Label(secret, "traffic upd", "", Hash.length), computed here.
        let next = |s: &[u8]| -> Vec<u8> {
            let mut out = vec![0u8; sec_len];
            if sec_len == 48 {
                expand_label::<Sha384>(s, b"traffic upd", b"", &mut out).unwrap();
            } else {
                expand_label::<Sha256>(s, b"traffic upd", b"", &mut out).unwrap();
            }
            out
        };
        let mut tx = Tls13Sender::new();
        tx.install(suite, &secret).unwrap();
        let mut rx = Tls13Receiver::new();
        rx.install(suite, &secret).unwrap();

        // The KeyUpdate message goes out under the old key; the receiver sees it, then ratchets.
        let key_update_msg = [24u8, 0, 0, 1, 0];
        let r0 = t13_write(&mut tx, ContentType::ApplicationData, b"before");
        let r1 = t13_write(&mut tx, ContentType::Handshake, &key_update_msg);
        assert!(!tx.needs_key_update());
        tx.key_update().unwrap();
        assert_eq!(
            (tx.next_sequence(), tx.generation()),
            (0, 1),
            "sequence restarts, generation counts"
        );
        let r2 = t13_write(&mut tx, ContentType::ApplicationData, b"after");
        // The first record under the new key is what the independent derivation says.
        let mut inner = b"after".to_vec();
        inner.push(23);
        assert_eq!(
            r2,
            t13_oracle(suite, &next(&secret), 0, &inner),
            "{suite:?}"
        );

        assert_eq!(t13_read(&mut rx, &r0).1, b"before");
        // Until the KeyUpdate has been seen and acted on, the new key is not accepted.
        let mut early = Tls13Receiver::new();
        early.install(suite, &secret).unwrap();
        assert_eq!(early.read(&r2).unwrap_err(), BAD_MAC);
        let (ct, msg) = t13_read(&mut rx, &r1);
        assert_eq!((ct, msg), (ContentType::Handshake, key_update_msg.to_vec()));
        rx.key_update().unwrap();
        assert_eq!(rx.next_sequence(), 0);
        assert_eq!(t13_read(&mut rx, &r2).1, b"after");
        // A record under the old key is refused after the ratchet.
        assert_eq!(rx.read(&r0).unwrap_err(), BAD_MAC);

        // Many updates: both sides keep in step, and each record opens only at its own generation.
        let mut tx = Tls13Sender::new();
        tx.install(suite, &secret).unwrap();
        let mut rx = Tls13Receiver::new();
        rx.install(suite, &secret).unwrap();
        let mut sec = secret.clone();
        let mut old = Vec::new();
        for generation in 0..6u64 {
            let wire = t13_write(
                &mut tx,
                ContentType::ApplicationData,
                &generation.to_be_bytes(),
            );
            let mut inner = generation.to_be_bytes().to_vec();
            inner.push(23);
            assert_eq!(
                wire,
                t13_oracle(suite, &sec, 0, &inner),
                "generation {generation}"
            );
            assert_eq!(t13_read(&mut rx, &wire).1, generation.to_be_bytes());
            old.push(wire);
            tx.key_update().unwrap();
            rx.key_update().unwrap();
            sec = next(&sec);
            assert_eq!(tx.generation(), generation + 1);
        }
        for (g, wire) in old.iter().enumerate() {
            let mut fresh = Tls13Receiver::new();
            fresh.install(suite, &secret).unwrap();
            for _ in 0..g {
                fresh.key_update().unwrap();
            }
            assert_eq!(
                t13_read(&mut fresh, wire).1,
                u64::try_from(g).unwrap().to_be_bytes()
            );
            assert_eq!(
                rx.read(wire).unwrap_err(),
                BAD_MAC,
                "generation {g} after generation 6"
            );
            rx = {
                let mut r = Tls13Receiver::new();
                r.install(suite, &secret).unwrap();
                for _ in 0..6 {
                    r.key_update().unwrap();
                }
                r
            };
        }
    }

    // Without a key there is nothing to ratchet.
    assert!(Tls13Sender::new().key_update().is_err());
    assert!(Tls13Receiver::new().key_update().is_err());

    // Two directions are independent: the client updates its sending key, the server answers with its own
    // (request_update, RFC 9846 section 4.7.3), and data flows both ways under the new keys.
    let (c_secret, s_secret) = (Lcg(1).bytes(32), Lcg(2).bytes(32));
    let suite = Tls13Suite::Aes128GcmSha256;
    let mut c_tx = Tls13Sender::new();
    c_tx.install(suite, &c_secret).unwrap();
    let mut c_rx = Tls13Receiver::new();
    c_rx.install(suite, &s_secret).unwrap();
    let mut s_tx = Tls13Sender::new();
    s_tx.install(suite, &s_secret).unwrap();
    let mut s_rx = Tls13Receiver::new();
    s_rx.install(suite, &c_secret).unwrap();
    let ku_requested = [24u8, 0, 0, 1, 1];
    let w = t13_write(&mut c_tx, ContentType::Handshake, &ku_requested);
    c_tx.key_update().unwrap();
    let (_, m) = t13_read(&mut s_rx, &w);
    s_rx.key_update().unwrap();
    assert_eq!(m, ku_requested);
    let w = t13_write(&mut s_tx, ContentType::Handshake, &[24, 0, 0, 1, 0]);
    s_tx.key_update().unwrap();
    t13_read(&mut c_rx, &w);
    c_rx.key_update().unwrap();
    let w = t13_write(&mut c_tx, ContentType::ApplicationData, b"ping");
    assert_eq!(t13_read(&mut s_rx, &w).1, b"ping");
    let w = t13_write(&mut s_tx, ContentType::ApplicationData, b"pong");
    assert_eq!(t13_read(&mut c_rx, &w).1, b"pong");

    // Handshake messages must not span a key change: a partial message blocks the ratchet.
    let mut hb = HandshakeBuffer::new();
    hb.push(&[24, 0, 0]).unwrap();
    assert_eq!(hb.require_aligned(), Err(UNEXPECTED));
    hb.push(&[1, 0]).unwrap();
    assert!(hb.next_message().unwrap().is_some());
    assert_eq!(hb.require_aligned(), Ok(()));
}

// ------------------------------------------------------------------ DTLS 1.2

fn dtls_wrap(ct: u8, epoch: u16, seq: u64, frag: &[u8]) -> Vec<u8> {
    let mut v = vec![ct, 0xFE, 0xFD];
    v.extend_from_slice(&epoch.to_be_bytes());
    v.extend_from_slice(&seq.to_be_bytes()[2..]);
    v.extend_from_slice(&u16::try_from(frag.len()).unwrap().to_be_bytes());
    v.extend_from_slice(frag);
    v
}

/// A DTLS sender and receiver, both in epoch 1 with the same keys (epoch 0 is the plaintext epoch).
fn dtls_pair(p: Tls12Protection) -> (DtlsSender, DtlsReceiver, Vec<u8>) {
    let (kb, c1, _) = key_block(p, 21);
    let (_, c2, _) = key_block(p, 21);
    let mut tx = DtlsSender::new();
    tx.set_entropy(entropy(77));
    assert_eq!(tx.advance_epoch(&c1).unwrap(), 1);
    let mut rx = DtlsReceiver::new();
    assert_eq!(rx.advance_epoch(&c2).unwrap(), 1);
    (tx, rx, kb)
}

fn dtls_write(tx: &mut DtlsSender, epoch: u16, ct: ContentType, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    tx.write(epoch, ct, data, &mut out).unwrap();
    out
}

#[test]
fn dtls12_epochs_and_sequence() {
    // ---- header layout (RFC 6347 section 4.1): type, version {254,253}, epoch, 48-bit sequence, length -------------
    let mut tx = DtlsSender::new();
    let r0 = dtls_write(&mut tx, 0, ContentType::Handshake, b"abc");
    assert_eq!(
        r0,
        [
            22, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, b'a', b'b', b'c'
        ]
    );
    let r1 = dtls_write(&mut tx, 0, ContentType::Handshake, b"abc");
    assert_eq!(
        &r1[3..11],
        &[0, 0, 0, 0, 0, 0, 0, 1],
        "the sequence number advances"
    );
    assert_eq!(tx.next_sequence(0), Some(2));
    assert_eq!(tx.next_sequence(1), None);
    let h =
        parse_dtls_header(&[23, 0xFE, 0xFF, 0x12, 0x34, 1, 2, 3, 4, 5, 6, 0x01, 0x02, 9]).unwrap();
    assert_eq!(
        (h.content_type, h.version, h.epoch, h.sequence, h.length),
        (
            ContentType::ApplicationData,
            0xFEFF,
            0x1234,
            0x0102_0304_0506,
            0x0102
        )
    );
    for n in 0..DTLS_HEADER_LEN {
        assert_eq!(parse_dtls_header(&r0[..n]).unwrap_err(), Error::Truncated);
    }
    assert!(matches!(
        parse_dtls_header(&[99, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        parse_dtls_header(&[22, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        Err(Error::Invalid(_))
    ));
    // A ClientHello may carry the older version in epoch 0.
    let mut tx = DtlsSender::new();
    tx.set_plaintext_version(0xFEFF);
    assert_eq!(
        &dtls_write(&mut tx, 0, ContentType::Handshake, b"x")[1..3],
        &[0xFE, 0xFF]
    );

    // ---- protected epochs, every protection: wire form against the independent construction -------------------------
    let mut all = aead_protections();
    all.extend(cbc_protections());
    for p in all {
        let (mut tx, mut rx, kb) = dtls_pair(p);
        assert_eq!((tx.current_epoch(), rx.current_epoch()), (1, 1));
        assert_eq!(
            tx.next_sequence(1),
            Some(0),
            "sequence numbers restart in a new epoch"
        );
        for seq in 0..3u64 {
            let pt: Vec<u8> = (0..40 + seq).map(|x| u8::try_from(x).unwrap()).collect();
            let wire = dtls_write(&mut tx, 1, ContentType::ApplicationData, &pt);
            let h = parse_dtls_header(&wire).unwrap();
            assert_eq!((h.epoch, h.sequence, h.version), (1, seq, 0xFEFD));
            assert_eq!(usize::from(h.length), p.fragment_len(pt.len()));
            // epoch || sequence_number is the sequence number of the nonce and of the MAC / additional data
            // (RFC 6347 section 4.1.2.1; RFC 7905 section 2), the version is the DTLS one.
            let seq64 = (1u64 << 48) | seq;
            let frag = match p {
                Tls12Protection::AesCbcHmac { .. } => {
                    let iv: [u8; 16] = wire[DTLS_HEADER_LEN..DTLS_HEADER_LEN + 16]
                        .try_into()
                        .unwrap();
                    let pad = cbc::tls12_min_padding_len(pt.len() + p.key_lengths().0, 16);
                    cbc_oracle(p, &kb, seq64, 23, 0xFEFD, iv, &pt, pad, Damage::None)
                }
                _ => aead_oracle(p, &kb, seq64, 23, 0xFEFD, &pt),
            };
            assert_eq!(wire, dtls_wrap(23, 1, seq, &frag), "{p:?} seq {seq}");
            let out = rx.open_datagram(&wire);
            assert!(out.discarded.is_empty(), "{p:?}: {:?}", out.discarded);
            assert_eq!(out.records.len(), 1);
            let r = &out.records[0];
            assert_eq!(
                (r.epoch, r.sequence, r.content_type, r.version),
                (1, seq, ContentType::ApplicationData, 0xFEFD)
            );
            assert_eq!(r.data, pt);
        }

        // The epoch and the sequence number are authenticated: a patched record is discarded, whatever the patch.
        let wire = dtls_write(
            &mut tx,
            1,
            ContentType::ApplicationData,
            b"authenticate the header",
        );
        let (_, c3, _) = key_block(p, 21);
        let mut rx2 = DtlsReceiver::new();
        rx2.advance_epoch(&c3).unwrap();
        let (_, c4, _) = key_block(p, 21);
        rx2.advance_epoch(&c4).unwrap(); // epoch 2 with the same keys
        let mut patched = wire.clone();
        patched[4] = 2; // epoch 1 -> 2
        assert_eq!(
            rx2.open_datagram(&patched).discarded,
            [DiscardReason::AuthenticationFailed],
            "{p:?}"
        );
        let mut patched = wire.clone();
        patched[10] ^= 0x40; // sequence number
        assert_eq!(
            rx2.open_datagram(&patched).discarded,
            [DiscardReason::AuthenticationFailed]
        );
        let mut patched = wire.clone();
        patched[0] = 22; // content type
        assert_eq!(
            rx2.open_datagram(&patched).discarded,
            [DiscardReason::AuthenticationFailed]
        );
        assert_eq!(
            rx2.open_datagram(&wire).records.len(),
            1,
            "the genuine record is still accepted"
        );

        // Every bit of the record flipped: nothing is delivered as a protected record. A flip that moves the record
        // to epoch 0 is delivered as an unauthenticated plaintext record, which epoch 0 is by definition.
        let wire = dtls_write(&mut tx, 1, ContentType::Handshake, b"flip every bit of me");
        for bit in 0..wire.len() * 8 {
            let mut bad = wire.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            let (_, mut rx, _) = dtls_pair(p);
            let out = rx.open_datagram(&bad);
            assert!(
                out.records.iter().all(|r| r.epoch == 0),
                "{p:?}: bit {bit} delivered a protected record"
            );
        }
    }

    // ---- epoch change at ChangeCipherSpec, retransmission of the old epoch, retirement -----------------------------
    let p = Tls12Protection::AesGcm128;
    let (_, c1, _) = key_block(p, 5);
    let (_, c2, _) = key_block(p, 5);
    let mut tx = DtlsSender::new();
    let mut rx = DtlsReceiver::new();
    let hello = dtls_write(&mut tx, 0, ContentType::Handshake, b"hello");
    let ccs = dtls_write(&mut tx, 0, ContentType::ChangeCipherSpec, &[1]);
    assert_eq!(
        rx.open_datagram(&[hello.clone(), ccs.clone()].concat())
            .records
            .len(),
        2
    );
    assert_eq!(tx.advance_epoch(&c1).unwrap(), 1);
    let fin = dtls_write(&mut tx, 1, ContentType::Handshake, b"finished");
    // The receiver has not processed the ChangeCipherSpec yet: the epoch-1 record is for the future.
    assert_eq!(
        rx.open_datagram(&fin).discarded,
        [DiscardReason::FutureEpoch]
    );
    assert_eq!(rx.advance_epoch(&c2).unwrap(), 1);
    assert_eq!(rx.open_datagram(&fin).records[0].data, b"finished");
    // A retransmitted epoch-0 record, with a fresh sequence number, is still accepted until the epoch is retired
    // (RFC 6347 section 4.1: records of the old epoch MUST be accepted until the handshake completes).
    let again = dtls_write(&mut tx, 0, ContentType::Handshake, b"hello again");
    assert_eq!(tx.next_sequence(0), Some(3));
    assert_eq!(tx.next_sequence(1), Some(1));
    assert_eq!(rx.open_datagram(&again).records[0].data, b"hello again");
    rx.retire_epochs_before(1);
    tx.retire_epochs_before(1);
    let late = dtls_write(&mut DtlsSender::new(), 0, ContentType::Handshake, b"late");
    assert_eq!(
        rx.open_datagram(&late).discarded,
        [DiscardReason::StaleEpoch]
    );
    let mut out = Vec::new();
    assert!(
        tx.write(0, ContentType::Handshake, b"x", &mut out).is_err(),
        "epoch 0 was retired"
    );
    assert_eq!(out, Vec::<u8>::new());
    tx.retire_epochs_before(9);
    assert_eq!(tx.current_epoch(), 1, "the newest epoch is always kept");
    assert!(
        tx.write(7, ContentType::Handshake, b"x", &mut out).is_err(),
        "unknown epoch"
    );

    // The 16-bit epoch must not wrap (RFC 6347 section 4.1).
    let (_, k, _) = key_block(Tls12Protection::ChaCha20Poly1305, 1); // the cheapest key setup
    let mut tx = DtlsSender::new();
    let mut rx = DtlsReceiver::new();
    for e in 1..=u16::MAX {
        assert_eq!(tx.advance_epoch(&k).unwrap(), e);
        assert_eq!(rx.advance_epoch(&k).unwrap(), e);
        tx.retire_epochs_before(e);
        rx.retire_epochs_before(e);
    }
    assert!(matches!(tx.advance_epoch(&k), Err(Error::TooLong(_))));
    assert!(matches!(rx.advance_epoch(&k), Err(Error::TooLong(_))));

    // ---- several records in one datagram, and truncation at every length --------------------------------------------
    let (mut tx, mut rx, _) = dtls_pair(Tls12Protection::AesGcm256);
    let mut dg = Vec::new();
    let mut ends = Vec::new();
    tx.write(0, ContentType::Handshake, b"plain one", &mut dg)
        .unwrap();
    ends.push(dg.len());
    tx.write(1, ContentType::Handshake, b"protected two", &mut dg)
        .unwrap();
    ends.push(dg.len());
    tx.write(1, ContentType::ApplicationData, b"protected three", &mut dg)
        .unwrap();
    ends.push(dg.len());
    let split: Vec<_> = split_datagram(&dg).map(|r| r.unwrap().0.sequence).collect();
    assert_eq!(split, [0, 0, 1]);
    let out = rx.open_datagram(&dg);
    assert_eq!(
        out.records
            .iter()
            .map(|r| (r.epoch, r.data.clone()))
            .collect::<Vec<_>>(),
        [
            (0, b"plain one".to_vec()),
            (1, b"protected two".to_vec()),
            (1, b"protected three".to_vec())
        ]
    );
    assert_eq!(out.discarded, Vec::<DiscardReason>::new());
    for n in 0..dg.len() {
        let (_, mut rx, _) = dtls_pair(Tls12Protection::AesGcm256);
        let out = rx.open_datagram(&dg[..n]);
        let whole = ends.iter().filter(|&&e| e <= n).count();
        assert_eq!(out.records.len(), whole, "prefix {n}");
        let partial = n != 0 && !ends.contains(&n);
        assert_eq!(
            out.discarded,
            if partial {
                vec![DiscardReason::Malformed]
            } else {
                vec![]
            },
            "prefix {n}"
        );
    }
    // Garbage never panics and yields nothing.
    let mut g = Lcg(3);
    for len in 0..200 {
        let junk = g.bytes(len);
        assert!(
            DtlsReceiver::new()
                .open_datagram(&junk)
                .records
                .iter()
                .all(|r| r.epoch == 0)
        );
    }
    // A bad record does not stop the ones after it.
    let mut dg = Vec::new();
    let (mut tx, mut rx, _) = dtls_pair(Tls12Protection::ChaCha20Poly1305);
    tx.write(1, ContentType::Handshake, b"good one", &mut dg)
        .unwrap();
    let mid = dg.len();
    tx.write(1, ContentType::Handshake, b"damaged", &mut dg)
        .unwrap();
    dg[mid + 15] ^= 1;
    tx.write(1, ContentType::Handshake, b"good two", &mut dg)
        .unwrap();
    let out = rx.open_datagram(&dg);
    assert_eq!(out.records.len(), 2);
    assert_eq!(out.discarded, [DiscardReason::AuthenticationFailed]);

    // ---- maximum record size against the path MTU (RFC 6347 section 4.1.1.1) -----------------------------------------
    let mut all = aead_protections();
    all.extend(cbc_protections());
    for p in all {
        let (mut tx, _, _) = dtls_pair(p);
        for pmtu in [100usize, 576, 1200, 1472] {
            tx.set_pmtu(Some(pmtu));
            for epoch in [0u16, 1] {
                let max = tx.max_plaintext_len(epoch).unwrap();
                assert!(
                    tx.record_len(epoch, max).unwrap() <= pmtu,
                    "{p:?} epoch {epoch} pmtu {pmtu}"
                );
                assert!(
                    tx.record_len(epoch, max + 1).unwrap() > pmtu,
                    "{p:?}: the bound is tight"
                );
                let data = vec![5u8; max];
                let wire = dtls_write(&mut tx, epoch, ContentType::ApplicationData, &data);
                assert!(wire.len() <= pmtu);
                let mut out = Vec::new();
                assert!(matches!(
                    tx.write(
                        epoch,
                        ContentType::ApplicationData,
                        &vec![5u8; max + 1],
                        &mut out
                    ),
                    Err(Error::TooLong(_))
                ));
                assert_eq!(out, Vec::<u8>::new());
            }
        }
        tx.set_pmtu(Some(20));
        assert!(
            matches!(tx.max_plaintext_len(1), Err(Error::TooLong(_))),
            "{p:?}: nothing fits"
        );
        tx.set_pmtu(None);
        assert_eq!(tx.max_plaintext_len(1).unwrap(), MAX_PLAINTEXT_LEN);
        let mut out = Vec::new();
        assert!(matches!(
            tx.write(
                1,
                ContentType::ApplicationData,
                &vec![0; MAX_PLAINTEXT_LEN + 1],
                &mut out
            ),
            Err(Error::TooLong(_))
        ));
        assert!(tx.write(1, ContentType::Handshake, &[], &mut out).is_err());
    }
    // 1200-octet datagram budget: GCM record overhead is 13 + 8 + 16.
    let (mut tx, _, _) = dtls_pair(Tls12Protection::AesGcm128);
    tx.set_pmtu(Some(1200));
    assert_eq!(tx.max_plaintext_len(1).unwrap(), 1200 - 13 - 24);
    assert_eq!(tx.max_plaintext_len(0).unwrap(), 1200 - 13);
    assert_eq!(tx.record_len(1, 100).unwrap(), 13 + 8 + 100 + 16);
}

#[test]
fn dtls_replay_window() {
    // ---- the window itself (RFC 6347 section 4.1.2.6), default size 64 ---------------------------------------------
    let mut w = ReplayWindow::new();
    assert_eq!((w.size(), w.highest()), (64, None));
    assert_eq!(w.check(0), ReplayCheck::Fresh);
    assert_eq!(w.check((1 << 48) - 1), ReplayCheck::Fresh);
    w.mark(0);
    assert_eq!(
        w.check(0),
        ReplayCheck::Duplicate,
        "sequence number zero is a real record"
    );
    assert_eq!(w.check(1), ReplayCheck::Fresh);
    // check never changes the window.
    for _ in 0..3 {
        assert_eq!(w.check(1), ReplayCheck::Fresh);
    }
    assert_eq!(w.highest(), Some(0));
    // Boundary: with the right edge at 100 the window holds 37..=100.
    w.mark(100);
    assert_eq!(w.highest(), Some(100));
    assert_eq!(w.check(37), ReplayCheck::Fresh);
    assert_eq!(w.check(36), ReplayCheck::TooOld);
    assert_eq!(
        w.check(0),
        ReplayCheck::TooOld,
        "0 was received, but it is left of the window now"
    );
    assert_eq!(w.check(100), ReplayCheck::Duplicate);
    w.mark(37);
    assert_eq!(w.check(37), ReplayCheck::Duplicate);
    w.mark(101);
    assert_eq!(w.check(37), ReplayCheck::TooOld, "the window slid by one");
    assert_eq!(w.check(38), ReplayCheck::Fresh);
    // Marking something too old or duplicate changes nothing.
    w.mark(5);
    w.mark(101);
    assert_eq!(w.highest(), Some(101));
    assert_eq!(w.check(5), ReplayCheck::TooOld);
    // Out of order within the window: each accepted once.
    let mut w = ReplayWindow::new();
    for s in [10u64, 8, 9, 7, 12, 11] {
        assert_eq!(w.check(s), ReplayCheck::Fresh, "{s}");
        w.mark(s);
        assert_eq!(w.check(s), ReplayCheck::Duplicate, "{s}");
    }
    assert_eq!(w.highest(), Some(12));
    // A slide by less than the window keeps the overlap, a slide by the window or more forgets everything.
    let mut w = ReplayWindow::new();
    for s in [10u64, 20, 70] {
        w.mark(s);
    }
    assert_eq!(
        (w.check(10), w.check(20), w.check(30)),
        (
            ReplayCheck::Duplicate,
            ReplayCheck::Duplicate,
            ReplayCheck::Fresh
        )
    );
    w.mark(75);
    assert_eq!(
        (w.check(10), w.check(12), w.check(20)),
        (
            ReplayCheck::TooOld,
            ReplayCheck::Fresh,
            ReplayCheck::Duplicate
        )
    );
    w.mark(75 + 64);
    assert_eq!(w.check(75), ReplayCheck::TooOld, "139 - 75 = 64");
    assert_eq!(w.check(76), ReplayCheck::Fresh);
    assert_eq!(w.check(139), ReplayCheck::Duplicate);
    w.mark(75 + 64 + 1000);
    assert_eq!(w.check(75 + 64), ReplayCheck::TooOld);
    assert_eq!(
        w.check(75 + 64 + 1000 - 63),
        ReplayCheck::Fresh,
        "the whole new window is empty"
    );
    // Sizes.
    assert!(ReplayWindow::with_size(63).is_err());
    assert!(ReplayWindow::with_size(65_537).is_err());
    assert_eq!(ReplayWindow::with_size(128).unwrap().size(), 128);

    // ---- against a model that keeps every sequence number, several window sizes ---------------------------------------
    for size in [64usize, 65, 100, 128, 1000] {
        let mut w = ReplayWindow::with_size(size).unwrap();
        let mut seen: BTreeSet<u64> = BTreeSet::new();
        let mut highest: Option<u64> = None;
        let mut g = Lcg(size as u64);
        let mut counts = [0usize; 3];
        for step in 0..30_000u32 {
            let base = highest.unwrap_or(0);
            let s = match g.next() % 10 {
                0 => base + g.next() % 5000, // a jump ahead
                1..=3 => base.saturating_sub(g.next() % (2 * size as u64)), // behind, often too old
                _ => base + g.next() % 8,    // near the edge
            };
            let want = match highest {
                Some(h) if s > h => ReplayCheck::Fresh,
                Some(h) if h - s >= size as u64 => ReplayCheck::TooOld,
                Some(_) if seen.contains(&s) => ReplayCheck::Duplicate,
                None | Some(_) => ReplayCheck::Fresh,
            };
            assert_eq!(
                w.check(s),
                want,
                "size {size} step {step} seq {s} highest {highest:?}"
            );
            counts[match want {
                ReplayCheck::Fresh => 0,
                ReplayCheck::Duplicate => 1,
                ReplayCheck::TooOld => 2,
            }] += 1;
            if g.next() % 4 != 0 {
                w.mark(s); // `mark` is also called for non-fresh ones: it must ignore them
                if want == ReplayCheck::Fresh {
                    seen.insert(s);
                    highest = Some(highest.map_or(s, |h| h.max(s)));
                }
            }
            assert_eq!(w.highest(), highest);
        }
        assert!(
            counts.iter().all(|&c| c > 500),
            "the walk must exercise every verdict: {counts:?}"
        );
    }

    // ---- through the receiver: advanced only after authentication, silent discard -------------------------------------
    let p = Tls12Protection::AesGcm128;
    let (mut tx, mut rx, _) = dtls_pair(p);
    let recs: Vec<Vec<u8>> = (0..101u32)
        .map(|i| dtls_write(&mut tx, 1, ContentType::ApplicationData, &i.to_be_bytes()))
        .collect();
    let feed = |rx: &mut DtlsReceiver, i: usize| rx.open_datagram(&recs[i]);
    assert_eq!(feed(&mut rx, 100).records.len(), 1);
    assert_eq!(feed(&mut rx, 100).discarded, [DiscardReason::Replay]);
    assert_eq!(
        feed(&mut rx, 36).discarded,
        [DiscardReason::TooOld],
        "100 - 36 = 64 is outside a window of 64"
    );
    assert_eq!(feed(&mut rx, 37).records.len(), 1);
    assert_eq!(feed(&mut rx, 37).discarded, [DiscardReason::Replay]);
    assert_eq!(feed(&mut rx, 50).records[0].data, 50u32.to_be_bytes());
    assert_eq!(
        feed(&mut rx, 99).records.len(),
        1,
        "reordered but inside the window"
    );
    assert_eq!(rx.window(1).unwrap().highest(), Some(100));
    // Two copies in one datagram: delivered once.
    let (mut tx, mut rx, _) = dtls_pair(p);
    let r = dtls_write(&mut tx, 1, ContentType::ApplicationData, b"dup");
    let out = rx.open_datagram(&[r.clone(), r].concat());
    assert_eq!(
        (out.records.len(), out.discarded),
        (1, vec![DiscardReason::Replay])
    );

    // A forged record with a far-ahead sequence number must not move the window: if it did, the genuine records
    // below would be dropped as too old.
    let (mut tx, mut rx, _) = dtls_pair(p);
    let recs: Vec<Vec<u8>> = (0..10u8)
        .map(|i| dtls_write(&mut tx, 1, ContentType::ApplicationData, &[i]))
        .collect();
    rx.open_datagram(&recs[0]);
    let mut forged = recs[5].clone();
    forged[5..11].copy_from_slice(&[0, 0, 0, 0, 0x10, 0x00]); // sequence 4096
    let out = rx.open_datagram(&forged);
    assert_eq!(
        (out.records.len(), out.discarded),
        (0, vec![DiscardReason::AuthenticationFailed])
    );
    assert_eq!(
        rx.window(1).unwrap().highest(),
        Some(0),
        "a forged record never advances the window"
    );
    for (i, rec) in recs.iter().enumerate().skip(1) {
        assert_eq!(
            rx.open_datagram(rec).records.len(),
            1,
            "genuine record {i} after the forgery"
        );
    }
    // The same forgery with a corrupted tag leaves the window alone as well.
    let mut bad = recs[9].clone();
    *bad.last_mut().unwrap() ^= 1;
    bad[5..11].copy_from_slice(&[0, 0, 0, 0, 0, 0x20]);
    assert_eq!(
        rx.open_datagram(&bad).discarded,
        [DiscardReason::AuthenticationFailed]
    );
    assert_eq!(rx.window(1).unwrap().highest(), Some(9));

    // Each epoch has its own window: the same sequence number is fresh in epoch 1 after epoch 0 used it.
    let mut tx = DtlsSender::new();
    let mut rx = DtlsReceiver::new();
    let e0 = dtls_write(&mut tx, 0, ContentType::Handshake, b"zero");
    let (_, c1, _) = key_block(p, 4);
    let (_, c2, _) = key_block(p, 4);
    tx.advance_epoch(&c1).unwrap();
    rx.advance_epoch(&c2).unwrap();
    let e1 = dtls_write(&mut tx, 1, ContentType::Handshake, b"one");
    assert_eq!(rx.open_datagram(&e0).records.len(), 1);
    assert_eq!(rx.open_datagram(&e1).records.len(), 1);
    // Epoch 0 has no replay window (nothing in it is authenticated): the repeat is delivered, flagged.
    let again = rx.open_datagram(&e0);
    assert_eq!((again.records.len(), again.records[0].repeat), (1, true));
    assert_eq!(rx.window(0).unwrap().highest(), None);
    assert_eq!(rx.open_datagram(&e1).discarded, [DiscardReason::Replay]);

    // A larger window accepts what a window of 64 refuses.
    let (mut tx, _, _) = dtls_pair(p);
    let recs: Vec<Vec<u8>> = (0..101u8)
        .map(|i| dtls_write(&mut tx, 1, ContentType::ApplicationData, &[i]))
        .collect();
    let (_, c, _) = key_block(p, 21);
    let mut wide = DtlsReceiver::with_window_size(128).unwrap();
    wide.advance_epoch(&c).unwrap();
    assert_eq!(wide.open_datagram(&recs[100]).records.len(), 1);
    assert_eq!(
        wide.open_datagram(&recs[0]).records.len(),
        1,
        "100 - 0 < 128"
    );
    assert!(DtlsReceiver::with_window_size(32).is_err());
}

// ---------------------------------------------------------------------------------------------------------------
// Rejected early data (RFC 9846 4.3.10): the TLS 1.3 server never accepts `early_data` (decision D5), so the records a
// client protected with the 0-RTT key are records it cannot deprotect. It skips them (up to a caller-set budget of
// octets) instead of ending the connection. The skipping itself lives in `tls13::Server` (the record layer joined to
// the engine); these tests drive it with records written by `Tls13Sender`, a made-up early traffic key and a client key
// schedule written here from RFC 9846 7.1 with the crate's primitives (`common::tls13_peer`). Sources and the mutation
// table are in `docs/notes/robustness.md` (section "Rejected early data").

mod early13 {
    use crate::common::tls13_peer::{Alg, KeyPair, exts, fake_chain, frame, u16be, vec8, vec16};
    use tlskit::auth::SignatureScheme;
    use tlskit::record::{ContentType, Tls13Receiver, Tls13Sender, Tls13Suite};
    use tlskit::tls13::{NamedGroup, Server, ServerConfig, ServerInputs, Signer};
    use tlskit::{Alert, Error, Result};

    pub const SUITE: u16 = 0x1301;

    pub struct FakeSigner;

    impl Signer for FakeSigner {
        fn scheme(&self) -> SignatureScheme {
            SignatureScheme::ECDSA_SECP256R1_SHA256
        }
        fn sign(&mut self, _: &[u8]) -> Result<Vec<u8>> {
            Ok(vec![0x30, 6, 2, 1, 1, 2, 1, 1])
        }
    }

    fn list16(v: &[u16]) -> Vec<u8> {
        vec16(&v.iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<u8>>())
    }

    /// A client that offers `early_data` (or not) and keeps the key schedule needed for its Finished.
    pub struct Peer {
        pub server: Server<FakeSigner>,
        alg: Alg,
        server_group: u16,
        kp: KeyPair,
        transcript: Vec<u8>,
        master: Vec<u8>,
        c_hs: Vec<u8>,
        s_hs: Vec<u8>,
        plain: Tls13Sender,
        early: Tls13Sender,
        hs_tx: Option<Tls13Sender>,
        app_tx: Option<Tls13Sender>,
        out_rx: Option<Tls13Receiver>,
        pub offered: bool,
    }

    impl Peer {
        /// A server that skips at most `budget` octets, in `server_group`, and a client that sends its first share in
        /// `client_group` (a different group makes the server retry).
        pub fn new(budget: usize, server_group: u16, client_group: u16) -> Self {
            let cfg = ServerConfig {
                cipher_suites: vec![tlskit::tls13::CipherSuite(SUITE)],
                groups: vec![NamedGroup(server_group)],
                certificate_chain: fake_chain(),
                max_skipped_early_data: budget,
                ..ServerConfig::default()
            };
            let inputs = ServerInputs {
                random: [0x5a; 32],
                x25519_secret: Some([0x21; 32]),
                p256_secret: Some([0x22; 32]),
                p384_secret: Some([0x23; 48]),
            };
            let mut early = Tls13Sender::new();
            early
                .install(Tls13Suite::Aes128GcmSha256, &[0xee; 32])
                .unwrap();
            let _ = client_group;
            Self {
                server: Server::new(cfg, inputs, FakeSigner).unwrap(),
                alg: Alg::of_suite(SUITE),
                server_group,
                kp: KeyPair::new(server_group, 0x61),
                transcript: Vec::new(),
                master: Vec::new(),
                c_hs: Vec::new(),
                s_hs: Vec::new(),
                plain: Tls13Sender::new(),
                early,
                hs_tx: None,
                app_tx: None,
                out_rx: None,
                offered: false,
            }
        }

        fn hello(group: u16, public: &[u8], early_data: bool) -> Vec<u8> {
            let mut shares = u16be(group).to_vec();
            shares.extend_from_slice(&vec16(public));
            let mut sni = vec![0u8];
            sni.extend_from_slice(&vec16(b"example.test"));
            let mut list = vec![
                (0u16, vec16(&sni)),
                (10, list16(&[0x001d, 0x0017, 0x0018])),
                (51, vec16(&shares)),
                (43, vec8(&[3, 4])),
                (13, list16(&[0x0403, 0x0804])),
                (45, vec8(&[1])),
            ];
            if early_data {
                list.push((42, vec![]));
            }
            let mut b = vec![3, 3];
            b.extend_from_slice(&[0x11; 32]);
            b.extend_from_slice(&vec8(&[]));
            b.extend_from_slice(&vec16(&SUITE.to_be_bytes()));
            b.extend_from_slice(&vec8(&[0]));
            b.extend_from_slice(&exts(&list));
            frame(1, &b)
        }

        /// The first ClientHello as a plaintext record, offering `early_data` when `early_data` is true; `group` is the
        /// group of its only key share.
        pub fn first_hello(&mut self, group: u16, early_data: bool) -> Vec<u8> {
            self.offered = early_data;
            let kp = KeyPair::new(group, 0x61);
            let ch = Self::hello(group, &kp.public(), early_data);
            self.transcript.extend_from_slice(&ch);
            let mut out = Vec::new();
            self.plain
                .write(ContentType::Handshake, &ch, &mut out)
                .unwrap();
            out
        }

        /// After a HelloRetryRequest (`hrr` is the message): the second ClientHello with a share in the server's
        /// group, with `early_data` when `early_data` is true (a client must not do that, RFC 9846 4.3.10).
        pub fn second_hello(&mut self, hrr: &[u8], early_data: bool) -> Vec<u8> {
            let h = self.alg.digest(&self.transcript);
            let mut t = vec![254, 0, 0, u8::try_from(h.len()).unwrap()];
            t.extend_from_slice(&h);
            self.transcript = t;
            self.transcript.extend_from_slice(hrr);
            let ch = Self::hello(self.server_group, &self.kp.public(), early_data);
            self.transcript.extend_from_slice(&ch);
            let mut out = Vec::new();
            self.plain
                .write(ContentType::Handshake, &ch, &mut out)
                .unwrap();
            out
        }

        /// One record of `n` octets protected with the key of the rejected 0-RTT data.
        pub fn early_record(&mut self, n: usize) -> Vec<u8> {
            let mut out = Vec::new();
            self.early
                .write(ContentType::ApplicationData, &vec![0x77; n], &mut out)
                .unwrap();
            out
        }

        /// The first record of `out` (a plaintext handshake record) and the rest.
        pub fn split_first(out: &[u8]) -> (&[u8], &[u8]) {
            let n = 5 + usize::from(u16::from_be_bytes([out[3], out[4]]));
            out.split_at(n)
        }

        /// Takes the ServerHello record at the start of `out`, derives the handshake secrets, reads the encrypted
        /// flight that follows and checks the server's Finished; returns the records of the flight as
        /// `(content type, body)` and installs the keys that deprotect what the server sends later.
        pub fn server_flight(&mut self, out: &[u8]) -> Vec<(u8, Vec<u8>)> {
            let (sh_rec, rest) = Self::split_first(out);
            assert_eq!(sh_rec[0], 22);
            let sh = &sh_rec[5..];
            self.transcript.extend_from_slice(sh);
            let ks = locate_key_share(&sh[4..]);
            let z = self.kp.agree(&ks);
            let a = self.alg;
            let zeros = vec![0u8; a.len()];
            let early = a.extract(&[], &zeros);
            let d = a.derive(&early, "derived", &a.digest(b""));
            let hs = a.extract(&d, &z);
            let th = a.digest(&self.transcript);
            self.c_hs = a.derive(&hs, "c hs traffic", &th);
            self.s_hs = a.derive(&hs, "s hs traffic", &th);
            let d2 = a.derive(&hs, "derived", &a.digest(b""));
            self.master = a.extract(&d2, &zeros);
            let mut rx = Tls13Receiver::new();
            rx.install(Tls13Suite::Aes128GcmSha256, &self.s_hs).unwrap();
            let mut recs: Vec<(u8, Vec<u8>)> = Vec::new();
            let mut rest = rest;
            let mut finished = false;
            while !rest.is_empty() {
                let (r, used) = rx.read(rest).unwrap();
                rest = &rest[used..];
                let r = r.unwrap();
                let is_fin =
                    r.content_type == ContentType::Handshake && r.data.first() == Some(&20);
                recs.push((r.content_type.to_u8(), r.data));
                if is_fin && !finished {
                    finished = true;
                    // The four messages: EncryptedExtensions, Certificate, CertificateVerify, Finished.
                    let msgs: Vec<&Vec<u8>> =
                        recs.iter().filter(|r| r.0 == 22).map(|r| &r.1).collect();
                    assert_eq!(msgs.len(), 4);
                    for m in &msgs[..3] {
                        self.transcript.extend_from_slice(m);
                    }
                    let fin = msgs[3];
                    let fk = a.label(&self.s_hs, "finished", b"", a.len());
                    assert_eq!(
                        &fin[4..],
                        a.hmac(&fk, &a.digest(&self.transcript)).as_slice()
                    );
                    self.transcript.extend_from_slice(fin);
                    // The server sends under its application key from here on (RFC 9846 7.1).
                    let th = a.digest(&self.transcript);
                    let s_ap = a.derive(&self.master, "s ap traffic", &th);
                    rx = Tls13Receiver::new();
                    rx.install(Tls13Suite::Aes128GcmSha256, &s_ap).unwrap();
                }
            }
            assert!(finished, "the flight ends with the Finished");
            self.out_rx = Some(rx);
            recs
        }

        /// The sender of the client's handshake traffic.
        fn hs_sender(&mut self) -> &mut Tls13Sender {
            if self.hs_tx.is_none() {
                let mut t = Tls13Sender::new();
                t.install(Tls13Suite::Aes128GcmSha256, &self.c_hs).unwrap();
                self.hs_tx = Some(t);
            }
            self.hs_tx.as_mut().unwrap()
        }

        /// A record of `ct` protected with the client handshake traffic key: the key the server uses to trial-decrypt.
        pub fn handshake_record(&mut self, ct: ContentType, data: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            self.hs_sender().write(ct, data, &mut out).unwrap();
            out
        }

        /// The client's genuine Finished message.
        pub fn finished_message(&self) -> Vec<u8> {
            let a = self.alg;
            let fk = a.label(&self.c_hs, "finished", b"", a.len());
            frame(20, &a.hmac(&fk, &a.digest(&self.transcript)))
        }

        /// The genuine Finished in one record under the handshake key.
        pub fn finished_record(&mut self) -> Vec<u8> {
            let f = self.finished_message();
            self.handshake_record(ContentType::Handshake, &f)
        }

        /// After the handshake: a record protected with the client application traffic key (`generation` 0).
        pub fn application_record(&mut self, data: &[u8]) -> Vec<u8> {
            if self.app_tx.is_none() {
                let a = self.alg;
                let th = a.digest(&self.transcript);
                let c_ap = a.derive(&self.master, "c ap traffic", &th);
                let mut t = Tls13Sender::new();
                t.install(Tls13Suite::Aes128GcmSha256, &c_ap).unwrap();
                self.app_tx = Some(t);
            }
            let mut out = Vec::new();
            self.app_tx
                .as_mut()
                .unwrap()
                .write(ContentType::ApplicationData, data, &mut out)
                .unwrap();
            out
        }

        /// What the server queued, as `(content type, body)`: plaintext records as they are, protected ones
        /// deprotected with the server handshake key (known once `server_flight` has run).
        pub fn records_of(&mut self, out: &[u8]) -> Vec<(u8, Vec<u8>)> {
            let mut recs = Vec::new();
            let mut rest = out;
            while !rest.is_empty() {
                let n = 5 + usize::from(u16::from_be_bytes([rest[3], rest[4]]));
                let (rec, tail) = rest.split_at(n);
                rest = tail;
                if rec[0] == 23 {
                    let rx = self.out_rx.as_mut().expect("protected record before keys");
                    let (r, _) = rx.read(rec).unwrap();
                    let r = r.unwrap();
                    recs.push((r.content_type.to_u8(), r.data));
                } else {
                    recs.push((rec[0], rec[5..].to_vec()));
                }
            }
            recs
        }

        /// True when `recs` hold exactly one fatal alert, the last record, with this description.
        pub fn ends_with_fatal(recs: &[(u8, Vec<u8>)], a: Alert) -> bool {
            let fatal = recs
                .iter()
                .filter(|r| r.0 == 21 && r.1.first() == Some(&2))
                .count();
            fatal == 1
                && recs
                    .last()
                    .is_some_and(|r| r.0 == 21 && r.1 == [2, a.to_u8()])
        }

        pub fn expect_err(r: Result<()>, a: Alert) {
            assert_eq!(r, Err(Error::Alert(a)));
        }
    }

    /// The key exchange octets of a ServerHello body (the `key_share` extension, type 51).
    fn locate_key_share(sh: &[u8]) -> Vec<u8> {
        // version(2) random(32) session id(1+n) suite(2) compression(1) then the extension list.
        let sid = usize::from(sh[34]);
        let mut p = 35 + sid + 3;
        let total = usize::from(u16::from_be_bytes([sh[p], sh[p + 1]]));
        p += 2;
        let end = p + total;
        while p < end {
            let t = u16::from_be_bytes([sh[p], sh[p + 1]]);
            let l = usize::from(u16::from_be_bytes([sh[p + 2], sh[p + 3]]));
            if t == 51 {
                let body = &sh[p + 4..p + 4 + l];
                let n = usize::from(u16::from_be_bytes([body[2], body[3]]));
                return body[4..4 + n].to_vec();
            }
            p += 4 + l;
        }
        panic!("no key_share in the ServerHello");
    }
}

/// The octets one early record of 10 payload octets takes on the wire: header, payload, inner type, tag.
fn early_record_len() -> usize {
    TLS_HEADER_LEN + 10 + 1 + 16
}

const X25519_GROUP: u16 = 0x001d;
const P256_GROUP: u16 = 0x0017;

#[test]
fn tls13_skip_rejected_early_data() {
    use early13::Peer;
    use tlskit::tls13::Event;
    let rec = early_record_len();
    assert_eq!(
        Peer::new(0, X25519_GROUP, X25519_GROUP)
            .early_record(10)
            .len(),
        rec
    );

    // The budget counts the octets of whole records, headers included, and a record that does not fit in what is left
    // ends the connection: three records are skipped with a budget of exactly three records and not with one octet less.
    for (budget, skipped) in [
        (3 * rec, 3),
        (3 * rec - 1, 2),
        (2 * rec, 2),
        (rec, 1),
        (rec - 1, 0),
        (0, 0),
        (usize::MAX, 3),
    ] {
        let mut p = Peer::new(budget, X25519_GROUP, X25519_GROUP);
        let mut wire = p.first_hello(X25519_GROUP, true);
        for _ in 0..3 {
            wire.extend_from_slice(&p.early_record(10));
        }
        let r = p.server.handle_input(&wire);
        let out = p.server.take_output();
        let recs = p.server_flight(&out);
        if skipped == 3 {
            assert_eq!(r, Ok(()), "budget {budget}");
            assert!(!recs.iter().any(|r| r.0 == 21), "no alert, budget {budget}");
            let fin = p.finished_record();
            p.server.handle_input(&fin).unwrap();
            assert_eq!(p.server.poll_event(), Some(Event::HandshakeComplete));
            assert!(p.server.is_connected());
        } else {
            Peer::expect_err(r, Alert::BadRecordMac);
            assert!(p.server.is_dead() && !p.server.is_connected());
            assert!(
                Peer::ends_with_fatal(&recs, Alert::BadRecordMac),
                "budget {budget} (skipped {skipped}): exactly one fatal bad_record_mac, last"
            );
            // Fail closed: no secrets, nothing more is accepted or sent, not even the genuine Finished.
            assert!(p.server.handshake().secrets().master_secret().is_none());
            let fin = p.finished_record();
            assert!(p.server.handle_input(&fin).is_err());
            assert!(p.server.handle_input(&[]).is_err());
            assert_eq!(p.server.take_output(), Vec::<u8>::new());
            assert!(p.server.poll_event().is_none());
        }
    }

    // Delivery one octet at a time gives the same result, early data on both sides of the server's flight, and
    // application data then flows: the handshake keys, then the application keys, are in use.
    let mut p = Peer::new(3 * rec, X25519_GROUP, X25519_GROUP);
    let mut wire = p.first_hello(X25519_GROUP, true);
    wire.extend_from_slice(&p.early_record(10));
    wire.extend_from_slice(&p.early_record(10));
    for b in &wire {
        p.server.handle_input(&[*b]).unwrap();
    }
    let out = p.server.take_output();
    p.server_flight(&out);
    let mut wire = p.early_record(10);
    wire.extend_from_slice(&p.finished_record());
    for b in &wire {
        p.server.handle_input(&[*b]).unwrap();
    }
    assert_eq!(p.server.poll_event(), Some(Event::HandshakeComplete));
    let data = p.application_record(b"hello");
    p.server.handle_input(&data).unwrap();
    assert_eq!(
        p.server.poll_event(),
        Some(Event::ApplicationData(b"hello".to_vec()))
    );
    // Skipping is over for good, whatever budget is left: a record under the early key is now a fatal error.
    let junk = p.early_record(10);
    assert_eq!(
        p.server.handle_input(&junk),
        Err(Error::Alert(Alert::BadRecordMac))
    );
    assert!(p.server.is_dead() && !p.server.is_connected());

    // The first record that deprotects ends the skipping, even when it does not complete the handshake: a handshake
    // record holding the start of the Finished, then an early record, which is no longer skipped.
    let mut p = Peer::new(usize::MAX, X25519_GROUP, X25519_GROUP);
    let mut wire = p.first_hello(X25519_GROUP, true);
    wire.extend_from_slice(&p.early_record(10));
    p.server.handle_input(&wire).unwrap();
    let out = p.server.take_output();
    p.server_flight(&out);
    let fin = p.finished_message();
    let part = p.handshake_record(ContentType::Handshake, &fin[..10]);
    p.server.handle_input(&part).unwrap();
    assert!(!p.server.is_connected());
    let junk = p.early_record(10);
    assert_eq!(
        p.server.handle_input(&junk),
        Err(Error::Alert(Alert::BadRecordMac))
    );

    // A record that deprotects is never discarded: application data under the handshake key before the Finished is
    // an unexpected message, not early data.
    let mut p = Peer::new(usize::MAX, X25519_GROUP, X25519_GROUP);
    let mut wire = p.first_hello(X25519_GROUP, true);
    wire.extend_from_slice(&p.early_record(10));
    p.server.handle_input(&wire).unwrap();
    let out = p.server.take_output();
    p.server_flight(&out);
    let data = p.handshake_record(ContentType::ApplicationData, b"not early");
    assert_eq!(
        p.server.handle_input(&data),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );

    // Records that are over the length limit are never "skipped": they end the connection with record_overflow
    // (RFC 9846 5.2) as soon as the header is in, early data or not; at the limit they are skipped.
    for (len, ok) in [
        (TLS13_MAX_CIPHERTEXT_LEN, true),
        (TLS13_MAX_CIPHERTEXT_LEN + 1, false),
        (0xffff, false),
    ] {
        let mut p = Peer::new(usize::MAX, X25519_GROUP, X25519_GROUP);
        let mut wire = p.first_hello(X25519_GROUP, true);
        p.server.handle_input(&wire).unwrap();
        wire.clear();
        wire.extend_from_slice(&[
            23,
            3,
            3,
            u8::try_from(len >> 8).unwrap(),
            u8::try_from(len & 0xff).unwrap(),
        ]);
        if ok {
            wire.extend(std::iter::repeat_n(0x5au8, len));
            p.server.handle_input(&wire).unwrap();
        } else {
            // Only the header: the verdict does not wait for the body.
            assert_eq!(
                p.server.handle_input(&wire),
                Err(Error::Alert(Alert::RecordOverflow)),
                "length {len:#x}"
            );
        }
    }
}

#[test]
fn tls13_skip_rejected_early_data_after_hello_retry_request() {
    use early13::Peer;
    use tlskit::tls13::Event;
    let rec = early_record_len();
    // The server retries (its group is P-256, the client's share is X25519). Until the second ClientHello the keys are
    // still plaintext, so every record of outer type application_data is early data and is dropped without a trial
    // decryption; after the key change the trial decryption under the handshake key takes over. One budget covers both.
    // Records: two with the first hello, one between the retry and the second hello, one after the server's flight.
    for (budget, fails_at) in [
        (4 * rec, None),
        (4 * rec - 1, Some(4)),
        (3 * rec, Some(4)),
        (3 * rec - 1, Some(3)),
        (2 * rec, Some(3)),
        (rec, Some(2)),
        (0, Some(1)),
    ] {
        let mut p = Peer::new(budget, P256_GROUP, X25519_GROUP);
        let mut wire = p.first_hello(X25519_GROUP, true);
        wire.extend_from_slice(&p.early_record(10));
        wire.extend_from_slice(&p.early_record(10));
        let r = p.server.handle_input(&wire);
        let out = p.server.take_output();
        let (hrr_rec, rest) = Peer::split_first(&out);
        assert_eq!(
            hrr_rec[0], 22,
            "the HelloRetryRequest is a plaintext record"
        );
        if fails_at.is_some_and(|n| n <= 2) {
            // The budget ran out in the plaintext phase: one plaintext fatal alert after the retry request.
            assert_eq!(r, Err(Error::Alert(Alert::BadRecordMac)), "budget {budget}");
            assert_eq!(rest, [21, 3, 3, 0, 2, 2, 20], "budget {budget}");
            assert!(p.server.is_dead());
            assert!(p.server.handle_input(&[]).is_err());
            continue;
        }
        assert_eq!(r, Ok(()), "budget {budget}");
        assert_eq!(rest, []);
        let hrr = hrr_rec[5..].to_vec();
        let mut wire = p.early_record(10);
        let r = p.server.handle_input(&wire);
        if fails_at == Some(3) {
            assert_eq!(r, Err(Error::Alert(Alert::BadRecordMac)), "budget {budget}");
            let out = p.server.take_output();
            assert_eq!(out, [21, 3, 3, 0, 2, 2, 20], "budget {budget}");
            continue;
        }
        r.unwrap();
        wire = p.second_hello(&hrr, false);
        p.server.handle_input(&wire).unwrap();
        let out = p.server.take_output();
        let recs = p.server_flight(&out);
        assert!(!recs.iter().any(|r| r.0 == 21));
        let junk = p.early_record(10);
        let r = p.server.handle_input(&junk);
        if fails_at.is_some() {
            assert_eq!(r, Err(Error::Alert(Alert::BadRecordMac)), "budget {budget}");
            let out = p.server.take_output();
            let recs = p.records_of(&out);
            assert!(Peer::ends_with_fatal(&recs, Alert::BadRecordMac));
        } else {
            assert_eq!(r, Ok(()), "budget {budget}");
            let fin = p.finished_record();
            p.server.handle_input(&fin).unwrap();
            assert_eq!(p.server.poll_event(), Some(Event::HandshakeComplete));
        }
    }

    // Only records of outer type application_data are early data: a ChangeCipherSpec (the compatibility record) between
    // them is neither skipped nor charged, and a plaintext handshake record (the second ClientHello) is processed.
    let mut p = Peer::new(2 * rec, P256_GROUP, X25519_GROUP);
    let mut wire = p.first_hello(X25519_GROUP, true);
    wire.extend_from_slice(&p.early_record(10));
    p.server.handle_input(&wire).unwrap();
    let out = p.server.take_output();
    let hrr = out[5..].to_vec();
    let mut wire = vec![20, 3, 3, 0, 1, 1];
    wire.extend_from_slice(&p.early_record(10));
    wire.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
    wire.extend_from_slice(&p.second_hello(&hrr, false));
    p.server.handle_input(&wire).unwrap();
    let out = p.server.take_output();
    p.server_flight(&out);
    let fin = p.finished_record();
    p.server.handle_input(&fin).unwrap();
    assert!(p.server.is_connected());

    // The second ClientHello must not offer early_data again (RFC 9846 4.3.10): illegal_parameter, one plaintext... the
    // keys are still plaintext, so the alert is a plaintext record.
    let mut p = Peer::new(usize::MAX, P256_GROUP, X25519_GROUP);
    let wire = p.first_hello(X25519_GROUP, true);
    p.server.handle_input(&wire).unwrap();
    let out = p.server.take_output();
    let hrr = out[5..].to_vec();
    let wire = p.second_hello(&hrr, true);
    assert_eq!(
        p.server.handle_input(&wire),
        Err(Error::Alert(Alert::IllegalParameter))
    );
    assert!(p.server.is_dead());
}

#[test]
fn tls13_rejected_early_data_is_not_skipped_without_the_offer() {
    use early13::Peer;
    // No early_data in the ClientHello: a record that does not deprotect is fatal at once, however large the budget.
    let mut p = Peer::new(usize::MAX, X25519_GROUP, X25519_GROUP);
    let mut wire = p.first_hello(X25519_GROUP, false);
    wire.extend_from_slice(&p.early_record(10));
    assert_eq!(
        p.server.handle_input(&wire),
        Err(Error::Alert(Alert::BadRecordMac))
    );
    assert!(!p.offered && p.server.is_dead());
    // After a retry (plaintext keys) protected application data is an unexpected message, not early data.
    let mut p = Peer::new(usize::MAX, P256_GROUP, X25519_GROUP);
    let wire = p.first_hello(X25519_GROUP, false);
    p.server.handle_input(&wire).unwrap();
    let out = p.server.take_output();
    let hrr = out[5..].to_vec();
    let mut wire = p.early_record(10);
    wire.extend_from_slice(&p.second_hello(&hrr, false));
    assert_eq!(
        p.server.handle_input(&wire),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
}

/// RFC 5246 section 6.1: the sequence number starts at zero when the keys become current, counts one per record, is
/// part of what the receiver authenticates (a replayed or reordered record fails), and does not wrap: the sender
/// refuses the record after the last number and appends nothing.
#[test]
fn tls12_sequence_numbers_start_at_zero_count_per_record_and_never_wrap() {
    let (mut tx, mut rx, _) = tls12_pair(Tls12Protection::AesGcm128);
    assert_eq!(tx.next_sequence(), 0);
    let mut first = Vec::new();
    tx.write(ContentType::ApplicationData, b"one", &mut first)
        .unwrap();
    let mut second = Vec::new();
    tx.write(ContentType::ApplicationData, b"two", &mut second)
        .unwrap();
    assert_eq!(tx.next_sequence(), 2);
    assert_eq!(rx.next_sequence(), 0);
    assert_eq!(read_all(&mut rx, &first)[0].1, b"one");
    assert_eq!(read_all(&mut rx, &second)[0].1, b"two");
    assert_eq!(rx.next_sequence(), 2);
    // The first record again: the receiver now expects number 2, so it fails to authenticate.
    assert_eq!(rx.read(&first).unwrap_err(), BAD_MAC);
    // The last number is usable once; the next record would wrap, so nothing is produced.
    let (mut tx, _rx, _) = tls12_pair(Tls12Protection::AesGcm128);
    tx.fast_forward_sequence(u64::MAX - 1).unwrap();
    let mut wire = Vec::new();
    tx.write(ContentType::ApplicationData, b"last", &mut wire)
        .unwrap();
    assert_eq!(tx.next_sequence(), u64::MAX);
    let n = wire.len();
    assert!(matches!(
        tx.write(ContentType::ApplicationData, b"one too many", &mut wire),
        Err(Error::TooLong(_))
    ));
    assert_eq!(wire.len(), n, "nothing is appended");
}
