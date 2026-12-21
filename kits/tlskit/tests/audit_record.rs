//! Mutation-audit tests for the record layer (`record`, `record_tls12`, `record_tls13`, `record_dtls`, and the
//! early-data skip in `tls13_server`).
//!
//! Each test here exists because a hand-made mutant of the source survived the earlier suites (`record`,
//! `record_version`, `review12`, `review13`, `review_dtls`, `audit_dtls`, `tls12_cbc`, `dtls_frag` and the rest of
//! the files `tests/path_map.tsv` lists for `src/record.rs`). `docs/notes/audit-record.md` maps every mutant to the
//! test that kills it, or gives the argument that it is equivalent. No protocol source was read for this audit: the
//! expectations below restate the rules that `docs/notes/record.md` and `docs/notes/record-version.md` already cite.

#![allow(
    clippy::too_many_lines,
    reason = "each test sweeps one boundary family"
)]

mod common;

use common::tls13_peer::{KeyPair, exts, fake_chain, frame, u16be, vec8, vec16};
use tlskit::aead::Aead;
use tlskit::aes::Aes;
use tlskit::auth::SignatureScheme;
use tlskit::cbc;
use tlskit::gcm::Aes128Gcm;
use tlskit::hkdf::expand_label;
use tlskit::hmac::Hmac;
use tlskit::record::{
    ContentType, DEFAULT_HANDSHAKE_LIMIT, DTLS_HEADER_LEN, DtlsReceiver, DtlsSender, Endpoint,
    HandshakeBuffer, MAX_PLAINTEXT_LEN, MacAlg, ReplayWindow, TLS_HEADER_LEN, Tls12Protection,
    Tls12Receiver, Tls12Sender, Tls12Suite, Tls13Receiver, Tls13Sender, Tls13Suite,
    parse_tls_header,
};
use tlskit::sha1::Sha1;
use tlskit::sha2::{Sha256, Sha384};
use tlskit::tls13::{CipherSuite, NamedGroup, Server, ServerConfig, ServerInputs, Signer};
use tlskit::{Alert, Error};

const BAD_MAC: Error = Error::Alert(Alert::BadRecordMac);

/// A small deterministic generator (xorshift64*): the tests need no randomness source.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n)
            .map(|_| u8::try_from(self.next() >> 56).unwrap())
            .collect()
    }
}

fn cbc_protections() -> [Tls12Protection; 5] {
    let c = |aes_key_len, mac| Tls12Protection::AesCbcHmac { aes_key_len, mac };
    [
        c(16, MacAlg::Sha1),
        c(32, MacAlg::Sha1),
        c(16, MacAlg::Sha256),
        c(32, MacAlg::Sha256),
        c(32, MacAlg::Sha384),
    ]
}

fn hmac_by(mac: MacAlg, key: &[u8], data: &[u8]) -> Vec<u8> {
    match mac {
        MacAlg::Sha1 => Hmac::<Sha1>::mac(key, data).as_bytes().to_vec(),
        MacAlg::Sha256 => Hmac::<Sha256>::mac(key, data).as_bytes().to_vec(),
        MacAlg::Sha384 => Hmac::<Sha384>::mac(key, data).as_bytes().to_vec(),
        _ => unreachable!(),
    }
}

/// A TLS 1.2 record (header included) holding a CBC-HMAC fragment built by hand from the RFC 5246 section 6.2.3.2
/// layout: IV, then CBC of content, MAC, padding. `flip` is `xor`ed into the MAC octet `flip.0` (and nowhere else).
#[allow(clippy::too_many_arguments)]
fn cbc_record(
    p: Tls12Protection,
    kb: &[u8],
    seq: u64,
    ct: u8,
    content: &[u8],
    pad_len: usize,
    iv: [u8; 16],
    flip: Option<(usize, u8)>,
) -> Vec<u8> {
    let Tls12Protection::AesCbcHmac { aes_key_len, mac } = p else {
        unreachable!()
    };
    let m = mac.len();
    let mut input = seq.to_be_bytes().to_vec();
    input.push(ct);
    input.extend_from_slice(&[3, 3]);
    input.extend_from_slice(&u16::try_from(content.len()).unwrap().to_be_bytes());
    input.extend_from_slice(content);
    let mut tag = hmac_by(mac, &kb[..m], &input);
    if let Some((i, x)) = flip {
        tag[i] ^= x;
    }
    let mut plain = content.to_vec();
    plain.extend_from_slice(&tag);
    plain.extend(std::iter::repeat_n(
        u8::try_from(pad_len).unwrap(),
        pad_len + 1,
    ));
    assert_eq!(plain.len() % 16, 0);
    let aes = Aes::new(&kb[2 * m..2 * m + aes_key_len]).unwrap();
    cbc::encrypt_in_place(&aes, &iv, &mut plain).unwrap();
    let mut frag = iv.to_vec();
    frag.extend_from_slice(&plain);
    let mut rec = vec![ct, 3, 3];
    rec.extend_from_slice(&u16::try_from(frag.len()).unwrap().to_be_bytes());
    rec.extend_from_slice(&frag);
    rec
}

/// A fresh receiver of the client write keys of `kb`.
fn cbc_receiver(p: Tls12Protection, kb: &[u8]) -> Tls12Receiver {
    let keys = p.split_key_block(kb).unwrap();
    let mut rx = Tls12Receiver::new();
    rx.install(&keys.client).unwrap();
    rx
}

// ------------------------------------------------------------------ the suite table

#[test]
fn every_suite_maps_to_its_own_protection_and_code_point() {
    use MacAlg::{Sha1, Sha256, Sha384};
    use Tls12Protection::{AesCbcHmac, AesGcm128, AesGcm256, ChaCha20Poly1305};
    let table: [(Tls12Suite, u16, Tls12Protection); 14] = [
        (Tls12Suite::EcdheEcdsaAes128GcmSha256, 0xC02B, AesGcm128),
        (Tls12Suite::EcdheEcdsaAes256GcmSha384, 0xC02C, AesGcm256),
        (Tls12Suite::EcdheRsaAes128GcmSha256, 0xC02F, AesGcm128),
        (Tls12Suite::EcdheRsaAes256GcmSha384, 0xC030, AesGcm256),
        (
            Tls12Suite::EcdheRsaChaCha20Poly1305Sha256,
            0xCCA8,
            ChaCha20Poly1305,
        ),
        (
            Tls12Suite::EcdheEcdsaChaCha20Poly1305Sha256,
            0xCCA9,
            ChaCha20Poly1305,
        ),
        (
            Tls12Suite::EcdheEcdsaAes128CbcSha,
            0xC009,
            AesCbcHmac {
                aes_key_len: 16,
                mac: Sha1,
            },
        ),
        (
            Tls12Suite::EcdheEcdsaAes256CbcSha,
            0xC00A,
            AesCbcHmac {
                aes_key_len: 32,
                mac: Sha1,
            },
        ),
        (
            Tls12Suite::EcdheRsaAes128CbcSha,
            0xC013,
            AesCbcHmac {
                aes_key_len: 16,
                mac: Sha1,
            },
        ),
        (
            Tls12Suite::EcdheRsaAes256CbcSha,
            0xC014,
            AesCbcHmac {
                aes_key_len: 32,
                mac: Sha1,
            },
        ),
        (
            Tls12Suite::EcdheEcdsaAes128CbcSha256,
            0xC023,
            AesCbcHmac {
                aes_key_len: 16,
                mac: Sha256,
            },
        ),
        (
            Tls12Suite::EcdheEcdsaAes256CbcSha384,
            0xC024,
            AesCbcHmac {
                aes_key_len: 32,
                mac: Sha384,
            },
        ),
        (
            Tls12Suite::EcdheRsaAes128CbcSha256,
            0xC027,
            AesCbcHmac {
                aes_key_len: 16,
                mac: Sha256,
            },
        ),
        (
            Tls12Suite::EcdheRsaAes256CbcSha384,
            0xC028,
            AesCbcHmac {
                aes_key_len: 32,
                mac: Sha384,
            },
        ),
    ];
    assert_eq!(Tls12Suite::ALL.len(), table.len());
    for (i, (suite, code, prot)) in table.iter().enumerate() {
        assert_eq!(Tls12Suite::ALL[i], *suite, "ALL is in declaration order");
        assert_eq!(suite.code(), *code, "{suite:?}");
        assert_eq!(Tls12Suite::from_code(*code), Some(*suite), "{suite:?}");
        assert_eq!(suite.protection(), *prot, "{suite:?}");
        // The neighbours of a code point are not suites of this table.
        for near in [code.wrapping_sub(1), code.wrapping_add(1)] {
            assert_eq!(
                Tls12Suite::from_code(near).is_some(),
                table.iter().any(|(_, c, _)| *c == near),
                "{near:#06x}"
            );
        }
    }
}

// ------------------------------------------------------------------ HandshakeBuffer bounds

/// A handshake message of `total` octets (header included): type 1, all-zero body.
fn message_of(total: usize) -> Vec<u8> {
    assert!(total >= 4);
    let body = total - 4;
    let mut m = vec![1u8];
    m.extend_from_slice(&u32::try_from(body).unwrap().to_be_bytes()[1..]);
    m.resize(total, 0);
    m
}

#[test]
fn default_handshake_limit_is_exactly_two_to_the_eighteen() {
    assert_eq!(DEFAULT_HANDSHAKE_LIMIT, 1 << 18);
    // A message of exactly the limit is buffered (in record-sized pieces) and returned.
    let m = message_of(DEFAULT_HANDSHAKE_LIMIT);
    let mut hb = HandshakeBuffer::new();
    for piece in m.chunks(1 << 14) {
        hb.push(piece).unwrap();
    }
    assert_eq!(hb.buffered(), DEFAULT_HANDSHAKE_LIMIT);
    assert_eq!(hb.next_message().unwrap().unwrap().encoded.len(), m.len());
    // One octet more is refused at the first record, which only holds the header: the announcement is enough.
    let mut hb = HandshakeBuffer::new();
    let over = message_of(DEFAULT_HANDSHAKE_LIMIT + 1);
    assert!(matches!(hb.push(&over[..4]), Err(Error::TooLong(_))));
    // A buffer that holds the limit already refuses one more octet of fragment.
    let mut hb = HandshakeBuffer::new();
    for piece in m.chunks(1 << 14) {
        hb.push(piece).unwrap();
    }
    assert!(matches!(hb.push(&[0]), Err(Error::TooLong(_))));
}

#[test]
fn with_limit_below_the_header_size_is_raised_to_four() {
    for limit in [0usize, 1, 3, 4] {
        // A header-only message is four octets and always fits.
        let mut hb = HandshakeBuffer::with_limit(limit);
        hb.push(&message_of(4)).unwrap();
        assert_eq!(
            hb.next_message().unwrap().unwrap().encoded.len(),
            4,
            "{limit}"
        );
        // A five-octet message does not fit a limit that was at most four.
        let mut hb = HandshakeBuffer::with_limit(limit);
        assert!(
            matches!(hb.push(&message_of(5)), Err(Error::TooLong(_))),
            "{limit}"
        );
    }
    // And a limit of five takes five.
    let mut hb = HandshakeBuffer::with_limit(5);
    hb.push(&message_of(5)).unwrap();
    assert!(hb.next_message().unwrap().is_some());
}

// ------------------------------------------------------------------ CBC MAC: every octet is compared

#[test]
fn cbc_every_mac_octet_is_compared_at_every_padding_length() {
    let mut g = Lcg(0x4d41_4300);
    for p in cbc_protections() {
        let m = p.key_lengths().0;
        let kb = g.bytes(p.key_block_len());
        let iv: [u8; 16] = g.bytes(16).try_into().unwrap();
        for content_len in [3usize, 20] {
            let content = g.bytes(content_len);
            // The shortest padding that fills the block, and the longest one (at most 255 octets) that does.
            let min = (16 - (content_len + m + 1) % 16) % 16;
            let max = min + (255 - min) / 16 * 16;
            for pad in [min, max] {
                let good = cbc_record(p, &kb, 0, 23, &content, pad, iv, None);
                let mut rx = cbc_receiver(p, &kb);
                let (r, used) = rx.read(&good).unwrap();
                assert_eq!(used, good.len());
                assert_eq!(r.data, content, "{p:?} content {content_len} pad {pad}");
                for k in 0..m {
                    let bad = cbc_record(p, &kb, 0, 23, &content, pad, iv, Some((k, 0x80)));
                    let mut rx = cbc_receiver(p, &kb);
                    assert_eq!(
                        rx.read(&bad).map(|(r, _)| r.data),
                        Err(BAD_MAC),
                        "{p:?} content {content_len} pad {pad} mac octet {k}"
                    );
                }
            }
        }
    }
}

// ------------------------------------------------------------------ sender configuration

/// The `(content type, version, fragment length)` of every record in `wire`.
fn tls_records(mut wire: &[u8]) -> Vec<(ContentType, u16, usize)> {
    let mut v = Vec::new();
    while !wire.is_empty() {
        let h = parse_tls_header(wire).unwrap();
        let len = usize::from(h.length);
        v.push((h.content_type, h.version, len));
        wire = &wire[TLS_HEADER_LEN + len..];
    }
    v
}

#[test]
fn max_fragment_accepts_exactly_one_to_two_to_the_fourteen_and_cuts_there() {
    let all = vec![0x5au8; MAX_PLAINTEXT_LEN + 1];
    // TLS 1.2, plaintext.
    let mut tx = Tls12Sender::new();
    assert!(tx.set_max_fragment(0).is_err());
    assert!(tx.set_max_fragment(MAX_PLAINTEXT_LEN + 1).is_err());
    tx.set_max_fragment(MAX_PLAINTEXT_LEN).unwrap();
    let mut out = Vec::new();
    tx.write(ContentType::Handshake, &all, &mut out).unwrap();
    let lens: Vec<usize> = tls_records(&out).iter().map(|r| r.2).collect();
    assert_eq!(lens, [MAX_PLAINTEXT_LEN, 1]);
    tx.set_max_fragment(1).unwrap();
    let mut out = Vec::new();
    tx.write(ContentType::Handshake, &all[..3], &mut out)
        .unwrap();
    let lens: Vec<usize> = tls_records(&out).iter().map(|r| r.2).collect();
    assert_eq!(lens, [1, 1, 1]);
    // TLS 1.3, plaintext handshake records.
    let mut tx = Tls13Sender::new();
    assert!(tx.set_max_fragment(0).is_err());
    assert!(tx.set_max_fragment(MAX_PLAINTEXT_LEN + 1).is_err());
    tx.set_max_fragment(MAX_PLAINTEXT_LEN).unwrap();
    let mut out = Vec::new();
    tx.write(ContentType::Handshake, &all, &mut out).unwrap();
    let lens: Vec<usize> = tls_records(&out).iter().map(|r| r.2).collect();
    assert_eq!(lens, [MAX_PLAINTEXT_LEN, 1]);
    tx.set_max_fragment(1).unwrap();
    let mut out = Vec::new();
    tx.write(ContentType::Handshake, &all[..3], &mut out)
        .unwrap();
    let lens: Vec<usize> = tls_records(&out).iter().map(|r| r.2).collect();
    assert_eq!(lens, [1, 1, 1]);
}

#[test]
fn plaintext_record_version_is_the_configured_one_and_protected_records_are_0303() {
    let p = Tls12Protection::ChaCha20Poly1305;
    let kb = Lcg(5).bytes(p.key_block_len());
    // TLS 1.2.
    let mut tx = Tls12Sender::new();
    let mut out = Vec::new();
    tx.write(ContentType::Handshake, b"x", &mut out).unwrap();
    assert_eq!(tls_records(&out)[0].1, 0x0303);
    tx.set_plaintext_version(0x0301);
    let mut out = Vec::new();
    tx.write(ContentType::Handshake, b"x", &mut out).unwrap();
    assert_eq!(tls_records(&out)[0].1, 0x0301);
    tx.install(&p.split_key_block(&kb).unwrap().client).unwrap();
    let mut out = Vec::new();
    tx.write(ContentType::Handshake, b"x", &mut out).unwrap();
    assert_eq!(
        tls_records(&out)[0].1,
        0x0303,
        "protected records ignore the plaintext version"
    );
    // TLS 1.3.
    let mut tx = Tls13Sender::new();
    let mut out = Vec::new();
    tx.write(ContentType::Handshake, b"x", &mut out).unwrap();
    assert_eq!(tls_records(&out)[0].1, 0x0303);
    tx.set_plaintext_version(0x0301);
    let mut out = Vec::new();
    tx.write(ContentType::Handshake, b"x", &mut out).unwrap();
    assert_eq!(tls_records(&out)[0].1, 0x0301);
    tx.install(Tls13Suite::Aes128GcmSha256, &[9u8; 32]).unwrap();
    let mut out = Vec::new();
    tx.write(ContentType::Handshake, b"x", &mut out).unwrap();
    assert_eq!(tls_records(&out)[0].1, 0x0303);
    // DTLS: epoch 0 follows the setting, epoch 1 is always {254,253}.
    let mut tx = DtlsSender::new();
    let mut out = Vec::new();
    tx.write(0, ContentType::Handshake, b"x", &mut out).unwrap();
    assert_eq!(out[1..3], [0xFE, 0xFD]);
    tx.set_plaintext_version(0xFEFF);
    let mut out = Vec::new();
    tx.write(0, ContentType::Handshake, b"x", &mut out).unwrap();
    assert_eq!(out[1..3], [0xFE, 0xFF]);
    let e = tx
        .advance_epoch(&p.split_key_block(&kb).unwrap().client)
        .unwrap();
    assert_eq!(e, 1);
    let mut out = Vec::new();
    tx.write(1, ContentType::Handshake, b"x", &mut out).unwrap();
    assert_eq!(out[1..3], [0xFE, 0xFD]);
    assert_eq!(out.len(), DTLS_HEADER_LEN + 1 + 16);
}

#[test]
fn installing_keys_again_restarts_the_sequence_number() {
    let p = Tls12Protection::AesGcm128;
    let kb = Lcg(6).bytes(p.key_block_len());
    let keys = || p.split_key_block(&kb).unwrap().client;
    let fresh = {
        let mut tx = Tls12Sender::new();
        tx.install(&keys()).unwrap();
        let mut out = Vec::new();
        tx.write(ContentType::ApplicationData, b"again", &mut out)
            .unwrap();
        out
    };
    let mut tx = Tls12Sender::new();
    tx.install(&keys()).unwrap();
    let mut sink = Vec::new();
    for _ in 0..3 {
        tx.write(ContentType::ApplicationData, b"burn", &mut sink)
            .unwrap();
    }
    assert_eq!(tx.next_sequence(), 3);
    // The same wire as a fresh sender produces only if the counter went back to zero.
    let mut third = Vec::new();
    tx.write(ContentType::ApplicationData, b"again", &mut third)
        .unwrap();
    assert_ne!(third, fresh, "sequence 3 must not equal sequence 0");
    tx.install(&keys()).unwrap();
    assert_eq!(tx.next_sequence(), 0);
    let mut again = Vec::new();
    tx.write(ContentType::ApplicationData, b"again", &mut again)
        .unwrap();
    assert_eq!(again, fresh);
    // The receiver likewise.
    let mut rx = Tls12Receiver::new();
    rx.install(&keys()).unwrap();
    let mut wire: &[u8] = &sink;
    while !wire.is_empty() {
        let (_, n) = rx.read(wire).unwrap();
        wire = &wire[n..];
    }
    assert_eq!(rx.next_sequence(), 3);
    rx.install(&keys()).unwrap();
    assert_eq!(rx.next_sequence(), 0);
    assert_eq!(rx.read(&fresh).unwrap().0.data, b"again");
    assert_eq!(rx.next_sequence(), 1);
}

// ------------------------------------------------------------------ TLS 1.3 traffic secrets

#[test]
fn tls13_install_demands_exactly_the_hash_length() {
    for (suite, n) in [
        (Tls13Suite::Aes128GcmSha256, 32usize),
        (Tls13Suite::Aes256GcmSha384, 48),
        (Tls13Suite::ChaCha20Poly1305Sha256, 32),
    ] {
        assert_eq!(suite.hash_len(), n);
        for len in [0, 1, n - 1, n + 1, 2 * n, 64] {
            let secret = vec![7u8; len];
            let mut tx = Tls13Sender::new();
            assert!(
                matches!(tx.install(suite, &secret), Err(Error::Invalid(_))),
                "{suite:?} sender, {len} octets"
            );
            assert!(!tx.is_protected());
            let mut rx = Tls13Receiver::new();
            assert!(
                matches!(rx.install(suite, &secret), Err(Error::Invalid(_))),
                "{suite:?} receiver, {len} octets"
            );
            assert!(!rx.is_protected());
        }
        let secret = vec![7u8; n];
        let mut tx = Tls13Sender::new();
        tx.install(suite, &secret).unwrap();
        assert!(tx.is_protected());
        let mut rx = Tls13Receiver::new();
        rx.install(suite, &secret).unwrap();
        assert!(rx.is_protected());
    }
}

// ------------------------------------------------------------------ TLS 1.3 receiver state

fn plain_record(ct: u8, version: u16, body: &[u8]) -> Vec<u8> {
    let mut v = vec![ct];
    v.extend_from_slice(&version.to_be_bytes());
    v.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    v.extend_from_slice(body);
    v
}

#[test]
fn tls13_compat_change_cipher_spec_needs_the_engine_to_allow_it() {
    let ccs = plain_record(20, 0x0303, &[1]);
    let mut rx = Tls13Receiver::new();
    assert_eq!(
        rx.read(&ccs).unwrap_err(),
        Error::Alert(Alert::UnexpectedMessage)
    );
    // A failure is sticky, so each case uses a fresh receiver.
    let mut rx = Tls13Receiver::new();
    rx.set_compat_ccs_allowed(true);
    assert_eq!(rx.read(&ccs).unwrap(), (None, ccs.len()));
    assert_eq!(rx.read(&ccs).unwrap(), (None, ccs.len()), "it may repeat");
    rx.set_compat_ccs_allowed(false);
    assert_eq!(
        rx.read(&ccs).unwrap_err(),
        Error::Alert(Alert::UnexpectedMessage)
    );
    // Allowed, but not the dummy: any other body, and a zero-length one.
    for body in [&[0u8][..], &[2], &[1, 1], &[]] {
        let mut rx = Tls13Receiver::new();
        rx.set_compat_ccs_allowed(true);
        assert_eq!(
            rx.read(&plain_record(20, 0x0303, body)).unwrap_err(),
            Error::Alert(Alert::UnexpectedMessage),
            "{body:?}"
        );
    }
}

#[test]
fn tls13_first_flight_ends_only_where_the_endpoint_says() {
    let hs = plain_record(22, 0x0301, &[1, 0, 0, 0]);
    let alert = plain_record(21, 0x0301, &[1, 0]);
    // A server reads the ClientHello at 0x0301, and keeps allowing 0x0301 until its engine calls
    // `set_version_negotiated` (a second ClientHello after a HelloRetryRequest must be 0x0303).
    let mut rx = Tls13Receiver::new();
    rx.set_endpoint(Endpoint::Server);
    assert_eq!(rx.read(&hs).unwrap().1, hs.len());
    assert_eq!(rx.read(&hs).unwrap().1, hs.len(), "still the first flight");
    assert_eq!(rx.read(&alert).unwrap().1, alert.len(), "an alert too");
    rx.set_version_negotiated();
    assert_eq!(
        rx.read(&hs).unwrap_err(),
        Error::Alert(Alert::ProtocolVersion)
    );
    // A client that also offered 1.2: plaintext alerts at 0x0301 are fine until the first handshake record.
    let mut rx = Tls13Receiver::new();
    rx.set_legacy_peer_possible(true);
    assert_eq!(rx.read(&alert).unwrap().1, alert.len());
    assert_eq!(
        rx.read(&alert).unwrap().1,
        alert.len(),
        "an alert does not end the first flight"
    );
    let sh = plain_record(22, 0x0303, &[2, 0, 0, 0]);
    assert_eq!(rx.read(&sh).unwrap().1, sh.len());
    assert_eq!(
        rx.read(&alert).unwrap_err(),
        Error::Alert(Alert::ProtocolVersion)
    );
    // Without the legacy flag the alert is refused from the start.
    let mut rx = Tls13Receiver::new();
    assert_eq!(
        rx.read(&alert).unwrap_err(),
        Error::Alert(Alert::ProtocolVersion)
    );
}

/// The record a TLS 1.3 AES-128-GCM sender with traffic secret `secret` writes at sequence number `seq` for an inner
/// plaintext, with `version` in the header, built from RFC 9846 sections 5.2, 5.3 and 7.3 here.
fn sealed13(secret: &[u8], seq: u64, version: u16, inner: &[u8]) -> Vec<u8> {
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    expand_label::<Sha256>(secret, b"key", b"", &mut key).unwrap();
    expand_label::<Sha256>(secret, b"iv", b"", &mut iv).unwrap();
    for (b, s) in iv[4..].iter_mut().zip(seq.to_be_bytes()) {
        *b ^= s;
    }
    let len = u16::try_from(inner.len() + 16).unwrap();
    let mut header = vec![23];
    header.extend_from_slice(&version.to_be_bytes());
    header.extend_from_slice(&len.to_be_bytes());
    let mut body = inner.to_vec();
    body.extend_from_slice(&[0u8; 16]);
    Aes128Gcm::new(&key)
        .unwrap()
        .seal(&iv, &header, &mut body)
        .unwrap();
    header.extend_from_slice(&body);
    header
}

#[test]
fn tls13_protected_record_reports_the_version_it_arrived_with() {
    let secret = [0x33u8; 32];
    // `legacy_record_version` is ignored by the receiver but handed up as received. Under Lenient any minor value
    // authenticates (it is in the additional data), so the same inner plaintext at two versions is two records.
    for v in [0x0301u16, 0x0302, 0x0303] {
        let mut rx = Tls13Receiver::new();
        rx.set_version_policy(tlskit::record::RecordVersionPolicy::Lenient);
        rx.install(Tls13Suite::Aes128GcmSha256, &secret).unwrap();
        let wire = sealed13(&secret, 0, v, &[b'h', b'i', 23]);
        let (rec, used) = rx.read(&wire).unwrap();
        let rec = rec.unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(
            (rec.content_type, rec.version, rec.data.as_slice()),
            (ContentType::ApplicationData, v, &b"hi"[..])
        );
    }
    // And the header version is bound into the tag: a record sealed at 0x0301 and relabelled 0x0303 fails.
    let mut wire = sealed13(&secret, 0, 0x0301, &[b'h', b'i', 23]);
    wire[2] = 3;
    let mut rx = Tls13Receiver::new();
    rx.install(Tls13Suite::Aes128GcmSha256, &secret).unwrap();
    assert_eq!(
        rx.read(&wire).unwrap_err(),
        Error::Alert(Alert::BadRecordMac)
    );
}

// ------------------------------------------------------------------ DTLS limits

fn dtls_plain(epoch: u16, seq: u64, body: &[u8]) -> Vec<u8> {
    let mut v = vec![22, 0xFE, 0xFD];
    v.extend_from_slice(&epoch.to_be_bytes());
    v.extend_from_slice(&seq.to_be_bytes()[2..]);
    v.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    v.extend_from_slice(body);
    v
}

#[test]
fn dtls_replay_window_size_range_is_64_to_65536() {
    for size in [64usize, 65, 1000, 65_535, 65_536] {
        let w = ReplayWindow::with_size(size).unwrap();
        assert_eq!(w.size(), size);
        assert!(DtlsReceiver::with_window_size(size).is_ok(), "{size}");
    }
    for size in [0usize, 1, 32, 63, 65_537, 1 << 20] {
        assert!(
            matches!(ReplayWindow::with_size(size), Err(Error::Invalid(_))),
            "{size}"
        );
        assert!(DtlsReceiver::with_window_size(size).is_err(), "{size}");
    }
    assert_eq!(ReplayWindow::new().size(), 64);
}

#[test]
fn dtls_epoch0_remembers_exactly_the_last_64_sequence_numbers() {
    let mut rx = DtlsReceiver::new();
    let mut repeat = |seq: u64| {
        let out = rx.open_datagram(&dtls_plain(0, seq, b"x"));
        assert!(out.discarded.is_empty(), "epoch 0 never filters: {out:?}");
        out.records[0].repeat
    };
    // 64 distinct numbers fill the memory; the first is still in it.
    for seq in 0..64 {
        assert!(!repeat(seq), "{seq} is new");
    }
    assert!(repeat(0), "the 64th most recent number is remembered");
    // A repeat does not enter the memory twice; 64 is new and pushes 0 out, 65 pushes 1 out.
    assert!(!repeat(64));
    assert!(
        !repeat(0),
        "0 was pushed out by 64, so it counts as new again"
    );
    // Taking 0 in again pushed 1 out; 2 is the oldest left.
    assert!(!repeat(1), "1 was pushed out by the return of 0");
    assert!(repeat(3), "3 is still there");
}

#[test]
fn dtls_path_mtu_leaves_room_for_the_header_and_at_least_one_octet() {
    // Plaintext epoch: the room is the path MTU less the 13-octet header.
    let mut tx = DtlsSender::new();
    tx.set_pmtu(Some(DTLS_HEADER_LEN));
    assert!(
        matches!(tx.max_plaintext_len(0), Err(Error::TooLong(_))),
        "no room for any octet"
    );
    tx.set_pmtu(Some(DTLS_HEADER_LEN + 1));
    assert_eq!(tx.max_plaintext_len(0).unwrap(), 1);
    tx.set_pmtu(Some(DTLS_HEADER_LEN + MAX_PLAINTEXT_LEN + 5));
    assert_eq!(tx.max_plaintext_len(0).unwrap(), MAX_PLAINTEXT_LEN);
    tx.set_pmtu(None);
    assert_eq!(tx.max_plaintext_len(0).unwrap(), MAX_PLAINTEXT_LEN);
    // Protected epoch: explicit nonce and tag (GCM 24), tag (ChaCha 16) come out of the room.
    for (p, overhead) in [
        (Tls12Protection::AesGcm128, 24usize),
        (Tls12Protection::AesGcm256, 24),
        (Tls12Protection::ChaCha20Poly1305, 16),
    ] {
        let kb = Lcg(9).bytes(p.key_block_len());
        let mut tx = DtlsSender::new();
        tx.advance_epoch(&p.split_key_block(&kb).unwrap().client)
            .unwrap();
        tx.set_pmtu(Some(DTLS_HEADER_LEN + overhead));
        assert!(
            matches!(tx.max_plaintext_len(1), Err(Error::TooLong(_))),
            "{p:?}: zero octets of content"
        );
        tx.set_pmtu(Some(DTLS_HEADER_LEN + overhead + 1));
        assert_eq!(tx.max_plaintext_len(1).unwrap(), 1, "{p:?}");
        let mut out = Vec::new();
        tx.write(1, ContentType::ApplicationData, b"a", &mut out)
            .unwrap();
        assert_eq!(
            out.len(),
            DTLS_HEADER_LEN + overhead + 1,
            "{p:?}: the record fills the path MTU exactly"
        );
        assert!(matches!(
            tx.write(1, ContentType::ApplicationData, b"ab", &mut out),
            Err(Error::TooLong(_))
        ));
    }
}

// ------------------------------------------------------------------ early-data skip (src/tls13_server.rs)

struct FakeSigner;

impl Signer for FakeSigner {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, _: &[u8]) -> tlskit::Result<Vec<u8>> {
        Ok(vec![0x30, 6, 2, 1, 1, 2, 1, 1])
    }
}

/// A `ClientHello` record (plaintext, `0x0303`) offering `early_data`, one X25519 share, `TLS_AES_128_GCM_SHA256`.
fn early_data_hello() -> Vec<u8> {
    let public = KeyPair::new(0x001d, 0x61).public();
    let mut shares = u16be(0x001d).to_vec();
    shares.extend_from_slice(&vec16(&public));
    let mut sni = vec![0u8];
    sni.extend_from_slice(&vec16(b"example.test"));
    let list16 = |v: &[u16]| vec16(&v.iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<u8>>());
    let list = vec![
        (0u16, vec16(&sni)),
        (10, list16(&[0x001d, 0x0017, 0x0018])),
        (51, vec16(&shares)),
        (43, vec8(&[3, 4])),
        (13, list16(&[0x0403, 0x0804])),
        (45, vec8(&[1])),
        (42, vec![]),
    ];
    let mut b = vec![3, 3];
    b.extend_from_slice(&[0x11; 32]);
    b.extend_from_slice(&vec8(&[]));
    b.extend_from_slice(&vec16(&0x1301u16.to_be_bytes()));
    b.extend_from_slice(&vec8(&[0]));
    b.extend_from_slice(&exts(&list));
    plain_record(22, 0x0303, &frame(1, &b))
}

#[test]
fn rejected_early_data_is_skipped_under_the_receivers_version_policy() {
    // A lenient server skips early-data records whatever minor version they carry. The record that does the
    // trial decryption has to judge the version the way the real receiver does: a strict probe would refuse the
    // version, take that for "this record is not early data" and end the connection with an alert.
    for (policy, version, survives) in [
        (
            tlskit::record::RecordVersionPolicy::Lenient,
            0x0301u16,
            true,
        ),
        (tlskit::record::RecordVersionPolicy::Lenient, 0x0303, true),
        (tlskit::record::RecordVersionPolicy::Strict, 0x0303, true),
        (tlskit::record::RecordVersionPolicy::Strict, 0x0301, false),
    ] {
        let cfg = ServerConfig {
            cipher_suites: vec![CipherSuite(0x1301)],
            groups: vec![NamedGroup(0x001d)],
            certificate_chain: fake_chain(),
            max_skipped_early_data: usize::MAX,
            ..ServerConfig::default()
        };
        let inputs = ServerInputs {
            random: [0x5a; 32],
            x25519_secret: Some([0x21; 32]),
            p256_secret: Some([0x22; 32]),
            p384_secret: Some([0x23; 48]),
        };
        let mut server = Server::new(cfg, inputs, FakeSigner).unwrap();
        server.set_record_version_policy(policy);
        server.handle_input(&early_data_hello()).unwrap();
        let _flight = server.take_output();
        // A protected record under a key the server does not hold: what a client's 0-RTT data looks like.
        let mut early = Tls13Sender::new();
        early
            .install(Tls13Suite::Aes128GcmSha256, &[0xee; 32])
            .unwrap();
        let mut rec = Vec::new();
        early
            .write(ContentType::ApplicationData, &[0x77; 10], &mut rec)
            .unwrap();
        rec[1..3].copy_from_slice(&version.to_be_bytes());
        let r = server.handle_input(&rec);
        assert_eq!(r.is_ok(), survives, "{policy:?} {version:#06x}: {r:?}");
        assert_eq!(server.is_dead(), !survives, "{policy:?} {version:#06x}");
    }
}

// ------------------------------------------------------------------ the TLS 1.3 key usage limit

/// RFC 9846 section 5.5 gives 2^24.5 records for AES-GCM; `docs/notes/record.md` fixes the integer as written here.
const AES_GCM_RECORD_LIMIT: u64 = 23_726_566;
/// How many records before the limit `needs_key_update` starts to say true.
const KEY_UPDATE_MARGIN: u64 = 1024;

/// The walks from sequence number zero write 2^24.5 records each (minutes in a debug build), so the full walks run
/// only when `TLSKIT_AUDIT_SLOW` is set (the nightly workflow sets it): `TLSKIT_AUDIT_SLOW=1 cargo test --test
/// audit_record full_walk`. Without it they return at once. The same assertions run in every default run from a
/// sequence number a few thousand records short of the limit (`fast_forward_sequence`), which is what holds the
/// mutants of the usage limit (`u09` to `u12`, `u60`). (`#[ignore]` is not available here: `tests/roadmap_rows.rs`
/// demands an open row for every ignored test.)
fn slow_walks_enabled() -> bool {
    let on = std::env::var_os("TLSKIT_AUDIT_SLOW").is_some();
    if !on {
        eprintln!("skipped: set TLSKIT_AUDIT_SLOW=1 to walk 2^24.5 records");
    }
    on
}

/// Where the fast walks start: more than the margin (1024) and a record or two short of it, so that the walk crosses
/// the `needs_key_update` signal, the last record before the limit, and 2048 records past it.
const FAST_START: u64 = AES_GCM_RECORD_LIMIT - KEY_UPDATE_MARGIN - 100;

/// Writes one-octet records from sequence number `start` until the suite's usage limit (or `AES_GCM_RECORD_LIMIT +
/// 2048` records, whichever comes first), checking `needs_key_update` before every record.
fn walk_usage_limit(suite: Tls13Suite, secret_len: usize, limit: Option<u64>, start: u64) {
    let mut tx = Tls13Sender::new();
    tx.install(suite, &vec![0x42u8; secret_len]).unwrap();
    tx.fast_forward_sequence(start).unwrap();
    let mut out = Vec::with_capacity(64);
    let mut first_flag = None;
    for i in start..AES_GCM_RECORD_LIMIT + 2048 {
        assert_eq!(tx.next_sequence(), i);
        if tx.needs_key_update() && first_flag.is_none() {
            first_flag = Some(i);
        }
        out.clear();
        if limit == Some(i + 1) {
            // One record is left. A two-record write must refuse as a whole: the record that did fit is cut back.
            tx.set_max_fragment(1).unwrap();
            let r = tx.write(ContentType::ApplicationData, b"ab", &mut out);
            assert!(
                matches!(r, Err(Error::TooLong(_))),
                "the second record is over the limit"
            );
            assert!(out.is_empty(), "a failed write leaves `out` as it was");
            continue;
        }
        let r = tx.write(ContentType::ApplicationData, b"a", &mut out);
        match limit {
            Some(l) if i >= l => {
                assert!(
                    matches!(r, Err(Error::TooLong(_))),
                    "record {i} must be refused"
                );
                assert!(out.is_empty(), "nothing is appended on refusal");
                assert_eq!(tx.next_sequence(), l, "a refused record does not count");
                assert_eq!(first_flag, Some(l - KEY_UPDATE_MARGIN), "{suite:?}");
                // A key update clears it.
                tx.key_update().unwrap();
                assert_eq!((tx.next_sequence(), tx.generation()), (0, 1));
                assert!(!tx.needs_key_update());
                tx.write(ContentType::ApplicationData, b"a", &mut out)
                    .unwrap();
                return;
            }
            _ => r.unwrap(),
        }
    }
    assert!(limit.is_none(), "the loop must reach the limit");
    assert_eq!(
        first_flag, None,
        "{suite:?} has no usage limit before 2^64 records"
    );
}

#[test]
fn tls13_aes128_usage_limit_is_exact() {
    walk_usage_limit(
        Tls13Suite::Aes128GcmSha256,
        32,
        Some(AES_GCM_RECORD_LIMIT),
        FAST_START,
    );
}

#[test]
fn tls13_aes256_usage_limit_is_exact() {
    walk_usage_limit(
        Tls13Suite::Aes256GcmSha384,
        48,
        Some(AES_GCM_RECORD_LIMIT),
        FAST_START,
    );
}

#[test]
fn tls13_chacha_has_no_usage_limit_at_the_aes_figure() {
    walk_usage_limit(Tls13Suite::ChaCha20Poly1305Sha256, 32, None, FAST_START);
}

#[test]
fn full_walk_tls13_aes128_usage_limit_is_exact() {
    if slow_walks_enabled() {
        walk_usage_limit(
            Tls13Suite::Aes128GcmSha256,
            32,
            Some(AES_GCM_RECORD_LIMIT),
            0,
        );
    }
}

#[test]
fn full_walk_tls13_aes256_usage_limit_is_exact() {
    if slow_walks_enabled() {
        walk_usage_limit(
            Tls13Suite::Aes256GcmSha384,
            48,
            Some(AES_GCM_RECORD_LIMIT),
            0,
        );
    }
}

#[test]
fn full_walk_tls13_chacha_has_no_usage_limit_at_the_aes_figure() {
    if slow_walks_enabled() {
        walk_usage_limit(Tls13Suite::ChaCha20Poly1305Sha256, 32, None, 0);
    }
}

// Keep the imports used while the file grows.
#[allow(dead_code)]
fn _touch(_: ContentType, _: &DtlsReceiver, _: &DtlsSender) {}
