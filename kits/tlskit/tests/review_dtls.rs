//! Independent review of the DTLS 1.2 client, the record layers and their documented RFC obligations.
//!
//! Every encoder here is the reviewer's own: the DTLS record header, the AEAD nonce and additional data of AES-GCM
//! (RFC 5288 section 3), ChaCha20-Poly1305 (RFC 7905 section 2) and CBC with HMAC (RFC 5246 section 6.2.3.2), the
//! TLS 1.3 record, `HKDF-Expand-Label` (built on `tlskit::hmac`, labels from RFC 9846 sections 7.1 to 7.3) and the
//! DTLS handshake header and transcript (RFC 6347 sections 4.2.2 and 4.2.6). The library is only the system under
//! test; the AEAD and hash primitives it builds on have their own vectors. Sources, the MUST/SHOULD matrix and the
//! mutation table are in `docs/notes/review-dtls.md`.

#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_arguments,
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::many_single_char_names
)]

mod common;
mod dtls_support;
mod tls12_support;

use dtls_support::*;
use tls12_support::{self as t12, P256};
use tlskit::Error;
use tlskit::aead::Aead;
use tlskit::aes::Aes;
use tlskit::cbc;
use tlskit::chacha::ChaCha20Poly1305;
use tlskit::dtls::Client;
use tlskit::gcm::{Aes128Gcm, Aes256Gcm};
use tlskit::hmac::Hmac;
use tlskit::record::{
    ContentType, DiscardReason, DtlsReceiver, DtlsSender, MacAlg, ReplayCheck, ReplayWindow,
    Tls12Protection, Tls12Receiver, Tls12Sender, Tls12WriteKeys, Tls13Receiver, Tls13Sender,
    Tls13Suite,
};
use tlskit::sha2::{Sha256, Sha384};

// ---- the reviewer's encoders -----------------------------------------------------------------------------------

/// RFC 6347 section 4.1: type, version, epoch, uint48 sequence_number, length.
fn dtls_header(ct: u8, version: u16, epoch: u16, seq: u64, len: usize) -> Vec<u8> {
    let mut h = vec![ct];
    h.extend_from_slice(&version.to_be_bytes());
    h.extend_from_slice(&epoch.to_be_bytes());
    h.extend_from_slice(&seq.to_be_bytes()[2..]);
    h.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
    h
}

fn seq64(epoch: u16, seq: u64) -> [u8; 8] {
    ((u64::from(epoch) << 48) | seq).to_be_bytes()
}

/// RFC 5246 section 6.2.3.3: seq_num + type + version + length (the length of the plaintext).
fn aead_aad(seq: [u8; 8], ct: u8, version: u16, plain_len: usize) -> Vec<u8> {
    let mut a = seq.to_vec();
    a.push(ct);
    a.extend_from_slice(&version.to_be_bytes());
    a.extend_from_slice(&u16::try_from(plain_len).unwrap().to_be_bytes());
    a
}

fn seal_with(aead: &dyn Aead, nonce: &[u8], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let mut buf = plain.to_vec();
    buf.resize(plain.len() + 16, 0);
    aead.seal(nonce, aad, &mut buf).unwrap();
    buf
}

/// An AES-GCM record fragment, RFC 5288 section 3: `nonce_explicit` is the 8-octet sequence number, the nonce
/// is salt then explicit part.
fn gcm_fragment(
    key: &[u8],
    salt: &[u8; 4],
    seq: [u8; 8],
    ct: u8,
    version: u16,
    plain: &[u8],
) -> Vec<u8> {
    let aead: Box<dyn Aead> = if key.len() == 16 {
        Box::new(Aes128Gcm::new(key).unwrap())
    } else {
        Box::new(Aes256Gcm::new(key).unwrap())
    };
    let mut nonce = salt.to_vec();
    nonce.extend_from_slice(&seq);
    let mut f = seq.to_vec();
    f.extend(seal_with(
        &*aead,
        &nonce,
        &aead_aad(seq, ct, version, plain.len()),
        plain,
    ));
    f
}

/// RFC 7905 section 2: the padded sequence number XORed into the 12-octet IV; no explicit nonce.
fn chacha_fragment(
    key: &[u8],
    iv: &[u8; 12],
    seq: [u8; 8],
    ct: u8,
    version: u16,
    plain: &[u8],
) -> Vec<u8> {
    let aead = ChaCha20Poly1305::new(key).unwrap();
    let mut nonce = *iv;
    for i in 0..8 {
        nonce[4 + i] ^= seq[i];
    }
    seal_with(
        &aead,
        &nonce,
        &aead_aad(seq, ct, version, plain.len()),
        plain,
    )
}

fn record(ct: u8, version: u16, epoch: u16, seq: u64, fragment: &[u8]) -> Vec<u8> {
    let mut r = dtls_header(ct, version, epoch, seq, fragment.len());
    r.extend_from_slice(fragment);
    r
}

fn hmac256(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut m = Hmac::<Sha256>::new(key);
    for p in parts {
        m.update(p);
    }
    m.finalize().as_bytes().to_vec()
}

/// A CBC-HMAC-SHA256 record fragment (RFC 5246 section 6.2.3.2): IV, then CBC of content, MAC, padding, padding
/// length. `tamper` flips one octet of the plaintext, counted from the end (0 is the padding_length octet).
fn cbc_fragment(
    mac_key: &[u8; 32],
    aes_key: &[u8; 16],
    iv: [u8; 16],
    seq: [u8; 8],
    ct: u8,
    version: u16,
    content: &[u8],
    pad: usize,
    tamper: Option<usize>,
) -> Vec<u8> {
    let mac = hmac256(
        mac_key,
        &[
            &seq,
            &[ct],
            &version.to_be_bytes(),
            &u16::try_from(content.len()).unwrap().to_be_bytes(),
            content,
        ],
    );
    let mut plain = content.to_vec();
    plain.extend_from_slice(&mac);
    plain.extend(std::iter::repeat_n(u8::try_from(pad).unwrap(), pad + 1));
    assert_eq!(plain.len() % 16, 0, "test bug: padding does not align");
    if let Some(j) = tamper {
        let n = plain.len();
        plain[n - 1 - j] ^= 0x01;
    }
    cbc::encrypt_in_place(&Aes::new(aes_key).unwrap(), &iv, &mut plain).unwrap();
    let mut f = iv.to_vec();
    f.extend(plain);
    f
}

fn gcm_keys(key: &[u8], salt: &[u8]) -> Tls12WriteKeys {
    let p = if key.len() == 16 {
        Tls12Protection::AesGcm128
    } else {
        Tls12Protection::AesGcm256
    };
    Tls12WriteKeys::new(p, &[], key, salt).unwrap()
}

fn rx_gcm(epoch1_key: &[u8; 16], salt: &[u8; 4]) -> DtlsReceiver {
    let mut rx = DtlsReceiver::new();
    rx.advance_epoch(&gcm_keys(epoch1_key, salt)).unwrap();
    rx
}

const KEY: [u8; 16] = [0x11; 16];
const SALT: [u8; 4] = [0xa1, 0xa2, 0xa3, 0xa4];

// ---- record header and AEAD construction -----------------------------------------------------------------------

#[test]
fn dtls_record_header_layout_and_per_epoch_sequence() {
    let mut tx = DtlsSender::new();
    let mut out = Vec::new();
    tx.write(0, ContentType::Handshake, b"abc", &mut out)
        .unwrap();
    tx.write(0, ContentType::Handshake, b"de", &mut out)
        .unwrap();
    let mut want = record(22, 0xfefd, 0, 0, b"abc");
    want.extend(record(22, 0xfefd, 0, 1, b"de"));
    assert_eq!(
        out, want,
        "type, {{254,253}}, epoch, uint48 sequence, length"
    );
    // The first record of a new epoch restarts the sequence number at zero, and epoch 0 keeps counting
    // (RFC 6347 section 4.1: a retransmission in epoch 0 may follow a record of epoch 1).
    let e1 = tx.advance_epoch(&gcm_keys(&KEY, &SALT)).unwrap();
    assert_eq!(e1, 1);
    assert_eq!(tx.next_sequence(1), Some(0));
    let mut o1 = Vec::new();
    tx.write(1, ContentType::ApplicationData, b"x", &mut o1)
        .unwrap();
    assert_eq!(&o1[3..5], &[0, 1]);
    assert_eq!(&o1[5..11], &[0; 6]);
    tx.write(0, ContentType::Handshake, b"late", &mut Vec::new())
        .unwrap();
    assert_eq!(tx.next_sequence(0), Some(3));
    assert_eq!(tx.next_sequence(1), Some(1));
}

#[test]
fn dtls_gcm_record_is_the_reviewers_construction() {
    for key in [&[0x11u8; 16][..], &[0x22u8; 32][..]] {
        let mut tx = DtlsSender::new();
        tx.advance_epoch(&gcm_keys(key, &SALT)).unwrap();
        let mut last = Vec::new();
        for n in 0..6u64 {
            last.clear();
            tx.write(1, ContentType::ApplicationData, b"hello dtls", &mut last)
                .unwrap();
            let s = seq64(1, n);
            let frag = gcm_fragment(key, &SALT, s, 23, 0xfefd, b"hello dtls");
            assert_eq!(
                last,
                record(23, 0xfefd, 1, n, &frag),
                "key {} seq {n}",
                key.len()
            );
        }
        // The explicit nonce is epoch || sequence_number, so it is distinct per record and per epoch.
        assert_eq!(&last[13..21], &seq64(1, 5));
        // And a record built by the reviewer is accepted.
        let mut rx = DtlsReceiver::new();
        rx.advance_epoch(&gcm_keys(key, &SALT)).unwrap();
        let frag = gcm_fragment(key, &SALT, seq64(1, 9), 23, 0xfefd, b"peer");
        let r = rx.open_datagram(&record(23, 0xfefd, 1, 9, &frag));
        assert_eq!(r.records.len(), 1, "{:?}", r.discarded);
        assert_eq!(r.records[0].data, b"peer");
    }
}

#[test]
fn dtls_additional_data_binds_epoch_sequence_type_and_version() {
    let rx_with = || rx_gcm(&KEY, &SALT);
    let good = gcm_fragment(&KEY, &SALT, seq64(1, 3), 23, 0xfefd, b"data");
    assert_eq!(
        rx_with()
            .open_datagram(&record(23, 0xfefd, 1, 3, &good))
            .records
            .len(),
        1
    );
    // Header fields that are in the additional data: change each, the tag must fail.
    for (what, wire) in [
        ("sequence", record(23, 0xfefd, 1, 4, &good)),
        ("content type", record(21, 0xfefd, 1, 3, &good)),
        ("version", record(23, 0xfefc, 1, 3, &good)),
    ] {
        let r = rx_with().open_datagram(&wire);
        assert!(r.records.is_empty(), "{what}");
    }
    // A record whose AAD used the sequence number without the epoch does not authenticate in epoch 1.
    let wrong = gcm_fragment(&KEY, &SALT, 3u64.to_be_bytes(), 23, 0xfefd, b"data");
    let r = rx_with().open_datagram(&record(23, 0xfefd, 1, 3, &wrong));
    assert_eq!(r.discarded, vec![DiscardReason::AuthenticationFailed]);
}

#[test]
fn dtls_chacha_nonce_is_iv_xor_epoch_and_sequence_and_tls12_uses_the_sequence_only() {
    let key = [0x33u8; 32];
    let iv = [0x44u8; 12];
    let keys = Tls12WriteKeys::new(Tls12Protection::ChaCha20Poly1305, &[], &key, &iv).unwrap();
    let mut tx = DtlsSender::new();
    tx.advance_epoch(&keys).unwrap();
    tx.advance_epoch(&keys).unwrap(); // epoch 2
    let mut out = Vec::new();
    tx.write(2, ContentType::ApplicationData, b"chacha", &mut out)
        .unwrap();
    let frag = chacha_fragment(&key, &iv, seq64(2, 0), 23, 0xfefd, b"chacha");
    assert_eq!(out, record(23, 0xfefd, 2, 0, &frag));
    assert_eq!(
        frag.len(),
        6 + 16,
        "no explicit nonce: record_iv_length is zero"
    );
    // TLS 1.2 (RFC 7905 section 2 says the 64-bit record sequence number): no epoch in it.
    let mut t = Tls12Sender::new();
    t.install(&keys).unwrap();
    let mut w = Vec::new();
    t.write(ContentType::ApplicationData, b"chacha", &mut w)
        .unwrap();
    let f12 = chacha_fragment(&key, &iv, 0u64.to_be_bytes(), 23, 0x0303, b"chacha");
    assert_eq!(&w[..5], &[23, 3, 3, 0, 22]);
    assert_eq!(&w[5..], &f12[..]);
}

#[test]
fn tls12_gcm_record_matches_the_reviewers_construction() {
    let keys = gcm_keys(&KEY, &SALT);
    let mut t = Tls12Sender::new();
    t.install(&keys).unwrap();
    let mut rx = Tls12Receiver::new();
    rx.install(&keys).unwrap();
    for n in 0..3u64 {
        let mut w = Vec::new();
        t.write(ContentType::ApplicationData, b"tls12 gcm", &mut w)
            .unwrap();
        let frag = gcm_fragment(&KEY, &SALT, n.to_be_bytes(), 23, 0x0303, b"tls12 gcm");
        let mut want = vec![23, 3, 3];
        want.extend_from_slice(&u16::try_from(frag.len()).unwrap().to_be_bytes());
        want.extend(frag);
        assert_eq!(w, want, "seq {n}");
        assert_eq!(rx.read(&want).unwrap().0.data, b"tls12 gcm");
    }
}

// ---- length limits ------------------------------------------------------------------------------------------------

#[test]
fn dtls_record_length_limits() {
    // Plaintext epoch: 2^14 passes, 2^14 + 1 is refused (RFC 6347 section 4.1 length, RFC 5246 section 6.2.1).
    let mut rx = DtlsReceiver::new();
    let r = rx.open_datagram(&record(22, 0xfefd, 0, 0, &vec![0u8; 1 << 14]));
    assert_eq!(r.records.len(), 1);
    let r = rx.open_datagram(&record(22, 0xfefd, 0, 1, &vec![0u8; (1 << 14) + 1]));
    assert_eq!(r.discarded, vec![DiscardReason::Overflow]);
    // Protected epoch: 2^14 + 2048 octets of fragment still reach the tag check, one more octet does not
    // (RFC 5246 section 6.2.3: the length MUST NOT exceed 2^14 + 2048).
    let mut rx = rx_gcm(&KEY, &SALT);
    let r = rx.open_datagram(&record(23, 0xfefd, 1, 0, &vec![0u8; (1 << 14) + 2048]));
    assert_eq!(r.discarded, vec![DiscardReason::AuthenticationFailed]);
    let r = rx.open_datagram(&record(23, 0xfefd, 1, 1, &vec![0u8; (1 << 14) + 2049]));
    assert_eq!(r.discarded, vec![DiscardReason::Overflow]);
    // The sender never exceeds 2^14 of plaintext, and the AEAD expansion of the suites is 24 and 16 octets.
    let mut tx = DtlsSender::new();
    assert!(matches!(
        tx.write(
            0,
            ContentType::Handshake,
            &vec![0u8; (1 << 14) + 1],
            &mut Vec::new()
        ),
        Err(Error::TooLong(_))
    ));
    tx.advance_epoch(&gcm_keys(&KEY, &SALT)).unwrap();
    let mut out = Vec::new();
    tx.write(
        1,
        ContentType::ApplicationData,
        &vec![7u8; 1 << 14],
        &mut out,
    )
    .unwrap();
    assert_eq!(out.len(), 13 + (1 << 14) + 8 + 16);
    // A maximum-size protected record from the sender is accepted by the receiver.
    let mut rx = rx_gcm(&KEY, &SALT);
    assert_eq!(rx.open_datagram(&out).records.len(), 1);
}

#[test]
fn dtls_rejects_zero_length_non_application_records_and_plaintext_application_data() {
    let mut rx = DtlsReceiver::new();
    let r = rx.open_datagram(&record(22, 0xfefd, 0, 0, &[]));
    assert_eq!(r.discarded, vec![DiscardReason::Malformed]);
    let r = rx.open_datagram(&record(23, 0xfefd, 0, 1, b"x"));
    assert_eq!(
        r.discarded,
        vec![DiscardReason::Malformed],
        "application data in epoch 0"
    );
    // Header-level rubbish: a record cut short, a TLS-looking version, an undefined type: all discarded.
    let r = rx.open_datagram(&[22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9, 0, 5, 1]);
    assert_eq!(r.discarded, vec![DiscardReason::Malformed]);
    let r = rx.open_datagram(&record(22, 0x0303, 0, 2, b"x"));
    assert_eq!(r.discarded, vec![DiscardReason::Malformed]);
}

// ---- replay window -----------------------------------------------------------------------------------------------

#[test]
fn replay_window_edges_and_authentication_before_advance() {
    let mut rx = rx_gcm(&KEY, &SALT);
    let rec = |seq: u64| {
        let f = gcm_fragment(&KEY, &SALT, seq64(1, seq), 23, 0xfefd, b"p");
        record(23, 0xfefd, 1, seq, &f)
    };
    assert_eq!(rx.open_datagram(&rec(100)).records.len(), 1);
    // 64 is the default and preferred size (RFC 6347 section 4.1.2.6): 100 - 63 = 37 is the left edge.
    assert_eq!(rx.window(1).unwrap().size(), 64);
    assert_eq!(
        rx.open_datagram(&rec(37)).records.len(),
        1,
        "left edge of the window"
    );
    assert_eq!(
        rx.open_datagram(&rec(36)).discarded,
        vec![DiscardReason::TooOld]
    );
    assert_eq!(
        rx.open_datagram(&rec(37)).discarded,
        vec![DiscardReason::Replay]
    );
    assert_eq!(
        rx.open_datagram(&rec(100)).discarded,
        vec![DiscardReason::Replay]
    );
    // A forged record far to the right must not move the window (the window is updated only if the MAC
    // verification succeeds).
    let mut forged = rec(5000);
    let n = forged.len();
    forged[n - 1] ^= 1;
    assert_eq!(
        rx.open_datagram(&forged).discarded,
        vec![DiscardReason::AuthenticationFailed]
    );
    assert_eq!(rx.window(1).unwrap().highest(), Some(100));
    assert_eq!(rx.open_datagram(&rec(101)).records.len(), 1);
    // The genuine record with the forged one's number authenticates later, and slides the window.
    assert_eq!(rx.open_datagram(&rec(5000)).records.len(), 1);
    assert_eq!(
        rx.open_datagram(&rec(101)).discarded,
        vec![DiscardReason::TooOld]
    );
    // The largest uint48 value is a valid sequence number.
    assert_eq!(rx.open_datagram(&rec((1 << 48) - 1)).records.len(), 1);
}

#[test]
fn replay_window_matches_a_model_for_shuffled_input() {
    // The reviewer's model: remember every authenticated number; a number is accepted when it is above the highest,
    // or not older than size - 1 below it and not seen. 32 is the RFC's minimum size; the crate's smallest is 64.
    assert!(ReplayWindow::with_size(63).is_err());
    for size in [64usize, 100, 128] {
        let mut w = ReplayWindow::with_size(size).unwrap();
        let mut seen = std::collections::BTreeSet::new();
        let mut hi: Option<u64> = None;
        let mut x = 12345u64;
        for _ in 0..4000 {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let s = (hi.unwrap_or(0) + (x >> 33) % 150).saturating_sub(70);
            let model = match hi {
                Some(h) if s > h => ReplayCheck::Fresh,
                Some(h) if h - s >= size as u64 => ReplayCheck::TooOld,
                Some(_) if seen.contains(&s) => ReplayCheck::Duplicate,
                _ => ReplayCheck::Fresh,
            };
            assert_eq!(w.check(s), model, "size {size} seq {s} highest {hi:?}");
            if model == ReplayCheck::Fresh {
                w.mark(s);
                seen.insert(s);
                hi = Some(hi.map_or(s, |h| h.max(s)));
            }
        }
    }
}

// ---- epochs ------------------------------------------------------------------------------------------------------

#[test]
fn epoch_rules_old_epoch_until_retired_future_epoch_discarded() {
    let mut rx = DtlsReceiver::new();
    let fut = {
        let f = gcm_fragment(&KEY, &SALT, seq64(1, 0), 23, 0xfefd, b"early");
        record(23, 0xfefd, 1, 0, &f)
    };
    // Records of an epoch whose keys are not installed yet are dropped, and say so (RFC 6347 section 4.1: MAY).
    assert_eq!(
        rx.open_datagram(&fut).discarded,
        vec![DiscardReason::FutureEpoch]
    );
    rx.advance_epoch(&gcm_keys(&KEY, &SALT)).unwrap();
    assert_eq!(
        rx.open_datagram(&fut).records.len(),
        1,
        "the dropped record can be repeated"
    );
    // The previous epoch is still accepted until the engine retires it (MUST until the handshake completes).
    assert_eq!(
        rx.open_datagram(&record(22, 0xfefd, 0, 7, b"old"))
            .records
            .len(),
        1
    );
    // The sequence number space is per epoch: epoch 0 sequence 7 and epoch 1 sequence 7 are both new.
    let f = gcm_fragment(&KEY, &SALT, seq64(1, 7), 23, 0xfefd, b"new");
    assert_eq!(
        rx.open_datagram(&record(23, 0xfefd, 1, 7, &f))
            .records
            .len(),
        1
    );
    rx.retire_epochs_before(1);
    assert_eq!(
        rx.open_datagram(&record(22, 0xfefd, 0, 8, b"old"))
            .discarded,
        vec![DiscardReason::StaleEpoch]
    );
}

#[test]
fn epoch_never_wraps() {
    let keys = gcm_keys(&KEY, &SALT);
    let mut tx = DtlsSender::new();
    let mut rx = DtlsReceiver::new();
    for _ in 0..65_535 {
        tx.advance_epoch(&keys).unwrap();
        rx.advance_epoch(&keys).unwrap();
    }
    assert_eq!(tx.current_epoch(), 0xffff);
    assert!(matches!(tx.advance_epoch(&keys), Err(Error::TooLong(_))));
    assert!(matches!(rx.advance_epoch(&keys), Err(Error::TooLong(_))));
    assert_eq!(
        tx.current_epoch(),
        0xffff,
        "a refused advance changes nothing"
    );
}

/// RFC 6347 section 4.1.2.6 updates the window only after the MAC verified, and its right edge is the highest
/// *validated* sequence number. Epoch 0 validates nothing, so its window never moves: one forged plaintext record
/// with a huge sequence number cannot make the genuine ones `TooOld` (this test was the pin of the old, sliding
/// behaviour, reversed when the ROADMAP row closed; `docs/notes/review-dtls.md` finding 1). A repeated record number
/// is delivered, flagged `repeat`, so the engine can tell a network duplicate from a retransmission; duplicate
/// handshake data is absorbed by the reassembler. In epoch 1 the window still refuses a duplicate.
#[test]
fn epoch0_window_does_not_slide_on_unauthenticated_records() {
    let mut rx = DtlsReceiver::new();
    let forged = rx.open_datagram(&record(22, 0xfefd, 0, 1u64 << 40, b"forged"));
    assert_eq!(
        forged.records.len(),
        1,
        "nothing is authenticated: it is delivered"
    );
    assert!(!forged.records[0].repeat);
    assert_eq!(
        rx.window(0).unwrap().highest(),
        None,
        "the window did not move"
    );
    for seq in [1u64, 0, 2, 63, 64, 65, 5000] {
        let r = rx.open_datagram(&record(22, 0xfefd, 0, seq, b"genuine"));
        assert_eq!(
            r.records.len(),
            1,
            "genuine record {seq}: {:?}",
            r.discarded
        );
    }
    // The same number again is delivered and flagged.
    let r = rx.open_datagram(&record(22, 0xfefd, 0, 1, b"genuine"));
    assert_eq!((r.records.len(), r.records[0].repeat), (1, true));
    // The hint is bounded: 64 numbers are remembered, older ones are forgotten (and delivered, unflagged).
    for seq in 100..200u64 {
        let _ = rx.open_datagram(&record(22, 0xfefd, 0, seq, b"x"));
    }
    let r = rx.open_datagram(&record(22, 0xfefd, 0, 100, b"x"));
    assert!(!r.records[0].repeat);
    let r = rx.open_datagram(&record(22, 0xfefd, 0, 199, b"x"));
    assert!(r.records[0].repeat);
}

// ---- CBC with HMAC, RFC 5246 6.2.3.2 --------------------------------------------------------------------------------

const MACK: [u8; 32] = [0x5a; 32];
const AESK: [u8; 16] = [0x77; 16];

fn cbc_keys() -> Tls12WriteKeys {
    Tls12WriteKeys::new(
        Tls12Protection::AesCbcHmac {
            aes_key_len: 16,
            mac: MacAlg::Sha256,
        },
        &MACK,
        &AESK,
        &[],
    )
    .unwrap()
}

fn cbc_rx() -> DtlsReceiver {
    let mut rx = DtlsReceiver::new();
    rx.advance_epoch(&cbc_keys()).unwrap();
    rx
}

/// The content length that makes `content + 32 + pad + 1` a multiple of 16.
fn aligned_content_len(pad: usize) -> usize {
    (16 - (32 + pad + 1) % 16) % 16
}

#[test]
fn cbc_record_every_legal_padding_length_up_to_255_is_accepted() {
    // RFC 5246 section 6.2.3.2: padding MAY be any length up to 255 that aligns the record to the block size.
    // The sender writes the minimal padding; a peer may not.
    let mut rx = cbc_rx();
    let mut seq = 0u64;
    for pad in 0..=255usize {
        let content = vec![0x61u8; aligned_content_len(pad)];
        let frag = cbc_fragment(
            &MACK,
            &AESK,
            [pad as u8; 16],
            seq64(1, seq),
            23,
            0xfefd,
            &content,
            pad,
            None,
        );
        let r = rx.open_datagram(&record(23, 0xfefd, 1, seq, &frag));
        assert_eq!(r.records.len(), 1, "padding {pad}: {:?}", r.discarded);
        assert_eq!(r.records[0].data, content, "padding {pad}");
        seq += 1;
    }
    // And a long content with maximum padding (so the MAC candidate positions are all 'inside' the record).
    let content = vec![0x62u8; 1008 + aligned_content_len(255)];
    let frag = cbc_fragment(
        &MACK,
        &AESK,
        [9; 16],
        seq64(1, seq),
        23,
        0xfefd,
        &content,
        255,
        None,
    );
    assert_eq!(
        rx.open_datagram(&record(23, 0xfefd, 1, seq, &frag)).records[0].data,
        content
    );
}

#[test]
fn cbc_record_any_bad_padding_octet_is_refused_and_the_window_does_not_move() {
    let mut rx = cbc_rx();
    let mut seq = 0u64;
    for pad in 0..=255usize {
        let full = matches!(pad, 0 | 1 | 15 | 16 | 17 | 254 | 255);
        let positions: Vec<usize> = if full {
            (0..=pad).collect()
        } else {
            vec![0, 1, pad / 2 + 1, pad]
        };
        let content = vec![0x61u8; aligned_content_len(pad)];
        for j in positions {
            let bad = cbc_fragment(
                &MACK,
                &AESK,
                [3; 16],
                seq64(1, seq),
                23,
                0xfefd,
                &content,
                pad,
                Some(j),
            );
            let r = rx.open_datagram(&record(23, 0xfefd, 1, seq, &bad));
            assert_eq!(
                r.discarded,
                vec![DiscardReason::AuthenticationFailed],
                "padding {pad}, octet {j} from the end flipped"
            );
        }
        // The same sequence number with a good record is still fresh: the failures did not advance the window.
        let good = cbc_fragment(
            &MACK,
            &AESK,
            [3; 16],
            seq64(1, seq),
            23,
            0xfefd,
            &content,
            pad,
            None,
        );
        assert_eq!(
            rx.open_datagram(&record(23, 0xfefd, 1, seq, &good))
                .records
                .len(),
            1,
            "padding {pad}"
        );
        seq += 1;
    }
}

#[test]
fn cbc_record_mac_covers_epoch_sequence_type_version_and_length() {
    let content = vec![0x61u8; aligned_content_len(3)];
    let mac_ok = |epoch_seq: [u8; 8], ct: u8, ver: u16| {
        let f = cbc_fragment(&MACK, &AESK, [1; 16], epoch_seq, ct, ver, &content, 3, None);
        cbc_rx()
            .open_datagram(&record(23, 0xfefd, 1, 5, &f))
            .records
            .len()
            == 1
    };
    assert!(mac_ok(seq64(1, 5), 23, 0xfefd));
    assert!(
        !mac_ok(5u64.to_be_bytes(), 23, 0xfefd),
        "sequence without the epoch"
    );
    assert!(!mac_ok(seq64(1, 6), 23, 0xfefd));
    assert!(!mac_ok(seq64(1, 5), 22, 0xfefd));
    assert!(
        !mac_ok(seq64(1, 5), 23, 0x0303),
        "RFC 6347 section 4.1.2.1: the on-the-wire version {{254,253}}"
    );
}

#[test]
fn cbc_padding_verdict_agrees_with_a_straightforward_reference() {
    // `cbc::check_tls12_padding` against the obvious loop, for every claimed length and tampered position over many
    // record sizes, including the shortest (n = mac_len + 1) and ones shorter than 255 + mac_len + 1.
    for mac_len in [20usize, 32, 48] {
        for n in (mac_len + 1..mac_len + 300)
            .step_by(3)
            .chain([mac_len + 256, mac_len + 257, 400])
        {
            for claim in 0..=255usize {
                for tamper in [
                    None,
                    Some(0usize),
                    Some(1),
                    Some(claim.saturating_sub(1)),
                    Some(claim),
                ] {
                    let mut plain = vec![0xc3u8; n];
                    plain[n - 1] = u8::try_from(claim).unwrap();
                    for i in 0..claim.min(n - 1) {
                        plain[n - 2 - i] = claim as u8;
                    }
                    if let Some(t) = tamper {
                        if t >= 1 && t <= claim && t < n {
                            plain[n - 1 - t] ^= 0x10;
                        }
                    }
                    let max_pad = n - 1 - mac_len;
                    let reference_valid =
                        claim <= max_pad && (0..claim).all(|i| plain[n - 2 - i] == claim as u8);
                    let got = cbc::check_tls12_padding(&plain, mac_len);
                    assert_eq!(
                        got.valid, reference_valid,
                        "mac {mac_len} n {n} claim {claim} tamper {tamper:?}"
                    );
                    assert_eq!(got.padding_len, if reference_valid { claim } else { 0 });
                }
            }
        }
    }
}

// ---- TLS 1.3 records, RFC 9846 5.2 to 5.5, 7.1 to 7.3 --------------------------------------------------------------

/// `HKDF-Expand-Label(secret, label, "", length)` for `length <= Hash.length` (one HMAC block), RFC 9846 section 7.1
/// with RFC 5869 expand: `T(1) = HMAC(PRK, info || 0x01)`.
fn expand_label(sha384: bool, secret: &[u8], label: &str, length: usize) -> Vec<u8> {
    let full = format!("tls13 {label}");
    let mut info = u16::try_from(length).unwrap().to_be_bytes().to_vec();
    info.push(u8::try_from(full.len()).unwrap());
    info.extend_from_slice(full.as_bytes());
    info.push(0); // empty context
    let t1 = if sha384 {
        let mut m = Hmac::<Sha384>::new(secret);
        m.update(&info);
        m.update(&[1]);
        m.finalize().as_bytes().to_vec()
    } else {
        let mut m = Hmac::<Sha256>::new(secret);
        m.update(&info);
        m.update(&[1]);
        m.finalize().as_bytes().to_vec()
    };
    t1[..length].to_vec()
}

struct Suite13 {
    suite: Tls13Suite,
    key_len: usize,
    sha384: bool,
    chacha: bool,
}

const SUITES13: [Suite13; 3] = [
    Suite13 {
        suite: Tls13Suite::Aes128GcmSha256,
        key_len: 16,
        sha384: false,
        chacha: false,
    },
    Suite13 {
        suite: Tls13Suite::Aes256GcmSha384,
        key_len: 32,
        sha384: true,
        chacha: false,
    },
    Suite13 {
        suite: Tls13Suite::ChaCha20Poly1305Sha256,
        key_len: 32,
        sha384: false,
        chacha: true,
    },
];

/// The reviewer's TLS 1.3 record: AEAD of `content || type || zeros(pad)`, header as additional data, nonce = IV XOR
/// the left-padded sequence number.
fn record13(s: &Suite13, secret: &[u8], seq: u64, ct: u8, content: &[u8], pad: usize) -> Vec<u8> {
    let key = expand_label(s.sha384, secret, "key", s.key_len);
    let iv = expand_label(s.sha384, secret, "iv", 12);
    let mut nonce = iv.clone();
    for (i, b) in seq.to_be_bytes().iter().enumerate() {
        nonce[4 + i] ^= b;
    }
    let mut inner = content.to_vec();
    inner.push(ct);
    inner.extend(std::iter::repeat_n(0u8, pad));
    let total = inner.len() + 16;
    let aad = [23, 3, 3, (total >> 8) as u8, total as u8];
    let aead: Box<dyn Aead> = match (s.chacha, s.key_len) {
        (true, _) => Box::new(ChaCha20Poly1305::new(&key).unwrap()),
        (false, 16) => Box::new(Aes128Gcm::new(&key).unwrap()),
        _ => Box::new(Aes256Gcm::new(&key).unwrap()),
    };
    let body = seal_with(&*aead, &nonce, &aad, &inner);
    let mut r = aad.to_vec();
    r.extend(body);
    r
}

#[test]
fn tls13_record_nonce_aad_and_inner_plaintext_are_the_reviewers_construction() {
    for s in &SUITES13 {
        let secret = vec![0x5cu8; s.suite.hash_len()];
        let mut tx = Tls13Sender::new();
        tx.install(s.suite, &secret).unwrap();
        let mut rx = Tls13Receiver::new();
        rx.install(s.suite, &secret).unwrap();
        for seq in 0..3u64 {
            let mut out = Vec::new();
            tx.write(ContentType::ApplicationData, b"app", &mut out)
                .unwrap();
            assert_eq!(
                out,
                record13(s, &secret, seq, 23, b"app", 0),
                "{:?} seq {seq}",
                s.suite
            );
            let got = rx.read(&out).unwrap().0.unwrap();
            assert_eq!(
                (got.content_type, got.data.as_slice()),
                (ContentType::ApplicationData, &b"app"[..])
            );
        }
        // Handshake content type is only inside; the outer type is always 23 (RFC 9846 section 5.2).
        let mut out = Vec::new();
        tx.write(ContentType::Handshake, &[24, 0, 0, 1, 0], &mut out)
            .unwrap();
        assert_eq!(out, record13(s, &secret, 3, 22, &[24, 0, 0, 1, 0], 0));
        assert_eq!(out[0], 23);
    }
}

#[test]
fn tls13_padding_is_zeros_scanned_from_the_end_and_bounded() {
    let s = &SUITES13[0];
    let secret = [0x5cu8; 32];
    let mut rx = Tls13Receiver::new();
    rx.install(s.suite, &secret).unwrap();
    // Padding after the type is stripped (RFC 9846 section 5.4).
    let got = rx
        .read(&record13(s, &secret, 0, 23, b"padded", 40))
        .unwrap()
        .0
        .unwrap();
    assert_eq!(got.data, b"padded");
    // The sender's padded record is the same construction.
    let mut tx = Tls13Sender::new();
    tx.install(s.suite, &secret).unwrap();
    let mut out = Vec::new();
    tx.write_padded(ContentType::ApplicationData, b"padded", 40, &mut out)
        .unwrap();
    assert_eq!(out, record13(s, &secret, 0, 23, b"padded", 40));
    // An inner plaintext of zeros only has no content type: unexpected_message.
    let mut rx2 = Tls13Receiver::new();
    rx2.install(s.suite, &secret).unwrap();
    let all_zero = {
        // content = [] and type byte 0 is what `record13` writes for ct = 0.
        record13(s, &secret, 0, 0, b"", 5)
    };
    assert!(matches!(
        rx2.read(&all_zero),
        Err(Error::Alert(tlskit::Alert::UnexpectedMessage))
    ));
    // A zero-length handshake or alert is refused; zero-length application data is fine.
    for (ct, ok) in [(22u8, false), (21, false), (23, true)] {
        let mut r = Tls13Receiver::new();
        r.install(s.suite, &secret).unwrap();
        let res = r.read(&record13(s, &secret, 0, ct, b"", 0));
        assert_eq!(res.is_ok(), ok, "type {ct}");
    }
    // Content may not exceed 2^14, padding does not extend that; the sender refuses to exceed 2^14 + 1 inner octets.
    let mut tx = Tls13Sender::new();
    tx.install(s.suite, &secret).unwrap();
    assert!(matches!(
        tx.write_padded(
            ContentType::ApplicationData,
            &vec![1u8; 1 << 14],
            1,
            &mut Vec::new()
        ),
        Err(Error::TooLong(_))
    ));
    let mut out = Vec::new();
    tx.write(ContentType::ApplicationData, &vec![1u8; 1 << 14], &mut out)
        .unwrap();
    assert_eq!(out.len(), 5 + (1 << 14) + 1 + 16);
}

#[test]
fn tls13_ciphertext_limit_is_2_pow_14_plus_256() {
    let secret = [0x5cu8; 32];
    let s = &SUITES13[0];
    let mk = |len: usize| {
        let mut r = vec![23, 3, 3, (len >> 8) as u8, len as u8];
        r.extend(vec![0u8; len]);
        r
    };
    let mut rx = Tls13Receiver::new();
    rx.install(s.suite, &secret).unwrap();
    assert!(matches!(
        rx.read(&mk((1 << 14) + 256)),
        Err(Error::Alert(tlskit::Alert::BadRecordMac))
    ));
    let mut rx = Tls13Receiver::new();
    rx.install(s.suite, &secret).unwrap();
    assert!(matches!(
        rx.read(&mk((1 << 14) + 257)),
        Err(Error::Alert(tlskit::Alert::RecordOverflow))
    ));
    // Plaintext records are limited to 2^14.
    let mut rx = Tls13Receiver::new();
    assert!(matches!(
        rx.read(&[22, 3, 3, 0x40, 0x01]),
        Err(Error::Alert(tlskit::Alert::RecordOverflow))
    ));
}

#[test]
fn tls13_key_update_derives_the_next_secret_with_traffic_upd() {
    for s in &SUITES13 {
        let n = s.suite.hash_len();
        let secret0 = vec![0x6du8; n];
        // RFC 9846 section 7.2: secret_N+1 = HKDF-Expand-Label(secret_N, "traffic upd", "", Hash.length).
        let secret1 = expand_label(s.sha384, &secret0, "traffic upd", n);
        let secret2 = expand_label(s.sha384, &secret1, "traffic upd", n);
        let mut tx = Tls13Sender::new();
        tx.install(s.suite, &secret0).unwrap();
        let mut rx = Tls13Receiver::new();
        rx.install(s.suite, &secret0).unwrap();
        let mut out = Vec::new();
        tx.write(ContentType::ApplicationData, b"gen0", &mut out)
            .unwrap();
        assert_eq!(out, record13(s, &secret0, 0, 23, b"gen0", 0));
        rx.read(&out).unwrap();
        tx.key_update().unwrap();
        rx.key_update().unwrap();
        assert_eq!(
            tx.next_sequence(),
            0,
            "the sequence number restarts at zero (section 5.3)"
        );
        let mut out = Vec::new();
        tx.write(ContentType::ApplicationData, b"gen1", &mut out)
            .unwrap();
        assert_eq!(
            out,
            record13(s, &secret1, 0, 23, b"gen1", 0),
            "{:?}",
            s.suite
        );
        assert_eq!(rx.read(&out).unwrap().0.unwrap().data, b"gen1");
        tx.key_update().unwrap();
        let mut out = Vec::new();
        tx.write(ContentType::ApplicationData, b"gen2", &mut out)
            .unwrap();
        assert_eq!(
            out,
            record13(s, &secret2, 0, 23, b"gen2", 0),
            "second generation derives from the first"
        );
        // A record under the old key is refused after the receiver updated.
        let mut rx2 = Tls13Receiver::new();
        rx2.install(s.suite, &secret0).unwrap();
        rx2.key_update().unwrap();
        assert!(rx2.read(&record13(s, &secret0, 0, 23, b"old", 0)).is_err());
    }
}

// ---- the client on the wire -----------------------------------------------------------------------------------------

struct Rec {
    ct: u8,
    version: u16,
    epoch: u16,
    seq: u64,
    frag: Vec<u8>,
}

/// The reviewer's datagram parser: records back to back (RFC 6347 section 4.1.1).
fn records(d: &[u8]) -> Vec<Rec> {
    let mut v = Vec::new();
    let mut i = 0;
    while i < d.len() {
        let len = usize::from(u16::from_be_bytes([d[i + 11], d[i + 12]]));
        let mut s = [0u8; 8];
        s[2..].copy_from_slice(&d[i + 5..i + 11]);
        v.push(Rec {
            ct: d[i],
            version: u16::from_be_bytes([d[i + 1], d[i + 2]]),
            epoch: u16::from_be_bytes([d[i + 3], d[i + 4]]),
            seq: u64::from_be_bytes(s),
            frag: d[i + 13..i + 13 + len].to_vec(),
        });
        i += 13 + len;
    }
    assert_eq!(i, d.len(), "records fill the datagram exactly");
    v
}

/// One handshake fragment as the reviewer parses it: (type, length, message_seq, offset, fragment).
fn hs_fragments(payload: &[u8]) -> Vec<(u8, u32, u16, u32, Vec<u8>)> {
    let mut v = Vec::new();
    let mut i = 0;
    while i < payload.len() {
        let h = &payload[i..i + 12];
        let u24 = |a: &[u8]| (u32::from(a[0]) << 16) | (u32::from(a[1]) << 8) | u32::from(a[2]);
        let (len, off, flen) = (u24(&h[1..4]), u24(&h[6..9]), u24(&h[9..12]) as usize);
        v.push((
            h[0],
            len,
            u16::from_be_bytes([h[4], h[5]]),
            off,
            payload[i + 12..i + 12 + flen].to_vec(),
        ));
        i += 12 + flen;
    }
    v
}

/// The reviewer's handshake message in the form the Finished hash covers (RFC 6347 section 4.2.6).
fn transcript_form(t: u8, message_seq: u16, body: &[u8]) -> Vec<u8> {
    let l = body.len();
    let mut m = vec![t, (l >> 16) as u8, (l >> 8) as u8, l as u8];
    m.extend_from_slice(&message_seq.to_be_bytes());
    m.extend_from_slice(&[0, 0, 0]); // fragment_offset
    m.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]); // fragment_length
    m.extend_from_slice(body);
    m
}

fn new_client(now: u64) -> Client<t12::TestAuth> {
    Client::new(
        dtls_config(0xc02b, P256, 1200),
        t12::random(1),
        t12::TestAuth::default(),
        now,
    )
    .unwrap()
}

fn drain(c: &mut Client<t12::TestAuth>) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    while let Some(d) = c.poll_transmit() {
        v.push(d);
    }
    v
}

/// A ClientHello body split as the reviewer reads RFC 6347 section 4.2.1: (version, random, session_id, cookie, rest).
fn split_client_hello(b: &[u8]) -> (u16, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let version = u16::from_be_bytes([b[0], b[1]]);
    let random = b[2..34].to_vec();
    let sl = usize::from(b[34]);
    let sid = b[35..35 + sl].to_vec();
    let cl = usize::from(b[35 + sl]);
    let cookie = b[36 + sl..36 + sl + cl].to_vec();
    (version, random, sid, cookie, b[36 + sl + cl..].to_vec())
}

fn hvr_datagram(record_seq: u64, message_seq: u16, cookie: &[u8]) -> Vec<u8> {
    // Version {254,255} as RFC 6347 section 4.2.1 recommends servers use in the HelloVerifyRequest.
    let mut body = vec![0xfe, 0xff, u8::try_from(cookie.len()).unwrap()];
    body.extend_from_slice(cookie);
    let mut m = transcript_form(3, message_seq, &body);
    m.truncate(m.len());
    record(22, 0xfefd, 0, record_seq, &m)
}

#[test]
fn first_client_hello_wire_layout() {
    let mut c = new_client(0);
    let d = drain(&mut c);
    assert_eq!(d.len(), 1);
    let r = records(&d[0]);
    assert_eq!(r.len(), 1);
    assert_eq!((r[0].ct, r[0].epoch, r[0].seq), (22, 0, 0));
    assert!(
        r[0].version == 0xfefd || r[0].version == 0xfeff,
        "{:#x}",
        r[0].version
    );
    let f = hs_fragments(&r[0].frag);
    assert_eq!(f.len(), 1);
    let (t, len, mseq, off, body) = &f[0];
    // msg_type, message_seq 0 for the first message, an unfragmented message is offset 0 and fragment_length = length.
    assert_eq!((*t, *mseq, *off), (1, 0, 0));
    assert_eq!(*len as usize, body.len());
    let (ver, random, _sid, cookie, _) = split_client_hello(body);
    assert_eq!(ver, 0xfefd);
    assert_eq!(random.len(), 32);
    assert!(cookie.is_empty(), "no cookie in the first ClientHello");
}

#[test]
fn hello_verify_request_retry_repeats_the_parameters_and_numbers_the_messages() {
    let mut c = new_client(0);
    let first = drain(&mut c);
    let (_, _, _, _, ch1) = hs_fragments(&records(&first[0])[0].frag).remove(0);
    let one = split_client_hello(&ch1);
    c.handle_datagram(10, &hvr_datagram(0, 0, &[0xab; 20]))
        .unwrap();
    let second = drain(&mut c);
    assert_eq!(second.len(), 1);
    let r2 = &records(&second[0])[0];
    assert_eq!(
        (r2.epoch, r2.seq),
        (0, 1),
        "a new record: the sequence number moved on"
    );
    let f2 = hs_fragments(&r2.frag).remove(0);
    assert_eq!(
        (f2.0, f2.2, f2.3),
        (1, 1, 0),
        "the retry is message_seq 1 (RFC 6347 section 4.2.2)"
    );
    let two = split_client_hello(&f2.4);
    assert_eq!(two.3, vec![0xab; 20], "the cookie is echoed");
    // RFC 6347 section 4.2.1: the same version, random, session_id, cipher_suites and compression_methods.
    assert_eq!((&two.0, &two.1, &two.2), (&one.0, &one.1, &one.2));
    assert_eq!(
        two.4, one.4,
        "cipher_suites, compression_methods and extensions repeat"
    );
    // A second HelloVerifyRequest (numbered from the ClientHello's message_seq, as the erratum 5186 reads it, i.e. 1)
    // with another cookie: the third ClientHello carries the new cookie and message_seq 2.
    c.handle_datagram(20, &hvr_datagram(1, 1, &[0xcd; 8]))
        .unwrap();
    let third = drain(&mut c);
    let r3 = &records(&third[0])[0];
    assert_eq!(r3.seq, 2);
    let f3 = hs_fragments(&r3.frag).remove(0);
    assert_eq!(f3.2, 2);
    assert_eq!(split_client_hello(&f3.4).3, vec![0xcd; 8]);
    // A stateless server may number each HelloVerifyRequest 0 again: also taken as a new request.
    c.handle_datagram(30, &hvr_datagram(2, 0, &[0xef; 4]))
        .unwrap();
    let fourth = drain(&mut c);
    assert_eq!(hs_fragments(&records(&fourth[0])[0].frag)[0].2, 3);
    assert_eq!(
        split_client_hello(&hs_fragments(&records(&fourth[0])[0].frag)[0].4).3,
        vec![0xef; 4]
    );
}

#[test]
fn retransmission_schedule_is_one_second_doubling_to_the_ceiling() {
    // RFC 6347 section 4.2.4.1: initial timer 1 s, doubled at each retransmission, up to no less than 60 s.
    let mut c = new_client(100);
    let first = drain(&mut c);
    let (_, _, m0, _, body0) = hs_fragments(&records(&first[0])[0].frag).remove(0);
    let mut t = 100u64;
    let mut interval = 1000u64;
    let mut expected_seq = 1u64;
    assert_eq!(c.next_deadline(), Some(t + interval));
    for n in 1..=10 {
        t += interval;
        c.handle_timeout(t - 1).unwrap();
        assert!(
            drain(&mut c).is_empty(),
            "no retransmission before the deadline (n = {n})"
        );
        c.handle_timeout(t).unwrap();
        let d = drain(&mut c);
        assert_eq!(d.len(), 1, "retransmission {n}");
        let r = &records(&d[0])[0];
        assert_eq!(r.seq, expected_seq, "a retransmission is a new record");
        let f = hs_fragments(&r.frag).remove(0);
        assert_eq!(
            (f.2, &f.4),
            (m0, &body0),
            "same message_seq and same message"
        );
        expected_seq += 1;
        interval = (interval * 2).min(60_000);
        assert_eq!(
            c.next_deadline(),
            Some(t + interval),
            "after retransmission {n}"
        );
    }
    // The 11th expiry: the budget is spent (a policy of this crate; the RFC fixes none).
    t += interval;
    assert!(c.handle_timeout(t).is_err());
}

#[test]
fn full_handshake_wire_invariants_and_independent_finished_verification() {
    let mut p = Pair::new(0xc02b, P256, 1200, 1);
    let mut from_server: Vec<Vec<u8>> = Vec::new();
    for _ in 0..64 {
        let a = p.client_out();
        p.to_server(&a);
        let b = p.server.take_output();
        from_server.extend(b.iter().cloned());
        p.to_client(&b);
        if a.is_empty() && b.is_empty() {
            break;
        }
    }
    assert!(
        p.client.is_established(),
        "{:?} {:?}",
        p.client_error,
        p.server.log
    );
    assert!(p.server.log.is_empty(), "{:?}", p.server.log);

    // Gather epoch-0 handshake messages by (direction, message_seq), reassembling with the reviewer's own copy loop.
    use std::collections::BTreeMap;
    let reassemble = |ds: &[Vec<u8>]| {
        let mut m: BTreeMap<u16, (u8, Vec<u8>, Vec<bool>)> = BTreeMap::new();
        for d in ds {
            for r in records(d) {
                if r.ct == 22 && r.epoch == 0 {
                    for (t, len, ms, off, body) in hs_fragments(&r.frag) {
                        let e = m.entry(ms).or_insert((
                            t,
                            vec![0; len as usize],
                            vec![false; len as usize],
                        ));
                        e.1[off as usize..off as usize + body.len()].copy_from_slice(&body);
                        for k in off as usize..off as usize + body.len() {
                            e.2[k] = true;
                        }
                    }
                }
            }
        }
        m.into_iter()
            .map(|(k, (t, b, got))| {
                assert!(got.iter().all(|x| *x), "message {k} complete");
                (k, (t, b))
            })
            .collect::<BTreeMap<_, _>>()
    };
    let cl = reassemble(&p.sent);
    let sv = reassemble(&from_server);
    // Client: ClientHello 0, ClientHello (cookie) 1, ClientKeyExchange 2; the server numbers HelloVerifyRequest 0,
    // ServerHello 1 .. ServerHelloDone, as in RFC 6347 section 4.2.2's example.
    assert_eq!(cl.keys().copied().collect::<Vec<_>>(), vec![0, 1, 2]);
    assert_eq!((cl[&0].0, cl[&1].0, cl[&2].0), (1, 1, 16));
    assert_eq!(sv[&0].0, 3);
    assert_eq!(sv[&1].0, 2);
    let last_srv = *sv.keys().last().unwrap();
    assert_eq!(sv[&last_srv].0, 14, "ServerHelloDone last");

    // The Finished hash: ClientHello 1 (the one with the cookie), then the server's messages after the
    // HelloVerifyRequest, then the ClientKeyExchange; every message in the 12-octet DTLS form.
    let mut transcript = transcript_form(cl[&1].0, 1, &cl[&1].1);
    for k in 1..=last_srv {
        transcript.extend(transcript_form(sv[&k].0, k, &sv[&k].1));
    }
    transcript.extend(transcript_form(cl[&2].0, 2, &cl[&2].1));
    let master = p.server.inner.master.clone();
    assert_eq!(master.len(), 48);
    let kb = t12::tls_prf(
        false,
        &master,
        b"key expansion",
        &[
            p.server.inner.random.as_slice(),
            p.server.inner.client_random.as_slice(),
        ]
        .concat(),
        40,
    );
    let (ckey, skey, civ, siv) = (&kb[0..16], &kb[16..32], &kb[32..36], &kb[36..40]);
    let open_finished = |ds: &[Vec<u8>], key: &[u8], iv: &[u8]| {
        let mut found = Vec::new();
        for d in ds {
            for r in records(d) {
                if r.epoch == 1 && r.ct == 22 {
                    let (explicit, ct_and_tag) = r.frag.split_at(8);
                    let pt_len = ct_and_tag.len() - 16;
                    let mut nonce = iv.to_vec();
                    nonce.extend_from_slice(explicit);
                    let mut buf = ct_and_tag.to_vec();
                    let aad = aead_aad(seq64(r.epoch, r.seq), 22, r.version, pt_len);
                    Aes128Gcm::new(key)
                        .unwrap()
                        .open(&nonce, &aad, &mut buf)
                        .expect("Finished record decrypts");
                    buf.truncate(pt_len);
                    found.push((r.seq, buf));
                }
            }
        }
        found
    };
    let cfin = open_finished(&p.sent, ckey, civ);
    assert!(!cfin.is_empty());
    assert_eq!(
        cfin[0].0, 0,
        "the first record of epoch 1 has sequence number 0"
    );
    let fr = hs_fragments(&cfin[0].1).remove(0);
    assert_eq!(
        (fr.0, fr.1, fr.2, fr.3),
        (20, 12, 3, 0),
        "Finished: length 12, message_seq 3 (after CKE 2)"
    );
    let want = t12::tls_prf(
        false,
        &master,
        b"client finished",
        &t12::hash_by(false, &transcript),
        12,
    );
    assert_eq!(
        fr.4, want,
        "client verify_data over the reviewer's transcript"
    );
    // The same transcript with the first ClientHello and the HelloVerifyRequest would not match (the rule has teeth).
    let mut wrong = transcript_form(cl[&0].0, 0, &cl[&0].1);
    wrong.extend(transcript_form(sv[&0].0, 0, &sv[&0].1));
    wrong.extend(&transcript);
    let bad = t12::tls_prf(
        false,
        &master,
        b"client finished",
        &t12::hash_by(false, &wrong),
        12,
    );
    assert_ne!(fr.4, bad);
    // And with the header of an unfragmented single-fragment form but message_seq 0 for the second ClientHello.
    let mut seq0 = transcript.clone();
    seq0[4..6].copy_from_slice(&0u16.to_be_bytes());
    let bad = t12::tls_prf(
        false,
        &master,
        b"client finished",
        &t12::hash_by(false, &seq0),
        12,
    );
    assert_ne!(fr.4, bad, "message_seq is part of the hash");

    // The server's Finished covers the client's Finished too.
    let sfin = open_finished(&from_server, skey, siv);
    let sf = hs_fragments(&sfin[0].1).remove(0);
    let mut t2 = transcript.clone();
    t2.extend(transcript_form(20, 3, &fr.4));
    let want = t12::tls_prf(
        false,
        &master,
        b"server finished",
        &t12::hash_by(false, &t2),
        12,
    );
    assert_eq!((sf.0, sf.2), (20, last_srv + 1));
    assert_eq!(sf.4, want);
}

#[test]
fn flight_5_keeps_the_epochs_when_it_is_retransmitted() {
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let flight4 = p.to_flight4();
    // Deliver flight 4 but not the answer: flight 6 never exists, so the client's flight 5 is retransmitted.
    p.to_client(&flight4);
    let f5 = p.client_out();
    let before: Vec<Rec> = f5.iter().flat_map(|d| records(d)).collect();
    let ccs: Vec<&Rec> = before.iter().filter(|r| r.ct == 20).collect();
    assert_eq!(ccs.len(), 1);
    assert_eq!(
        (ccs[0].epoch, ccs[0].frag.as_slice()),
        (0, &[1u8][..]),
        "ChangeCipherSpec is in the old epoch"
    );
    let fin: Vec<&Rec> = before
        .iter()
        .filter(|r| r.ct == 22 && r.epoch == 1)
        .collect();
    assert_eq!(fin.len(), 1);
    assert_eq!(fin[0].seq, 0);
    // CCS comes after the ClientKeyExchange and before the Finished in the datagram order (one flight).
    let order: Vec<(u8, u16)> = before.iter().map(|r| (r.ct, r.epoch)).collect();
    let ccs_at = order.iter().position(|x| x.0 == 20).unwrap();
    let fin_at = order.iter().position(|x| x.1 == 1).unwrap();
    assert!(ccs_at < fin_at);
    let when = p.client.next_deadline().unwrap();
    p.client.handle_timeout(when).unwrap();
    let again: Vec<Rec> = p.client_out().iter().flat_map(|d| records(d)).collect();
    // The same payloads in the same epochs, with fresh sequence numbers; the Finished is still epoch 1, not epoch 2.
    assert_eq!(again.len(), before.len());
    for (a, b) in again.iter().zip(&before) {
        assert_eq!((a.ct, a.epoch), (b.ct, b.epoch));
        assert!(a.seq > b.seq || a.epoch != b.epoch || a.ct != b.ct || a.seq != b.seq);
    }
    assert!(again.iter().filter(|r| r.epoch == 1).all(|r| r.seq == 1));
    assert!(again.iter().filter(|r| r.epoch == 0).all(|r| r.seq >= 3));
    let hs_before: Vec<_> = before
        .iter()
        .filter(|r| r.ct == 22 && r.epoch == 0)
        .flat_map(|r| hs_fragments(&r.frag))
        .collect();
    let hs_again: Vec<_> = again
        .iter()
        .filter(|r| r.ct == 22 && r.epoch == 0)
        .flat_map(|r| hs_fragments(&r.frag))
        .collect();
    assert_eq!(hs_before, hs_again, "same messages, same message_seq");
}

// ---- known gaps: the first test of each [open] row in ROADMAP.md ----------------------------------------------------

/// RFC 6347 section 4.1.2.6 moves the window only after authentication; epoch 0 has no authentication, so one forged
/// plaintext record far to the right must not make the genuine ones `TooOld`.
#[test]
fn known_defect_epoch0_window_is_poisoned_by_one_unauthenticated_record() {
    let mut rx = DtlsReceiver::new();
    let _ = rx.open_datagram(&record(22, 0xfefd, 0, 1u64 << 40, b"forged"));
    let r = rx.open_datagram(&record(22, 0xfefd, 0, 1, b"genuine"));
    assert_eq!(
        r.records.len(),
        1,
        "genuine record refused: {:?}",
        r.discarded
    );
}

/// RFC 6347 section 4.1.1.1: when repeated retransmissions get no response, subsequent ones SHOULD back off to a
/// smaller record size, fragmenting the message again. A path that drops client datagrams over 100 octets (the
/// `ClientHello` is a few hundred) is crossed after the back-off; the floor `Config::min_pmtu` is never passed.
#[test]
fn known_gap_retransmissions_back_off_to_smaller_records() {
    let cfg = |pmtu: usize, min_pmtu: usize| {
        let mut c = dtls_config(0xc02b, P256, pmtu);
        c.min_pmtu = min_pmtu;
        c
    };
    let make = |c: tlskit::dtls::Config, net: NetConfig| {
        let mut server = DtlsServer::new(0xc02b, P256);
        server.set_pmtu(1200);
        Sim::new(client_with(c, 3), server, net, 9)
    };
    let black_hole = || NetConfig {
        latency_ms: 10,
        drop_client_datagrams_over: Some(100),
        ..NetConfig::default()
    };

    // 1. Back-off to 75 octets crosses the 100-octet path; the handshake completes.
    let mut s = make(cfg(1200, 64), black_hole());
    s.run_handshake();
    assert!(
        s.client.is_established(),
        "{:?} {:?}",
        s.client_error,
        s.server.log
    );
    assert!(s.client.current_pmtu() <= 100 && s.client.current_pmtu() >= 64);
    // The size steps down at the third, fifth, seventh and ninth retransmission (see 6.): the original and the
    // first eight retransmissions are the whole 131-octet ClientHello (it fits 1200, 600, 300 and 150), the tenth
    // transmission is the first cut into fragments.
    let sizes: Vec<usize> = s
        .log
        .iter()
        .filter(|(d, _, _)| *d == Dir::ClientToServer)
        .map(|(_, b, _)| b.len())
        .collect();
    assert!(
        sizes[0] > 100,
        "the ClientHello does not fit the path: {}",
        sizes[0]
    );
    assert!(sizes[..9].iter().all(|&n| n == sizes[0]), "{sizes:?}");
    assert!(
        sizes[9] < sizes[0],
        "the ninth retransmission is cut: {sizes:?}"
    );
    assert!(sizes.iter().all(|&n| n <= 1200));

    // 2. The floor holds: min_pmtu 600 stops the back-off there, the path stays a black hole and the handshake
    //    ends when the retransmission budget is spent.
    let mut s = make(cfg(1200, 600), black_hole());
    s.run_handshake();
    assert!(!s.client.is_established());
    assert_eq!(s.client.current_pmtu(), 600);
    assert!(matches!(&s.client_error, Some(Error::Invalid(m)) if m.contains("budget")));
    assert!(
        s.log
            .iter()
            .filter(|(d, _, _)| *d == Dir::ClientToServer)
            .all(|(_, b, _)| b.len() <= 1200)
    );
    // 3. A floor at or above the starting size turns the back-off off.
    let mut s = make(cfg(1200, 1200), black_hole());
    s.run_handshake();
    assert_eq!(s.client.current_pmtu(), 1200);
    assert!(!s.client.is_established());

    // 4. An answered flight changes nothing: on a clean path the size stays at the configured value.
    let mut s = make(
        cfg(1200, 64),
        NetConfig {
            latency_ms: 10,
            ..NetConfig::default()
        },
    );
    s.run_handshake();
    assert!(s.client.is_established(), "{:?}", s.client_error);
    assert_eq!(s.client.current_pmtu(), 1200);

    // 6. The schedule: the size in force after each of the ten timer-driven retransmissions, with and without a
    //    floor in the way. N = 2 unanswered retransmissions, then halving at the 3rd, 5th, 7th and 9th.
    for (floor, want) in [
        (
            64usize,
            [1200usize, 1200, 600, 600, 300, 300, 150, 150, 75, 75],
        ),
        (200, [1200, 1200, 600, 600, 300, 300, 200, 200, 200, 200]),
    ] {
        let mut c = client_with(cfg(1200, floor), 4);
        let mut seen = Vec::new();
        let mut now = 0;
        while let Some(t) = c.next_deadline() {
            now = t;
            if c.handle_timeout(now).is_err() {
                break;
            }
            let sent = c.take_datagrams();
            assert!(sent.iter().all(|d| d.len() <= c.current_pmtu()));
            seen.push(c.current_pmtu());
        }
        let _ = now;
        assert_eq!(seen[..10], want, "floor {floor}");
    }

    // 5. min_pmtu under the DTLS minimum is refused.
    let mut c = cfg(1200, 64);
    c.min_pmtu = tlskit::dtls::MIN_PMTU - 1;
    assert!(Client::new(c, t12::random(1), t12::TestAuth::default(), 0).is_err());
}

/// The black-box half of the equal-work row: for SHA-1, SHA-256 and SHA-384 the success path succeeds and every
/// failure path (bad MAC, a flipped octet at every position of a padding of 255 including the farthest one, an
/// oversized claim of every value the record cannot hold, the shortest record) gives the one and the same refusal
/// with the replay window unmoved. The work counting itself needs an instrumented hash and sits in the library's
/// unit test `record_tls12::tests::cbc_work_does_not_depend_on_the_padding` (octets absorbed, finalisations and
/// padding positions scanned, equal for every class, per hash and record length; four mutants shown to fail it,
/// `docs/notes/review-dtls.md`).
#[test]
fn known_gap_cbc_equal_work_covers_success_sha1_sha384_and_oversized_claims() {
    fn run<H: tlskit::hash::Hash>(mac: MacAlg, key_len: usize) {
        let mac_key = vec![0x5au8; key_len];
        let aes_key = [0x77u8; 16];
        let keys = Tls12WriteKeys::new(
            Tls12Protection::AesCbcHmac {
                aes_key_len: 16,
                mac,
            },
            &mac_key,
            &aes_key,
            &[],
        )
        .unwrap();
        let mut rx = DtlsReceiver::new();
        rx.advance_epoch(&keys).unwrap();
        let mut seq = 0u64;
        // content || MAC || padding || padding_length, `tamper(plain)` before encryption; None to leave it.
        let mut build = |content_len: usize, pad: usize, tamper: &dyn Fn(&mut Vec<u8>)| {
            let content = vec![0x61u8; content_len];
            let mut m = Hmac::<H>::new(&mac_key);
            m.update(&seq64(1, seq));
            m.update(&[23]);
            m.update(&0xfefdu16.to_be_bytes());
            m.update(&u16::try_from(content_len).unwrap().to_be_bytes());
            m.update(&content);
            let mut plain = content;
            plain.extend_from_slice(m.finalize().as_bytes());
            plain.extend(std::iter::repeat_n(u8::try_from(pad).unwrap(), pad + 1));
            assert_eq!(plain.len() % 16, 0, "test bug: padding does not align");
            tamper(&mut plain);
            let iv = [seq as u8; 16];
            cbc::encrypt_in_place(&Aes::new(&aes_key).unwrap(), &iv, &mut plain).unwrap();
            let mut f = iv.to_vec();
            f.extend(plain);
            let r = record(23, 0xfefd, 1, seq, &f);
            seq += 1;
            r
        };
        let open = |rx: &mut DtlsReceiver, r: Vec<u8>| rx.open_datagram(&r);
        let align = |pad: usize| (16 - (key_len + pad + 1) % 16) % 16;
        let refused = |out: tlskit::record::DatagramOutput, what: &str| {
            assert_eq!(
                out.discarded,
                vec![DiscardReason::AuthenticationFailed],
                "{what}"
            );
            assert!(out.records.is_empty(), "{what}");
        };
        // The success path, at padding 0, 1 and the maximum 255, and the shortest legal record.
        for pad in [0usize, 1, 255] {
            let r = build(align(pad), pad, &|_| {});
            assert_eq!(open(&mut rx, r).records.len(), 1, "valid padding {pad}");
        }
        // The shortest legal record: one block holding the MAC (rounded up) and the padding_length octet.
        let body = (key_len + 1).div_ceil(16) * 16;
        let r = build(body - key_len - 1, 0, &|_| {});
        assert_eq!(open(&mut rx, r).records.len(), 1, "shortest record");
        // Bad MAC at the maximum padding.
        let r = build(align(255), 255, &|p| p[0] ^= 1);
        refused(open(&mut rx, r), "bad MAC, padding 255");
        // A flipped octet at every position of a padding of 255 (octet j from the end; 0 is the length octet),
        // the farthest one (j = 255) included.
        for j in 0..=255usize {
            let r = build(align(255), 255, &move |p| {
                let n = p.len();
                p[n - 1 - j] ^= 0x01;
            });
            refused(
                open(&mut rx, r),
                &format!("{mac:?}: padding 255, octet {j} flipped"),
            );
        }
        // A claimed padding the record cannot hold: the shortest record, every claim above its room.
        for claim in (body - key_len)..=255usize {
            let r = build(body - key_len - 1, 0, &move |p| {
                let n = p.len();
                p[n - 1] = u8::try_from(claim).unwrap();
            });
            refused(
                open(&mut rx, r),
                &format!("{mac:?}: oversized claim {claim}"),
            );
        }
        // None of that moved the window.
        assert_eq!(rx.window(1).unwrap().highest(), Some(3));
    }
    run::<tlskit::sha1::Sha1>(MacAlg::Sha1, 20);
    run::<Sha256>(MacAlg::Sha256, 32);
    run::<Sha384>(MacAlg::Sha384, 48);
}
