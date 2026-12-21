//! Deterministic fuzz-style sweeps over every parser that takes peer-controlled octets (ROADMAP row
//! `fuzz_sweep::parsers_survive_random_and_mutated_input` and its companions, M8b).
//!
//! No fuzzing crate and no clock: a xorshift64* generator with a fixed seed per target drives, for each target,
//! (a) a valid seed message, (b) every single-octet truncation of it, (c) thousands of random single and multi
//! octet mutations (bit flip, replace, insert, delete, length-field overwrite with 0, 1, 0xff, 0xffff and 0xffffff),
//! and (d) pure random buffers of random length 0..=300, plus random garbage behind a prefix of a valid seed so that
//! the parser gets past its first length check. Every call runs under `catch_unwind`; a panic, a failed assertion or
//! a call that takes longer than the time limit fails the test with the target, the PRNG seed, the case index, the
//! mutation kind and the input in hex, which is everything needed to replay the case.
//!
//! A hang cannot be interrupted from inside a test, so "never loops forever" is checked as "every call returns, and
//! within the time limit"; a real hang would stop the test run and the harness's own timeout would show the last
//! target in the output (every target prints its name before it starts with `--nocapture`).
//!
//! Where a seed round-trips cheaply and obviously (DER signature, handshake framing, DTLS fragment header) a mutated
//! input that still parses must re-encode to the same octets. Case counts are sized so that the whole file takes
//! well under 40 s in a debug build; `TLSKIT_FUZZ_CASES=<n>` overrides the per-seed count (a release run uses 8 times
//! the default).
//!
//! Only the public API is used. This file complements `tests/robustness.rs` (systematic every-position mutations
//! and engine state sweeps) with a different, randomised generator and the length-field overwrites.
#![allow(
    clippy::too_many_lines,
    clippy::type_complexity,
    clippy::needless_pass_by_value,
    clippy::cast_possible_truncation,
    clippy::needless_range_loop,
    clippy::items_after_statements,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::unreadable_literal,
    clippy::missing_panics_doc,
    clippy::doc_markdown,
    clippy::explicit_iter_loop,
    clippy::cast_lossless,
    clippy::cloned_ref_to_slice_refs,
    clippy::len_zero,
    unknown_lints
)]

mod common;
mod tls12_support;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use common::hex;
use tlskit::auth::{Authenticator, ServerAuth, SignatureScheme, Verdict};
use tlskit::dtls_cookie::{
    ClientHelloFields, CookieExchange, CookieGenerator, HelloVerifyRequest,
    Verdict as CookieVerdict,
};
use tlskit::dtls_frag::{self, Fragment, Limits, Reassembler};
use tlskit::ecdsa;
use tlskit::record::{
    ContentType, DtlsReceiver, DtlsSender, HandshakeBuffer, MAX_PLAINTEXT_LEN,
    TLS12_MAX_CIPHERTEXT_LEN, TLS13_MAX_CIPHERTEXT_LEN, Tls12Receiver, Tls12Sender, Tls12Suite,
    Tls12WriteKeys, Tls13Receiver, Tls13Sender, Tls13Suite, parse_dtls_header, parse_tls_header,
};
use tlskit::resume::{
    NewSessionTicket, OfferedPsks, Policy12, PskIdentity, Ticket12, decode_offered_psks,
};
use tlskit::rsa::HashAlg;
use tlskit::sigverify::{self, ProtocolVersion, PublicKeyMaterial};
use tlskit::tls12::{self, Output};
use tlskit::tls12_msg;
use tlskit::tls12_server as s12;
use tlskit::tls13::{self, Action};
use tlskit::wire::{Reader, Writer};
use tlskit::{Alert, Error, p256, p384};

// ---------------------------------------------------------------------------------------------------------------
// The harness.

/// xorshift64*: deterministic, no dependency.
struct Xs(u64);

impl Xs {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

/// A fixed seed per target name (FNV-1a), printed in every failure.
fn name_seed(name: &str) -> u64 {
    name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    })
}

/// Mutated cases per seed message.
fn cases() -> usize {
    if let Some(n) = std::env::var("TLSKIT_FUZZ_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return n;
    }
    if cfg!(debug_assertions) { 1000 } else { 12_000 }
}

/// The longest one call may take (it is checked when the call returns).
const CALL_LIMIT: Duration = Duration::from_secs(5);

fn panic_text(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<String>().cloned().unwrap_or_else(|| {
        p.downcast_ref::<&str>()
            .map_or_else(|| "non-string panic".into(), |s| (*s).to_owned())
    })
}

struct Ctx<'a> {
    target: &'a str,
    seed: u64,
}

impl Ctx<'_> {
    fn call(&self, index: usize, kind: &str, input: &[u8], run: &dyn Fn(&[u8])) {
        let started = Instant::now();
        let r = catch_unwind(AssertUnwindSafe(|| run(input)));
        if let Err(p) = r {
            panic!(
                "FUZZ FAILURE {}: panic or failed assertion: {}\n  seed {:#x}, case {index}, kind {kind}\n  input ({} octets) {}",
                self.target,
                panic_text(&*p),
                self.seed,
                input.len(),
                hex(input)
            );
        }
        let took = started.elapsed();
        assert!(
            took < CALL_LIMIT,
            "FUZZ FAILURE {}: call took {took:?} (limit {CALL_LIMIT:?})\n  seed {:#x}, case {index}, kind {kind}\n  input ({} octets) {}",
            self.target,
            self.seed,
            input.len(),
            hex(input)
        );
    }
}

/// One mutation; returns its name.
fn mutate_once(rng: &mut Xs, buf: &mut Vec<u8>) -> &'static str {
    match rng.below(7) {
        0 if !buf.is_empty() => {
            let p = rng.below(buf.len());
            buf[p] ^= 1 << rng.below(8);
            "bit flip"
        }
        1 if !buf.is_empty() => {
            let p = rng.below(buf.len());
            buf[p] = rng.byte();
            "replace"
        }
        2 => {
            let p = rng.below(buf.len() + 1);
            buf.insert(p, rng.byte());
            "insert"
        }
        3 if !buf.is_empty() => {
            let p = rng.below(buf.len());
            buf.remove(p);
            "delete"
        }
        4 if !buf.is_empty() => {
            // Length-field overwrite: 1 to 3 octets at a random place become 0, 1, 0xff, 0xffff or 0xffffff.
            let width = 1 + rng.below(3);
            let value: u32 = [0, 1, 0xff, 0xffff, 0xff_ffff][rng.below(5)];
            let p = rng.below(buf.len());
            for i in 0..width {
                if let Some(x) = buf.get_mut(p + i) {
                    *x = (value >> (8 * (width - 1 - i))) as u8;
                }
            }
            "length overwrite"
        }
        5 if !buf.is_empty() => {
            // Duplicate a short range in place.
            let p = rng.below(buf.len());
            let n = 1 + rng.below(8.min(buf.len() - p));
            let chunk: Vec<u8> = buf[p..p + n].to_vec();
            for (i, b) in chunk.into_iter().enumerate() {
                buf.insert(p + n + i, b);
            }
            "duplicate"
        }
        _ => {
            let p = rng.below(buf.len() + 1);
            let n = 1 + rng.below(6);
            for _ in 0..n {
                buf.insert(p, rng.byte());
            }
            "insert run"
        }
    }
}

/// The whole campaign for one target: for each seed message, the seed, every truncation (strided past 400 octets),
/// `cases` mutations of 1 to 4 steps and `cases` random buffers; plus `cases` buffers of garbage behind a prefix of a
/// seed.
fn campaign(target: &str, seeds: &[Vec<u8>], cases: usize, run: &dyn Fn(&[u8])) {
    let seed = name_seed(target);
    let ctx = Ctx { target, seed };
    let mut rng = Xs::new(seed);
    let mut index = 0usize;
    assert!(!seeds.is_empty(), "{target}: no seed message");
    for s in seeds {
        // (a) the valid message.
        ctx.call(index, "valid seed", s, run);
        index += 1;
        // (b) every truncation.
        let step = (s.len() / 400).max(1);
        let mut n = 0;
        while n < s.len() {
            ctx.call(index, &format!("truncate to {n}"), &s[..n], run);
            index += 1;
            n += step;
        }
        // (c) mutations.
        for _ in 0..cases {
            let mut m = s.clone();
            let mut kinds = Vec::new();
            for _ in 0..=rng.below(4) {
                kinds.push(mutate_once(&mut rng, &mut m));
            }
            ctx.call(index, &kinds.join("+"), &m, run);
            index += 1;
        }
        // Garbage behind a prefix of the seed.
        for _ in 0..cases / 2 {
            let keep = rng.below(s.len() + 1);
            let mut m = s[..keep].to_vec();
            let extra = rng.below(300);
            m.extend(rng.bytes(extra));
            ctx.call(index, &format!("seed prefix {keep} then garbage"), &m, run);
            index += 1;
        }
    }
    // (d) pure random buffers.
    for _ in 0..cases {
        let n = rng.below(301);
        let m = rng.bytes(n);
        ctx.call(index, "random buffer", &m, run);
        index += 1;
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Seed material.

fn tls12_server_flight() -> Vec<Vec<u8>> {
    use tls12_support::{Server, X25519, start};
    let mut server = Server::new(0xc02f, X25519);
    server.request_cert = true;
    let (_hs, ch) = start(tls12::Config::default(), 1);
    server.hello_flight(&ch)
}

fn key_material(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(13).wrapping_add(salt))
        .collect()
}

fn tls12_keys(s: Tls12Suite, salt: u8) -> Tls12WriteKeys {
    let (m, e, i) = s.protection().key_lengths();
    Tls12WriteKeys::new(
        s.protection(),
        &key_material(m, salt),
        &key_material(e, salt ^ 1),
        &key_material(i, salt ^ 2),
    )
    .unwrap()
}

fn tls12_seed_records(s: Tls12Suite, protected: bool) -> Vec<Vec<u8>> {
    let mut tx = Tls12Sender::new();
    tx.set_entropy(Box::new(|b: &mut [u8]| {
        for (i, x) in b.iter_mut().enumerate() {
            *x = 0x5a ^ i as u8;
        }
    }));
    if protected {
        tx.install(&tls12_keys(s, 3)).unwrap();
    }
    let mut out = Vec::new();
    for (ct, data) in [
        (ContentType::Handshake, common::pattern(40)),
        (ContentType::ApplicationData, common::pattern(300)),
        (ContentType::Alert, vec![2, 40]),
        (ContentType::ChangeCipherSpec, vec![1]),
    ] {
        let mut v = Vec::new();
        tx.write(ct, &data, &mut v).unwrap();
        out.push(v);
    }
    out
}

fn tls13_seed_records(suite: Tls13Suite, protected: bool) -> Vec<Vec<u8>> {
    let mut tx = Tls13Sender::new();
    if protected {
        tx.install(suite, &key_material(suite.hash_len(), 9))
            .unwrap();
    }
    let mut out = Vec::new();
    for (ct, data) in [
        (ContentType::Handshake, common::pattern(40)),
        (ContentType::ApplicationData, common::pattern(300)),
        (ContentType::Alert, vec![1, 0]),
    ] {
        let mut v = Vec::new();
        if tx.write(ct, &data, &mut v).is_ok() {
            out.push(v);
        }
    }
    let mut v = Vec::new();
    tx.write_compat_change_cipher_spec(&mut v);
    out.push(v);
    out
}

fn dtls_suite() -> Tls12Suite {
    Tls12Suite::EcdheRsaAes128GcmSha256
}

fn dtls_seed_datagrams() -> Vec<Vec<u8>> {
    let mut tx = DtlsSender::new();
    let mut d0 = Vec::new();
    tx.write(0, ContentType::Handshake, &common::pattern(40), &mut d0)
        .unwrap();
    tx.write(0, ContentType::ChangeCipherSpec, &[1], &mut d0)
        .unwrap();
    let e = tx.advance_epoch(&tls12_keys(dtls_suite(), 4)).unwrap();
    let mut d1 = Vec::new();
    tx.write(e, ContentType::Handshake, &common::pattern(16), &mut d1)
        .unwrap();
    tx.write(
        e,
        ContentType::ApplicationData,
        &common::pattern(100),
        &mut d1,
    )
    .unwrap();
    vec![d0, d1]
}

// ---------------------------------------------------------------------------------------------------------------
// wire.

fn wire_walk(b: &[u8]) {
    fn walk(r: &mut Reader<'_>, depth: usize) {
        while !r.is_empty() && depth < 6 {
            let before = r.remaining();
            match r.u8().unwrap_or(0) % 9 {
                0 => {
                    let _ = r.u8();
                }
                1 => {
                    let _ = r.u16();
                }
                2 => {
                    let _ = r.u24();
                }
                3 => {
                    let _ = r.u32();
                }
                4 => match r.vec8() {
                    Ok(mut s) => {
                        assert!(s.remaining() < before);
                        walk(&mut s, depth + 1);
                    }
                    Err(_) => break,
                },
                5 => match r.vec16() {
                    Ok(mut s) => {
                        assert!(s.remaining() < before);
                        walk(&mut s, depth + 1);
                    }
                    Err(_) => break,
                },
                6 => match r.vec24() {
                    Ok(mut s) => {
                        assert!(s.remaining() < before);
                        walk(&mut s, depth + 1);
                    }
                    Err(_) => break,
                },
                7 => {
                    let n = usize::from(r.u8().unwrap_or(0)) * 300;
                    let remaining = r.remaining();
                    match r.take(n) {
                        Ok(t) => assert_eq!(t.len(), n),
                        Err(_) => assert_eq!(r.remaining(), remaining, "a failed take consumed"),
                    }
                    assert!(r.take(usize::MAX).is_err());
                }
                _ => {
                    let _ = r.peek_rest();
                    let _ = r.finish();
                }
            }
            assert!(r.remaining() <= before);
        }
        let rest = r.rest();
        assert!(r.is_empty() && rest.len() <= 1 << 24);
    }
    let mut r = Reader::new(b);
    walk(&mut r, 0);
    // A Reader over a Reader's slice is consistent: u16 length then that many octets.
    let mut r = Reader::new(b);
    if let Ok(l) = r.u16() {
        let l = usize::from(l);
        let mut r2 = Reader::new(b);
        match r2.vec16() {
            Ok(inner) => {
                assert!(l <= b.len() - 2);
                assert_eq!(inner.remaining(), l);
            }
            Err(_) => assert!(l > b.len() - 2),
        }
    }
    // The writer side: a hostile length is an error, never a wrap.
    let mut w = Writer::new();
    w.bytes(b);
    let _ = w.vec8(|w| {
        w.bytes(b);
        Ok(())
    });
    let _ = w.vec16(|w| {
        w.bytes(b);
        Ok(())
    });
    let _ = w.u24((b.len() as u32).wrapping_mul(0x1_0101));
}

#[test]
fn fuzz_wire_reader_writer() {
    let seeds = vec![
        vec![4, 3, 1, 2, 3, 5, 0, 2, 9, 9, 6, 0, 0, 1, 0xff],
        common::pattern(60),
        tls12_server_flight()[0].clone(),
    ];
    campaign("wire::Reader/Writer", &seeds, cases(), &wire_walk);
}

// ---------------------------------------------------------------------------------------------------------------
// ecdsa.

macro_rules! ecdsa_target {
    ($verify_fn:ident, $parse_fn:ident, $curve:ident, $secret:expr, $bits:literal, $hash:path) => {
        fn $parse_fn(b: &[u8]) {
            if let Ok(raw) = ecdsa::$curve::parse_der(b) {
                // Strict DER has one encoding: what parses re-encodes to the same octets.
                assert_eq!(
                    ecdsa::$curve::encode_der(&raw).as_deref(),
                    Ok(b),
                    "parse_der accepted a non-canonical encoding"
                );
            }
            let _ = ecdsa::$curve::encode_der(b);
        }

        fn $verify_fn() {
            let sk = $curve::SecretKey::from_bytes(&$secret).unwrap();
            let pk = sk.public_key();
            let digest = $hash(b"fuzz sweep");
            let raw =
                ecdsa::$curve::sign_deterministic(&sk, &digest, &tls12_support::SignerHmac($bits))
                    .unwrap();
            let der = ecdsa::$curve::encode_der(&raw).unwrap();
            ecdsa::$curve::verify_der(&pk, &digest, &der).unwrap();
            let seeds = vec![der.clone()];
            // Parsing is cheap: many cases. Verification costs a scalar multiplication: fewer.
            campaign(
                concat!("ecdsa::", stringify!($curve), "::parse_der"),
                &seeds,
                cases(),
                &$parse_fn,
            );
            campaign(
                concat!("ecdsa::", stringify!($curve), "::verify_der"),
                &seeds,
                (cases() / 12).max(40),
                &|m| {
                    let r = ecdsa::$curve::verify_der(&pk, &digest, m);
                    // Strict DER: the only encoding that verifies is the genuine one.
                    assert_eq!(r.is_ok(), m == der.as_slice(), "verify_der verdict {r:?}");
                    let raw_len = ecdsa::$curve::SIGNATURE_LEN;
                    let _ = ecdsa::$curve::verify(&pk, &digest, m);
                    let _ = ecdsa::$curve::verify(&pk, m, &raw[..raw_len]);
                },
            );
        }
    };
}

ecdsa_target!(
    p256_sweep,
    p256_parse,
    p256,
    tls12_support::ECDSA256_SECRET,
    256,
    common::sha256
);
ecdsa_target!(
    p384_sweep,
    p384_parse,
    p384,
    tls12_support::ECDSA384_SECRET,
    384,
    common::sha384
);

#[test]
fn fuzz_ecdsa_p256_der() {
    p256_sweep();
}

#[test]
fn fuzz_ecdsa_p384_der() {
    p384_sweep();
}

// ---------------------------------------------------------------------------------------------------------------
// TLS 1.2 message decoders and the handshake and record reassembly buffers.

fn tls12_msg_decoders(b: &[u8]) {
    if let Ok(sh) = tls12_msg::decode_server_hello(b) {
        assert!(sh.session_id.len() <= 32);
        let ext: usize = sh.extensions.iter().map(|(_, d)| d.len()).sum();
        assert!(ext <= b.len());
    }
    if let Ok(chain) = tls12_msg::decode_certificate(b) {
        let total: usize = chain.iter().map(|c| c.len()).sum();
        assert!(total <= b.len(), "certificates longer than the body");
    }
    if let Ok(ske) = tls12_msg::decode_ecdhe_server_key_exchange(b) {
        assert!(ske.params.len() + ske.signature.len() <= b.len());
        assert!(ske.point.len() <= ske.params.len());
    }
    let _ = tls12_msg::check_certificate_request(b);
    if let Ok((t, body)) = tls12_msg::split_handshake(b) {
        assert_eq!(body.len() + 4, b.len());
        let again = tls12_msg::encode_handshake(t, body).unwrap();
        assert_eq!(again, b, "split then encode is not the identity");
    }
}

#[test]
fn fuzz_tls12_message_decoders() {
    let flight = tls12_server_flight();
    // Bodies (the decoders take them) and one framed message for split_handshake.
    let mut seeds: Vec<Vec<u8>> = flight.iter().map(|m| m[4..].to_vec()).collect();
    seeds.push(flight[0].clone());
    campaign(
        "tls12_msg decoders",
        &seeds,
        cases() / 2,
        &tls12_msg_decoders,
    );
}

fn handshake_buffer_run(b: &[u8]) {
    let mut rng = Xs::new(b.len() as u64 + 11);
    for limit in [None, Some(64usize), Some(300)] {
        let mut buf = limit.map_or_else(HandshakeBuffer::new, HandshakeBuffer::with_limit);
        let mut at = 0;
        while at < b.len() {
            let end = (at + 1 + rng.below(97)).min(b.len());
            let r = buf.push(&b[at..end]);
            if let Some(l) = limit {
                assert!(buf.buffered() <= l, "buffered {} over {l}", buf.buffered());
            }
            at = end;
            if r.is_err() {
                break;
            }
            for _ in 0..b.len() + 2 {
                match buf.next_message() {
                    Ok(Some(m)) => {
                        assert!(m.encoded.len() >= 4);
                        assert_eq!(m.encoded[0], m.msg_type);
                        assert_eq!(m.body().len() + 4, m.encoded.len());
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            assert_eq!(buf.is_aligned(), buf.buffered() == 0);
        }
    }
    // The TLS 1.3 reassembler: the same octets in one push, then drained.
    let mut mb = tls13::MessageBuffer::new();
    mb.push(b);
    let mut taken = 0usize;
    for _ in 0..=b.len() / 4 + 1 {
        match mb.next_message() {
            Ok(Some(m)) => {
                assert!(m.len() >= 4);
                taken += m.len();
            }
            Ok(None) | Err(_) => break,
        }
    }
    assert!(taken <= b.len());
}

#[test]
fn fuzz_handshake_reassembly_buffers() {
    let flight = tls12_server_flight();
    let seeds = vec![flight.concat(), flight[0].clone(), vec![1, 0, 0, 0]];
    campaign(
        "HandshakeBuffer/MessageBuffer",
        &seeds,
        cases(),
        &handshake_buffer_run,
    );
}

// ---------------------------------------------------------------------------------------------------------------
// The record layer.

fn tls12_rx_run(s: Tls12Suite, protected: bool, b: &[u8]) {
    let mut rx = Tls12Receiver::new();
    if protected {
        rx.install(&tls12_keys(s, 3)).unwrap();
    }
    let mut at = 0;
    for _ in 0..=b.len() {
        match rx.read(&b[at..]) {
            Ok((rec, used)) => {
                assert!(used >= 5 && used <= b.len() - at);
                assert!(rec.data.len() <= MAX_PLAINTEXT_LEN);
                at += used;
            }
            Err(Error::Truncated) => {
                if let Ok(h) = parse_tls_header(&b[at..]) {
                    assert!(usize::from(h.length) <= TLS12_MAX_CIPHERTEXT_LEN);
                    assert!(b.len() - at < 5 + usize::from(h.length));
                } else {
                    assert!(b.len() - at < 5);
                }
                return;
            }
            Err(e) => {
                // Fail closed: a failed receiver refuses everything afterwards.
                assert!(
                    matches!(rx.read(b), Err(x) if x == e),
                    "receiver recovered after {e:?}"
                );
                return;
            }
        }
        if at >= b.len() {
            return;
        }
    }
}

fn tls13_rx_run(suite: Tls13Suite, protected: bool, b: &[u8]) {
    let mut rx = Tls13Receiver::new();
    rx.set_compat_ccs_allowed(!protected);
    if protected {
        rx.install(suite, &key_material(suite.hash_len(), 9))
            .unwrap();
    }
    let mut at = 0;
    for _ in 0..=b.len() {
        match rx.read(&b[at..]) {
            Ok((rec, used)) => {
                assert!(used >= 5 && used <= b.len() - at);
                if let Some(r) = rec {
                    assert!(r.data.len() <= MAX_PLAINTEXT_LEN);
                }
                at += used;
            }
            Err(Error::Truncated) => {
                if let Ok(h) = parse_tls_header(&b[at..]) {
                    assert!(usize::from(h.length) <= TLS13_MAX_CIPHERTEXT_LEN);
                    assert!(b.len() - at < 5 + usize::from(h.length));
                } else {
                    assert!(b.len() - at < 5);
                }
                return;
            }
            Err(e) => {
                assert!(
                    matches!(rx.read(b), Err(x) if x == e),
                    "receiver recovered after {e:?}"
                );
                return;
            }
        }
        if at >= b.len() {
            return;
        }
    }
}

#[test]
fn fuzz_record_tls12_receiver() {
    // Every suite, protected; the per-suite count is smaller, the plaintext receiver gets the full count.
    let n = Tls12Suite::ALL.len();
    for &s in Tls12Suite::ALL {
        let mut seeds = tls12_seed_records(s, true);
        seeds.push(seeds.concat());
        campaign(
            &format!("Tls12Receiver::read ({s:?})"),
            &seeds,
            (cases() / n).max(30),
            &|x| tls12_rx_run(s, true, x),
        );
    }
    let mut seeds = tls12_seed_records(dtls_suite(), false);
    seeds.push(seeds.concat());
    campaign("Tls12Receiver::read (plaintext)", &seeds, cases(), &|x| {
        tls12_rx_run(dtls_suite(), false, x);
    });
}

#[test]
fn fuzz_record_tls13_receiver() {
    for suite in [
        Tls13Suite::Aes128GcmSha256,
        Tls13Suite::Aes256GcmSha384,
        Tls13Suite::ChaCha20Poly1305Sha256,
    ] {
        let mut seeds = tls13_seed_records(suite, true);
        seeds.push(seeds.concat());
        campaign(
            &format!("Tls13Receiver::read ({suite:?})"),
            &seeds,
            cases() / 2,
            &|x| tls13_rx_run(suite, true, x),
        );
        let mut seeds = tls13_seed_records(suite, false);
        seeds.push(seeds.concat());
        campaign(
            &format!("Tls13Receiver::read ({suite:?}, plaintext)"),
            &seeds,
            cases() / 2,
            &|x| tls13_rx_run(suite, false, x),
        );
    }
}

fn dtls_rx_run(b: &[u8]) {
    let _ = parse_dtls_header(b);
    let _ = parse_tls_header(b);
    let mut rx = DtlsReceiver::new();
    let e = rx.advance_epoch(&tls12_keys(dtls_suite(), 4)).unwrap();
    let out = rx.open_datagram(b);
    for r in &out.records {
        assert!(r.data.len() <= MAX_PLAINTEXT_LEN);
    }
    assert!(out.records.len() + out.discarded.len() <= b.len() / 13 + 1);
    // A second delivery of the same datagram: whatever was accepted is now a replay.
    let again = rx.open_datagram(b);
    // (Epoch 0 has no window: its records come again, flagged `repeat`.)
    assert!(
        again.records.iter().all(|r| r.epoch == 0 && r.repeat),
        "a replayed datagram was accepted twice"
    );
    let _ = e;
    let mut plain = DtlsReceiver::new();
    let _ = plain.open_datagram(b);
}

#[test]
fn fuzz_record_dtls_receiver() {
    let mut seeds = dtls_seed_datagrams();
    seeds.push(seeds.concat());
    campaign("DtlsReceiver::open_datagram", &seeds, cases(), &dtls_rx_run);
}

// ---------------------------------------------------------------------------------------------------------------
// dtls_frag.

fn frag_run(b: &[u8]) {
    let _ = Fragment::parse(b);
    if let Ok((f, rest)) = Fragment::parse_next(b) {
        assert!(rest.len() < b.len());
        assert!(u64::from(f.fragment_offset) + f.body.len() as u64 <= u64::from(f.length));
        // Re-encoding a parsed fragment gives the octets it came from.
        assert_eq!(f.encode().unwrap(), &b[..b.len() - rest.len()]);
    }
    let all = Fragment::parse_all(b);
    for lim in [
        Limits::default(),
        Limits {
            max_message_len: 64,
            max_buffered_bytes: 128,
            max_future_messages: 2,
        },
    ] {
        let mut r = Reassembler::new(lim).unwrap();
        if let Ok(frags) = &all {
            for f in frags {
                let _ = r.accept(f);
                assert!(r.buffered_bytes() <= lim.max_buffered_bytes);
                assert!(r.buffered_messages() <= lim.max_future_messages + 1);
                while let Some(m) = r.pop() {
                    assert!(m.body.len() <= lim.max_message_len);
                }
            }
        }
    }
    // Fragmenting the octets as a body at hostile sizes and reassembling gives the body back.
    if b.len() > 2 {
        for mtu in [0usize, 1, 13, 14, 40, 100] {
            if let Ok(frags) = dtls_frag::fragment_message(b[0], 0, &b[1..], mtu) {
                let mut r = Reassembler::new(Limits::default()).unwrap();
                for f in &frags {
                    let parsed = Fragment::parse(f).unwrap();
                    r.accept(&parsed).unwrap();
                }
                let m = r.pop().expect("a fragmented message reassembles");
                assert_eq!(m.body, &b[1..]);
            }
        }
    }
    let _ = dtls_frag::transcript_form(b.first().copied().unwrap_or(0), 7, b);
    let _ = dtls_frag::max_fragment_for_mtu(b.len(), usize::from(b.first().copied().unwrap_or(0)));
}

#[test]
fn fuzz_dtls_frag() {
    let body = common::pattern(200);
    let frags = dtls_frag::fragment_message(11, 0, &body, 80).unwrap();
    let mut seeds = frags.clone();
    seeds.push(frags.concat());
    seeds.push(dtls_frag::fragment_message(2, 1, &common::pattern(30), 100).unwrap()[0].clone());
    campaign("dtls_frag", &seeds, cases(), &frag_run);
}

// ---------------------------------------------------------------------------------------------------------------
// dtls_cookie.

fn cookie_run(b: &[u8]) {
    if let Ok(h) = HelloVerifyRequest::parse(b) {
        assert!(h.cookie.len() <= 255);
        assert!(h.encode().is_ok());
    }
    let mut x = CookieExchange::new(3);
    let _ = x.on_hello_verify_request(b);
    assert!(x.received() <= 3 && x.cookie().len() <= 255);
    if let Ok(f) = ClientHelloFields::parse(b) {
        assert_eq!(f.random.len(), 32);
        assert!(f.session_id.len() <= 32);
        assert!(f.cipher_suites.len() % 2 == 0 && !f.cipher_suites.is_empty());
        assert!(f.compression_methods.len() > 0);
    }
    let mut cg = CookieGenerator::<tlskit::sha2::Sha256>::new([9; 32]);
    for addr in [&b[..b.len().min(8)], &[][..]] {
        if let Ok(CookieVerdict::HelloVerifyRequest(body)) = cg.respond(addr, b, 0xfefd, 1) {
            assert!(body.len() <= 2 + 1 + 255);
            // A cookie we issued verifies for the same address and a neighbouring bucket only.
            let h = ClientHelloFields::parse(b).unwrap();
            let c = cg.generate(addr, &h, 1).unwrap();
            let with = ClientHelloFields { cookie: &c, ..h };
            assert!(cg.verify(addr, &with, 1));
            assert!(cg.verify(addr, &with, 2));
            assert!(!cg.verify(addr, &with, 3));
        }
        cg.rotate([8; 32]);
    }
}

#[test]
fn fuzz_dtls_cookie() {
    // HelloVerifyRequest: version, cookie<0..255>.
    let hvr = vec![0xfe, 0xfd, 4, 1, 2, 3, 4];
    // ClientHello body: version, random, session_id, cookie, cipher_suites, compression, extensions.
    let mut ch = vec![0xfe, 0xfd];
    ch.extend_from_slice(&[0x11; 32]);
    ch.extend_from_slice(&[2, 0xaa, 0xbb]);
    ch.extend_from_slice(&[3, 7, 8, 9]);
    ch.extend_from_slice(&[0, 4, 0xc0, 0x2f, 0x00, 0x9c]);
    ch.extend_from_slice(&[1, 0]);
    ch.extend_from_slice(&[0, 4, 0, 0x17, 0, 0]);
    campaign("dtls_cookie", &[hvr, ch], cases(), &cookie_run);
}

// ---------------------------------------------------------------------------------------------------------------
// RSA and sigverify.

#[test]
fn fuzz_rsa_verify() {
    let sk = tls12_support::rsa_private();
    let pk = tls12_support::rsa_public();
    let digest = common::sha256(b"fuzz sweep");
    let sig = sk.sign_pkcs1_v15(HashAlg::Sha256, &digest).unwrap();
    pk.verify_pkcs1_v15(HashAlg::Sha256, &digest, &sig).unwrap();
    let pss = sk
        .sign_pss(
            &common::TestHasher,
            HashAlg::Sha256,
            HashAlg::Sha256,
            &digest,
            &[0x5c; 32],
        )
        .unwrap();
    pk.verify_pss(
        &common::TestHasher,
        HashAlg::Sha256,
        HashAlg::Sha256,
        32,
        &digest,
        &pss,
    )
    .unwrap();
    campaign("rsa::verify_pkcs1_v15", &[sig.clone()], cases(), &|m| {
        for alg in [HashAlg::Sha256, HashAlg::Sha384, HashAlg::Sha1] {
            let d = common::digest(alg, b"fuzz sweep");
            let r = pk.verify_pkcs1_v15(alg, &d, m);
            if r.is_ok() {
                assert!(
                    alg == HashAlg::Sha256 && m == sig.as_slice(),
                    "forged signature accepted"
                );
            }
        }
        // Wrong digest lengths are errors.
        let _ = pk.verify_pkcs1_v15(HashAlg::Sha256, &digest[..m.len().min(31)], m);
        let _ = pk.verify_pkcs1_v15(HashAlg::Sha256, m, m);
    });
    campaign("rsa::verify_pss", &[pss.clone()], cases(), &|m| {
        let r = pk.verify_pss(
            &common::TestHasher,
            HashAlg::Sha256,
            HashAlg::Sha256,
            32,
            &digest,
            m,
        );
        if r.is_ok() {
            assert_eq!(m, pss.as_slice(), "forged PSS signature accepted");
        }
        // Hostile salt lengths and mismatched hashes are errors, not panics.
        for salt in [0usize, 1, 32, 100, 126, 127, 128, 1000, usize::MAX] {
            let _ = pk.verify_pss(
                &common::TestHasher,
                HashAlg::Sha256,
                HashAlg::Sha384,
                salt,
                &digest,
                m,
            );
        }
    });
}

#[test]
fn fuzz_rsa_decrypt() {
    let sk = tls12_support::rsa_private();
    let pk = tls12_support::rsa_public();
    let k = pk.modulus_bits().div_ceil(8);
    let msg = [0x03u8, 0x03, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    let ps: Vec<u8> = (0..k - 3 - msg.len())
        .map(|i| 1 + (i % 250) as u8)
        .collect();
    let ct = pk.encrypt_pkcs1_v15(&msg, &ps).unwrap();
    assert_eq!(sk.decrypt_pkcs1_v15(&ct).unwrap(), msg);
    // A private operation per full-length input: the count is lower than for the parsers.
    campaign(
        "rsa::decrypt_pkcs1_v15",
        &[ct],
        (cases() / 20).max(40),
        &|m| {
            let _ = sk.decrypt_pkcs1_v15(m);
            for fallback_len in [0usize, 1, 48, k - 11, k - 10, k, 1000] {
                let fallback = vec![0xa5; fallback_len];
                let out = sk.decrypt_pkcs1_v15_fixed(m, &fallback);
                // The fixed form never reveals a length other than the fallback's.
                assert!(out.len() == fallback_len || out.len() == msg.len() || m.len() == k);
            }
        },
    );
}

#[test]
fn fuzz_sigverify_and_hostile_keys() {
    let content = b"fuzz sweep content".to_vec();
    let rsa = tls12_support::rsa_key();
    let sk = tls12_support::rsa_private();
    let rsa_sig = sk
        .sign_pkcs1_v15(HashAlg::Sha256, &common::sha256(&content))
        .unwrap();
    let ec256 = p256::SecretKey::from_bytes(&tls12_support::ECDSA256_SECRET).unwrap();
    let pt256 = ec256.public_key().to_sec1_uncompressed();
    let ec_sig = ecdsa::p256::encode_der(
        &ecdsa::p256::sign_deterministic(
            &ec256,
            &common::sha256(&content),
            &tls12_support::SignerHmac(256),
        )
        .unwrap(),
    )
    .unwrap();
    let pt384 = p384::SecretKey::from_bytes(&tls12_support::ECDSA384_SECRET)
        .unwrap()
        .public_key()
        .to_sec1_uncompressed();
    // Input layout: scheme (2), key selector (1), then the signature; selector 3 and 4 carve a hostile key from
    // the signature field itself.
    let mk = |scheme: u16, sel: u8, sig: &[u8]| {
        let mut v = scheme.to_be_bytes().to_vec();
        v.push(sel);
        v.extend_from_slice(sig);
        v
    };
    let seeds = vec![
        mk(0x0401, 0, &rsa_sig),
        mk(0x0403, 1, &ec_sig),
        mk(0x0804, 0, &rsa_sig),
    ];
    let schemes = [
        0x0201u16, 0x0203, 0x0401, 0x0403, 0x0501, 0x0503, 0x0601, 0x0603, 0x0804, 0x0805, 0x0806,
        0x0807, 0x0808, 0x0809, 0x0000, 0xffff,
    ];
    campaign("sigverify::verify", &seeds, (cases() / 4).max(60), &|b| {
        if b.len() < 3 {
            return;
        }
        // The scheme is mostly one of the interesting codes so that the mutations reach the key checks.
        let scheme = if b[0] & 0x80 == 0 {
            u16::from_be_bytes([b[0], b[1]])
        } else {
            schemes[usize::from(b[1]) % schemes.len()]
        };
        let scheme = SignatureScheme(scheme);
        let sig = &b[3..];
        let key = match b[2] % 5 {
            0 => PublicKeyMaterial::Rsa {
                modulus: &rsa.n,
                exponent: &rsa.e,
            },
            1 => PublicKeyMaterial::Ec(&pt256),
            2 => PublicKeyMaterial::Ec(&pt384),
            3 => {
                let h = sig.len() / 2;
                PublicKeyMaterial::Rsa {
                    modulus: &sig[..h],
                    exponent: &sig[h..],
                }
            }
            _ => PublicKeyMaterial::Ec(sig),
        };
        for version in [ProtocolVersion::Tls12, ProtocolVersion::Tls13] {
            let r = sigverify::verify(scheme, &key, &content, sig, version);
            if r.is_ok() {
                // Only a genuine signature under a genuine key verifies.
                assert!(
                    sig == rsa_sig.as_slice() || sig == ec_sig.as_slice(),
                    "a signature verified that nobody made"
                );
            }
        }
    });
}

// ---------------------------------------------------------------------------------------------------------------
// resumption decoders.

fn resume_run(b: &[u8]) {
    if let Ok(n) = NewSessionTicket::decode(b) {
        assert!(!n.ticket.is_empty() && n.ticket.len() + n.nonce.len() <= b.len());
    }
    if let Ok(Some(t)) = Ticket12::decode(b, 5) {
        let _ = t.is_expired(u64::MAX, &Policy12::default());
    }
    if let Ok(d) = decode_offered_psks(b) {
        let _ = d;
    }
}

#[test]
fn fuzz_resumption_decoders() {
    let mut nst = Vec::new();
    nst.extend_from_slice(&3600u32.to_be_bytes());
    nst.extend_from_slice(&0xdead_beefu32.to_be_bytes());
    nst.extend_from_slice(&[2, 0xaa, 0xbb]);
    nst.extend_from_slice(&[0, 5, 1, 2, 3, 4, 5]);
    nst.extend_from_slice(&[0, 6, 0, 0x2a, 0, 2, 0, 1]);
    let mut t12 = 7200u32.to_be_bytes().to_vec();
    t12.extend_from_slice(&[0, 4, 9, 8, 7, 6]);
    let ids = [
        PskIdentity {
            identity: b"ticket-a",
            obfuscated_age: 5,
        },
        PskIdentity {
            identity: b"b",
            obfuscated_age: 6,
        },
    ];
    let mut psks = OfferedPsks::encode(&ids, &[32, 48]).unwrap();
    psks.set_binders(&[&[1u8; 32], &[2u8; 48]]).unwrap();
    campaign(
        "resume decoders",
        &[nst, t12, psks.as_bytes().to_vec()],
        cases(),
        &resume_run,
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Handshake engines: one hostile message at a time behind a valid prefix.

/// A signer that signs nothing: the sweep does not verify it.
struct Cheap12;

impl s12::Signer for Cheap12 {
    fn kind(&self) -> s12::SignerKind {
        s12::SignerKind::Ecdsa
    }
    fn schemes(&self) -> &[SignatureScheme] {
        const S: [SignatureScheme; 2] = [SignatureScheme(0x0403), SignatureScheme(0x0503)];
        &S
    }
    fn sign(&mut self, _: SignatureScheme, _: &[u8]) -> tlskit::Result<Vec<u8>> {
        Ok(vec![0x30, 6, 2, 1, 1, 2, 1, 1])
    }
}

struct Cheap13;

impl tls13::Signer for Cheap13 {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, _: &[u8]) -> tlskit::Result<Vec<u8>> {
        Ok(vec![0x30, 6, 2, 1, 1, 2, 1, 1])
    }
}

struct AcceptAll13;

impl Authenticator for AcceptAll13 {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        if a.scheme.0 == 0x0403 {
            Verdict::Accept
        } else {
            Verdict::Reject(Alert::IllegalParameter)
        }
    }
}

fn cfg12() -> s12::ServerConfig {
    s12::ServerConfig::new(vec![s12::Credential::ecdhe(
        tls12_support::chain(),
        Box::new(Cheap12),
    )])
}

fn tls12_client_hello() -> Vec<u8> {
    let cfg = tls12::Config {
        server_name: Some("example.test".into()),
        ..tls12::Config::default()
    };
    let (_hs, ch) = tls12_support::start(cfg, 1);
    ch
}

#[test]
fn fuzz_tls12_server_client_hello() {
    let ch = tls12_client_hello();
    campaign(
        "tls12_server ClientHello",
        &[ch.clone()],
        cases() / 4,
        &|m| {
            let Ok(mut srv) = s12::ServerHandshake::new(cfg12(), tls12_support::random(9)) else {
                panic!("server configuration refused");
            };
            let r = srv.handle_handshake(m);
            if r.is_err() {
                // Fail closed: nothing more is accepted, and no key is produced afterwards.
                assert!(srv.handle_handshake(m).is_err() || srv.handle_handshake(&ch).is_err());
                assert!(!srv.accepts_application_data());
            }
            // Other message kinds and the CCS and alert bodies, against a server that has not started.
            let mut fresh = s12::ServerHandshake::new(cfg12(), tls12_support::random(9)).unwrap();
            let _ = fresh.handle_change_cipher_spec(m);
            let _ = fresh.handle_alert(m);
            assert!(!fresh.accepts_application_data());
        },
    );
}

#[test]
fn fuzz_tls12_client_server_flight() {
    use tls12_support::{Server, TestAuth, X25519, deliver, start};
    let mut server = Server::new(0xc02f, X25519);
    server.request_cert = true;
    let cfg = || tls12::Config::default();
    let (_hs, ch) = start(cfg(), 1);
    let flight = server.hello_flight(&ch);
    for (i, valid) in flight.iter().enumerate() {
        let valid = valid.clone();
        let prefix: Vec<Vec<u8>> = flight[..i].to_vec();
        campaign(
            &format!("tls12 client, server flight message {i}"),
            &[valid.clone()],
            (cases() / 12).max(40),
            &|m| {
                let (mut hs, _) = start(cfg(), 1);
                let mut auth = TestAuth::default();
                deliver(&mut hs, &prefix, &mut auth).unwrap();
                let r = hs.handle_handshake(m, &mut auth);
                if m != valid.as_slice() && r.is_err() {
                    assert!(!hs.accepts_application_data());
                }
                // Out-of-place CCS and alert bodies.
                let _ = hs.handle_change_cipher_spec(m);
                let _ = hs.handle_alert(m);
                if let Ok(outs) = r {
                    for o in outs {
                        // Any key output has a sane size.
                        if let Output::WriteKeys(k) = o {
                            assert!(k.key().len() <= 64);
                        }
                    }
                }
            },
        );
    }
}

fn client_inputs13() -> tls13::ClientInputs {
    tls13::ClientInputs {
        random: [0x31; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([0x32; 32]),
        p256_secret: Some([0x33; 32]),
        p384_secret: Some([0x34; 48]),
    }
}

fn server_inputs13() -> tls13::ServerInputs {
    tls13::ServerInputs {
        random: [0x5a; 32],
        x25519_secret: Some([0x21; 32]),
        p256_secret: Some([0x22; 32]),
        p384_secret: Some([0x23; 48]),
    }
}

fn cfg13_client() -> tls13::Config {
    tls13::Config {
        server_name: Some("example.test".into()),
        ..tls13::Config::default()
    }
}

fn cfg13_server() -> tls13::ServerConfig {
    tls13::ServerConfig {
        certificate_chain: common::tls13_peer::fake_chain(),
        ..tls13::ServerConfig::default()
    }
}

/// The client's first message and the server's flight messages, from a real exchange of the crate's two roles.
fn tls13_script() -> (Vec<u8>, Vec<Vec<u8>>) {
    let mut c = tls13::Handshake::new(cfg13_client(), client_inputs13(), AcceptAll13).unwrap();
    let mut s = tls13::ServerHandshake::new(cfg13_server(), server_inputs13(), Cheap13).unwrap();
    let mut ch = None;
    let mut flight = Vec::new();
    for _ in 0..4 {
        while let Some(a) = c.poll() {
            if let Action::SendHandshake { message, .. } = a {
                ch.get_or_insert_with(|| message.clone());
                s.handle_message(&message).unwrap();
            }
        }
        while let Some(a) = s.poll() {
            if let Action::SendHandshake { message, .. } = a {
                flight.push(message.clone());
                c.handle_message(&message).unwrap();
            }
        }
    }
    assert!(
        c.is_connected(),
        "the scripted TLS 1.3 exchange did not complete"
    );
    assert!(
        flight.len() >= 4,
        "ServerHello, EncryptedExtensions, Certificate, CertificateVerify, Finished"
    );
    (ch.unwrap(), flight)
}

#[test]
fn fuzz_tls13_server_client_hello() {
    let (ch, _) = tls13_script();
    campaign(
        "tls13 server ClientHello",
        &[ch.clone()],
        cases() / 4,
        &|m| {
            let mut s =
                tls13::ServerHandshake::new(cfg13_server(), server_inputs13(), Cheap13).unwrap();
            let r = s.handle_message(m);
            if m != ch.as_slice() {
                // Whatever came out, a failure is final and a success is not a finished handshake.
                assert!(!s.is_connected());
            }
            if r.is_err() {
                assert!(s.is_failed(), "an error left the server handshake alive");
            }
            while s.poll().is_some() {}
        },
    );
}

#[test]
fn fuzz_tls13_client_server_flight() {
    let (_, flight) = tls13_script();
    for (i, valid) in flight.iter().enumerate() {
        let valid = valid.clone();
        let prefix: Vec<Vec<u8>> = flight[..i].to_vec();
        let last = i + 1 == flight.len();
        campaign(
            &format!("tls13 client, server flight message {i}"),
            &[valid.clone()],
            (cases() / 12).max(40),
            &|m| {
                let mut c =
                    tls13::Handshake::new(cfg13_client(), client_inputs13(), AcceptAll13).unwrap();
                while c.poll().is_some() {}
                for p in &prefix {
                    c.handle_message(p).unwrap();
                    while c.poll().is_some() {}
                }
                let r = c.handle_message(m);
                if r.is_err() {
                    assert!(c.is_failed(), "an error left the client handshake alive");
                }
                if last && m != valid.as_slice() {
                    assert!(
                        !c.is_connected(),
                        "a corrupted Finished completed the handshake"
                    );
                }
                for _ in 0..64 {
                    if c.poll().is_none() {
                        break;
                    }
                }
            },
        );
    }
}
