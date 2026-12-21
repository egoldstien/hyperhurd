//! Panic freedom and fail-closed behaviour over the public parsing and handling surface (ROADMAP rows
//! `robustness::decoders_survive_corruption` and `robustness::engines_survive_corruption`).
//!
//! In-house, no fuzzing crate: a deterministic xorshift PRNG drives (a) systematic mutations of valid captured inputs
//! built with the crate's own encoders and the scripted servers of `tests/tls12_support` and `tests/common/tls13_peer.rs`
//! (truncate at every length, flip every bit, set every octet to 0x00 and 0xff, insert and delete an octet at every
//! position, force every 16 and 24 bit window to 0x0000/0xffff/0xffffff, swap words, append, duplicate a range) and
//! (b) random strings of random length. Every call runs under `catch_unwind` and under a time limit; a panic is reported
//! with the failing input in hex. The engines are also driven with structural mutations (delete, duplicate, swap, insert a
//! message) and must fail closed: after an error they refuse all further input, queue at most one alert, never report
//! the handshake complete and keep no secrets.
//!
//! The sweeps are sized by `cfg!(debug_assertions)`: a debug `cargo test` takes seconds, a release run does the full
//! sweep (every bit, 100 000 random inputs); `TLSKIT_ROBUSTNESS=full cargo test --test robustness` runs the full sweep
//! in a debug build too (no test is `#[ignore]`d for speed: `tests/roadmap_rows.rs` allows an ignored test only as the
//! stub of an open row). Memory is bounded by the documented caps, checked through the
//! public accessors (`HandshakeBuffer::buffered`, `Reassembler::buffered_bytes`, the output lengths); the crate forbids
//! `unsafe`, so a counting allocator is not available to a test.
//!
//! The remaining stubs belong to other rows. `secret_dependent_branches_reviewed` (the last test) is the fingerprint of `docs/notes/secret-flow.md`.
#![allow(
    dead_code,
    unused_imports,
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::format_collect,
    clippy::while_let_loop,
    clippy::manual_flatten,
    clippy::redundant_slicing,
    clippy::useless_vec,
    unknown_lints,
    clippy::cloned_ref_to_slice_refs
)]

mod common;
mod tls12_support;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use common::hex;
use tlskit::Error;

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
    fn upto(&mut self, max: usize) -> Vec<u8> {
        let n = self.below(max);
        self.bytes(n)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 24) as u8).collect()
    }
}

fn name_seed(name: &str) -> u64 {
    name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    })
}

/// How much of the sweep to run.
#[derive(Clone, Copy)]
struct Budget {
    /// Most mutated inputs per mutation kind and seed (`usize::MAX`: every position).
    per_kind: usize,
    /// Random inputs per entry point.
    random: usize,
}

const FULL: Budget = Budget {
    per_kind: usize::MAX,
    random: 100_000,
};

/// Debug builds run a spread sample (seconds); release builds, and any build with `TLSKIT_ROBUSTNESS=full`, run the
/// full sweep: every position of every mutation, 100 000 random inputs per entry point.
fn budget() -> Budget {
    let full = std::env::var("TLSKIT_ROBUSTNESS").is_ok_and(|v| v == "full");
    if full || !cfg!(debug_assertions) {
        FULL
    } else {
        Budget {
            per_kind: 32,
            random: 800,
        }
    }
}

impl Budget {
    fn div(self, n: usize) -> Self {
        Self {
            per_kind: if self.per_kind == usize::MAX {
                usize::MAX
            } else {
                (self.per_kind / n).max(8)
            },
            random: (self.random / n).max(50),
        }
    }
}

fn time_limit() -> Duration {
    Duration::from_secs(if cfg!(debug_assertions) { 20 } else { 5 })
}

fn show(b: &[u8]) -> String {
    let h = hex(b);
    if h.len() > 800 {
        format!("{} octets: {}...", b.len(), &h[..800])
    } else {
        format!("{} octets: {h}", b.len())
    }
}

fn panic_text(p: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = p.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = p.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic".into()
    }
}

/// Runs `f`; a panic or a run over the time limit is a failure that names the entry point, the mutation and the input.
fn guard<R>(what: &str, kind: &str, input: &[u8], f: impl FnOnce() -> R) -> R {
    guard_within(time_limit(), what, kind, input, f)
}

fn guard_within<R>(
    limit: Duration,
    what: &str,
    kind: &str,
    input: &[u8],
    f: impl FnOnce() -> R,
) -> R {
    let t = Instant::now();
    let r = catch_unwind(AssertUnwindSafe(f));
    let el = t.elapsed();
    match r {
        Ok(v) => {
            assert!(
                el < limit,
                "{what} [{kind}]: {el:?} (over the time limit) on {}",
                show(input)
            );
            v
        }
        Err(p) => panic!(
            "{what} [{kind}]: PANIC `{}` on {}",
            panic_text(&p),
            show(input)
        ),
    }
}

/// Indices spread over `0..n`, at most `per_kind` of them.
fn picks(n: usize, per_kind: usize, rng: &mut Xs) -> Vec<usize> {
    if n == 0 {
        return Vec::new();
    }
    let step = n.div_ceil(per_kind.max(1)).max(1);
    let start = if step > 1 { rng.below(step) } else { 0 };
    (start..n).step_by(step).collect()
}

fn cap(b: Budget, n: usize) -> usize {
    b.per_kind.min(n.max(1) * 2).min(20_000)
}

/// Every systematic mutation of `input` (all positions in the full budget, an even spread otherwise).
fn mutate(input: &[u8], b: Budget, rng: &mut Xs, f: &mut dyn FnMut(&[u8], &str)) {
    let n = input.len();
    for len in picks(n + 1, b.per_kind, rng) {
        f(&input[..len], "truncate");
    }
    for bit in picks(n * 8, b.per_kind, rng) {
        let mut m = input.to_vec();
        m[bit / 8] ^= 1 << (bit % 8);
        f(&m, "bit flip");
    }
    for i in picks(n, b.per_kind, rng) {
        for v in [0x00u8, 0xff] {
            let mut m = input.to_vec();
            m[i] = v;
            f(&m, "set octet");
        }
    }
    for i in picks(n + 1, b.per_kind, rng) {
        for v in [0x00u8, 0xff] {
            let mut m = input.to_vec();
            m.insert(i, v);
            f(&m, "insert octet");
        }
    }
    for i in picks(n, b.per_kind, rng) {
        let mut m = input.to_vec();
        m.remove(i);
        f(&m, "delete octet");
    }
    // Hostile length fields wherever a 16 or 24 bit field could sit.
    for i in picks(n, b.per_kind, rng) {
        if i + 2 <= n {
            for v in [[0xffu8, 0xff], [0, 0], [0x80, 0]] {
                let mut m = input.to_vec();
                m[i..i + 2].copy_from_slice(&v);
                f(&m, "u16 field");
            }
        }
        if i + 3 <= n {
            for v in [[0xffu8, 0xff, 0xff], [0, 0, 0]] {
                let mut m = input.to_vec();
                m[i..i + 3].copy_from_slice(&v);
                f(&m, "u24 field");
            }
        }
    }
    // Swap two 16 bit words (swapped length fields) and duplicate a range (a repeated message or field).
    if n >= 4 {
        for _ in 0..cap(b, n) / 2 {
            let i = rng.below(n - 1);
            let j = rng.below(n - 1);
            let mut m = input.to_vec();
            m.swap(i, j);
            m.swap(i + 1, j + 1);
            f(&m, "swap words");
        }
    }
    if n >= 2 {
        for _ in 0..cap(b, n) / 2 {
            let a = rng.below(n);
            let c = a + 1 + rng.below(n - a);
            let mut m = input[..c].to_vec();
            m.extend_from_slice(&input[a..c]);
            m.extend_from_slice(&input[c..]);
            f(&m, "duplicate range");
        }
    }
    for k in [1usize, 2, 3, 4, 5, 8, 16, 257] {
        for v in [0x00u8, 0xff] {
            let mut m = input.to_vec();
            m.extend(std::iter::repeat_n(v, k));
            f(&m, "append");
        }
    }
    // Several corruptions at once.
    for _ in 0..cap(b, n) / 2 {
        let mut m = input.to_vec();
        for _ in 0..1 + rng.below(6) {
            if m.is_empty() {
                break;
            }
            let i = rng.below(m.len());
            match rng.below(4) {
                0 => m[i] = rng.next() as u8,
                1 => m[i] ^= 1 << rng.below(8),
                2 => {
                    m.remove(i);
                }
                _ => m.insert(i, rng.next() as u8),
            }
        }
        f(&m, "havoc");
    }
}

/// The decoder sweep: the seeds as they are, every mutation of each, and random strings of random length.
fn sweep(name: &str, seeds: &[Vec<u8>], b: Budget, run: &dyn Fn(&[u8])) {
    let mut rng = Xs::new(name_seed(name));
    for s in seeds {
        guard(name, "valid seed", s, || run(s));
        mutate(s, b, &mut rng, &mut |m, kind| {
            guard(name, kind, m, || run(m))
        });
    }
    for _ in 0..b.random {
        let len = rng.below(4097);
        let m = rng.bytes(len);
        guard(name, "random", &m, || run(&m));
    }
    // Random strings that start like a seed reach deeper than uniform noise.
    for _ in 0..b.random / 2 {
        if seeds.is_empty() {
            break;
        }
        let s = &seeds[rng.below(seeds.len())];
        let keep = rng.below(s.len() + 1);
        let mut m = s[..keep].to_vec();
        let tail = rng.below(64);
        m.extend(rng.bytes(tail));
        guard(name, "seed prefix + random", &m, || run(&m));
    }
}

fn u16be(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}

fn frame(t: u8, body: &[u8]) -> Vec<u8> {
    tls12_support::hs(t, body)
}

// ---------------------------------------------------------------------------------------------------------------
// Decoders: seeds built with the crate's own encoders.

use tlskit::dtls_cookie::{
    ClientHelloFields, CookieExchange, CookieGenerator, HelloVerifyRequest, Transcript, Verdict,
};
use tlskit::dtls_frag::{self, Accepted, Fragment, Limits, Reassembler};
use tlskit::record::{
    ContentType, DEFAULT_HANDSHAKE_LIMIT, DtlsReceiver, DtlsSender, HandshakeBuffer,
    MAX_PLAINTEXT_LEN, ReplayCheck, ReplayWindow, TLS12_MAX_CIPHERTEXT_LEN,
    TLS13_MAX_CIPHERTEXT_LEN, Tls12Receiver, Tls12Sender, Tls12Suite, Tls12WriteKeys,
    Tls13Receiver, Tls13Sender, Tls13Suite, parse_dtls_header, parse_tls_header, split_datagram,
};
use tlskit::resume::{
    NewSessionTicket, OfferedPsks, Policy12, PskIdentity, Session12, Ticket12, Ticket13,
    decode_offered_psks,
};
use tlskit::tls12_msg;
use tlskit::wire::{Reader, Writer};
use tlskit::{Alert, tls12, tls13};

fn tls12_server_flight() -> Vec<Vec<u8>> {
    use tls12_support::*;
    let mut server = Server::new(0xc02f, X25519);
    server.request_cert = true;
    let (_hs, ch) = start(tlskit::tls12::Config::default(), 1);
    server.hello_flight(&ch)
}

fn tls12_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let flight = tls12_server_flight();
    // ServerHello, Certificate, ServerKeyExchange, CertificateRequest, ServerHelloDone
    vec![
        ("server_hello", flight[0][4..].to_vec()),
        ("certificate", flight[1][4..].to_vec()),
        ("server_key_exchange", flight[2][4..].to_vec()),
        ("certificate_request", flight[3][4..].to_vec()),
        ("server_hello_done", flight[4][4..].to_vec()),
    ]
}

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
                    let _ = r.take(n);
                    let _ = r.take(usize::MAX);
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
        assert_eq!(again, b, "split then encode is the identity");
    }
    let _ = tls12_msg::encode_handshake(b.first().copied().unwrap_or(0), b);
}

fn tls12_hello_encoder(rng: &mut Xs) {
    use tls12_msg::{CipherSuite, ClientHelloParams, NamedGroup};
    use tlskit::auth::SignatureScheme;
    let random = [7u8; 32];
    let sid_len = rng.below(80);
    let sid = rng.bytes(sid_len);
    let suites: Vec<CipherSuite> = (0..rng.below(40))
        .map(|_| CipherSuite(rng.next() as u16))
        .collect();
    let groups: Vec<NamedGroup> = (0..rng.below(40))
        .map(|_| NamedGroup(rng.next() as u16))
        .collect();
    let schemes: Vec<SignatureScheme> = (0..rng.below(40))
        .map(|_| SignatureScheme(rng.next() as u16))
        .collect();
    let name: String = match rng.below(4) {
        0 => String::new(),
        1 => "é".repeat(rng.below(200)),
        2 => "a".repeat(rng.below(400)),
        _ => "example.test".into(),
    };
    let p = ClientHelloParams {
        random: &random,
        session_id: &sid,
        suites: &suites,
        server_name: if rng.below(3) == 0 { None } else { Some(&name) },
        groups: &groups,
        signature_schemes: &schemes,
        offer_tls13: rng.below(2) == 0,
        fallback_scsv: rng.below(2) == 0,
    };
    if let Ok(m) = tls12_msg::encode_client_hello(&p) {
        assert!(m.len() >= 4 && m.len() < 1 << 20);
    }
}

fn handshake_buffer_run(b: &[u8]) {
    for limit in [None, Some(64usize), Some(300)] {
        let mut buf = limit.map_or_else(HandshakeBuffer::new, HandshakeBuffer::with_limit);
        let lim = limit.unwrap_or(DEFAULT_HANDSHAKE_LIMIT);
        let mut rng = Xs::new(b.len() as u64 + 11);
        let mut at = 0;
        while at < b.len() {
            let end = (at + 1 + rng.below(97)).min(b.len());
            let r = buf.push(&b[at..end]);
            assert!(
                buf.buffered() <= lim,
                "buffered {} over the limit {lim}",
                buf.buffered()
            );
            at = end;
            if r.is_err() {
                break;
            }
            loop {
                match buf.next_message() {
                    Ok(Some(m)) => {
                        assert!(m.encoded.len() >= 4 && m.encoded.len() <= lim);
                        assert_eq!(m.encoded[0], m.msg_type);
                        let len = (usize::from(m.encoded[1]) << 16)
                            | (usize::from(m.encoded[2]) << 8)
                            | usize::from(m.encoded[3]);
                        assert_eq!(m.body().len(), len);
                        assert_eq!(m.encoded.len(), 4 + len);
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            assert_eq!(buf.is_aligned(), buf.buffered() == 0);
        }
        let _ = buf.require_aligned();
        let _ = buf.reject_interleaving(ContentType::Alert);
    }
    // The TLS 1.3 reassembler (public, its message cap is 256 KiB).
    let mut mb = tls13::MessageBuffer::new();
    let mut rng = Xs::new(b.len() as u64 + 5);
    let mut at = 0;
    while at < b.len() {
        let end = (at + 1 + rng.below(97)).min(b.len());
        mb.push(&b[at..end]);
        at = end;
        loop {
            match mb.next_message() {
                Ok(Some(m)) => {
                    assert!(m.len() >= 4);
                    let len =
                        (usize::from(m[1]) << 16) | (usize::from(m[2]) << 8) | usize::from(m[3]);
                    assert_eq!(m.len(), 4 + len);
                }
                Ok(None) => break,
                Err(_) => {
                    at = b.len();
                    break;
                }
            }
        }
    }
    let _ = mb.is_empty();
}

fn header_parsers(b: &[u8]) {
    if let Ok(h) = parse_tls_header(b) {
        assert_eq!(h.version >> 8, 3);
    }
    if let Ok(h) = parse_dtls_header(b) {
        assert!(h.sequence < 1 << 48);
    }
    let mut total = 0usize;
    for item in split_datagram(b) {
        if let Ok((h, frag)) = item {
            assert_eq!(frag.len(), usize::from(h.length));
            total += 13 + frag.len();
        }
    }
    assert!(total <= b.len());
}

fn frag_run(b: &[u8]) {
    let _ = Fragment::parse(b);
    if let Ok((f, rest)) = Fragment::parse_next(b) {
        assert!(rest.len() < b.len());
        assert!(u64::from(f.fragment_offset) + f.body.len() as u64 <= u64::from(f.length));
        let enc = f.encode().unwrap();
        assert_eq!(enc, &b[..b.len() - rest.len()]);
    }
    let all = Fragment::parse_all(b);
    // Feed whatever parsed into reassemblers with different limits; the documented bounds hold after every fragment.
    for lim in [
        Limits::default(),
        Limits {
            max_message_len: 64,
            max_buffered_bytes: 128,
            max_future_messages: 2,
        },
        Limits {
            max_message_len: 1 << 20,
            max_buffered_bytes: 1 << 20,
            max_future_messages: 8,
        },
    ] {
        let mut r = Reassembler::new(lim).unwrap();
        if let Ok(frags) = &all {
            for f in frags {
                let _ = r.accept(f);
                assert!(
                    r.buffered_bytes() <= lim.max_buffered_bytes,
                    "buffered {}",
                    r.buffered_bytes()
                );
                assert!(r.buffered_messages() <= lim.max_future_messages + 1);
                while let Some(m) = r.pop() {
                    assert!(m.body.len() <= lim.max_message_len);
                }
            }
        }
    }
    // Fragmenting the octets as a message body at hostile sizes and reassembling gives the body back.
    if b.len() > 2 {
        for mtu in [0usize, 1, 12, 13, 14, 100, b.len()] {
            if let Ok(frags) = dtls_frag::fragment_message(b[0], 0, &b[1..], mtu) {
                let mut r = Reassembler::new(Limits::default()).unwrap();
                for f in &frags {
                    assert!(f.len() <= mtu);
                    r.accept(&Fragment::parse(f).unwrap()).unwrap();
                }
                let m = r.pop().expect("a message");
                assert_eq!(m.body, &b[1..]);
            }
        }
        let _ = dtls_frag::transcript_form(b[0], 0xffff, &b[1..]);
        let mut fb = dtls_frag::FlightBuffer::new();
        let _ = fb.push_message(b[0], 7, &b[1..], 50);
        fb.begin_flight();
        assert!(fb.is_empty());
    }
    let _ = dtls_frag::max_fragment_for_mtu(b.len(), b.len() / 2);
}

fn cookie_run(b: &[u8]) {
    if let Ok(h) = HelloVerifyRequest::parse(b) {
        assert!(h.cookie.len() <= 255);
        assert_eq!(h.encode().unwrap(), b);
    }
    let mut x = CookieExchange::default();
    for _ in 0..6 {
        match x.on_hello_verify_request(b) {
            Ok(c) => assert!(c.len() <= 255),
            Err(_) => break,
        }
    }
    assert!(x.received() <= 3 && x.cookie().len() <= 255);
    x.server_replied();
    assert!(x.on_hello_verify_request(b).is_err());
    if let Ok(f) = ClientHelloFields::parse(b) {
        assert_eq!(f.random.len(), 32);
        assert!(f.session_id.len() <= 32);
        assert!(f.cipher_suites.len() % 2 == 0 && !f.cipher_suites.is_empty());
        assert!(!f.compression_methods.is_empty());
    }
    let mut cg = CookieGenerator::<tlskit::sha2::Sha256>::new([9; 32]);
    for addr in [&b[..b.len().min(8)], &[][..]] {
        if let Ok(Verdict::HelloVerifyRequest(body)) = cg.respond(addr, b, 0xfefd, 1) {
            assert!(body.len() <= 2 + 1 + 255);
            // A cookie we issued must verify, for the same address and a neighbouring time bucket only.
            let h = ClientHelloFields::parse(b).unwrap();
            let c = cg.generate(addr, &h, 1).unwrap();
            let with = ClientHelloFields { cookie: &c, ..h };
            assert!(cg.verify(addr, &with, 1));
            assert!(cg.verify(addr, &with, 2));
            assert!(!cg.verify(addr, &with, 3));
        }
        cg.rotate([8; 32]);
    }
    let mut t = Transcript::new();
    let _ = t.push_message(b);
    let _ = t.push_client_hello(b);
    let _ = t.push_client_hello(b);
    let _ = t.on_hello_verify_request();
    let _ = t.push_message(b);
    assert!(t.as_bytes().len() <= 2 * b.len());
}

fn resume_run(b: &[u8]) {
    if let Ok(n) = NewSessionTicket::decode(b) {
        assert!(!n.ticket.is_empty() && n.ticket.len() + n.nonce.len() <= b.len());
        for hash in [
            tlskit::resume::KdfHash::Sha256,
            tlskit::resume::KdfHash::Sha384,
        ] {
            let secret = vec![1u8; hash.len()];
            if let Some(t) = Ticket13::new(&n, &secret, hash, 0x1301, "x", 5).unwrap() {
                for now in [0u64, 5, 6, 1 << 40, u64::MAX] {
                    let _ = t.is_expired(now);
                    let _ = t.age_ms(now);
                    let _ = t.obfuscated_age(now);
                }
            }
            // A secret of the wrong length is an error.
            let _ = Ticket13::new(&n, &secret[1..], hash, 0x1301, "x", 5);
        }
    }
    for now in [0u64, 1000, u64::MAX] {
        if let Ok(Some(t)) = Ticket12::decode(b, now) {
            assert!(!t.as_bytes().is_empty());
            for at in [0u64, 1, u64::MAX] {
                let _ = t.is_expired(at, &Policy12::default());
            }
        }
    }
    if let Ok(d) = decode_offered_psks(b) {
        assert_eq!(d.identities.len(), d.binders.len());
        assert!(d.binders_offset <= b.len());
        assert!(
            d.identities.iter().all(|(i, _)| !i.is_empty())
                && d.binders.iter().all(|x| x.len() >= 32)
        );
        // What decoded must re-encode to the same octets.
        let ids: Vec<PskIdentity<'_>> = d
            .identities
            .iter()
            .map(|(i, a)| PskIdentity {
                identity: i,
                obfuscated_age: *a,
            })
            .collect();
        let lens: Vec<usize> = d.binders.iter().map(Vec::len).collect();
        if let Ok(mut enc) = OfferedPsks::encode(&ids, &lens) {
            let refs: Vec<&[u8]> = d.binders.iter().map(Vec::as_slice).collect();
            enc.set_binders(&refs).unwrap();
            assert_eq!(enc.as_bytes(), b);
            assert_eq!(enc.binders_offset(), d.binders_offset);
        }
    }
    // Hostile arguments to the encoder and the checks.
    let n = usize::from(b.first().copied().unwrap_or(0));
    let ids = vec![
        PskIdentity {
            identity: b,
            obfuscated_age: u32::MAX
        };
        n % 5
    ];
    let _ = OfferedPsks::encode(&ids, &vec![n; ids.len()]);
    let _ = tlskit::resume::check_selected_identity(
        u16::from_be_bytes([
            b.first().copied().unwrap_or(0),
            b.get(1).copied().unwrap_or(0),
        ]),
        &[tlskit::resume::KdfHash::Sha256],
        tlskit::resume::KdfHash::Sha384,
        true,
        false,
    );
    let _ = tlskit::resume::obfuscate_age(u32::MAX, u32::MAX);
    let _ = tlskit::resume::deobfuscate_age(0, u32::MAX);
}

// ---------------------------------------------------------------------------------------------------------------
// Record layer: protected seeds for every suite.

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

fn tls12_rx_run(s: Tls12Suite, protected: bool, b: &[u8]) {
    let mut rx = Tls12Receiver::new();
    if protected {
        rx.install(&tls12_keys(s, 3)).unwrap();
    }
    let mut at = 0;
    loop {
        match rx.read(&b[at..]) {
            Ok((rec, used)) => {
                assert!(used >= 5 && used <= b.len() - at);
                assert!(rec.data.len() <= MAX_PLAINTEXT_LEN);
                at += used;
            }
            Err(Error::Truncated) => {
                // Truncated only when less than one whole record is present (never for an over-long length).
                if let Ok(h) = parse_tls_header(&b[at..]) {
                    assert!(usize::from(h.length) <= TLS12_MAX_CIPHERTEXT_LEN);
                    assert!(b.len() - at < 5 + usize::from(h.length));
                } else {
                    assert!(b.len() - at < 5);
                }
                break;
            }
            Err(e) => {
                // Sticky: a failed receiver refuses everything afterwards.
                for later in [&b[..], &[][..], &b[b.len().min(5)..]] {
                    assert!(
                        matches!(rx.read(later), Err(x) if x == e),
                        "receiver recovered after {e:?}"
                    );
                }
                break;
            }
        }
    }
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
        (ContentType::ApplicationData, Vec::new()),
        (ContentType::Alert, vec![1, 0]),
    ] {
        let mut v = Vec::new();
        if tx.write(ct, &data, &mut v).is_ok() {
            out.push(v);
        }
    }
    if protected {
        let mut v = Vec::new();
        tx.write_padded(ContentType::ApplicationData, b"padded", 20, &mut v)
            .unwrap();
        out.push(v);
    }
    let mut v = Vec::new();
    tx.write_compat_change_cipher_spec(&mut v);
    out.push(v);
    out
}

fn tls13_rx_run(suite: Tls13Suite, protected: bool, ccs: bool, b: &[u8]) {
    let mut rx = Tls13Receiver::new();
    rx.set_compat_ccs_allowed(ccs);
    if protected {
        rx.install(suite, &key_material(suite.hash_len(), 9))
            .unwrap();
    }
    let mut at = 0;
    loop {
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
                break;
            }
            Err(e) => {
                for later in [&b[..], &[][..], &b[b.len().min(5)..]] {
                    assert!(
                        matches!(rx.read(later), Err(x) if x == e),
                        "receiver recovered after {e:?}"
                    );
                }
                break;
            }
        }
    }
}

fn dtls_suite() -> Tls12Suite {
    Tls12Suite::EcdheRsaAes128GcmSha256
}

fn dtls_seed_datagrams() -> Vec<Vec<u8>> {
    let mut tx = DtlsSender::new();
    let mut d0 = Vec::new();
    tx.write(0, ContentType::Handshake, &common::pattern(40), &mut d0)
        .unwrap();
    tx.write(0, ContentType::Handshake, &common::pattern(20), &mut d0)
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
    tx.write(
        e,
        ContentType::ApplicationData,
        &common::pattern(100),
        &mut d1,
    )
    .unwrap();
    vec![d0, d1]
}

fn dtls_rx_run(b: &[u8]) {
    let mut rx = DtlsReceiver::new();
    let e = rx.advance_epoch(&tls12_keys(dtls_suite(), 4)).unwrap();
    let w0 = rx.window(0).and_then(ReplayWindow::highest);
    let w1 = rx.window(e).and_then(ReplayWindow::highest);
    let out = rx.open_datagram(b);
    let mut used = 0;
    for r in &out.records {
        assert!(r.data.len() <= MAX_PLAINTEXT_LEN);
        used += 13;
    }
    assert!(used <= b.len());
    if out.records.is_empty() {
        // Nothing authenticated: no replay window may have moved.
        assert_eq!(rx.window(0).and_then(ReplayWindow::highest), w0);
        assert_eq!(rx.window(e).and_then(ReplayWindow::highest), w1);
    }
    // A second delivery of the same datagram: every record accepted the first time is now a replay (epoch 0 has no
    // window: its records come again, flagged `repeat`).
    let again = rx.open_datagram(b);
    assert!(
        again.records.iter().all(|r| r.epoch == 0 && r.repeat),
        "a replayed datagram was accepted twice"
    );
    let mut plain = DtlsReceiver::new();
    let _ = plain.open_datagram(b);
}

fn replay_window_run(rng: &mut Xs) {
    let size = [64usize, 100, 1024, 65_536][rng.below(4)];
    let mut w = ReplayWindow::with_size(size).unwrap();
    let mut marked: Vec<u64> = Vec::new();
    for _ in 0..300 {
        let seq = match rng.below(4) {
            0 => rng.next() & ((1 << 48) - 1),
            1 => u64::MAX - rng.below(3) as u64,
            2 => marked
                .last()
                .copied()
                .unwrap_or(0)
                .wrapping_add(rng.below(200) as u64)
                .min((1 << 48) - 1),
            _ => rng.below(300) as u64,
        };
        let verdict = w.check(seq);
        if marked.contains(&seq) && verdict == ReplayCheck::Fresh {
            panic!("replay window accepted {seq} twice (size {size})");
        }
        w.mark(seq);
        if verdict == ReplayCheck::Fresh {
            marked.push(seq);
        }
        let _ = w.highest();
    }
}

#[test]
fn decoders_survive_corruption() {
    decoders(budget());
}

fn decoders(b: Budget) {
    // wire::Reader and Writer
    let wire_seeds = vec![
        vec![4, 3, 1, 2, 3, 5, 0, 2, 9, 9, 6, 0, 0, 1, 0xff],
        common::pattern(40),
        tls12_seed_records(Tls12Suite::EcdheRsaAes128GcmSha256, false).concat(),
    ];
    sweep("wire::Reader", &wire_seeds, b, &wire_walk);

    // TLS 1.2 handshake message decoders, on every body and on the whole messages
    let mut all: Vec<Vec<u8>> = tls12_seeds().into_iter().map(|(_, s)| s).collect();
    all.extend(tls12_server_flight());
    sweep("tls12_msg decoders", &all, b, &tls12_msg_decoders);
    let mut rng = Xs::new(1);
    for _ in 0..b.random / 4 {
        guard(
            "tls12_msg::encode_client_hello",
            "random parameters",
            &[],
            || tls12_hello_encoder(&mut rng),
        );
    }

    // Handshake reassembly (TLS)
    let mut stream = tls12_server_flight().concat();
    stream.extend(frame(20, &[0xab; 12]));
    sweep(
        "HandshakeBuffer and MessageBuffer",
        &[stream, vec![1, 0, 0, 4, 1, 2, 3, 4]],
        b,
        &handshake_buffer_run,
    );

    // Record headers and datagram splitting
    let dg = dtls_seed_datagrams();
    let mut hdr_seeds = tls12_seed_records(Tls12Suite::EcdheRsaAes128GcmSha256, false);
    hdr_seeds.extend(dg);
    sweep("record header parsers", &hdr_seeds, b, &header_parsers);

    // DTLS handshake fragments and cookies
    let flight = tls12_server_flight();
    let mut frag_seeds: Vec<Vec<u8>> = Vec::new();
    for (i, m) in flight.iter().enumerate() {
        frag_seeds.push(
            dtls_frag::fragment_message(m[0], i as u16, &m[4..], 100)
                .unwrap()
                .concat(),
        );
        frag_seeds.push(
            dtls_frag::fragment_message(m[0], i as u16, &m[4..], 13)
                .unwrap()
                .concat(),
        );
    }
    sweep("dtls_frag", &frag_seeds, b, &frag_run);

    let hvr = HelloVerifyRequest {
        server_version: 0xfefd,
        cookie: &[0xcc; 20],
    }
    .encode()
    .unwrap();
    let mut ch = Vec::new();
    ch.extend_from_slice(&u16be(0xfefd));
    ch.extend_from_slice(&[0x11; 32]);
    ch.extend_from_slice(&[4, 1, 2, 3, 4]);
    ch.extend_from_slice(&[3, 7, 7, 7]);
    ch.extend_from_slice(&[0, 4, 0xc0, 0x2f, 0xc0, 0x2b]);
    ch.extend_from_slice(&[1, 0]);
    ch.extend_from_slice(&[0, 4, 0, 0x17, 0, 0]);
    sweep("dtls_cookie", &[hvr, ch], b, &cookie_run);

    // Resumption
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
    sweep(
        "resume decoders",
        &[nst, t12, psks.as_bytes().to_vec()],
        b,
        &resume_run,
    );

    // Record layer receivers: every TLS 1.2 suite (plaintext too), every TLS 1.3 suite, DTLS.
    let n_suites = Tls12Suite::ALL.len();
    for &s in Tls12Suite::ALL {
        let name = format!("Tls12Receiver::read ({s:?})");
        let mut seeds = tls12_seed_records(s, true);
        seeds.push(seeds.concat());
        sweep(&name, &seeds, b.div(n_suites), &|x| {
            tls12_rx_run(s, true, x)
        });
    }
    let mut seeds = tls12_seed_records(Tls12Suite::EcdheRsaAes128GcmSha256, false);
    seeds.push(seeds.concat());
    sweep("Tls12Receiver::read (plaintext)", &seeds, b, &|x| {
        tls12_rx_run(Tls12Suite::EcdheRsaAes128GcmSha256, false, x)
    });
    for suite in [
        Tls13Suite::Aes128GcmSha256,
        Tls13Suite::Aes256GcmSha384,
        Tls13Suite::ChaCha20Poly1305Sha256,
    ] {
        let name = format!("Tls13Receiver::read ({suite:?})");
        let mut seeds = tls13_seed_records(suite, true);
        seeds.push(seeds.concat());
        sweep(&name, &seeds, b.div(3), &|x| {
            tls13_rx_run(suite, true, false, x)
        });
        let mut seeds = tls13_seed_records(suite, false);
        seeds.push(seeds.concat());
        sweep(&format!("{name} plaintext"), &seeds, b.div(3), &|x| {
            tls13_rx_run(suite, false, true, x)
        });
    }
    let mut dseeds = dtls_seed_datagrams();
    dseeds.push(dseeds.concat());
    sweep("DtlsReceiver::open_datagram", &dseeds, b, &dtls_rx_run);
    let mut rng = Xs::new(99);
    for _ in 0..b.random / 5 {
        guard("ReplayWindow", "random sequence numbers", &[], || {
            replay_window_run(&mut rng)
        });
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Engines: scripted valid flights, mutated, must fail closed.

#[derive(Clone, Debug)]
enum Ev {
    Hs(Vec<u8>),
    Ccs(Vec<u8>),
    Alert(Vec<u8>),
}

impl Ev {
    fn bytes(&self) -> &[u8] {
        match self {
            Ev::Hs(b) | Ev::Ccs(b) | Ev::Alert(b) => b,
        }
    }
    fn with(&self, m: &[u8]) -> Ev {
        match self {
            Ev::Hs(_) => Ev::Hs(m.to_vec()),
            Ev::Ccs(_) => Ev::Ccs(m.to_vec()),
            Ev::Alert(_) => Ev::Alert(m.to_vec()),
        }
    }
}

/// The Authenticator of the TLS 1.2 sweeps: the scripted server's real verification (`TestAuth`), or acceptance of any
/// signature (`cheap`), which costs nothing and is safe here because the Finished messages cover the transcript.
struct Auth12(Option<tls12_support::TestAuth>);

impl tlskit::auth::Authenticator for Auth12 {
    fn authenticate_server(&mut self, a: &tlskit::auth::ServerAuth<'_>) -> tlskit::auth::Verdict {
        match &mut self.0 {
            Some(t) => t.authenticate_server(a),
            None => tlskit::auth::Verdict::Accept,
        }
    }
}

struct Script12 {
    cheap: bool,
    name: String,
    suite: u16,
    evs: Vec<Ev>,
    /// Index of the server Finished event.
    fin: usize,
    server_write: (Vec<u8>, Vec<u8>),
    client_write: (Vec<u8>, Vec<u8>),
}

fn script12(suite: u16, group: u16, request_cert: bool, cheap: bool) -> Script12 {
    use tls12_support::*;
    let mut server = Server::new(suite, group);
    server.request_cert = request_cert;
    let (mut hs, ch) = tls12::Handshake::new(tls12::Config::default(), random(1)).unwrap();
    let msgs = server.hello_flight(&ch);
    let mut auth = TestAuth::default();
    let outs = deliver(&mut hs, &msgs, &mut auth).unwrap();
    let client_msgs: Vec<Vec<u8>> = outs
        .into_iter()
        .filter_map(|o| {
            if let tls12::Output::Handshake(m) = o {
                Some(m)
            } else {
                None
            }
        })
        .collect();
    let fin = server.client_flight(&client_msgs).unwrap();
    let mut evs: Vec<Ev> = msgs.into_iter().map(Ev::Hs).collect();
    evs.push(Ev::Ccs(vec![1]));
    evs.push(Ev::Hs(fin));
    let fin = evs.len() - 1;
    evs.push(Ev::Alert(vec![1, 0]));
    Script12 {
        cheap,
        name: format!("suite {suite:#06x} group {group:#06x} cert_request {request_cert}"),
        suite,
        evs,
        fin,
        server_write: server.server_write.clone(),
        client_write: server.client_write.clone(),
    }
}

/// The handshake messages that precede (and include) the event `upto`, without HelloRequests (not hashed).
fn hashed12(evs: &[Ev], upto: usize) -> Vec<&[u8]> {
    evs[..=upto.min(evs.len() - 1)]
        .iter()
        .filter_map(|e| match e {
            Ev::Hs(m) if m.first() != Some(&0) => Some(m.as_slice()),
            _ => None,
        })
        .collect()
}

/// Drives the message level engine; returns `(failed, established)`. Panics (reported by `guard`) on a fail-closed
/// violation.
fn auth12(sc: &Script12) -> Auth12 {
    Auth12((!sc.cheap).then(tls12_support::TestAuth::default))
}

fn run12(sc: &Script12, evs: &[Ev]) -> (bool, bool) {
    use tls12::Output;
    let (mut hs, _) =
        tls12::Handshake::new(tls12::Config::default(), tls12_support::random(1)).unwrap();
    let mut auth = auth12(sc);
    let mut failed = false;
    let mut alerts = 0usize;
    let mut est_at = None;
    for (i, ev) in evs.iter().enumerate() {
        let r = match ev {
            Ev::Hs(m) => hs.handle_handshake(m, &mut auth),
            Ev::Ccs(b) => hs.handle_change_cipher_spec(b),
            Ev::Alert(b) => hs.handle_alert(b),
        };
        match r {
            Ok(outs) => {
                assert!(!failed, "input accepted after a failure (event {i})");
                for o in &outs {
                    if matches!(o, Output::Established) {
                        assert!(est_at.is_none(), "Established reported twice");
                        est_at = Some(i);
                    }
                }
            }
            Err(_) => failed = true,
        }
        if hs.take_alert().is_some() {
            alerts += 1;
        }
        if failed {
            assert!(hs.is_closed(), "failed engine is not closed");
            assert!(
                !hs.accepts_application_data(),
                "failed engine accepts application data"
            );
        }
    }
    assert!(alerts <= 1, "{alerts} alerts queued");
    if failed {
        for ev in &sc.evs {
            let r = match ev {
                Ev::Hs(m) => hs.handle_handshake(m, &mut auth),
                Ev::Ccs(b) => hs.handle_change_cipher_spec(b),
                Ev::Alert(b) => hs.handle_alert(b),
            };
            assert!(r.is_err(), "failed engine accepted a valid {ev:?}");
        }
        assert!(hs.close().is_err());
        assert!(hs.take_alert().is_none(), "second alert after failure");
        assert!(!hs.accepts_application_data());
    }
    if let Some(i) = est_at {
        // The Finished covers the whole transcript: whatever was accepted up to Established must be the genuine flight.
        assert_eq!(
            hashed12(evs, i),
            hashed12(&sc.evs, sc.fin),
            "a corrupted flight reached Established"
        );
    }
    (failed, est_at.is_some())
}

fn pool12(sc: &Script12) -> Vec<Ev> {
    let mut pool: Vec<Ev> = sc.evs.clone();
    pool.push(Ev::Hs(vec![0, 0, 0, 0]));
    pool.push(Ev::Alert(vec![1, 90]));
    pool.push(Ev::Alert(vec![2, 40]));
    pool.push(Ev::Alert(vec![1, 100]));
    pool.push(Ev::Ccs(vec![1]));
    pool.push(Ev::Ccs(vec![]));
    pool.push(Ev::Hs(vec![14, 0, 0, 0]));
    pool.push(Ev::Hs(vec![
        20, 0, 0, 12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    ]));
    pool.push(Ev::Hs(vec![1, 0xff, 0xff, 0xff]));
    pool
}

fn structural<T: Clone>(valid: &[T], pool: &[T], f: &mut dyn FnMut(&[T], &str)) {
    let n = valid.len();
    for i in 0..n {
        let mut v = valid.to_vec();
        v.remove(i);
        f(&v, "delete message");
        let mut v = valid.to_vec();
        v.insert(i, valid[i].clone());
        f(&v, "duplicate message");
        for j in i + 1..n {
            let mut v = valid.to_vec();
            v.swap(i, j);
            f(&v, "reorder messages");
        }
        for p in pool {
            let mut v = valid.to_vec();
            v.insert(i, p.clone());
            f(&v, "insert message");
        }
        let mut v = valid.to_vec();
        v.truncate(i);
        f(&v, "stop early");
    }
    for p in pool {
        let mut v = valid.to_vec();
        v.push(p.clone());
        f(&v, "append message");
    }
}

fn engine12_events(sc: &Script12, b: Budget) {
    let what = format!("tls12::Handshake ({})", sc.name);
    let (failed, est) = guard(&what, "valid flight", &[], || run12(sc, &sc.evs));
    assert!(
        !failed && est,
        "the valid flight must complete: failed {failed} established {est}"
    );
    let mut rng = Xs::new(name_seed(&what));
    // Byte mutations of every message
    let bm = b.div(sc.evs.len());
    for (i, ev) in sc.evs.iter().enumerate() {
        mutate(ev.bytes(), bm, &mut rng, &mut |m, kind| {
            let mut e = sc.evs.clone();
            e[i] = ev.with(m);
            guard(&what, &format!("event {i}: {kind}"), m, || run12(sc, &e));
        });
    }
    // Structural mutations
    let pool = pool12(sc);
    structural(&sc.evs, &pool, &mut |e, kind| {
        let flat: Vec<u8> = e.iter().flat_map(|x| x.bytes().to_vec()).collect();
        guard(&what, kind, &flat, || run12(sc, e));
    });
    // Random sequences of valid, near-valid and random events
    for _ in 0..b.random / 4 {
        let n = 1 + rng.below(12);
        let e: Vec<Ev> = (0..n)
            .map(|_| match rng.below(4) {
                0 => {
                    let len = rng.below(64);
                    Ev::Hs(rng.bytes(len))
                }
                _ => pool[rng.below(pool.len())].clone(),
            })
            .collect();
        let flat: Vec<u8> = e.iter().flat_map(|x| x.bytes().to_vec()).collect();
        guard(&what, "random sequence", &flat, || run12(sc, &e));
    }
}

// ----- TLS 1.2 client over records

fn records12(sc: &Script12, evs: &[Ev]) -> Vec<u8> {
    let mut tx = Tls12Sender::new();
    let prot = Tls12Suite::from_code(sc.suite).unwrap().protection();
    let keys = Tls12WriteKeys::new(prot, &[], &sc.server_write.0, &sc.server_write.1).unwrap();
    let mut out = Vec::new();
    for ev in evs {
        let _ = match ev {
            Ev::Hs(m) => tx.write(ContentType::Handshake, m, &mut out),
            Ev::Ccs(m) => {
                let r = tx.write(ContentType::ChangeCipherSpec, m, &mut out);
                let _ = tx.install(&keys);
                r
            }
            Ev::Alert(m) => tx.write(ContentType::Alert, m, &mut out),
        };
    }
    out
}

/// The record version of a plaintext record is not covered by anything and the engines ignore its minor octet
/// (RFC 9846 appendix E: `legacy_record_version` MUST be ignored; for TLS 1.2 plaintext records RFC 5246 appendix E.1 only
/// says a server accepts any {03,XX} in a ClientHello, so ignoring the minor octet in the other records is this crate's
/// choice, recorded in `docs/notes/robustness.md`), so two streams that differ only there are the same stream.
fn norm_versions(stream: &[u8]) -> Vec<u8> {
    let mut v = stream.to_vec();
    let mut at = 0;
    while at + 5 <= v.len() {
        v[at + 1] = 3;
        v[at + 2] = 3;
        at += 5 + usize::from(u16::from_be_bytes([v[at + 3], v[at + 4]]));
    }
    v
}

/// Decodes what the TLS 1.2 client sent (plaintext until its ChangeCipherSpec, protected after) and counts the fatal alerts.
struct Out12 {
    rx: Tls12Receiver,
    keys: Tls12WriteKeys,
    after_ccs: bool,
}

impl Out12 {
    fn new(sc: &Script12) -> Self {
        let prot = Tls12Suite::from_code(sc.suite).unwrap().protection();
        let keys = Tls12WriteKeys::new(prot, &[], &sc.client_write.0, &sc.client_write.1).unwrap();
        Self {
            rx: Tls12Receiver::new(),
            keys,
            after_ccs: false,
        }
    }

    fn fatal_alerts(&mut self, out: &[u8]) -> usize {
        let mut n = 0;
        let mut at = 0;
        while at + 5 <= out.len() {
            let len = 5 + usize::from(u16::from_be_bytes([out[at + 3], out[at + 4]]));
            let rec = &out[at..(at + len).min(out.len())];
            at += len;
            // A corrupted flight makes the client derive other keys than the scripted server's: such a record cannot
            // be read here (the engine-level checks count its alerts); everything before it can.
            let Ok((r, _)) = self.rx.read(rec) else {
                return n;
            };
            let (ct, data) = (r.content_type, r.data);
            if ct == ContentType::Alert && data.first() == Some(&2) {
                n += 1;
            }
            if ct == ContentType::ChangeCipherSpec && !self.after_ccs {
                self.after_ccs = true;
                self.rx.install(&self.keys).unwrap();
            }
        }
        n
    }
}

fn run_client12(
    sc: &Script12,
    stream: &[u8],
    valid_prefix: Option<&[u8]>,
    splits: &[usize],
) -> (bool, bool) {
    let mut c = tls12::Client::new(
        tls12::Config::default(),
        tls12_support::random(1),
        auth12(sc),
    )
    .unwrap();
    let _ = c.take_output();
    let mut dec = Out12::new(sc);
    let mut failed = false;
    let mut est = false;
    let mut alerts = 0;
    let mut cuts = vec![0usize];
    cuts.extend(splits.iter().map(|s| (*s).min(stream.len())));
    cuts.push(stream.len());
    cuts.sort_unstable();
    for w in cuts.windows(2) {
        let r = c.handle_input(&stream[w[0]..w[1]]);
        let out = c.take_output();
        alerts += dec.fatal_alerts(&out);
        while let Some(e) = c.poll_event() {
            if matches!(e, tls12::Event::HandshakeComplete) {
                assert!(!failed, "HandshakeComplete after a failure");
                est = true;
            }
        }
        match r {
            Ok(()) => assert!(!failed, "input accepted after a failure"),
            Err(_) => {
                failed = true;
                assert!(c.is_closed() && !c.is_established());
            }
        }
        if failed {
            // After the failure no event may report the handshake complete or deliver data except those queued earlier.
            assert!(c.send_application_data(b"x").is_err());
        }
    }
    assert!(alerts <= 1, "{alerts} fatal alert records sent");
    if failed {
        for probe in [stream, &[0u8; 1], &[]] {
            assert!(
                c.handle_input(probe).is_err(),
                "failed client accepted input"
            );
            assert!(c.take_output().is_empty(), "failed client produced output");
        }
        assert!(c.close().is_err());
    }
    if let (true, Some(valid_prefix)) = (est, valid_prefix) {
        assert!(
            norm_versions(stream).starts_with(&norm_versions(valid_prefix)),
            "a corrupted stream reached Established"
        );
    }
    (failed, est)
}

fn engine12_client(sc: &Script12, b: Budget) {
    let what = format!("tls12::Client ({})", sc.name);
    let valid_stream = records12(sc, &sc.evs);
    let fin_end = records12(sc, &sc.evs[..=sc.fin]).len();
    let prefix = Some(&valid_stream[..fin_end]);
    let (failed, est) = guard(&what, "valid stream", &[], || {
        run_client12(sc, &valid_stream, prefix, &[])
    });
    assert!(
        !failed && est,
        "the valid stream must complete: failed {failed} established {est}"
    );
    // Chunked delivery of the valid stream gives the same result.
    for step in [1usize, 7, 64] {
        let cuts: Vec<usize> = (step..valid_stream.len()).step_by(step).collect();
        let (failed, est) = guard(&what, "chunked", &[], || {
            run_client12(sc, &valid_stream, prefix, &cuts)
        });
        assert!(!failed && est, "chunked delivery ({step}) failed");
    }
    let mut rng = Xs::new(name_seed(&what));
    // Raw octets of the whole stream (record headers, ciphertext, plaintext handshake)
    mutate(&valid_stream, b.div(2), &mut rng, &mut |m, kind| {
        let cuts = [rng_cut(m.len(), kind)];
        guard(&what, kind, m, || run_client12(sc, m, prefix, &cuts));
    });
    // The same messages re-framed: structurally corrupt content inside valid records
    let bm = b.div(sc.evs.len() * 2);
    for (i, ev) in sc.evs.iter().enumerate() {
        mutate(ev.bytes(), bm, &mut rng, &mut |m, kind| {
            let mut e = sc.evs.clone();
            e[i] = ev.with(m);
            let s = records12(sc, &e);
            // (a HelloRequest, ignored and not hashed, may appear inside the corrupted message: no byte comparison)
            guard(&what, &format!("event {i}: {kind}"), m, || {
                run_client12(sc, &s, None, &[])
            });
        });
    }
    let pool = pool12(sc);
    structural(&sc.evs, &pool, &mut |e, kind| {
        let s = records12(sc, e);
        guard(&what, kind, &s, || run_client12(sc, &s, None, &[]));
    });
    for _ in 0..b.random / 8 {
        let len = rng.below(2000);
        let m = rng.bytes(len);
        guard(&what, "random bytes", &m, || {
            run_client12(sc, &m, prefix, &[])
        });
        let keep = rng.below(valid_stream.len() + 1);
        let mut m = valid_stream[..keep].to_vec();
        let tail = rng.below(40);
        m.extend(rng.bytes(tail));
        guard(&what, "stream prefix + random", &m, || {
            run_client12(sc, &m, prefix, &[])
        });
    }
}

fn rng_cut(len: usize, kind: &str) -> usize {
    // deterministic split point derived from the input, so a failure reproduces
    (len * 7 + kind.len() * 13) % (len.max(1))
}

// ----- TLS 1.3

struct Auth13(tlskit::p256::PublicKey, bool);

impl tlskit::auth::Authenticator for Auth13 {
    fn authenticate_server(&mut self, a: &tlskit::auth::ServerAuth<'_>) -> tlskit::auth::Verdict {
        use tlskit::auth::Verdict;
        if a.scheme.0 != 0x0403 {
            return Verdict::Reject(Alert::IllegalParameter);
        }
        if !self.1 {
            return Verdict::Accept;
        }
        match tlskit::ecdsa::p256::verify_der(
            &self.0,
            &common::sha256(a.signed_content),
            a.signature,
        ) {
            Ok(()) => Verdict::Accept,
            Err(_) => Verdict::Reject(Alert::DecryptError),
        }
    }
}

fn auth13(verify: bool) -> Auth13 {
    Auth13(common::tls13_peer::signing_key().public_key(), verify)
}

fn inputs13() -> tls13::ClientInputs {
    tls13::ClientInputs {
        random: [0x11; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([0x22; 32]),
        p256_secret: Some([0x33; 32]),
        p384_secret: Some([0x44; 48]),
    }
}

fn cfg13(group: u16) -> tls13::Config {
    tls13::Config {
        server_name: Some("example.test".into()),
        key_share_groups: vec![tls13::NamedGroup(group)],
        ..tls13::Config::default()
    }
}

struct Script13 {
    /// Verify the CertificateVerify signature (a real ECDSA verification) or accept any (the Finished covers it).
    verify: bool,
    name: String,
    suite: u16,
    group: u16,
    /// ServerHello, EncryptedExtensions, [CertificateRequest], Certificate, CertificateVerify, Finished, then the
    /// post-handshake NewSessionTicket and KeyUpdate.
    msgs: Vec<Vec<u8>>,
    fin: usize,
    s_hs: Vec<u8>,
    s_ap: Vec<u8>,
    c_hs: Vec<u8>,
    c_ap: Vec<u8>,
}

fn script13(suite: u16, group: u16, cert_request: bool, verify: bool) -> Script13 {
    use common::tls13_peer::{Server, fake_chain, frame, parse_client_hello};
    let mut h = tls13::Handshake::new(cfg13(group), inputs13(), auth13(true)).unwrap();
    let Some(tls13::Action::SendHandshake { message: ch, .. }) = h.poll() else {
        panic!("no ClientHello")
    };
    let mut s = Server::new(suite, group);
    let pch = s.take_client_hello(&ch);
    let mut msgs = vec![s.server_hello(&pch), s.encrypted_extensions(&[])];
    if cert_request {
        msgs.push(s.certificate_request(&[], true));
    }
    msgs.push(s.certificate(&fake_chain()));
    msgs.push(s.certificate_verify());
    msgs.push(s.finished());
    let fin = msgs.len() - 1;
    let mut nst = Vec::new();
    nst.extend_from_slice(&3600u32.to_be_bytes());
    nst.extend_from_slice(&7u32.to_be_bytes());
    nst.extend_from_slice(&[1, 0xaa, 0, 4, 1, 2, 3, 4, 0, 0]);
    msgs.push(frame(4, &nst));
    msgs.push(frame(24, &[0]));
    Script13 {
        verify,
        name: format!("suite {suite:#06x} group {group:#06x} cert_request {cert_request}"),
        suite,
        group,
        msgs,
        fin,
        s_hs: s.s_hs.clone(),
        s_ap: s.s_ap.clone(),
        c_hs: s.c_hs.clone(),
        c_ap: s.c_ap.clone(),
    }
}

fn any_secret(s: &tls13::Secrets) -> bool {
    s.early_secret().is_some()
        || s.handshake_secret().is_some()
        || s.master_secret().is_some()
        || s.client_handshake_traffic_secret().is_some()
        || s.server_handshake_traffic_secret().is_some()
        || s.client_application_traffic_secret().is_some()
        || s.server_application_traffic_secret().is_some()
        || s.exporter_secret().is_some()
        || s.resumption_secret().is_some()
}

/// Drives the message level engine; returns `(failed, connected)`.
fn run13(sc: &Script13, msgs: &[Vec<u8>]) -> (bool, bool) {
    use tls13::Action;
    let mut h = tls13::Handshake::new(cfg13(sc.group), inputs13(), auth13(sc.verify)).unwrap();
    while h.poll().is_some() {}
    let mut failed = false;
    let mut alerts = 0usize;
    let mut complete_at = None;
    for (i, m) in msgs.iter().enumerate() {
        let was_failed = failed;
        let r = h.handle_message(m);
        let mut alert_seen = false;
        while let Some(a) = h.poll() {
            match a {
                Action::Alert(_) => {
                    alerts += 1;
                    alert_seen = true;
                }
                Action::Complete => {
                    assert!(
                        !was_failed && r.is_ok(),
                        "Complete reported by a failing engine (message {i})"
                    );
                    assert!(complete_at.is_none(), "Complete reported twice");
                    complete_at = Some(i);
                }
                other => assert!(!was_failed && !alert_seen, "{other:?} after a failure"),
            }
        }
        match r {
            Ok(()) => assert!(
                !was_failed,
                "message accepted after a failure (message {i})"
            ),
            Err(e) => {
                failed = true;
                assert!(
                    matches!(e, Error::Alert(_)),
                    "handle_message failed with {e:?}, not an alert"
                );
            }
        }
        if failed {
            assert!(h.is_failed() && !h.is_connected());
            assert!(
                !any_secret(h.secrets()),
                "a failed engine still holds secrets"
            );
        }
    }
    assert!(alerts <= 1, "{alerts} alerts queued");
    if failed {
        for m in &sc.msgs {
            assert!(
                h.handle_message(m).is_err(),
                "failed engine accepted a valid message"
            );
        }
        assert!(h.key_update(false).is_err() && h.key_update(true).is_err());
        h.abort(Alert::InternalError);
        h.close();
        let _ = h.receive_alert(Alert::CloseNotify);
        assert!(h.poll().is_none(), "output after a failure");
        assert!(!h.is_connected() && !any_secret(h.secrets()));
    }
    if let Some(i) = complete_at {
        assert_eq!(
            &msgs[..=i],
            &sc.msgs[..=sc.fin],
            "a corrupted flight completed the handshake"
        );
    }
    (failed, complete_at.is_some())
}

fn engine13_messages(sc: &Script13, b: Budget) {
    let what = format!("tls13::Handshake ({})", sc.name);
    let (failed, done) = guard(&what, "valid flight", &[], || run13(sc, &sc.msgs));
    assert!(!failed && done, "the valid flight must complete");
    let mut rng = Xs::new(name_seed(&what));
    let bm = b.div(sc.msgs.len());
    for (i, msg) in sc.msgs.iter().enumerate() {
        mutate(msg, bm, &mut rng, &mut |m, kind| {
            let mut e = sc.msgs.clone();
            e[i] = m.to_vec();
            guard(&what, &format!("message {i}: {kind}"), m, || run13(sc, &e));
        });
    }
    let mut pool = sc.msgs.clone();
    pool.push(vec![24, 0, 0, 1, 1]);
    pool.push(vec![24, 0, 0, 1, 2]);
    pool.push(vec![4, 0, 0, 0]);
    pool.push(vec![0, 0, 0, 0]);
    pool.push(vec![20, 0, 0, 0]);
    pool.push(vec![1, 0xff, 0xff, 0xff]);
    pool.push(vec![254, 0, 0, 0]);
    structural(&sc.msgs, &pool, &mut |e, kind| {
        let flat: Vec<u8> = e.concat();
        guard(&what, kind, &flat, || run13(sc, e));
    });
    for _ in 0..b.random / 4 {
        let n = 1 + rng.below(10);
        let e: Vec<Vec<u8>> = (0..n)
            .map(|_| match rng.below(4) {
                0 => {
                    let len = rng.below(64);
                    rng.bytes(len)
                }
                _ => pool[rng.below(pool.len())].clone(),
            })
            .collect();
        let flat: Vec<u8> = e.concat();
        guard(&what, "random sequence", &flat, || run13(sc, &e));
    }
}

/// Re-frames messages as the server would send them: the first plaintext, everything through the first Finished in one
/// handshake record under the server handshake keys, the rest one record each under the application keys.
fn wire13(sc: &Script13, msgs: &[Vec<u8>]) -> Vec<u8> {
    let suite = Tls13Suite::from_code(sc.suite).unwrap();
    let mut tx = Tls13Sender::new();
    tx.set_plaintext_version(0x0303);
    let mut out = Vec::new();
    let Some((first, rest)) = msgs.split_first() else {
        return out;
    };
    let _ = tx.write(ContentType::Handshake, first, &mut out);
    tx.install(suite, &sc.s_hs).unwrap();
    let fin = rest
        .iter()
        .position(|m| m.first() == Some(&20))
        .map_or(rest.len(), |p| p + 1);
    let flight: Vec<u8> = rest[..fin].concat();
    let _ = tx.write(ContentType::Handshake, &flight, &mut out);
    tx.install(suite, &sc.s_ap).unwrap();
    for m in &rest[fin..] {
        let _ = tx.write(ContentType::Handshake, m, &mut out);
    }
    out
}

/// Decodes what the client sent, with the keys a server would hold, and counts alert records.
struct Out13 {
    hs: Tls13Receiver,
    ap: Tls13Receiver,
    hs_dead: bool,
}

impl Out13 {
    fn new(sc: &Script13) -> Self {
        let suite = Tls13Suite::from_code(sc.suite).unwrap();
        let mut hs = Tls13Receiver::new();
        hs.install(suite, &sc.c_hs).unwrap();
        let mut ap = Tls13Receiver::new();
        ap.install(suite, &sc.c_ap).unwrap();
        Self {
            hs,
            ap,
            hs_dead: false,
        }
    }

    fn alerts(&mut self, out: &[u8]) -> usize {
        let mut n = 0;
        let mut at = 0;
        while at + 5 <= out.len() {
            let len = 5 + usize::from(u16::from_be_bytes([out[at + 3], out[at + 4]]));
            let rec = &out[at..(at + len).min(out.len())];
            at += len;
            match rec[0] {
                21 => n += usize::from(rec.get(5) == Some(&2)),
                22 | 20 => {}
                _ => {
                    let first = if self.hs_dead {
                        Err(Error::Invalid("dead"))
                    } else {
                        self.hs.read(rec)
                    };
                    let got = match first {
                        Ok(x) => x,
                        Err(_) => {
                            self.hs_dead = true;
                            // (after a corrupted flight the client's keys differ from the scripted server's)
                            let Ok(x) = self.ap.read(rec) else { return n };
                            x
                        }
                    };
                    if let (Some(r), _) = got {
                        if r.content_type == ContentType::Alert && r.data.first() == Some(&2) {
                            n += 1;
                        }
                    }
                }
            }
        }
        n
    }
}

fn run_client13(
    sc: &Script13,
    stream: &[u8],
    valid_prefix: &[u8],
    splits: &[usize],
) -> (bool, bool) {
    let mut c = tls13::Client::new(cfg13(sc.group), inputs13(), auth13(sc.verify)).unwrap();
    let mut dec = Out13::new(sc);
    let _ = c.take_output();
    let mut conn = false;
    let mut failed = false;
    let mut alerts = 0;
    let mut cuts = vec![0usize];
    cuts.extend(splits.iter().map(|s| (*s).min(stream.len())));
    cuts.push(stream.len());
    cuts.sort_unstable();
    for w in cuts.windows(2) {
        let was_failed = failed;
        let r = c.handle_input(&stream[w[0]..w[1]]);
        alerts += dec.alerts(&c.take_output());
        while let Some(e) = c.poll_event() {
            // Known defect (`client13_reports_complete_after_a_failed_key_change`): the call that fails because a
            // partial handshake message spans the final key change still queues HandshakeComplete. Events of a failing
            // call are therefore not counted; none at all may follow a failure.
            assert!(!was_failed, "event {e:?} after a failure");
            if matches!(e, tls13::Event::HandshakeComplete) && r.is_ok() {
                conn = true;
            }
        }
        match r {
            Ok(()) => assert!(!failed, "input accepted after a failure"),
            Err(_) => {
                failed = true;
                assert!(c.is_dead() && !c.is_connected());
            }
        }
        if failed {
            assert!(c.send_application_data(b"x").is_err());
        }
    }
    assert!(alerts <= 1, "{alerts} alert records sent");
    if failed {
        for probe in [stream, valid_prefix, &[0u8; 1], &[]] {
            assert!(
                c.handle_input(probe).is_err(),
                "failed client accepted input"
            );
            assert!(c.take_output().is_empty(), "failed client produced output");
        }
        assert!(
            !any_secret(c.handshake().secrets()),
            "a failed client still holds secrets"
        );
        c.close();
        assert!(c.take_output().is_empty() || dec.alerts(&c.take_output()) == 0);
    }
    if conn {
        assert!(
            norm_versions(stream).starts_with(&norm_versions(valid_prefix)),
            "a corrupted stream completed the handshake"
        );
    }
    (failed, conn)
}

fn engine13_client(sc: &Script13, b: Budget) {
    let what = format!("tls13::Client ({})", sc.name);
    let valid = wire13(sc, &sc.msgs);
    let prefix = wire13(sc, &sc.msgs[..=sc.fin]);
    let prefix = &valid[..prefix.len()];
    let (failed, conn) = guard(&what, "valid stream", &[], || {
        run_client13(sc, &valid, prefix, &[])
    });
    assert!(!failed && conn, "the valid stream must complete");
    for step in [1usize, 11, 100] {
        let cuts: Vec<usize> = (step..valid.len()).step_by(step).collect();
        let (failed, conn) = guard(&what, "chunked", &[], || {
            run_client13(sc, &valid, prefix, &cuts)
        });
        assert!(!failed && conn, "chunked delivery ({step}) failed");
    }
    let mut rng = Xs::new(name_seed(&what));
    mutate(&valid, b.div(2), &mut rng, &mut |m, kind| {
        let cuts = [rng_cut(m.len(), kind)];
        guard(&what, kind, m, || run_client13(sc, m, prefix, &cuts));
    });
    let bm = b.div(sc.msgs.len() * 2);
    for (i, msg) in sc.msgs.iter().enumerate() {
        mutate(msg, bm, &mut rng, &mut |m, kind| {
            let mut e = sc.msgs.clone();
            e[i] = m.to_vec();
            let s = wire13(sc, &e);
            guard(&what, &format!("message {i}: {kind}"), m, || {
                run_client13(sc, &s, prefix, &[])
            });
        });
    }
    let mut pool = sc.msgs.clone();
    pool.push(vec![24, 0, 0, 1, 1]);
    pool.push(vec![4, 0, 0, 0]);
    pool.push(vec![20, 0, 0, 0]);
    structural(&sc.msgs, &pool, &mut |e, kind| {
        let s = wire13(sc, e);
        guard(&what, kind, &s, || run_client13(sc, &s, prefix, &[]));
    });
    for _ in 0..b.random / 8 {
        let len = rng.below(2000);
        let m = rng.bytes(len);
        guard(&what, "random bytes", &m, || {
            run_client13(sc, &m, prefix, &[])
        });
        let keep = rng.below(valid.len() + 1);
        let mut m = valid[..keep].to_vec();
        let tail = rng.below(40);
        m.extend(rng.bytes(tail));
        guard(&what, "stream prefix + random", &m, || {
            run_client13(sc, &m, prefix, &[])
        });
    }
}

#[test]
fn engines_survive_corruption() {
    engines(budget());
}

fn engines(b: Budget) {
    let primary = script12(0xc02f, tls12_support::X25519, false, false);
    engine12_events(&primary, b);
    engine12_client(&primary, b.div(2));
    let cert_req = script12(0xc02f, tls12_support::X25519, true, true);
    engine12_events(&cert_req, b.div(4));
    let ecdsa = script12(0xc02b, tls12_support::X25519, false, true);
    engine12_events(&ecdsa, b.div(16));
    engine12_client(&ecdsa, b.div(16));
    // One genuine verification of the CertificateVerify (the sweeps accept any signature: the Finished covers it).
    let real = script13(0x1301, 0x001d, false, true);
    assert_eq!(
        guard("tls13::Handshake", "real verification", &[], || run13(
            &real, &real.msgs
        )),
        (false, true)
    );
    let mut bad_sig = real.msgs.clone();
    let cv = real.fin - 1;
    let last = bad_sig[cv].len() - 1;
    bad_sig[cv][last] ^= 1;
    assert_eq!(
        guard("tls13::Handshake", "bad signature", &[], || run13(
            &real, &bad_sig
        )),
        (true, false)
    );
    // The other groups and the ECDSA suites: the valid flight completes, corrupted ones are covered with X25519 below.
    for (suite, group) in [
        (0xc02bu16, tls12_support::P256),
        (0xc02c, tls12_support::P384),
        (0xc030, tls12_support::P256),
    ] {
        let sc = script12(suite, group, false, false);
        assert_eq!(
            guard("tls12::Handshake", "valid flight", &[], || run12(
                &sc, &sc.evs
            )),
            (false, true)
        );
    }
    for (suite, group) in [(0x1301u16, 0x0017u16), (0x1303, 0x0018)] {
        let sc = script13(suite, group, false, true);
        assert_eq!(
            guard("tls13::Handshake", "valid flight", &[], || run13(
                &sc, &sc.msgs
            )),
            (false, true)
        );
    }
    let primary = script13(0x1301, 0x001d, false, false);
    engine13_messages(&primary, b.div(2));
    engine13_client(&primary, b.div(4));
    let cr = script13(0x1302, 0x001d, true, false);
    engine13_messages(&cr, b.div(8));
    engine13_client(&cr, b.div(16));
}

// ---------------------------------------------------------------------------------------------------------------
// Public key code and primitives with hostile encodings.

use tlskit::bignum::Uint;
use tlskit::rsa::{HashAlg, RsaPrivateKey, RsaPublicKey};
use tlskit::sigverify::{self, ProtocolVersion, PublicKeyMaterial};
use tlskit::{ecdsa, p256, p384, x25519};

fn uint_random(rng: &mut Xs, max_bits: usize) -> Uint {
    let bytes = rng.upto(max_bits / 8 + 1);
    Uint::from_be_bytes(&bytes).unwrap()
}

fn bignum_run(rng: &mut Xs, max_bits: usize) {
    let a = uint_random(rng, max_bits);
    let b = uint_random(rng, max_bits);
    let m = uint_random(rng, max_bits);
    let _ = a.add(&b);
    let _ = a.sub(&b);
    let _ = b.sub(&a);
    let _ = a.mul(&b);
    let _ = a.shl(rng.below(400));
    let _ = a.shr(rng.below(1 << 20));
    let _ = a.shr(usize::MAX);
    let _ = a.shl(usize::MAX);
    let _ = a.shl(usize::MAX / 2);
    if let Ok((q, r)) = a.divrem(&b) {
        assert!(r < b, "remainder not below the divisor");
        // a = q*b + r
        assert_eq!(q.mul(&b).unwrap().add(&r).unwrap(), a);
    } else {
        assert!(b.is_zero());
    }
    let _ = a.rem(&m);
    let _ = a.mod_mul(&b, &m);
    let _ = a.mod_inverse(&m);
    let e = Uint::from_u64(rng.next() % 70_000);
    let _ = a.mod_exp(&e, &m);
    let _ = a.mod_exp_secret(&e, &m);
    let _ = a.to_be_bytes_padded(rng.below(300));
    let _ = a.bit(rng.below(100_000));
    let _ = a.bit(usize::MAX);
    assert_eq!(Uint::from_be_bytes(&a.to_be_bytes()).unwrap(), a);
    let _ = (a.bits(), a.is_zero(), a.is_one(), a.is_odd(), a.cmp(&b));
}

#[test]
fn public_key_code_survives_hostile_input() {
    let b = budget();
    let mut rng = Xs::new(0xb16);
    // Integers: sizes around the limits, all zero, all one, and huge.
    for len in [0usize, 1, 7, 8, 9, 2047, 2048, 2049, 4096, 100_000, 1 << 20] {
        for v in [0u8, 1, 0xff] {
            let bytes = vec![v; len];
            let r = guard(
                "Uint::from_be_bytes",
                "boundary length",
                &bytes[..bytes.len().min(64)],
                || Uint::from_be_bytes(&bytes),
            );
            if v != 0 && len > tlskit::bignum::MAX_BITS / 8 {
                assert!(r.is_err(), "{len} octets of {v:#x} accepted");
            }
        }
    }
    for _ in 0..b.random / 2 {
        guard("bignum ops", "random operands", &[], || {
            bignum_run(&mut rng, 1100)
        });
    }
    for _ in 0..(b.random / 100).max(5) {
        guard("bignum ops", "large random operands", &[], || {
            bignum_run(&mut rng, 4200)
        });
    }
    // Zero, one and even moduli, zero divisors
    let zero = Uint::zero();
    let one = Uint::one();
    let big = Uint::from_be_bytes(&vec![0xff; 2048]).unwrap();
    for m in [
        &zero,
        &one,
        &Uint::from_u64(2),
        &Uint::from_u64(1 << 40),
        &big,
    ] {
        for x in [&zero, &one, &big] {
            guard("bignum edge", "zero/one/max", &[], || {
                let ex = if x.bits() > 1024 { &one } else { x };
                let _ = x.mod_exp(ex, m);
                if m.bits() <= 2200 {
                    // (the secret-exponent loop always runs the modulus width: ~26 s in debug at 16 384 bits)
                    let _ = x.mod_exp_secret(ex, m);
                    let _ = x.mod_exp_secret(&one, m);
                }
                let _ = x.mod_exp(&one, m);
                let _ = x.mod_inverse(m);
                let _ = x.mod_mul(x, m);
                let _ = x.rem(m);
                let _ = x.divrem(m);
            });
        }
    }

    // RSA public keys: hostile moduli and exponents
    for i in 0..b.random / 4 {
        let n = rng.upto(300);
        let mut n2 = n.clone();
        if i % 2 == 0 && !n2.is_empty() {
            n2[0] |= 0x80;
            let last = n2.len() - 1;
            n2[last] |= 1;
        }
        let e = match rng.below(4) {
            0 => vec![1, 0, 1],
            1 => vec![3],
            2 => vec![],
            _ => rng.upto(40),
        };
        guard("RsaPublicKey::from_be_bytes", "random n, e", &n2, || {
            if let Ok(k) = RsaPublicKey::from_be_bytes(&n2, &e) {
                let d = vec![0x42; 32];
                for len in [
                    0usize,
                    1,
                    k.modulus_len() - 1,
                    k.modulus_len(),
                    k.modulus_len() + 1,
                ] {
                    let sig = vec![0x7f; len];
                    for alg in common::ALL_HASHES {
                        let _ = k.verify_pkcs1_v15(alg, &d[..alg.digest_len().min(32)], &sig);
                        let _ = k.verify_pkcs1_v15(alg, &vec![1u8; alg.digest_len()], &sig);
                        for salt in [0usize, 20, 32, 64, 1 << 20, usize::MAX, usize::MAX - 1] {
                            let _ = k.verify_pss(
                                &common::TestHasher,
                                alg,
                                alg,
                                salt,
                                &vec![1u8; alg.digest_len()],
                                &sig,
                            );
                        }
                    }
                }
                let _ =
                    k.encrypt_pkcs1_v15(b"hello", &vec![1u8; k.modulus_len().saturating_sub(8)]);
                let _ = k.encrypt_pkcs1_v15(&vec![0; 300], &[]);
                let _ = k.encrypt_pkcs1_v15(&[], &vec![0u8; k.modulus_len().saturating_sub(3)]);
            }
        });
    }
    // The key the engines use, with corrupted signatures: nothing but the genuine signature may verify.
    let key = tls12_support::rsa_public();
    let sk = tls12_support::rsa_private();
    let digest = common::sha256(b"content");
    let sig = sk.sign_pkcs1_v15(HashAlg::Sha256, &digest).unwrap();
    key.verify_pkcs1_v15(HashAlg::Sha256, &digest, &sig)
        .unwrap();
    let pss_sig = sk
        .sign_pss(
            &common::TestHasher,
            HashAlg::Sha256,
            HashAlg::Sha256,
            &digest,
            &[7u8; 32],
        )
        .unwrap();
    key.verify_pss(
        &common::TestHasher,
        HashAlg::Sha256,
        HashAlg::Sha256,
        32,
        &digest,
        &pss_sig,
    )
    .unwrap();
    // A salt length that overflows `hlen + salt_len + 2` is an error, not an arithmetic panic (found by this sweep:
    // `verify_pss` added the three unchecked).
    for salt in [usize::MAX, usize::MAX - 1, usize::MAX / 2, 1 << 40, 1 << 20] {
        let r = guard("rsa verify_pss", "huge salt length", &[], || {
            key.verify_pss(
                &common::TestHasher,
                HashAlg::Sha256,
                HashAlg::Sha256,
                salt,
                &digest,
                &pss_sig,
            )
        });
        assert!(r.is_err(), "salt length {salt} accepted");
    }
    let mut mrng = Xs::new(77);
    mutate(&sig, b.div(2), &mut mrng, &mut |m, kind| {
        let r = guard("rsa verify_pkcs1_v15", kind, m, || {
            key.verify_pkcs1_v15(HashAlg::Sha256, &digest, m)
        });
        assert!(
            r.is_err() == (m != sig.as_slice()),
            "a corrupted RSA signature verified ({kind})"
        );
        guard("rsa verify_pss", kind, m, || {
            let _ = key.verify_pss(
                &common::TestHasher,
                HashAlg::Sha256,
                HashAlg::Sha256,
                32,
                &digest,
                m,
            );
        });
    });
    mutate(&pss_sig, b.div(2), &mut mrng, &mut |m, kind| {
        let r = guard("rsa verify_pss", kind, m, || {
            key.verify_pss(
                &common::TestHasher,
                HashAlg::Sha256,
                HashAlg::Sha256,
                32,
                &digest,
                m,
            )
        });
        assert!(
            r.is_err() == (m != pss_sig.as_slice()),
            "a corrupted RSA-PSS signature verified ({kind})"
        );
    });
    let ct = key
        .encrypt_pkcs1_v15(b"pre-master", &vec![0x55u8; key.modulus_len() - 13])
        .unwrap();
    mutate(&ct, b.div(4), &mut mrng, &mut |m, kind| {
        guard("rsa decrypt_pkcs1_v15", kind, m, || {
            let _ = sk.decrypt_pkcs1_v15(m);
            let out = sk.decrypt_pkcs1_v15_fixed(m, &[9u8; 48]);
            assert!(out.len() <= key.modulus_len().max(48));
        });
    });

    // ECDSA and the curves
    ec_sweeps(b, &mut mrng);

    // X25519: the low order points and random peers
    let low: [&str; 7] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    let sk = x25519::SecretKey::from_random_octets([0x77; 32]);
    for h in low {
        let u: [u8; 32] = common::unhex(h).try_into().unwrap();
        let r = guard("x25519::diffie_hellman", "low order point", &u, || {
            x25519::diffie_hellman(&sk, &u)
        });
        assert!(r.is_err(), "a low order point gave a shared secret: {h}");
    }
    for _ in 0..b.random / 2 {
        let mut u = [0u8; 32];
        u.copy_from_slice(&rng.bytes(32));
        let mut k = [0u8; 32];
        k.copy_from_slice(&rng.bytes(32));
        guard("x25519", "random", &u, || {
            let a = x25519::SecretKey::from_random_octets(k);
            let _ = x25519::diffie_hellman(&a, &u);
            let _ = x25519::x25519(&k, &u);
        });
    }

    // sigverify: every scheme code, both versions, strict and legacy, hostile keys
    let content = b"signed content".to_vec();
    let good_ec = p256::SecretKey::from_bytes(&tls12_support::ECDSA256_SECRET)
        .unwrap()
        .public_key()
        .to_sec1_uncompressed();
    let n = tls12_support::rsa_key().n.clone();
    let e = tls12_support::rsa_key().e.clone();
    let keys: Vec<(String, PublicKeyMaterial<'_>)> = vec![
        (
            "rsa".into(),
            PublicKeyMaterial::Rsa {
                modulus: &n,
                exponent: &e,
            },
        ),
        (
            "rsa empty".into(),
            PublicKeyMaterial::Rsa {
                modulus: &[],
                exponent: &[],
            },
        ),
        (
            "rsa huge".into(),
            PublicKeyMaterial::Rsa {
                modulus: &[0xff; 3000],
                exponent: &[1, 0, 1],
            },
        ),
        (
            "rsa even".into(),
            PublicKeyMaterial::Rsa {
                modulus: &[0x80; 128],
                exponent: &[3],
            },
        ),
        ("ec".into(), PublicKeyMaterial::Ec(&good_ec)),
        ("ec empty".into(), PublicKeyMaterial::Ec(&[])),
        ("ec zeros".into(), PublicKeyMaterial::Ec(&[4; 65])),
        ("ec long".into(), PublicKeyMaterial::Ec(&[4; 200])),
    ];
    let sigs = [
        rng.bytes(0),
        rng.bytes(8),
        rng.bytes(70),
        rng.bytes(128),
        rng.bytes(2000),
    ];
    for scheme in 0..=u16::MAX {
        let (kname, key) = &keys[usize::from(scheme) % keys.len()];
        let sig = &sigs[usize::from(scheme >> 3) % sigs.len()];
        for version in [ProtocolVersion::Tls12, ProtocolVersion::Tls13] {
            guard("sigverify::verify", kname, sig, || {
                let s = tlskit::auth::SignatureScheme(scheme);
                let _ = sigverify::verify(s, key, &content, sig, version);
                let _ = sigverify::verify_with_policy(
                    s,
                    key,
                    &content,
                    sig,
                    version,
                    sigverify::Policy {
                        allow_legacy: true,
                        ..Default::default()
                    },
                );
            });
        }
    }
    for scheme in [
        0x0401u16, 0x0501, 0x0601, 0x0201, 0x0403, 0x0503, 0x0203, 0x0804, 0x0805, 0x0806, 0x0809,
        0x080a, 0x080b,
    ] {
        for (kname, key) in &keys {
            for sig in &sigs {
                for version in [ProtocolVersion::Tls12, ProtocolVersion::Tls13] {
                    let r = guard("sigverify::verify", kname, sig, || {
                        sigverify::verify_with_policy(
                            tlskit::auth::SignatureScheme(scheme),
                            key,
                            &content,
                            sig,
                            version,
                            sigverify::Policy {
                                allow_legacy: true,
                                ..Default::default()
                            },
                        )
                    });
                    assert!(
                        r.is_err(),
                        "random signature verified (scheme {scheme:#x}, key {kname})"
                    );
                }
            }
        }
    }
    // A genuine signature verifies and no corruption of it does.
    let genuine = sk_sign_pkcs1(&content);
    let rsa_key = PublicKeyMaterial::Rsa {
        modulus: &n,
        exponent: &e,
    };
    sigverify::verify(
        tlskit::auth::SignatureScheme::RSA_PKCS1_SHA256,
        &rsa_key,
        &content,
        &genuine,
        ProtocolVersion::Tls12,
    )
    .unwrap();
    mutate(&genuine, b.div(2), &mut mrng, &mut |m, kind| {
        let r = guard("sigverify::verify", kind, m, || {
            sigverify::verify(
                tlskit::auth::SignatureScheme::RSA_PKCS1_SHA256,
                &rsa_key,
                &content,
                m,
                ProtocolVersion::Tls12,
            )
        });
        assert!(
            r.is_err() == (m != genuine.as_slice()),
            "a corrupted signature verified ({kind})"
        );
    });
}

fn sk_sign_pkcs1(content: &[u8]) -> Vec<u8> {
    tls12_support::rsa_private()
        .sign_pkcs1_v15(HashAlg::Sha256, &common::sha256(content))
        .unwrap()
}

fn ec_sweeps(b: Budget, rng: &mut Xs) {
    use common::tls13_peer::{Alg, HmacFor};
    macro_rules! curve {
        ($curve:ident, $secret:expr, $alg:expr, $hash:expr) => {{
            let sk = $curve::SecretKey::from_bytes(&$secret).unwrap();
            let pk = sk.public_key();
            let pt = pk.to_sec1_uncompressed();
            let digest = $hash(b"hello");
            let raw = ecdsa::$curve::sign_deterministic(&sk, &digest, &HmacFor($alg)).unwrap();
            let der = ecdsa::$curve::encode_der(&raw).unwrap();
            ecdsa::$curve::verify(&pk, &digest, &raw).unwrap();
            ecdsa::$curve::verify_der(&pk, &digest, &der).unwrap();
            let name = stringify!($curve);
            // Corrupted signatures never verify; DER that parses re-encodes (strict DER).
            mutate(&raw, b.div(2), rng, &mut |m, kind| {
                let r = guard(name, &format!("verify {kind}"), m, || {
                    ecdsa::$curve::verify(&pk, &digest, m)
                });
                assert!(
                    r.is_err() == (m != raw.as_slice()),
                    "{name}: a corrupted signature verified ({kind})"
                );
            });
            mutate(&der, b.div(2), rng, &mut |m, kind| {
                let r = guard(name, &format!("verify_der {kind}"), m, || {
                    ecdsa::$curve::verify_der(&pk, &digest, m)
                });
                assert!(
                    r.is_err() == (m != der.as_slice()),
                    "{name}: corrupted DER verified ({kind})"
                );
                guard(name, &format!("parse_der {kind}"), m, || {
                    if let Ok(parsed) = ecdsa::$curve::parse_der(m) {
                        assert_eq!(
                            ecdsa::$curve::encode_der(&parsed).unwrap(),
                            m,
                            "parse_der accepted non-canonical DER"
                        );
                    }
                });
            });
            // Public points: only the genuine one parses.
            mutate(&pt, b.div(2), rng, &mut |m, kind| {
                let r = guard(name, &format!("from_sec1_uncompressed {kind}"), m, || {
                    $curve::PublicKey::from_sec1_uncompressed(m)
                });
                match r {
                    Ok(p) => {
                        assert_eq!(
                            p.to_sec1_uncompressed().as_slice(),
                            m,
                            "{name}: point re-encodes differently"
                        );
                        assert_eq!(
                            m,
                            pt.as_slice(),
                            "{name}: a corrupted point was accepted ({kind})"
                        );
                    }
                    Err(_) => {}
                }
            });
            // Random lengths and values everywhere
            for _ in 0..b.random / 2 {
                let n = rng.below(200);
                let x = rng.bytes(n);
                guard(name, "random", &x, || {
                    let _ = $curve::PublicKey::from_sec1_uncompressed(&x);
                    let _ = $curve::SecretKey::from_bytes(&x);
                    let _ = $curve::SecretKey::from_random_octets(&x);
                    let _ = ecdsa::$curve::verify(&pk, &digest, &x);
                    let _ = ecdsa::$curve::verify(&pk, &x, &raw);
                    let _ = ecdsa::$curve::verify_der(&pk, &digest, &x);
                    let _ = ecdsa::$curve::parse_der(&x);
                    let _ = ecdsa::$curve::encode_der(&x);
                });
            }
            // Scalars at the edges
            for edge in [
                vec![0u8; $curve::SCALAR_LEN],
                vec![0xff; $curve::SCALAR_LEN],
                {
                    let mut v = vec![0u8; $curve::SCALAR_LEN];
                    v[$curve::SCALAR_LEN - 1] = 1;
                    v
                },
            ] {
                guard(name, "edge scalar", &edge, || {
                    if let Ok(k) = $curve::SecretKey::from_bytes(&edge) {
                        let p = k.public_key();
                        let _ = $curve::ecdh(&sk, &p);
                        let _ = ecdsa::$curve::sign_with_nonce(&k, &digest, &edge);
                    }
                    let _ = ecdsa::$curve::sign_with_nonce(&sk, &digest, &edge);
                    let _ =
                        ecdsa::$curve::verify(&pk, &digest, &[edge.clone(), edge.clone()].concat());
                });
            }
            // ECDH commutes
            let sk2 =
                $curve::SecretKey::from_random_octets(&rng.bytes($curve::SCALAR_LEN)).unwrap();
            let s1 = $curve::ecdh(&sk, &sk2.public_key()).unwrap();
            let s2 = $curve::ecdh(&sk2, &pk).unwrap();
            assert_eq!(s1.as_bytes(), s2.as_bytes());
        }};
    }
    curve!(
        p256,
        tls12_support::ECDSA256_SECRET,
        Alg::S256,
        common::sha256
    );
    curve!(
        p384,
        tls12_support::ECDSA384_SECRET,
        Alg::S384,
        common::sha384
    );
}

#[test]
fn primitives_survive_hostile_input() {
    use tlskit::aead::Aead;
    use tlskit::gcm::{Aes128Gcm, Aes256Gcm};
    use tlskit::sha2::{Sha256, Sha384};
    let b = budget();
    let mut rng = Xs::new(0xaead);
    for _ in 0..b.random {
        let klen = [0usize, 15, 16, 24, 32, 33][rng.below(6)];
        let key = rng.bytes(klen);
        let nlen = [0usize, 11, 12, 13][rng.below(4)];
        let nonce = rng.bytes(nlen);
        let aad = rng.upto(40);
        let mut buf = rng.upto(80);
        let shown = buf.clone();
        guard("aead", "random", &shown, || {
            if let Ok(c) = Aes128Gcm::new(&key) {
                let _ = c.open(&nonce, &aad, &mut buf);
                let _ = c.seal(&nonce, &aad, &mut buf);
            }
            if let Ok(c) = Aes256Gcm::new(&key) {
                let _ = c.open(&nonce, &aad, &mut buf);
            }
            if let Ok(c) = tlskit::chacha::ChaCha20Poly1305::new(&key) {
                let _ = c.open(&nonce, &aad, &mut buf);
                let _ = c.seal(&nonce, &aad, &mut buf);
            }
            if let Ok(a) = tlskit::aes::Aes::new(&key) {
                let mut iv = [0u8; 16];
                iv.copy_from_slice(&rng_clone_bytes(&nonce));
                let _ = tlskit::cbc::decrypt_in_place(&a, &iv, &mut buf);
                let _ = tlskit::cbc::encrypt_in_place(&a, &iv, &mut buf);
            }
            let p = tlskit::cbc::check_tls12_padding(&buf, usize::from(nlen as u8) * 3);
            let _ = p.content_len(buf.len(), 20);
            let _ = tlskit::cbc::check_tls12_padding(&buf, usize::MAX);
            let _ = tlskit::cbc::write_tls12_padding(&mut buf);
        });
        // KDFs with hostile lengths
        let mut out = vec![0u8; [0usize, 1, 32, 255 * 32, 255 * 32 + 1, 10_000][rng.below(6)]];
        guard("hkdf, prf", "random lengths", &key, || {
            let _ = tlskit::hkdf::expand::<Sha256>(&key, &aad, &mut out);
            let _ = tlskit::hkdf::expand_label::<Sha256>(&key, &aad, &buf, &mut out);
            let _ =
                tlskit::hkdf::expand_label::<Sha384>(&key, &vec![b'x'; 300], &buf, &mut out[..]);
            let _ = tlskit::hkdf::derive_secret::<Sha256>(&key, &aad, &buf);
            tlskit::prf::prf::<Sha256>(&key, &aad, &buf, &mut out);
        });
    }
}

fn rng_clone_bytes(n: &[u8]) -> Vec<u8> {
    let mut v = n.to_vec();
    v.resize(16, 0);
    v.truncate(16);
    v
}

#[test]
fn exporters_survive_hostile_input() {
    use tlskit::exporter::{
        CertSignatureHash, MAX_CONTEXT_LEN, MAX_OUTPUT_LEN, Tls12Exporter, Tls13Exporter,
        tls_server_end_point, tls_unique,
    };
    use tlskit::sha2::{Sha256, Sha384};
    let b = budget();
    let mut rng = Xs::new(0xe4);
    let e12 = Tls12Exporter::<Sha256>::new(&[7; 48], [1; 32], [2; 32], true);
    let e13 = Tls13Exporter::<Sha256>::new(&[7; 32]).unwrap();
    for len in [
        0usize,
        1,
        32,
        MAX_OUTPUT_LEN,
        MAX_OUTPUT_LEN + 1,
        1 << 32,
        usize::MAX,
    ] {
        for ctx in [None, Some(&[][..]), Some(&[1u8; 70][..])] {
            let r = guard("Tls12Exporter::export", "length", &[], || {
                e12.export(b"EXPERIMENTAL x", ctx, len)
            });
            if len > MAX_OUTPUT_LEN || len == 0 {
                assert!(
                    r.is_err() || r.as_ref().is_ok_and(Vec::is_empty),
                    "length {len} accepted"
                );
            }
        }
        let r = guard("Tls13Exporter::export", "length", &[], || {
            e13.export(b"EXPERIMENTAL x", &[], len)
        });
        if len > MAX_OUTPUT_LEN {
            assert!(r.is_err());
        }
    }
    let big = vec![0u8; MAX_CONTEXT_LEN + 1];
    assert!(e12.export(b"EXPERIMENTAL x", Some(&big), 16).is_err());
    assert!(e13.export(b"EXPERIMENTAL x", &big, 16).is_err());
    assert!(e12.export(&[b'a'; 300], None, 16).is_err());
    for _ in 0..b.random {
        let label = rng.upto(300);
        let ctx = rng.upto(300);
        let secret = rng.upto(100);
        let len = rng.below(200);
        guard("exporters", "random", &label, || {
            let e = Tls12Exporter::<Sha384>::new(&secret, [3; 32], [4; 32], rng_flag(len));
            let _ = e.export(&label, if len % 3 == 0 { None } else { Some(&ctx) }, len);
            let _ = e.channel_binding();
            if let Ok(e) = Tls13Exporter::<Sha384>::new(&secret) {
                let _ = e.export(&label, &ctx, len);
                let _ = e.channel_binding();
            }
            for h in [
                CertSignatureHash::Md5,
                CertSignatureHash::Sha1,
                CertSignatureHash::Sha224,
                CertSignatureHash::Sha256,
                CertSignatureHash::Sha384,
                CertSignatureHash::Sha512,
            ] {
                let _ = tls_server_end_point(&ctx, h);
            }
            let _ = tls_unique(&ctx, len % 2 == 0);
        });
    }
}

fn rng_flag(n: usize) -> bool {
    n % 2 == 0
}

// ---------------------------------------------------------------------------------------------------------------
// Hostile length fields: no allocation of the announced size, the documented caps hold.

#[test]
fn hostile_lengths_do_not_allocate() {
    // 0xffffff handshake length into the TLS reassemblers
    for limit in [None, Some(1usize << 12)] {
        let mut buf = limit.map_or_else(HandshakeBuffer::new, HandshakeBuffer::with_limit);
        let lim = limit.unwrap_or(DEFAULT_HANDSHAKE_LIMIT);
        let first = buf.push(&[1, 0xff, 0xff, 0xff]);
        assert!(
            matches!(first, Err(Error::TooLong(_))),
            "an oversize header is refused at its first record: {first:?}"
        );
        assert!(buf.next_message().is_err());
        for _ in 0..200 {
            let _ = buf.push(&[0x5a; 4096]);
            assert!(
                buf.buffered() <= lim,
                "{} buffered, limit {lim}",
                buf.buffered()
            );
        }
    }
    let mut buf = HandshakeBuffer::new();
    for _ in 0..1000 {
        // an endless message that never announces more than the cap
        let r = buf.push(&[0u8; 1000]);
        assert!(buf.buffered() <= DEFAULT_HANDSHAKE_LIMIT);
        if r.is_err() {
            break;
        }
        while let Ok(Some(_)) = buf.next_message() {}
    }
    let mut mb = tls13::MessageBuffer::new();
    mb.push(&[1, 0xff, 0xff, 0xff, 1, 2, 3]);
    assert!(matches!(mb.next_message(), Err(Error::TooLong(_))));

    // 0xffffff fragment length into the DTLS reassembler: declared lengths are charged, not allocated unbounded
    for lim in [
        Limits::default(),
        Limits {
            max_message_len: 1 << 20,
            max_buffered_bytes: 1 << 20,
            max_future_messages: 8,
        },
    ] {
        let mut r = Reassembler::new(lim).unwrap();
        for seq in 0..20u16 {
            let body = [7u8; 10];
            let f = Fragment {
                msg_type: 1,
                length: 0xff_ffff,
                message_seq: seq,
                fragment_offset: 0,
                body: &body,
            };
            let res = r.accept(&f);
            assert!(r.buffered_bytes() <= lim.max_buffered_bytes, "{res:?}");
            let f = Fragment {
                msg_type: 1,
                length: 0xff_ffff,
                message_seq: seq,
                fragment_offset: 0xff_fff0,
                body: &body,
            };
            let _ = r.accept(&f);
            assert!(r.buffered_bytes() <= lim.max_buffered_bytes);
        }
        // many small messages across the window
        for seq in 0..100u16 {
            let f = Fragment {
                msg_type: 1,
                length: 1000,
                message_seq: seq,
                fragment_offset: 0,
                body: &[1],
            };
            let _ = r.accept(&f);
            assert!(r.buffered_bytes() <= lim.max_buffered_bytes);
            assert!(r.buffered_messages() <= lim.max_future_messages + 1);
        }
    }
    // a fragment header that declares 0xffffff octets of fragment body in a short datagram
    let hostile = [
        1, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 1, 2, 3,
    ];
    assert!(matches!(Fragment::parse(&hostile), Err(Error::Truncated)));

    // 0xffff vectors in the readers
    for prefix in [[0xffu8, 0xff].as_slice(), &[0xff]] {
        let mut data = prefix.to_vec();
        data.extend_from_slice(&[1, 2, 3]);
        assert!(Reader::new(&data).vec16().is_err() || prefix.len() == 1);
        assert!(Reader::new(&data).vec8().is_err());
    }
    assert!(Reader::new(&[0xff, 0xff, 0xff, 1]).vec24().is_err());
    assert!(HelloVerifyRequest::parse(&[0xfe, 0xfd, 0xff, 1, 2]).is_err());
    assert!(
        NewSessionTicket::decode(
            &[0; 8]
                .iter()
                .copied()
                .chain([0xff, 0xff, 0xff])
                .collect::<Vec<u8>>()
        )
        .is_err()
    );
    assert!(decode_offered_psks(&[0xff, 0xff, 1]).is_err());
    assert!(Ticket12::decode(&[0, 0, 0, 1, 0xff, 0xff, 1], 0).is_err());
    let mut w = Writer::new();
    assert!(w.u24(0x100_0000).is_err());
    assert!(
        w.vec8(|w| {
            w.bytes(&[0; 256]);
            Ok(())
        })
        .is_err()
    );
    assert!(
        w.vec16(|w| {
            w.bytes(&vec![0; 65_536]);
            Ok(())
        })
        .is_err()
    );

    // a record length of 0xffff is an error as soon as the header is in, never a wait for 65 535 octets
    for len in [0x4001u16, 0x4800, 0x4901, 0x5000, 0xffff] {
        let hdr = [23u8, 3, 3, (len >> 8) as u8, len as u8];
        let mut rx = Tls12Receiver::new();
        assert!(
            matches!(rx.read(&hdr), Err(Error::Alert(Alert::RecordOverflow))),
            "plain {len:#x}"
        );
        let mut rx = Tls12Receiver::new();
        rx.install(&tls12_keys(Tls12Suite::EcdheRsaAes128GcmSha256, 3))
            .unwrap();
        let r = rx.read(&hdr);
        if usize::from(len) > TLS12_MAX_CIPHERTEXT_LEN {
            assert!(
                matches!(r, Err(Error::Alert(Alert::RecordOverflow))),
                "protected {len:#x}: {r:?}"
            );
        }
        let mut rx = Tls13Receiver::new();
        assert!(
            matches!(rx.read(&hdr), Err(Error::Alert(Alert::RecordOverflow))),
            "tls13 plain {len:#x}"
        );
        let mut rx = Tls13Receiver::new();
        rx.install(Tls13Suite::Aes128GcmSha256, &[1; 32]).unwrap();
        let r = rx.read(&hdr);
        if usize::from(len) > TLS13_MAX_CIPHERTEXT_LEN {
            assert!(
                matches!(r, Err(Error::Alert(Alert::RecordOverflow))),
                "tls13 protected {len:#x}: {r:?}"
            );
        }
        let mut rx = DtlsReceiver::new();
        let mut dg = vec![
            23u8,
            0xfe,
            0xfd,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            1,
            (len >> 8) as u8,
            len as u8,
        ];
        dg.extend_from_slice(&[0; 10]);
        let out = rx.open_datagram(&dg);
        assert!(out.records.is_empty() && !out.discarded.is_empty());
    }
    // and through the engines: a header announcing 0xffff produces a fatal alert, not a wait
    let sc = script12(0xc02f, tls12_support::X25519, false, false);
    let mut c = tls12::Client::new(
        tls12::Config::default(),
        tls12_support::random(1),
        tls12_support::TestAuth::default(),
    )
    .unwrap();
    let _ = c.take_output();
    assert!(c.handle_input(&[22, 3, 3, 0xff, 0xff]).is_err());
    assert!(c.is_closed());
    assert!(!c.take_output().is_empty(), "an alert is queued");
    let sc13 = script13(0x1301, 0x001d, false, true);
    let mut c = tls13::Client::new(cfg13(sc13.group), inputs13(), auth13(true)).unwrap();
    let _ = c.take_output();
    assert!(c.handle_input(&[23, 3, 3, 0xff, 0xff]).is_err());
    assert!(c.is_dead());
    assert!(!c.take_output().is_empty(), "an alert is queued");
    let _ = sc;
}

// ---------------------------------------------------------------------------------------------------------------
// The harness itself: the sweep must catch a panic planted in a decoder and the checks must catch an engine that does not
// fail closed.

#[test]
fn harness_catches_a_planted_panic() {
    // A "decoder" that panics on one input only reachable by flipping a single bit of the seed.
    let seed = common::pattern(64);
    let mut trap = seed.clone();
    trap[37] ^= 0x10;
    let trap2 = trap.clone();
    let r = catch_unwind(AssertUnwindSafe(|| {
        sweep(
            "planted",
            &[seed.clone()],
            Budget {
                per_kind: usize::MAX,
                random: 100,
            },
            &|b: &[u8]| {
                if b == trap2.as_slice() {
                    panic!("planted");
                }
            },
        );
    }));
    let msg = panic_text(&r.expect_err("the sweep missed a planted panic"));
    assert!(
        msg.contains("PANIC") && msg.contains("planted") && msg.contains("bit flip"),
        "{msg}"
    );
    // A decoder that is merely slow is reported too.
    let r = catch_unwind(AssertUnwindSafe(|| {
        guard_within(
            Duration::from_millis(50),
            "slow",
            "valid seed",
            &[1],
            || {
                std::thread::sleep(Duration::from_millis(200));
            },
        );
    }));
    assert!(r.is_err(), "the time limit is not enforced");
    // The fail-closed check of the TLS 1.3 message level driver: a run that completes with a corrupted flight is refused.
    let sc = script13(0x1301, 0x001d, false, true);
    let mut forged = sc.msgs.clone();
    forged.swap(1, 2); // reordered: the engine must refuse, so the driver reports a clean failed run
    let (failed, done) = run13(&sc, &forged);
    assert!(failed && !done);
    // and the driver's assertions fire when the claim "completed" is false: feed it a script whose reference differs.
    let mut other = script13(0x1301, 0x001d, false, true);
    other.msgs[1].push(0);
    let r = catch_unwind(AssertUnwindSafe(|| run13(&other, &sc.msgs)));
    assert!(
        r.is_err(),
        "the driver accepted a flight different from its reference"
    );
}

/// A known defect, kept as the stub of its own `[open]` row (see `ROADMAP.md`): the final flight is followed, in the same
/// record, by the start of another handshake message. The key change then finds a partial message buffered, which must
/// end the connection (RFC 9846 section 5.1, paragraph 3); the client does end it (fatal alert, error) but the call has already queued
/// `Event::HandshakeComplete`, so a caller that polls events after the error is told the handshake succeeded.
#[test]
fn client13_reports_complete_after_a_failed_key_change() {
    let sc = script13(0x1301, 0x001d, false, true);
    let mut msgs = sc.msgs[..=sc.fin].to_vec();
    msgs[sc.fin].extend_from_slice(&[0xdb, 0x00, 0x7d, 0x4a, 1, 2, 3, 4, 5]);
    let stream = wire13(&sc, &msgs);
    let mut c = tls13::Client::new(cfg13(sc.group), inputs13(), auth13(true)).unwrap();
    let _ = c.take_output();
    assert!(
        c.handle_input(&stream).is_err(),
        "the partial message at the key change must fail the connection"
    );
    assert!(c.is_dead() && !c.is_connected());
    while let Some(e) = c.poll_event() {
        assert_ne!(
            e,
            tls13::Event::HandshakeComplete,
            "a failed connection reported the handshake complete"
        );
    }
}

// The DTLS client engine sweep (`dtls_engine_survives_corruption`) lives in `tests/audit_dtls.rs`; see ROADMAP.md.

/// The review of `docs/notes/secret-flow.md` is tied to the source by a fingerprint, so that a change to a
/// reviewed file cannot go unreviewed. The note holds one table, "File inventory": every `src/*.rs` file with its
/// class (`secret`: reads or computes on secret values; `engine`: handles secrets but delegates the arithmetic;
/// `public`: only public values; `plan`: no code that matters), the number of branch sites in a `secret` file and
/// the number of `ct::eq(` call sites in every file. The test recomputes both numbers from the source (outside
/// the `#[cfg(test)]` module, comments skipped) and fails when a file is missing from the table, a table row
/// names no file, or a number differs. The fix for a failure is to re-read the changed code against the
/// questions at the end of the note, and then to update the table. What a "branch site" is: an occurrence of the
/// words `if`, `match`, `while`, `loop`, `return`, `break`, `continue`, or of `&&`, `||`, `?`, `.position(`,
/// `.rposition(`, `.any(`, `.all(`, `.find(`, `.contains(`, `.min(`, `.max(`, `unwrap_or`. It is a coarse
/// fingerprint: it notices that code changed, not that the change leaks.
mod secret_flow {
    use std::collections::BTreeMap;
    use std::path::Path;

    fn code_of(text: &str) -> String {
        // The unit-test module: the first `#[cfg(test)]` that is followed by `mod` (a `#[cfg(test)]` on a single item
        // earlier in the file, such as a test-only trait method, does not end the code).
        let end = text
            .match_indices("#[cfg(test)]")
            .find(|(i, m)| text[i + m.len()..].trim_start().starts_with("mod "))
            .map_or(text.len(), |(i, _)| i);
        text[..end]
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn branch_sites(text: &str) -> usize {
        let code = code_of(text);
        let words = [
            "if", "match", "while", "loop", "return", "break", "continue",
        ];
        let mut n = 0;
        for w in code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            if words.contains(&w) {
                n += 1;
            }
        }
        for pat in [
            "&&",
            "||",
            "?",
            ".position(",
            ".rposition(",
            ".any(",
            ".all(",
            ".find(",
            ".contains(",
            ".min(",
            ".max(",
            "unwrap_or",
        ] {
            n += code.matches(pat).count();
        }
        n
    }

    pub fn eq_sites(text: &str) -> usize {
        code_of(text).matches("ct::eq(").count()
    }

    /// `file -> (class, branch sites, ct::eq sites)` from the note's inventory table.
    pub fn inventory(note: &str) -> BTreeMap<String, (String, Option<usize>, usize)> {
        let mut out = BTreeMap::new();
        for line in note.lines() {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            if cells.len() != 6 || !cells[1].starts_with("`src/") {
                continue;
            }
            let file = cells[1].trim_matches('`').to_owned();
            let sites = cells[3].parse().ok();
            let eqs = cells[4].parse().expect("ct::eq column is a number");
            out.insert(file, (cells[2].to_owned(), sites, eqs));
        }
        out
    }

    pub fn problems(root: &Path) -> Vec<String> {
        let note = std::fs::read_to_string(root.join("docs/notes/secret-flow.md")).expect("note");
        let table = inventory(&note);
        let mut out = Vec::new();
        let mut seen = Vec::new();
        let mut files: Vec<_> = std::fs::read_dir(root.join("src"))
            .expect("src")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "rs"))
            .collect();
        files.sort();
        for path in files {
            let name = format!("src/{}", path.file_name().unwrap().to_str().unwrap());
            let text = std::fs::read_to_string(&path).unwrap();
            seen.push(name.clone());
            if std::env::var_os("TLSKIT_PRINT_SECRET_FLOW").is_some() {
                println!(
                    "| `{name}` | CLASS | {} | {} |",
                    branch_sites(&text),
                    eq_sites(&text)
                );
            }
            let Some((class, sites, eqs)) = table.get(&name) else {
                out.push(format!(
                    "{name} is not in the File inventory of docs/notes/secret-flow.md"
                ));
                continue;
            };
            if !["secret", "engine", "public", "plan"].contains(&class.as_str()) {
                out.push(format!(
                    "{name}: class {class:?} is not secret, engine, public or plan"
                ));
            }
            let (have_eq, have_sites) = (eq_sites(&text), branch_sites(&text));
            if *eqs != have_eq {
                out.push(format!(
                    "{name}: the note says {eqs} ct::eq call sites, the source has {have_eq}"
                ));
            }
            match (class.as_str(), sites) {
                ("secret", Some(n)) if *n != have_sites => out.push(format!(
                    "{name}: the note says {n} branch sites, the source has {have_sites}"
                )),
                ("secret", None) => {
                    out.push(format!("{name}: a secret file needs a branch-site count"))
                }
                _ => {}
            }
        }
        for name in table.keys() {
            if !seen.contains(name) {
                out.push(format!("the note lists {name}, which is not in src/"));
            }
        }
        out
    }
}

#[test]
fn secret_dependent_branches_reviewed() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let problems = secret_flow::problems(root);
    assert!(
        problems.is_empty(),
        "docs/notes/secret-flow.md (File inventory) no longer matches src/:\n  {}\n\
         Re-read the changed code against the questions at the end of the note, then update the table.",
        problems.join("\n  ")
    );
}

/// The fingerprint functions themselves, so that the test above cannot pass by counting nothing: a new branch, a
/// new early return, a new `ct::eq` call and a new `position` each move a count, comments and the test module
/// do not.
#[test]
fn secret_flow_fingerprint_counts_what_it_claims() {
    use secret_flow::{branch_sites, eq_sites};
    let base = "fn f(x: u8, y: u8) -> bool {\n    ct::eq(&[x], &[y])\n}\n";
    assert_eq!((branch_sites(base), eq_sites(base)), (0, 1));
    let branchy = "fn f(x: u8) -> u8 {\n    if x == 0 { return 1; }\n    x\n}\n";
    assert_eq!(branch_sites(branchy), 2);
    let lookup = "fn f(v: &[u8]) -> Option<usize> {\n    v.iter().position(|&b| b == 0)\n}\n";
    assert_eq!(branch_sites(lookup), 1);
    let short = "fn f(a: bool, b: bool) -> bool { a && b || a }\n";
    assert_eq!(branch_sites(short), 2);
    let commented = "// if x { return; } ct::eq(a, b)\nfn f() {}\n#[cfg(test)]\nmod t { fn g() { if true { ct::eq(a, b); } } }\n";
    assert_eq!((branch_sites(commented), eq_sites(commented)), (0, 0));
    // The table parser reads the note's row format.
    let t = secret_flow::inventory(
        "| File | Class | Branch sites | `ct::eq` sites |\n|---|---|---|---|\n| `src/aes.rs` | secret | 12 | 0 |\n| `src/tls12.rs` | engine | - | 1 |\n",
    );
    assert_eq!(
        t.get("src/aes.rs"),
        Some(&("secret".to_owned(), Some(12), 0))
    );
    assert_eq!(t.get("src/tls12.rs"), Some(&("engine".to_owned(), None, 1)));
}
