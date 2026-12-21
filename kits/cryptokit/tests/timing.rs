//! Carried from tlskit 3e0632a `tests/timing.rs`.
//!
//! Statistical timing smoke tests. They show that the measuring harness can see a timing difference and that
//! a few constant-time claims of the crate are not grossly violated on this machine and compiler. They do NOT
//! prove constant time: a ratio near 1.0 on a noisy machine is weak evidence, and a few microseconds of leak
//! per call would not show up here. No ROADMAP row names these tests (see `docs/notes/secret-flow.md`).
//!
//! The statistical harness (Welch t-test, cropping, noise baseline, positive control, mutation-checked) is
//! `tests/constant_time.rs`; its results are in `docs/notes/constant-time.md`.
//!
//! Run on a quiet machine, in release mode, one thread: `cargo test --release --test timing -- --ignored --nocapture --test-threads=1`.
//!
//! Method: the two classes of input are measured in interleaved batches (A, B, B, A, ...) so that drift in
//! clock speed hits both alike; the statistic is the ratio of the class medians. The only assertions are
//! very loose bounds, plus a positive control: a deliberately early-exit comparison must be visibly slower
//! when the mismatch is late, otherwise the harness is blind and every other ratio means nothing.

#![cfg(feature = "full")]

use std::hint::black_box;
use std::time::Instant;

use cryptokit::aead::Aead;
use cryptokit::chacha::ChaCha20Poly1305;
use cryptokit::gcm::Aes128Gcm;
use cryptokit::hmac::Hmac;
use cryptokit::sha2::Sha256;
use cryptokit::{ct, p256, x25519};

/// Nanoseconds per call of `f`, over `batch` calls.
fn per_call_ns(batch: u32, f: &mut dyn FnMut()) -> f64 {
    let start = Instant::now();
    for _ in 0..batch {
        f();
    }
    start.elapsed().as_secs_f64() * 1e9 / f64::from(batch)
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).expect("no NaN"));
    v[v.len() / 2]
}

/// Median(A) / median(B) over `rounds` interleaved batches. Prints both medians and the ratio.
fn ratio(name: &str, rounds: u32, batch: u32, a: &mut dyn FnMut(), b: &mut dyn FnMut()) -> f64 {
    for _ in 0..3 {
        per_call_ns(batch, a);
        per_call_ns(batch, b);
    }
    let (mut sa, mut sb) = (Vec::new(), Vec::new());
    for r in 0..rounds {
        if r % 2 == 0 {
            sa.push(per_call_ns(batch, a));
            sb.push(per_call_ns(batch, b));
        } else {
            sb.push(per_call_ns(batch, b));
            sa.push(per_call_ns(batch, a));
        }
    }
    let (ma, mb) = (median(&mut sa), median(&mut sb));
    let q = ma / mb;
    println!("{name}: A {ma:.1} ns, B {mb:.1} ns, A/B {q:.3}");
    q
}

/// An early-exit comparison, the thing `ct::eq` must not be.
fn naive_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        if black_box(a[i]) != b[i] {
            return false;
        }
    }
    true
}

const LOOSE: std::ops::RangeInclusive<f64> = 0.5..=2.0;

#[test]
#[ignore = "timing smoke test, run on a quiet machine: cargo test --release -- --ignored"]
fn timing_ct_eq_and_control() {
    let n = 4096;
    let base = vec![0x5au8; n];
    let mut early = base.clone();
    early[0] ^= 1;
    let mut late = base.clone();
    late[n - 1] ^= 1;

    // Positive control: the naive comparison must be much faster on an early mismatch.
    let control = ratio(
        "naive_eq early/late mismatch (control, expect << 1)",
        41,
        2000,
        &mut || {
            black_box(naive_eq(black_box(&base), black_box(&early)));
        },
        &mut || {
            black_box(naive_eq(black_box(&base), black_box(&late)));
        },
    );
    assert!(
        control < 0.5,
        "harness cannot see an early exit (ratio {control:.3}); the other ratios mean nothing"
    );

    let q = ratio(
        "ct::eq early/late mismatch",
        41,
        2000,
        &mut || {
            black_box(ct::eq(black_box(&base), black_box(&early)));
        },
        &mut || {
            black_box(ct::eq(black_box(&base), black_box(&late)));
        },
    );
    assert!(LOOSE.contains(&q), "ct::eq early vs late ratio {q:.3}");
}

#[test]
#[ignore = "timing smoke test, run on a quiet machine: cargo test --release -- --ignored"]
fn timing_x25519_scalar_weight() {
    // Clamping fixes bits 0..2, 254 and 255, so the free bits are 3..253. All-zero and all-one free bits are
    // the extremes of Hamming weight; a ladder that branched or added per set bit would differ the most.
    let low = [0u8; 32];
    let high = [0xffu8; 32];
    let u = x25519::BASEPOINT;
    let q = ratio(
        "x25519 low/high Hamming weight scalar",
        21,
        4,
        &mut || {
            black_box(x25519::x25519(black_box(&low), black_box(&u)));
        },
        &mut || {
            black_box(x25519::x25519(black_box(&high), black_box(&u)));
        },
    );
    assert!(LOOSE.contains(&q), "x25519 weight ratio {q:.3}");
}

#[test]
#[ignore = "timing smoke test, run on a quiet machine: cargo test --release -- --ignored"]
fn timing_gcm_tag_mismatch_position() {
    let gcm = Aes128Gcm::new(&[7u8; 16]).expect("key length");
    let nonce = [1u8; 12];
    let aad = [2u8; 13];
    let mut sealed = [9u8; 16];
    let mut tag = [0u8; 16];
    gcm.seal_detached(&nonce, &aad, &mut sealed, &mut tag)
        .expect("seal");
    let mut early = tag;
    early[0] ^= 1;
    let mut late = tag;
    late[15] ^= 1;
    let open = |t: &[u8; 16]| {
        let mut buf = sealed;
        let r = gcm.open_detached(&nonce, &aad, &mut buf, t);
        assert!(r.is_err(), "a flipped tag must be refused");
    };
    let q = ratio(
        "AES-128-GCM open, tag mismatch in first/last octet",
        21,
        20,
        &mut || open(black_box(&early)),
        &mut || open(black_box(&late)),
    );
    assert!(LOOSE.contains(&q), "GCM tag position ratio {q:.3}");
}

#[test]
#[ignore = "timing smoke test, run on a quiet machine: cargo test --release -- --ignored"]
fn timing_chacha_tag_mismatch_position() {
    let cipher = ChaCha20Poly1305::new(&[9u8; 32]).expect("key length");
    let nonce = [1u8; 12];
    let aad = [2u8; 13];
    let mut sealed = [9u8; 64];
    let mut tag = [0u8; 16];
    cipher
        .seal_detached(&nonce, &aad, &mut sealed, &mut tag)
        .expect("seal");
    let mut early = tag;
    early[0] ^= 1;
    let mut late = tag;
    late[15] ^= 1;
    let open = |t: &[u8; 16]| {
        let mut buf = sealed;
        let r = cipher.open_detached(&nonce, &aad, &mut buf, t);
        assert!(r.is_err(), "a flipped tag must be refused");
    };
    let q = ratio(
        "ChaCha20-Poly1305 open, tag mismatch in first/last octet",
        41,
        200,
        &mut || open(black_box(&early)),
        &mut || open(black_box(&late)),
    );
    assert!(LOOSE.contains(&q), "ChaCha tag position ratio {q:.3}");
}

#[test]
#[ignore = "timing smoke test, run on a quiet machine: cargo test --release -- --ignored"]
fn timing_hmac_verify_mismatch_position() {
    let key = [3u8; 32];
    let msg = [4u8; 100];
    let tag = Hmac::<Sha256>::mac(&key, &msg);
    let mut early = tag.as_bytes().to_vec();
    early[0] ^= 1;
    let mut late = tag.as_bytes().to_vec();
    late[31] ^= 1;
    let verify = |t: &[u8]| {
        let mut m = Hmac::<Sha256>::new(&key);
        m.update(&msg);
        assert!(!m.verify(t), "a flipped tag must be refused");
    };
    let q = ratio(
        "HMAC-SHA-256 verify, expected wrong in first/last octet",
        41,
        200,
        &mut || verify(black_box(&early)),
        &mut || verify(black_box(&late)),
    );
    assert!(LOOSE.contains(&q), "HMAC verify position ratio {q:.3}");
}

#[test]
#[ignore = "timing smoke test, run on a quiet machine: cargo test --release -- --ignored"]
fn timing_p256_ecdh_scalar_size() {
    // A scalar of 32 bits against a full-width one: a multiplier that skipped leading zero windows or zero
    // digits would be much faster on the first.
    let mut small = [0u8; 32];
    small[28..].copy_from_slice(&[0x01, 0x23, 0x45, 0x67]);
    let mut big = [0x5au8; 32];
    big[0] = 0x4f;
    let small = p256::SecretKey::from_bytes(&small).expect("scalar");
    let big = p256::SecretKey::from_bytes(&big).expect("scalar");
    let peer = p256::SecretKey::from_bytes(&[0x11u8; 32])
        .expect("scalar")
        .public_key();
    let q = ratio(
        "P-256 ecdh, 32-bit against full-width scalar",
        21,
        8,
        &mut || {
            black_box(p256::ecdh(black_box(&small), black_box(&peer)).expect("ecdh"));
        },
        &mut || {
            black_box(p256::ecdh(black_box(&big), black_box(&peer)).expect("ecdh"));
        },
    );
    assert!(LOOSE.contains(&q), "P-256 scalar size ratio {q:.3}");
}
