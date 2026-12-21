//! Statistical timing evidence for the code added after `tests/constant_time.rs` was written (rounds 7 to 9): the
//! block ciphers and AEAD modes over them, MGM, the keyed hashes and derivations, RSA OAEP and PKCS #1 v1.5, ECDH and
//! ECDSA on the prime and binary curves, GOST R 34.10, DSA, finite-field DH, SLH-DSA, EdDSA, X25519, X448 and the hybrids.
//!
//! Every test is `#[ignore]`d (a wall-clock test is noisy) and named `timing_new_*`, so
//!
//! ```text
//! cargo test --release --all-features -- --ignored timing_new --nocapture
//! ```
//!
//! runs them all and prints one markdown table row per measurement. The measurements serialise on a lock, so the
//! default parallel test runner does not make two of them disturb each other (it still shares the machine with
//! whatever else runs on it).
//!
//! Method (the same as `tests/constant_time.rs`, which is where it is argued; this file copies the statistic rather
//! than sharing code, because an integration test cannot import another one): dudect-style, std only. Each sample is
//! one class (A or B, drawn at random per sample, so drift lands on both), inputs built outside the timed region, the
//! code under test timed with `Instant` over `reps` calls (chosen so a timed region lasts at least ten microseconds),
//! Welch's t on the two classes uncropped and cropped at the 99, 95, 90, 75 and 50 percentile of the pooled sample,
//! `max |t|` over the six. A null run (both labels draw class A) gives the noise of this machine at this moment.
//!
//! Decision: `max |t| >= 4.5` (dudect's "probably a leak") flags a measurement; a flagged measurement is repeated
//! three more times with new seeds and is a LEAK only if all three repeats flag too, otherwise it is recorded as
//! NOISE. Taking the maximum over six crops makes a flag at 4.5 more likely than it is for one test, which is why the
//! repeats exist; `tests/constant_time.rs` uses `max(10, 1.5 * null)` and stays the stricter gate.
//!
//! Size: `CRYPTOKIT_CT_SECS` (default 6) is the budget in seconds of the real run of one measurement; the number of
//! samples is that budget divided by the measured cost of a sample, between `CRYPTOKIT_CT_MIN_N` (default 1500) and 200 000.

#![allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::many_single_char_names,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::type_complexity,
    clippy::items_after_statements,
    clippy::assertions_on_constants,
    clippy::doc_markdown,
    reason = "a numeric harness: counts are far below 2^52, and t, n, m, s are the statistic's own names"
)]
#![cfg(feature = "full")]

#[path = "common/cross_rsa.rs"]
mod cross_rsa;
#[path = "common/rsa_hashes.rs"]
mod rsa_hashes;

use std::hint::black_box;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use cryptokit::blockcipher::BlockCipher;
use cryptokit::ecdsa;
use cryptokit::hmac::Hmac;
use cryptokit::sha2::Sha256;

// ------------------------------------------------------------------------------------------ the harness

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            *b = self.next().to_le_bytes()[3];
        }
    }

    fn vec(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.fill(&mut v);
        v
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut v = [0u8; N];
        self.fill(&mut v);
        v
    }

    /// `n` octets: all zero for class A, uniform for class B.
    fn zero_or_random(&mut self, a: bool, n: usize) -> Vec<u8> {
        if a { vec![0u8; n] } else { self.vec(n) }
    }

    /// `n` octets, zero but the last four random for class A (a small integer), uniform for class B; never all zero.
    fn small_or_random(&mut self, a: bool, n: usize) -> Vec<u8> {
        let mut v = self.vec(n);
        if a {
            let k = n.saturating_sub(4);
            v[..k].fill(0);
        }
        v[n - 1] |= 1;
        v
    }
}

/// Fills from the harness generator, for the hybrid KEMs' `Random`.
struct HRng(Rng);

impl cryptokit::random::Random for HRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), cryptokit::random::RandomError> {
        self.0.fill(out);
        Ok(())
    }
}

/// A source of zero octets with a one in the last octet of every request: the "all-zero key" class of a generator
/// (an all-zero scalar is not a P-256 key).
struct ZeroRng;

impl cryptokit::random::Random for ZeroRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), cryptokit::random::RandomError> {
        out.fill(0);
        if let Some(last) = out.last_mut() {
            *last = 1;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    A,
    B,
}

#[derive(Clone, Copy, Default)]
struct Moments {
    n: f64,
    mean: f64,
    m2: f64,
}

impl Moments {
    fn push(&mut self, x: f64) {
        self.n += 1.0;
        let d = x - self.mean;
        self.mean += d / self.n;
        self.m2 += d * (x - self.mean);
    }

    fn variance(&self) -> f64 {
        if self.n < 2.0 {
            0.0
        } else {
            self.m2 / (self.n - 1.0)
        }
    }
}

fn welch_t(a: &Moments, b: &Moments) -> f64 {
    if a.n < 2.0 || b.n < 2.0 {
        return 0.0;
    }
    let den = (a.variance() / a.n + b.variance() / b.n).sqrt();
    let num = a.mean - b.mean;
    if den == 0.0 {
        if num == 0.0 { 0.0 } else { f64::INFINITY }
    } else {
        num / den
    }
}

const CROPS: [f64; 6] = [1.0, 0.99, 0.95, 0.90, 0.75, 0.50];

struct Analysis {
    max_abs_t: f64,
    mean_a: f64,
    mean_b: f64,
}

fn analyse(samples: &[(Class, f64)]) -> Analysis {
    let mut pooled: Vec<f64> = samples.iter().map(|s| s.1).collect();
    pooled.sort_by(|a, b| a.partial_cmp(b).expect("no NaN"));
    let (mut max_abs_t, mut mean_a, mut mean_b) = (0.0f64, 0.0, 0.0);
    for q in CROPS {
        let cut = pooled[((pooled.len() - 1) as f64 * q).round() as usize];
        let (mut a, mut b) = (Moments::default(), Moments::default());
        for &(c, x) in samples {
            if x <= cut {
                match c {
                    Class::A => a.push(x),
                    Class::B => b.push(x),
                }
            }
        }
        max_abs_t = max_abs_t.max(welch_t(&a, &b).abs());
        if (q - 0.90).abs() < 1e-9 {
            mean_a = a.mean;
            mean_b = b.mean;
        }
    }
    Analysis {
        max_abs_t,
        mean_a,
        mean_b,
    }
}

/// The fewest samples of one measurement (`CRYPTOKIT_CT_MIN_N`, default 1500).
fn min_samples() -> usize {
    std::env::var("CRYPTOKIT_CT_MIN_N")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&s: &usize| s >= 100)
        .unwrap_or(1500)
}

fn budget_secs() -> f64 {
    std::env::var("CRYPTOKIT_CT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&s: &f64| s > 0.0)
        .unwrap_or(6.0)
}

/// Draws `n` samples (after a warm-up of a tenth, at most 200); see the harness of `tests/constant_time.rs`.
fn collect<S>(
    n: usize,
    reps: u32,
    null: bool,
    seed: u64,
    prep: &mut dyn FnMut(Class, &mut Rng) -> S,
    body: &mut dyn FnMut(&mut S),
) -> Vec<(Class, f64)> {
    let mut rng = Rng(seed);
    let warm = (n / 10).min(200);
    let mut out = Vec::with_capacity(n);
    for i in 0..n + warm {
        let class = if rng.next() >> 63 == 0 {
            Class::A
        } else {
            Class::B
        };
        let mut s = prep(if null { Class::A } else { class }, &mut rng);
        let t0 = Instant::now();
        for _ in 0..reps {
            body(black_box(&mut s));
        }
        let dt = t0.elapsed().as_nanos() as f64 / f64::from(reps);
        drop(s);
        if i >= warm {
            out.push((class, dt));
        }
    }
    out
}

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

/// The positive control of `tests/constant_time.rs`: an early-exit comparison, mismatch first against last of 4096.
fn control() -> f64 {
    static C: OnceLock<f64> = OnceLock::new();
    *C.get_or_init(|| {
        let base = vec![0x5au8; 4096];
        let mut early = base.clone();
        early[0] ^= 1;
        let mut late = base.clone();
        late[4095] ^= 1;
        let mut prep = |c: Class, _: &mut Rng| if c == Class::A { &early } else { &late };
        let mut body = |s: &mut &Vec<u8>| {
            black_box(naive_eq(black_box(&base), black_box(s)));
        };
        let t = analyse(&collect(3000, 20, false, 0xc0de, &mut prep, &mut body)).max_abs_t;
        println!(
            "positive control (early-exit compare, mismatch first vs last of 4096): max|t| {t:.0}"
        );
        t
    })
}

static LOCK: Mutex<()> = Mutex::new(());

/// The threshold of dudect for "probably a leak".
const FLAG: f64 = 4.5;

/// Verdicts of one test, asserted at its end.
/// Rows whose LEAK verdict is understood and documented in `docs/notes/constant-time.md` ("Findings"): not a
/// key-dependent difference. They are printed as "LEAK (known)" and do not fail the test, so that a new, unexplained
/// LEAK still does.
const KNOWN: &[&str] = &[
    // the bare variable-time primitive, kept as the control that shows the artefact is visible to the harness
    "Uint::rem, 1024-bit dividend",
];

/// The DSA `sign_with_nonce` rows: the signing core is constant time in the value (`Uint::rem_odd_fixed_width`
/// replaced the long division of `w mod q`; with the `sign-verify` feature off every row is `ok`, |t| 0.3 to 2.6), but
/// with the default feature the signature is verified before release, and that verification is variable time on
/// public values (digest, `r`, `s`, `y`), so it differs between a repeated and a fresh input. Known only while that
/// check is compiled in.
fn dsa_self_check_artefact(name: &str) -> bool {
    cfg!(feature = "sign-verify") && name.starts_with("DSA-1024/160 sign_with_nonce, fixed key")
}

/// The brainpool curves (order well below 2^bits) retry RFC 6979 candidates: see the deterministic test below.
fn known_artefact(name: &str) -> bool {
    KNOWN.iter().any(|k| name.starts_with(k))
        || dsa_self_check_artefact(name)
        || (name.starts_with("brainpoolP") && name.contains("sign_deterministic, fixed key"))
}

struct Table {
    leaks: Vec<String>,
    known: Vec<String>,
    flagged: Vec<String>,
}

impl Table {
    fn new() -> Self {
        assert!(
            !cfg!(debug_assertions),
            "timing measurements are about the optimised code: run with --release"
        );
        let t = control();
        assert!(
            t > 50.0,
            "the harness cannot see an early exit (max|t| {t:.1})"
        );
        Self {
            leaks: Vec::new(),
            known: Vec::new(),
            flagged: Vec::new(),
        }
    }

    /// One measurement. `prep` builds the inputs of a class (untimed), `body` is timed.
    fn go<S>(
        &mut self,
        name: &str,
        classes: &str,
        mut prep: impl FnMut(Class, &mut Rng) -> S,
        mut body: impl FnMut(&mut S),
    ) {
        let _guard = LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // calibrate: the cost of one sample with one call, then the calls per timed region and the sample count
        let mut rng = Rng(0xca11_b4a7);
        let cal = 24;
        let t0 = Instant::now();
        let mut body_ns = 0.0;
        for i in 0..cal {
            let mut s = prep(if i % 2 == 0 { Class::A } else { Class::B }, &mut rng);
            let b0 = Instant::now();
            body(black_box(&mut s));
            if i >= 4 {
                body_ns += b0.elapsed().as_nanos() as f64;
            }
        }
        let sample_ns = t0.elapsed().as_nanos() as f64 / f64::from(cal);
        let body_ns = (body_ns / f64::from(cal - 4)).max(1.0);
        let reps = ((10_000.0 / body_ns).ceil() as u32).clamp(1, 20_000);
        let per_sample = sample_ns - body_ns + body_ns * f64::from(reps);
        let n = ((budget_secs() * 1e9 / per_sample) as usize).clamp(min_samples(), 200_000);

        let null = {
            let s = collect(n, reps, true, 0x0bad_5eed, &mut prep, &mut body);
            analyse(&s).max_abs_t
        };
        let mut ts = Vec::new();
        let mut first = None;
        for attempt in 0..4u64 {
            let s = collect(
                n,
                reps,
                false,
                0x5eed_f00d + attempt * 7919,
                &mut prep,
                &mut body,
            );
            let a = analyse(&s);
            ts.push(a.max_abs_t);
            if first.is_none() {
                first = Some(a);
            }
            if attempt == 0 && ts[0] < FLAG {
                break;
            }
        }
        let a = first.expect("one run");
        let verdict = if ts.len() == 1 {
            "ok"
        } else if ts[1..].iter().all(|&t| t >= FLAG) {
            if known_artefact(name) {
                self.known.push(name.to_owned());
                "LEAK (known)"
            } else {
                self.leaks.push(name.to_owned());
                "LEAK"
            }
        } else {
            self.flagged.push(name.to_owned());
            "noise"
        };
        let series = ts
            .iter()
            .map(|t| format!("{t:.1}"))
            .collect::<Vec<_>>()
            .join("/");
        println!(
            "| {name} | {classes} | {n} x {reps} | {:.0} | {:+.3}% | {null:.1} | {series} | {verdict} |",
            f64::midpoint(a.mean_a, a.mean_b),
            100.0 * (a.mean_a - a.mean_b) / a.mean_b,
        );
    }

    fn finish(self) {
        if !self.known.is_empty() {
            println!("reproduced, and explained in the notes: {:?}", self.known);
        }
        if !self.flagged.is_empty() {
            println!(
                "flagged at 4.5 in the first run but not reproduced: {:?}",
                self.flagged
            );
        }
        assert!(
            self.leaks.is_empty(),
            "timing difference between input classes, reproduced in three repeats: {:?}",
            self.leaks
        );
    }
}

fn header(title: &str) {
    println!("\n### {title}");
    println!(
        "| target | classes (A / B) | samples x calls | ns/call | diff A-B | null max t | real max t (first/repeats) | verdict |"
    );
    println!("|---|---|---|---|---|---|---|---|");
}

fn is_a(c: Class) -> bool {
    c == Class::A
}

// --------------------------------------------------------------------------------------- block ciphers

/// Key schedule (key zero / random), encryption and decryption of 16 blocks (key zero / random) and the same blocks with
/// a fixed random key (data zero / random).
fn cipher<C: BlockCipher>(t: &mut Table, name: &str, key_len: usize, mk: impl Fn(&[u8]) -> C) {
    t.go(
        &format!("{name} key schedule"),
        "key all zero / key uniform",
        |c, r| r.zero_or_random(is_a(c), key_len),
        |k| {
            black_box(mk(black_box(k)));
        },
    );
    t.go(
        &format!("{name} encrypt+decrypt 16 blocks"),
        "key all zero / key uniform; data uniform",
        |c, r| {
            let ciph = mk(&r.zero_or_random(is_a(c), key_len));
            let mut blocks = vec![C::Block::default(); 16];
            for b in &mut blocks {
                r.fill(b.as_mut());
            }
            (ciph, blocks)
        },
        |(ciph, blocks)| {
            ciph.encrypt_blocks(blocks);
            ciph.decrypt_blocks(blocks);
            black_box(&blocks);
        },
    );
    let fixed = mk(&Rng(5).vec(key_len));
    t.go(
        &format!("{name} encrypt+decrypt 16 blocks, fixed key"),
        "data all zero / data uniform",
        |c, r| {
            let mut blocks = vec![C::Block::default(); 16];
            if !is_a(c) {
                for b in &mut blocks {
                    r.fill(b.as_mut());
                }
            }
            blocks
        },
        |blocks| {
            fixed.encrypt_blocks(blocks);
            fixed.decrypt_blocks(blocks);
            black_box(&blocks);
        },
    );
}

#[test]
#[ignore = "timing_new: statistical timing, release only"]
fn timing_new_block_ciphers() {
    use cryptokit::{
        aes, aria, camellia, cast128, des, gost28147, kuznyechik, magma, rc2, rc5, seed,
    };
    header("block ciphers (rounds 7 to 9 and the legacy ones)");
    let mut t = Table::new();
    cipher(&mut t, "AES-128", 16, |k| aes::Aes::new(k).expect("key"));
    cipher(&mut t, "AES-256", 32, |k| aes::Aes::new(k).expect("key"));
    cipher(&mut t, "Camellia-128", 16, |k| {
        camellia::Camellia::new(k).expect("key")
    });
    cipher(&mut t, "Camellia-256", 32, |k| {
        camellia::Camellia::new(k).expect("key")
    });
    cipher(&mut t, "ARIA-128", 16, |k| aria::Aria::new(k).expect("key"));
    cipher(&mut t, "ARIA-256", 32, |k| aria::Aria::new(k).expect("key"));
    cipher(&mut t, "SEED", 16, |k| seed::Seed::new(k).expect("key"));
    cipher(&mut t, "Kuznyechik", 32, |k| {
        kuznyechik::Kuznyechik::new(k).expect("key")
    });
    cipher(&mut t, "Magma", 32, |k| magma::Magma::new(k).expect("key"));
    cipher(&mut t, "GOST 28147-89 (CryptoPro-A)", 32, |k| {
        gost28147::Gost28147::new(k, gost28147::ParamSet::CryptoProA).expect("key")
    });
    cipher(&mut t, "DES", 8, |k| des::Des::new(k).expect("key"));
    cipher(&mut t, "3DES (24-octet key)", 24, |k| {
        des::TripleDes::new(k).expect("key")
    });
    cipher(&mut t, "RC2-128 (effective 128)", 16, |k| {
        rc2::Rc2::new(k, 128).expect("key")
    });
    cipher(&mut t, "RC2-40 (5-octet key, effective 40)", 5, |k| {
        rc2::Rc2::new(k, 40).expect("key")
    });
    cipher(&mut t, "RC5-32/12/16", 16, |k| {
        rc5::Rc5::new(k, 12).expect("key")
    });
    cipher(&mut t, "CAST-128 (16-octet key)", 16, |k| {
        cast128::Cast128::new(k).expect("key")
    });
    cipher(&mut t, "CAST-128 (10-octet key, 12 rounds)", 10, |k| {
        cast128::Cast128::new(k).expect("key")
    });
    cipher(&mut t, "Twofish-128", 16, |k| {
        cryptokit::twofish::Twofish::new(k).expect("key")
    });
    cipher(&mut t, "Twofish-256", 32, |k| {
        cryptokit::twofish::Twofish::new(k).expect("key")
    });
    cipher(&mut t, "Serpent-128", 16, |k| {
        cryptokit::serpent::Serpent::new(k).expect("key")
    });
    cipher(&mut t, "Serpent-256", 32, |k| {
        cryptokit::serpent::Serpent::new(k).expect("key")
    });
    cipher(&mut t, "IDEA", 16, |k| {
        cryptokit::idea::Idea::new(k).expect("key")
    });
    t.finish();
}

// ------------------------------------------------------------------------------------------- AEAD modes

/// An AEAD with `seal_detached`/`open_detached`: tag mismatch position, key class, message class.
macro_rules! aead_suite {
    ($t:expr, $name:expr, $klen:expr, $nlen:expr, $tlen:expr, |$k:ident| $mk:expr) => {{
        let t: &mut Table = $t;
        let (klen, nlen, tlen): (usize, usize, usize) = ($klen, $nlen, $tlen);
        let key = Rng(11).vec(klen);
        let nonce = Rng(12).vec(nlen);
        let aad = Rng(13).vec(13);
        let msg = Rng(14).vec(64);
        let fixed = {
            let $k: &[u8] = &key;
            $mk
        };
        let mut sealed = msg.clone();
        let mut tag = vec![0u8; tlen];
        fixed
            .seal_detached(&nonce, &aad, &mut sealed, &mut tag)
            .expect("seal");
        t.go(
            &format!("{} open, bad tag", $name),
            "tag wrong in the first octet / in the last octet",
            |c, _| {
                let mut x = tag.clone();
                let i = if is_a(c) { 0 } else { tlen - 1 };
                x[i] ^= 1;
                x
            },
            |x| {
                let mut buf = sealed.clone();
                let r = fixed.open_detached(&nonce, &aad, &mut buf, x);
                assert!(r.is_err());
            },
        );
        t.go(
            &format!("{} key setup + seal", $name),
            "key all zero / key uniform",
            |c, r| r.zero_or_random(is_a(c), klen),
            |kk| {
                let $k: &[u8] = kk;
                let m = $mk;
                let mut buf = msg.clone();
                let mut tg = vec![0u8; tlen];
                m.seal_detached(&nonce, &aad, &mut buf, &mut tg)
                    .expect("seal");
                black_box((&buf, &tg));
            },
        );
        t.go(
            &format!("{} seal, fixed key", $name),
            "message all zero / message uniform",
            |c, r| r.zero_or_random(is_a(c), 64),
            |m| {
                let mut tg = vec![0u8; tlen];
                fixed.seal_detached(&nonce, &aad, m, &mut tg).expect("seal");
                black_box((&m, &tg));
            },
        );
        t.go(
            &format!("{} open, fixed key, valid tag", $name),
            "message all zero / message uniform",
            |c, r| {
                let m = r.zero_or_random(is_a(c), 64);
                let mut buf = m;
                let mut tg = vec![0u8; tlen];
                fixed
                    .seal_detached(&nonce, &aad, &mut buf, &mut tg)
                    .expect("seal");
                (buf, tg)
            },
            |(buf, tg)| {
                let mut b = buf.clone();
                fixed.open_detached(&nonce, &aad, &mut b, tg).expect("open");
                black_box(&b);
            },
        );
    }};
}

#[test]
#[ignore = "timing_new: statistical timing, release only"]
fn timing_new_aead_modes() {
    use cryptokit::aead::Aead;
    use cryptokit::ccm::AesCcm;
    use cryptokit::gcm::{Aes128Gcm, Aes256Gcm};
    use cryptokit::gcmsiv::AesGcmSiv;
    use cryptokit::ocb::AesOcb;
    use cryptokit::{aes, kuznyechik, magma, mgm};
    header("AEAD modes");
    let mut t = Table::new();
    aead_suite!(&mut t, "AES-128-GCM", 16, 12, 16, |k| Aes128Gcm::new(k)
        .expect("k"));
    aead_suite!(&mut t, "AES-256-GCM", 32, 12, 16, |k| Aes256Gcm::new(k)
        .expect("k"));
    aead_suite!(&mut t, "AES-128-OCB (tag 16)", 16, 12, 16, |k| AesOcb::new(
        k, 16
    )
    .expect("k"));
    aead_suite!(&mut t, "AES-256-OCB (tag 12)", 32, 12, 12, |k| AesOcb::new(
        k, 12
    )
    .expect("k"));
    aead_suite!(&mut t, "AES-128-GCM-SIV", 16, 12, 16, |k| AesGcmSiv::new(k)
        .expect("k"));
    aead_suite!(&mut t, "AES-256-GCM-SIV", 32, 12, 16, |k| AesGcmSiv::new(k)
        .expect("k"));
    aead_suite!(&mut t, "AES-128-CCM (tag 16)", 16, 12, 16, |k| AesCcm::new(
        k
    )
    .expect("k"));
    aead_suite!(&mut t, "MGM over Kuznyechik (tag 16)", 32, 16, 16, |k| {
        mgm::Mgm::new(kuznyechik::Kuznyechik::new(k).expect("k")).expect("mgm")
    });
    aead_suite!(&mut t, "MGM over Magma (tag 8)", 32, 8, 8, |k| {
        mgm::Mgm::new(magma::Magma::new(k).expect("k")).expect("mgm")
    });
    // MGM nonce: top bit clear
    let _ = aes::Aes::new(&[0u8; 16]);
    let _: Option<&dyn Aead> = None;
    t.finish();
}

#[test]
#[ignore = "timing_new: statistical timing, release only"]
fn timing_new_siv_cmac_xcbc() {
    use cryptokit::cmac::Cmac;
    use cryptokit::siv::Siv;
    use cryptokit::xcbc::Xcbc;
    use cryptokit::{aes, kuznyechik};
    header("AES-SIV, CMAC, XCBC");
    let mut t = Table::new();
    for klen in [32usize, 64] {
        let name = format!("AES-SIV ({klen}-octet key)");
        let key = Rng(21).vec(klen);
        let siv = Siv::new(&key).expect("siv");
        let ad: [&[u8]; 1] = [&[7u8; 13]];
        let msg = Rng(22).vec(64);
        let mut ct = msg.clone();
        let v = siv.encrypt_detached(&ad, &mut ct).expect("seal");
        t.go(
            &format!("{name} decrypt, bad V"),
            "V wrong in the first octet / in the last octet",
            |c, _| {
                let mut x = v;
                x[if is_a(c) { 0 } else { 15 }] ^= 1;
                x
            },
            |x| {
                let mut buf = ct.clone();
                assert!(siv.decrypt_detached(&ad, &mut buf, x).is_err());
            },
        );
        t.go(
            &format!("{name} key setup + encrypt"),
            "key all zero / key uniform",
            |c, r| r.zero_or_random(is_a(c), klen),
            |k| {
                let s = Siv::new(k).expect("siv");
                let mut buf = msg.clone();
                black_box(s.encrypt_detached(&ad, &mut buf).expect("seal"));
            },
        );
        t.go(
            &format!("{name} encrypt, fixed key"),
            "message all zero / message uniform",
            |c, r| r.zero_or_random(is_a(c), 64),
            |m| {
                black_box(siv.encrypt_detached(&ad, m).expect("seal"));
            },
        );
    }
    for klen in [16usize, 32] {
        let key = Rng(31).vec(klen);
        let cmac = Cmac::new(aes::Aes::new(&key).expect("key")).expect("cmac");
        let msg = Rng(32).vec(100);
        let tag = cmac.mac(&msg);
        let name = format!("AES-{}-CMAC", klen * 8);
        t.go(
            &format!("{name} verify, bad tag"),
            "tag wrong in the first octet / in the last octet",
            |c, _| {
                let mut x = tag;
                x[if is_a(c) { 0 } else { 15 }] ^= 1;
                x
            },
            |x| {
                assert!(cmac.verify(&msg, x).is_err());
            },
        );
        t.go(
            &format!("{name} key setup + mac"),
            "key all zero / key uniform",
            |c, r| r.zero_or_random(is_a(c), klen),
            |k| {
                let m = Cmac::new(aes::Aes::new(k).expect("key")).expect("cmac");
                black_box(m.mac(&msg));
            },
        );
        t.go(
            &format!("{name} mac, fixed key"),
            "message all zero / message uniform; lengths 100 and 96 (block multiple) in turn",
            |c, r| r.zero_or_random(is_a(c), 100),
            |m| {
                black_box(cmac.mac(m));
                black_box(cmac.mac(&m[..96]));
            },
        );
    }
    {
        let cmac =
            Cmac::new(kuznyechik::Kuznyechik::new(&Rng(33).vec(32)).expect("key")).expect("cmac");
        let msg = Rng(34).vec(100);
        let tag = cmac.mac(&msg);
        t.go(
            "Kuznyechik-CMAC verify, bad tag",
            "tag wrong in the first octet / in the last octet",
            |c, _| {
                let mut x = tag;
                x[if is_a(c) { 0 } else { 15 }] ^= 1;
                x
            },
            |x| {
                assert!(cmac.verify(&msg, x).is_err());
            },
        );
    }
    {
        let key = Rng(41).vec(16);
        let x = Xcbc::new(&key).expect("xcbc");
        let msg = Rng(42).vec(100);
        let tag = x.mac(&msg);
        t.go(
            "AES-XCBC-MAC verify, bad tag",
            "tag wrong in the first octet / in the last octet",
            |c, _| {
                let mut v = tag;
                v[if is_a(c) { 0 } else { 15 }] ^= 1;
                v
            },
            |v| {
                assert!(x.verify(&msg, v).is_err());
            },
        );
        t.go(
            "AES-XCBC-MAC key setup + mac",
            "key all zero / key uniform",
            |c, r| r.zero_or_random(is_a(c), 16),
            |k| {
                let m = Xcbc::new(k).expect("xcbc");
                black_box(m.mac(&msg));
            },
        );
        t.go(
            "AES-XCBC-MAC mac, fixed key",
            "message all zero / message uniform; lengths 100 and 96 in turn",
            |c, r| r.zero_or_random(is_a(c), 100),
            |m| {
                black_box(x.mac(m));
                black_box(x.mac(&m[..96]));
            },
        );
    }
    t.finish();
}

// ------------------------------------------------------------------------- keyed hashes and derivations

struct Mac;

/// How many HMACs the deterministic signers of this file asked for (the RFC 6979 retries show in it).
static MAC_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl ecdsa::Hmac for Mac {
    fn output_len(&self) -> usize {
        32
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        MAC_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut m = Hmac::<Sha256>::new(key);
        for p in parts {
            m.update(p);
        }
        m.finalize().as_bytes().to_vec()
    }
}

#[test]
#[ignore = "timing_new: statistical timing, release only"]
fn timing_new_hmac_and_kdfs() {
    use cryptokit::argon2::{self, Inputs, Params, Variant};
    use cryptokit::hash::Hash;
    use cryptokit::prf::HmacPrf;
    use cryptokit::sha2::{Sha384, Sha512};
    use cryptokit::sha3::Sha3_256;
    use cryptokit::{hkdf, ikeprf, pbkdf2, scrypt, sshkdf, tlsprf};
    header(
        "HMAC and derivations (scrypt and Argon2d/id index memory by data on purpose: expected differences)",
    );
    let mut t = Table::new();

    fn hmac_rows<H: Hash>(t: &mut Table, name: &str) {
        let key = Rng(1).vec(32);
        let msg = Rng(2).vec(100);
        t.go(
            &format!("HMAC-{name} mac"),
            "key all zero / key uniform",
            |c, r| r.zero_or_random(is_a(c), 32),
            |k| {
                black_box(Hmac::<H>::mac(k, &msg));
            },
        );
        t.go(
            &format!("HMAC-{name} mac, fixed key"),
            "message all zero / message uniform",
            |c, r| r.zero_or_random(is_a(c), 100),
            |m| {
                black_box(Hmac::<H>::mac(&key, m));
            },
        );
        let tag = Hmac::<H>::mac(&key, &msg);
        let tl = tag.as_bytes().len();
        t.go(
            &format!("HMAC-{name} verify"),
            "expected tag wrong in the first octet / in the last octet",
            |c, _| {
                let mut x = tag.as_bytes().to_vec();
                x[if is_a(c) { 0 } else { tl - 1 }] ^= 1;
                x
            },
            |x| {
                let mut m = Hmac::<H>::new(&key);
                m.update(&msg);
                assert!(!m.verify(x));
            },
        );
    }
    hmac_rows::<Sha384>(&mut t, "SHA-384");
    hmac_rows::<Sha512>(&mut t, "SHA-512");
    hmac_rows::<Sha3_256>(&mut t, "SHA3-256");

    t.go(
        "HKDF-SHA256 extract",
        "IKM all zero / IKM uniform (salt uniform fixed)",
        |c, r| r.zero_or_random(is_a(c), 32),
        |ikm| {
            black_box(hkdf::extract::<Sha256>(&[9u8; 32], ikm));
        },
    );
    t.go(
        "HKDF-SHA256 expand",
        "PRK all zero / PRK uniform; 64 octets out",
        |c, r| r.zero_or_random(is_a(c), 32),
        |prk| {
            let mut okm = [0u8; 64];
            hkdf::expand::<Sha256>(prk, b"info", &mut okm).expect("expand");
            black_box(okm);
        },
    );
    t.go(
        "PBKDF2-HMAC-SHA256 (64 iterations)",
        "password all zero / password uniform",
        |c, r| r.zero_or_random(is_a(c), 16),
        |pw| {
            let mut out = [0u8; 32];
            pbkdf2::pbkdf2::<Sha256>(pw, b"salt", 64, &mut out).expect("pbkdf2");
            black_box(out);
        },
    );
    t.go(
        "TLS 1.2 PRF (SHA-256)",
        "secret all zero / secret uniform; 100 octets out",
        |c, r| r.zero_or_random(is_a(c), 48),
        |sec| {
            let mut out = [0u8; 100];
            tlsprf::prf_tls12::<Sha256>(sec, b"key expansion", &[&[1u8; 32], &[2u8; 32]], &mut out)
                .expect("prf");
            black_box(out);
        },
    );
    t.go(
        "SSH KDF (SHA-256), RFC 4253 section 7.2",
        "K all zero / K uniform; 64 octets out",
        |c, r| r.zero_or_random(is_a(c), 33),
        |k| {
            let mut out = [0u8; 64];
            sshkdf::derive::<Sha256>(k, &[3u8; 32], b'A', &[4u8; 32], &mut out).expect("kdf");
            black_box(out);
        },
    );
    t.go(
        "IKEv2 prf+ (HMAC-SHA-256)",
        "key all zero / key uniform; 96 octets out",
        |c, r| r.zero_or_random(is_a(c), 32),
        |k| {
            let mut out = [0u8; 96];
            ikeprf::prf_plus(&HmacPrf::<Sha256>::new(k), b"seed", &mut out).expect("prf+");
            black_box(out);
        },
    );
    for (variant, label) in [
        (Variant::Argon2i, "Argon2i"),
        (Variant::Argon2d, "Argon2d (by design data-indexed)"),
        (
            Variant::Argon2id,
            "Argon2id (second half data-indexed by design)",
        ),
    ] {
        let params = Params::new(64, 2, 1).expect("params");
        t.go(
            &format!("{label}, 64 KiB, t=2"),
            "password all zero / password uniform",
            |c, r| r.zero_or_random(is_a(c), 16),
            |pw| {
                let mut out = [0u8; 32];
                argon2::argon2(
                    variant,
                    &Inputs::new(pw, b"saltsaltsalt"),
                    &params,
                    &mut out,
                )
                .expect("argon2");
                black_box(out);
            },
        );
    }
    let sp = scrypt::Params::new(256, 8, 1).expect("params");
    t.go(
        "scrypt (N=256, r=8, p=1; ROMix indexes memory by data on purpose)",
        "password all zero / password uniform",
        |c, r| r.zero_or_random(is_a(c), 16),
        |pw| {
            let mut out = [0u8; 32];
            scrypt::scrypt(pw, b"salt", &sp, &mut out).expect("scrypt");
            black_box(out);
        },
    );
    t.finish();
}

// --------------------------------------------------------------------------------------------------- RSA

#[allow(clippy::needless_pass_by_value)]
fn rsa_rows(t: &mut Table, bits: usize) {
    use cross_rsa::gen_key;
    use cryptokit::bignum::Uint;
    use cryptokit::rsa::{HashAlg, RsaPrivateKey, RsaPublicKey};
    use rsa_hashes::AllHasher;
    let k = gen_key(0x5eed_0b1e, bits, 65537);
    let key = RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).expect("key");
    let public = RsaPublicKey::from_be_bytes(&k.n, &k.e).expect("pub");
    let (n, e) = (
        Uint::from_be_bytes(&k.n).expect("n"),
        Uint::from_be_bytes(&k.e).expect("e"),
    );
    let len = k.n.len();
    let enc_raw = |em: &[u8]| {
        Uint::from_be_bytes(em)
            .expect("em")
            .mod_exp(&e, &n)
            .expect("exp")
            .to_be_bytes_padded(len)
            .expect("pad")
    };
    let h = AllHasher;
    let alg = HashAlg::Sha256;
    let label = b"label";

    // valid OAEP ciphertext against a random block (the latter fails every check)
    t.go(
        &format!("RSA-{bits} OAEP-SHA-256 decrypt"),
        "valid ciphertext / random block (invalid)",
        |c, r| {
            if is_a(c) {
                let msg = r.vec((len - 66).min(32));
                let seed = r.vec(32);
                public
                    .encrypt_oaep(&h, alg, alg, label, &msg, &seed)
                    .expect("enc")
            } else {
                let mut em = r.vec(len);
                em[0] = 0;
                enc_raw(&em)
            }
        },
        |ct| {
            black_box(key.decrypt_oaep(&h, alg, alg, label, black_box(ct)).ok());
        },
    );
    // the oracle of Manger: the first octet of the encoded block nonzero against zero with the rest random
    t.go(
        &format!("RSA-{bits} OAEP-SHA-256 decrypt, both invalid"),
        "first octet of EM nonzero / first octet zero (lHash mismatch)",
        |c, r| {
            let mut em = r.vec(len);
            em[0] = u8::from(is_a(c));
            enc_raw(&em)
        },
        |ct| {
            assert!(
                key.decrypt_oaep(&h, alg, alg, label, black_box(ct))
                    .is_err()
            );
        },
    );
    // a block with the right lHash and a bad separator against a valid one is not constructible without the
    // seed; the valid message length is the next secret: empty against the longest message
    t.go(
        &format!("RSA-{bits} OAEP-SHA-256 decrypt, both valid"),
        "message empty / message of the maximum length k - 66",
        |c, r| {
            let msg = r.vec(if is_a(c) { 0 } else { len - 66 });
            let seed = r.vec(32);
            public
                .encrypt_oaep(&h, alg, alg, label, &msg, &seed)
                .expect("enc")
        },
        |ct| {
            black_box(
                key.decrypt_oaep(&h, alg, alg, label, black_box(ct))
                    .expect("dec"),
            );
        },
    );
    // PKCS #1 v1.5 decrypt (the Result-returning form)
    let block = |kind: u8, r: &mut Rng| {
        let mut em = r.vec(len);
        em[0] = 0;
        match kind {
            // valid, 32-octet message
            0 => {
                em[1] = 2;
                for b in &mut em[2..len - 33] {
                    if *b == 0 {
                        *b = 1;
                    }
                }
                em[len - 33] = 0;
            }
            // right header, no separator at all
            1 => {
                em[1] = 2;
                for b in &mut em[2..] {
                    if *b == 0 {
                        *b = 1;
                    }
                }
            }
            // wrong second octet, separator present
            _ => {
                em[1] = 1;
                em[len - 33] = 0;
            }
        }
        enc_raw(&em)
    };
    t.go(
        &format!("RSA-{bits} decrypt_pkcs1_v15"),
        "valid block / random block",
        |c, r| {
            if is_a(c) {
                block(0, r)
            } else {
                enc_raw(&{
                    let mut e = r.vec(len);
                    e[0] = 0;
                    e
                })
            }
        },
        |ct| {
            black_box(key.decrypt_pkcs1_v15(black_box(ct)).ok());
        },
    );
    t.go(
        &format!("RSA-{bits} decrypt_pkcs1_v15, both invalid"),
        "header 00 02 but no separator / wrong second octet with a separator",
        |c, r| block(if is_a(c) { 1 } else { 2 }, r),
        |ct| {
            assert!(key.decrypt_pkcs1_v15(black_box(ct)).is_err());
        },
    );
    t.go(
        &format!("RSA-{bits} decrypt_pkcs1_v15_fixed, both invalid"),
        "header 00 02 but no separator / wrong second octet with a separator",
        |c, r| block(if is_a(c) { 1 } else { 2 }, r),
        |ct| {
            black_box(key.decrypt_pkcs1_v15_fixed(black_box(ct), &[0xee; 32]));
        },
    );
    // verification: public data, so a difference is not a leak of a secret; measured because the brief asks
    let digest: [u8; 32] = Rng(77).bytes();
    let sig = key.sign_pkcs1_v15(alg, &digest).expect("sign");
    t.go(
        &format!("RSA-{bits} verify_pkcs1_v15 (public data)"),
        "digest differs from the signed one in the first octet / in the last octet",
        |c, _| {
            let mut d = digest;
            d[if is_a(c) { 0 } else { 31 }] ^= 1;
            d
        },
        |d| {
            assert!(public.verify_pkcs1_v15(alg, d, &sig).is_err());
        },
    );
    t.go(
        &format!("RSA-{bits} verify_pkcs1_v15 (public data)"),
        "signature valid / signature random (bad padding)",
        |c, r| {
            if is_a(c) {
                sig.clone()
            } else {
                let mut s = r.vec(len);
                s[0] = 0;
                s
            }
        },
        |s| {
            black_box(public.verify_pkcs1_v15(alg, &digest, s).is_ok());
        },
    );
    t.go(
        &format!("RSA-{bits} sign_pkcs1_v15"),
        "digest all zero / digest uniform",
        |c, r| r.zero_or_random(is_a(c), 32),
        |d| {
            black_box(key.sign_pkcs1_v15(alg, d).expect("sign"));
        },
    );
}

#[test]
#[ignore = "timing_new: statistical timing, release only"]
fn timing_new_rsa_oaep_and_pkcs1() {
    header(
        "RSA: OAEP unpadding, PKCS #1 v1.5 decrypt and verify (1024 bits: the private operation dominates; 640 bits: the unpadding is a larger share)",
    );
    let mut t = Table::new();
    rsa_rows(&mut t, 640);
    rsa_rows(&mut t, 1024);
    t.finish();
}

// -------------------------------------------------------------------------- ECDH and ECDSA, all curves

/// Scalar size, ECDH and ECDSA classes on one curve whose API is generated by the crate's macros.
macro_rules! curve_suite {
    ($t:expr, $label:expr, $ec:ident, $sig:path) => {{
        use $sig as sig;
        let t: &mut Table = $t;
        let label = $label;
        let len = cryptokit::$ec::SCALAR_LEN;
        let small = |r: &mut Rng| loop {
            let v = r.small_or_random(true, len);
            if let Ok(k) = cryptokit::$ec::SecretKey::from_bytes(&v) {
                break k;
            }
        };
        let uniform = |r: &mut Rng| loop {
            let v = r.vec(len);
            if let Ok(k) = cryptokit::$ec::SecretKey::from_random_octets(&v) {
                break k;
            }
        };
        let any = |c: Class, r: &mut Rng| if is_a(c) { small(r) } else { uniform(r) };
        let peer = uniform(&mut Rng(99)).public_key();
        t.go(
            &format!("{label} ecdh"),
            "scalar below 2^32 / scalar uniform",
            |c, r| any(c, r),
            |sk| {
                black_box(cryptokit::$ec::ecdh(black_box(sk), black_box(&peer)).expect("ecdh"));
            },
        );
        t.go(
            &format!("{label} ecdsa sign_deterministic"),
            "key below 2^32 / key uniform; digest uniform",
            |c, r| (any(c, r), r.vec(len)),
            |(sk, d)| {
                black_box(sig::sign_deterministic(sk, d, &Mac).expect("sign"));
            },
        );
        let fixed = uniform(&mut Rng(98));
        t.go(
            &format!("{label} ecdsa sign_deterministic, fixed key"),
            "digest all zero / digest uniform",
            |c, r| r.zero_or_random(is_a(c), len),
            |d| {
                black_box(sig::sign_deterministic(&fixed, d, &Mac).expect("sign"));
            },
        );
        t.go(
            &format!("{label} ecdsa sign_with_nonce, fixed key and nonce"),
            "digest all zero / digest uniform",
            |c, r| r.zero_or_random(is_a(c), len),
            |d| {
                let mut k = vec![0u8; len];
                k[len - 1] = 7;
                k[len - 2] = 0x5a;
                black_box(sig::sign_with_nonce(&fixed, d, &k).expect("sign"));
            },
        );
        t.go(
            &format!("{label} ecdsa sign_with_nonce, fixed key"),
            "nonce 1 / nonce uniform; digest uniform",
            |c, r| {
                let k = if is_a(c) {
                    let mut v = vec![0u8; len];
                    v[len - 1] = 1;
                    v
                } else {
                    uniform(r).expose_bytes().to_vec()
                };
                (k, r.vec(len))
            },
            |(k, d)| {
                black_box(sig::sign_with_nonce(&fixed, d, k).expect("sign"));
            },
        );
    }};
}

/// Why the "digest all zero / digest uniform" rows of the deterministic signers can differ in time without any
/// secret being involved: RFC 6979 section 3.2 step h draws candidates until one lies in `[1, n - 1]`, and for a
/// curve whose order is well below `2^bits` (brainpoolP384r1: 0.55 of it) that takes one HMAC round more than half
/// of the time. A fixed digest has a fixed round count and a uniform one has a varying count. The test counts the
/// HMAC calls of the harness's `Mac` and needs no timing, so it runs in the ordinary `cargo test`.
#[test]
fn rfc6979_rounds_vary_with_the_digest_on_curves_with_a_low_order() {
    use std::sync::atomic::Ordering;
    let key = cryptokit::bp384r1::SecretKey::from_random_octets(&Rng(1).vec(48)).expect("key");
    let mut rng = Rng(2);
    let mut counts = std::collections::BTreeMap::new();
    for _ in 0..200 {
        let d = rng.vec(48);
        let before = MAC_CALLS.load(Ordering::Relaxed);
        ecdsa::bp384r1::sign_deterministic(&key, &d, &Mac).expect("sign");
        *counts
            .entry(MAC_CALLS.load(Ordering::Relaxed) - before)
            .or_insert(0usize) += 1;
    }
    println!(
        "brainpoolP384r1 sign_deterministic: HMAC calls per signature -> signatures: {counts:?}"
    );
    assert!(counts.len() >= 2, "the HMAC count never varied: {counts:?}");
}

#[test]
#[ignore = "timing_new: statistical timing, release only"]
fn timing_new_ec_prime_curves() {
    header("ECDH and ECDSA, prime curves not covered by tests/constant_time.rs");
    let mut t = Table::new();
    curve_suite!(&mut t, "P-192", p192, cryptokit::ecdsa::p192);
    curve_suite!(&mut t, "P-224", p224, cryptokit::ecdsa::p224);
    curve_suite!(&mut t, "secp256k1", secp256k1, cryptokit::ecdsa::secp256k1);
    curve_suite!(
        &mut t,
        "brainpoolP224r1",
        bp224r1,
        cryptokit::ecdsa::bp224r1
    );
    curve_suite!(
        &mut t,
        "brainpoolP256r1",
        bp256r1,
        cryptokit::ecdsa::bp256r1
    );
    curve_suite!(
        &mut t,
        "brainpoolP320r1",
        bp320r1,
        cryptokit::ecdsa::bp320r1
    );
    curve_suite!(
        &mut t,
        "brainpoolP384r1",
        bp384r1,
        cryptokit::ecdsa::bp384r1
    );
    curve_suite!(
        &mut t,
        "brainpoolP512r1",
        bp512r1,
        cryptokit::ecdsa::bp512r1
    );
    t.finish();
}

#[test]
#[ignore = "timing_new: statistical timing, release only"]
fn timing_new_ec_binary_curves() {
    header("ECDH and ECDSA, binary curves (GF(2^m), src/gf2m.rs)");
    let mut t = Table::new();
    curve_suite!(&mut t, "K-233", sectk233, cryptokit::ecdsa::sectk233);
    curve_suite!(&mut t, "B-233", sectb233, cryptokit::ecdsa::sectb233);
    curve_suite!(&mut t, "K-283", sectk283, cryptokit::ecdsa::sectk283);
    curve_suite!(&mut t, "B-283", sectb283, cryptokit::ecdsa::sectb283);
    curve_suite!(&mut t, "K-409", sectk409, cryptokit::ecdsa::sectk409);
    curve_suite!(&mut t, "B-409", sectb409, cryptokit::ecdsa::sectb409);
    curve_suite!(&mut t, "K-571", sectk571, cryptokit::ecdsa::sectk571);
    curve_suite!(&mut t, "B-571", sectb571, cryptokit::ecdsa::sectb571);
    t.finish();
}

// --------------------------------------------------------------------------------------- GOST R 34.10

#[test]
#[ignore = "timing_new: statistical timing, release only"]
fn timing_new_gost3410() {
    use cryptokit::gost3410::{ParamSet, PublicKey, SecretKey, shared_x_le};
    header("GOST R 34.10-2012");
    let mut t = Table::new();
    for (set, name) in [
        (ParamSet::Gc256A, "GC256A"),
        (ParamSet::Gc256C, "GC256C"),
        (ParamSet::Gc512A, "GC512A"),
        (ParamSet::Gc512C, "GC512C (Edwards)"),
    ] {
        let len = set.scalar_len();
        let small = |r: &mut Rng| loop {
            let v = r.small_or_random(true, len);
            if let Ok(k) = SecretKey::from_be_bytes(set, &v) {
                break k;
            }
        };
        let uniform = |r: &mut Rng| loop {
            let v = r.vec(len);
            if let Ok(k) = SecretKey::from_random_octets(set, &v) {
                break k;
            }
        };
        let any = |c: Class, r: &mut Rng| if is_a(c) { small(r) } else { uniform(r) };
        let peer: PublicKey = uniform(&mut Rng(5)).public_key();
        t.go(
            &format!("GOST 34.10 {name} public_key"),
            "scalar below 2^32 / scalar uniform",
            |c, r| any(c, r),
            |sk| {
                black_box(sk.public_key());
            },
        );
        t.go(
            &format!("GOST 34.10 {name} key agreement (x coordinate)"),
            "scalar below 2^32 / scalar uniform",
            |c, r| any(c, r),
            |sk| {
                black_box(shared_x_le(sk, &peer).expect("agree"));
            },
        );
        let fixed = uniform(&mut Rng(6));
        t.go(
            &format!("GOST 34.10 {name} sign_with_nonce, fixed key"),
            "nonce 1 / nonce uniform; digest uniform",
            |c, r| {
                let k = if is_a(c) {
                    let mut v = vec![0u8; len];
                    v[len - 1] = 1;
                    v
                } else {
                    uniform(r).expose_be_bytes()
                };
                (k, r.vec(len))
            },
            |(k, d)| {
                black_box(fixed.sign_with_nonce(d, k).expect("sign"));
            },
        );
        t.go(
            &format!("GOST 34.10 {name} sign_with_nonce, fixed nonce"),
            "key below 2^32 / key uniform; digest uniform",
            |c, r| (any(c, r), r.vec(len)),
            |(sk, d)| {
                let mut k = vec![0u8; len];
                k[len - 1] = 7;
                k[len - 2] = 0x5a;
                black_box(sk.sign_with_nonce(d, &k).expect("sign"));
            },
        );
    }
    t.finish();
}

// ----------------------------------------------------------------------------------------- DSA and DH

#[test]
#[ignore = "timing_new: statistical timing, release only"]
fn timing_new_dsa_and_dh() {
    use cryptokit::{dh, dsa, ffdhe, modp};
    header("DSA (RFC 6979 A.2.1 1024/160 group), finite-field DH (ffdhe2048, MODP-2048)");
    let mut t = Table::new();
    // the group of RFC 6979 A.2.1 from the vendored vector file
    let data = include_str!("data/rfc6979_dsa.tsv");
    let (mut p, mut q, mut g) = (vec![], vec![], vec![]);
    for line in data.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        if f.first() == Some(&"param") && f.get(1) == Some(&"dsa1024_160") {
            let hex = f[3];
            let hex = if hex.len() % 2 == 1 {
                format!("0{hex}")
            } else {
                hex.to_owned()
            };
            let v: Vec<u8> = (0..hex.len() / 2)
                .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
                .collect();
            match f[2] {
                "p" => p = v,
                "q" => q = v,
                "g" => g = v,
                _ => {}
            }
        }
    }
    let params = dsa::Parameters::new(&p, &q, &g).expect("params");
    let qlen = q.len();
    let key_of = |c: Class, r: &mut Rng| loop {
        let v = r.small_or_random(is_a(c), qlen);
        if let Ok(k) = dsa::SecretKey::from_bytes(&params, &v) {
            break k;
        }
    };
    t.go(
        "DSA-1024/160 public_key",
        "x below 2^32 / x uniform",
        |c, r| key_of(c, r),
        |sk| {
            black_box(sk.public_key());
        },
    );
    t.go(
        "DSA-1024/160 sign_deterministic (HMAC-SHA-256)",
        "x below 2^32 / x uniform; digest uniform",
        |c, r| (key_of(c, r), r.vec(32)),
        |(sk, d)| {
            black_box(
                dsa::sign_deterministic(sk, d, &dsa::HmacOf::<Sha256>::default()).expect("sign"),
            );
        },
    );
    let fixed = key_of(Class::B, &mut Rng(8));
    t.go(
        "DSA-1024/160 sign_with_nonce, fixed key",
        "nonce 1 / nonce uniform below q",
        |c, r| {
            if is_a(c) {
                let mut v = vec![0u8; qlen];
                v[qlen - 1] = 1;
                v
            } else {
                loop {
                    let mut v = r.vec(qlen);
                    v[0] &= 0x7f;
                    if v.iter().any(|&b| b != 0) {
                        break v;
                    }
                }
            }
        },
        |k| {
            black_box(dsa::sign_with_nonce(&fixed, &[0x42; 32], k).expect("sign"));
        },
    );
    // Diagnosis of the row above. `r = (g^k mod p) mod q` is public, and a constant nonce makes it a constant: a
    // fixed-against-random class then also tests how the public reduction `rem` depends on the value it reduces.
    // Nonce 1 against nonce 2 (both constant), a fixed random nonce against uniform ones, and a nonce below 2^32
    // (whose `r` is still unpredictable) against uniform ones separate the two explanations.
    let uniform_nonce = |r: &mut Rng| loop {
        let mut v = r.vec(qlen);
        v[0] &= 0x7f;
        if v.iter().any(|&b| b != 0) {
            break v;
        }
    };
    t.go(
        "DSA-1024/160 sign_with_nonce, fixed key (diagnosis)",
        "nonce 1 / nonce 2 (both constant)",
        |c, _| {
            let mut v = vec![0u8; qlen];
            v[qlen - 1] = if is_a(c) { 1 } else { 2 };
            v
        },
        |k| {
            black_box(dsa::sign_with_nonce(&fixed, &[0x42; 32], k).expect("sign"));
        },
    );
    let one_fixed = uniform_nonce(&mut Rng(31));
    t.go(
        "DSA-1024/160 sign_with_nonce, fixed key (diagnosis)",
        "one fixed uniform nonce / fresh uniform nonces",
        |c, r| {
            if is_a(c) {
                one_fixed.clone()
            } else {
                uniform_nonce(r)
            }
        },
        |k| {
            black_box(dsa::sign_with_nonce(&fixed, &[0x42; 32], k).expect("sign"));
        },
    );
    t.go(
        "DSA-1024/160 sign_with_nonce, fixed key (diagnosis)",
        "nonce below 2^32 (r unpredictable) / nonce uniform",
        |c, r| {
            if is_a(c) {
                r.small_or_random(true, qlen)
            } else {
                uniform_nonce(r)
            }
        },
        |k| {
            black_box(dsa::sign_with_nonce(&fixed, &[0x42; 32], k).expect("sign"));
        },
    );
    // The suspect itself: `Uint::rem` (a variable-time division, documented as such) of a 1024-bit value by q.
    {
        use cryptokit::bignum::Uint;
        let qu = Uint::from_be_bytes(&q).expect("q");
        let fixed_w = Rng(55).vec(p.len());
        t.go(
            "Uint::rem, 1024-bit dividend by the 160-bit q (variable time by design)",
            "one fixed dividend / fresh uniform dividends",
            |c, r| {
                Uint::from_be_bytes(&if is_a(c) {
                    fixed_w.clone()
                } else {
                    r.vec(p.len())
                })
                .expect("w")
            },
            |w| {
                black_box(w.rem(&qu).expect("rem"));
            },
        );
    }
    // The constant-time reduction that `sign_scalar` now uses for `r`, on the same operands as the row above.
    {
        use cryptokit::bignum::Uint;
        let qu = Uint::from_be_bytes(&q).expect("q");
        let fixed_w = Rng(55).vec(p.len());
        let limbs = p.len() / 8;
        t.go(
            "Uint::rem_odd_fixed_width, 1024-bit dividend by the 160-bit q",
            "one fixed dividend / fresh uniform dividends",
            |c, r| {
                Uint::from_be_bytes(&if is_a(c) {
                    fixed_w.clone()
                } else {
                    r.vec(p.len())
                })
                .expect("w")
            },
            |w| {
                black_box(w.rem_odd_fixed_width(&qu, limbs).expect("rem"));
            },
        );
    }
    t.go(
        "DSA-1024/160 sign_with_nonce, fixed key",
        "digest all zero / digest uniform; nonce 3",
        |c, r| r.zero_or_random(is_a(c), 32),
        |d| {
            black_box(
                dsa::sign_with_nonce(&fixed, d, &{
                    let mut v = vec![0u8; qlen];
                    v[qlen - 1] = 3;
                    v
                })
                .expect("sign"),
            );
        },
    );

    // finite-field DH, named groups of the TLS registry
    let group = ffdhe::Group::Ffdhe2048;
    let peer = ffdhe::SecretKey::from_random_octets(group, &Rng(3).vec(group.exponent_len()))
        .expect("key")
        .public_key();
    t.go(
        "ffdhe2048 public_key and agree",
        "private octets all zero / uniform (top bit forced)",
        |c, r| {
            ffdhe::SecretKey::from_random_octets(
                group,
                &r.zero_or_random(is_a(c), group.exponent_len()),
            )
            .expect("key")
        },
        |sk| {
            black_box(ffdhe::agree(sk, &peer).expect("agree"));
            black_box(sk.public_key());
        },
    );
    let ng = modp::NamedGroup::Modp2048.group();
    let ngl = ng.prime_bits() / 8;
    let mk = |octets: &[u8]| dh::SecretKey::from_random_octets(&ng, octets).expect("key");
    let dpeer = mk(&Rng(4).vec(ngl)).public_key();
    t.go(
        "MODP-2048 dh agree and public_key",
        "private octets all zero / uniform",
        |c, r| mk(&r.zero_or_random(is_a(c), ngl)),
        |sk| {
            black_box(dh::agree(sk, &dpeer).expect("agree"));
            black_box(sk.public_key());
        },
    );
    t.finish();
}

// ------------------------------------------------------------------------------------------- SLH-DSA

#[test]
#[ignore = "timing_new: statistical timing, release only"]
fn timing_new_slhdsa() {
    use cryptokit::slhdsa::{ParameterSet, SlhDsaKey};
    header("SLH-DSA signing key handling (the -f sets; one signature costs milliseconds)");
    let mut t = Table::new();
    for (set, name) in [
        (ParameterSet::Shake128f, "SLH-DSA-SHAKE-128f"),
        (ParameterSet::Sha2_128f, "SLH-DSA-SHA2-128f"),
    ] {
        let n = set.n();
        t.go(
            &format!("{name} from_seeds + sign_deterministic"),
            "SK.seed, SK.prf, PK.seed all zero / uniform; message uniform",
            |c, r| (r.zero_or_random(is_a(c), 3 * n), r.vec(48)),
            |(seeds, m)| {
                let key =
                    SlhDsaKey::from_seeds(set, &seeds[..n], &seeds[n..2 * n], &seeds[2 * n..])
                        .expect("key");
                black_box(key.sign_deterministic(m, b"ctx").expect("sign"));
            },
        );
        let seeds = Rng(9).vec(3 * n);
        let key = SlhDsaKey::from_seeds(set, &seeds[..n], &seeds[n..2 * n], &seeds[2 * n..])
            .expect("key");
        t.go(
            &format!("{name} from_private_key_bytes (the key as stored)"),
            "stored key of all-zero seeds / of uniform seeds",
            |c, r| {
                let sd = r.zero_or_random(is_a(c), 3 * n);
                SlhDsaKey::from_seeds(set, &sd[..n], &sd[n..2 * n], &sd[2 * n..])
                    .expect("key")
                    .private_key_bytes()
                    .to_vec()
            },
            |sk| {
                black_box(SlhDsaKey::from_private_key_bytes(set, sk).expect("key"));
            },
        );
        t.go(
            &format!("{name} sign_deterministic, fixed key"),
            "message all zero / message uniform",
            |c, r| r.zero_or_random(is_a(c), 48),
            |m| {
                black_box(key.sign_deterministic(m, b"ctx").expect("sign"));
            },
        );
    }
    t.finish();
}

// ------------------------------------------------------------------------ EdDSA and the Montgomery curves

#[test]
#[ignore = "timing_new: statistical timing, release only"]
fn timing_new_eddsa_and_montgomery() {
    use cryptokit::{ed448, ed25519, x448, x25519};
    header("Ed25519, Ed448, X25519, X448");
    let mut t = Table::new();
    t.go(
        "Ed25519 from_seed + public_key + sign",
        "seed all zero / seed uniform; message uniform",
        |c, r| (r.zero_or_random(is_a(c), 32), r.vec(64)),
        |(seed, m)| {
            let sk = ed25519::SecretKey::from_seed(seed.as_slice().try_into().expect("32"));
            black_box(sk.public_key());
            black_box(sk.sign(m));
        },
    );
    let sk = ed25519::SecretKey::from_seed(Rng(1).bytes());
    t.go(
        "Ed25519 sign, fixed key",
        "message all zero / message uniform",
        |c, r| r.zero_or_random(is_a(c), 64),
        |m| {
            black_box(sk.sign(m));
        },
    );
    let pk = sk.public_key();
    let good = sk.sign(b"fixed message");
    t.go(
        "Ed25519 verify (public data)",
        "signature valid / s half flipped",
        |c, _| {
            let mut s = good;
            if !is_a(c) {
                s[40] ^= 1;
            }
            s
        },
        |s| {
            black_box(ed25519::verify(&pk, b"fixed message", s).is_ok());
        },
    );
    t.go(
        "Ed448 from_seed + public_key + sign",
        "seed all zero / seed uniform; message uniform",
        |c, r| (r.zero_or_random(is_a(c), 57), r.vec(64)),
        |(seed, m)| {
            let sk = ed448::SecretKey::from_seed(seed.as_slice().try_into().expect("57"));
            black_box(sk.public_key());
            black_box(sk.sign(m));
        },
    );
    let sk4 = ed448::SecretKey::from_seed(Rng(2).bytes());
    t.go(
        "Ed448 sign, fixed key",
        "message all zero / message uniform",
        |c, r| r.zero_or_random(is_a(c), 64),
        |m| {
            black_box(sk4.sign(m));
        },
    );
    t.go(
        "X25519 scalar multiplication",
        "scalar all zero / scalar uniform",
        |c, r| r.zero_or_random(is_a(c), 32),
        |k| {
            black_box(x25519::x25519(
                k.as_slice().try_into().expect("32"),
                &x25519::BASEPOINT,
            ));
        },
    );
    let peer25 = x25519::SecretKey::from_random_octets(Rng(3).bytes()).public_key();
    t.go(
        "X25519 diffie_hellman, fixed peer",
        "scalar all zero / scalar uniform",
        |c, r| {
            x25519::SecretKey::from_random_octets(
                r.zero_or_random(is_a(c), 32).try_into().expect("32"),
            )
        },
        |sk| {
            black_box(x25519::diffie_hellman(sk, &peer25).expect("dh"));
        },
    );
    let peer48 = x448::SecretKey::from_random_octets(Rng(4).bytes()).public_key();
    t.go(
        "X448 diffie_hellman, fixed peer",
        "scalar all zero / scalar uniform",
        |c, r| {
            x448::SecretKey::from_random_octets(
                r.zero_or_random(is_a(c), 56).try_into().expect("56"),
            )
        },
        |sk| {
            black_box(x448::diffie_hellman(sk, &peer48).expect("dh"));
        },
    );
    t.go(
        "X448 scalar multiplication",
        "scalar low Hamming weight / high (0x00.. / 0xff..)",
        |c, _| vec![if is_a(c) { 0u8 } else { 0xff }; 56],
        |k| {
            let u = x448::SecretKey::from_random_octets([3u8; 56]).public_key();
            black_box(x448::x448(k.as_slice().try_into().expect("56"), &u));
        },
    );
    t.finish();
}

// ---------------------------------------------------------------------------------------------- hybrids

#[test]
#[ignore = "timing_new: statistical timing, release only"]
fn timing_new_hybrids() {
    use cryptokit::hybrid::{
        SshClientKey, SshMethod, TlsClientKey, TlsGroup, ssh_server_reply, tls_encapsulate,
    };
    header("hybrid key exchanges (ML-KEM plus a curve)");
    let mut t = Table::new();
    for group in TlsGroup::ALL {
        let name = group.name();
        // the key from a generator of zero octets against a generator of random octets
        t.go(
            &format!("TLS {name} decapsulate"),
            "key from a generator of zeros (last octet 1) / from a random one; valid share",
            |c, r| {
                let (key, share) = if is_a(c) {
                    TlsClientKey::generate(group, &mut ZeroRng).expect("gen")
                } else {
                    TlsClientKey::generate(group, &mut HRng(Rng(r.next()))).expect("gen")
                };
                let (server, _) =
                    tls_encapsulate(group, &share, &mut HRng(Rng(r.next()))).expect("enc");
                (key, server)
            },
            |(key, server)| {
                black_box(key.decapsulate(server).expect("dec"));
            },
        );
        let (key, share) = TlsClientKey::generate(group, &mut HRng(Rng(0x77))).expect("gen");
        let (valid, _) = tls_encapsulate(group, &share, &mut HRng(Rng(0x78))).expect("enc");
        t.go(
            &format!("TLS {name} decapsulate, fixed key"),
            "valid share / ML-KEM ciphertext corrupted (implicit rejection; classical share kept)",
            |c, r| {
                let mut s = valid.clone();
                if !is_a(c) {
                    // the first octets of the ML-KEM part for the groups with ML-KEM first, the last for the others
                    let at = match group {
                        TlsGroup::X25519MlKem768 => 5,
                        _ => 5 + group.server_share_len() - group.mlkem().ciphertext_len(),
                    };
                    let b = r.bytes::<8>();
                    for (i, x) in b.iter().enumerate() {
                        s[at + i] ^= x | 1;
                    }
                }
                s
            },
            |s| {
                black_box(key.decapsulate(s).expect("dec"));
            },
        );
    }
    for method in [
        SshMethod::Mlkem768Nistp256Sha256,
        SshMethod::Mlkem1024Nistp384Sha384,
        SshMethod::Mlkem768X25519Sha256,
    ] {
        t.go(
            &format!("SSH {method:?} finish"),
            "key from a generator of zeros (last octet 1) / from a random one; valid reply",
            |c, r| {
                let (key, init) = if is_a(c) {
                    SshClientKey::generate(method, &mut ZeroRng).expect("gen")
                } else {
                    SshClientKey::generate(method, &mut HRng(Rng(r.next()))).expect("gen")
                };
                let (reply, _) =
                    ssh_server_reply(method, &init, &mut HRng(Rng(r.next()))).expect("reply");
                (key, reply)
            },
            |(key, reply)| {
                black_box(key.finish(reply).expect("finish"));
            },
        );
    }
    t.finish();
}
