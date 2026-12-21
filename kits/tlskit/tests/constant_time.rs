//! A dudect-style statistical timing harness, std only, and the measurements made with it.
//!
//! **What this is.** A two-class test in the manner of Reparaz, Balasch and Verbauwhede, "Dude, is my code
//! constant time?" (DATE 2017): inputs of two classes are fed to the code under test in a random interleaved
//! order, each call (or small batch of calls) is timed with `std::time::Instant`, and Welch's t-statistic on the
//! two timing populations says whether they differ. The measurements are cropped at percentiles of the pooled
//! sample (a few slow outliers, caused by interrupts and the scheduler, otherwise swamp the means) and the
//! largest `|t|` over the uncropped and the cropped populations is the statistic. Before each real measurement a
//! *null* run of the same code with the same input in both classes gives a noise baseline on this machine at this
//! moment; the real result is compared with `max(10, 1.5 * baseline)`.
//!
//! **What this is not.** Proof. A small `|t|` says that no timing difference larger than a stated effect size
//! was seen on this machine, with this compiler, in this run, for the input classes chosen; it says nothing about
//! other classes, other CPUs, other compilers or other optimisation levels, and a leak far below the noise is
//! invisible. A large `|t|` is evidence of a leak (the positive control below proves the harness can see one).
//! No second-order (centred-product) test is done. See `docs/notes/constant-time.md` for the results and the
//! limits.
//!
//! **Tests.** The non-ignored tests at the end check the statistic (hand-computed values, cropping), the
//! positive control (a deliberately early-exit comparison must be detected), and one deterministic
//! operation-count property. The measurements are `#[ignore]`d: wall-clock tests are flaky on a loaded
//! machine. Run them in release mode, one thread, on a quiet machine:
//!
//! ```text
//! cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1
//! ```
//!
//! `TLSKIT_CT_SCALE=4` multiplies every sample count (default 1). Debug builds are refused: the numbers would
//! be about the unoptimised code.

#![allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::many_single_char_names,
    clippy::too_many_lines,
    reason = "a numeric harness: counts are far below 2^52, and t, n, m, s are the statistic's own names"
)]

mod common;

use std::hint::black_box;
use std::time::Instant;

use tlskit::aead::Aead;
use tlskit::aes::Aes;
use tlskit::chacha::ChaCha20Poly1305;
use tlskit::gcm::{Aes128Gcm, Aes256Gcm};
use tlskit::hash::{Digest, Hash};
use tlskit::hmac::Hmac;
use tlskit::record::{MacAlg, Tls12Protection, Tls12Receiver};
use tlskit::sha2::Sha256;
use tlskit::{cbc, ct, ecdsa, p256, x25519};

// ------------------------------------------------------------------------------------------ the harness

/// A small xorshift64* generator; the harness needs unpredictability of the class order, not cryptography.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            *b = self.next().to_le_bytes()[3];
        }
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        self.fill(&mut out);
        out
    }
}

/// Which of the two input classes a measurement belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Class {
    A,
    B,
}

/// Running mean and sum of squared deviations (Welford).
#[derive(Clone, Copy, Default, Debug)]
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

/// Welch's t-statistic for the difference of two means with unequal variances. A zero denominator gives
/// zero when the means agree and infinity when they do not.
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

/// The `q`-quantile (0..=1) of an ascending sorted slice, nearest rank.
fn quantile(sorted: &[f64], q: f64) -> f64 {
    let i = ((sorted.len() - 1) as f64 * q).round() as usize;
    sorted[i]
}

/// Percentile cut-offs of the pooled sample. `1.0` is the uncropped population.
const CROPS: [f64; 6] = [1.0, 0.99, 0.95, 0.90, 0.75, 0.50];

/// The result of analysing one set of measurements.
#[derive(Debug)]
struct Analysis {
    /// `(crop quantile, t)` for every crop level.
    t: Vec<(f64, f64)>,
    max_abs_t: f64,
    /// Mean per-call time of each class over the 90 percent crop, in nanoseconds.
    mean_a: f64,
    mean_b: f64,
    /// Pooled standard deviation of one measurement over the same crop.
    sd: f64,
    n: usize,
}

/// Welch's t of the two classes at every crop level.
fn analyse(samples: &[(Class, f64)]) -> Analysis {
    let mut pooled: Vec<f64> = samples.iter().map(|s| s.1).collect();
    pooled.sort_by(|a, b| a.partial_cmp(b).expect("no NaN"));
    let mut t = Vec::new();
    let (mut mean_a, mut mean_b, mut sd) = (0.0, 0.0, 0.0);
    for q in CROPS {
        let cut = quantile(&pooled, q);
        let (mut a, mut b) = (Moments::default(), Moments::default());
        for &(c, x) in samples {
            if x <= cut {
                match c {
                    Class::A => a.push(x),
                    Class::B => b.push(x),
                }
            }
        }
        t.push((q, welch_t(&a, &b)));
        if (q - 0.90).abs() < 1e-9 {
            mean_a = a.mean;
            mean_b = b.mean;
            sd = f64::midpoint(a.variance(), b.variance()).sqrt();
        }
    }
    let max_abs_t = t.iter().map(|x| x.1.abs()).fold(0.0, f64::max);
    Analysis {
        t,
        max_abs_t,
        mean_a,
        mean_b,
        sd,
        n: samples.len(),
    }
}

/// Parameters of one measurement.
#[derive(Clone, Copy)]
struct Cfg {
    /// Measurements in total, before `TLSKIT_CT_SCALE`.
    n: usize,
    /// Calls of the code under test inside one timed region.
    reps: u32,
}

fn scale() -> usize {
    std::env::var("TLSKIT_CT_SCALE")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&s: &usize| s >= 1)
        .unwrap_or(1)
}

/// Draws `cfg.n` measurements. For each: a class is chosen at random, `prep` builds the inputs for it (not
/// timed), and `body` is timed over `cfg.reps` calls; the sample is the time per call in nanoseconds. With
/// `null` the class label is still random but `prep` is always asked for class A, so the two populations are
/// drawn from one distribution.
fn collect<S>(
    cfg: Cfg,
    null: bool,
    seed: u64,
    prep: &mut dyn FnMut(Class, &mut Rng) -> S,
    body: &mut dyn FnMut(&mut S),
) -> Vec<(Class, f64)> {
    let mut rng = Rng(seed);
    let n = cfg.n * scale();
    let mut out = Vec::with_capacity(n);
    for i in 0..n + 200 {
        let class = if rng.next() >> 63 == 0 {
            Class::A
        } else {
            Class::B
        };
        let mut s = prep(if null { Class::A } else { class }, &mut rng);
        let t0 = Instant::now();
        for _ in 0..cfg.reps {
            body(black_box(&mut s));
        }
        let dt = t0.elapsed().as_nanos() as f64 / f64::from(cfg.reps);
        drop(s);
        if i >= 200 {
            out.push((class, dt)); // the first 200 are warm-up
        }
    }
    out
}

/// The verdict of a null run and a real run of one target.
struct Outcome {
    base: Analysis,
    real: Analysis,
    threshold: f64,
}

impl Outcome {
    fn leaks(&self) -> bool {
        self.real.max_abs_t >= self.threshold
    }
}

/// The floor of the decision threshold. dudect itself calls `|t| > 4.5` "probably a leak" and `> 10` "definitely";
/// the floor here is the higher of the two because the machine is a general-purpose one with a scheduler, and
/// ten is where a null run on it practically never reaches (the baseline column shows what it did reach).
const T_FLOOR: f64 = 10.0;

/// Runs the null experiment, then the real one, prints a table and returns both.
#[allow(clippy::assertions_on_constants, reason = "refuse a debug build")]
fn run<S>(
    name: &str,
    classes: &str,
    cfg: Cfg,
    mut prep: impl FnMut(Class, &mut Rng) -> S,
    mut body: impl FnMut(&mut S),
) -> Outcome {
    assert!(
        !cfg!(debug_assertions),
        "timing measurements are about the optimised code: run with --release"
    );
    let base_samples = collect(cfg, true, 0x0bad_5eed, &mut prep, &mut body);
    let base = analyse(&base_samples);
    let real_samples = collect(cfg, false, 0x5eed_f00d, &mut prep, &mut body);
    let real = analyse(&real_samples);
    let threshold = T_FLOOR.max(1.5 * base.max_abs_t);
    // The smallest difference of means this run could have resolved: t = d / (sd * sqrt(2 / (n / 2))).
    let resolvable = threshold * real.sd * (4.0 / real.n as f64).sqrt();
    println!("{name} [{classes}]");
    println!(
        "  n {} reps {}  A {:.1} ns  B {:.1} ns  diff {:+.2} ns ({:+.3}%)  sd/measurement {:.1} ns",
        real.n,
        cfg.reps,
        real.mean_a,
        real.mean_b,
        real.mean_a - real.mean_b,
        100.0 * (real.mean_a - real.mean_b) / real.mean_b,
        real.sd
    );
    let fmt = |a: &Analysis| {
        a.t.iter()
            .map(|(q, t)| format!("{:.0}%:{t:+.1}", q * 100.0))
            .collect::<Vec<_>>()
            .join(" ")
    };
    println!("  null  max|t| {:6.1}   [{}]", base.max_abs_t, fmt(&base));
    println!("  real  max|t| {:6.1}   [{}]", real.max_abs_t, fmt(&real));
    println!(
        "  threshold {threshold:.1}; difference of means it could resolve about {resolvable:.2} ns => {}",
        if real.max_abs_t >= threshold {
            "LEAK SEEN"
        } else {
            "no leak seen"
        }
    );
    Outcome {
        base,
        real,
        threshold,
    }
}

/// The comparison a constant-time one must not be: it stops at the first differing octet.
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

/// The positive control: a mismatch at the first octet against one at the last octet of 4096, through the
/// naive comparison. Returns the outcome; the harness is blind (and every other result meaningless) unless
/// this is a leak with a large `|t|`.
fn control(quiet: bool) -> f64 {
    let base = vec![0x5au8; 4096];
    let mut early = base.clone();
    early[0] ^= 1;
    let mut late = base.clone();
    late[4095] ^= 1;
    let cfg = Cfg { n: 3000, reps: 20 };
    let mut prep = |c: Class, _: &mut Rng| if c == Class::A { &early } else { &late };
    let mut body = |s: &mut &Vec<u8>| {
        black_box(naive_eq(black_box(&base), black_box(s)));
    };
    let samples = collect(cfg, false, 0xc0de, &mut prep, &mut body);
    let a = analyse(&samples);
    if !quiet {
        println!(
            "positive control (naive early-exit compare, mismatch first vs last of 4096): A {:.0} ns B {:.0} ns max|t| {:.0}",
            a.mean_a, a.mean_b, a.max_abs_t
        );
    }
    a.max_abs_t
}

fn assert_harness_sees_a_leak() {
    let t = control(false);
    assert!(
        t > 50.0,
        "the harness cannot see an early exit (max|t| {t:.1}); every other number would mean nothing"
    );
}

fn assert_no_leak(o: &Outcome) {
    assert!(
        !o.leaks(),
        "timing difference between input classes: max|t| {:.1} against threshold {:.1} (null run {:.1})",
        o.real.max_abs_t,
        o.threshold,
        o.base.max_abs_t
    );
}

// ------------------------------------------------------------------------------------------- the targets

/// A tag-sized string with one octet flipped, for class A at `first`, for class B at `last`.
fn flip(tag: &[u8], at_first: bool) -> Vec<u8> {
    let mut t = tag.to_vec();
    let i = if at_first { 0 } else { t.len() - 1 };
    t[i] ^= 1;
    t
}

#[test]
#[ignore = "timing smoke test (dudect-style measurement): cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1"]
fn measure_ct_eq_early_versus_late_mismatch() {
    assert_harness_sees_a_leak();
    // The comparison helper itself, at the lengths the crate uses: a 12-octet TLS 1.2 verify_data, a 16-octet
    // AEAD tag, a 32-octet SHA-256 digest or TLS 1.3 Finished, a 48-octet SHA-384 one, and a large buffer.
    for len in [12usize, 16, 32, 48, 4096] {
        let reps = if len > 64 { 2000 } else { 20_000 };
        let o = run(
            &format!("ct::eq, {len} octets"),
            "A mismatch in octet 0, B mismatch in the last octet",
            Cfg { n: 40_000, reps },
            |c, rng| {
                let mut expected = vec![0u8; len];
                rng.fill(&mut expected);
                let got = flip(&expected, c == Class::A);
                (expected, got)
            },
            |(e, g)| {
                black_box(ct::eq(black_box(e), black_box(g)));
            },
        );
        assert_no_leak(&o);
    }
    // The same function on equal strings against a late mismatch: the accept path against the reject path.
    let o = run(
        "ct::eq, 32 octets",
        "A equal, B mismatch in the last octet",
        Cfg {
            n: 40_000,
            reps: 20_000,
        },
        |c, rng| {
            let expected: [u8; 32] = rng.bytes();
            let mut got = expected;
            if c == Class::B {
                got[31] ^= 1;
            }
            (expected, got)
        },
        |(e, g)| {
            black_box(ct::eq(black_box(e), black_box(g)));
        },
    );
    assert_no_leak(&o);
}

#[test]
#[ignore = "timing smoke test (dudect-style measurement): cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1"]
fn measure_finished_verify_over_ct_eq() {
    assert_harness_sees_a_leak();
    // The Finished check of every engine is `ct::eq(expected, body)` after a length check, so this is the
    // function measured above on the sizes a Finished has (12 for TLS 1.2, 32 and 48 for TLS 1.3), where the
    // expected value is the (secret-keyed) output of a PRF or HMAC and the peer controls `body`.
    for len in [12usize, 32, 48] {
        let o = run(
            &format!("Finished verify, {len} octets, ct::eq after the length check"),
            "A body wrong in octet 0, B body wrong in octet last",
            Cfg {
                n: 40_000,
                reps: 20_000,
            },
            |c, rng| {
                let mut expected = vec![0u8; len];
                rng.fill(&mut expected);
                let body = flip(&expected, c == Class::A);
                (expected, body)
            },
            |(expected, body)| {
                let ok = body.len() == len && ct::eq(black_box(expected), black_box(body));
                black_box(ok);
            },
        );
        assert_no_leak(&o);
    }
}

#[test]
#[ignore = "timing smoke test (dudect-style measurement): cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1"]
fn measure_aead_tag_failure_position() {
    assert_harness_sees_a_leak();
    // The tag compare alone (the cost of the cipher dominates `open`, so this is the sensitive form).
    let o = run(
        "AEAD tag compare (ct::eq on 16 octets)",
        "A first octet wrong, B last octet wrong",
        Cfg {
            n: 40_000,
            reps: 20_000,
        },
        |c, rng| {
            let expected: [u8; 16] = rng.bytes();
            (expected.to_vec(), flip(&expected, c == Class::A))
        },
        |(e, g)| {
            black_box(ct::eq(black_box(e), black_box(g)));
        },
    );
    assert_no_leak(&o);

    // `open_detached` over pre-built ciphertexts whose tag is wrong in the first or the last octet.
    let gcm = Aes128Gcm::new(&[7u8; 16]).expect("key");
    let gcm256 = Aes256Gcm::new(&[7u8; 32]).expect("key");
    let chacha = ChaCha20Poly1305::new(&[9u8; 32]).expect("key");
    let ciphers: [(&str, &dyn Aead); 3] = [
        ("AES-128-GCM", &gcm),
        ("AES-256-GCM", &gcm256),
        ("ChaCha20-Poly1305", &chacha),
    ];
    for (name, aead) in ciphers {
        let o = run(
            &format!("{name} open_detached, 64-octet record, bad tag"),
            "A tag wrong in octet 0, B tag wrong in octet 15",
            Cfg {
                n: 200_000,
                reps: 4,
            },
            |c, rng| {
                let nonce: [u8; 12] = rng.bytes();
                let aad: [u8; 13] = rng.bytes();
                let mut data: [u8; 64] = rng.bytes();
                let mut tag = [0u8; 16];
                aead.seal_detached(&nonce, &aad, &mut data, &mut tag)
                    .expect("seal");
                let bad = flip(&tag, c == Class::A);
                (nonce, aad, data, bad)
            },
            |(nonce, aad, data, bad)| {
                let mut buf = *data;
                let r = aead.open_detached(nonce, aad, &mut buf, bad);
                assert!(r.is_err(), "a flipped tag must be refused");
            },
        );
        assert_no_leak(&o);
    }
}

#[test]
#[ignore = "timing smoke test (dudect-style measurement): cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1"]
fn measure_hmac_finalize_and_verify() {
    assert_harness_sees_a_leak();
    // verify: expected tag wrong in the first or the last octet.
    let o = run(
        "HMAC-SHA-256 verify, 100-octet message",
        "A expected wrong in octet 0, B in octet 31",
        Cfg { n: 40_000, reps: 8 },
        |c, rng| {
            let key: [u8; 32] = rng.bytes();
            let msg: [u8; 100] = rng.bytes();
            let tag = Hmac::<Sha256>::mac(&key, &msg);
            (key, msg, flip(tag.as_bytes(), c == Class::A))
        },
        |(key, msg, expected)| {
            let mut m = Hmac::<Sha256>::new(key);
            m.update(msg);
            black_box(m.verify(expected));
        },
    );
    assert_no_leak(&o);
    // finalize: the key's value (all zero against all one octets, and the length around the block size).
    let o = run(
        "HMAC-SHA-256 mac, 32-octet key",
        "A key all 0x00, B key all 0xff",
        Cfg { n: 40_000, reps: 8 },
        |c, rng| {
            let key = if c == Class::A {
                [0u8; 32]
            } else {
                [0xffu8; 32]
            };
            let msg: [u8; 100] = rng.bytes();
            (key, msg)
        },
        |(key, msg)| {
            black_box(Hmac::<Sha256>::mac(black_box(key), black_box(msg)));
        },
    );
    assert_no_leak(&o);
    // finalize: message classes (all zero against random), same key.
    let o = run(
        "HMAC-SHA-256 mac, fixed key, 100-octet message",
        "A message all zero, B message random",
        Cfg { n: 40_000, reps: 8 },
        |c, rng| {
            let msg: [u8; 100] = if c == Class::A {
                [0u8; 100]
            } else {
                rng.bytes()
            };
            msg
        },
        |msg| {
            black_box(Hmac::<Sha256>::mac(
                black_box(&[0x42u8; 32]),
                black_box(msg),
            ));
        },
    );
    assert_no_leak(&o);
}

#[test]
#[ignore = "timing smoke test (dudect-style measurement): cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1"]
fn measure_x25519_scalar_weight() {
    assert_harness_sees_a_leak();
    // Free bits are 3..=253 after clamping. Low weight: about eight random bits set. High: about eight cleared.
    let o = run(
        "x25519, fixed peer, scalar Hamming weight",
        "A about 8 set bits, B about 246 set bits",
        Cfg { n: 40_000, reps: 1 },
        |c, rng| {
            let mut k = if c == Class::A {
                [0u8; 32]
            } else {
                [0xffu8; 32]
            };
            for _ in 0..8 {
                let i = rng.below(256);
                k[i / 8] ^= 1 << (i % 8);
            }
            k
        },
        |k| {
            black_box(x25519::x25519(black_box(k), &x25519::BASEPOINT));
        },
    );
    assert_no_leak(&o);
    // The ladder swaps when consecutive scalar bits differ. A constant scalar never swaps and an alternating one
    // swaps at every step, but both are perfectly predictable to a branch predictor, so a swap done with a branch
    // instead of a mask would not show between them (found by mutation: it did not). What shows is
    // unpredictability: a uniformly random scalar (swap or not at random) against a constant one.
    let o = run(
        "x25519, fixed peer, conditional-swap predictability",
        "A uniformly random scalar (unpredictable swaps), B constant bits (never swap), about 8 bits flipped in B",
        Cfg { n: 40_000, reps: 1 },
        |c, rng| {
            if c == Class::A {
                let k: [u8; 32] = rng.bytes();
                return k;
            }
            let mut k = [0xffu8; 32];
            for _ in 0..8 {
                let i = rng.below(256);
                k[i / 8] ^= 1 << (i % 8);
            }
            k
        },
        |k| {
            black_box(x25519::x25519(black_box(k), &x25519::BASEPOINT));
        },
    );
    assert_no_leak(&o);
    // Fixed scalar against random scalars (the usual dudect fixed-vs-random form).
    let o = run(
        "x25519, fixed peer, fixed scalar against random scalars",
        "A one fixed scalar, B uniformly random",
        Cfg { n: 40_000, reps: 1 },
        |c, rng| {
            if c == Class::A {
                [0x55u8; 32]
            } else {
                rng.bytes()
            }
        },
        |k| {
            black_box(x25519::x25519(black_box(k), &x25519::BASEPOINT));
        },
    );
    assert_no_leak(&o);
}

/// RFC 6979 needs an HMAC from the caller; this one is over SHA-256.
struct Mac;

impl ecdsa::Hmac for Mac {
    fn output_len(&self) -> usize {
        32
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut m = Hmac::<Sha256>::new(key);
        for p in parts {
            m.update(p);
        }
        m.finalize().as_bytes().to_vec()
    }
}

/// A P-256 private scalar below `n`: `small` has only its low 32 bits non-zero (about 224 leading zero bits),
/// otherwise uniform below `0x7f00...`.
fn p256_scalar(small: bool, rng: &mut Rng) -> p256::SecretKey {
    loop {
        let mut d = [0u8; 32];
        if small {
            rng.fill(&mut d[28..]);
        } else {
            rng.fill(&mut d);
            d[0] &= 0x7f;
        }
        if let Ok(k) = p256::SecretKey::from_bytes(&d) {
            return k;
        }
    }
}

#[test]
#[ignore = "timing smoke test (dudect-style measurement): cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1"]
fn measure_p256_ecdh_and_ecdsa_scalar_classes() {
    assert_harness_sees_a_leak();
    let mut r = Rng(77);
    let peer = p256_scalar(false, &mut r).public_key();
    let o = run(
        "P-256 ecdh, fixed peer, private scalar size",
        "A scalar below 2^32, B uniform 255-bit",
        Cfg { n: 40_000, reps: 1 },
        |c, rng| p256_scalar(c == Class::A, rng),
        |sk| {
            black_box(p256::ecdh(black_box(sk), black_box(&peer)).expect("ecdh"));
        },
    );
    assert_no_leak(&o);

    let o = run(
        "P-256 ecdsa sign_deterministic, private key size",
        "A key below 2^32, B uniform 255-bit",
        Cfg { n: 30_000, reps: 1 },
        |c, rng| (p256_scalar(c == Class::A, rng), rng.bytes::<32>()),
        |(sk, digest)| {
            black_box(ecdsa::p256::sign_deterministic(sk, digest, &Mac).expect("sign"));
        },
    );
    assert_no_leak(&o);
    let key = p256_scalar(false, &mut r);
    let o = run(
        "P-256 ecdsa sign_deterministic, digest",
        "A digest all zero, B digest random",
        Cfg { n: 30_000, reps: 1 },
        |c, rng| {
            if c == Class::A {
                [0u8; 32]
            } else {
                rng.bytes::<32>()
            }
        },
        |digest| {
            black_box(ecdsa::p256::sign_deterministic(&key, digest, &Mac).expect("sign"));
        },
    );
    assert_no_leak(&o);
}

#[test]
#[ignore = "timing smoke test (dudect-style measurement): cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1"]
fn measure_rsa_fixed_decrypt_plaintext_classes() {
    use common::{TestKey, gen_key};
    use tlskit::bignum::Uint;
    use tlskit::rsa::RsaPrivateKey;
    assert_harness_sees_a_leak();
    // 1024 bits keeps the run bounded (a decrypt is a few hundred microseconds); the code path is the same
    // fixed-width ladder at every width.
    let k: TestKey = gen_key(0x5eed_0b1e, 1024, 65537);
    let key = RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).expect("key");
    let (n, e) = (
        Uint::from_be_bytes(&k.n).unwrap(),
        Uint::from_be_bytes(&k.e).unwrap(),
    );
    let len = k.n.len();
    let enc = |em: &[u8]| {
        Uint::from_be_bytes(em)
            .unwrap()
            .mod_exp(&e, &n)
            .unwrap()
            .to_be_bytes_padded(len)
            .unwrap()
    };
    let fallback = [0xeeu8; 48];
    // A block of the PKCS #1 shape (00 02 PS 00 message) or one of random octets below n.
    let block = |valid: bool, rng: &mut Rng| {
        let mut em = vec![0u8; len];
        rng.fill(&mut em);
        em[0] = 0;
        if valid {
            em[1] = 2;
            for b in &mut em[2..len - 49] {
                if *b == 0 {
                    *b = 1;
                }
            }
            em[len - 49] = 0;
        }
        em
    };
    let o = run(
        "RSA-1024 decrypt_pkcs1_v15_fixed",
        "A conforming padded block (valid), B random block (invalid padding)",
        Cfg { n: 15_000, reps: 1 },
        |c, rng| enc(&block(c == Class::A, rng)),
        |ct_bytes| {
            black_box(key.decrypt_pkcs1_v15_fixed(black_box(ct_bytes), &fallback));
        },
    );
    assert_no_leak(&o);
    // Plaintext weight: all-ones message octets against all-zero ones (inside a valid block).
    let weight = |ones: bool, rng: &mut Rng| {
        let mut em = block(true, rng);
        for b in &mut em[len - 48..] {
            *b = if ones { 0xff } else { 0x00 };
        }
        em
    };
    let o = run(
        "RSA-1024 decrypt_pkcs1_v15_fixed, message octets",
        "A message 0xff x 48, B message 0x00 x 48",
        Cfg { n: 15_000, reps: 1 },
        |c, rng| enc(&weight(c == Class::A, rng)),
        |ct_bytes| {
            black_box(key.decrypt_pkcs1_v15_fixed(black_box(ct_bytes), &fallback));
        },
    );
    assert_no_leak(&o);
}

/// A TLS 1.2 CBC-HMAC-SHA-256 record (AES-128, sequence number 0, `application_data`, 1.2) of `body` octets
/// after the IV, holding `content` bytes of content and `pad_len` octets of padding; `claim` overrides the
/// padding length byte (to make the padding invalid).
fn cbc_record(rng: &mut Rng, kb: &[u8], body: usize, pad_len: usize, claim: Option<u8>) -> Vec<u8> {
    let content = body - 32 - (pad_len + 1);
    let mut aad = 0u64.to_be_bytes().to_vec();
    aad.extend_from_slice(&[23, 3, 3]);
    aad.extend_from_slice(&u16::try_from(content).unwrap().to_be_bytes());
    let mut msg = vec![0u8; content];
    rng.fill(&mut msg);
    let mut mac_in = aad;
    mac_in.extend_from_slice(&msg);
    let tag = Hmac::<Sha256>::mac(&kb[..32], &mac_in);
    let mut plain = msg;
    plain.extend_from_slice(tag.as_bytes());
    plain.extend(std::iter::repeat_n(
        u8::try_from(pad_len).unwrap(),
        pad_len + 1,
    ));
    if let Some(c) = claim {
        *plain.last_mut().unwrap() = c;
    }
    let iv: [u8; 16] = rng.bytes();
    let aes = Aes::new(&kb[64..80]).unwrap();
    cbc::encrypt_in_place(&aes, &iv, &mut plain).unwrap();
    let mut rec = vec![23, 3, 3];
    rec.extend_from_slice(&u16::try_from(16 + body).unwrap().to_be_bytes());
    rec.extend_from_slice(&iv);
    rec.extend_from_slice(&plain);
    rec
}

#[test]
#[ignore = "timing smoke test (dudect-style measurement): cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1"]
fn measure_cbc_padding_and_record() {
    assert_harness_sees_a_leak();
    // The padding check alone, on a 512-octet decrypted record with a 32-octet MAC.
    let o = run(
        "cbc::check_tls12_padding, 512 octets, mac_len 32",
        "A padding length 0, B padding length 255 (both valid)",
        Cfg {
            n: 40_000,
            reps: 200,
        },
        |c, rng| {
            let mut p = vec![0u8; 512];
            rng.fill(&mut p);
            let pad = if c == Class::A { 0 } else { 255 };
            let n = p.len();
            for b in &mut p[n - 1 - pad..] {
                *b = u8::try_from(pad).unwrap();
            }
            p
        },
        |p| {
            black_box(cbc::check_tls12_padding(black_box(p), 32));
        },
    );
    assert_no_leak(&o);
    let o = run(
        "cbc::check_tls12_padding, 512 octets, mac_len 32",
        "A valid padding (length 15), B invalid (claims 200, bytes differ)",
        Cfg {
            n: 40_000,
            reps: 200,
        },
        |c, rng| {
            let mut p = vec![0u8; 512];
            rng.fill(&mut p);
            let n = p.len();
            if c == Class::A {
                for b in &mut p[n - 16..] {
                    *b = 15;
                }
            } else {
                p[n - 1] = 200;
            }
            p
        },
        |p| {
            black_box(cbc::check_tls12_padding(black_box(p), 32));
        },
    );
    assert_no_leak(&o);

    // The whole record path (decrypt, padding scan, 256 candidate MACs): `Tls12Receiver::read`.
    let prot = Tls12Protection::AesCbcHmac {
        aes_key_len: 16,
        mac: MacAlg::Sha256,
    };
    let kb: Vec<u8> = (0..prot.key_block_len())
        .map(|i| (i * 7 + 3) as u8)
        .collect();
    let make_rx = || {
        let blk = prot.split_key_block(&kb).expect("key block");
        let mut rx = Tls12Receiver::new();
        rx.install(&blk.client).expect("install");
        rx
    };
    let body = 512;
    let o = run(
        "Tls12Receiver::read, AES-128-CBC-HMAC-SHA-256, 512-octet body",
        "A valid record with padding length 0, B valid record with padding length 255",
        Cfg { n: 20_000, reps: 1 },
        |c, rng| {
            let pad = if c == Class::A { 0 } else { 255 };
            (make_rx(), cbc_record(rng, &kb, body, pad, None))
        },
        |(rx, rec)| {
            let r = rx.read(black_box(rec));
            assert!(r.is_ok(), "a valid record");
            let _ = black_box(r);
        },
    );
    assert_no_leak(&o);
    let o = run(
        "Tls12Receiver::read, AES-128-CBC-HMAC-SHA-256, 512-octet body",
        "A valid record (padding length 15), B bad padding and bad MAC (claims 200)",
        Cfg { n: 20_000, reps: 1 },
        |c, rng| {
            let claim = if c == Class::A { None } else { Some(200) };
            (make_rx(), cbc_record(rng, &kb, body, 15, claim))
        },
        |(rx, rec)| {
            black_box(rx.read(black_box(rec)).is_ok());
        },
    );
    assert_no_leak(&o);
}

/// A uniform integer of `bytes` octets (leading octet masked to `top_mask`), for the secret-exponent runs.
fn uint_bytes(rng: &mut Rng, bytes: usize, top_mask: u8) -> tlskit::bignum::Uint {
    let mut v = vec![0u8; bytes];
    rng.fill(&mut v);
    v[0] &= top_mask;
    tlskit::bignum::Uint::from_be_bytes(&v).expect("uint")
}

#[test]
#[ignore = "timing smoke test (dudect-style measurement): cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1"]
fn measure_bignum_secret_exponentiation_classes() {
    use common::{TestKey, gen_key};
    use tlskit::bignum::Uint;
    assert_harness_sees_a_leak();
    let k: TestKey = gen_key(0x5eed_0b1e, 1024, 65537);
    let n = Uint::from_be_bytes(&k.n).unwrap();
    let base = |rng: &mut Rng| uint_bytes(rng, 127, 0xff);
    // Exponent size: one limb against a uniform 1023-bit exponent (the ladder's trip count is the modulus width).
    let o = run(
        "Uint::mod_exp_secret, 1024-bit modulus, exponent size",
        "A exponent below 2^64, B uniform 1023-bit",
        Cfg { n: 12_000, reps: 1 },
        |c, rng| {
            let e = if c == Class::A {
                let mut v = [0u8; 8];
                rng.fill(&mut v);
                Uint::from_be_bytes(&v).unwrap()
            } else {
                uint_bytes(rng, 128, 0x7f)
            };
            (base(rng), e)
        },
        |(b, e)| {
            black_box(
                black_box(&*b)
                    .mod_exp_secret(black_box(e), &n)
                    .expect("modexp"),
            );
        },
    );
    assert_no_leak(&o);
    // Exponent weight: 1 (every window digit zero) against 2^1023 - 1 (every digit fifteen).
    let ones = Uint::one().shl(1023).unwrap().sub(&Uint::one()).unwrap();
    let o = run(
        "Uint::mod_exp_secret, 1024-bit modulus, exponent weight",
        "A exponent 1 (all window digits zero), B exponent 2^1023 - 1 (all digits fifteen)",
        Cfg { n: 12_000, reps: 1 },
        |c, rng| {
            let e = if c == Class::A {
                Uint::one()
            } else {
                ones.clone()
            };
            (base(rng), e)
        },
        |(b, e)| {
            black_box(
                black_box(&*b)
                    .mod_exp_secret(black_box(e), &n)
                    .expect("modexp"),
            );
        },
    );
    assert_no_leak(&o);
    // Base: 1 against uniform, a fixed uniform exponent.
    let e = uint_bytes(&mut Rng(99), 128, 0x7f);
    let o = run(
        "Uint::mod_exp_secret, 1024-bit modulus, base",
        "A base 1, B uniform",
        Cfg { n: 12_000, reps: 1 },
        |c, rng| {
            if c == Class::A {
                Uint::one()
            } else {
                base(rng)
            }
        },
        |b| {
            black_box(
                black_box(&*b)
                    .mod_exp_secret(black_box(&e), &n)
                    .expect("modexp"),
            );
        },
    );
    assert_no_leak(&o);
}

fn p384_scalar(small: bool, rng: &mut Rng) -> tlskit::p384::SecretKey {
    loop {
        let mut d = [0u8; 48];
        if small {
            rng.fill(&mut d[44..]);
        } else {
            rng.fill(&mut d);
            d[0] &= 0x7f;
        }
        if let Ok(k) = tlskit::p384::SecretKey::from_bytes(&d) {
            return k;
        }
    }
}

/// A 32- or 48-octet nonce: `small` is exactly one (the value whose Montgomery form is the field's own `one`,
/// where a shortcut in the inversion or the multiplier would show), otherwise uniform below `0x7f00...`.
fn nonce<const N: usize>(small: bool, rng: &mut Rng) -> [u8; N] {
    let mut k = [0u8; N];
    if small {
        k[N - 1] = 1;
    } else {
        rng.fill(&mut k);
        k[0] &= 0x7f;
    }
    k
}

#[test]
#[ignore = "timing smoke test (dudect-style measurement): cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1"]
fn measure_p384_and_ecdsa_nonce_inversion_classes() {
    assert_harness_sees_a_leak();
    let mut r = Rng(78);
    let peer = p384_scalar(false, &mut r).public_key();
    let o = run(
        "P-384 ecdh, fixed peer, private scalar size",
        "A scalar below 2^32, B uniform 383-bit",
        Cfg { n: 20_000, reps: 1 },
        |c, rng| p384_scalar(c == Class::A, rng),
        |sk| {
            black_box(tlskit::p384::ecdh(black_box(sk), black_box(&peer)).expect("ecdh"));
        },
    );
    assert_no_leak(&o);
    // The nonce goes through the multiplier and then the inversion modulo n (Fermat, a fixed public exponent).
    let key256 = p256_scalar(false, &mut r);
    let digest = [0x5au8; 32];
    let o = run(
        "P-256 ecdsa sign_with_nonce, nonce size",
        "A nonce 1, B uniform 255-bit",
        Cfg { n: 30_000, reps: 1 },
        |c, rng| nonce::<32>(c == Class::A, rng),
        |k| {
            black_box(ecdsa::p256::sign_with_nonce(&key256, &digest, black_box(k)).expect("sign"));
        },
    );
    assert_no_leak(&o);
    let key384 = p384_scalar(false, &mut r);
    let digest = [0x5au8; 48];
    let o = run(
        "P-384 ecdsa sign_with_nonce, nonce size",
        "A nonce 1, B uniform 383-bit",
        Cfg { n: 15_000, reps: 1 },
        |c, rng| nonce::<48>(c == Class::A, rng),
        |k| {
            black_box(ecdsa::p384::sign_with_nonce(&key384, &digest, black_box(k)).expect("sign"));
        },
    );
    assert_no_leak(&o);
    let o = run(
        "P-384 ecdsa sign_deterministic, private key size",
        "A key below 2^32, B uniform 383-bit",
        Cfg { n: 15_000, reps: 1 },
        |c, rng| (p384_scalar(c == Class::A, rng), rng.bytes::<48>()),
        |(sk, digest)| {
            black_box(ecdsa::p384::sign_deterministic(sk, digest, &Mac).expect("sign"));
        },
    );
    assert_no_leak(&o);
}

#[test]
#[ignore = "timing smoke test (dudect-style measurement): cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1"]
fn measure_rsa_sign_and_generic_decrypt_classes() {
    use common::{TestKey, gen_key};
    use tlskit::bignum::Uint;
    use tlskit::rsa::{HashAlg, RsaPrivateKey};
    assert_harness_sees_a_leak();
    let k: TestKey = gen_key(0x5eed_0b1e, 1024, 65537);
    let key = RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).expect("key");
    let (n, e) = (
        Uint::from_be_bytes(&k.n).unwrap(),
        Uint::from_be_bytes(&k.e).unwrap(),
    );
    let len = k.n.len();
    let o = run(
        "RSA-1024 sign_pkcs1_v15, digest",
        "A digest all zero, B digest random",
        Cfg { n: 15_000, reps: 1 },
        |c, rng| {
            if c == Class::A {
                [0u8; 32]
            } else {
                rng.bytes::<32>()
            }
        },
        |digest| {
            black_box(
                key.sign_pkcs1_v15(HashAlg::Sha256, black_box(digest))
                    .expect("sign"),
            );
        },
    );
    assert_no_leak(&o);
    let enc = |em: &[u8]| {
        Uint::from_be_bytes(em)
            .unwrap()
            .mod_exp(&e, &n)
            .unwrap()
            .to_be_bytes_padded(len)
            .unwrap()
    };
    // 00 02 PS 00 message, the separator at `sep`.
    let block = |sep: usize, rng: &mut Rng| {
        let mut em = vec![0u8; len];
        rng.fill(&mut em);
        em[0] = 0;
        em[1] = 2;
        for b in &mut em[2..sep] {
            if *b == 0 {
                *b = 1;
            }
        }
        em[sep] = 0;
        em
    };
    // The parse after the private operation is a masked scan of the whole block (R3). Its time is about
    // 0.1 microsecond against a private operation of tens of microseconds, so the resolution column below is
    // the honest statement: a structural early exit is not visible to this run, which is why the source and
    // `docs/notes/secret-flow.md` argue it, and the operation trace test covers the private operation.
    let o = run(
        "RSA-1024 decrypt_pkcs1_v15 (masked parse), separator position",
        "A separator at octet 10, B separator at octet 126 (both valid)",
        Cfg { n: 15_000, reps: 1 },
        |c, rng| enc(&block(if c == Class::A { 10 } else { len - 2 }, rng)),
        |ct_bytes| {
            black_box(key.decrypt_pkcs1_v15(black_box(ct_bytes)).expect("valid"));
        },
    );
    assert_no_leak(&o);
}

#[test]
#[ignore = "timing smoke test (dudect-style measurement): cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1"]
fn measure_tls13_record_padding_length() {
    use tlskit::record::{ContentType, Tls13Receiver, Tls13Sender, Tls13Suite};
    assert_harness_sees_a_leak();
    // The same ciphertext length (one full 2^14 + 1 octet inner plaintext) with the padding at the two ends: no
    // padding and 16384 octets of content, against 384 octets of content and 16000 octets of padding. The
    // receiver's scan for the content type starts at the end of the inner plaintext, so a scan that stops at
    // the first non-zero octet does 1 step for A and 16001 for B; ChaCha20-Poly1305 keeps the cipher cost low.
    let suite = Tls13Suite::ChaCha20Poly1305Sha256;
    let secret = [7u8; 32];
    let data = vec![0x42u8; 16_384];
    let o = run(
        "Tls13Receiver::read, ChaCha20-Poly1305, one 16 KiB record",
        "A content 16384 and padding 0, B content 384 and padding 16000",
        Cfg { n: 6_000, reps: 1 },
        |c, _rng| {
            let mut tx = Tls13Sender::new();
            tx.install(suite, &secret).expect("install");
            let mut out = Vec::new();
            if c == Class::A {
                tx.write_padded(ContentType::ApplicationData, &data, 0, &mut out)
            } else {
                tx.write_padded(ContentType::ApplicationData, &data[..384], 16_000, &mut out)
            }
            .expect("seal");
            let mut rx = Tls13Receiver::new();
            rx.install(suite, &secret).expect("install");
            (rx, out)
        },
        |(rx, rec)| {
            let r = rx.read(black_box(rec));
            assert!(r.is_ok(), "a valid record");
            let _ = black_box(r);
        },
    );
    assert_no_leak(&o);
}

#[test]
#[ignore = "not implemented: the release disassembly of the secret operations has not been read for conditional jumps on secret-derived flags (docs/notes/constant-time.md, \"What this cannot show\")"]
fn generated_code_has_no_secret_dependent_branch() {}

// ---------------------------------------------------------------------------------------- the real tests

/// The statistic against values computed by hand. Class A: 1, 2, 3, 4 (mean 2.5, variance 5/3); class B: 2, 4,
/// 6, 8 (mean 5, variance 20/3). t = (2.5 - 5) / sqrt((5/3)/4 + (20/3)/4) = -2.5 / sqrt(25/12) = -1.7320508...
#[test]
fn welch_t_matches_hand_computed_values() {
    let (mut a, mut b) = (Moments::default(), Moments::default());
    for x in [1.0, 2.0, 3.0, 4.0] {
        a.push(x);
    }
    for x in [2.0, 4.0, 6.0, 8.0] {
        b.push(x);
    }
    assert!((a.mean - 2.5).abs() < 1e-12 && (b.mean - 5.0).abs() < 1e-12);
    assert!((a.variance() - 5.0 / 3.0).abs() < 1e-12);
    assert!((b.variance() - 20.0 / 3.0).abs() < 1e-12);
    let t = welch_t(&a, &b);
    assert!((t + 3.0f64.sqrt()).abs() < 1e-12, "t = {t}");
    // Antisymmetric, and zero for identical populations.
    assert!((welch_t(&b, &a) + t).abs() < 1e-12);
    assert!(welch_t(&a, &a).abs() < 1e-12);
    // Constant populations with different means have infinite t; equal constant ones have zero.
    let (mut c, mut d) = (Moments::default(), Moments::default());
    for _ in 0..5 {
        c.push(3.0);
        d.push(4.0);
    }
    assert!(welch_t(&c, &d).is_infinite());
    assert_eq!(welch_t(&c, &c), 0.0);
}

/// Cropping removes a slow outlier that would hide a real difference, and quantiles are nearest rank.
#[test]
fn cropping_recovers_a_difference_hidden_by_outliers() {
    let sorted: Vec<f64> = (0..101).map(f64::from).collect();
    assert_eq!(quantile(&sorted, 0.0), 0.0);
    assert_eq!(quantile(&sorted, 0.5), 50.0);
    assert_eq!(quantile(&sorted, 0.9), 90.0);
    assert_eq!(quantile(&sorted, 1.0), 100.0);
    // Class B is 1 unit slower with a little noise, but a handful of huge outliers are in class A.
    let mut rng = Rng(5);
    let mut samples = Vec::new();
    for i in 0..4000 {
        let noise = rng.below(100) as f64 / 100.0;
        if i % 2 == 0 {
            let spike = if i % 400 == 0 { 1.0e7 } else { 0.0 };
            samples.push((Class::A, 100.0 + noise + spike));
        } else {
            samples.push((Class::B, 101.0 + noise));
        }
    }
    let a = analyse(&samples);
    let uncropped = a.t[0].1.abs();
    let cropped = a.t[1..].iter().map(|x| x.1.abs()).fold(0.0, f64::max);
    assert!(uncropped < 10.0, "the outliers hide it: {uncropped}");
    assert!(cropped > 50.0, "cropping shows it: {cropped}");
}

/// The null distribution: two classes drawn from one deterministic noise source give a small `|t|`.
#[test]
fn identical_populations_give_a_small_t() {
    let mut rng = Rng(11);
    let samples: Vec<(Class, f64)> = (0..20_000)
        .map(|i| {
            let class = if i % 2 == 0 { Class::A } else { Class::B };
            (class, 1000.0 + rng.below(1000) as f64 / 10.0)
        })
        .collect();
    let a = analyse(&samples);
    assert!(a.max_abs_t < 5.0, "max|t| {}", a.max_abs_t);
}

/// The positive control. Not `#[ignore]`d: an early-exit comparison over 4096 octets takes several times as long
/// for a mismatch in the last octet as in the first, and the harness must say so with a very large `|t|`. This
/// is stable under load because a loaded machine adds noise to both classes and the effect is a factor of
/// thousands. Run in debug or release.
#[test]
fn positive_control_detects_an_early_exit_comparison() {
    let t = control(false);
    assert!(t > 50.0, "the harness is blind: max|t| {t:.1}");
}

/// The control the other way round: the same harness over the real `ct::eq` run on 4096 octets must not show
/// the effect the naive one shows. Run on its own it is a smoke test (the huge naive effect is a factor of
/// thousands; a constant-time compare must stay within a small factor even on a loaded machine), so the bound
/// is the ratio of the means, not `t`, and generous.
#[test]
fn ct_eq_does_not_show_the_early_exit_effect() {
    let base = vec![0x5au8; 4096];
    let mut early = base.clone();
    early[0] ^= 1;
    let mut late = base.clone();
    late[4095] ^= 1;
    let cfg = Cfg { n: 3000, reps: 20 };
    let mut prep = |c: Class, _: &mut Rng| if c == Class::A { &early } else { &late };
    let mut body = |s: &mut &Vec<u8>| {
        black_box(ct::eq(black_box(&base), black_box(s)));
    };
    let samples = collect(cfg, false, 0xc0de, &mut prep, &mut body);
    let a = analyse(&samples);
    let ratio = a.mean_a / a.mean_b;
    assert!(
        (0.5..=2.0).contains(&ratio),
        "ct::eq early/late mean ratio {ratio:.3} (the naive compare gives far below 0.1)"
    );
}

/// A SHA-256 that counts the octets it absorbs and the finalisations it does.
#[derive(Clone)]
struct Counting(Sha256);

std::thread_local! {
    static ABSORBED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FINISHED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Hash for Counting {
    const BLOCK_LEN: usize = Sha256::BLOCK_LEN;
    const OUTPUT_LEN: usize = Sha256::OUTPUT_LEN;
    fn new() -> Self {
        Self(Sha256::new())
    }
    fn update(&mut self, data: &[u8]) {
        ABSORBED.with(|c| c.set(c.get() + data.len()));
        self.0.update(data);
    }
    fn finalize(self) -> Digest {
        FINISHED.with(|c| c.set(c.get() + 1));
        self.0.finalize()
    }
}

/// A deterministic operation count, which is the one property here that does not depend on the clock:
/// `Hmac::verify` absorbs the same number of octets and finalises the same number of times whether the expected
/// tag is right, wrong in the first octet, wrong in the last, or all zero. (This catches a `verify` that skips
/// the hash on some inputs; it cannot see an early-exit compare, which hashes the same either way. That is what
/// the timing measurements and the `ct::eq` review are for.)
#[test]
fn hmac_verify_hashes_the_same_amount_on_every_mismatch() {
    let key = [3u8; 32];
    let msg = [9u8; 77];
    let mut good = Hmac::<Counting>::mac(&key, &msg).as_bytes().to_vec();
    let mut seen: Option<(usize, usize)> = None;
    for variant in 0..5 {
        let mut expected = good.clone();
        match variant {
            1 => expected[0] ^= 1,
            2 => *expected.last_mut().unwrap() ^= 1,
            3 => expected.fill(0),
            4 => expected.fill(0xff),
            _ => {}
        }
        ABSORBED.with(|c| c.set(0));
        FINISHED.with(|c| c.set(0));
        let mut m = Hmac::<Counting>::new(&key);
        m.update(&msg);
        let ok = m.verify(&expected);
        assert_eq!(ok, variant == 0, "variant {variant}");
        let counts = (
            ABSORBED.with(std::cell::Cell::get),
            FINISHED.with(std::cell::Cell::get),
        );
        match seen {
            None => seen = Some(counts),
            Some(first) => assert_eq!(counts, first, "variant {variant}"),
        }
    }
    // Two blocks keyed, the message, then the inner digest into the outer hash: 2 finalisations in all.
    assert_eq!(seen.map(|s| s.1), Some(2));
    good.fill(0);
}

fn p521_scalar(small: bool, rng: &mut Rng) -> tlskit::p521::SecretKey {
    loop {
        let mut d = [0u8; 66];
        if small {
            rng.fill(&mut d[62..]);
        } else {
            rng.fill(&mut d);
            d[0] = 0;
            d[1] &= 0x7f;
        }
        if let Ok(k) = tlskit::p521::SecretKey::from_bytes(&d) {
            return k;
        }
    }
}

/// A 66-octet P-521 nonce: `small` is exactly one, otherwise uniform below `2^511`.
fn nonce521(small: bool, rng: &mut Rng) -> [u8; 66] {
    let mut k = [0u8; 66];
    if small {
        k[65] = 1;
    } else {
        rng.fill(&mut k);
        k[0] = 0;
        k[1] &= 0x7f;
    }
    k
}

#[test]
#[ignore = "timing smoke test (dudect-style measurement): cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1"]
fn measure_p521_and_ecdsa_nonce_inversion_classes() {
    assert_harness_sees_a_leak();
    let mut r = Rng(521);
    let peer = p521_scalar(false, &mut r).public_key();
    let o = run(
        "P-521 ecdh, fixed peer, private scalar size",
        "A scalar below 2^32, B uniform 511-bit",
        Cfg { n: 8_000, reps: 1 },
        |c, rng| p521_scalar(c == Class::A, rng),
        |sk| {
            black_box(tlskit::p521::ecdh(black_box(sk), black_box(&peer)).expect("ecdh"));
        },
    );
    assert_no_leak(&o);
    let key521 = p521_scalar(false, &mut r);
    let digest = [0x5au8; 64];
    let o = run(
        "P-521 ecdsa sign_with_nonce, nonce size",
        "A nonce 1, B uniform 511-bit",
        Cfg { n: 6_000, reps: 1 },
        |c, rng| nonce521(c == Class::A, rng),
        |k| {
            black_box(ecdsa::p521::sign_with_nonce(&key521, &digest, black_box(k)).expect("sign"));
        },
    );
    assert_no_leak(&o);
    let o = run(
        "P-521 ecdsa sign_deterministic, private key size",
        "A key below 2^32, B uniform 511-bit",
        Cfg { n: 6_000, reps: 1 },
        |c, rng| (p521_scalar(c == Class::A, rng), rng.bytes::<64>()),
        |(sk, digest)| {
            black_box(ecdsa::p521::sign_deterministic(sk, digest, &Mac).expect("sign"));
        },
    );
    assert_no_leak(&o);
}

/// ML-KEM decapsulation, class A a valid ciphertext and class B the same ciphertext with one octet changed (at a
/// random position, so the `u` and the `v` part and both ends are covered over the run): the re-encryption comparison
/// and the implicit-rejection select must not show in the time. Then the secret message: ciphertexts of `m = 0` against
/// random `m` (the decrypted message, the noise polynomials and `K` all differ), and encapsulation of the same two
/// classes of `m`.
#[test]
#[ignore = "timing smoke test (dudect-style measurement): cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1"]
fn measure_mlkem_decapsulation_and_encapsulation_classes() {
    use tlskit::mlkem::{ParameterSet, decapsulate, encapsulate_with_message, generate_from_seed};
    assert_harness_sees_a_leak();
    for p in [ParameterSet::MlKem768, ParameterSet::MlKem1024] {
        let mut r = Rng(0x6d6c_6b65_6d00 + p.k() as u64);
        let (ek, dk) = generate_from_seed(p, &r.bytes::<32>(), &r.bytes::<32>());
        let o = run(
            &format!(
                "{} decapsulate, valid against corrupted ciphertext",
                p.name()
            ),
            "A valid, B one octet changed",
            Cfg { n: 4_000, reps: 1 },
            |c, rng| {
                let (mut ct, _) = encapsulate_with_message(&ek, &rng.bytes::<32>());
                if c == Class::B {
                    let at = rng.below(ct.len());
                    ct[at] ^= 1 << rng.below(8);
                }
                ct
            },
            |ct| {
                black_box(decapsulate(black_box(&dk), black_box(ct)).expect("decapsulate"));
            },
        );
        assert_no_leak(&o);
        let o = run(
            &format!("{} decapsulate, message class", p.name()),
            "A ciphertext of m = 0, B of random m",
            Cfg { n: 4_000, reps: 1 },
            |c, rng| {
                let m = if c == Class::A {
                    [0u8; 32]
                } else {
                    rng.bytes::<32>()
                };
                encapsulate_with_message(&ek, &m).0
            },
            |ct| {
                black_box(decapsulate(black_box(&dk), black_box(ct)).expect("decapsulate"));
            },
        );
        assert_no_leak(&o);
        let o = run(
            &format!("{} encapsulate_with_message, message class", p.name()),
            "A m = 0, B random m",
            Cfg { n: 4_000, reps: 1 },
            |c, rng| {
                if c == Class::A {
                    [0u8; 32]
                } else {
                    rng.bytes::<32>()
                }
            },
            |m| {
                black_box(encapsulate_with_message(black_box(&ek), black_box(m)));
            },
        );
        assert_no_leak(&o);
    }
}

/// ML-DSA signing: one attempt of the rejection loop. `sign_internal_bounded` with a bound of 1 runs the prologue (key
/// decode, the NTTs of `s1`, `s2`, `t0`, `ExpandA`, `rho''`) and a single attempt; on acceptance it also packs the
/// signature, otherwise it returns the error. Both outcomes occur with the same probability whatever the key (the
/// standard treats the outcome as public), so a key-dependent cost of the attempt itself shows as a difference of
/// means between the classes. The two classes of keys: one fixed key against a fresh random key each time.
fn mldsa_key(set: tlskit::mldsa::ParameterSet, rng: &mut Rng) -> tlskit::mldsa::MlDsaKey {
    let seed: [u8; 32] = rng.bytes();
    tlskit::mldsa::MlDsaKey::from_seed(set, &seed)
}

#[test]
#[ignore = "timing smoke test (dudect-style measurement): cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1"]
fn measure_mldsa_sign_attempt_key_message_and_rnd_classes() {
    use tlskit::mldsa::ParameterSet;
    assert_harness_sees_a_leak();
    let mut r = Rng(0x0d5a);
    for (set, n) in [
        (ParameterSet::MlDsa44, 20_000),
        (ParameterSet::MlDsa87, 8_000),
    ] {
        let fixed = mldsa_key(set, &mut r);
        let name = set.name();
        let o = run(
            &format!("{name} sign_internal_bounded (one attempt), key"),
            "A one fixed key, B a fresh random key each time",
            Cfg { n, reps: 1 },
            |c, rng| {
                let key = if c == Class::A {
                    None
                } else {
                    Some(mldsa_key(set, rng))
                };
                (key, rng.bytes::<64>())
            },
            |(key, m)| {
                let k = key.as_ref().unwrap_or(&fixed);
                let _ = black_box(k.sign_internal_bounded(black_box(m), &[0u8; 32], 1));
            },
        );
        assert_no_leak(&o);
        // The messages vary inside each class (a fixed message would fix the outcome of the attempt, and an accepted
        // attempt also packs the signature: the cost of that is the same for both classes only if the outcomes vary).
        let o = run(
            &format!("{name} sign_internal_bounded (one attempt), message"),
            "A message zero except 4 random octets, B message random",
            Cfg { n, reps: 1 },
            |c, rng| {
                let mut m = [0u8; 64];
                if c == Class::A {
                    rng.fill(&mut m[60..]);
                } else {
                    rng.fill(&mut m);
                }
                m
            },
            |m| {
                let _ = black_box(fixed.sign_internal_bounded(black_box(m), &[0u8; 32], 1));
            },
        );
        assert_no_leak(&o);
        let o = run(
            &format!("{name} sign_internal_bounded (one attempt), rnd"),
            "A rnd all zero (deterministic), B rnd random (hedged); random messages",
            Cfg { n, reps: 1 },
            |c, rng| {
                let rnd = if c == Class::A {
                    [0u8; 32]
                } else {
                    rng.bytes::<32>()
                };
                (rnd, rng.bytes::<64>())
            },
            |(rnd, m)| {
                let _ = black_box(fixed.sign_internal_bounded(black_box(m), black_box(rnd), 1));
            },
        );
        assert_no_leak(&o);
    }
}
