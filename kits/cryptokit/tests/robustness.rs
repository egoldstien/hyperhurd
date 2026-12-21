//! Carried from tlskit 3e0632a `tests/robustness.rs`: the hostile-input sweeps of the primitives and the harness
//! they run on. The decoder, record, engine, exporter and `sigverify` sweeps and the hostile-length tests exercise
//! protocol types and stay in tlskit. The `secret_flow` module of that file is `tests/secret_flow.rs` here.
//!
//! Debug builds run a spread sample; release builds, and any build with `CRYPTOKIT_ROBUSTNESS=full`, the full sweep.
#![cfg(feature = "full")]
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

#[path = "common/cross_rsa.rs"]
mod cross_rsa;

use std::marker::PhantomData;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use cryptokit::bignum::Uint;
use cryptokit::hash::Hash;
use cryptokit::hmac::Hmac;
use cryptokit::rsa::{HashAlg, RsaHasher, RsaPrivateKey, RsaPublicKey};
use cryptokit::sha1::Sha1;
use cryptokit::sha2::{Sha256, Sha384, Sha512};
use cryptokit::{ecdsa, p256, p384, x25519};

const ALL_HASHES: [HashAlg; 4] = [
    HashAlg::Sha1,
    HashAlg::Sha256,
    HashAlg::Sha384,
    HashAlg::Sha512,
];

fn sha256(msg: &[u8]) -> Vec<u8> {
    Sha256::digest(msg).as_bytes().to_vec()
}

fn sha384(msg: &[u8]) -> Vec<u8> {
    Sha384::digest(msg).as_bytes().to_vec()
}

struct TestHasher;

impl RsaHasher for TestHasher {
    fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Vec<u8> {
        let msg = parts.concat();
        match alg {
            HashAlg::Sha1 => Sha1::digest(&msg).as_bytes().to_vec(),
            HashAlg::Sha256 => sha256(&msg),
            HashAlg::Sha384 => sha384(&msg),
            HashAlg::Sha512 => Sha512::digest(&msg).as_bytes().to_vec(),
            _ => unreachable!("a hash these tests do not use"),
        }
    }
}

/// The HMAC that deterministic ECDSA asks its caller for.
struct HmacFor<H>(PhantomData<H>);

impl<H: Hash> ecdsa::Hmac for HmacFor<H> {
    fn output_len(&self) -> usize {
        H::OUTPUT_LEN
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        Hmac::<H>::mac(key, &parts.concat()).as_bytes().to_vec()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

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

/// Debug builds run a spread sample (seconds); release builds, and any build with `CRYPTOKIT_ROBUSTNESS=full`, run the
/// full sweep: every position of every mutation, 100 000 random inputs per entry point.
fn budget() -> Budget {
    let full = std::env::var("CRYPTOKIT_ROBUSTNESS").is_ok_and(|v| v == "full");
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

// ---------------------------------------------------------------------------------------------------------------
// Public key code and primitives with hostile encodings.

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
            if v != 0 && len > cryptokit::bignum::MAX_BITS / 8 {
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
                    for alg in ALL_HASHES {
                        let _ = k.verify_pkcs1_v15(alg, &d[..alg.digest_len().min(32)], &sig);
                        let _ = k.verify_pkcs1_v15(alg, &vec![1u8; alg.digest_len()], &sig);
                        for salt in [0usize, 20, 32, 64, 1 << 20, usize::MAX, usize::MAX - 1] {
                            let _ = k.verify_pss(
                                &TestHasher,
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
    // A generated key with corrupted signatures: nothing but the genuine signature may verify.
    let test_key = cross_rsa::gen_key(0x7154_0001, 1024, 65537);
    let key = RsaPublicKey::from_be_bytes(&test_key.n, &test_key.e).unwrap();
    let sk = RsaPrivateKey::from_be_bytes(&test_key.n, &test_key.e, &test_key.d).unwrap();
    let digest = sha256(b"content");
    let sig = sk.sign_pkcs1_v15(HashAlg::Sha256, &digest).unwrap();
    key.verify_pkcs1_v15(HashAlg::Sha256, &digest, &sig)
        .unwrap();
    let pss_sig = sk
        .sign_pss(
            &TestHasher,
            HashAlg::Sha256,
            HashAlg::Sha256,
            &digest,
            &[7u8; 32],
        )
        .unwrap();
    key.verify_pss(
        &TestHasher,
        HashAlg::Sha256,
        HashAlg::Sha256,
        32,
        &digest,
        &pss_sig,
    )
    .unwrap();
    // A salt length that overflows `hlen + salt_len + 2` is an error, not an arithmetic panic (found by this sweep:
    // `verify_pss` added the three unchecked).
    for salt in [
        usize::MAX,
        usize::MAX - 1,
        usize::MAX / 2,
        1 << (usize::BITS / 2 + 8),
        1 << 20,
    ] {
        let r = guard("rsa verify_pss", "huge salt length", &[], || {
            key.verify_pss(
                &TestHasher,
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
                &TestHasher,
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
                &TestHasher,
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
        let u: [u8; 32] = unhex(h).try_into().unwrap();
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
}

fn ec_sweeps(b: Budget, rng: &mut Xs) {
    macro_rules! curve {
        ($curve:ident, $secret:expr, $h:ty, $hash:expr) => {{
            let sk = $curve::SecretKey::from_bytes(&$secret).unwrap();
            let pk = sk.public_key();
            let pt = pk.to_sec1_uncompressed();
            let digest = $hash(b"hello");
            let raw = ecdsa::$curve::sign_deterministic(&sk, &digest, &HmacFor::<$h>(PhantomData))
                .unwrap();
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
    curve!(p256, [0x42u8; 32], Sha256, sha256);
    curve!(p384, [0x37u8; 48], Sha384, sha384);
}

#[test]
fn primitives_survive_hostile_input() {
    use cryptokit::aead::Aead;
    use cryptokit::gcm::{Aes128Gcm, Aes256Gcm};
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
            if let Ok(c) = cryptokit::chacha::ChaCha20Poly1305::new(&key) {
                let _ = c.open(&nonce, &aad, &mut buf);
                let _ = c.seal(&nonce, &aad, &mut buf);
            }
            if let Ok(a) = cryptokit::aes::Aes::new(&key) {
                let mut iv = [0u8; 16];
                iv.copy_from_slice(&rng_clone_bytes(&nonce));
                let _ = cryptokit::cbc::decrypt_in_place(&a, &iv, &mut buf);
                let _ = cryptokit::cbc::encrypt_in_place(&a, &iv, &mut buf);
            }
        });
        // KDFs with hostile lengths
        let mut out = vec![0u8; [0usize, 1, 32, 255 * 32, 255 * 32 + 1, 10_000][rng.below(6)]];
        guard("hkdf", "random lengths", &key, || {
            let _ = cryptokit::hkdf::expand::<Sha256>(&key, &aad, &mut out);
            let _ = cryptokit::hkdf::expand::<Sha384>(&key, &buf, &mut out);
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
fn harness_catches_a_planted_panic() {
    // A "decoder" that panics on one input only reachable by flipping a single bit of the seed.
    let seed = (0..64u8)
        .map(|i| i.wrapping_mul(7).wrapping_add(3))
        .collect::<Vec<u8>>();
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
}
