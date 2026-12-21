//! The rows of `ROADMAP.md` for `ct`, `error` and `random`.
//!
//! The `ct` cases are ported from `tlskit` 3e0632a `tests/base.rs` and `tests/audit_hash.rs`; the `Display` case from
//! `tests/base.rs`. The timing behaviour of `ct` is a documented limit of `src/ct.rs`, not something a test can show:
//! these tests pin the logical behaviour.

use cryptokit::ct;
use cryptokit::error::Error;

#[test]
fn ct() {
    ct_eq_and_select();
    ct_select_uses_all_bits();
    ct_select_bytes_rejects_length_mismatch();
    ct_eq_accumulates_every_difference();
    ct_is_zero_all_octets_and_zeroize_all_widths();
}

fn ct_eq_and_select() {
    // Equality: every position matters, and unequal length is not equal.
    let base = [0x5au8; 33];
    assert!(ct::eq(&base, &base));
    assert!(ct::eq(&[], &[]));
    for i in 0..base.len() {
        let mut other = base;
        other[i] ^= 0x01;
        assert!(!ct::eq(&base, &other), "difference at {i}");
    }
    assert!(!ct::eq(&base, &base[..32]));
    assert!(!ct::eq(&[], &[0]));

    // Select picks the first arm on true and the second on false.
    assert_eq!(ct::select_u32(true, 1, 2), 1);
    assert_eq!(ct::select_u32(false, 1, 2), 2);
    assert_eq!(ct::select_u64(true, u64::MAX, 0), u64::MAX);
    assert_eq!(ct::select_u64(false, u64::MAX, 7), 7);
    let mut out = [0u8; 3];
    ct::select_bytes(true, &[1, 2, 3], &[4, 5, 6], &mut out);
    assert_eq!(out, [1, 2, 3]);
    ct::select_bytes(false, &[1, 2, 3], &[4, 5, 6], &mut out);
    assert_eq!(out, [4, 5, 6]);

    let mut buf = [9u8; 5];
    ct::zeroize(&mut buf);
    assert_eq!(buf, [0; 5]);
}

/// The low octet of `i`.
fn low(i: usize) -> u8 {
    u8::try_from(i & 0xff).unwrap()
}

// ---------------------------------------------------------------------------------------------
// ct.rs
// ---------------------------------------------------------------------------------------------

/// `select_*` over values that use every bit.
///
/// Kills `ct.sel32.mask_*`, `ct.selb.mask_*`, `ct.sel64.*`, `ct.sel32.*`, `ct.selb.swap`.
fn ct_select_uses_all_bits() {
    let a = 0xfedc_ba98_7654_3210u64;
    let b = 0x0123_4567_89ab_cdefu64;
    assert_eq!(ct::select_u64(true, a, b), a);
    assert_eq!(ct::select_u64(false, a, b), b);
    assert_eq!(ct::select_u32(true, 0xfedc_ba98, 0x0123_4567), 0xfedc_ba98);
    assert_eq!(ct::select_u32(false, 0xfedc_ba98, 0x0123_4567), 0x0123_4567);
    assert_eq!(ct::select_u32(true, u32::MAX, 0), u32::MAX);
    assert_eq!(ct::select_u32(false, 0, u32::MAX), u32::MAX);
    assert_eq!(ct::mask_u64(true), u64::MAX);
    assert_eq!(ct::mask_u64(false), 0);
    let x = [0xffu8, 0x80, 0x7f, 0xf0, 0x0f, 0x00, 0xa5];
    let y = [0x00u8, 0x7f, 0x80, 0x0f, 0xf0, 0xff, 0x5a];
    let mut out = [0u8; 7];
    ct::select_bytes(true, &x, &y, &mut out);
    assert_eq!(out, x);
    ct::select_bytes(false, &x, &y, &mut out);
    assert_eq!(out, y);
    // Zero-length slices are fine.
    ct::select_bytes(true, &[], &[], &mut []);
}

/// Mismatched lengths are a programming error and panic (documented); each of the three length
/// relations is checked.
///
/// Kills `ct.selb.assert_*`.
fn ct_select_bytes_rejects_length_mismatch() {
    use std::panic::catch_unwind;
    assert!(catch_unwind(|| ct::select_bytes(true, &[1, 2], &[3], &mut [0, 0])).is_err());
    assert!(catch_unwind(|| ct::select_bytes(true, &[1], &[3, 4], &mut [0, 0])).is_err());
    assert!(catch_unwind(|| ct::select_bytes(true, &[1, 2], &[3, 4], &mut [0])).is_err());
    assert!(catch_unwind(|| ct::select_bytes(false, &[1, 2], &[3, 4], &mut [0, 0, 0])).is_err());
}

/// `eq` never reports equal for a difference in any single bit of any octet of a long string, for a
/// difference in several octets, and when the XOR of the differences would cancel in a sum.
///
/// Kills `ct.eq.acc.*`.
fn ct_eq_accumulates_every_difference() {
    let a: Vec<u8> = (0..40usize).map(low).collect();
    for i in 0..a.len() {
        for bit in 0..8 {
            let mut b = a.clone();
            b[i] ^= 1 << bit;
            assert!(!ct::eq(&a, &b), "octet {i} bit {bit}");
        }
    }
    // Two differences that cancel under addition (+1 and -1) and under a last-wins rule.
    let mut b = a.clone();
    b[3] = b[3].wrapping_add(1);
    b[30] = b[30].wrapping_sub(1);
    assert!(!ct::eq(&a, &b));
    // The same bit flipped in two octets: an XOR accumulator would cancel it, and 0x80 + 0x80
    // wraps to zero in an 8-bit sum.
    for bit in 0..8 {
        let mut b = a.clone();
        b[5] ^= 1 << bit;
        b[17] ^= 1 << bit;
        assert!(!ct::eq(&a, &b), "bit {bit} flipped twice");
    }
    let mut b = a.clone();
    for i in [1, 9, 20, 33] {
        b[i] ^= 0x40;
    }
    assert!(
        !ct::eq(&a, &b),
        "four 0x40 differences (sum wraps to 0x100)"
    );
    // A difference early, all-equal afterwards (last-wins and take-n mutants).
    let mut b = a.clone();
    b[0] ^= 0xff;
    assert!(!ct::eq(&a, &b));
    // Two equal octets everywhere except the last.
    let mut b = a.clone();
    *b.last_mut().unwrap() ^= 0x80;
    assert!(!ct::eq(&a, &b));
    assert!(ct::eq(&a, &a.clone()));
    // Differing octets with a large XOR and a small one: an `x | y` rule would call these equal.
    assert!(ct::eq(&[0xff, 0xff], &[0xff, 0xff]));
    assert!(ct::eq(&[0x01], &[0x01]));
    assert!(!ct::eq(&[0x01], &[0x00]));
}

fn ct_is_zero_all_octets_and_zeroize_all_widths() {
    for x in 0..=255u8 {
        assert_eq!(ct::is_zero_u8(x), x == 0, "{x}");
    }
    let mut a = [0xffu8; 17];
    ct::zeroize(&mut a);
    assert_eq!(a, [0u8; 17]);
    let mut b = [u32::MAX; 17];
    ct::zeroize_u32(&mut b);
    assert_eq!(b, [0u32; 17]);
    let mut c = [u64::MAX; 17];
    ct::zeroize_u64(&mut c);
    assert_eq!(c, [0u64; 17]);
    ct::zeroize(&mut []);
    ct::zeroize_u32(&mut []);
    ct::zeroize_u64(&mut []);
}

#[test]
fn error() {
    error_text_names_the_rule_and_nothing_else();
    error_is_a_copyable_standard_error_with_no_alert();
    #[cfg(all(feature = "hkdf", feature = "sha2", feature = "aes", feature = "gcm"))]
    errors_from_secret_input_carry_none_of_it();
}

fn error_text_names_the_rule_and_nothing_else() {
    assert_eq!(Error::Truncated.to_string(), "truncated input");
    assert_eq!(
        Error::Invalid("bad length").to_string(),
        "invalid: bad length"
    );
    assert_eq!(
        Error::Unsupported("a key size").to_string(),
        "unsupported: a key size"
    );
    assert_eq!(Error::TooLong("output").to_string(), "too long: output");
}

/// `Copy + 'static` rules out a payload that owns or borrows input; the source has no TLS alert to carry.
fn error_is_a_copyable_standard_error_with_no_alert() {
    fn is_static_error<E: std::error::Error + Copy + Send + Sync + 'static>() {}
    is_static_error::<Error>();
    let source = include_str!("../src/error.rs");
    assert!(!source.contains("Alert"), "an alert in src/error.rs");
}

/// Operations refused while holding a recognisable secret: neither `Display` nor `Debug` of the error may show it.
#[cfg(all(feature = "hkdf", feature = "sha2", feature = "aes", feature = "gcm"))]
fn errors_from_secret_input_carry_none_of_it() {
    use cryptokit::aes::Aes;
    use cryptokit::cbc;
    use cryptokit::sha2::Sha256;

    let secret = [b'Q'; 31];
    let mut out = [b'Q'; 17];
    let aes = Aes::new(&[b'Q'; 16]).expect("a 16-octet key");
    let errors = [
        cryptokit::hkdf::expand_under_policy::<Sha256>(
            &secret,
            &secret,
            &mut out,
            &cryptokit::policy::Policy::FIPS,
        )
        .expect_err("short PRK, refused by the policy"),
        cryptokit::hkdf::expand::<Sha256>(&[b'Q'; 32], &secret, &mut vec![0; 255 * 32 + 1])
            .expect_err("too long"),
        Aes::new(&secret).map(drop).expect_err("a 31-octet key"),
        cbc::encrypt_in_place(&aes, &[b'Q'; 16], &mut out).expect_err("17 octets"),
    ];
    for e in errors {
        for shown in [e.to_string(), format!("{e:?}")] {
            // The octet as text, decimal (slice `Debug`) and hex.
            for leak in ["QQ", "81, 81", "5151"] {
                assert!(!shown.contains(leak), "input in an error: {shown}");
            }
        }
    }
}

/// A source that serves `good` draws of counting octets, then fails.
#[cfg(any(feature = "mlkem", feature = "lms"))]
struct FailsAfter {
    good: usize,
    calls: usize,
}

#[cfg(any(feature = "mlkem", feature = "lms"))]
impl cryptokit::random::Random for FailsAfter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), cryptokit::random::RandomError> {
        self.calls += 1;
        if self.calls > self.good {
            return Err(cryptokit::random::RandomError);
        }
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::try_from((i + 100 * self.calls) % 251).unwrap();
        }
        Ok(())
    }
}

#[cfg(any(feature = "mlkem", feature = "lms"))]
#[test]
fn random() {
    assert_eq!(
        cryptokit::random::RandomError.to_string(),
        "the random source failed"
    );
    #[cfg(feature = "mlkem")]
    mlkem_fails_with_its_source();
    #[cfg(feature = "lms")]
    lms_signing_fails_with_its_source();
}

/// ML-KEM key generation draws twice and encapsulation once: each failing draw fails the operation, and what a working
/// source supplies is what is used.
#[cfg(feature = "mlkem")]
fn mlkem_fails_with_its_source() {
    use cryptokit::mlkem::{self, MlKemError, ParameterSet};

    let set = ParameterSet::MlKem768;
    for good in 0..2 {
        let mut rng = FailsAfter { good, calls: 0 };
        let got = mlkem::generate(set, &mut rng);
        assert_eq!(
            got.err(),
            Some(MlKemError::RandomSource),
            "{good} good draws"
        );
        assert_eq!(rng.calls, good + 1);
    }
    let mut rng = FailsAfter { good: 2, calls: 0 };
    let (ek, _) = mlkem::generate(set, &mut rng).expect("two good draws");
    let draw = |call: usize| -> [u8; 32] {
        core::array::from_fn(|i| u8::try_from((i + 100 * call) % 251).unwrap())
    };
    let (from_seed, _) = mlkem::generate_from_seed(set, &draw(1), &draw(2));
    assert_eq!(ek.as_bytes(), from_seed.as_bytes(), "d and z are the draws");

    let mut rng = FailsAfter { good: 0, calls: 0 };
    let got = mlkem::encapsulate(&ek, &mut rng);
    assert_eq!(got.err(), Some(MlKemError::RandomSource));
    let mut rng = FailsAfter { good: 1, calls: 0 };
    let (c, _) = mlkem::encapsulate(&ek, &mut rng).expect("one good draw");
    assert_eq!(c, mlkem::encapsulate_with_message(&ek, &draw(1)).0);
}

/// LMS signing draws its randomizer: a failing source gives no signature, and a working source's octets are the `C` of
/// the signature.
#[cfg(feature = "lms")]
fn lms_signing_fails_with_its_source() {
    use cryptokit::lms::{
        HssPrivateKey, LevelParams, SignError, StateStore, StoreError, lmots_params, lms_params,
    };

    struct Counter(u64);
    impl StateStore for Counter {
        fn reserve(&mut self, count: u64) -> Result<u64, StoreError> {
            let first = self.0;
            self.0 += count;
            Ok(first)
        }
    }

    // The smallest tree and the Winternitz width 4, found by their properties.
    let lms = (0..64)
        .filter_map(lms_params)
        .find(|p| p.h == 5 && p.m == 32)
        .expect("an H5 set");
    let ots = (0..64)
        .filter_map(lmots_params)
        .find(|p| p.hash == lms.hash && p.w == 4)
        .expect("a W4 set");
    let levels = [LevelParams {
        lms_type: lms.typecode,
        lmots_type: ots.typecode,
    }];
    let mut key = HssPrivateKey::generate(&levels, &[7; 32], Counter(0), 1).expect("a key");

    let mut rng = FailsAfter { good: 0, calls: 0 };
    assert_eq!(key.sign(b"message", &mut rng), Err(SignError::Random));
    assert_eq!(rng.calls, 1);

    let mut rng = FailsAfter { good: 1, calls: 0 };
    let signature = key.sign(b"message", &mut rng).expect("one good draw");
    let c: Vec<u8> = (0..32).map(|i| (i + 100) % 251).collect();
    // HSS signature: Nspk (4), then the LMS signature: q (4), LM-OTS typecode (4), C (n).
    assert_eq!(&signature[12..44], &c[..], "C is the draw");
    key.public_key()
        .verify(b"message", &signature)
        .expect("it verifies");
}

/// The self-tests of this build pass through the public functions, and the module stays out of the error state. That each
/// of them fails on a wrong answer is tested inside `src/selftest.rs`, where the vectors are.
#[cfg(feature = "selftest")]
#[test]
#[cfg_attr(miri, ignore = "every public-key algorithm once")]
fn selftest() {
    use cryptokit::selftest::{self, TESTS};

    assert_eq!(selftest::status(), Ok(()));
    assert_eq!(selftest::run_all(), Ok(()));
    for &test in TESTS {
        assert_eq!(selftest::run(test), Ok(()), "{}", test.name());
        let same_name = TESTS.iter().filter(|t| t.name() == test.name()).count();
        assert_eq!(same_name, 1, "{}", test.name());
    }
    #[cfg(feature = "sha2")]
    assert_eq!(selftest::sha256(), Ok(()));
    #[cfg(feature = "aes")]
    assert_eq!(selftest::aes_decrypt(), Ok(()));
    #[cfg(feature = "full")]
    assert_eq!(
        TESTS.len(),
        52,
        "a build with everything runs every self-test"
    );
    assert_eq!(selftest::status(), Ok(()));
}
