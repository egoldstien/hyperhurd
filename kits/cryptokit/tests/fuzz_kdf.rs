//! Round 10 robustness sweep of the key-derivation layer: hostile cost parameters (scrypt, Argon2, PBKDF2 over a policy,
//! PBES2, PBMAC1, the PKCS #12 derivation), declared lengths that would be allocated, output-length bounds of every
//! counter-based KDF, and property tests (prefix property, streaming split, differential against a plain loop).
//! Deterministic; see `tests/common/fuzz.rs`.
//!
//! Slow under Miri: all of them (`#[cfg_attr(miri, ignore)]`).
#![cfg(feature = "full")]
#![allow(
    dead_code,
    unused_imports,
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::useless_vec,
    clippy::while_let_loop,
    clippy::manual_flatten,
    clippy::redundant_slicing,
    clippy::overly_complex_bool_expr,
    clippy::nonminimal_bool,
    unknown_lints
)]

#[path = "common/fuzz.rs"]
mod fuzz;

use std::time::Duration;

use cryptokit::argon2::{self, Inputs, Variant};
use cryptokit::error::Error;
use cryptokit::hash::Hash;
use cryptokit::hmac::Hmac;
use cryptokit::pbes::{self, Pbkdf2Params, Prf};
use cryptokit::pbkdf2::{pbkdf1, pbkdf2, pbkdf2_under_policy};
use cryptokit::policy::Policy;
use cryptokit::sha1::Sha1;
use cryptokit::sha2::{Sha256, Sha512};
use cryptokit::{hkdf, ikeprf, kbkdf, pkcs12, scrypt, sshkdf, tlsprf};
use fuzz::{Rng, guard, guard_within, iters};

const QUICK: Duration = Duration::from_secs(5);

#[test]
#[cfg_attr(miri, ignore)]
fn scrypt_parameters_are_bounded_before_anything_is_allocated() {
    let mut rng = Rng::new(0x5C2);
    let ns = [
        0u64,
        1,
        2,
        3,
        4,
        1 << 10,
        1 << 14,
        1 << 20,
        1 << 32,
        1 << 40,
        1 << 62,
        1 << 63,
        u64::MAX,
    ];
    let rs = [0u32, 1, 2, 8, 16, 1 << 10, 1 << 20, u32::MAX];
    let ps = [0u32, 1, 2, 16, 1 << 10, 1 << 20, u32::MAX];
    let mut out = [0u8; 32];
    let mut accepted_big = 0;
    for &n in &ns {
        for &r in &rs {
            for &p in &ps {
                let Ok(params) = guard("scrypt-params", || scrypt::Params::new(n, r, p)) else {
                    continue;
                };
                let _ = params.memory_bytes();
                // a 1 MiB ceiling: every parameter set that needs more is refused, at once, before an allocation
                let r = guard_within("scrypt_bounded", QUICK, || {
                    scrypt::scrypt_bounded(b"pw", b"salt", &params, 1 << 20, &mut out)
                });
                if params.memory_bytes().is_none_or(|m| m > 1 << 20) {
                    assert!(r.is_err(), "n={n} r={r:?}");
                    accepted_big += 1;
                }
            }
        }
    }
    assert!(
        accepted_big > 10,
        "the sweep must reach the bound ({accepted_big})"
    );
    // the policy form with a 64 KiB ceiling
    let mut policy = Policy::PERMISSIVE;
    policy.kdf_max_memory_bytes = 1 << 16;
    let big = scrypt::Params::new(1 << 20, 8, 1).unwrap();
    assert!(
        guard_within("scrypt-policy", QUICK, || scrypt::scrypt_under_policy(
            b"p",
            b"saltsalt",
            &big,
            &mut out,
            &policy
        ))
        .is_err()
    );
    // output lengths
    let small = scrypt::Params::new(16, 1, 1).unwrap();
    assert!(scrypt::scrypt(b"p", b"s", &small, &mut []).is_err());
    // the prefix property: a shorter output is the prefix of a longer one (the last step is a PBKDF2 with one iteration)
    for _ in 0..iters(10) {
        let pw = rng.vec_below(80);
        let salt = rng.vec_below(80);
        let params = scrypt::Params::new(
            1 << rng.range(1, 6),
            rng.range(1, 4) as u32,
            rng.range(1, 3) as u32,
        )
        .unwrap();
        let mut long = vec![0u8; 100];
        scrypt::scrypt(&pw, &salt, &params, &mut long).unwrap();
        for l in [1usize, 31, 32, 33, 64, 99] {
            let mut short = vec![0u8; l];
            scrypt::scrypt(&pw, &salt, &params, &mut short).unwrap();
            assert_eq!(&long[..l], &short[..], "scrypt prefix property at {l}");
        }
        let mut again = vec![0u8; 100];
        scrypt::scrypt_bounded(&pw, &salt, &params, usize::MAX, &mut again).unwrap();
        assert_eq!(long, again);
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn argon2_parameters_are_bounded_before_anything_is_allocated() {
    let mut rng = Rng::new(0xA262);
    let ms = [
        0u32,
        1,
        7,
        8,
        9,
        31,
        32,
        1 << 10,
        1 << 20,
        1 << 30,
        u32::MAX,
    ];
    let ts = [0u32, 1, 2];
    let ps = [
        0u32,
        1,
        2,
        4,
        1 << 10,
        1 << 23,
        (1 << 24) - 1,
        1 << 24,
        u32::MAX,
    ];
    let mut out = [0u8; 32];
    let mut refused = 0;
    for variant in [Variant::Argon2d, Variant::Argon2i, Variant::Argon2id] {
        for &m in &ms {
            for &t in &ts {
                for &p in &ps {
                    let Ok(params) = guard("argon2-params", || argon2::Params::new(m, t, p)) else {
                        continue;
                    };
                    let _ = params.blocks();
                    let r = guard_within("argon2_bounded", QUICK, || {
                        argon2::argon2_bounded(
                            variant,
                            &Inputs::new(b"pw", b"saltsalt"),
                            &params,
                            1 << 20,
                            &mut out,
                        )
                    });
                    if params.memory_bytes().is_none_or(|b| b > 1 << 20) {
                        assert!(r.is_err(), "m={m} t={t} p={p}");
                        refused += 1;
                    }
                }
            }
        }
    }
    assert!(refused > 10);
    // tag lengths
    let ok = argon2::Params::new(64, 1, 1).unwrap();
    for l in 0..8usize {
        let mut o = vec![0u8; l];
        assert_eq!(
            argon2::argon2(
                Variant::Argon2id,
                &Inputs::new(b"p", b"saltsalt"),
                &ok,
                &mut o
            )
            .is_ok(),
            l >= 4,
            "tag {l}"
        );
    }
    // inputs of every shape at a small cost: never a panic, always the same output twice
    for _ in 0..iters(20) {
        let pw = rng.vec_below(100);
        let salt = rng.vec_below(100);
        let secret = rng.vec_below(40);
        let ad = rng.vec_below(40);
        let inputs = Inputs {
            password: &pw,
            salt: &salt,
            secret: &secret,
            associated_data: &ad,
        };
        let params = argon2::Params::new(
            rng.range(8, 128) as u32,
            rng.range(1, 3) as u32,
            rng.range(1, 4) as u32,
        );
        let Ok(params) = params else { continue };
        let l = rng.range(4, 100);
        let mut a = vec![0u8; l];
        let mut b = vec![0u8; l];
        let v = *rng.pick(&[Variant::Argon2d, Variant::Argon2i, Variant::Argon2id]);
        let ra = guard("argon2", || argon2::argon2(v, &inputs, &params, &mut a));
        let rb = guard("argon2", || argon2::argon2(v, &inputs, &params, &mut b));
        assert_eq!(ra, rb);
        assert_eq!(a, b);
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn pbkdf2_matches_a_plain_loop_and_has_the_prefix_property() {
    let mut rng = Rng::new(0x8B2);
    fn plain<H: Hash>(pw: &[u8], salt: &[u8], c: u64, l: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut i = 1u32;
        while out.len() < l {
            let mut m = Hmac::<H>::new(pw);
            m.update(salt);
            m.update(&i.to_be_bytes());
            let mut u = m.finalize();
            let mut t = u.as_bytes().to_vec();
            for _ in 1..c {
                let mut m = Hmac::<H>::new(pw);
                m.update(u.as_bytes());
                u = m.finalize();
                for (a, b) in t.iter_mut().zip(u.as_bytes()) {
                    *a ^= b;
                }
            }
            out.extend_from_slice(&t);
            i += 1;
        }
        out.truncate(l);
        out
    }
    for _ in 0..iters(60) {
        let pw = rng.vec_below(150);
        let salt = rng.vec_below(60);
        let c = rng.range(1, 20) as u64;
        let l = rng.range(1, 150);
        let mut a = vec![0u8; l];
        pbkdf2::<Sha256>(&pw, &salt, c, &mut a).unwrap();
        assert_eq!(a, plain::<Sha256>(&pw, &salt, c, l));
        let mut b = vec![0u8; l];
        pbkdf2::<Sha512>(&pw, &salt, c, &mut b).unwrap();
        assert_eq!(b, plain::<Sha512>(&pw, &salt, c, l));
        let l2 = rng.range(1, l);
        let mut p = vec![0u8; l2];
        pbkdf2::<Sha256>(&pw, &salt, c, &mut p).unwrap();
        assert_eq!(&a[..l2], &p[..]);
    }
    let mut o = [0u8; 4];
    assert!(pbkdf2::<Sha256>(b"p", b"s", 0, &mut o).is_err());
    // an empty output is no work
    assert!(guard("pbkdf2", || pbkdf2::<Sha256>(b"p", b"s", u64::MAX, &mut [])).is_ok());
    assert!(pbkdf1::<Sha1>(b"p", b"s", 0, &mut o).is_err());
    assert!(pbkdf1::<Sha1>(b"p", b"s", 1, &mut [0u8; 21]).is_err());
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_hostile_iteration_count_is_refused_by_the_policy_ceiling() {
    // `kdf_max_iterations` is the time counterpart of `kdf_max_memory_bytes`: a file-supplied count of 2^62 must be
    // refused at once under a policy that sets a ceiling, by every derivation that takes a policy
    let mut policy = Policy::PERMISSIVE;
    policy.kdf_max_iterations = 10_000_000;
    let mut out = [0u8; 32];
    let hostile = [1u64 << 62, u64::MAX, 10_000_001];
    for c in hostile {
        let t = std::time::Instant::now();
        assert!(matches!(
            pbkdf2_under_policy::<Sha256>(b"pw", b"saltsalt", c, &mut out, &policy),
            Err(Error::Policy(_))
        ));
        assert!(
            pkcs12::derive_under_policy::<Sha256>(1, b"pw", b"saltsalt", c, &mut out, &policy)
                .is_err()
        );
        let params = Pbkdf2Params {
            salt: b"saltsalt",
            iterations: c,
            key_length: Some(32),
            prf: Prf::HmacSha256,
        };
        assert!(pbes::pbes2_key_under_policy(&params, b"pw", &mut out, &policy).is_err());
        assert!(t.elapsed() < QUICK);
    }
    // under the ceiling it runs
    pbkdf2_under_policy::<Sha256>(b"pw", b"saltsalt", 10, &mut out, &policy).unwrap();
    // every shipped profile keeps its old behaviour: no ceiling
    for p in [Policy::PERMISSIVE, Policy::FIPS, Policy::CNSA2] {
        assert_eq!(p.kdf_max_iterations, u64::MAX);
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn pbmac1_never_allocates_a_length_it_was_told_by_the_file() {
    // PBKDF2-params of a PKCS #12 PBMAC1 carries `keyLength`; the key is allocated before the derivation
    for key_length in [
        usize::MAX,
        usize::MAX / 2,
        1 << 62,
        1 << 47,
        1 << 40,
        1 << 34,
        1 << 32,
        (1 << 32) + 1,
    ] {
        let params = Pbkdf2Params {
            salt: b"saltsalt",
            iterations: 1,
            key_length: Some(key_length),
            prf: Prf::HmacSha256,
        };
        let r = guard_within("pbmac1", QUICK, || {
            pbes::pbmac1_pkcs12(&params, Prf::HmacSha256, 20, b"pw", b"msg")
        });
        assert!(r.is_err(), "keyLength {key_length} was accepted");
        let r = guard_within("pbmac1", QUICK, || {
            pbes::pbmac1_pkcs12_verify(&params, Prf::HmacSha256, 20, b"pw", b"msg", &[0u8; 32])
        });
        assert!(r.is_err());
    }
    // the sane lengths still work
    for key_length in [20usize, 32, 64, 100, 1024] {
        let params = Pbkdf2Params {
            salt: b"saltsalt",
            iterations: 2,
            key_length: Some(key_length),
            prf: Prf::HmacSha256,
        };
        let tag = pbes::pbmac1_pkcs12(&params, Prf::HmacSha256, 20, b"pw", b"msg").unwrap();
        pbes::pbmac1_pkcs12_verify(&params, Prf::HmacSha256, 20, b"pw", b"msg", tag.as_bytes())
            .unwrap();
        let mut bad = tag.as_bytes().to_vec();
        bad[0] ^= 1;
        assert!(
            pbes::pbmac1_pkcs12_verify(&params, Prf::HmacSha256, 20, b"pw", b"msg", &bad).is_err()
        );
    }
    // PBES2 with a keyLength that disagrees with the key buffer, and PBES1 salts
    let mut out = [0u8; 32];
    for kl in [Some(0usize), Some(31), Some(33), Some(usize::MAX), None] {
        let params = Pbkdf2Params {
            salt: b"saltsalt",
            iterations: 1,
            key_length: kl,
            prf: Prf::HmacSha256,
        };
        let r = guard("pbes2", || pbes::pbes2_key(&params, b"pw", &mut out));
        assert_eq!(r.is_ok(), kl.is_none() || kl == Some(32));
    }
    for sl in 0..20usize {
        let r = guard("pbes1", || {
            pbes::pbes1_key_iv::<Sha1>(b"pw", &vec![1u8; sl], 2)
        });
        assert_eq!(r.is_ok(), sl == 8);
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn pkcs12_derivation_takes_every_shape_without_panic() {
    let mut rng = Rng::new(0x12D);
    for _ in 0..iters(200) {
        let v = *rng.pick(&[0usize, 1, 2, 63, 64, 65, 128, 129, 200, 1 << 20, usize::MAX]);
        let pw = rng.vec_below(300);
        let salt = rng.vec_below(300);
        let l = rng.below(200);
        let mut out = vec![0u8; l];
        let r = guard("pkcs12", || {
            pkcs12::derive_with_block_len::<Sha256>(
                v,
                rng.byte(),
                &pw,
                &salt,
                rng.range(0, 3) as u64,
                &mut out,
            )
        });
        let _ = r;
        let mut a = vec![0u8; l];
        let _ = guard("pkcs12", || {
            pkcs12::derive::<Sha1>(rng.byte(), &pw, &salt, rng.range(1, 3) as u64, &mut a)
        });
        let _ = guard("pkcs12", || {
            pkcs12::mac::<Sha256>(&pw, &salt, rng.range(0, 3) as u64, &pw)
        });
        let _ = pkcs12::BmpPassword::new(&String::from_utf8_lossy(&pw));
    }
    let big = vec![0x41u8; 1 << 20];
    assert!(
        guard("pkcs12", || pkcs12::derive::<Sha256>(
            1,
            &big,
            &big,
            1,
            &mut [0u8; 40]
        ))
        .is_ok()
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn counter_kdfs_refuse_outputs_past_their_counter() {
    // the largest output each one defines: HKDF 255 blocks, IKEv2 prf+ 255 blocks; one octet over is an error
    let prk = [7u8; 32];
    for (len, ok) in [
        (0usize, true),
        (1, true),
        (32, true),
        (255 * 32, true),
        (255 * 32 + 1, false),
        (1 << 20, false),
    ] {
        let mut out = vec![0u8; len];
        let r = guard("hkdf", || hkdf::expand::<Sha256>(&prk, b"info", &mut out));
        assert_eq!(r.is_ok(), ok, "hkdf {len}");
    }
    let prf = cryptokit::prf::HmacPrf::<Sha256>::new(&prk);
    for (len, ok) in [
        (1usize, true),
        (255 * 32, true),
        (255 * 32 + 1, false),
        (1 << 20, false),
    ] {
        let mut out = vec![0u8; len];
        assert_eq!(
            guard("prf+", || ikeprf::prf_plus(&prf, b"seed", &mut out)).is_ok(),
            ok,
            "prf+ {len}"
        );
    }
    // KBKDF with counters of 0 to 4 octets, and sizes that overflow a 1-octet counter
    let mut rng = Rng::new(0xDB);
    for counter_len in 0..=5usize {
        for length_len in [0usize, 4, 5] {
            for separator in [false, true] {
                let layout = kbkdf::Layout {
                    counter_len,
                    length_len,
                    separator,
                };
                for out_len in [0usize, 1, 32, 255 * 32, 256 * 32, 70_000] {
                    let mut out = vec![0u8; out_len];
                    let _ = guard("kbkdf", || {
                        kbkdf::counter_mode(&prf, &layout, b"label", b"ctx", &mut out)
                    });
                    let _ = guard("kbkdf", || {
                        kbkdf::feedback_mode(
                            &prf,
                            &layout,
                            &rng.vec_below(80),
                            b"label",
                            b"ctx",
                            &mut out,
                        )
                    });
                    let _ = guard("kbkdf", || {
                        kbkdf::double_pipeline_mode(&prf, &layout, b"label", b"ctx", &mut out)
                    });
                }
            }
        }
    }
    // the TLS and SSH derivations of any output length
    for len in [0usize, 1, 31, 32, 33, 1000, 100_000] {
        let mut out = vec![0u8; len];
        let _ = guard("tlsprf", || {
            tlsprf::p_hash::<Sha256>(b"secret", &[b"label", b"seed"], &mut out)
        });
        let _ = guard("sshkdf", || {
            sshkdf::derive::<Sha256>(b"k", b"h", b'A', b"sid", &mut out)
        });
    }
}

/// The string-to-key parameters of RFC 3962 and RFC 8009 are four octets from the KDC's pre-authentication reply: up to
/// 2^32 iterations of PBKDF2, hours of work, before a single key is checked. The functions without a policy run what they
/// are told; the `_under_policy` forms refuse a count over `kdf_max_iterations` before any work.
#[test]
#[cfg_attr(miri, ignore)]
fn kerberos_string_to_key_refuses_a_hostile_iteration_count_under_a_policy() {
    use cryptokit::kerberos::{self, AesSha2};
    use cryptokit::kerberos_camellia::{self, CamelliaEnctype};
    let mut policy = Policy::PERMISSIVE;
    policy.kdf_max_iterations = 1_000_000;
    for params in [
        [0xffu8; 4],
        [0, 0, 0, 0],
        [0x80, 0, 0, 0],
        [0, 0x0f, 0x42, 0x41],
    ] {
        let t = std::time::Instant::now();
        assert!(matches!(
            kerberos::aes_sha1_string_to_key_under_policy(
                b"pw",
                b"salt",
                Some(params),
                16,
                &policy
            ),
            Err(Error::Policy(_))
        ));
        assert!(
            kerberos::aes_sha1_string_to_key_under_policy(
                b"pw",
                b"salt",
                Some(params),
                32,
                &policy
            )
            .is_err()
        );
        for kind in [AesSha2::Aes128Sha256, AesSha2::Aes256Sha384] {
            assert!(
                kerberos::aes_sha2_string_to_key_under_policy(
                    kind,
                    b"pw",
                    b"salt",
                    Some(params),
                    &policy
                )
                .is_err()
            );
        }
        for et in [
            CamelliaEnctype::Camellia128CtsCmac,
            CamelliaEnctype::Camellia256CtsCmac,
        ] {
            assert!(
                kerberos_camellia::string_to_key_under_policy(
                    et,
                    b"pw",
                    b"salt",
                    Some(params),
                    &policy
                )
                .is_err()
            );
        }
        assert!(t.elapsed() < QUICK, "the refusal took {:?}", t.elapsed());
    }
    // within the ceiling the result is the plain function's
    let p = Some([0, 0, 0, 5]);
    assert_eq!(
        kerberos::aes_sha1_string_to_key_under_policy(b"pw", b"salt", p, 16, &policy)
            .unwrap()
            .as_bytes(),
        kerberos::aes_sha1_string_to_key(b"pw", b"salt", p, 16)
            .unwrap()
            .as_bytes()
    );
    // a policy that does not allow Kerberos at all
    let none = Policy::FIPS;
    assert!(kerberos::aes_sha1_string_to_key_under_policy(b"pw", b"salt", p, 16, &none).is_err());
}
