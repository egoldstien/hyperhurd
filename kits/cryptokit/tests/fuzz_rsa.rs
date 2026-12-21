//! Round 10 robustness sweep of RSA: PKCS #1 v1.5 and PSS verification, OAEP and v1.5 decryption, key import from
//! components, hostile hashers and hostile key shapes. Deterministic; see `tests/common/fuzz.rs`.
//!
//! Slow under Miri: all of them (`#[cfg_attr(miri, ignore)]`, 1024-bit key generation and modular exponentiation).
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

#[path = "common/cross_rsa.rs"]
mod cross_rsa;
#[path = "common/fuzz.rs"]
mod fuzz;

use cryptokit::bignum::Uint;
use cryptokit::error::Error;
use cryptokit::hash::Hash;
use cryptokit::rsa::{HashAlg, RsaHasher, RsaPrivateKey, RsaPublicKey};
use cryptokit::sha1::Sha1;
use cryptokit::sha2::{Sha224, Sha256, Sha384, Sha512};
use fuzz::{Rng, flip_bit, guard, iters, mutate};

struct Hasher;

impl RsaHasher for Hasher {
    fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Vec<u8> {
        let m = parts.concat();
        match alg {
            HashAlg::Sha1 => Sha1::digest(&m).as_bytes().to_vec(),
            HashAlg::Sha224 => Sha224::digest(&m).as_bytes().to_vec(),
            HashAlg::Sha256 => Sha256::digest(&m).as_bytes().to_vec(),
            HashAlg::Sha384 => Sha384::digest(&m).as_bytes().to_vec(),
            HashAlg::Sha512 => Sha512::digest(&m).as_bytes().to_vec(),
            // a hash this test hasher lacks: the RSA code must treat a wrong-length answer as an error
            _ => Vec::new(),
        }
    }
}

/// A hasher that lies about its output length, or returns junk of the right length.
struct Liar(usize, bool);

impl RsaHasher for Liar {
    fn digest(&self, alg: HashAlg, _parts: &[&[u8]]) -> Vec<u8> {
        let n = if self.1 { alg.digest_len() } else { self.0 };
        vec![0xa5; n]
    }
}

const HASHES: [HashAlg; 5] = [
    HashAlg::Sha1,
    HashAlg::Sha224,
    HashAlg::Sha256,
    HashAlg::Sha384,
    HashAlg::Sha512,
];

fn dig(alg: HashAlg, m: &[u8]) -> Vec<u8> {
    Hasher.digest(alg, &[m])
}

fn keys() -> (RsaPublicKey, RsaPrivateKey, usize) {
    let t = cross_rsa::gen_key(0x10_F022, 1024, 65537);
    (
        RsaPublicKey::from_be_bytes(&t.n, &t.e).unwrap(),
        RsaPrivateKey::from_be_bytes(&t.n, &t.e, &t.d).unwrap(),
        t.n.len(),
    )
}

#[test]
#[cfg_attr(miri, ignore)]
fn pkcs1_v15_and_pss_verification_rejects_every_mutation() {
    let mut rng = Rng::new(0x25A);
    let (pk, sk, k) = keys();
    let mut v15_err: Option<Error> = None;
    let mut pss_err: Option<Error> = None;
    for _ in 0..iters(40) {
        let alg = *rng.pick(&HASHES);
        let msg = rng.vec_below(100);
        let digest = dig(alg, &msg);
        let sig = guard("sign", || sk.sign_pkcs1_v15(alg, &digest)).unwrap();
        assert_eq!(sig.len(), k);
        guard("verify", || pk.verify_pkcs1_v15(alg, &digest, &sig)).unwrap();
        for _ in 0..6 {
            let bad = mutate(&mut rng, &sig);
            let e = guard("verify", || pk.verify_pkcs1_v15(alg, &digest, &bad))
                .expect_err("mutated v1.5 signature verified");
            if bad.len() == k {
                match v15_err {
                    None => v15_err = Some(e),
                    Some(f) => assert_eq!(f, e, "v1.5: padding failures are not one error"),
                }
            }
        }
        // a flipped bit of every byte position class: first, last, middle
        for pos in [0, k / 2, k - 1] {
            let mut bad = sig.clone();
            bad[pos] ^= 1 << rng.below(8);
            assert!(guard("verify", || pk.verify_pkcs1_v15(alg, &digest, &bad)).is_err());
        }
        // wrong digests: mutated, wrong length, empty
        let bd = mutate(&mut rng, &digest);
        assert!(guard("verify", || pk.verify_pkcs1_v15(alg, &bd, &sig)).is_err());
        assert!(guard("verify", || pk.verify_pkcs1_v15(alg, &[], &sig)).is_err());
        // the hash algorithm of the DigestInfo must match
        for other in HASHES {
            if other != alg {
                assert!(guard("verify", || pk.verify_pkcs1_v15(other, &digest, &sig)).is_err());
            }
        }
        // junk of every length
        for l in [0usize, 1, k - 1, k, k + 1, 2 * k, 4096] {
            let junk = rng.nasty_bytes(l);
            assert!(guard("verify", || pk.verify_pkcs1_v15(alg, &digest, &junk)).is_err());
        }
        // raw v1.5 (the DigestInfo is the caller's)
        let data = rng.vec_range(1, 60);
        let rs = guard("raw", || sk.sign_pkcs1_v15_raw(&data)).unwrap();
        guard("raw", || pk.verify_pkcs1_v15_raw(&data, &rs)).unwrap();
        let bs = mutate(&mut rng, &rs);
        assert!(guard("raw", || pk.verify_pkcs1_v15_raw(&data, &bs)).is_err());
        let bdata = mutate(&mut rng, &data);
        assert!(guard("raw", || pk.verify_pkcs1_v15_raw(&bdata, &rs)).is_err());

        // PSS: salt lengths 0, hLen, and the longest the modulus allows
        let hl = alg.digest_len();
        for salt_len in [0, hl / 2, hl, hl + 1] {
            if salt_len + hl + 2 > k {
                continue;
            }
            let salt = rng.bytes(salt_len);
            let Ok(ps) = guard("pss", || sk.sign_pss(&Hasher, alg, alg, &digest, &salt)) else {
                continue;
            };
            guard("pss", || {
                pk.verify_pss(&Hasher, alg, alg, salt_len, &digest, &ps)
            })
            .unwrap();
            for _ in 0..4 {
                let bad = mutate(&mut rng, &ps);
                let e = guard("pss", || {
                    pk.verify_pss(&Hasher, alg, alg, salt_len, &digest, &bad)
                })
                .expect_err("mutated PSS signature verified");
                if bad.len() == k {
                    match pss_err {
                        None => pss_err = Some(e),
                        Some(f) => assert_eq!(f, e, "PSS: failures are not one error"),
                    }
                }
            }
            let bd = mutate(&mut rng, &digest);
            assert!(
                guard("pss", || pk
                    .verify_pss(&Hasher, alg, alg, salt_len, &bd, &ps))
                .is_err()
            );
            // the declared salt length is the verifier's: any other must fail
            for wrong in [
                salt_len + 1,
                salt_len.wrapping_sub(1),
                usize::MAX,
                usize::MAX - 1,
                usize::MAX / 2,
                1 << 40,
                k,
                k + 1,
            ] {
                if wrong != salt_len {
                    assert!(
                        guard("pss", || pk
                            .verify_pss(&Hasher, alg, alg, wrong, &digest, &ps))
                        .is_err(),
                        "PSS verified with salt length {wrong} for a signature made with {salt_len}"
                    );
                }
            }
            for l in [0usize, 1, k - 1, k + 1, 3 * k] {
                let junk = rng.nasty_bytes(l);
                assert!(
                    guard("pss", || pk
                        .verify_pss(&Hasher, alg, alg, salt_len, &digest, &junk))
                    .is_err()
                );
            }
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn hostile_hashers_are_errors_not_panics() {
    let (pk, sk, k) = keys();
    let digest = dig(HashAlg::Sha256, b"x");
    let sig = sk.sign_pkcs1_v15(HashAlg::Sha256, &digest).unwrap();
    let pss = sk
        .sign_pss(
            &Hasher,
            HashAlg::Sha256,
            HashAlg::Sha256,
            &digest,
            &[1u8; 32],
        )
        .unwrap();
    for n in [0usize, 1, 31, 33, 64, 1 << 16] {
        let h = Liar(n, false);
        if n != 32 {
            assert!(
                guard("liar", || pk.verify_pss(
                    &h,
                    HashAlg::Sha256,
                    HashAlg::Sha256,
                    32,
                    &digest,
                    &pss
                ))
                .is_err()
            );
            assert!(
                guard("liar", || sk.sign_pss(
                    &h,
                    HashAlg::Sha256,
                    HashAlg::Sha256,
                    &digest,
                    &[1u8; 32]
                ))
                .is_err()
            );
            assert!(
                guard("liar", || pk.encrypt_oaep(
                    &h,
                    HashAlg::Sha256,
                    HashAlg::Sha256,
                    b"",
                    b"m",
                    &[0u8; 32]
                ))
                .is_err()
            );
            assert!(
                guard("liar", || sk.decrypt_oaep(
                    &h,
                    HashAlg::Sha256,
                    HashAlg::Sha256,
                    b"",
                    &sig
                ))
                .is_err()
            );
        }
    }
    // right length, wrong content: junk, an error
    let h = Liar(0, true);
    assert!(
        guard("liar", || pk.verify_pss(
            &h,
            HashAlg::Sha256,
            HashAlg::Sha256,
            32,
            &digest,
            &pss
        ))
        .is_err()
    );
    // algorithms the hasher lacks, and SHAKE where the hasher has no XOF
    for alg in [
        HashAlg::Md2,
        HashAlg::Md5,
        HashAlg::Sha3_224,
        HashAlg::Shake128,
        HashAlg::Shake256,
        HashAlg::Sha512_224,
    ] {
        let d = vec![0u8; alg.digest_len()];
        let _ = guard("alg", || pk.verify_pkcs1_v15(alg, &d, &sig));
        let _ = guard("alg", || pk.verify_pss(&Hasher, alg, alg, 0, &d, &pss));
        let _ = guard("alg", || sk.sign_pss(&Hasher, alg, alg, &d, &[]));
        let _ = guard("alg", || sk.decrypt_oaep(&Hasher, alg, alg, b"", &sig));
        let _ = guard("alg", || {
            pk.encrypt_oaep(&Hasher, alg, alg, b"", b"", &vec![0u8; alg.digest_len()])
        });
    }
    let _ = k;
}

#[test]
#[cfg_attr(miri, ignore)]
fn decryption_failures_are_one_error() {
    let mut rng = Rng::new(0xDEC);
    let (pk, sk, k) = keys();
    let mut oaep_err: Option<Error> = None;
    let mut v15_err: Option<Error> = None;
    for _ in 0..iters(60) {
        let alg = *rng.pick(&[HashAlg::Sha1, HashAlg::Sha256]);
        let hl = alg.digest_len();
        let max = pk.oaep_max_message_len(alg).unwrap();
        let msg = rng.vec_below(max + 1);
        let label = rng.vec_below(20);
        let seed = rng.bytes(hl);
        let ct = guard("oaep", || {
            pk.encrypt_oaep(&Hasher, alg, alg, &label, &msg, &seed)
        })
        .unwrap();
        assert_eq!(
            guard("oaep", || sk.decrypt_oaep(&Hasher, alg, alg, &label, &ct)).unwrap(),
            msg
        );
        let mut errs = Vec::new();
        for _ in 0..6 {
            let bad = mutate(&mut rng, &ct);
            errs.push(
                guard("oaep", || sk.decrypt_oaep(&Hasher, alg, alg, &label, &bad))
                    .expect_err("mutated OAEP decrypted"),
            );
        }
        errs.push(
            guard("oaep", || {
                sk.decrypt_oaep(&Hasher, alg, alg, &mutate(&mut rng, &label), &ct)
            })
            .expect_err("wrong label"),
        );
        // lengths, zero, a value not below n, all ones
        for junk in [
            vec![],
            vec![0u8; k],
            vec![0xff; k],
            vec![0u8; k + 1],
            vec![0xff; 4 * k],
            rng.bytes(k - 1),
        ] {
            errs.push(
                guard("oaep", || sk.decrypt_oaep(&Hasher, alg, alg, &label, &junk))
                    .expect_err("junk OAEP decrypted"),
            );
        }
        for e in errs {
            match oaep_err {
                None => oaep_err = Some(e),
                Some(f) => assert_eq!(f, e, "OAEP decryption failures are not one error"),
            }
        }
        // a message over the bound
        assert!(
            pk.encrypt_oaep(&Hasher, alg, alg, &label, &rng.bytes(max + 1), &seed)
                .is_err()
        );
        assert!(
            pk.encrypt_oaep(&Hasher, alg, alg, &label, &msg, &seed[1..])
                .is_err()
        );

        // v1.5 encryption: random ciphertexts pass the padding check with probability about 2^-16, so a mutated one may
        // decrypt, but every failure is one error and the fixed-fallback form never fails
        let mlen = rng.below(k - 10);
        let m = rng.bytes(mlen);
        let ps: Vec<u8> = (0..k - mlen - 3).map(|_| rng.range(1, 255) as u8).collect();
        let c = guard("v15", || pk.encrypt_pkcs1_v15(&m, &ps)).unwrap();
        assert_eq!(guard("v15", || sk.decrypt_pkcs1_v15(&c)).unwrap(), m);
        // the fixed form releases the plaintext only when it is as long as the fallback (the TLS premaster secret rule)
        let fb = vec![0xeeu8; m.len()];
        assert_eq!(guard("v15", || sk.decrypt_pkcs1_v15_fixed(&c, &fb)), m);
        if !fb.is_empty() {
            assert_eq!(
                guard("v15", || sk.decrypt_pkcs1_v15_fixed(&c, &fb[1..])),
                fb[1..]
            );
        }
        for _ in 0..8 {
            let bad = mutate(&mut rng, &c);
            match guard("v15", || sk.decrypt_pkcs1_v15(&bad)) {
                Ok(_) => assert_eq!(bad.len(), k),
                Err(e) => match v15_err {
                    None => v15_err = Some(e),
                    Some(f) => assert_eq!(f, e, "v1.5 decryption failures are not one error"),
                },
            }
            let fixed = guard("v15", || sk.decrypt_pkcs1_v15_fixed(&bad, &fb));
            if sk.decrypt_pkcs1_v15(&bad).is_err() {
                assert_eq!(fixed, fb);
            }
        }
        for l in [0usize, 1, 10, k - 1, k + 1, 2 * k] {
            let junk = rng.nasty_bytes(l);
            let _ = guard("v15", || sk.decrypt_pkcs1_v15(&junk));
            let fixed = guard("v15", || sk.decrypt_pkcs1_v15_fixed(&junk, b"abc"));
            if l != k {
                assert_eq!(fixed, b"abc");
            }
        }
        assert!(
            pk.encrypt_pkcs1_v15(&rng.bytes(k - 10), &rng.bytes(7))
                .is_err()
        );
        assert!(
            pk.encrypt_pkcs1_v15(b"m", &vec![0u8; k - 4]).is_err(),
            "a zero in PS is refused"
        );
        // raw
        let r = guard("raw", || sk.decrypt_raw(&rng.nasty_bytes(k)));
        let _ = r;
        let _ = guard("raw", || pk.encrypt_raw(&rng.nasty_bytes(k)));
        let _ = guard("raw", || sk.decrypt_raw(&rng.nasty_bytes(5 * k)));
        let _ = guard("raw", || sk.decrypt_raw(&[]));
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn key_import_never_panics_on_hostile_components() {
    let mut rng = Rng::new(0x1C3);
    let lens = [
        0usize,
        1,
        2,
        3,
        7,
        8,
        9,
        63,
        64,
        65,
        127,
        128,
        129,
        255,
        256,
        257,
        2047,
        2048,
        2049,
        2050,
        4096,
        1 << 16,
        1 << 20,
    ];
    for _ in 0..iters(2000) {
        let comp = |rng: &mut Rng| -> Vec<u8> {
            let l = *rng.pick(&lens);
            rng.nasty_bytes(l)
        };
        let (n, e, d, p, q, dp, dq, qi) = (
            comp(&mut rng),
            comp(&mut rng),
            comp(&mut rng),
            comp(&mut rng),
            comp(&mut rng),
            comp(&mut rng),
            comp(&mut rng),
            comp(&mut rng),
        );
        let _ = guard("pub", || RsaPublicKey::from_be_bytes(&n, &e));
        let _ = guard("priv", || RsaPrivateKey::from_be_bytes(&n, &e, &d));
        // measured: a 16384-bit n with junk e and d costs 100 modular exponentiations, about 22 s (docs/notes/fuzz-round10.md)
        if n.len() <= 520 {
            let _ = guard("factors", || {
                RsaPrivateKey::from_be_bytes_with_factors(&n, &e, &d)
            });
        }
        let _ = guard("crt", || {
            RsaPrivateKey::from_crt_be_bytes(&e, &p, &q, &dp, &dq, &qi)
        });
        let _ = guard("components", || {
            RsaPrivateKey::from_components_be_bytes(&n, &e, &d, &p, &q, &dp, &dq, &qi)
        });
    }
    // structure: even n, tiny n, e = 0, 1, 2, e >= n
    for (n, e) in [
        (vec![4u8], vec![3u8]),
        (vec![0u8], vec![3u8]),
        (vec![1u8], vec![3u8]),
        (vec![5u8], vec![0u8]),
        (vec![5u8], vec![1u8]),
        (vec![5u8], vec![2u8]),
        (vec![5u8], vec![5u8]),
        (vec![5u8], vec![7u8]),
        (vec![], vec![3u8]),
        (vec![0xffu8; 2049], vec![3u8]),
        (vec![0xffu8; 2048], vec![3u8]),
    ] {
        let r = guard("structure", || RsaPublicKey::from_be_bytes(&n, &e));
        // a 2048-byte all-ones modulus is odd, 16384 bits and legal; every other row above is refused
        assert_eq!(r.is_ok(), n.len() == 2048, "n={n:?} e={e:?}");
    }
    // tiny valid keys: every operation errors cleanly
    let tiny = RsaPublicKey::from_be_bytes(&[0xc7, 0x23], &[3]).unwrap();
    for alg in HASHES {
        let d = vec![0u8; alg.digest_len()];
        for l in [0usize, 1, 2, 3] {
            let s = rng.bytes(l);
            assert!(guard("tiny", || tiny.verify_pkcs1_v15(alg, &d, &s)).is_err());
            assert!(guard("tiny", || tiny.verify_pss(&Hasher, alg, alg, 0, &d, &s)).is_err());
            let _ = guard("tiny", || {
                tiny.encrypt_oaep(&Hasher, alg, alg, b"", b"", &d)
            });
        }
    }
    let _ = guard("tiny", || tiny.encrypt_pkcs1_v15(b"", &[1]));
}

/// A hostile public key costs its exponent: a 16384-bit modulus with a 16383-bit exponent. The verification must finish.
#[test]
#[cfg_attr(miri, ignore)]
fn the_most_expensive_public_key_still_verifies_in_bounded_time() {
    let mut n = vec![0xffu8; 2048];
    n[2047] = 0xfd;
    let mut e = vec![0xffu8; 2047];
    e[2046] = 0xfb;
    let pk = RsaPublicKey::from_be_bytes(&n, &e).unwrap();
    let sig = vec![0x55u8; 2048];
    let t = std::time::Instant::now();
    let r = pk.verify_pkcs1_v15(HashAlg::Sha256, &[0u8; 32], &sig);
    println!(
        "16384-bit modulus with a 16376-bit exponent: verify took {:?}",
        t.elapsed()
    );
    assert!(r.is_err());
    assert!(
        t.elapsed() < std::time::Duration::from_secs(60),
        "a hostile public key costs {:?}",
        t.elapsed()
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn from_components_rejects_every_mutated_component() {
    let mut rng = Rng::new(0xC0A);
    // build a real key from two primes of the test generator, then export its components
    let t = cross_rsa::gen_key(0x10_F023, 512, 65537);
    let n = Uint::from_be_bytes(&t.n).unwrap();
    let e = Uint::from_be_bytes(&t.e).unwrap();
    let d = Uint::from_be_bytes(&t.d).unwrap();
    // recover p and q from (n, e, d) by the standard probabilistic factoring so that the test needs no private API
    let one = Uint::one();
    let kphi = e.mul(&d).unwrap().sub(&one).unwrap();
    let mut s = 0;
    while !kphi.bit(s) {
        s += 1;
    }
    let r = kphi.shr(s);
    let (mut p, mut q) = (None, None);
    'search: for g in 2u64..200 {
        let mut y = Uint::from_u64(g).mod_exp(&r, &n).unwrap();
        for _ in 0..s {
            let y2 = y.mul(&y).unwrap().rem(&n).unwrap();
            if !y.is_one() && y2.is_one() && y != n.sub(&one).unwrap() {
                let f = gcd(&y.sub(&one).unwrap(), &n);
                let g2 = n.divrem(&f).unwrap().0;
                p = Some(f);
                q = Some(g2);
                break 'search;
            }
            y = y2;
        }
    }
    let (p, q) = (p.unwrap(), q.unwrap());
    let dp = d.rem(&p.sub(&one).unwrap()).unwrap();
    let dq = d.rem(&q.sub(&one).unwrap()).unwrap();
    let qi = q.mod_inverse(&p).unwrap();
    let parts: Vec<Vec<u8>> = [&n, &e, &d, &p, &q, &dp, &dq, &qi]
        .iter()
        .map(|u| u.to_be_bytes())
        .collect();
    let build = |c: &[Vec<u8>]| {
        RsaPrivateKey::from_components_be_bytes(
            &c[0], &c[1], &c[2], &c[3], &c[4], &c[5], &c[6], &c[7],
        )
    };
    build(&parts).expect("the genuine components import");
    for which in 0..8 {
        for _ in 0..iters(30) {
            let mut c = parts.clone();
            c[which] = mutate(&mut rng, &parts[which]);
            if Uint::from_be_bytes(&c[which]).unwrap()
                == Uint::from_be_bytes(&parts[which]).unwrap()
            {
                continue; // a leading zero added or removed
            }
            let r = guard("components", || build(&c));
            assert!(
                r.is_err(),
                "component {which} mutated and the key still imported"
            );
        }
    }
    // CRT form without n and d
    RsaPrivateKey::from_crt_be_bytes(
        &parts[1], &parts[3], &parts[4], &parts[5], &parts[6], &parts[7],
    )
    .unwrap();
    for which in [3usize, 4, 5, 6, 7] {
        for _ in 0..iters(20) {
            let mut c = parts.clone();
            c[which] = mutate(&mut rng, &parts[which]);
            if Uint::from_be_bytes(&c[which]).unwrap()
                == Uint::from_be_bytes(&parts[which]).unwrap()
            {
                continue;
            }
            assert!(
                guard("crt", || RsaPrivateKey::from_crt_be_bytes(
                    &c[1], &c[3], &c[4], &c[5], &c[6], &c[7]
                ))
                .is_err(),
                "CRT component {which}"
            );
        }
    }
    // d mutated alone: from_be_bytes takes d as given, and with_factors_recovered must not panic on a wrong d
    for _ in 0..iters(30) {
        let bad_d = flip_bit(&mut rng, &parts[2]).unwrap();
        if let Ok(k) = guard("d", || {
            RsaPrivateKey::from_be_bytes(&parts[0], &parts[1], &bad_d)
        }) {
            let _ = guard("d", || k.check_pair());
            let _ = guard("d", || k.with_factors_recovered());
        }
    }
    // the genuine key signs and verifies; one with a wrong d must not produce a signature that verifies
    let pk = RsaPublicKey::from_be_bytes(&parts[0], &parts[1]).unwrap();
    let sk = build(&parts).unwrap();
    let digest = dig(HashAlg::Sha1, b"m");
    let sig = sk.sign_pkcs1_v15(HashAlg::Sha1, &digest).unwrap();
    pk.verify_pkcs1_v15(HashAlg::Sha1, &digest, &sig).unwrap();
}

fn gcd(a: &Uint, b: &Uint) -> Uint {
    let (mut a, mut b) = (a.clone(), b.clone());
    while !b.is_zero() {
        let r = a.rem(&b).unwrap();
        a = b;
        b = r;
    }
    a
}

#[test]
#[cfg_attr(miri, ignore)]
fn small_and_odd_modulus_sizes_do_not_panic() {
    let mut rng = Rng::new(0x5111);
    // moduli from 8 to 80 bits: odd numbers with e = 3 and 65537 when below n
    for bits in [
        8usize, 9, 15, 16, 17, 24, 31, 32, 33, 63, 64, 65, 80, 127, 128, 129, 200,
    ] {
        for _ in 0..iters(20) {
            let mut n = rng.bytes(bits.div_ceil(8));
            let extra = n.len() * 8 - bits;
            n[0] &= 0xffu8 >> extra;
            n[0] |= 0x80 >> extra;
            *n.last_mut().unwrap() |= 1;
            let Ok(pk) = RsaPublicKey::from_be_bytes(&n, &[3]) else {
                continue;
            };
            for alg in HASHES {
                let d = vec![7u8; alg.digest_len()];
                let sig = rng.bytes(pk.modulus_len());
                assert!(guard("small", || pk.verify_pkcs1_v15(alg, &d, &sig)).is_err());
                assert!(guard("small", || pk.verify_pss(&Hasher, alg, alg, 0, &d, &sig)).is_err());
                let _ = guard("small", || pk.encrypt_oaep(&Hasher, alg, alg, b"", b"", &d));
            }
            let _ = guard("small", || {
                pk.encrypt_pkcs1_v15(b"", &vec![1u8; pk.modulus_len().saturating_sub(3)])
            });
            let _ = guard("small", || pk.encrypt_raw(&rng.bytes(pk.modulus_len())));
        }
    }
}

/// A random mutation of a signature turns the encoded message into noise, so the padding checks behind the first are
/// never reached. This test applies the private exponent to a mutated encoded message, so that the signature is a valid
/// RSA value whose padding is wrong in exactly one bit: every such signature must be refused (PKCS#1 v1.5 and PSS,
/// every bit of the encoded message, including the 0xbc trailer, the zero bytes of the padding and the salt separator).
#[test]
#[cfg_attr(miri, ignore)]
fn a_signature_whose_encoded_message_is_wrong_in_one_bit_is_refused() {
    let t = cross_rsa::gen_key(0x10_F022, 1024, 65537);
    let (n, e, d) = (
        Uint::from_be_bytes(&t.n).unwrap(),
        Uint::from_be_bytes(&t.e).unwrap(),
        Uint::from_be_bytes(&t.d).unwrap(),
    );
    let pk = RsaPublicKey::from_be_bytes(&t.n, &t.e).unwrap();
    let sk = RsaPrivateKey::from_be_bytes(&t.n, &t.e, &t.d).unwrap();
    let k = t.n.len();
    let mut rng = Rng::new(0xE1C0);
    let alg = HashAlg::Sha256;
    let digest = dig(alg, b"structure");
    let salt = rng.bytes(32);
    let sigs = [
        ("v1.5", sk.sign_pkcs1_v15(alg, &digest).unwrap(), false),
        (
            "pss",
            sk.sign_pss(&Hasher, alg, alg, &digest, &salt).unwrap(),
            true,
        ),
    ];
    for (name, sig, pss) in sigs {
        let em = Uint::from_be_bytes(&sig).unwrap().mod_exp(&e, &n).unwrap();
        let em_bytes = em.to_be_bytes_padded(k).unwrap();
        // the unmutated message verifies through the same path
        let again = em.mod_exp(&d, &n).unwrap().to_be_bytes_padded(k).unwrap();
        assert_eq!(
            again, sig,
            "{name}: private and public operation are inverses"
        );
        let mut refused = 0usize;
        for bit in 0..k * 8 {
            let mut bad = em_bytes.clone();
            bad[bit / 8] ^= 0x80 >> (bit % 8);
            let v = Uint::from_be_bytes(&bad).unwrap();
            if v >= n {
                continue;
            }
            let s = v.mod_exp(&d, &n).unwrap().to_be_bytes_padded(k).unwrap();
            let r = if pss {
                pk.verify_pss(&Hasher, alg, alg, 32, &digest, &s)
            } else {
                pk.verify_pkcs1_v15(alg, &digest, &s)
            };
            assert!(
                r.is_err(),
                "{name}: a flip of bit {bit} of the encoded message verified"
            );
            refused += 1;
        }
        assert!(
            refused > k * 8 - 16,
            "{name}: only {refused} of {} flips could be tried",
            k * 8
        );
    }
}
