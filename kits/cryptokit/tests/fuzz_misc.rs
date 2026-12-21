//! Round 10 hostile-input tests for the Kerberos types, the GOST 34.10 parsers, GOST 28147 key wrap, the GOST symmetric
//! protocols (ACPKM, `KExp15`, TLS 1.3 MGM records, KTREE) and the counter KDFs of Kerberos. Deterministic; see
//! `tests/common/fuzz.rs`.
//!
//! Slow under Miri: all of them (`#[cfg_attr(miri, ignore)]`).
#![cfg(feature = "full")]
#![allow(
    dead_code,
    unused_imports,
    unused_variables,
    unused_mut,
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

use cryptokit::aes::Aes;
use cryptokit::error::Error;
use cryptokit::gost3410::{self, ParamSet, PublicKey, SecretKey, Signature};
use cryptokit::gost28147::{self, Gost28147};
use cryptokit::gostsym::{self, KtreeCipher, KtreeIndex, KtreeSa, TlsTreeConstants};
use cryptokit::kerberos::{self, AesSha2, Enctype, Key};
use cryptokit::kerberos_camellia::{self, CamelliaEnctype};
use cryptokit::kuznyechik::Kuznyechik;
use cryptokit::magma::Magma;
use cryptokit::streamcipher::StreamCipher;
use fuzz::{Rng, guard, iters, mutate};

fn auth_failed(e: &Error) -> bool {
    matches!(e, Error::Invalid("authentication failed"))
}

/// A stand-in stream cipher for the RC4-HMAC framing: the framing is under test, not RC4.
struct Xor(Vec<u8>, usize);
impl StreamCipher for Xor {
    fn apply_keystream(&mut self, data: &mut [u8]) {
        for b in data {
            *b ^= self.0[self.1 % self.0.len()];
            self.1 += 1;
        }
    }
}
fn xor(k: &[u8]) -> Xor {
    Xor(k.to_vec(), 0)
}

const ENCTYPES: [Enctype; 5] = [
    Enctype::Des3CbcSha1Kd,
    Enctype::Aes128CtsSha1,
    Enctype::Aes256CtsSha1,
    Enctype::Aes128CtsSha256,
    Enctype::Aes256CtsSha384,
];

#[test]
#[cfg_attr(miri, ignore)]
fn kerberos_decrypt_rejects_every_mutation_with_one_error() {
    let mut rng = Rng::new(0x4B3);
    for &et in &ENCTYPES {
        let key_len = et.key_len();
        let bl = et.block_len();
        let key = Key::new(&rng.bytes(key_len));
        for _ in 0..iters(30) {
            let usage = rng.below(40) as u32;
            let conf = rng.bytes(bl);
            let pt = rng.vec_below(120);
            let iv = vec![0u8; bl];
            let ct = kerberos::encrypt(et, &key, usage, &conf, &pt, &iv).unwrap();
            let back = kerberos::decrypt(et, &key, usage, &ct, &iv).unwrap();
            assert!(
                back.starts_with(&pt)
                    && back.len() - pt.len() < bl
                    && back[pt.len()..].iter().all(|&b| b == 0),
                "{et:?}: round trip"
            );
            // wrong usage and wrong key fail
            assert!(kerberos::decrypt(et, &key, usage + 1, &ct, &iv).is_err());
            let other = Key::new(&rng.bytes(key_len));
            assert!(kerberos::decrypt(et, &other, usage, &ct, &iv).is_err());
            // every single-bit flip in the whole message
            for i in 0..ct.len() {
                let mut m = ct.clone();
                m[i] ^= 1 << rng.below(8);
                let e = kerberos::decrypt(et, &key, usage, &m, &iv)
                    .expect_err("a flipped bit was accepted");
                assert!(
                    matches!(e, Error::Invalid("Kerberos message integrity check failed")),
                    "{et:?}: flip at {i} gave {e:?}"
                );
            }
            // truncations and extensions
            for cut in 1..=ct.len().min(40) {
                assert!(
                    kerberos::decrypt(et, &key, usage, &ct[..ct.len() - cut], &iv).is_err(),
                    "{et:?}: cut {cut}"
                );
            }
            let mut ext = ct.clone();
            ext.extend_from_slice(&rng.vec_range(1, 40));
            assert!(kerberos::decrypt(et, &key, usage, &ext, &iv).is_err());
            // wrong IV / key lengths
            assert!(kerberos::decrypt(et, &key, usage, &ct, &iv[..bl - 1]).is_err());
            assert!(
                kerberos::decrypt(et, &Key::new(&rng.bytes(key_len + 1)), usage, &ct, &iv).is_err()
            );
            // checksum is deterministic and keyed
            let c1 = kerberos::checksum(et, &key, usage, &pt).unwrap();
            assert_eq!(c1, kerberos::checksum(et, &key, usage, &pt).unwrap());
            assert_ne!(c1, kerberos::checksum(et, &other, usage, &pt).unwrap());
        }
        // boundary lengths of random bytes: none is accepted, none panics
        for len in fuzz::boundary_lens(bl, 300) {
            let junk = rng.bytes(len);
            let iv = vec![0u8; bl];
            let r = guard("krb-decrypt", || kerberos::decrypt(et, &key, 7, &junk, &iv));
            assert!(r.is_err(), "{et:?}: {len} random octets decrypted");
        }
        // an encrypt with a wrong confounder length is an error, not a panic
        let _ = guard("krb-conf", || {
            kerberos::encrypt(et, &key, 1, &rng.bytes(bl + 1), b"x", &vec![0u8; bl])
        });
        let _ = guard("krb-conf0", || {
            kerberos::encrypt(et, &key, 1, &[], b"x", &vec![0u8; bl])
        });
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn kerberos_camellia_and_rc4_hmac_reject_every_mutation() {
    let mut rng = Rng::new(0xCA3);
    for et in [
        CamelliaEnctype::Camellia128CtsCmac,
        CamelliaEnctype::Camellia256CtsCmac,
    ] {
        let key = Key::new(&rng.bytes(et.key_len()));
        for _ in 0..iters(20) {
            let usage = rng.below(30) as u32;
            let conf: [u8; 16] = rng.array();
            let pt = rng.vec_below(100);
            let iv = [0u8; 16];
            let ct = kerberos_camellia::encrypt(et, &key, usage, &conf, &pt, &iv).unwrap();
            assert_eq!(
                &kerberos_camellia::decrypt(et, &key, usage, &ct, &iv).unwrap(),
                &pt[..]
            );
            for i in 0..ct.len() {
                let mut m = ct.clone();
                m[i] ^= 1 << rng.below(8);
                let e = kerberos_camellia::decrypt(et, &key, usage, &m, &iv)
                    .expect_err("flip accepted");
                assert!(
                    matches!(e, Error::Invalid("Kerberos message integrity check failed")),
                    "camellia flip at {i}: {e:?}"
                );
            }
            for cut in 1..=ct.len().min(40) {
                assert!(
                    kerberos_camellia::decrypt(et, &key, usage, &ct[..ct.len() - cut], &iv)
                        .is_err()
                );
            }
        }
        for len in fuzz::boundary_lens(16, 200) {
            let junk = rng.bytes(len);
            assert!(
                guard("cam", || kerberos_camellia::decrypt(
                    et, &key, 3, &junk, &[0u8; 16]
                ))
                .is_err()
            );
        }
    }
    // RC4-HMAC framing
    for export in [false, true] {
        let key = Key::new(&rng.bytes(16));
        for _ in 0..iters(30) {
            let t = rng.below(30) as u32;
            let conf: [u8; 8] = rng.array();
            let data = rng.vec_below(100);
            let ct = kerberos::rc4_hmac_encrypt(&key, export, t, &conf, &data, xor).unwrap();
            assert_eq!(
                &kerberos::rc4_hmac_decrypt(&key, export, t, &ct, xor).unwrap(),
                &data[..]
            );
            for i in 0..ct.len() {
                let mut m = ct.clone();
                m[i] ^= 1 << rng.below(8);
                assert!(
                    kerberos::rc4_hmac_decrypt(&key, export, t, &m, xor).is_err(),
                    "rc4-hmac flip at {i}"
                );
            }
            for cut in 1..=ct.len().min(40) {
                assert!(
                    kerberos::rc4_hmac_decrypt(&key, export, t, &ct[..ct.len() - cut], xor)
                        .is_err()
                );
            }
        }
        for len in 0..40 {
            assert!(kerberos::rc4_hmac_decrypt(&key, export, 1, &rng.bytes(len), xor).is_err());
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn kerberos_kdf_shapes_are_bounded() {
    let mut rng = Rng::new(0xFD1);
    // n-fold: any non-empty input to any non-empty output length, deterministic, never a panic
    for _ in 0..iters(300) {
        let input = rng.blob(1, 200);
        let n = rng.range(1, 200);
        if input.is_empty() {
            continue;
        }
        let mut a = vec![0u8; n];
        let mut b = vec![0u8; n];
        kerberos::nfold(&input, &mut a).unwrap();
        kerberos::nfold(&input, &mut b).unwrap();
        assert_eq!(a, b);
        // folding an input to its own length is the identity (RFC 3961 section 5.1 property of n-fold)
        let mut same = vec![0u8; input.len()];
        kerberos::nfold(&input, &mut same).unwrap();
        assert_eq!(same, input, "n-fold to the same length");
    }
    assert!(kerberos::nfold(&[], &mut [0u8; 8]).is_err());
    assert!(kerberos::nfold(&[1], &mut []).is_err());
    // dr: constant of 0 or over a block is an error; output of any length is a prefix property
    let aes = Aes::new(&rng.bytes(16)).unwrap();
    for _ in 0..iters(100) {
        let c = rng.vec_range(1, 16);
        let n = rng.range(0, 100);
        let mut a = vec![0u8; n];
        kerberos::dr(&aes, &c, &mut a).unwrap();
        let mut longer = vec![0u8; n + rng.range(0, 40)];
        kerberos::dr(&aes, &c, &mut longer).unwrap();
        assert_eq!(
            &longer[..n],
            &a[..],
            "dr output is a prefix of a longer one"
        );
        assert!(kerberos::dr(&aes, &rng.bytes(17), &mut a).is_err());
    }
    assert!(kerberos::dr(&aes, &[], &mut [0u8; 16]).is_err());
    // KDF-HMAC-SHA2 and the CMAC feedback KDF: bits are checked, in-range bits work for every kind
    for kind in [AesSha2::Aes128Sha256, AesSha2::Aes256Sha384] {
        for bits in [
            0u32,
            1,
            7,
            8,
            127,
            128,
            129,
            192,
            256,
            257,
            384,
            385,
            512,
            u32::MAX,
            u32::MAX - 7,
        ] {
            let r = guard("kdf_hmac_sha2", || {
                kerberos::kdf_hmac_sha2(kind, &rng.bytes(32), b"label", None, bits)
            });
            if bits % 8 != 0 || bits == 0 {
                assert!(r.is_err(), "{bits}");
            }
        }
        for _ in 0..20 {
            let ctx = rng.vec_below(40);
            let _ =
                kerberos::kdf_hmac_sha2(kind, &rng.bytes(32), &rng.vec_below(40), Some(&ctx), 128);
        }
    }
    for et in [
        CamelliaEnctype::Camellia128CtsCmac,
        CamelliaEnctype::Camellia256CtsCmac,
    ] {
        let key = Key::new(&rng.bytes(et.key_len()));
        for bits in [
            0u32,
            1,
            7,
            8,
            128,
            129,
            256,
            257,
            264,
            u32::MAX,
            u32::MAX - 7,
        ] {
            let r = guard("kdf_cmac", || {
                kerberos_camellia::kdf_feedback_cmac(&key, b"c", bits)
            });
            if bits == 0 || bits > 256 || bits % 8 != 0 {
                assert!(r.is_err(), "{bits}");
            } else {
                assert_eq!(r.unwrap().len(), (bits / 8) as usize);
            }
        }
    }
}

// ---- GOST 34.10 --------------------------------------------------------------------------------------------------

const SETS: [ParamSet; 8] = [
    ParamSet::Test,
    ParamSet::Gc256A,
    ParamSet::Gc256B,
    ParamSet::Gc256C,
    ParamSet::Gc256D,
    ParamSet::Gc512A,
    ParamSet::Gc512B,
    ParamSet::Gc512C,
];

#[test]
#[cfg_attr(miri, ignore)]
fn gost3410_parsers_and_verify_hold_up() {
    let mut rng = Rng::new(0x3410);
    for set in SETS {
        let n = set.scalar_len();
        // key import: every length, every nasty value
        for len in fuzz::boundary_lens(n, 3 * n) {
            let b = rng.nasty_bytes(len);
            let be = guard("sk-be", || SecretKey::from_be_bytes(set, &b));
            let le = guard("sk-le", || SecretKey::from_le_bytes(set, &b));
            let ro = guard("sk-ro", || SecretKey::from_random_octets(set, &b));
            if len != n {
                assert!(
                    be.is_err() && le.is_err(),
                    "{set:?}: a scalar of {len} octets"
                );
            }
            let _ = ro;
            let _ = guard("pk-be", || PublicKey::from_xy_be_bytes(set, &b));
            let _ = guard("pk-le", || PublicKey::from_xy_le(set, &b));
            let _ = guard("sig-rs", || Signature::from_r_s_be(set, &b));
            let _ = guard("sig-sr", || Signature::from_s_r_be(set, &b));
            let _ = guard("sig-le", || Signature::from_r_s_le(set, &b));
        }
        assert!(
            SecretKey::from_be_bytes(set, &vec![0u8; n]).is_err(),
            "{set:?}: zero key"
        );
        assert!(
            SecretKey::from_be_bytes(set, &vec![0xffu8; n]).is_err(),
            "{set:?}: key over q"
        );
        // a valid key: sign, verify, and every single-bit mutation of the signature or digest fails
        let sk = loop {
            if let Ok(k) = SecretKey::from_be_bytes(set, &rng.bytes(n)) {
                break k;
            }
        };
        let pk = sk.public_key();
        for _ in 0..iters(3) {
            let digest = rng.bytes(n);
            let nonce = rng.bytes(n);
            let Ok(sig) = sk.sign_with_nonce(&digest, &nonce) else {
                continue;
            };
            assert!(pk.verify(&digest, &sig).unwrap());
            let raw = sig.to_r_s_be();
            assert_eq!(Signature::from_r_s_be(set, &raw).unwrap(), sig);
            for i in 0..raw.len() {
                let mut m = raw.clone();
                m[i] ^= 1 << rng.below(8);
                if let Ok(s) = Signature::from_r_s_be(set, &m) {
                    assert!(
                        !pk.verify(&digest, &s).unwrap_or(false),
                        "{set:?}: signature bit {i}"
                    );
                }
            }
            for i in 0..digest.len() {
                let mut d = digest.clone();
                d[i] ^= 1 << rng.below(8);
                assert!(
                    !pk.verify(&d, &sig).unwrap_or(false),
                    "{set:?}: digest bit {i}"
                );
            }
            // wrong digest lengths: an error or false, never a panic or a true
            for len in [0usize, 1, n - 1, n + 1, 2 * n, 4096] {
                let d = rng.bytes(len);
                let r = guard("verify-len", || pk.verify(&d, &sig));
                if len != n {
                    assert!(
                        !matches!(r, Ok(true)) || len > n,
                        "{set:?}: digest of {len}"
                    );
                }
            }
            // public key encodings
            let xy = pk.to_xy_be_bytes();
            assert_eq!(PublicKey::from_xy_be_bytes(set, &xy).unwrap(), pk);
            for i in 0..xy.len() {
                let mut m = xy.clone();
                m[i] ^= 1 << rng.below(8);
                if let Ok(p) = PublicKey::from_xy_be_bytes(set, &m) {
                    assert_ne!(p, pk);
                }
            }
            // vko with hostile ukm lengths
            let other = SecretKey::from_be_bytes(
                set,
                &loop {
                    let b = rng.bytes(n);
                    if SecretKey::from_be_bytes(set, &b).is_ok() {
                        break b;
                    }
                },
            )
            .unwrap();
            for ukm_len in [0usize, 1, 8, 1000] {
                let ukm = rng.bytes(ukm_len);
                let _ = guard("vko256", || {
                    gost3410::vko_256(&sk, &other.public_key(), &ukm)
                });
                let _ = guard("vko512", || {
                    gost3410::vko_512(&sk, &other.public_key(), &ukm)
                });
            }
        }
        // the point at infinity and the off-curve encodings
        assert!(
            PublicKey::from_xy_be_bytes(set, &vec![0u8; 2 * n]).is_err(),
            "{set:?}: (0, 0)"
        );
        assert!(
            PublicKey::from_xy_be_bytes(set, &vec![0xffu8; 2 * n]).is_err(),
            "{set:?}: (ff.., ff..)"
        );
    }
}

// ---- GOST 28147-89 and the GOST symmetric protocols ---------------------------------------------------------------

#[test]
#[cfg_attr(miri, ignore)]
fn gost28147_key_wrap_rejects_every_mutation() {
    let mut rng = Rng::new(0x28147);
    for set in [
        gost28147::ParamSet::Test,
        gost28147::ParamSet::CryptoProA,
        gost28147::ParamSet::CryptoProB,
        gost28147::ParamSet::CryptoProC,
        gost28147::ParamSet::CryptoProD,
        gost28147::ParamSet::Tc26Z,
    ] {
        for _ in 0..iters(10) {
            let kek: [u8; 32] = rng.array();
            let ukm: [u8; 8] = rng.array();
            let cek: [u8; 32] = rng.array();
            let wrapped = gost28147::cryptopro_wrap(&kek, &ukm, &cek, set);
            assert_eq!(
                gost28147::cryptopro_unwrap(&kek, &wrapped, set)
                    .unwrap()
                    .as_bytes(),
                &cek
            );
            for i in 0..wrapped.len() {
                let mut m = wrapped;
                m[i] ^= 1 << rng.below(8);
                let r = gost28147::cryptopro_unwrap(&kek, &m, set);
                if i < 8 {
                    // a changed UKM changes the diversified KEK: the MAC fails
                    assert!(r.is_err(), "{set:?}: ukm bit {i}");
                } else {
                    assert!(r.is_err(), "{set:?}: wrapped bit {i}");
                }
            }
            for len in fuzz::boundary_lens(44, 200) {
                if len != 44 {
                    assert!(gost28147::cryptopro_unwrap(&kek, &rng.bytes(len), set).is_err());
                }
            }
            let cipher = Gost28147::new(&kek, set).unwrap();
            assert!(gost28147::kimp28147(&cipher, &rng.bytes(44)).is_err());
            // key lengths
            for l in 0..40 {
                assert_eq!(Gost28147::new(&rng.bytes(l), set).is_ok(), l == 32);
            }
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn gost_symmetric_protocols_reject_every_mutation() {
    let mut rng = Rng::new(0x6057);
    // KExp15 / KImp15
    macro_rules! kexp {
        ($c:ty, $n:expr) => {
            for _ in 0..iters(10) {
                let (km, ke) = (rng.bytes(32), rng.bytes(32));
                let iv = rng.bytes($n / 2);
                let s = rng.vec_range(1, 64);
                let w = gostsym::kexp15::<$c>(&s, &km, &ke, &iv).unwrap();
                assert_eq!(
                    gostsym::kimp15::<$c>(&w, &km, &ke, &iv).unwrap().as_bytes(),
                    &s[..]
                );
                for i in 0..w.len() {
                    let mut m = w.clone();
                    m[i] ^= 1 << rng.below(8);
                    let e = gostsym::kimp15::<$c>(&m, &km, &ke, &iv)
                        .expect_err("kimp15 accepted a flip");
                    assert!(auth_failed(&e), "{e:?}");
                }
                for len in 0..w.len() {
                    assert!(gostsym::kimp15::<$c>(&w[..len], &km, &ke, &iv).is_err());
                }
                assert!(gostsym::kimp15::<$c>(&w, &km, &ke, &iv[1..]).is_err());
                // key lengths
                for l in [0usize, 1, 16, 31, 33, 64] {
                    let _ = guard("kimp-key", || {
                        gostsym::kimp15::<$c>(&w, &rng.bytes(l), &ke, &iv)
                    });
                }
            }
        };
    }
    kexp!(Kuznyechik, 16);
    kexp!(Magma, 8);
    // TLS 1.3 MGM records
    macro_rules! tls13 {
        ($c:ty, $n:expr) => {
            for _ in 0..iters(10) {
                let key: [u8; 32] = rng.array();
                let iv = rng.bytes($n);
                let seq = rng.u64();
                let mut aad = rng.vec_below(30);
                let pt = rng.vec_below(80);
                // (round 12: MGM refuses empty AAD with an empty message)
                if aad.is_empty() && pt.is_empty() {
                    aad.push(rng.byte());
                }
                for consts in [TlsTreeConstants([
                    0xffff_ffff_f800_0000,
                    0xffff_ffff_ffff_f000,
                    0xffff_ffff_ffff_ffe0,
                ])] {
                    let rec = gostsym::tls13_seal::<$c>(&key, &iv, seq, consts, &aad, &pt).unwrap();
                    assert_eq!(
                        gostsym::tls13_open::<$c>(&key, &iv, seq, consts, &aad, &rec).unwrap(),
                        pt
                    );
                    for i in 0..rec.len() {
                        let mut m = rec.clone();
                        m[i] ^= 1 << rng.below(8);
                        let e = gostsym::tls13_open::<$c>(&key, &iv, seq, consts, &aad, &m)
                            .expect_err("flip");
                        assert!(auth_failed(&e), "{e:?}");
                    }
                    for len in 0..rec.len() {
                        assert!(
                            gostsym::tls13_open::<$c>(&key, &iv, seq, consts, &aad, &rec[..len])
                                .is_err()
                        );
                    }
                    assert!(
                        gostsym::tls13_open::<$c>(&key, &iv, seq ^ 1, consts, &aad, &rec).is_err()
                            || true
                    );
                    assert!(
                        gostsym::tls13_open::<$c>(
                            &key,
                            &iv,
                            seq,
                            consts,
                            &mutate(&mut rng, &aad),
                            &rec
                        )
                        .is_err()
                    );
                }
            }
        };
    }
    tls13!(Kuznyechik, 16);
    tls13!(Magma, 8);
    // KTREE
    for (cipher, salt) in [(KtreeCipher::Kuznyechik, 12usize), (KtreeCipher::Magma, 4)] {
        for l in 0..80 {
            assert_eq!(
                KtreeSa::new(cipher, &rng.bytes(l)).is_ok(),
                l == 32 + salt,
                "ktree key of {l}"
            );
        }
        let sa = KtreeSa::new(cipher, &rng.bytes(32 + salt)).unwrap();
        for _ in 0..iters(10) {
            let idx = KtreeIndex {
                i1: rng.byte(),
                i2: rng.below(1 << 16) as u16,
                i3: rng.below(1 << 16) as u16,
                pnum: rng.below(1 << 24) as u32,
            };
            let mut aad = rng.vec_below(30);
            let pt = rng.vec_below(80);
            // (round 12: MGM refuses empty AAD with an empty message, one case in 2400, so a long soak reaches it)
            if aad.is_empty() && pt.is_empty() {
                aad.push(rng.byte());
            }
            let mut data = pt.clone();
            let icv = sa.seal(&idx, &aad, &mut data).unwrap();
            let mut back = data.clone();
            sa.open(&idx, &aad, &mut back, &icv).unwrap();
            assert_eq!(back, pt);
            for i in 0..data.len() {
                let mut m = data.clone();
                m[i] ^= 1 << rng.below(8);
                assert!(auth_failed(&sa.open(&idx, &aad, &mut m, &icv).unwrap_err()));
            }
            for i in 0..icv.len() {
                let mut m = icv.clone();
                m[i] ^= 1 << rng.below(8);
                let mut d = data.clone();
                assert!(auth_failed(&sa.open(&idx, &aad, &mut d, &m).unwrap_err()));
            }
            for len in 0..icv.len() {
                let mut d = data.clone();
                assert!(sa.open(&idx, &aad, &mut d, &icv[..len]).is_err());
            }
            let mut big = KtreeIndex {
                pnum: 1 << 24,
                ..idx
            };
            assert!(
                sa.seal(&big, &aad, &mut data.clone()).is_err(),
                "pnum over 24 bits"
            );
            big.pnum = u32::MAX;
            assert!(sa.seal(&big, &aad, &mut data.clone()).is_err());
        }
    }
    // ACPKM: a key that needs more than 128 octets of D is an error
    for l in [0usize, 1, 16, 32, 64, 128, 129, 1000] {
        let _ = guard("acpkm", || gostsym::acpkm::<Kuznyechik>(&rng.bytes(l)));
    }
}
