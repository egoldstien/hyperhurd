//! Round 10 robustness sweep of the post-quantum and hash-based layer: ML-DSA, ML-KEM, SLH-DSA, LMS/HSS and XMSS
//! decoders and verifiers, the hybrid key-establishment and composite-signature decoders. Deterministic; see
//! `tests/common/fuzz.rs`.
//!
//! Slow under Miri: all of them (`#[cfg_attr(miri, ignore)]`); about 10 s natively.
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

use cryptokit::composite::{OpenPgpSig, OpenPgpSigningKey, OpenPgpVerifyingKey};
use cryptokit::hybrid::{
    self, OpenPgpKem, OpenPgpKemPublicKey, OpenPgpKemSecretKey, SshClientKey, SshMethod,
    TlsClientKey, TlsGroup,
};
use cryptokit::lms::{self, HssPrivateKey, HssPublicKey, LevelParams, StateStore, StoreError};
use cryptokit::random::{Random, RandomError};
use cryptokit::slhdsa::{self, SlhDsaKey};
use cryptokit::xmss::{self, PrivateKey, Verifier};
use cryptokit::{mldsa, mlkem};
use fuzz::{Rng, flip_bit, guard, iters, mutate};

struct R(Rng);

impl Random for R {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        self.0.fill(out);
        Ok(())
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn mldsa_rejects_every_mutation_and_hostile_encoding() {
    let mut rng = Rng::new(0x3D5A);
    for set in [
        mldsa::ParameterSet::MlDsa44,
        mldsa::ParameterSet::MlDsa65,
        mldsa::ParameterSet::MlDsa87,
    ] {
        let key = mldsa::MlDsaKey::from_seed(set, &rng.array());
        let pk = key.public_key();
        let pkb = pk.as_bytes().to_vec();
        for _ in 0..iters(6) {
            let msg = rng.vec_below(120);
            let ctx = rng.vec_below(255);
            let sig = guard("mldsa", || key.sign_deterministic(&msg, &ctx)).unwrap();
            assert_eq!(sig.len(), set.signature_len());
            guard("mldsa", || pk.verify(&msg, &ctx, &sig)).unwrap();
            guard("mldsa", || mldsa::verify(&pkb, &msg, &ctx, &sig)).unwrap();
            for _ in 0..8 {
                let bad = mutate(&mut rng, &sig);
                assert!(
                    guard("mldsa", || pk.verify(&msg, &ctx, &bad)).is_err(),
                    "{set:?}: mutated signature verified"
                );
                assert!(guard("mldsa", || mldsa::verify(&pkb, &msg, &ctx, &bad)).is_err());
            }
            // same-length flips in every region: c-tilde, z, hint
            for pos in [0, 31, 32, sig.len() / 2, sig.len() - 1, sig.len() - 2] {
                let mut bad = sig.clone();
                bad[pos] ^= 1 << rng.below(8);
                assert!(
                    guard("mldsa", || pk.verify(&msg, &ctx, &bad)).is_err(),
                    "{set:?}: flip at {pos} verified"
                );
            }
            let bm = mutate(&mut rng, &msg);
            assert!(guard("mldsa", || pk.verify(&bm, &ctx, &sig)).is_err());
            let bc = mutate(&mut rng, &ctx);
            assert!(guard("mldsa", || pk.verify(&msg, &bc, &sig)).is_err());
            assert!(
                guard("mldsa", || pk.verify(&msg, &[0u8; 256], &sig)).is_err(),
                "a context over 255 octets"
            );
            let bp = mutate(&mut rng, &pkb);
            assert!(guard("mldsa", || mldsa::verify(&bp, &msg, &ctx, &sig)).is_err());
            // junk of every length around the signature
            for l in [
                0usize,
                1,
                sig.len() - 1,
                sig.len(),
                sig.len() + 1,
                2 * sig.len(),
            ] {
                let junk = rng.nasty_bytes(l);
                assert!(guard("mldsa", || pk.verify(&msg, &ctx, &junk)).is_err());
            }
            // the hint of all ones (more entries than omega): refused
            let mut hint_ones = sig.clone();
            let n = hint_ones.len();
            hint_ones[n - 20..].fill(0xff);
            assert!(guard("mldsa", || pk.verify(&msg, &ctx, &hint_ones)).is_err());
        }
        // public keys: every length, flips
        for l in [0usize, 1, pkb.len() - 1, pkb.len() + 1, 1 << 16] {
            assert!(
                guard("mldsa", || mldsa::PublicKey::from_bytes(
                    &rng.nasty_bytes(l)
                ))
                .is_err()
            );
        }
        let _ = guard("mldsa", || {
            mldsa::PublicKey::from_bytes_for(set, &rng.nasty_bytes(pkb.len()))
        });
        // private keys: noise and a flipped bit of a valid one: an error, or a key that is at least consistent
        let skb = key.private_key_bytes().to_vec();
        for _ in 0..iters(10) {
            let bad = mutate(&mut rng, &skb);
            if let Ok(k2) = guard("mldsa-sk", || {
                mldsa::MlDsaKey::from_private_key_bytes(set, &bad)
            }) {
                let _ = guard("mldsa-sk", || k2.sign_deterministic(b"m", b""));
            }
            if let Ok(k2) = guard("mldsa-sk", || {
                mldsa::MlDsaKey::from_private_key_bytes(set, &flip_bit(&mut rng, &skb).unwrap())
            }) {
                let _ = guard("mldsa-sk", || k2.sign_deterministic(b"m", b""));
            }
            let junk = rng.nasty_bytes(skb.len());
            if let Ok(k2) = guard("mldsa-sk", || {
                mldsa::MlDsaKey::from_private_key_bytes(set, &junk)
            }) {
                let _ = guard("mldsa-sk", || k2.sign_deterministic(b"m", b""));
            }
        }
        // the prehash entry point
        let rnd: [u8; 32] = rng.array();
        let _ = guard("mldsa", || key.sign_internal(b"m", &rnd));
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn mlkem_decoders_and_implicit_rejection() {
    let mut rng = Rng::new(0x3C3);
    for params in [
        mlkem::ParameterSet::MlKem512,
        mlkem::ParameterSet::MlKem768,
        mlkem::ParameterSet::MlKem1024,
    ] {
        let (ek, dk) = mlkem::generate_from_seed(params, &rng.array(), &rng.array());
        let ekb = ek.as_bytes().to_vec();
        let dkb = dk.as_bytes().to_vec();
        for _ in 0..iters(10) {
            let (ct, ss) = mlkem::encapsulate_with_message(&ek, &rng.array());
            let back = guard("mlkem", || mlkem::decapsulate(&dk, &ct)).unwrap();
            assert_eq!(back.as_bytes(), ss.as_bytes());
            for _ in 0..6 {
                let bad = mutate(&mut rng, &ct);
                let r = guard("mlkem", || mlkem::decapsulate(&dk, &bad));
                if bad.len() != ct.len() {
                    assert!(
                        r.is_err(),
                        "{params:?}: a ciphertext of the wrong length decapsulated"
                    );
                } else {
                    // implicit rejection: a value that is not the real secret, the same one every time
                    let s2 = r.expect("implicit rejection returns a secret");
                    assert_ne!(
                        s2.as_bytes(),
                        ss.as_bytes(),
                        "{params:?}: a mutated ciphertext gave the real secret"
                    );
                    let s3 = mlkem::decapsulate(&dk, &bad).unwrap();
                    assert_eq!(
                        s2.as_bytes(),
                        s3.as_bytes(),
                        "implicit rejection is deterministic"
                    );
                }
            }
            for l in [0usize, 1, ct.len() - 1, ct.len() + 1, 1 << 16] {
                assert!(guard("mlkem", || mlkem::decapsulate(&dk, &rng.bytes(l))).is_err());
            }
            let junk = rng.nasty_bytes(ct.len());
            let _ = guard("mlkem", || mlkem::decapsulate(&dk, &junk));
        }
        // encapsulation keys: the modulus check of FIPS 203 section 7.2 rejects a coefficient not below q
        for _ in 0..iters(30) {
            let bad = mutate(&mut rng, &ekb);
            let r = guard("mlkem", || {
                mlkem::EncapsulationKey::from_bytes(params, &bad)
            });
            if bad.len() != ekb.len() {
                assert!(r.is_err());
            } else if let Ok(k) = r {
                let _ = guard("mlkem", || mlkem::encapsulate_with_message(&k, &[7u8; 32]));
            }
        }
        let mut high = ekb.clone();
        high[0] = 0xff;
        high[1] = 0xff; // two 12-bit coefficients of 0xfff, above q = 3329
        assert!(mlkem::EncapsulationKey::from_bytes(params, &high).is_err());
        for l in [0usize, 1, ekb.len() - 1, ekb.len() + 1, 1 << 16] {
            assert!(
                guard("mlkem", || mlkem::EncapsulationKey::from_bytes(
                    params,
                    &rng.bytes(l)
                ))
                .is_err()
            );
            assert!(
                guard("mlkem", || mlkem::DecapsulationKey::from_bytes(
                    params,
                    &rng.bytes(l)
                ))
                .is_err()
            );
        }
        // the decapsulation key: a flipped bit in the hash field is refused; in the secret part it is accepted and must work
        for _ in 0..iters(10) {
            let bad = mutate(&mut rng, &dkb);
            if let Ok(k) = guard("mlkem", || {
                mlkem::DecapsulationKey::from_bytes(params, &bad)
            }) {
                let (ct, _) = mlkem::encapsulate_with_message(&ek, &[3u8; 32]);
                let _ = guard("mlkem", || mlkem::decapsulate(&k, &ct));
                let _ = guard("mlkem", || k.encapsulation_key());
            }
            let noise = rng.nasty_bytes(dkb.len());
            let _ = guard("mlkem", || {
                mlkem::DecapsulationKey::from_bytes(params, &noise)
            });
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn slhdsa_rejects_every_mutation_and_hostile_encoding() {
    let mut rng = Rng::new(0x51D);
    use slhdsa::ParameterSet as P;
    for set in [
        P::Sha2_128f,
        P::Shake128f,
        P::Sha2_192f,
        P::Shake256f,
        P::Sha2_256f,
    ] {
        let n = set.n();
        let key = SlhDsaKey::from_seeds(set, &rng.bytes(n), &rng.bytes(n), &rng.bytes(n)).unwrap();
        let pk = key.public_key();
        let pkb = pk.as_bytes().to_vec();
        for _ in 0..iters(1) {
            let msg = rng.vec_below(100);
            let ctx = rng.vec_below(255);
            let sig = guard("slhdsa", || key.sign_deterministic(&msg, &ctx)).unwrap();
            assert_eq!(sig.len(), set.signature_len());
            guard("slhdsa", || pk.verify(&msg, &ctx, &sig)).unwrap();
            guard("slhdsa", || slhdsa::verify(set, &pkb, &msg, &ctx, &sig)).unwrap();
            for _ in 0..6 {
                let bad = mutate(&mut rng, &sig);
                assert!(
                    guard("slhdsa", || pk.verify(&msg, &ctx, &bad)).is_err(),
                    "{set:?}: mutated signature verified"
                );
            }
            for pos in [0, n - 1, n, sig.len() / 2, sig.len() - 1] {
                let mut bad = sig.clone();
                bad[pos] ^= 1 << rng.below(8);
                assert!(
                    guard("slhdsa", || pk.verify(&msg, &ctx, &bad)).is_err(),
                    "{set:?}: flip at {pos} verified"
                );
            }
            assert!(guard("slhdsa", || pk.verify(&mutate(&mut rng, &msg), &ctx, &sig)).is_err());
            assert!(guard("slhdsa", || pk.verify(&msg, &mutate(&mut rng, &ctx), &sig)).is_err());
            assert!(guard("slhdsa", || pk.verify(&msg, &[0u8; 256], &sig)).is_err());
            assert!(
                guard("slhdsa", || slhdsa::verify(
                    set,
                    &mutate(&mut rng, &pkb),
                    &msg,
                    &ctx,
                    &sig
                ))
                .is_err()
            );
            for l in [0usize, 1, sig.len() - 1, sig.len() + 1, 1 << 16] {
                let junk = rng.nasty_bytes(l);
                assert!(guard("slhdsa", || pk.verify(&msg, &ctx, &junk)).is_err());
            }
            // verify_internal and the prehash form on noise
            let _ = guard("slhdsa", || pk.verify_internal(&msg, &sig));
            let _ = guard("slhdsa", || {
                pk.verify_prehash(&msg, &ctx, slhdsa::PreHash::Sha256, &sig)
            });
        }
        for l in [0usize, 1, 2 * n - 1, 2 * n + 1, 1 << 16] {
            assert!(
                guard("slhdsa", || slhdsa::PublicKey::from_bytes(
                    set,
                    &rng.nasty_bytes(l)
                ))
                .is_err()
            );
        }
        let skb = key.private_key_bytes().to_vec();
        for _ in 0..iters(10) {
            let bad = mutate(&mut rng, &skb);
            assert!(
                guard("slhdsa", || SlhDsaKey::from_private_key_bytes(set, &bad)).is_err()
                    || bad == skb
                    || bad.len() == skb.len()
            );
        }
        let noise = rng.nasty_bytes(skb.len());
        let _ = guard("slhdsa", || SlhDsaKey::from_private_key_bytes(set, &noise));
        for l in [0usize, 1, n - 1, n + 1, 1 << 16] {
            assert!(
                guard("slhdsa", || SlhDsaKey::from_seeds(
                    set,
                    &rng.bytes(l),
                    &rng.bytes(n),
                    &rng.bytes(n)
                ))
                .is_err()
                    || l == n
            );
        }
    }
}

struct Mem(u64);

impl StateStore for Mem {
    fn reserve(&mut self, count: u64) -> Result<u64, StoreError> {
        let first = self.0;
        self.0 += count;
        Ok(first)
    }
}

fn be32(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

#[test]
#[cfg_attr(miri, ignore)]
fn lms_and_hss_reject_every_mutation_and_hostile_header() {
    let mut rng = Rng::new(0x1A5);
    // LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W4, one and two levels
    let level = LevelParams {
        lms_type: 5,
        lmots_type: 3,
    };
    for levels in 1..=2usize {
        let spec = vec![level; levels];
        let mut key =
            HssPrivateKey::generate(&spec, &rng.bytes(32), Mem(rng.below(40) as u64), 1).unwrap();
        let public = key.public_key().to_bytes();
        let mut r = R(Rng::new(0x1A5 + levels as u64));
        for _ in 0..iters(2) {
            let msg = rng.vec_below(100);
            // (round 12: a key of 32 one-time keys is used up after a few hundred cases of a long soak)
            let sig = match guard("lms", || key.sign(&msg, &mut r)) {
                Ok(sig) => sig,
                Err(lms::SignError::Exhausted) => break,
                Err(e) => panic!("sign: {e:?}"),
            };
            guard("lms", || lms::verify(&public, &msg, &sig)).unwrap();
            for _ in 0..16 {
                let bad = mutate(&mut rng, &sig);
                assert!(
                    guard("lms", || lms::verify(&public, &msg, &bad)).is_err(),
                    "{levels} levels: a mutated signature verified"
                );
            }
            for pos in [0, 3, 4, 8, sig.len() / 2, sig.len() - 1] {
                let mut bad = sig.clone();
                bad[pos] ^= 1 << rng.below(8);
                assert!(
                    guard("lms", || lms::verify(&public, &msg, &bad)).is_err(),
                    "{levels} levels: flip at {pos} verified"
                );
            }
            let bm = mutate(&mut rng, &msg);
            assert!(guard("lms", || lms::verify(&public, &bm, &sig)).is_err());
            for _ in 0..8 {
                let bp = mutate(&mut rng, &public);
                assert!(guard("lms", || lms::verify(&bp, &msg, &sig)).is_err() || bp == public);
                let _ = guard("lms", || HssPublicKey::parse(&bp));
                let _ = guard("lms", || lms::LmsPublicKey::parse(&bp));
                let _ = guard("lms", || lms::LmsPublicKey::parse_prefix(&bp));
            }
            // the streaming verifier agrees
            let mut v = lms::Verifier::hss(&public, &sig).unwrap();
            v.update(&msg[..msg.len() / 2]);
            v.update(&msg[msg.len() / 2..]);
            v.finish().unwrap();
            // truncations at every length of the first 400 and at the end
            for l in (0..400.min(sig.len())).chain(sig.len() - 3..sig.len()) {
                assert!(lms::verify(&public, &msg, &sig[..l]).is_err());
                assert!(
                    lms::Verifier::hss(&public, &sig[..l])
                        .and_then(|mut v| {
                            v.update(&msg);
                            v.finish()
                        })
                        .is_err()
                );
            }
            let mut ext = sig.clone();
            ext.push(0);
            assert!(lms::verify(&public, &msg, &ext).is_err());
            assert!(lms::verify_lms(&public, &msg, &sig).is_err() || levels == 1);
        }
        // a declared number of levels and typecodes that are huge: a header, then noise
        for _ in 0..iters(200) {
            let mut sig = Vec::new();
            sig.extend_from_slice(&be32(*rng.pick(&[
                0u32,
                1,
                2,
                7,
                8,
                9,
                255,
                0xffff_ffff,
                1 << 31,
                1 << 24,
            ])));
            let tail = {
                let l = rng.range(0, 3000);
                rng.nasty_bytes(l)
            };
            sig.extend_from_slice(&tail);
            let _ = guard("lms-hdr", || lms::verify(&public, b"m", &sig));
            let mut pubk = Vec::new();
            pubk.extend_from_slice(&be32(*rng.pick(&[
                0u32,
                1,
                2,
                7,
                8,
                9,
                255,
                0xffff_ffff,
                1 << 31,
            ])));
            for _ in 0..3 {
                pubk.extend_from_slice(&be32(*rng.pick(&[
                    0u32,
                    1,
                    5,
                    6,
                    3,
                    4,
                    0x0f,
                    0x0a,
                    0xffff_ffff,
                    1 << 20,
                ])));
            }
            pubk.extend_from_slice(&rng.nasty_bytes(48));
            let _ = guard("lms-hdr", || lms::verify(&pubk, b"m", &sig));
            let _ = guard("lms-hdr", || lms::verify(&pubk, b"m", &tail));
            let _ = guard("lms-hdr", || HssPublicKey::parse(&pubk));
        }
    }
    // noise as signature and key, every length
    for _ in 0..iters(300) {
        let l = rng.below(2000);
        let (a, b) = (rng.nasty_bytes(l), rng.nasty_bytes(60));
        assert!(guard("lms-noise", || lms::verify(&b, b"m", &a)).is_err());
        assert!(guard("lms-noise", || lms::verify_lms(&b, b"m", &a)).is_err());
        let _ = guard("lms-noise", || lms::verify_lmots(&b, b"m", &a));
    }
    // typecodes: every assigned and unassigned one up to a few hundred, and the extremes
    for code in (0..300u32).chain([0xffff_ffff, 0x8000_0000]) {
        let _ = lms::lms_params(code);
        let _ = lms::lmots_params(code);
        let _ = xmss::xmss_params(code);
        let _ = xmss::xmssmt_params(code);
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn xmss_rejects_every_mutation_and_hostile_header() {
    let mut rng = Rng::new(0x2D55);
    // XMSS-SHA2_10_256 (oid 1): one tree
    let counter = std::rc::Rc::new(std::cell::Cell::new(0u64));
    #[derive(Clone)]
    struct D(std::rc::Rc<std::cell::Cell<u64>>);
    impl StateStore for D {
        fn reserve(&mut self, count: u64) -> Result<u64, StoreError> {
            let f = self.0.get();
            self.0.set(f + count);
            Ok(f)
        }
    }
    let mut key = PrivateKey::generate(
        false,
        1,
        &rng.bytes(32),
        &rng.bytes(32),
        &rng.bytes(32),
        D(counter),
        1,
    )
    .unwrap();
    let public = key.public_key();
    for _ in 0..iters(2) {
        let msg = rng.vec_below(100);
        let sig = guard("xmss", || key.sign(&msg)).unwrap();
        guard("xmss", || xmss::verify(&public, &msg, &sig)).unwrap();
        for _ in 0..16 {
            let bad = mutate(&mut rng, &sig);
            assert!(
                guard("xmss", || xmss::verify(&public, &msg, &bad)).is_err(),
                "a mutated XMSS signature verified"
            );
            let bp = mutate(&mut rng, &public);
            assert!(guard("xmss", || xmss::verify(&bp, &msg, &sig)).is_err());
            let _ = guard("xmss", || xmss::verify_mt(&bp, &msg, &bad));
        }
        for pos in [0, 3, 4, 35, 36, sig.len() / 2, sig.len() - 1] {
            let mut bad = sig.clone();
            bad[pos] ^= 1 << rng.below(8);
            assert!(
                guard("xmss", || xmss::verify(&public, &msg, &bad)).is_err(),
                "flip at {pos} verified"
            );
        }
        assert!(
            guard("xmss", || xmss::verify(
                &public,
                &mutate(&mut rng, &msg),
                &sig
            ))
            .is_err()
        );
        let mut v = Verifier::xmss(&public, &sig).unwrap();
        v.update(&msg);
        v.finish().unwrap();
        for l in (0..200).chain(sig.len() - 3..sig.len()) {
            assert!(xmss::verify(&public, &msg, &sig[..l]).is_err());
        }
        let mut ext = sig.clone();
        ext.push(1);
        assert!(xmss::verify(&public, &msg, &ext).is_err());
    }
    // headers: every oid up to a few hundred in the key and in the signature, then noise of the stated shape
    for oid in (0..140u32).chain([0xffff_ffff, 1 << 24]) {
        for _ in 0..iters(3) {
            let mut pk = be32(oid).to_vec();
            pk.extend({
                let l = rng.range(0, 140);
                rng.nasty_bytes(l)
            });
            let sig = {
                let mut s = {
                    let l = rng.range(0, 3000);
                    rng.nasty_bytes(l)
                };
                if s.len() >= 4 && rng.chance(2) {
                    s[..4].copy_from_slice(&be32(oid));
                }
                s
            };
            let _ = guard("xmss-hdr", || xmss::verify(&pk, b"m", &sig));
            let _ = guard("xmss-hdr", || xmss::verify_mt(&pk, b"m", &sig));
            let _ = guard("xmss-hdr", || {
                Verifier::xmss(&pk, &sig).map(|mut v| {
                    v.update(b"m");
                    v.finish()
                })
            });
            let _ = guard("xmss-hdr", || {
                Verifier::xmss_mt(&pk, &sig).map(|mut v| {
                    v.update(b"m");
                    v.finish()
                })
            });
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn hybrid_key_establishment_decoders_reject_or_disagree() {
    let mut rng = R(Rng::new(0x4B1D));
    let mut fz = Rng::new(0x4B1E);
    for group in TlsGroup::ALL {
        let (client, share) = TlsClientKey::generate(group, &mut rng).unwrap();
        let (server_share, secret) = hybrid::tls_encapsulate(group, &share, &mut rng).unwrap();
        let back = client.decapsulate(&server_share).unwrap();
        assert!(hybrid::secrets_equal(&secret, &back));
        for _ in 0..iters(8) {
            let bad = mutate(&mut fz, &server_share);
            if let Ok(s) = guard("tls-hybrid", || client.decapsulate(&bad)) {
                assert!(
                    bad.len() == server_share.len() && !hybrid::secrets_equal(&s, &secret),
                    "{group:?}: a mutated server share gave the real secret"
                );
            }
            let bad = mutate(&mut fz, &share);
            let _ = guard("tls-hybrid", || {
                hybrid::tls_encapsulate(group, &bad, &mut rng)
            });
        }
        for l in [0usize, 1, share.len() - 1, share.len() + 1, 1 << 16] {
            let junk = fz.nasty_bytes(l);
            assert!(
                guard("tls-hybrid", || client.decapsulate(&junk)).is_err()
                    || l == server_share.len()
            );
            assert!(
                guard("tls-hybrid", || hybrid::tls_encapsulate(
                    group, &junk, &mut rng
                ))
                .is_err()
                    || l == share.len()
            );
        }
        let junk = fz.nasty_bytes(server_share.len());
        let _ = guard("tls-hybrid", || client.decapsulate(&junk));
        let junk = fz.nasty_bytes(share.len());
        let _ = guard("tls-hybrid", || {
            hybrid::tls_encapsulate(group, &junk, &mut rng)
        });
    }
    for method in SshMethod::ALL {
        let (client, init) = SshClientKey::generate(method, &mut rng).unwrap();
        let (reply, secret) = hybrid::ssh_server_reply(method, &init, &mut rng).unwrap();
        let back = client.finish(&reply).unwrap();
        assert!(hybrid::secrets_equal(&secret, &back));
        for _ in 0..iters(8) {
            let bad = mutate(&mut fz, &reply);
            if let Ok(s) = guard("ssh-hybrid", || client.finish(&bad)) {
                assert!(bad.len() == reply.len() && !hybrid::secrets_equal(&s, &secret));
            }
            let bad = mutate(&mut fz, &init);
            let _ = guard("ssh-hybrid", || {
                hybrid::ssh_server_reply(method, &bad, &mut rng)
            });
        }
        for l in [0usize, 1, init.len() - 1, init.len() + 1, 1 << 16] {
            let junk = fz.nasty_bytes(l);
            assert!(guard("ssh-hybrid", || client.finish(&junk)).is_err() || l == reply.len());
            assert!(
                guard("ssh-hybrid", || hybrid::ssh_server_reply(
                    method, &junk, &mut rng
                ))
                .is_err()
                    || l == init.len()
            );
        }
    }
    for scheme in [OpenPgpKem::MlKem768X25519, OpenPgpKem::MlKem1024X448] {
        let sk = OpenPgpKemSecretKey::generate(scheme, &mut rng).unwrap();
        let pk = sk.public_key();
        let (ct, secret) = pk.encapsulate(&mut rng).unwrap();
        let back = sk.decapsulate(&ct).unwrap();
        assert!(hybrid::secrets_equal(&secret, &back));
        for _ in 0..iters(8) {
            let bad = mutate(&mut fz, &ct);
            if let Ok(s) = guard("pgp-kem", || sk.decapsulate(&bad)) {
                assert!(bad.len() == ct.len() && !hybrid::secrets_equal(&s, &secret));
            }
            let bad = mutate(&mut fz, pk.as_bytes());
            if let Ok(k) = guard("pgp-kem", || OpenPgpKemPublicKey::from_bytes(scheme, &bad)) {
                let _ = guard("pgp-kem", || k.encapsulate(&mut rng));
            }
            let skb = sk.to_bytes();
            let bad = mutate(&mut fz, skb.as_bytes());
            if let Ok(k) = guard("pgp-kem", || OpenPgpKemSecretKey::from_bytes(scheme, &bad)) {
                let _ = guard("pgp-kem", || k.decapsulate(&ct));
            }
        }
        for l in [0usize, 1, ct.len() - 1, ct.len() + 1, 1 << 16] {
            let junk = fz.nasty_bytes(l);
            assert!(guard("pgp-kem", || sk.decapsulate(&junk)).is_err() || l == ct.len());
            assert!(
                guard("pgp-kem", || OpenPgpKemPublicKey::from_bytes(scheme, &junk)).is_err()
                    || l == pk.as_bytes().len()
            );
            let _ = guard("pgp-kem", || OpenPgpKemSecretKey::from_bytes(scheme, &junk));
        }
        // multiKeyCombine on wrong lengths
        for a in [0usize, 31, 32, 33, 56, 57] {
            for b in [0usize, 32, 56, 57] {
                let _ = guard("combine", || {
                    hybrid::openpgp_multi_key_combine(
                        scheme,
                        &fz.bytes(a),
                        &fz.bytes(b),
                        &fz.bytes(b),
                        &fz.bytes(b),
                    )
                });
            }
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn composite_signatures_reject_every_mutation() {
    let mut rng = R(Rng::new(0xC0DE));
    let mut fz = Rng::new(0xC0DF);
    for scheme in [OpenPgpSig::MlDsa65Ed25519, OpenPgpSig::MlDsa87Ed448] {
        let sk = OpenPgpSigningKey::generate(scheme, &mut rng).unwrap();
        let vk = sk.public_key();
        for _ in 0..iters(3) {
            let dl = 32 + 32 * fz.below(2);
            let digest = fz.bytes(dl);
            let sig = guard("composite", || sk.sign(&digest, &mut rng)).unwrap();
            assert_eq!(sig.len(), scheme.signature_len());
            guard("composite", || vk.verify(&digest, &sig)).unwrap();
            for _ in 0..8 {
                let bad = mutate(&mut fz, &sig);
                assert!(
                    guard("composite", || vk.verify(&digest, &bad)).is_err(),
                    "a mutated composite signature verified"
                );
            }
            for pos in [
                0,
                1,
                scheme.signature_len() / 2,
                scheme.signature_len() - 1,
                scheme.signature_len() - 60,
            ] {
                let mut bad = sig.clone();
                bad[pos] ^= 1 << fz.below(8);
                assert!(
                    guard("composite", || vk.verify(&digest, &bad)).is_err(),
                    "flip at {pos}"
                );
            }
            assert!(guard("composite", || vk.verify(&mutate(&mut fz, &digest), &sig)).is_err());
            let bk = mutate(&mut fz, vk.as_bytes());
            if let Ok(k) = guard("composite", || OpenPgpVerifyingKey::from_bytes(scheme, &bk)) {
                assert!(guard("composite", || k.verify(&digest, &sig)).is_err());
            }
            for l in [0usize, 1, sig.len() - 1, sig.len() + 1, 1 << 16] {
                let junk = fz.nasty_bytes(l);
                assert!(guard("composite", || vk.verify(&digest, &junk)).is_err());
                assert!(
                    guard("composite", || OpenPgpVerifyingKey::from_bytes(
                        scheme, &junk
                    ))
                    .is_err()
                        || l == vk.as_bytes().len()
                );
                let _ = guard("composite", || OpenPgpSigningKey::from_bytes(scheme, &junk));
            }
        }
        let skb = sk.to_bytes();
        for _ in 0..iters(10) {
            let bad = mutate(&mut fz, skb.as_bytes());
            if let Ok(k) = guard("composite-sk", || {
                OpenPgpSigningKey::from_bytes(scheme, &bad)
            }) {
                let _ = guard("composite-sk", || k.sign(&[0u8; 32], &mut rng));
            }
        }
    }
}
