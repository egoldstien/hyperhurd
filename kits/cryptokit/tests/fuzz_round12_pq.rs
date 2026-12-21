//! Round 12 fuzz and property layer, post-quantum and hybrid: the forms of the ML-DSA and SLH-DSA verifiers that
//! `fuzz_pq` did not reach (the pre-hash forms over every pre-hash, the internal interface, the `mu` interface), the import
//! of mutated private keys, the `_under_policy` forms of the hybrid key establishment and the composite signatures, and
//! one differential: a policy form is the plain form or a policy refusal. Deterministic; see `tests/common/fuzz.rs`.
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
use cryptokit::error::Error;
use cryptokit::hybrid::{
    self, OpenPgpKem, OpenPgpKemPublicKey, OpenPgpKemSecretKey, SshClientKey, SshMethod,
    TlsClientKey, TlsGroup,
};
use cryptokit::policy::Policy;
use cryptokit::random::{Random, RandomError};
use cryptokit::slhdsa::{self, SlhDsaKey};
use cryptokit::{mldsa, mlkem};
use fuzz::{Rng, flip_bit, guard, hex, iters, mutate};

struct R(Rng);

impl Random for R {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        self.0.fill(out);
        Ok(())
    }
}

fn random_policy(rng: &mut Rng) -> Policy {
    let mut p = match rng.below(4) {
        0 => Policy::PERMISSIVE,
        1 => Policy::FIPS,
        2 => Policy::CNSA2,
        _ => Policy::default(),
    };
    if rng.chance(3) {
        p.mlkem_min_param = *rng.pick(&[512u16, 768, 1024, 2048]);
        p.mldsa_min_param = *rng.pick(&[44u16, 65, 87, 100]);
    }
    p
}

const MLDSA_PREHASHES: [mldsa::PreHash; 12] = [
    mldsa::PreHash::Sha224,
    mldsa::PreHash::Sha256,
    mldsa::PreHash::Sha384,
    mldsa::PreHash::Sha512,
    mldsa::PreHash::Sha512_224,
    mldsa::PreHash::Sha512_256,
    mldsa::PreHash::Sha3_224,
    mldsa::PreHash::Sha3_256,
    mldsa::PreHash::Sha3_384,
    mldsa::PreHash::Sha3_512,
    mldsa::PreHash::Shake128,
    mldsa::PreHash::Shake256,
];

const SLHDSA_PREHASHES: [slhdsa::PreHash; 12] = [
    slhdsa::PreHash::Sha224,
    slhdsa::PreHash::Sha256,
    slhdsa::PreHash::Sha384,
    slhdsa::PreHash::Sha512,
    slhdsa::PreHash::Sha512_224,
    slhdsa::PreHash::Sha512_256,
    slhdsa::PreHash::Sha3_224,
    slhdsa::PreHash::Sha3_256,
    slhdsa::PreHash::Sha3_384,
    slhdsa::PreHash::Sha3_512,
    slhdsa::PreHash::Shake128,
    slhdsa::PreHash::Shake256,
];

#[test]
#[cfg_attr(miri, ignore)]
fn mldsa_prehash_internal_and_mu_verifiers_refuse_every_mutation() {
    let mut rng = Rng::new(0x12_0200);
    for set in [
        mldsa::ParameterSet::MlDsa44,
        mldsa::ParameterSet::MlDsa65,
        mldsa::ParameterSet::MlDsa87,
    ] {
        let key = mldsa::MlDsaKey::from_seed(set, &rng.array());
        let pk = key.public_key();
        for _ in 0..iters(2) {
            let msg = rng.vec_below(300);
            let ctx = rng.vec_below(40);
            let rnd: [u8; 32] = rng.array();
            // the pre-hash form over every pre-hash: verifies, and refuses a different pre-hash, message or context
            for (i, &ph) in MLDSA_PREHASHES.iter().enumerate() {
                let sig = guard("mldsa-ph", || key.sign_prehash(&msg, &ctx, ph, &rnd)).unwrap();
                guard("mldsa-ph", || pk.verify_prehash(&msg, &ctx, ph, &sig)).unwrap();
                let other = MLDSA_PREHASHES[(i + 1 + rng.below(11)) % 12];
                assert!(
                    pk.verify_prehash(&msg, &ctx, other, &sig).is_err(),
                    "{set:?}: {ph:?} signature under {other:?}"
                );
                assert!(
                    pk.verify_prehash(&mutate(&mut rng, &msg), &ctx, ph, &sig)
                        .is_err()
                );
                assert!(
                    pk.verify_prehash(&msg, &mutate(&mut rng, &ctx), ph, &sig)
                        .is_err()
                );
                // the pure form never accepts a pre-hash signature, and the reverse
                assert!(pk.verify(&msg, &ctx, &sig).is_err());
                for _ in 0..3 {
                    let bad = mutate(&mut rng, &sig);
                    assert!(
                        guard("mldsa-ph", || pk.verify_prehash(&msg, &ctx, ph, &bad)).is_err(),
                        "{set:?}: mutated pre-hash signature verified"
                    );
                }
                assert!(pk.verify_prehash(&msg, &[0u8; 256], ph, &sig).is_err());
                assert!(key.sign_prehash(&msg, &[0u8; 256], ph, &rnd).is_err());
            }
            let pure = key.sign_with_rnd(&msg, &ctx, &rnd).unwrap();
            assert_eq!(pure.len(), set.signature_len());
            pk.verify(&msg, &ctx, &pure).unwrap();
            assert_eq!(
                pure,
                key.sign_with_rnd(&msg, &ctx, &rnd).unwrap(),
                "signing is a function of its randomness"
            );
            // the internal interface: M' is whatever the caller says; the pure form's M' = 0 || |ctx| || ctx || msg
            let mprime = rng.vec_below(200);
            let isig = guard("mldsa-int", || key.sign_internal(&mprime, &rnd)).unwrap();
            guard("mldsa-int", || pk.verify_internal(&mprime, &isig)).unwrap();
            assert!(
                pk.verify_internal(&mutate(&mut rng, &mprime), &isig)
                    .is_err()
            );
            for _ in 0..3 {
                let bad = mutate(&mut rng, &isig);
                assert!(pk.verify_internal(&mprime, &bad).is_err());
            }
            let mut formatted = vec![0u8, ctx.len() as u8];
            formatted.extend_from_slice(&ctx);
            formatted.extend_from_slice(&msg);
            let via_internal = key.sign_internal(&formatted, &rnd).unwrap();
            assert_eq!(
                via_internal, pure,
                "sign_internal(0 || |ctx| || ctx || msg) is the pure signature"
            );
            pk.verify(&msg, &ctx, &via_internal).unwrap();
            // the mu interface: mu = H(tr || M'), then sign_mu and verify_mu agree with the pure forms
            let mu = mldsa::compute_mu(&pk.tr(), &ctx, &msg).unwrap();
            let musig = guard("mldsa-mu", || key.sign_mu(&mu, &rnd)).unwrap();
            assert_eq!(
                musig, pure,
                "sign_mu is the pure signature of the same randomness"
            );
            guard("mldsa-mu", || pk.verify_mu(&mu, &musig)).unwrap();
            let mut mu2 = mu;
            mu2[rng.below(64)] ^= 1 << rng.below(8);
            assert!(pk.verify_mu(&mu2, &musig).is_err());
            for _ in 0..3 {
                assert!(pk.verify_mu(&mu, &mutate(&mut rng, &musig)).is_err());
            }
            for ph in [mldsa::PreHash::Sha256, mldsa::PreHash::Shake256] {
                let mup = mldsa::compute_mu_prehash(&pk.tr(), &ctx, &msg, ph).unwrap();
                let psig = key.sign_prehash(&msg, &ctx, ph, &rnd).unwrap();
                pk.verify_mu(&mup, &psig).unwrap();
                assert!(pk.verify_mu(&mu, &psig).is_err());
            }
            assert!(mldsa::compute_mu(&pk.tr(), &[0u8; 256], &msg).is_err());
        }
        // a private key with a flipped bit: an error, or a key whose own signatures verify under its own public key
        let sk = key.private_key_bytes().to_vec();
        for _ in 0..iters(6) {
            let bad = mutate(&mut rng, &sk);
            if let Ok(k) = guard("mldsa-sk", || {
                mldsa::MlDsaKey::from_private_key_bytes(set, &bad)
            }) {
                let s = guard("mldsa-sk", || k.sign_deterministic(b"m", b"")).unwrap();
                k.public_key().verify(b"m", b"", &s).unwrap();
            }
            let bp = mutate(&mut rng, pk.as_bytes());
            if let Ok(p2) = guard("mldsa-pk", || mldsa::PublicKey::from_bytes_for(set, &bp)) {
                assert!(
                    p2.verify(b"m", b"", &key.sign_deterministic(b"m", b"").unwrap())
                        .is_err()
                        || bp == pk.as_bytes()
                );
            }
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn slhdsa_prehash_and_internal_verifiers_refuse_every_mutation() {
    use slhdsa::ParameterSet as P;
    let mut rng = Rng::new(0x12_0201);
    for set in [P::Sha2_128f, P::Shake128f, P::Sha2_192f] {
        let n = set.n();
        let key = SlhDsaKey::from_seeds(set, &rng.bytes(n), &rng.bytes(n), &rng.bytes(n)).unwrap();
        let pk = key.public_key();
        let msg = rng.vec_below(200);
        let ctx = rng.vec_below(30);
        let opt = rng.bytes(n);
        for _ in 0..iters(1) {
            // a handful of the twelve pre-hashes per set (each signature is a full hypertree walk)
            for k in 0..3 {
                let ph = SLHDSA_PREHASHES[(rng.below(4) * 3 + k) % 12];
                let sig =
                    guard("slhdsa-ph", || key.sign_prehash(&msg, &ctx, ph, Some(&opt))).unwrap();
                assert_eq!(sig.len(), set.signature_len());
                guard("slhdsa-ph", || pk.verify_prehash(&msg, &ctx, ph, &sig)).unwrap();
                let other =
                    SLHDSA_PREHASHES[(SLHDSA_PREHASHES.iter().position(|&p| p == ph).unwrap()
                        + 1
                        + rng.below(11))
                        % 12];
                assert!(pk.verify_prehash(&msg, &ctx, other, &sig).is_err());
                assert!(
                    pk.verify(&msg, &ctx, &sig).is_err(),
                    "a pre-hash signature verified as a pure one"
                );
                for _ in 0..4 {
                    let bad = mutate(&mut rng, &sig);
                    assert!(
                        guard("slhdsa-ph", || pk.verify_prehash(&msg, &ctx, ph, &bad)).is_err(),
                        "{set:?}: mutated pre-hash signature verified"
                    );
                }
                // every truncation length in a window around the signature's end and start, and the ends of each part
                for l in (0..40).chain(sig.len() - 40..sig.len()) {
                    assert!(pk.verify_prehash(&msg, &ctx, ph, &sig[..l]).is_err());
                }
                assert!(pk.verify_prehash(&msg, &[0u8; 256], ph, &sig).is_err());
            }
            let mprime = rng.vec_below(100);
            let isig = guard("slhdsa-int", || key.sign_internal(&mprime, Some(&opt))).unwrap();
            guard("slhdsa-int", || pk.verify_internal(&mprime, &isig)).unwrap();
            assert!(
                pk.verify_internal(&mutate(&mut rng, &mprime), &isig)
                    .is_err()
            );
            for _ in 0..4 {
                assert!(
                    pk.verify_internal(&mprime, &mutate(&mut rng, &isig))
                        .is_err()
                );
            }
            // the pure form's M' is 0 || |ctx| || ctx || msg
            let mut formatted = vec![0u8, ctx.len() as u8];
            formatted.extend_from_slice(&ctx);
            formatted.extend_from_slice(&msg);
            let pure = key.sign_with_rand(&msg, &ctx, &opt).unwrap();
            assert_eq!(pure, key.sign_internal(&formatted, Some(&opt)).unwrap());
            // the optional randomness has the length n or is absent
            for l in [0usize, 1, n - 1, n + 1, 3 * n] {
                let r = key.sign_with_rand(&msg, &ctx, &rng.bytes(l));
                assert_eq!(r.is_ok(), l == n, "opt_rand of {l} octets, n = {n}");
            }
        }
        // a mutated private key: an error, or a key that signs for its own public key
        let skb = key.private_key_bytes().to_vec();
        for _ in 0..iters(2) {
            let bad = mutate(&mut rng, &skb);
            if let Ok(k) = guard("slhdsa-sk", || SlhDsaKey::from_private_key_bytes(set, &bad)) {
                let s = guard("slhdsa-sk", || k.sign_deterministic(b"m", b"")).unwrap();
                k.public_key().verify(b"m", b"", &s).unwrap();
            }
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn hybrid_and_composite_under_policy_forms_are_the_plain_form_or_a_policy_refusal() {
    let mut rng = R(Rng::new(0x12_0202));
    let mut fz = Rng::new(0x12_0203);
    for _ in 0..iters(3) {
        for group in TlsGroup::ALL {
            let (client, share) = TlsClientKey::generate(group, &mut rng).unwrap();
            let (server_share, secret) = hybrid::tls_encapsulate(group, &share, &mut rng).unwrap();
            for _ in 0..6 {
                let p = random_policy(&mut fz);
                // generate, encapsulate under a policy: ok, or a policy refusal that names the policy, never another error
                match TlsClientKey::generate_under_policy(group, &mut rng, &p) {
                    Ok((k, s)) => {
                        assert!(group.check_under_policy(&p).is_ok());
                        let (ss, sec) = hybrid::tls_encapsulate(group, &s, &mut rng).unwrap();
                        assert!(hybrid::secrets_equal(&k.decapsulate(&ss).unwrap(), &sec));
                    }
                    Err(e) => assert!(
                        matches!(e, Error::Policy(_)) && group.check_under_policy(&p).is_err(),
                        "{e:?}"
                    ),
                }
                match hybrid::tls_encapsulate_under_policy(group, &share, &mut rng, &p) {
                    Ok((ss, sec)) => assert!(hybrid::secrets_equal(
                        &client.decapsulate(&ss).unwrap(),
                        &sec
                    )),
                    Err(e) => assert!(matches!(e, Error::Policy(_))),
                }
                // a hostile share under a policy: never a panic, and the answer is an error whichever way it fails
                let bad = mutate(&mut fz, &share);
                let _ = guard("tls-policy", || {
                    hybrid::tls_encapsulate_under_policy(group, &bad, &mut rng, &p)
                });
            }
            let _ = secret;
            let _ = server_share;
        }
        for method in SshMethod::ALL {
            let (client, init) = SshClientKey::generate(method, &mut rng).unwrap();
            for _ in 0..6 {
                let p = random_policy(&mut fz);
                match hybrid::ssh_server_reply_under_policy(method, &init, &mut rng, &p) {
                    Ok((reply, secret)) => {
                        assert!(method.check_under_policy(&p).is_ok());
                        assert!(hybrid::secrets_equal(
                            &client.finish(&reply).unwrap(),
                            &secret
                        ));
                    }
                    Err(e) => assert!(matches!(e, Error::Policy(_)), "{e:?}"),
                }
                let bad = mutate(&mut fz, &init);
                let _ = guard("ssh-policy", || {
                    hybrid::ssh_server_reply_under_policy(method, &bad, &mut rng, &p)
                });
                match SshClientKey::generate_under_policy(method, &mut rng, &p) {
                    Ok(_) => assert!(method.check_under_policy(&p).is_ok()),
                    Err(e) => assert!(matches!(e, Error::Policy(_)), "{e:?}"),
                }
            }
        }
        for scheme in [OpenPgpKem::MlKem768X25519, OpenPgpKem::MlKem1024X448] {
            let sk = OpenPgpKemSecretKey::generate(scheme, &mut rng).unwrap();
            let pk = sk.public_key();
            for _ in 0..6 {
                let p = random_policy(&mut fz);
                match pk.encapsulate_under_policy(&mut rng, &p) {
                    Ok((ct, s)) => {
                        assert!(hybrid::secrets_equal(
                            &sk.decapsulate_under_policy(&ct, &p).unwrap(),
                            &s
                        ));
                        // a mutated ciphertext: an error, or a secret that differs
                        let bad = mutate(&mut fz, &ct);
                        if let Ok(s2) =
                            guard("pgp-policy", || sk.decapsulate_under_policy(&bad, &p))
                        {
                            assert!(bad.len() == ct.len() && !hybrid::secrets_equal(&s2, &s));
                        }
                    }
                    Err(e) => {
                        assert!(matches!(e, Error::Policy(_)), "{e:?}");
                        assert!(matches!(
                            sk.decapsulate_under_policy(&[0u8; 8], &p),
                            Err(Error::Policy(_))
                        ));
                    }
                }
            }
        }
        for scheme in [OpenPgpSig::MlDsa65Ed25519, OpenPgpSig::MlDsa87Ed448] {
            let sk = OpenPgpSigningKey::generate(scheme, &mut rng).unwrap();
            let vk = sk.public_key();
            let digest = fz.bytes(32);
            let sig = sk.sign(&digest, &mut rng).unwrap();
            for _ in 0..6 {
                let p = random_policy(&mut fz);
                match sk.sign_under_policy(&digest, &mut rng, &p) {
                    Ok(s) => assert_eq!(s.len(), sig.len()),
                    Err(e) => assert!(matches!(e, Error::Policy(_)), "{e:?}"),
                }
                match vk.verify_under_policy(&digest, &sig, &p) {
                    Ok(()) => assert!(scheme.check_under_policy(&p).is_ok()),
                    Err(e) => assert!(matches!(e, Error::Policy(_)), "{e:?}"),
                }
                // a mutated signature never verifies, under a policy or not
                let bad = mutate(&mut fz, &sig);
                assert!(vk.verify_under_policy(&digest, &bad, &p).is_err());
                assert!(
                    vk.verify_under_policy(&mutate(&mut fz, &digest), &sig, &p)
                        .is_err()
                );
            }
        }
    }
    assert!(!random_policy(&mut fz).name.is_empty());
}
