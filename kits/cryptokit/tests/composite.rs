//! Composite signatures (RFC 9980 section 5): the sizes and algorithm IDs of its Tables 6 and 7, the round trip, the rule that
//! both halves must verify, and policy. The independent evidence (the RFC's own keys and signatures) is in
//! `tests/composite_rfc9980.rs`; this file is self-consistency and error paths.

#![cfg(feature = "composite")]
#![allow(clippy::pedantic)]

use cryptokit::composite::{MIN_DIGEST_LEN, OpenPgpSig, OpenPgpSigningKey, OpenPgpVerifyingKey};
use cryptokit::error::Error;
use cryptokit::policy::{Alg, Policy};
use cryptokit::random::{Random, RandomError};

struct Script(Vec<u8>);

impl Script {
    fn new(n: usize, seed: u8) -> Self {
        let mut x = seed;
        Self(
            (0..n)
                .map(|_| {
                    x = x.wrapping_mul(167).wrapping_add(13);
                    x
                })
                .collect(),
        )
    }
}

impl Random for Script {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        if self.0.len() < out.len() {
            return Err(RandomError);
        }
        let rest = self.0.split_off(out.len());
        out.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}

const SCHEMES: [OpenPgpSig; 2] = [OpenPgpSig::MlDsa65Ed25519, OpenPgpSig::MlDsa87Ed448];

#[test]
fn ids_and_lengths_are_those_of_tables_6_and_7() {
    // (scheme, algorithm ID, EdDSA public/secret/signature, ML-DSA public/signature)
    let table = [
        (OpenPgpSig::MlDsa65Ed25519, 30, (32, 32, 64), 1952, 3309),
        (OpenPgpSig::MlDsa87Ed448, 31, (57, 57, 114), 2592, 4627),
    ];
    for (scheme, id, eddsa, mldsa_public, mldsa_signature) in table {
        assert_eq!(scheme.algorithm_id(), id);
        assert_eq!(OpenPgpSig::from_algorithm_id(id), Some(scheme));
        assert_eq!(scheme.eddsa_lens(), eddsa);
        assert_eq!(scheme.public_key_len(), eddsa.0 + mldsa_public);
        assert_eq!(scheme.secret_key_len(), eddsa.1 + 32);
        assert_eq!(scheme.signature_len(), eddsa.2 + mldsa_signature);
    }
    assert_eq!(OpenPgpSig::from_algorithm_id(29), None);
    assert_eq!(OpenPgpSig::from_algorithm_id(32), None);
    assert_eq!(MIN_DIGEST_LEN, 32);
}

#[test]
fn a_generated_key_signs_and_verifies_and_reloads() {
    for scheme in SCHEMES {
        let key = OpenPgpSigningKey::generate(scheme, &mut Script::new(200, 1)).unwrap();
        assert_eq!(key.public_key().as_bytes().len(), scheme.public_key_len());
        assert_eq!(key.public_key().scheme(), scheme);
        let digest: Vec<u8> = (0..65).collect();
        for len in [32, 48, 64] {
            let sig = key.sign(&digest[..len], &mut Script::new(40, 2)).unwrap();
            assert_eq!(sig.len(), scheme.signature_len());
            key.public_key().verify(&digest[..len], &sig).unwrap();
            // another message
            assert!(key.public_key().verify(&digest[1..=len], &sig).is_err());
        }
        // the public key from bytes, and the key from its material
        let public = OpenPgpVerifyingKey::from_bytes(scheme, key.public_key().as_bytes()).unwrap();
        let sig = key.sign(&digest[..64], &mut Script::new(40, 3)).unwrap();
        public.verify(&digest[..64], &sig).unwrap();
        let again = OpenPgpSigningKey::from_bytes(scheme, key.to_bytes().as_bytes()).unwrap();
        assert_eq!(again.public_key(), key.public_key());
        // a signature of another key
        let other = OpenPgpSigningKey::generate(scheme, &mut Script::new(200, 9)).unwrap();
        assert!(other.public_key().verify(&digest[..64], &sig).is_err());
        // lengths
        assert!(OpenPgpSigningKey::from_bytes(scheme, &[0; 7]).is_err());
        assert!(OpenPgpVerifyingKey::from_bytes(scheme, &[0; 7]).is_err());
        assert!(OpenPgpSigningKey::generate(scheme, &mut Script::new(5, 1)).is_err());
        assert!(key.sign(&digest, &mut Script::new(5, 1)).is_err());
    }
}

#[test]
fn a_key_of_one_scheme_does_not_verify_for_the_other_lengths() {
    let a =
        OpenPgpSigningKey::generate(OpenPgpSig::MlDsa65Ed25519, &mut Script::new(200, 1)).unwrap();
    assert!(
        OpenPgpVerifyingKey::from_bytes(OpenPgpSig::MlDsa87Ed448, a.public_key().as_bytes())
            .is_err()
    );
    let sig = a.sign(&[1; 32], &mut Script::new(40, 2)).unwrap();
    let b =
        OpenPgpSigningKey::generate(OpenPgpSig::MlDsa87Ed448, &mut Script::new(200, 1)).unwrap();
    assert!(b.public_key().verify(&[1; 32], &sig).is_err());
}

#[test]
fn each_half_alone_is_not_enough() {
    // a signature whose ML-DSA half is replaced by that of another message, and one whose EdDSA half is
    for scheme in SCHEMES {
        let key = OpenPgpSigningKey::generate(scheme, &mut Script::new(200, 4)).unwrap();
        let (_, _, e) = scheme.eddsa_lens();
        let one = key.sign(&[1; 32], &mut Script::new(40, 5)).unwrap();
        let two = key.sign(&[2; 32], &mut Script::new(40, 5)).unwrap();
        let mut mixed = one[..e].to_vec();
        mixed.extend_from_slice(&two[e..]);
        assert!(
            key.public_key().verify(&[1; 32], &mixed).is_err(),
            "ML-DSA half of another message"
        );
        let mut mixed = two[..e].to_vec();
        mixed.extend_from_slice(&one[e..]);
        assert!(
            key.public_key().verify(&[1; 32], &mixed).is_err(),
            "EdDSA half of another message"
        );
        key.public_key().verify(&[1; 32], &one).unwrap();
    }
}

#[test]
fn composite_policy() {
    for scheme in SCHEMES {
        assert!(scheme.check_under_policy(&Policy::PERMISSIVE).is_ok());
        // no text on composite signatures was read for the profiles: FIPS and CNSA 2.0 refuse them
        assert!(scheme.check_under_policy(&Policy::FIPS).is_err());
        assert!(scheme.check_under_policy(&Policy::CNSA2).is_err());
    }
    for (alg, scheme, other) in [
        (
            Alg::Ed25519,
            OpenPgpSig::MlDsa65Ed25519,
            OpenPgpSig::MlDsa87Ed448,
        ),
        (
            Alg::Ed448,
            OpenPgpSig::MlDsa87Ed448,
            OpenPgpSig::MlDsa65Ed25519,
        ),
    ] {
        let mut p = Policy::PERMISSIVE;
        p.algs = p.algs.without(alg);
        assert!(scheme.check_under_policy(&p).is_err());
        assert!(other.check_under_policy(&p).is_ok());
    }
    for alg in [Alg::MlDsa, Alg::CompositeSig] {
        let mut p = Policy::PERMISSIVE;
        p.algs = p.algs.without(alg);
        assert!(OpenPgpSig::MlDsa65Ed25519.check_under_policy(&p).is_err());
    }
    let mut p = Policy::PERMISSIVE;
    p.mldsa_min_param = 87;
    assert!(OpenPgpSig::MlDsa65Ed25519.check_under_policy(&p).is_err());
    assert!(OpenPgpSig::MlDsa87Ed448.check_under_policy(&p).is_ok());
    // the variants
    let key =
        OpenPgpSigningKey::generate(OpenPgpSig::MlDsa65Ed25519, &mut Script::new(200, 1)).unwrap();
    let err = key
        .sign_under_policy(&[1; 32], &mut Script::new(40, 1), &Policy::CNSA2)
        .unwrap_err();
    assert!(matches!(err, Error::Policy(_)));
    let sig = key
        .sign_under_policy(&[1; 32], &mut Script::new(40, 1), &Policy::PERMISSIVE)
        .unwrap();
    assert!(
        key.public_key()
            .verify_under_policy(&[1; 32], &sig, &Policy::PERMISSIVE)
            .is_ok()
    );
    assert!(
        key.public_key()
            .verify_under_policy(&[1; 32], &sig, &Policy::FIPS)
            .is_err()
    );
}

/// A signature that another implementation made over a digest of fewer than 256 bits: both halves are valid, and only
/// the length rule rejects it. Built here from the two components, since this crate's own `sign` refuses to make one.
#[test]
fn a_valid_signature_over_a_short_digest_is_refused_on_verify() {
    use cryptokit::mldsa::{MlDsaKey, ParameterSet};
    let material: Vec<u8> = (1..=64).collect();
    let scheme = OpenPgpSig::MlDsa65Ed25519;
    let key = OpenPgpSigningKey::from_bytes(scheme, &material).unwrap();
    let ed = cryptokit::ed25519::SecretKey::from_seed(material[..32].try_into().unwrap());
    let ml =
        MlDsaKey::try_from_seed(ParameterSet::MlDsa65, material[32..].try_into().unwrap()).unwrap();
    let make = |digest: &[u8]| {
        let mut sig = ed.sign(digest).to_vec();
        let mut zero = |out: &mut [u8]| -> cryptokit::Result<()> {
            out.fill(0);
            Ok(())
        };
        sig.extend_from_slice(&ml.sign(digest, &[], &mut zero).unwrap());
        sig
    };
    let long = [7u8; 32];
    key.public_key().verify(&long, &make(&long)).unwrap();
    let short = [7u8; 31];
    assert!(key.public_key().verify(&short, &make(&short)).is_err());
}
