//! SLH-DSA (FIPS 205): the example of RFC 9909, an oracle table for all twelve parameter sets, and the rules of the API.
//!
//! FIPS 205 prints no worked example, the vendored Wycheproof pin (`tests/data/wycheproof/UPSTREAM.tsv`) has no SLH-DSA file
//! and no ACVP SLH-DSA file is vendored. The evidence is therefore, in order of independence:
//!
//! 1. `tests/data/rfc9909_slhdsa_sha2_128s.tsv`: published by a third party (RFC 9909, Appendix C): a private key whose
//!    `PK.root` must be recomputed and a signature, made by another implementation, that must verify. One set only.
//! 2. `tests/data/slhdsa_oracle.tsv`: made by `tests/data/slhdsa_oracle.py`, a literal Python transcription of the
//!    pseudocode of FIPS 205 that shares no code with this crate (and which itself reproduces the numbers of 1). Every set,
//!    two keys each, three signing inputs each (pure deterministic, pure hedged with a context, pre-hash hedged): the SHA-256
//!    of the signature must be equal, so the signatures are bit-for-bit those of the oracle.
//! 3. Structure: sizes, sign-then-verify, every sampled single-byte change rejected, domain separation.
//!
//! What this does not give: a vector produced by NIST or by a validated implementation for the other eleven sets.

#![cfg(feature = "slhdsa")]
#![allow(clippy::pedantic, clippy::too_many_lines)]

use cryptokit::error::Error;
use cryptokit::sha2::sha256;
use cryptokit::slhdsa::{ParameterSet, PreHash, PublicKey, SlhDsaKey, verify};
use std::time::Instant;

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").unwrap();
        s
    })
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn set_of(name: &str) -> ParameterSet {
    ParameterSet::ALL
        .into_iter()
        .find(|s| s.name() == name)
        .unwrap_or_else(|| panic!("unknown parameter set {name}"))
}

fn key_of(set: ParameterSet, which: u8) -> SlhDsaKey {
    // the seeds of the oracle: byte i of seed j is (16 * which + 3 + 31 * j + i) mod 256
    let n = set.n();
    let seed = |j: u8| -> Vec<u8> {
        (0..n)
            .map(|i| (16 * which + 3 + 31 * j).wrapping_add(i as u8))
            .collect()
    };
    SlhDsaKey::from_seeds(set, &seed(0), &seed(1), &seed(2)).unwrap()
}

/// The rows of `tests/data/slhdsa_oracle.tsv`.
fn oracle_rows() -> Vec<Vec<String>> {
    std::fs::read_to_string("tests/data/slhdsa_oracle.tsv")
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').map(str::to_owned).collect())
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// Sizes, names and identifiers (Table 2, RFC 9909 section 3)
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_sizes_are_those_of_table_2() {
    // name, n, security category, pk bytes, sig bytes: the columns of Table 2 of FIPS 205
    let table = [
        ("SLH-DSA-SHA2-128s", 16, 1, 32, 7_856),
        ("SLH-DSA-SHAKE-128s", 16, 1, 32, 7_856),
        ("SLH-DSA-SHA2-128f", 16, 1, 32, 17_088),
        ("SLH-DSA-SHAKE-128f", 16, 1, 32, 17_088),
        ("SLH-DSA-SHA2-192s", 24, 3, 48, 16_224),
        ("SLH-DSA-SHAKE-192s", 24, 3, 48, 16_224),
        ("SLH-DSA-SHA2-192f", 24, 3, 48, 35_664),
        ("SLH-DSA-SHAKE-192f", 24, 3, 48, 35_664),
        ("SLH-DSA-SHA2-256s", 32, 5, 64, 29_792),
        ("SLH-DSA-SHAKE-256s", 32, 5, 64, 29_792),
        ("SLH-DSA-SHA2-256f", 32, 5, 64, 49_856),
        ("SLH-DSA-SHAKE-256f", 32, 5, 64, 49_856),
    ];
    assert_eq!(ParameterSet::ALL.len(), 12);
    for (name, n, category, pk, sig) in table {
        let set = set_of(name);
        assert_eq!(set.n(), n, "{name}");
        assert_eq!(set.security_category(), category, "{name}");
        assert_eq!(set.public_key_len(), pk, "{name}");
        assert_eq!(set.private_key_len(), 4 * n, "{name}");
        assert_eq!(set.signature_len(), sig, "{name}");
        assert_eq!(set.is_shake(), name.contains("SHAKE"), "{name}");
    }
}

#[test]
fn the_oids_are_those_of_rfc_9909() {
    // section 3: sha2 128s, 128f, 192s, 192f, 256s, 256f = 20 to 25, shake likewise = 26 to 31; the pre-hash OIDs 35 to 46
    let order = [
        ParameterSet::Sha2_128s,
        ParameterSet::Sha2_128f,
        ParameterSet::Sha2_192s,
        ParameterSet::Sha2_192f,
        ParameterSet::Sha2_256s,
        ParameterSet::Sha2_256f,
        ParameterSet::Shake128s,
        ParameterSet::Shake128f,
        ParameterSet::Shake192s,
        ParameterSet::Shake192f,
        ParameterSet::Shake256s,
        ParameterSet::Shake256f,
    ];
    for (i, set) in order.into_iter().enumerate() {
        assert_eq!(usize::from(set.oid_arc()), 20 + i, "{}", set.name());
        assert_eq!(usize::from(set.hash_oid_arc()), 35 + i, "{}", set.name());
        assert_eq!(ParameterSet::from_oid_arc(set.oid_arc()), Some(set));
    }
    assert_eq!(ParameterSet::from_oid_arc(19), None);
    assert_eq!(ParameterSet::from_oid_arc(32), None);
}

#[test]
fn the_prehash_oids_are_der_encoded_as_in_algorithm_23() {
    assert_eq!(hex(&PreHash::Sha256.der_oid()), "0609608648016503040201");
    assert_eq!(hex(&PreHash::Sha512.der_oid()), "0609608648016503040203");
    assert_eq!(hex(&PreHash::Shake128.der_oid()), "060960864801650304020b");
    assert_eq!(hex(&PreHash::Shake256.der_oid()), "060960864801650304020c");
    assert_eq!(PreHash::Shake128.digest_bits(), 256);
    assert_eq!(PreHash::Shake256.digest_bits(), 512);
    // section 10.2, footnote 18: at least 2n octets
    assert!(PreHash::Sha256.is_strong_enough_for(ParameterSet::Sha2_128f));
    assert!(!PreHash::Sha256.is_strong_enough_for(ParameterSet::Sha2_192f));
    assert!(PreHash::Sha384.is_strong_enough_for(ParameterSet::Sha2_192f));
    assert!(!PreHash::Sha384.is_strong_enough_for(ParameterSet::Sha2_256f));
    assert!(PreHash::Sha512.is_strong_enough_for(ParameterSet::Sha2_256s));
}

// ---------------------------------------------------------------------------------------------------------------------
// RFC 9909, Appendix C: a published key pair and a published signature
// ---------------------------------------------------------------------------------------------------------------------

fn rfc9909() -> std::collections::BTreeMap<String, String> {
    std::fs::read_to_string("tests/data/rfc9909_slhdsa_sha2_128s.tsv")
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let (k, v) = l.split_once('\t').unwrap();
            (k.to_owned(), v.to_owned())
        })
        .collect()
}

#[test]
fn rfc_9909_private_key_regenerates_its_root() {
    let v = rfc9909();
    let set = set_of(&v["set"]);
    let sk = unhex(&v["private_key"]);
    // section 3.1: PK.root is recomputed from SK.seed and PK.seed and compared; the public key is the last 2n octets
    let key = SlhDsaKey::from_private_key_bytes(set, &sk).expect("PK.root agrees with the RFC");
    assert_eq!(hex(key.public_key().as_bytes()), v["public_key"]);
    assert_eq!(key.private_key_bytes(), &sk[..]);
    // and the same through the three seeds
    let again = SlhDsaKey::from_seeds(set, &sk[..16], &sk[16..32], &sk[32..48]).unwrap();
    assert_eq!(again.private_key_bytes(), &sk[..]);
}

#[test]
fn rfc_9909_certificate_signature_verifies() {
    let v = rfc9909();
    let set = set_of(&v["set"]);
    let pk = PublicKey::from_bytes(set, &unhex(&v["public_key"])).unwrap();
    let message = unhex(&v["message"]);
    let sig = unhex(&v["signature"]);
    assert_eq!((message.len(), sig.len()), (363, 7_856));
    pk.verify(&message, b"", &sig).expect("the RFC's signature");
    verify(set, pk.as_bytes(), &message, b"", &sig).unwrap();
    // pure, not pre-hash; the empty context
    assert!(pk.verify(&message, b"x", &sig).is_err());
    assert!(
        pk.verify_prehash(&message, b"", PreHash::Sha256, &sig)
            .is_err()
    );
    // every octet of the signature matters: all 7856 of them, one bit each (different bits across the octets)
    let mut bad = sig.clone();
    for i in 0..bad.len() {
        bad[i] ^= 1 << (i % 8);
        assert!(pk.verify(&message, b"", &bad).is_err(), "octet {i}");
        bad[i] = sig[i];
    }
    // and of the message
    let mut other = message.clone();
    for i in 0..other.len() {
        other[i] ^= 0x80;
        assert!(pk.verify(&other, b"", &sig).is_err(), "message octet {i}");
        other[i] = message[i];
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The oracle table
// ---------------------------------------------------------------------------------------------------------------------

#[test]
#[cfg_attr(miri, ignore = "hash trees")]
fn the_oracle_table_is_reproduced_bit_for_bit() {
    let rows = oracle_rows();
    assert_eq!(rows.len(), 24, "two keys of each of the twelve sets");
    for row in rows {
        let set = set_of(&row[0]);
        let n = set.n();
        let (sk_seed, sk_prf, pk_seed) = (unhex(&row[1]), unhex(&row[2]), unhex(&row[3]));
        let root = unhex(&row[4]);
        let key = SlhDsaKey::from_seeds(set, &sk_seed, &sk_prf, &pk_seed).unwrap();
        assert_eq!(
            &key.public_key().as_bytes()[n..],
            &root[..],
            "{} PK.root",
            row[0]
        );
        assert_eq!(&key.public_key().as_bytes()[..n], &pk_seed[..]);
        for (i, input) in row[5..].chunks(3).enumerate() {
            let m_prime = unhex(&input[0]);
            let rnd = (input[1] != "-").then(|| unhex(&input[1]));
            let sig = key.sign_internal(&m_prime, rnd.as_deref()).unwrap();
            assert_eq!(sig.len(), set.signature_len());
            assert_eq!(
                hex(&sha256(&sig)),
                input[2],
                "{} input {i}: signature digest",
                row[0]
            );
            key.public_key()
                .verify_internal(&m_prime, &sig)
                .unwrap_or_else(|e| panic!("{} input {i}: {e}", row[0]));
        }
    }
}

#[test]
fn the_external_functions_build_the_message_of_algorithms_22_and_23() {
    // input 0 of the oracle table is M' = 00 00 "abc" (Algorithm 22, empty context, deterministic): the public function
    // must give that signature; input 1 has the context "ctx" and 40 octets 0..40; input 2 is Algorithm 23 with SHA-256.
    let set = ParameterSet::Sha2_128f;
    let key = key_of(set, 0);
    let row = oracle_rows()
        .into_iter()
        .find(|r| r[0] == set.name())
        .unwrap();
    let digest = |sig: &[u8]| hex(&sha256(sig));
    let sig = key.sign_deterministic(b"abc", b"").unwrap();
    assert_eq!(digest(&sig), row[7]);
    let rnd1 = unhex(&row[9]);
    let msg: Vec<u8> = (0..40).collect();
    let sig = key.sign_with_rand(&msg, b"ctx", &rnd1).unwrap();
    assert_eq!(digest(&sig), row[10]);
    let rnd2 = unhex(&row[12]);
    let sig = key
        .sign_prehash(b"abc", b"", PreHash::Sha256, Some(&rnd2))
        .unwrap();
    assert_eq!(digest(&sig), row[13]);
    key.public_key()
        .verify_prehash(b"abc", b"", PreHash::Sha256, &sig)
        .unwrap();
    // the hedged variant through the random source: it draws n octets
    let mut drawn = Vec::new();
    let mut rng = |out: &mut [u8]| {
        drawn.push(out.len());
        out.copy_from_slice(&rnd1);
        Ok(())
    };
    let sig = key.sign(&msg, b"ctx", &mut rng).unwrap();
    assert_eq!(drawn, [16]);
    assert_eq!(digest(&sig), row[10]);
}

// ---------------------------------------------------------------------------------------------------------------------
// Structure, for every set
// ---------------------------------------------------------------------------------------------------------------------

/// The offsets worth flipping: the ends of the components, and a stride through the rest.
fn flip_offsets(len: usize, n: usize, stride: usize) -> Vec<usize> {
    let mut v: Vec<usize> = (0..len).step_by(stride).collect();
    for edge in [0, n - 1, n, n + 1, len - n - 1, len - n, len - 1, len - 2] {
        v.push(edge);
    }
    v.sort_unstable();
    v.dedup();
    v
}

#[test]
#[cfg_attr(miri, ignore = "hash trees")]
fn every_set_signs_verifies_and_rejects_altered_signatures() {
    for set in ParameterSet::ALL {
        let key = key_of(set, 3);
        let public = PublicKey::from_bytes(set, key.public_key().as_bytes()).unwrap();
        let sig = key.sign_deterministic(b"message", b"context").unwrap();
        assert_eq!(sig.len(), set.signature_len(), "{}", set.name());
        public.verify(b"message", b"context", &sig).unwrap();
        // altered message, context, public key
        assert!(public.verify(b"messagf", b"context", &sig).is_err());
        assert!(public.verify(b"message", b"contexu", &sig).is_err());
        assert!(public.verify(b"message", b"", &sig).is_err());
        // another key: the root, or the seed, of the public key changed
        for at in [0, 2 * set.n() - 1] {
            let mut other = key.public_key().as_bytes().to_vec();
            other[at] ^= 1;
            let other = PublicKey::from_bytes(set, &other).unwrap();
            assert!(other.verify(b"message", b"context", &sig).is_err());
        }
        // wrong lengths
        assert!(public.verify(b"message", b"context", &sig[1..]).is_err());
        assert!(
            public
                .verify(b"message", b"context", &sig[..sig.len() - 1])
                .is_err()
        );
        let mut longer = sig.clone();
        longer.push(0);
        assert!(public.verify(b"message", b"context", &longer).is_err());
        assert!(public.verify(b"message", b"context", &[]).is_err());
        // a stride through every octet, and the ends of R, SIG_FORS and SIG_HT
        let n = set.n();
        let stride = if sig.len() < 20_000 { 37 } else { 211 };
        let mut bad = sig.clone();
        for at in flip_offsets(sig.len(), n, stride) {
            bad[at] ^= 1 << (at % 8);
            assert!(
                public.verify(b"message", b"context", &bad).is_err(),
                "{} octet {at}",
                set.name()
            );
            bad[at] = sig[at];
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "hash trees")]
fn deterministic_and_hedged_signing_differ_as_section_9_2_says() {
    // the f sets: the s sets sign for a second or two each, and the oracle table has already signed with all of them
    for set in ParameterSet::ALL
        .into_iter()
        .filter(|s| s.name().ends_with('f'))
    {
        let key = key_of(set, 3);
        let public = key.public_key();
        let n = set.n();
        let sig = key.sign_deterministic(b"message", b"context").unwrap();
        // a function of the key and the message when deterministic, and not when hedged
        assert_eq!(sig, key.sign_deterministic(b"message", b"context").unwrap());
        let r1 = vec![1u8; n];
        let r2 = vec![2u8; n];
        let s1 = key.sign_with_rand(b"message", b"context", &r1).unwrap();
        let s2 = key.sign_with_rand(b"message", b"context", &r2).unwrap();
        assert_ne!(s1, s2);
        assert_ne!(s1, sig);
        public.verify(b"message", b"context", &s1).unwrap();
        public.verify(b"message", b"context", &s2).unwrap();
        assert_eq!(s1, key.sign_with_rand(b"message", b"context", &r1).unwrap());
        // the randomizer R is the first n octets and differs
        assert_ne!(s1[..n], s2[..n]);
    }
}

#[test]
#[cfg_attr(miri, ignore = "hash trees")]
fn pure_and_prehash_signatures_do_not_verify_as_each_other() {
    let set = ParameterSet::Shake128f;
    let key = key_of(set, 5);
    let public = key.public_key();
    let pure = key.sign_deterministic(b"abc", b"").unwrap();
    let hashed = key
        .sign_prehash(b"abc", b"", PreHash::Shake128, None)
        .unwrap();
    assert_ne!(pure, hashed);
    public.verify(b"abc", b"", &pure).unwrap();
    public
        .verify_prehash(b"abc", b"", PreHash::Shake128, &hashed)
        .unwrap();
    assert!(public.verify(b"abc", b"", &hashed).is_err());
    assert!(
        public
            .verify_prehash(b"abc", b"", PreHash::Shake128, &pure)
            .is_err()
    );
    // another hash function is another M'
    assert!(
        public
            .verify_prehash(b"abc", b"", PreHash::Shake256, &hashed)
            .is_err()
    );
    assert!(
        public
            .verify_prehash(b"abc", b"x", PreHash::Shake128, &hashed)
            .is_err()
    );
    // the pre-hash is of the whole message: signing the digest in the pure interface is not the same thing
    let mut digest = [0u8; 32];
    cryptokit::sha3::shake128(b"abc", &mut digest);
    let signed_digest = key.sign_deterministic(&digest, b"").unwrap();
    assert!(
        public
            .verify_prehash(b"abc", b"", PreHash::Shake128, &signed_digest)
            .is_err()
    );
}

#[test]
#[cfg_attr(miri, ignore = "hash trees")]
fn every_prehash_function_round_trips() {
    let set = ParameterSet::Sha2_128f;
    let key = key_of(set, 6);
    let hashes = [
        PreHash::Sha224,
        PreHash::Sha256,
        PreHash::Sha384,
        PreHash::Sha512,
        PreHash::Sha512_224,
        PreHash::Sha512_256,
        PreHash::Sha3_224,
        PreHash::Sha3_256,
        PreHash::Sha3_384,
        PreHash::Sha3_512,
        PreHash::Shake128,
        PreHash::Shake256,
    ];
    let mut seen = Vec::new();
    for ph in hashes {
        let sig = key.sign_prehash(b"abc", b"c", ph, None).unwrap();
        key.public_key()
            .verify_prehash(b"abc", b"c", ph, &sig)
            .unwrap();
        assert!(!seen.contains(&sig), "{ph:?}");
        seen.push(sig);
    }
}

#[test]
fn the_context_is_at_most_255_octets() {
    let set = ParameterSet::Shake128f;
    let key = key_of(set, 7);
    let ctx = vec![9u8; 255];
    let sig = key.sign_deterministic(b"m", &ctx).unwrap();
    key.public_key().verify(b"m", &ctx, &sig).unwrap();
    let long = vec![9u8; 256];
    let too_long = |e: Error| matches!(e, Error::TooLong(_));
    assert!(too_long(key.sign_deterministic(b"m", &long).unwrap_err()));
    assert!(too_long(
        key.public_key().verify(b"m", &long, &sig).unwrap_err()
    ));
    assert!(too_long(
        key.sign_prehash(b"m", &long, PreHash::Sha256, None)
            .unwrap_err()
    ));
    assert!(too_long(
        key.public_key()
            .verify_prehash(b"m", &long, PreHash::Sha256, &sig)
            .unwrap_err()
    ));
    assert!(too_long(
        key.sign(b"m", &long, &mut |_: &mut [u8]| Ok(()))
            .unwrap_err()
    ));
}

#[test]
fn the_empty_message_and_a_long_message_sign() {
    let set = ParameterSet::Sha2_128f;
    let key = key_of(set, 8);
    for msg in [vec![], vec![0u8; 1], vec![0xa5u8; 100_000]] {
        let sig = key.sign_deterministic(&msg, b"").unwrap();
        key.public_key().verify(&msg, b"", &sig).unwrap();
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn generate_draws_sk_seed_sk_prf_and_pk_seed_in_that_order() {
    for set in [
        ParameterSet::Sha2_128f,
        ParameterSet::Shake192f,
        ParameterSet::Sha2_256f,
    ] {
        let n = set.n();
        let mut calls = Vec::new();
        let mut counter = 0u8;
        let mut rng = |out: &mut [u8]| {
            calls.push(out.len());
            for b in out.iter_mut() {
                counter = counter.wrapping_add(1);
                *b = counter;
            }
            Ok(())
        };
        let key = SlhDsaKey::generate(set, &mut rng).unwrap();
        assert_eq!(calls.iter().sum::<usize>(), 3 * n, "{}", set.name());
        let sk = key.private_key_bytes();
        let expected: Vec<u8> = (1..=3 * n as u8).collect();
        assert_eq!(
            &sk[..3 * n],
            &expected[..],
            "SK.seed, SK.prf, PK.seed in the order of Algorithm 21"
        );
        assert_eq!(&sk[2 * n..3 * n], key.public_key().pk_seed());
        assert_eq!(&sk[3 * n..], key.public_key().pk_root());
        assert_eq!(sk.len(), set.private_key_len());
        let again = SlhDsaKey::from_private_key_bytes(set, sk).unwrap();
        assert_eq!(again.public_key(), key.public_key());
    }
    // a failing source is returned unchanged and no key is made
    let mut fails = |_: &mut [u8]| Err(Error::Invalid("rng"));
    assert_eq!(
        SlhDsaKey::generate(ParameterSet::Sha2_128f, &mut fails).unwrap_err(),
        Error::Invalid("rng")
    );
}

#[test]
fn a_private_key_is_checked_by_regeneration() {
    let set = ParameterSet::Sha2_128f;
    let key = key_of(set, 9);
    let sk = key.private_key_bytes().to_vec();
    SlhDsaKey::from_private_key_bytes(set, &sk).unwrap();
    // wrong length
    assert!(SlhDsaKey::from_private_key_bytes(set, &sk[..63]).is_err());
    let mut longer = sk.clone();
    longer.push(0);
    assert!(SlhDsaKey::from_private_key_bytes(set, &longer).is_err());
    // a changed root, a changed PK.seed or SK.seed (so the root no longer agrees); SK.prf is not checkable
    for at in [63, 48, 32, 0, 15] {
        let mut bad = sk.clone();
        bad[at] ^= 1;
        assert!(
            SlhDsaKey::from_private_key_bytes(set, &bad).is_err(),
            "octet {at}"
        );
    }
    let mut prf = sk.clone();
    prf[16] ^= 1;
    assert!(SlhDsaKey::from_private_key_bytes(set, &prf).is_ok());
    // seeds of the wrong length
    assert!(SlhDsaKey::from_seeds(set, &sk[..16], &sk[16..32], &sk[32..47]).is_err());
    assert!(SlhDsaKey::from_seeds(set, &sk[..17], &sk[16..32], &sk[32..48]).is_err());
    // public keys: exactly 2n octets, of the named set
    let pk = key.public_key().as_bytes();
    assert!(PublicKey::from_bytes(set, pk).is_ok());
    assert!(PublicKey::from_bytes(set, &pk[1..]).is_err());
    assert!(PublicKey::from_bytes(ParameterSet::Sha2_192f, pk).is_err());
    assert_eq!(PublicKey::from_bytes(set, pk).unwrap().parameter_set(), set);
}

#[test]
fn a_key_of_one_family_is_not_a_key_of_the_other() {
    // the same seeds under SHA-2 and under SHAKE give different roots and signatures that do not cross-verify
    let a = key_of(ParameterSet::Sha2_128f, 1);
    let b = key_of(ParameterSet::Shake128f, 1);
    assert_ne!(a.public_key().pk_root(), b.public_key().pk_root());
    let sig = a.sign_deterministic(b"m", b"").unwrap();
    let as_shake =
        PublicKey::from_bytes(ParameterSet::Shake128f, a.public_key().as_bytes()).unwrap();
    assert!(as_shake.verify(b"m", b"", &sig).is_err());
}

#[test]
fn the_debug_output_shows_no_key_octet() {
    let key = key_of(ParameterSet::Sha2_128f, 2);
    let shown = format!("{key:?}");
    assert_eq!(shown, "SlhDsaKey(SLH-DSA-SHA2-128f, ..)");
    let sk = hex(key.private_key_bytes());
    assert!(!shown.contains(&sk[..8]));
    let public = format!("{:?}", key.public_key());
    assert!(public.starts_with("PublicKey(SLH-DSA-SHA2-128f"));
    assert!(!public.contains(&hex(key.public_key().as_bytes())[..8]));
}

#[test]
fn the_wrong_randomness_length_is_refused() {
    let key = key_of(ParameterSet::Sha2_128f, 2);
    assert!(key.sign_with_rand(b"m", b"", &[0; 15]).is_err());
    assert!(key.sign_with_rand(b"m", b"", &[0; 17]).is_err());
    assert!(
        key.sign_prehash(b"m", b"", PreHash::Sha256, Some(&[0; 24]))
            .is_err()
    );
    assert!(key.sign_internal(b"m", Some(&[])).is_err());
}

#[test]
fn the_policy_names_slh_dsa() {
    use cryptokit::policy::{Alg, Policy};
    for set in ParameterSet::ALL {
        assert!(set.check_under_policy(&Policy::PERMISSIVE).is_ok());
        assert!(
            set.check_under_policy(&Policy::FIPS).is_ok(),
            "SLH-DSA is approved"
        );
        // CNSA 2.0 does not list SLH-DSA
        assert!(matches!(
            set.check_under_policy(&Policy::CNSA2),
            Err(Error::Policy(_))
        ));
    }
    assert!(Policy::CNSA2.check_alg(Alg::HashSlhDsa).is_err());
    assert!(Policy::FIPS.check_alg(Alg::HashSlhDsa).is_ok());
}

// ---------------------------------------------------------------------------------------------------------------------
// Timings (not run by default): `cargo test --release --features slhdsa -- --ignored --nocapture timings`
// ---------------------------------------------------------------------------------------------------------------------

#[test]
#[ignore = "prints timings; slow in a debug build"]
fn timings() {
    for set in ParameterSet::ALL {
        let t = Instant::now();
        let key = key_of(set, 0);
        let keygen = t.elapsed();
        let t = Instant::now();
        let sig = key.sign_deterministic(b"timing", b"").unwrap();
        let sign = t.elapsed();
        let t = Instant::now();
        key.public_key().verify(b"timing", b"", &sig).unwrap();
        let verify = t.elapsed();
        println!(
            "{:<20} keygen {keygen:>10.2?}  sign {sign:>10.2?}  verify {verify:>10.2?}",
            set.name()
        );
    }
}
