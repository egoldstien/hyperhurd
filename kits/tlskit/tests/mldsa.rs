//! ML-DSA (FIPS 204): the NIST ACVP vectors, the Project Wycheproof vectors, and the rules of the API.
//!
//! The ACVP files are subsets (`tests/data/acvp/README.md`) of `usnistgov/ACVP-Server` at a pinned commit, the Wycheproof
//! files subsets of `C2SP/wycheproof` (`tests/data/wycheproof_mldsa/README.md`). Both are read with the std-only reader
//! of `tests/json_support`. FIPS 204 prints no worked example (`docs/notes/mldsa.md`), so these are the evidence that does
//! not come from this crate. Set `TLSKIT_ACVP_FULL` to a directory holding the unreduced
//! `ML-DSA-{keyGen,sigGen,sigVer}-FIPS204[-tr1]` folders, and `TLSKIT_WYCHEPROOF_FULL` to the `testvectors_v1` directory
//! of a Wycheproof checkout, to run every vector (`docs/notes/oracles.md`).
#![allow(clippy::pedantic, clippy::too_many_lines)]

mod cryptokit_src;
mod json_support;

use json_support::{Json, parse_file, unhex};
use std::collections::BTreeMap;
use tlskit::auth::SignatureScheme;
use tlskit::error::{Alert, Error};
use tlskit::mldsa::{
    MAX_SIGN_ATTEMPTS, MlDsaKey, ParameterSet, PreHash, PublicKey, compute_mu, compute_mu_prehash,
    verify,
};
use tlskit::sigverify::{self, ProtocolVersion, PublicKeyMaterial};

/// Lower-case hex.
fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").unwrap();
        s
    })
}

fn set_of(name: &str) -> ParameterSet {
    match name {
        "ML-DSA-44" => ParameterSet::MlDsa44,
        "ML-DSA-65" => ParameterSet::MlDsa65,
        "ML-DSA-87" => ParameterSet::MlDsa87,
        other => panic!("unknown parameter set {other}"),
    }
}

fn prehash_of(name: &str) -> PreHash {
    match name {
        "SHA2-224" => PreHash::Sha224,
        "SHA2-256" => PreHash::Sha256,
        "SHA2-384" => PreHash::Sha384,
        "SHA2-512" => PreHash::Sha512,
        "SHA2-512/224" => PreHash::Sha512_224,
        "SHA2-512/256" => PreHash::Sha512_256,
        "SHA3-224" => PreHash::Sha3_224,
        "SHA3-256" => PreHash::Sha3_256,
        "SHA3-384" => PreHash::Sha3_384,
        "SHA3-512" => PreHash::Sha3_512,
        "SHAKE-128" => PreHash::Shake128,
        "SHAKE-256" => PreHash::Shake256,
        other => panic!("unknown hash {other}"),
    }
}

/// The directory of a vector set: the checked-in subset, or the full download when `TLSKIT_ACVP_FULL` is set.
fn acvp(dir: &str, file: &str) -> Json {
    if let Ok(full) = std::env::var("TLSKIT_ACVP_FULL") {
        let text = std::fs::read_to_string(format!("{full}/{dir}/{file}")).unwrap();
        return json_support::parse(&text);
    }
    parse_file(&format!("tests/data/acvp/{dir}/{file}"))
}

/// The expected-result test of group `tg`, case `tc`.
fn expected_index(e: &Json) -> BTreeMap<(i64, i64), &Json> {
    let mut m = BTreeMap::new();
    for g in e.field("testGroups").arr() {
        for t in g.field("tests").arr() {
            m.insert((g.field("tgId").int(), t.field("tcId").int()), t);
        }
    }
    m
}

// ------------------------------------------------------------------------------------------------ ACVP key generation

#[test]
fn acvp_keygen_matches_for_every_parameter_set() {
    let p = acvp("ML-DSA-keyGen-FIPS204", "prompt.json");
    let e = acvp("ML-DSA-keyGen-FIPS204", "expectedResults.json");
    let exp = expected_index(&e);
    let mut n = [0usize; 3];
    for g in p.field("testGroups").arr() {
        let set = set_of(g.field("parameterSet").str());
        for t in g.field("tests").arr() {
            let want = exp[&(g.field("tgId").int(), t.field("tcId").int())];
            let seed: [u8; 32] = t.hex("seed").try_into().unwrap();
            let key = MlDsaKey::from_seed(set, &seed);
            assert_eq!(
                hex(key.public_key().as_bytes()),
                want.field("pk").str().to_ascii_lowercase(),
                "pk of {set:?} tc {}",
                t.field("tcId").int()
            );
            assert_eq!(
                hex(key.private_key_bytes()),
                want.field("sk").str().to_ascii_lowercase(),
                "sk of {set:?} tc {}",
                t.field("tcId").int()
            );
            // The expanded form is accepted back and gives the same public key.
            let back = MlDsaKey::from_private_key_bytes(set, key.private_key_bytes()).unwrap();
            assert_eq!(back.public_key(), key.public_key());
            n[set as usize] += 1;
        }
    }
    assert!(n.iter().all(|&c| c >= 8), "{n:?}");
}

// ------------------------------------------------------------------------------------------------ ACVP signature generation

/// Runs one sigGen file (either revision) and returns the number of signatures compared.
fn run_siggen(dir: &str) -> usize {
    let p = acvp(dir, "prompt.json");
    let e = acvp(dir, "expectedResults.json");
    let exp = expected_index(&e);
    let mut count = 0;
    for g in p.field("testGroups").arr() {
        let set = set_of(g.field("parameterSet").str());
        let deterministic = g.field("deterministic").bool();
        let interface = g.field("signatureInterface").str();
        for t in g.field("tests").arr() {
            let tc = t.field("tcId").int();
            let want = unhex(exp[&(g.field("tgId").int(), tc)].field("signature").str());
            let key = if let Some(seed) = t.hex_opt("seed") {
                MlDsaKey::from_seed(set, &seed.try_into().unwrap())
            } else {
                MlDsaKey::from_private_key_bytes(set, &t.hex("sk")).unwrap()
            };
            let rnd: [u8; 32] = if deterministic {
                [0u8; 32]
            } else {
                t.hex("rnd").try_into().unwrap()
            };
            let public = key.public_key();
            let got = if interface == "external" {
                let (msg, ctx) = (t.hex("message"), t.hex("context"));
                if g.field("preHash").str() == "pure" {
                    let sig = if deterministic {
                        key.sign_deterministic(&msg, &ctx).unwrap()
                    } else {
                        key.sign_with_rnd(&msg, &ctx, &rnd).unwrap()
                    };
                    public.verify(&msg, &ctx, &sig).unwrap();
                    // `mu` computed away from the key signs identically (the external-mu interface).
                    let mu = compute_mu(&public.tr(), &ctx, &msg).unwrap();
                    assert_eq!(
                        key.sign_mu(&mu, &rnd).unwrap(),
                        sig,
                        "{dir} tc {tc}: sign_mu"
                    );
                    sig
                } else {
                    let ph = prehash_of(t.field("hashAlg").str());
                    let sig = key.sign_prehash(&msg, &ctx, ph, &rnd).unwrap();
                    public.verify_prehash(&msg, &ctx, ph, &sig).unwrap();
                    // A HashML-DSA signature is not a pure signature on the same message.
                    assert!(public.verify(&msg, &ctx, &sig).is_err());
                    let mu = compute_mu_prehash(&public.tr(), &ctx, &msg, ph).unwrap();
                    assert_eq!(key.sign_mu(&mu, &rnd).unwrap(), sig);
                    sig
                }
            } else if g.field("externalMu").bool() {
                let mu: [u8; 64] = t.hex("mu").try_into().unwrap();
                let sig = key.sign_mu(&mu, &rnd).unwrap();
                public.verify_mu(&mu, &sig).unwrap();
                sig
            } else {
                // The message of this interface is the formatted message M'.
                let m_prime = t.hex("message");
                let sig = key.sign_internal(&m_prime, &rnd).unwrap();
                public.verify_internal(&m_prime, &sig).unwrap();
                sig
            };
            assert_eq!(
                hex(&got),
                hex(&want),
                "{dir} {set:?} {interface} deterministic={deterministic} tc {tc}"
            );
            count += 1;
        }
    }
    count
}

#[test]
fn acvp_siggen_fips204_expanded_keys() {
    assert!(run_siggen("ML-DSA-sigGen-FIPS204") >= 72);
}

#[test]
fn acvp_siggen_fips204_tr1_seed_and_expanded_keys() {
    assert!(run_siggen("ML-DSA-sigGen-FIPS204-tr1") >= 144);
}

// ------------------------------------------------------------------------------------------------ ACVP signature verification

#[test]
fn acvp_sigver_accepts_and_refuses_as_expected() {
    let p = acvp("ML-DSA-sigVer-FIPS204", "prompt.json");
    let e = acvp("ML-DSA-sigVer-FIPS204", "expectedResults.json");
    let exp = expected_index(&e);
    let (mut accepted, mut refused) = (0, 0);
    for g in p.field("testGroups").arr() {
        let interface = g.field("signatureInterface").str();
        for t in g.field("tests").arr() {
            let tc = t.field("tcId").int();
            let want = exp[&(g.field("tgId").int(), tc)].field("testPassed").bool();
            let pk = t.hex("pk");
            let sig = t.hex("signature");
            let got = match PublicKey::from_bytes(&pk) {
                Err(_) => Err(cryptokit::Error::Invalid("pk")),
                Ok(public) => {
                    if interface == "external" {
                        let (msg, ctx) = (t.hex("message"), t.hex("context"));
                        if g.field("preHash").str() == "pure" {
                            public.verify(&msg, &ctx, &sig)
                        } else {
                            let ph = prehash_of(t.field("hashAlg").str());
                            public.verify_prehash(&msg, &ctx, ph, &sig)
                        }
                    } else if g.field("externalMu").bool() {
                        let mu: [u8; 64] = t.hex("mu").try_into().unwrap();
                        public.verify_mu(&mu, &sig)
                    } else {
                        public.verify_internal(&t.hex("message"), &sig)
                    }
                }
            };
            assert_eq!(got.is_ok(), want, "sigVer tc {tc} ({interface}): {got:?}");
            if want {
                accepted += 1;
            } else {
                refused += 1;
            }
        }
    }
    assert!(accepted >= 12 && refused >= 24, "{accepted} {refused}");
}

// ------------------------------------------------------------------------------------------------ Wycheproof

fn wycheproof(name: &str) -> Json {
    if let Ok(full) = std::env::var("TLSKIT_WYCHEPROOF_FULL") {
        let text = std::fs::read_to_string(format!("{full}/{name}.json")).unwrap();
        return json_support::parse(&text);
    }
    parse_file(&format!("tests/data/wycheproof_mldsa/{name}.json"))
}

#[test]
fn wycheproof_verify() {
    let mut seen_invalid = std::collections::BTreeSet::new();
    let mut total = 0;
    for ks in ["44", "65", "87"] {
        let f = wycheproof(&format!("mldsa_{ks}_verify_test"));
        for g in f.field("testGroups").arr() {
            let pk = g.hex("publicKey");
            for t in g.field("tests").arr() {
                let (msg, ctx, sig) = (
                    t.hex("msg"),
                    t.hex_opt("ctx").unwrap_or_default(),
                    t.hex("sig"),
                );
                let got = verify(&pk, &msg, &ctx, &sig);
                let tc = t.field("tcId").int();
                match t.field("result").str() {
                    "valid" => assert!(
                        got.is_ok(),
                        "ML-DSA-{ks} tc {tc} {}: {got:?}",
                        t.field("comment").str()
                    ),
                    "invalid" => {
                        assert!(
                            got.is_err(),
                            "ML-DSA-{ks} tc {tc} {}",
                            t.field("comment").str()
                        );
                        for fl in t.field("flags").arr() {
                            seen_invalid.insert(fl.str().to_owned());
                        }
                    }
                    other => panic!("result {other}"),
                }
                total += 1;
            }
        }
    }
    assert!(total >= 120, "{total}");
    for want in [
        "InfinityNormViolation",
        "InvalidHintsEncoding",
        "ModifiedSignature",
        "InvalidContext",
        "IncorrectPublicKeyLength",
        "IncorrectSignatureLength",
    ] {
        assert!(
            seen_invalid.contains(want),
            "no invalid case flagged {want} ran"
        );
    }
}

#[test]
fn wycheproof_sign_seed_and_noseed() {
    let mut signed = 0;
    let mut refused_keys = 0;
    for ks in ["44", "65", "87"] {
        let set = set_of(&format!("ML-DSA-{ks}"));
        for kind in ["sign_seed", "sign_noseed"] {
            let f = wycheproof(&format!("mldsa_{ks}_{kind}_test"));
            for g in f.field("testGroups").arr() {
                // The key: from the seed (32 octets: the type makes any other length unrepresentable, so a wrong-length
                // seed is refused before the call, as Wycheproof expects), or the expanded private key.
                let key = if kind == "sign_seed" {
                    let seed = g.hex("privateSeed");
                    let key = <[u8; 32]>::try_from(seed.as_slice())
                        .ok()
                        .map(|s| MlDsaKey::from_seed(set, &s));
                    if let Some(k) = &key {
                        assert_eq!(hex(k.public_key().as_bytes()), g.field("publicKey").str());
                    }
                    key
                } else {
                    MlDsaKey::from_private_key_bytes(set, &g.hex("privateKey")).ok()
                };
                for t in g.field("tests").arr() {
                    let tc = t.field("tcId").int();
                    let what = format!("ML-DSA-{ks} {kind} tc {tc}: {}", t.field("comment").str());
                    let msg = t.hex_opt("msg");
                    let ctx = t.hex_opt("ctx").unwrap_or_default();
                    let mu = t.hex_opt("mu");
                    let rnd: [u8; 32] = t
                        .hex_opt("rnd")
                        .map_or([0u8; 32], |r| r.try_into().unwrap());
                    let valid = t.field("result").str() == "valid";
                    let Some(key) = &key else {
                        assert!(!valid, "{what}: a valid case with a refused key");
                        refused_keys += 1;
                        continue;
                    };
                    if !valid {
                        // Invalid cases that reach a key: a context that is too long (nothing is signed).
                        if t.field("flags")
                            .arr()
                            .iter()
                            .any(|f| f.str() == "InvalidContext")
                        {
                            assert!(
                                key.sign_with_rnd(&msg.unwrap(), &ctx, &rnd).is_err(),
                                "{what}"
                            );
                            assert!(compute_mu(&key.public_key().tr(), &ctx, b"").is_err());
                            continue;
                        }
                        panic!("{what}: an invalid case with an accepted key");
                    }
                    let want = t.hex("sig");
                    let got = if let Some(msg) = &msg {
                        let sig = key.sign_with_rnd(msg, &ctx, &rnd).unwrap();
                        if let Some(mu) = &mu {
                            assert_eq!(
                                hex(&compute_mu(&key.public_key().tr(), &ctx, msg).unwrap()),
                                hex(mu),
                                "{what}: mu"
                            );
                        }
                        sig
                    } else {
                        // The `Internal` cases give only `mu`.
                        key.sign_mu(&mu.clone().unwrap().try_into().unwrap(), &rnd)
                            .unwrap()
                    };
                    assert_eq!(hex(&got), hex(&want), "{what}");
                    if let Some(mu) = &mu {
                        assert_eq!(
                            hex(&key.sign_mu(&mu.clone().try_into().unwrap(), &rnd).unwrap()),
                            hex(&want)
                        );
                    }
                    key.public_key()
                        .verify_mu(
                            &mu.map_or_else(
                                || {
                                    compute_mu(
                                        &key.public_key().tr(),
                                        &ctx,
                                        msg.as_deref().unwrap(),
                                    )
                                    .unwrap()
                                },
                                |m| m.try_into().unwrap(),
                            ),
                            &got,
                        )
                        .unwrap();
                    signed += 1;
                }
            }
        }
    }
    assert!(signed >= 100, "{signed}");
    assert!(refused_keys >= 6, "{refused_keys}");
}

// ------------------------------------------------------------------------------------------------ the API's own rules

fn key(set: ParameterSet) -> MlDsaKey {
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17).wrapping_add(set as u8);
    }
    MlDsaKey::from_seed(set, &seed)
}

const SETS: [ParameterSet; 3] = [
    ParameterSet::MlDsa44,
    ParameterSet::MlDsa65,
    ParameterSet::MlDsa87,
];

#[test]
fn sizes_are_table_2_and_keys_and_signatures_have_them() {
    for set in SETS {
        let k = key(set);
        assert_eq!(k.public_key().as_bytes().len(), set.public_key_len());
        assert_eq!(k.private_key_bytes().len(), set.private_key_len());
        let sig = k.sign_deterministic(b"m", b"").unwrap();
        assert_eq!(sig.len(), set.signature_len());
    }
    assert_eq!(
        (1312, 1952, 2592),
        (
            ParameterSet::MlDsa44.public_key_len(),
            ParameterSet::MlDsa65.public_key_len(),
            ParameterSet::MlDsa87.public_key_len()
        )
    );
    assert_eq!(
        (2560, 4032, 4896),
        (
            ParameterSet::MlDsa44.private_key_len(),
            ParameterSet::MlDsa65.private_key_len(),
            ParameterSet::MlDsa87.private_key_len()
        )
    );
    assert_eq!(
        (2420, 3309, 4627),
        (
            ParameterSet::MlDsa44.signature_len(),
            ParameterSet::MlDsa65.signature_len(),
            ParameterSet::MlDsa87.signature_len()
        )
    );
    assert_eq!(
        (17, 18, 19),
        (
            ParameterSet::MlDsa44.oid_arc(),
            ParameterSet::MlDsa65.oid_arc(),
            ParameterSet::MlDsa87.oid_arc()
        )
    );
}

#[test]
fn sign_and_verify_round_trip_deterministic_and_hedged() {
    for set in SETS {
        let k = key(set);
        let public = k.public_key();
        let det = k.sign_deterministic(b"hello", b"ctx").unwrap();
        public.verify(b"hello", b"ctx", &det).unwrap();
        // Deterministic means the same signature again.
        assert_eq!(det, k.sign_deterministic(b"hello", b"ctx").unwrap());
        // Hedged: the randomness enters, so a different rnd gives a different signature; both verify.
        let mut counter = 0u8;
        let mut rng = |out: &mut [u8]| -> cryptokit::Result<()> {
            counter += 1;
            out.fill(counter);
            Ok(())
        };
        let a = k.sign(b"hello", b"ctx", &mut rng).unwrap();
        let b = k.sign(b"hello", b"ctx", &mut rng).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, det);
        public.verify(b"hello", b"ctx", &a).unwrap();
        public.verify(b"hello", b"ctx", &b).unwrap();
        // The free function takes the set from the key's length.
        verify(public.as_bytes(), b"hello", b"ctx", &a).unwrap();
    }
}

#[test]
fn a_failing_random_source_is_an_error_and_no_key_or_signature() {
    let mut bad = |_: &mut [u8]| -> cryptokit::Result<()> { Err(cryptokit::Error::Invalid("rng")) };
    assert_eq!(
        MlDsaKey::generate(ParameterSet::MlDsa44, &mut bad).unwrap_err(),
        cryptokit::Error::Invalid("rng")
    );
    let k = key(ParameterSet::MlDsa44);
    assert_eq!(
        k.sign(b"m", b"", &mut bad).unwrap_err(),
        cryptokit::Error::Invalid("rng")
    );
    // generate draws exactly the 32 octets of the seed and gives the key of from_seed.
    let mut fill = |out: &mut [u8]| -> cryptokit::Result<()> {
        assert_eq!(out.len(), 32);
        out.fill(0x5a);
        Ok(())
    };
    let g = MlDsaKey::generate(ParameterSet::MlDsa65, &mut fill).unwrap();
    let f = MlDsaKey::from_seed(ParameterSet::MlDsa65, &[0x5a; 32]);
    assert_eq!(g.public_key(), f.public_key());
    assert_eq!(g.private_key_bytes(), f.private_key_bytes());
    assert_eq!(g.seed(), Some(&[0x5a; 32]));
}

#[test]
fn the_context_is_at_most_255_octets_and_is_part_of_the_signature() {
    for set in SETS {
        let k = key(set);
        let public = k.public_key();
        let ctx255 = vec![0xa5u8; 255];
        let ctx256 = vec![0xa5u8; 256];
        let sig = k.sign_deterministic(b"m", &ctx255).unwrap();
        public.verify(b"m", &ctx255, &sig).unwrap();
        assert_eq!(
            k.sign_deterministic(b"m", &ctx256).unwrap_err(),
            cryptokit::Error::TooLong("ML-DSA context string")
        );
        assert_eq!(
            public.verify(b"m", &ctx256, &sig).unwrap_err(),
            cryptokit::Error::TooLong("ML-DSA context string")
        );
        assert!(
            k.sign_prehash(b"m", &ctx256, PreHash::Sha512, &[0; 32])
                .is_err()
        );
        assert!(
            public
                .verify_prehash(b"m", &ctx256, PreHash::Sha512, &sig)
                .is_err()
        );
        assert!(compute_mu(&public.tr(), &ctx256, b"m").is_err());
        // The empty context and the one-octet context 0 are different contexts.
        let empty = k.sign_deterministic(b"m", b"").unwrap();
        public.verify(b"m", b"", &empty).unwrap();
        assert!(public.verify(b"m", &[0], &empty).is_err());
        assert!(public.verify(b"m", b"x", &sig).is_err());
        // `M' = 0 || len(ctx) || ctx || M`: a message that starts with the formatting octets does not collide.
        assert!(public.verify(&[0, 0, b'm'], b"", &empty).is_err());
    }
}

#[test]
fn every_modified_signature_octet_group_is_refused() {
    for set in SETS {
        let k = key(set);
        let public = k.public_key();
        let sig = k.sign_deterministic(b"tamper", b"").unwrap();
        public.verify(b"tamper", b"", &sig).unwrap();
        // One flipped bit in each region: c~, z, the hint positions, the hint counts.
        let p = match set {
            ParameterSet::MlDsa44 => (32, 4, 80, 4),
            ParameterSet::MlDsa65 => (48, 5, 55, 6),
            ParameterSet::MlDsa87 => (64, 7, 75, 8),
        };
        let z_len = set.signature_len() - p.0 - p.2 - p.3;
        let positions = [
            0,
            p.0 - 1,
            p.0,
            p.0 + z_len / 2,
            p.0 + z_len - 1,
            p.0 + z_len,
            set.signature_len() - 1,
        ];
        for &i in &positions {
            for bit in [0u8, 7] {
                let mut bad = sig.clone();
                bad[i] ^= 1 << bit;
                assert!(
                    public.verify(b"tamper", b"", &bad).is_err(),
                    "{set:?} octet {i} bit {bit}"
                );
            }
        }
        // Wrong lengths, including one octet short and long (section 3.6.2).
        assert_eq!(
            public.verify(b"tamper", b"", &sig[1..]).unwrap_err(),
            cryptokit::Error::Invalid("ML-DSA signature length")
        );
        let mut long = sig.clone();
        long.push(0);
        assert_eq!(
            public.verify(b"tamper", b"", &long).unwrap_err(),
            cryptokit::Error::Invalid("ML-DSA signature length")
        );
        assert!(public.verify(b"tamper", b"", &[]).is_err());
        assert!(public.verify(b"tampeR", b"", &sig).is_err());
        // The sibling parameter sets' sizes are not accepted for this key.
        let other = SETS.iter().find(|s| **s != set).unwrap();
        assert!(
            public
                .verify(b"tamper", b"", &vec![0u8; other.signature_len()])
                .is_err()
        );
    }
}

#[test]
fn public_keys_of_the_wrong_length_are_refused() {
    let k = key(ParameterSet::MlDsa65);
    let pk = k.public_key().as_bytes().to_vec();
    let sig = k.sign_deterministic(b"m", b"").unwrap();
    for bad in [
        &pk[1..],
        &[pk.clone(), vec![0]].concat()[..],
        &[][..],
        &vec![0u8; 1313][..],
    ] {
        assert_eq!(
            PublicKey::from_bytes(bad).unwrap_err(),
            cryptokit::Error::Invalid("ML-DSA public key length")
        );
        assert!(verify(bad, b"m", b"", &sig).is_err());
    }
    // A known set refuses a key of another set's length.
    assert!(PublicKey::from_bytes_for(ParameterSet::MlDsa87, &pk).is_err());
    PublicKey::from_bytes_for(ParameterSet::MlDsa65, &pk).unwrap();
    assert_eq!(
        PublicKey::from_bytes(&pk).unwrap().parameter_set(),
        ParameterSet::MlDsa65
    );
    // A signature from one key does not verify under another of the same set, nor under a key of another set.
    let k2 = key(ParameterSet::MlDsa87);
    assert!(k2.public_key().verify(b"m", b"", &sig).is_err());
    let k3 = MlDsaKey::from_seed(ParameterSet::MlDsa65, &[9; 32]);
    assert!(k3.public_key().verify(b"m", b"", &sig).is_err());
}

#[test]
fn hash_ml_dsa_is_separate_from_pure_and_has_the_oids_of_the_registry() {
    let k = key(ParameterSet::MlDsa87);
    let public = k.public_key();
    let all = [
        (PreHash::Sha224, 4),
        (PreHash::Sha256, 1),
        (PreHash::Sha384, 2),
        (PreHash::Sha512, 3),
        (PreHash::Sha512_224, 5),
        (PreHash::Sha512_256, 6),
        (PreHash::Sha3_224, 7),
        (PreHash::Sha3_256, 8),
        (PreHash::Sha3_384, 9),
        (PreHash::Sha3_512, 10),
        (PreHash::Shake128, 11),
        (PreHash::Shake256, 12),
    ];
    let mut sigs = Vec::new();
    for (ph, last) in all {
        // DER: tag 06, length 09, 60 86 48 01 65 03 04 02, then the last arc (FIPS 204 Algorithm 4 steps 12 to 18).
        assert_eq!(
            ph.der_oid()[..10],
            [6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2]
        );
        assert_eq!(ph.der_oid()[10], last);
        let sig = k.sign_prehash(b"abc", b"c", ph, &[0; 32]).unwrap();
        public.verify_prehash(b"abc", b"c", ph, &sig).unwrap();
        // Another pre-hash, the pure interface and another message are all refused.
        for (other, _) in all {
            if other != ph {
                assert!(
                    public.verify_prehash(b"abc", b"c", other, &sig).is_err(),
                    "{ph:?} as {other:?}"
                );
            }
        }
        assert!(public.verify(b"abc", b"c", &sig).is_err());
        assert!(public.verify_prehash(b"abd", b"c", ph, &sig).is_err());
        sigs.push(sig);
    }
    // SHA-256 and SHA-512/256 have the same digest length; their signatures still differ (different OID).
    assert_ne!(sigs[1], sigs[5]);
    assert!(PreHash::Sha512.is_strong_enough_for(ParameterSet::MlDsa87));
    assert!(!PreHash::Sha256.is_strong_enough_for(ParameterSet::MlDsa87));
    assert!(PreHash::Sha256.is_strong_enough_for(ParameterSet::MlDsa44));
    assert!(!PreHash::Sha224.is_strong_enough_for(ParameterSet::MlDsa44));
    assert!(PreHash::Sha384.is_strong_enough_for(ParameterSet::MlDsa65));
}

#[test]
fn external_mu_is_the_hash_of_tr_and_the_formatted_message() {
    use tlskit::sha3::shake256;
    for set in SETS {
        let k = key(set);
        let public = k.public_key();
        // tr = H(pk, 64) (Algorithm 6 step 9), mu = H(tr || 0 || len(ctx) || ctx || M, 64) (Algorithm 7 step 6).
        let mut tr = [0u8; 64];
        shake256(public.as_bytes(), &mut tr);
        assert_eq!(public.tr(), tr);
        let mut formatted = tr.to_vec();
        formatted.extend_from_slice(&[0, 3]);
        formatted.extend_from_slice(b"abc");
        formatted.extend_from_slice(b"message");
        let mut mu = [0u8; 64];
        shake256(&formatted, &mut mu);
        assert_eq!(compute_mu(&tr, b"abc", b"message").unwrap(), mu);
        let sig = k.sign_mu(&mu, &[0; 32]).unwrap();
        assert_eq!(sig, k.sign_deterministic(b"message", b"abc").unwrap());
        public.verify_mu(&mu, &sig).unwrap();
        public.verify(b"message", b"abc", &sig).unwrap();
        // The private key holds the same `tr`.
        assert_eq!(&k.private_key_bytes()[64..128], &tr[..]);
    }
}

#[test]
fn the_rejection_loop_has_a_bound_that_returns_an_error() {
    let k = key(ParameterSet::MlDsa44);
    // About four of five messages need more than one attempt (Table 1: 4.25 repetitions expected for ML-DSA-44).
    let mut found = None;
    for i in 0..64u8 {
        let m = [0u8, 0, i];
        if k.sign_internal_bounded(&m, &[0; 32], 1).is_err() {
            found = Some(m);
            break;
        }
    }
    let m = found.expect("a message that needs more than one attempt");
    assert_eq!(
        k.sign_internal_bounded(&m, &[0; 32], 1).unwrap_err(),
        cryptokit::Error::Invalid("ML-DSA signing attempt bound")
    );
    assert_eq!(
        k.sign_internal_bounded(&m, &[0; 32], 0).unwrap_err(),
        cryptokit::Error::Invalid("ML-DSA signing attempt bound")
    );
    let sig = k.sign_internal(&m, &[0; 32]).unwrap();
    assert_eq!(
        sig,
        k.sign_internal_bounded(&m, &[0; 32], MAX_SIGN_ATTEMPTS)
            .unwrap()
    );
    k.public_key().verify_internal(&m, &sig).unwrap();
    assert!(
        std::hint::black_box(MAX_SIGN_ATTEMPTS) >= 814,
        "Appendix C Table 3 minimum"
    );
}

#[test]
fn private_key_import_checks_everything_it_can() {
    for set in SETS {
        let k = key(set);
        let sk = k.private_key_bytes().to_vec();
        let back = MlDsaKey::from_private_key_bytes(set, &sk).unwrap();
        assert_eq!(back.public_key(), k.public_key());
        assert!(back.seed().is_none());
        assert_eq!(
            back.sign_deterministic(b"x", b"").unwrap(),
            k.sign_deterministic(b"x", b"").unwrap()
        );
        // Wrong length.
        assert!(MlDsaKey::from_private_key_bytes(set, &sk[1..]).is_err());
        assert!(MlDsaKey::from_private_key_bytes(set, &[sk.clone(), vec![0]].concat()).is_err());
        // rho (the public seed) changed: t no longer matches.
        let mut bad = sk.clone();
        bad[0] ^= 1;
        assert!(MlDsaKey::from_private_key_bytes(set, &bad).is_err());
        // tr changed.
        let mut bad = sk.clone();
        bad[64] ^= 1;
        assert!(MlDsaKey::from_private_key_bytes(set, &bad).is_err());
        // One octet inside s1, s2 and t0: either out of range or inconsistent.
        for at in [128, 128 + 32 * 3, set.private_key_len() - 1] {
            let mut bad = sk.clone();
            bad[at] ^= 0xff;
            assert!(
                MlDsaKey::from_private_key_bytes(set, &bad).is_err(),
                "{set:?} octet {at}"
            );
        }
        // K (octets 32..64) is only a signing seed: any value is a valid key (a different signing key).
        let mut other = sk.clone();
        other[32] ^= 1;
        let other = MlDsaKey::from_private_key_bytes(set, &other).unwrap();
        assert_ne!(
            other.sign_deterministic(b"x", b"").unwrap(),
            k.sign_deterministic(b"x", b"").unwrap()
        );
    }
}

#[test]
fn debug_prints_no_key_octet() {
    for set in SETS {
        let k = key(set);
        let text = format!("{k:?} {:?}", k.public_key());
        assert!(text.contains(set.name()));
        assert!(text.len() < 100, "{text}");
    }
}

/// A public key and a signature of the right lengths made of random, all-zero and all-one octets are refused without a
/// panic (the debug build checks every overflow): the decoders and the arithmetic see attacker-chosen values (a
/// coefficient of `z` at the edge of its range, `t1` at 1023, hint positions in any order).
#[test]
fn random_inputs_of_the_right_length_are_refused_without_a_panic() {
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let mut fill = |n: usize, mode: u8| -> Vec<u8> {
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                match mode {
                    0 => (x >> 24) as u8,
                    1 => 0x00,
                    _ => 0xff,
                }
            })
            .collect()
    };
    for set in SETS {
        let good = key(set);
        let sig = good.sign_deterministic(b"m", b"").unwrap();
        for mode in [0u8, 1, 2] {
            for _ in 0..if mode == 0 { 12 } else { 1 } {
                let pk = fill(set.public_key_len(), mode);
                let bad_sig = fill(set.signature_len(), mode);
                assert!(
                    verify(&pk, b"m", b"", &bad_sig).is_err(),
                    "{set:?} mode {mode}"
                );
                // A random key with a good signature, a good key with a random signature.
                assert!(verify(&pk, b"m", b"", &sig).is_err());
                assert!(good.public_key().verify(b"m", b"", &bad_sig).is_err());
                // A good signature whose z, hints or c-tilde are replaced by random octets in turn.
                for (from, to) in [
                    (0, 8),
                    (8, 200),
                    (set.signature_len() - 40, set.signature_len()),
                ] {
                    let mut mixed = sig.clone();
                    mixed[from..to].copy_from_slice(&fill(to - from, mode));
                    assert!(good.public_key().verify(b"m", b"", &mixed).is_err());
                }
            }
        }
        // A random expanded private key is refused by import (range or consistency), never accepted.
        for _ in 0..3 {
            let sk = fill(set.private_key_len(), 0);
            assert!(MlDsaKey::from_private_key_bytes(set, &sk).is_err());
        }
    }
}

// ------------------------------------------------------------------------------------------------ OpenSSL, one time

/// The one-time differential against OpenSSL 3.5.6 (`docs/notes/interop.md`, `docs/notes/oracles.md`): OpenSSL made
/// keys from seeds and signed (`genpkey -pkeyopt hexseed:`, `pkeyutl -sign -rawin`, deterministic and hedged, with
/// contexts of 0, 11 and 255 octets) into the directory `TLSKIT_MLDSA_INTEROP_DIR`; this test checks that the key
/// generation, the expanded private key, the deterministic signature and the hedged signature of OpenSSL agree with this
/// crate, and writes this crate's hedged signatures back for `openssl pkeyutl -verify`. A no-op unless the variable is set.
#[test]
fn openssl_agrees_on_keys_and_signatures_in_both_directions() {
    // Without the variable this is a no-op: the normal run has no OpenSSL (`docs/notes/interop.md` has the script).
    let Ok(dir) = std::env::var("TLSKIT_MLDSA_INTEROP_DIR") else {
        return;
    };
    let read = |name: String| {
        std::fs::read(format!("{dir}/{name}")).unwrap_or_else(|e| panic!("{name}: {e}"))
    };
    let mut n = 0;
    for (ks, set) in [
        ("44", ParameterSet::MlDsa44),
        ("65", ParameterSet::MlDsa65),
        ("87", ParameterSet::MlDsa87),
    ] {
        for i in 0..3 {
            let base = format!("{ks}_{i}");
            let seed: [u8; 32] = unhex(
                String::from_utf8(read(format!("{base}.hexseed")))
                    .unwrap()
                    .trim(),
            )
            .try_into()
            .unwrap();
            let key = MlDsaKey::from_seed(set, &seed);
            let spki = read(format!("{base}.spki.der"));
            assert_eq!(
                &spki[spki.len() - set.public_key_len()..],
                key.public_key().as_bytes(),
                "{base}: public key"
            );
            // The PKCS #8 OpenSSL wrote holds the seed and the expanded key (RFC 9881 section 6 "both"): ours is inside.
            let pkcs8 = read(format!("{base}.pkcs8.der"));
            assert!(
                pkcs8
                    .windows(key.private_key_bytes().len())
                    .any(|w| w == key.private_key_bytes()),
                "{base}: the expanded private key is not in OpenSSL's PKCS #8"
            );
            let (msg, ctx) = (read(format!("{base}.msg")), read(format!("{base}.ctx")));
            assert_eq!(
                key.sign_deterministic(&msg, &ctx).unwrap(),
                read(format!("{base}.sig_det")),
                "{base}: deterministic signature"
            );
            let hedged = read(format!("{base}.sig_hedged"));
            key.public_key().verify(&msg, &ctx, &hedged).unwrap();
            // The other direction: a hedged signature of this crate, written for `openssl pkeyutl -verify`.
            let mine = key
                .sign_with_rnd(&msg, &ctx, &[0x77 + i as u8; 32])
                .unwrap();
            std::fs::write(format!("{dir}/{base}.mine_hedged"), &mine).unwrap();
            let mut bad = mine.clone();
            bad[100] ^= 1;
            std::fs::write(format!("{dir}/{base}.mine_bad"), &bad).unwrap();
            n += 1;
        }
    }
    assert_eq!(n, 9);
    // A self-signed certificate made by `openssl req -x509` (ML-DSA-87): its signature is over the DER TBSCertificate with
    // the empty context (RFC 9881 section 3); and this crate's signature over the same TBS, for the script to put back
    // into the certificate and give to `openssl verify`.
    let seed: [u8; 32] = unhex(
        String::from_utf8(read("87_0.hexseed".into()))
            .unwrap()
            .trim(),
    )
    .try_into()
    .unwrap();
    let key = MlDsaKey::from_seed(ParameterSet::MlDsa87, &seed);
    let (cert, tbs) = (read("87_0.cert.der".into()), read("87_0.tbs".into()));
    let sig = &cert[cert.len() - ParameterSet::MlDsa87.signature_len()..];
    key.public_key()
        .verify(&tbs, b"", sig)
        .expect("OpenSSL's certificate signature");
    std::fs::write(
        format!("{dir}/87_0.tbs_sig"),
        key.sign_with_rnd(&tbs, b"", &[0x42; 32]).unwrap(),
    )
    .unwrap();
}

// ------------------------------------------------------------------------------------------------ sigverify

const ILLEGAL: Error = Error::Alert(Alert::IllegalParameter);
const DECRYPT: Error = Error::Alert(Alert::DecryptError);
const BAD_KEY: Error = Error::Alert(Alert::BadCertificate);

fn scheme_of(set: ParameterSet) -> SignatureScheme {
    match set {
        ParameterSet::MlDsa44 => sigverify::MLDSA44,
        ParameterSet::MlDsa65 => sigverify::MLDSA65,
        ParameterSet::MlDsa87 => sigverify::MLDSA87,
    }
}

#[test]
fn the_scheme_code_points_are_the_iana_values() {
    // IANA TLS SignatureScheme registry, `draft-ietf-tls-mldsa-06` (0x0904 to 0x0906).
    assert_eq!(sigverify::MLDSA44, SignatureScheme(0x0904));
    assert_eq!(sigverify::MLDSA65, SignatureScheme(0x0905));
    assert_eq!(sigverify::MLDSA87, SignatureScheme(0x0906));
    assert_eq!(SignatureScheme::MLDSA44, SignatureScheme(0x0904));
    assert_eq!(SignatureScheme::MLDSA65, SignatureScheme(0x0905));
    assert_eq!(SignatureScheme::MLDSA87, SignatureScheme(0x0906));
}

#[test]
fn a_certificate_verify_signature_is_pure_ml_dsa_with_the_empty_context() {
    let content = b"64 spaces, a context string, a zero octet and a transcript hash";
    for set in SETS {
        let k = key(set);
        let pk = k.public_key().as_bytes();
        let public = PublicKeyMaterial::MlDsa(pk);
        let sig = k.sign_deterministic(content, b"").unwrap();
        sigverify::verify(
            scheme_of(set),
            &public,
            content,
            &sig,
            ProtocolVersion::Tls13,
        )
        .unwrap();
        // The draft says the context MUST be empty: a signature under any other context is refused.
        let with_ctx = k
            .sign_deterministic(content, b"TLS 1.3, server CertificateVerify")
            .unwrap();
        assert_eq!(
            sigverify::verify(
                scheme_of(set),
                &public,
                content,
                &with_ctx,
                ProtocolVersion::Tls13
            ),
            Err(DECRYPT)
        );
        // HashML-DSA is not what the scheme names.
        let ph = k
            .sign_prehash(content, b"", tlskit::mldsa::PreHash::Sha512, &[0; 32])
            .unwrap();
        assert_eq!(
            sigverify::verify(
                scheme_of(set),
                &public,
                content,
                &ph,
                ProtocolVersion::Tls13
            ),
            Err(DECRYPT)
        );
        // A bad signature, a short one and another content are decrypt_error.
        let mut bad = sig.clone();
        bad[sig.len() / 2] ^= 1;
        assert_eq!(
            sigverify::verify(
                scheme_of(set),
                &public,
                content,
                &bad,
                ProtocolVersion::Tls13
            ),
            Err(DECRYPT)
        );
        assert_eq!(
            sigverify::verify(
                scheme_of(set),
                &public,
                content,
                &sig[1..],
                ProtocolVersion::Tls13
            ),
            Err(DECRYPT)
        );
        assert_eq!(
            sigverify::verify(
                scheme_of(set),
                &public,
                b"other",
                &sig,
                ProtocolVersion::Tls13
            ),
            Err(DECRYPT)
        );
    }
}

#[test]
fn the_scheme_must_fit_the_version_and_the_key() {
    let content = b"content";
    let k44 = key(ParameterSet::MlDsa44);
    let k87 = key(ParameterSet::MlDsa87);
    let sig44 = k44.sign_deterministic(content, b"").unwrap();
    let pk44 = PublicKeyMaterial::MlDsa(k44.public_key().as_bytes());
    let pk87 = PublicKeyMaterial::MlDsa(k87.public_key().as_bytes());
    // The draft is for TLS 1.3: TLS 1.2 and the legacy versions refuse the scheme before any key is looked at.
    for v in [
        ProtocolVersion::Tls12,
        ProtocolVersion::Tls11,
        ProtocolVersion::Tls10,
    ] {
        assert_eq!(
            sigverify::verify(sigverify::MLDSA44, &pk44, content, &sig44, v),
            Err(ILLEGAL),
            "{v:?}"
        );
    }
    // A key of another parameter set than the scheme names, as for a curve: illegal_parameter.
    assert_eq!(
        sigverify::verify(
            sigverify::MLDSA44,
            &pk87,
            content,
            &sig44,
            ProtocolVersion::Tls13
        ),
        Err(ILLEGAL)
    );
    assert_eq!(
        sigverify::verify(
            sigverify::MLDSA87,
            &pk44,
            content,
            &sig44,
            ProtocolVersion::Tls13
        ),
        Err(ILLEGAL)
    );
    // A key that is no ML-DSA key (no parameter set has this length) is a bad certificate.
    let pk = k44.public_key().as_bytes();
    for bad in [&pk[1..], &[pk.to_vec(), vec![0]].concat()[..], &[][..]] {
        assert_eq!(
            sigverify::verify(
                sigverify::MLDSA44,
                &PublicKeyMaterial::MlDsa(bad),
                content,
                &sig44,
                ProtocolVersion::Tls13
            ),
            Err(BAD_KEY)
        );
    }
    // An ML-DSA key with a classical scheme, and an EC or RSA key with the ML-DSA scheme, do not fit.
    assert_eq!(
        sigverify::verify(
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            &pk44,
            content,
            &sig44,
            ProtocolVersion::Tls13
        ),
        Err(ILLEGAL)
    );
    assert_eq!(
        sigverify::verify(
            SignatureScheme::RSA_PSS_RSAE_SHA256,
            &pk44,
            content,
            &sig44,
            ProtocolVersion::Tls13
        ),
        Err(ILLEGAL)
    );
    let ec = PublicKeyMaterial::Ec(&[4u8; 65]);
    assert_eq!(
        sigverify::verify(
            sigverify::MLDSA44,
            &ec,
            content,
            &sig44,
            ProtocolVersion::Tls13
        ),
        Err(ILLEGAL)
    );
    let rsa = PublicKeyMaterial::Rsa {
        modulus: &[1; 128],
        exponent: &[1, 0, 1],
    };
    assert_eq!(
        sigverify::verify(
            sigverify::MLDSA44,
            &rsa,
            content,
            &sig44,
            ProtocolVersion::Tls13
        ),
        Err(ILLEGAL)
    );
    // The three code points and nothing between: 0x0903 and 0x0907 are unknown schemes.
    for code in [0x0903u16, 0x0907] {
        assert_eq!(
            sigverify::verify(
                SignatureScheme(code),
                &pk44,
                content,
                &sig44,
                ProtocolVersion::Tls13
            ),
            Err(ILLEGAL)
        );
    }
}

// ------------------------------------------------------------------------------------------------ the review

/// The constant-time evidence is in three places that this file cannot run (`cargo test --lib` runs the unit tests, the
/// timing run is `#[ignore]`d); this test checks that each still exists and that the review note and the file inventory
/// carry the module, so that a deleted trace test or a dropped review row fails here (the pattern of
/// `groups::the_secret_paths_of_p521_and_ffdhe_have_their_unit_tests_and_review_rows`).
#[test]
fn the_constant_time_evidence_and_its_review_rows_exist() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |p: &str| {
        std::fs::read_to_string(root.join(p))
            .unwrap()
            .replace('\r', "")
    };
    // The primitive and its unit tests are cryptokit's, read from the copy this crate is built against; its review rows
    // and its leak row are in files the package does not carry, and its repository checks them. The timing run stays here.
    let prim = |p: &str| {
        std::fs::read_to_string(cryptokit_src::dir().join(p))
            .unwrap()
            .replace('\r', "")
    };
    let src = prim("src/mldsa.rs");
    for name in [
        "every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret",
        "the_recorder_sees_data_dependent_work_when_there_is_some",
        "decompose_matches_the_definition_for_every_input",
        "power2round_matches_the_definition_for_every_input",
        "reductions_stay_in_range",
        "mod_five_by_multiplication_is_exact",
        "wipe_zeroes_a_vector_and_a_vector_is_wiped_by_drop",
    ] {
        assert!(
            src.contains(&format!("fn {name}()")),
            "unit test {name} is gone"
        );
    }
    // The four checks of the rejection loop are all evaluated on every attempt: no `return` (and no `?`) between the first
    // norm step and the one decision, which is made from the three norms and the hint count together.
    let attempt = &src[src.find("fn attempt(").unwrap()..];
    let first = attempt.find("norm_max(").unwrap();
    let last = attempt.find("if attempt_rejected(").unwrap();
    assert!(
        !attempt[first..last].contains("return"),
        "an early exit between the norm checks"
    );
    assert!(
        !attempt[first..last].contains(")?"),
        "an early exit between the norm checks"
    );
    assert_eq!(attempt[first..last].matches("norm_max(").count(), 3);
    let ct = read("tests/constant_time.rs");
    assert!(ct.contains("fn measure_mldsa_sign_attempt_key_message_and_rnd_classes()"));
    assert!(read("docs/notes/constant-time.md").contains("## ML-DSA"));
}
