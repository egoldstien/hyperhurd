//! ML-KEM (FIPS 203) against NIST ACVP and Project Wycheproof vectors, the input checks of sections 7.2 and 7.3, implicit
//! rejection and the interface the TLS key schedule uses.
//!
//! The vectors are third-party data: NIST ACVP (`tests/data/acvp/README.md`) and Project Wycheproof, the upstream files
//! unchanged (`tests/data/wycheproof/`). Neither set was produced by this crate. Every assertion names the file and the
//! case.

#![cfg(feature = "mlkem")]
#![allow(
    clippy::pedantic,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::many_single_char_names
)]

use cryptokit::mlkem::{
    DecapsulationKey, EncapsulationKey, MlKemError, ParameterSet, SEED_LEN, SHARED_SECRET_LEN,
    decapsulate, encapsulate, encapsulate_with_message, generate, generate_from_seed,
};
use cryptokit::random::{Random, RandomError};
use cryptokit::sha3::shake256;

#[path = "common/json.rs"]
mod json;
#[path = "common/pq_wycheproof.rs"]
mod wp;

use json::{Json, parse};

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").unwrap();
        s
    })
}

fn params(name: &str) -> ParameterSet {
    match name {
        "ML-KEM-512" => ParameterSet::MlKem512,
        "ML-KEM-768" => ParameterSet::MlKem768,
        "ML-KEM-1024" => ParameterSet::MlKem1024,
        _ => panic!("parameter set {name}"),
    }
}

const ALL: [ParameterSet; 3] = [
    ParameterSet::MlKem512,
    ParameterSet::MlKem768,
    ParameterSet::MlKem1024,
];

const ACVP_KEYGEN: &str = include_str!("data/acvp/ML-KEM-keyGen-FIPS203.json");
const ACVP_ENCAP_DECAP: &str = include_str!("data/acvp/ML-KEM-encapDecap-FIPS203.json");

/// A random source that returns the given octets in order, then fails.
struct Script(Vec<u8>);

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

// ---- NIST ACVP -------------------------------------------------------------------------------------------------

/// ACVP keyGen: `(d, z)` gives exactly the published `ek` and `dk`, for all three parameter sets.
#[test]
fn acvp_keygen_matches_for_every_parameter_set() {
    let v = parse(ACVP_KEYGEN);
    let mut n = 0;
    let mut sets = std::collections::BTreeSet::new();
    for g in v.field("testGroups").arr() {
        let p = params(g.field("parameterSet").str());
        sets.insert(g.field("parameterSet").str().to_string());
        for t in g.field("tests").arr() {
            let d: [u8; 32] = t.hex("d").try_into().unwrap();
            let z: [u8; 32] = t.hex("z").try_into().unwrap();
            let (ek, dk) = generate_from_seed(p, &d, &z);
            let id = format!("keyGen {} tcId {}", p.name(), t.field("tcId").int());
            assert_eq!(hex(ek.as_bytes()), hex(&t.hex("ek")), "{id}: ek");
            assert_eq!(hex(dk.as_bytes()), hex(&t.hex("dk")), "{id}: dk");
            assert_eq!(dk.encapsulation_key(), ek, "{id}: the embedded key");
            n += 1;
        }
    }
    assert_eq!(sets.len(), 3);
    assert_eq!(n, 24);
}

/// ACVP encapsulation: `(ek, m)` gives the published `(c, K)`, and the published `dk` decapsulates our ciphertext to the
/// same `K`.
#[test]
fn acvp_encapsulation_matches_and_the_published_dk_decapsulates_it() {
    let v = parse(ACVP_ENCAP_DECAP);
    let mut n = 0;
    for g in v.field("testGroups").arr() {
        if g.get("function").map(Json::str) != Some("encapsulation") {
            continue;
        }
        let p = params(g.field("parameterSet").str());
        for t in g.field("tests").arr() {
            let id = format!("encapsulation {} tcId {}", p.name(), t.field("tcId").int());
            let ek = EncapsulationKey::from_bytes(p, &t.hex("ek")).expect(&id);
            let m: [u8; 32] = t.hex("m").try_into().unwrap();
            let (c, k) = encapsulate_with_message(&ek, &m);
            assert_eq!(hex(&c), hex(&t.hex("c")), "{id}: c");
            assert_eq!(hex(k.as_bytes()), hex(&t.hex("k")), "{id}: K");
            let dk = DecapsulationKey::from_bytes(p, &t.hex("dk")).expect(&id);
            assert_eq!(dk.encapsulation_key(), ek, "{id}: dk embeds ek");
            let back = decapsulate(&dk, &c).unwrap();
            assert_eq!(back.as_bytes(), k.as_bytes(), "{id}: round trip");
            n += 1;
        }
    }
    assert_eq!(n, 24);
}

/// ACVP decapsulation: `(dk, c)` gives the published `K`, including the cases whose ciphertext was modified (implicit
/// rejection: the published `K` is the pseudorandom `J(z || c)`).
#[test]
fn acvp_decapsulation_including_implicit_rejection() {
    let v = parse(ACVP_ENCAP_DECAP);
    let (mut valid, mut modified) = (0, 0);
    for g in v.field("testGroups").arr() {
        if g.get("function").map(Json::str) != Some("decapsulation") {
            continue;
        }
        let p = params(g.field("parameterSet").str());
        for t in g.field("tests").arr() {
            let id = format!("decapsulation {} tcId {}", p.name(), t.field("tcId").int());
            let dk = DecapsulationKey::from_bytes(p, &t.hex("dk")).expect(&id);
            let c = t.hex("c");
            let k = decapsulate(&dk, &c).expect(&id);
            assert_eq!(
                hex(k.as_bytes()),
                hex(&t.hex("k")),
                "{id}: K ({})",
                t.field("reason").str()
            );
            if t.field("reason").str() == "modified ciphertext" {
                modified += 1;
                // The rejection value is J(z || c) with z the last 32 octets of dk, computed here from SHAKE256.
                let mut input = dk.as_bytes()[dk.as_bytes().len() - 32..].to_vec();
                input.extend_from_slice(&c);
                let mut j = [0u8; 32];
                shake256(&input, &mut j);
                assert_eq!(k.as_bytes(), &j, "{id}: implicit rejection value");
            } else {
                valid += 1;
                assert!(t.field("testPassed").bool(), "{id}");
            }
        }
    }
    assert_eq!(valid + modified, 30);
    assert!(valid >= 3 && modified >= 3, "{valid} {modified}");
}

/// ACVP encapsulation key check (section 7.2 modulus check): accepted exactly when the vector says so.
#[test]
fn acvp_encapsulation_key_check() {
    let v = parse(ACVP_ENCAP_DECAP);
    let (mut yes, mut no) = (0, 0);
    for g in v.field("testGroups").arr() {
        if g.get("function").map(Json::str) != Some("encapsulationKeyCheck") {
            continue;
        }
        let p = params(g.field("parameterSet").str());
        for t in g.field("tests").arr() {
            let id = format!(
                "ekCheck {} tcId {} ({})",
                p.name(),
                t.field("tcId").int(),
                t.field("reason").str()
            );
            let r = EncapsulationKey::from_bytes(p, &t.hex("ek"));
            if t.field("testPassed").bool() {
                yes += 1;
                assert!(r.is_ok(), "{id}");
            } else {
                no += 1;
                assert_eq!(r.unwrap_err(), MlKemError::EncapsulationKeyModulus, "{id}");
            }
        }
    }
    assert!(yes >= 3 && no >= 3, "{yes} {no}");
}

/// ACVP decapsulation key check (section 7.3 hash check).
#[test]
fn acvp_decapsulation_key_check() {
    let v = parse(ACVP_ENCAP_DECAP);
    let (mut yes, mut no) = (0, 0);
    for g in v.field("testGroups").arr() {
        if g.get("function").map(Json::str) != Some("decapsulationKeyCheck") {
            continue;
        }
        let p = params(g.field("parameterSet").str());
        for t in g.field("tests").arr() {
            let id = format!(
                "dkCheck {} tcId {} ({})",
                p.name(),
                t.field("tcId").int(),
                t.field("reason").str()
            );
            let r = DecapsulationKey::from_bytes(p, &t.hex("dk"));
            if t.field("testPassed").bool() {
                yes += 1;
                assert!(r.is_ok(), "{id}");
            } else {
                no += 1;
                assert_eq!(r.err(), Some(MlKemError::DecapsulationKeyHash), "{id}");
            }
        }
    }
    assert!(yes >= 3 && no >= 3, "{yes} {no}");
}

// ---- Project Wycheproof ----------------------------------------------------------------------------------------
//
// The upstream files, unchanged, every case (`tests/common/pq_wycheproof.rs`); the counts are (valid, invalid).

/// Wycheproof key generation from a 64-octet seed.
#[test]
fn wycheproof_keygen_from_seed() {
    for n in [512, 768, 1024] {
        let name = format!("mlkem_{n}_keygen_seed_test");
        wp::run(&name, 100, 0, |g, t, valid, id| {
            assert!(valid, "{id}: every keygen case of these files is valid");
            let p = params(g.field("parameterSet").str());
            let seed: [u8; SEED_LEN] = t.hex("seed").try_into().unwrap();
            let (ek, dk) = generate_from_seed(
                p,
                seed[..32].try_into().unwrap(),
                seed[32..].try_into().unwrap(),
            );
            assert_eq!(hex(ek.as_bytes()), hex(&t.hex("ek")), "{id}: ek");
            assert_eq!(hex(dk.as_bytes()), hex(&t.hex("dk")), "{id}: dk");
        });
    }
}

/// Wycheproof decapsulation from a seed (`MLKEMTest`): valid cases give `K`, including the modified ciphertexts
/// (`MalleableCiphertext`, `Strcmp`) that take the implicit rejection path; a ciphertext of the wrong length is
/// refused. A seed of the wrong length cannot reach [`generate_from_seed`], which takes two arrays of 32 octets: the
/// case is refused by that conversion.
#[test]
fn wycheproof_decapsulation_from_seed() {
    for (n, valid_total, invalid_total) in [(512, 160, 40), (768, 161, 40), (1024, 162, 40)] {
        let name = format!("mlkem_{n}_test");
        wp::run(&name, valid_total, invalid_total, |g, t, valid, id| {
            let p = params(g.field("parameterSet").str());
            let seed = t.hex("seed");
            let Ok(seed) = <[u8; SEED_LEN]>::try_from(seed.as_slice()) else {
                assert!(!valid, "{id}: a valid case with a seed of the wrong length");
                return;
            };
            let c = t.hex("c");
            let (ek, dk) = generate_from_seed(
                p,
                seed[..32].try_into().unwrap(),
                seed[32..].try_into().unwrap(),
            );
            if let Some(e) = t.hex_opt("ek").filter(|e| !e.is_empty()) {
                assert_eq!(hex(ek.as_bytes()), hex(&e), "{id}: ek");
            }
            let r = decapsulate(&dk, &c);
            if valid {
                let k = r.unwrap_or_else(|e| panic!("{id}: {e}"));
                assert_eq!(hex(k.as_bytes()), hex(&t.hex("K")), "{id}: K");
            } else {
                assert_eq!(r.err(), Some(MlKemError::CiphertextLength), "{id}");
            }
        });
    }
}

/// Wycheproof encapsulation (`MLKEMEncapsTest`): valid keys give the published `(c, K)`; keys that are too short, too
/// long or not reduced are refused with the matching typed error.
#[test]
fn wycheproof_encapsulation_and_key_checks() {
    for (n, valid_total, invalid_total) in [(512, 133, 128), (768, 133, 132), (1024, 133, 136)] {
        let name = format!("mlkem_{n}_encaps_test");
        wp::run(&name, valid_total, invalid_total, |g, t, valid, id| {
            let p = params(g.field("parameterSet").str());
            let ek = t.hex("ek");
            let r = EncapsulationKey::from_bytes(p, &ek);
            if valid {
                let ek = r.unwrap_or_else(|e| panic!("{id}: {e}"));
                let m: [u8; 32] = t.hex("m").try_into().unwrap();
                let (c, k) = encapsulate_with_message(&ek, &m);
                assert_eq!(hex(&c), hex(&t.hex("c")), "{id}: c");
                assert_eq!(hex(k.as_bytes()), hex(&t.hex("K")), "{id}: K");
            } else if ek.len() == p.encapsulation_key_len() {
                assert_eq!(r.err(), Some(MlKemError::EncapsulationKeyModulus), "{id}");
            } else {
                assert_eq!(r.err(), Some(MlKemError::EncapsulationKeyLength), "{id}");
            }
        });
    }
}

/// Wycheproof semi-expanded decapsulation keys (`MLKEMDecapsValidationTest`): the key and ciphertext length checks, the
/// hash check, and the valid and `MalleableCiphertext` cases.
#[test]
fn wycheproof_semi_expanded_decapsulation_keys() {
    for n in [512, 768, 1024] {
        let name = format!("mlkem_{n}_semi_expanded_decaps_test");
        wp::run(&name, 3, 6, |g, t, valid, id| {
            let p = params(g.field("parameterSet").str());
            let dk = DecapsulationKey::from_bytes(p, &t.hex("dk"));
            let c = t.hex("c");
            if wp::flagged(t, "IncorrectDecapsulationKeyLength") {
                assert!(!valid, "{id}");
                assert_eq!(dk.err(), Some(MlKemError::DecapsulationKeyLength), "{id}");
            } else if wp::flagged(t, "InvalidDecapsulationKey") {
                assert!(!valid, "{id}");
                assert_eq!(dk.err(), Some(MlKemError::DecapsulationKeyHash), "{id}");
            } else if wp::flagged(t, "IncorrectCiphertextLength") {
                assert!(!valid, "{id}");
                let dk = dk.unwrap_or_else(|e| panic!("{id}: {e}"));
                assert_eq!(
                    decapsulate(&dk, &c).err(),
                    Some(MlKemError::CiphertextLength),
                    "{id}"
                );
            } else {
                assert!(valid, "{id}: an invalid case with no rule to refuse it by");
                let dk = dk.unwrap_or_else(|e| panic!("{id}: {e}"));
                let k = decapsulate(&dk, &c).unwrap_or_else(|e| panic!("{id}: {e}"));
                assert_eq!(hex(k.as_bytes()), hex(&t.hex("K")), "{id}: K");
            }
        });
    }
}

// ---- the interface ---------------------------------------------------------------------------------------------

/// The size of every object, from FIPS 203 Table 3, and the 32-octet shared secret.
#[test]
fn sizes_are_table_3() {
    let want = [(800, 1632, 768), (1184, 2400, 1088), (1568, 3168, 1568)];
    for (p, (ek, dk, c)) in ALL.iter().zip(want) {
        let (e, d) = generate_from_seed(*p, &[1; 32], &[2; 32]);
        assert_eq!(
            (e.as_bytes().len(), d.as_bytes().len()),
            (ek, dk),
            "{}",
            p.name()
        );
        let (ct, ss) = encapsulate_with_message(&e, &[3; 32]);
        assert_eq!(ct.len(), c, "{}", p.name());
        assert_eq!(ss.as_bytes().len(), SHARED_SECRET_LEN);
        assert_eq!(
            (
                p.encapsulation_key_len(),
                p.decapsulation_key_len(),
                p.ciphertext_len()
            ),
            (ek, dk, c)
        );
    }
}

/// `generate`, `encapsulate` and `decapsulate` with a caller supplied source: both sides agree, for every set, and the
/// source is consumed as the standard says (`d`, `z`, then `m`).
#[test]
fn round_trip_through_the_random_source_interface() {
    for p in ALL {
        let bytes: Vec<u8> = (0..96u8).collect();
        let mut rng = Script(bytes.clone());
        let (ek, dk) = generate(p, &mut rng).unwrap();
        let (ek2, dk2) = generate_from_seed(
            p,
            bytes[..32].try_into().unwrap(),
            bytes[32..64].try_into().unwrap(),
        );
        assert_eq!(ek, ek2);
        assert_eq!(dk.as_bytes(), dk2.as_bytes());
        let (c, k) = encapsulate(&ek, &mut rng).unwrap();
        let (c2, k2) = encapsulate_with_message(&ek, bytes[64..96].try_into().unwrap());
        assert_eq!((c.as_slice(), k.as_bytes()), (c2.as_slice(), k2.as_bytes()));
        assert_eq!(decapsulate(&dk, &c).unwrap().as_bytes(), k.as_bytes());
    }
}

/// A failing source gives `RandomSource` and no key or ciphertext (Algorithms 19 and 20 return `⊥`).
#[test]
fn a_failing_random_source_fails_closed() {
    for p in ALL {
        assert_eq!(
            generate(p, &mut Script(vec![0; 63])).err(),
            Some(MlKemError::RandomSource)
        );
        assert_eq!(
            generate(p, &mut Script(Vec::new())).err(),
            Some(MlKemError::RandomSource)
        );
        let (ek, _) = generate_from_seed(p, &[5; 32], &[6; 32]);
        assert_eq!(
            encapsulate(&ek, &mut Script(vec![0; 31])).err(),
            Some(MlKemError::RandomSource)
        );
    }
}

/// Section 7.2: the modulus check. A coefficient of 3329 (and every value up to 4095) is refused, 3328 is accepted, and
/// the check looks at every coefficient of every polynomial and not at the seed `rho` that follows them.
#[test]
fn encapsulation_key_modulus_check_boundary() {
    for p in ALL {
        let (ek, _) = generate_from_seed(p, &[9; 32], &[8; 32]);
        let good = ek.as_bytes().to_vec();
        let set = |bytes: &mut Vec<u8>, coeff: usize, v: u16| {
            // Two coefficients share three octets (ByteEncode12): coefficient 2j in the low 12 bits.
            let o = coeff / 2 * 3;
            if coeff % 2 == 0 {
                bytes[o] = (v & 0xff) as u8;
                bytes[o + 1] = (bytes[o + 1] & 0xf0) | (v >> 8) as u8;
            } else {
                bytes[o + 1] = (bytes[o + 1] & 0x0f) | ((v & 0xf) << 4) as u8;
                bytes[o + 2] = (v >> 4) as u8;
            }
        };
        for coeff in [0, 1, 255, 256, 256 * p.k() - 1] {
            let mut b = good.clone();
            set(&mut b, coeff, 3328);
            assert!(
                EncapsulationKey::from_bytes(p, &b).is_ok(),
                "{} 3328 at {coeff}",
                p.name()
            );
            for v in [3329, 3330, 4000, 4095] {
                let mut b = good.clone();
                set(&mut b, coeff, v);
                assert_eq!(
                    EncapsulationKey::from_bytes(p, &b).unwrap_err(),
                    MlKemError::EncapsulationKeyModulus,
                    "{} {v} at {coeff}",
                    p.name()
                );
            }
        }
        // rho is free: any 32 octets after the polynomials are accepted.
        let mut b = good.clone();
        for x in &mut b[384 * p.k()..] {
            *x = 0xff;
        }
        assert!(
            EncapsulationKey::from_bytes(p, &b).is_ok(),
            "{} rho 0xff",
            p.name()
        );
    }
}

/// Section 7.3: the hash check covers `ek` and `H(ek)` and nothing else: flipping any octet of either is refused,
/// flipping `dk_PKE` or `z` is not (the standard's check does not cover them).
#[test]
fn decapsulation_key_hash_check_covers_exactly_ek_and_h() {
    for p in ALL {
        let k = p.k();
        let (_, dk) = generate_from_seed(p, &[11; 32], &[12; 32]);
        let good = dk.as_bytes().to_vec();
        for pos in [
            384 * k,
            384 * k + 5,
            768 * k + 31,
            768 * k + 32,
            768 * k + 63,
        ] {
            let mut b = good.clone();
            b[pos] ^= 1;
            assert_eq!(
                DecapsulationKey::from_bytes(p, &b).err(),
                Some(MlKemError::DecapsulationKeyHash),
                "{} pos {pos}",
                p.name()
            );
        }
        for pos in [0, 384 * k - 1, 768 * k + 64, 768 * k + 95] {
            let mut b = good.clone();
            b[pos] ^= 1;
            assert!(
                DecapsulationKey::from_bytes(p, &b).is_ok(),
                "{} pos {pos}",
                p.name()
            );
        }
    }
}

/// Every length from 0 to a little over the largest object is handled without a panic, and only the right length is
/// accepted: the type checks of sections 7.2 and 7.3.
#[test]
fn every_input_length_is_checked_and_nothing_panics() {
    for p in ALL {
        let (ek, dk) = generate_from_seed(p, &[21; 32], &[22; 32]);
        let (c, _) = encapsulate_with_message(&ek, &[23; 32]);
        let longest = p.decapsulation_key_len() + 40;
        for len in 0..=longest {
            let buf = vec![0u8; len];
            let r = EncapsulationKey::from_bytes(p, &buf);
            if len == p.encapsulation_key_len() {
                assert!(r.is_ok(), "all-zero key of the right length: {}", p.name());
            } else {
                assert_eq!(r.unwrap_err(), MlKemError::EncapsulationKeyLength);
            }
            let r = DecapsulationKey::from_bytes(p, &buf);
            if len == p.decapsulation_key_len() {
                assert_eq!(
                    r.err(),
                    Some(MlKemError::DecapsulationKeyHash),
                    "zeros have the wrong hash"
                );
            } else {
                assert_eq!(r.err(), Some(MlKemError::DecapsulationKeyLength));
            }
            let r = decapsulate(&dk, &buf);
            if len == p.ciphertext_len() {
                assert!(r.is_ok());
            } else {
                assert_eq!(
                    r.err(),
                    Some(MlKemError::CiphertextLength),
                    "ciphertext length {len}"
                );
            }
        }
        assert_eq!(
            decapsulate(&dk, &c[..c.len() - 1]).err(),
            Some(MlKemError::CiphertextLength)
        );
        let mut long = c.clone();
        long.push(0);
        assert_eq!(
            decapsulate(&dk, &long).err(),
            Some(MlKemError::CiphertextLength)
        );
    }
}

/// Implicit rejection (Algorithm 18, lines 7 to 11): a wrong-but-well-sized ciphertext gives `J(z || c)`, never an
/// error, for a flip in every position class (the `u` part, the `v` part, the first and last octet); the result is
/// deterministic, differs from the real key, and changes with `z` and with `c`. `J` is computed here with SHAKE256.
#[test]
fn implicit_rejection_returns_j_of_z_and_c() {
    for p in ALL {
        let (ek, dk) = generate_from_seed(p, &[31; 32], &[32; 32]);
        let (c, k) = encapsulate_with_message(&ek, &[33; 32]);
        let z = dk.as_bytes()[dk.as_bytes().len() - 32..].to_vec();
        let u_len = c.len() - 32 * (if p == ParameterSet::MlKem1024 { 5 } else { 4 });
        for pos in [0, 1, u_len - 1, u_len, c.len() - 1] {
            let mut bad = c.clone();
            bad[pos] ^= 0x04;
            let out = decapsulate(&dk, &bad).unwrap();
            assert_ne!(out.as_bytes(), k.as_bytes());
            let mut j = [0u8; 32];
            let mut input = z.clone();
            input.extend_from_slice(&bad);
            shake256(&input, &mut j);
            assert_eq!(out.as_bytes(), &j, "{} pos {pos}", p.name());
            assert_eq!(
                decapsulate(&dk, &bad).unwrap().as_bytes(),
                out.as_bytes(),
                "deterministic"
            );
        }
        // A different z gives a different rejection value for the same ciphertext.
        let mut bad = c.clone();
        bad[0] ^= 1;
        let (_, dk_z2) = generate_from_seed(p, &[31; 32], &[99; 32]);
        assert_ne!(
            decapsulate(&dk, &bad).unwrap().as_bytes(),
            decapsulate(&dk_z2, &bad).unwrap().as_bytes()
        );
        // All-zero and all-ones ciphertexts of the right length are well formed for K-PKE and are rejected the same way.
        for fill in [0x00u8, 0xff] {
            let junk = vec![fill; p.ciphertext_len()];
            let mut input = z.clone();
            input.extend_from_slice(&junk);
            let mut j = [0u8; 32];
            shake256(&input, &mut j);
            assert_eq!(decapsulate(&dk, &junk).unwrap().as_bytes(), &j);
        }
    }
}

/// The shared secret is `K = G(m || H(ek))[..32]` (Algorithm 17): checked independently with SHA3-512 and SHA3-256,
/// for every set. This pins the hash inputs (`H(ek)` rather than `ek`, the order `m || h`) apart from the vectors.
#[test]
fn shared_secret_is_the_first_half_of_g_of_m_and_h_of_ek() {
    use cryptokit::sha3::{sha3_256, sha3_512};
    for p in ALL {
        let (ek, _) = generate_from_seed(p, &[41; 32], &[42; 32]);
        let m = [43u8; 32];
        let mut input = m.to_vec();
        input.extend_from_slice(&sha3_256(ek.as_bytes()));
        let g = sha3_512(&input);
        let (_, k) = encapsulate_with_message(&ek, &m);
        assert_eq!(&k.as_bytes()[..], &g[..32], "{}", p.name());
    }
}

/// The secret types print nothing of their contents; the public key prints its size only.
#[test]
fn debug_output_is_redacted() {
    let (ek, dk) = generate_from_seed(ParameterSet::MlKem768, &[51; 32], &[52; 32]);
    let (c, k) = encapsulate_with_message(&ek, &[53; 32]);
    for (what, s) in [
        ("dk", format!("{dk:?}")),
        ("shared", format!("{k:?}")),
        ("ek", format!("{ek:?}")),
    ] {
        assert!(s.len() < 60, "{what}: {s}");
        for needle in [
            hex(&dk.as_bytes()[..8]),
            hex(&k.as_bytes()[..8]),
            hex(&ek.as_bytes()[..8]),
            hex(&c[..8]),
        ] {
            assert!(!s.to_lowercase().contains(&needle), "{what}: {s}");
        }
    }
    let _ = c;
}

/// The error converts to the crate's `Error` without carrying input.
#[test]
fn errors_convert_to_the_crate_error() {
    let e: cryptokit::Error = MlKemError::CiphertextLength.into();
    assert!(matches!(e, cryptokit::Error::Invalid(_)));
    assert!(!MlKemError::EncapsulationKeyModulus.to_string().is_empty());
}
