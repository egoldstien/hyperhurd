//! ML-KEM (FIPS 203) against NIST ACVP and Project Wycheproof vectors, the input checks of sections 7.2 and 7.3, implicit
//! rejection and the interface the TLS key schedule uses.
//!
//! The vectors are third-party data (provenance and licences: `tests/data/acvp/README.md`,
//! `tests/data/wycheproof_mlkem/README.md`, `docs/notes/oracles.md`) read by the small std-only JSON parser below.
//! Neither set was produced by this crate. Every assertion names the file and the case.

#![allow(
    clippy::pedantic,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::many_single_char_names
)]

use tlskit::mlkem::{
    DecapsulationKey, EncapsulationKey, MlKemError, ParameterSet, SEED_LEN, SHARED_SECRET_LEN,
    decapsulate, encapsulate, encapsulate_with_message, generate, generate_from_seed,
};
use tlskit::sha3::shake256;
use tlskit::tls::{Random, RandomError};

// ---- a minimal JSON reader (ASCII input, as the vector files are written) ----------------------------------------

#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(v) => v.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn str(&self, key: &str) -> &str {
        match self.get(key) {
            Some(Json::Str(s)) => s,
            other => panic!("field {key}: {other:?}"),
        }
    }
    fn opt_str(&self, key: &str) -> Option<&str> {
        match self.get(key) {
            Some(Json::Str(s)) => Some(s),
            _ => None,
        }
    }
    fn bool(&self, key: &str) -> bool {
        match self.get(key) {
            Some(Json::Bool(b)) => *b,
            other => panic!("field {key}: {other:?}"),
        }
    }
    fn num(&self, key: &str) -> u64 {
        match self.get(key) {
            Some(Json::Num(n)) => *n as u64,
            other => panic!("field {key}: {other:?}"),
        }
    }
    fn arr(&self, key: &str) -> &[Json] {
        match self.get(key) {
            Some(Json::Arr(a)) => a,
            other => panic!("field {key}: {other:?}"),
        }
    }
    fn hex(&self, key: &str) -> Vec<u8> {
        unhex(self.str(key))
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn eat(&mut self, c: u8) {
        self.ws();
        assert_eq!(self.s[self.i], c, "expected {} at {}", c as char, self.i);
        self.i += 1;
    }
    fn value(&mut self) -> Json {
        self.ws();
        match self.s[self.i] {
            b'{' => {
                self.i += 1;
                let mut v = Vec::new();
                self.ws();
                if self.s[self.i] == b'}' {
                    self.i += 1;
                    return Json::Obj(v);
                }
                loop {
                    self.ws();
                    let Json::Str(k) = self.value() else {
                        panic!("key")
                    };
                    self.eat(b':');
                    v.push((k, self.value()));
                    self.ws();
                    match self.s[self.i] {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Json::Obj(v);
                        }
                        c => panic!("object: {}", c as char),
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut v = Vec::new();
                self.ws();
                if self.s[self.i] == b']' {
                    self.i += 1;
                    return Json::Arr(v);
                }
                loop {
                    v.push(self.value());
                    self.ws();
                    match self.s[self.i] {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Json::Arr(v);
                        }
                        c => panic!("array: {}", c as char),
                    }
                }
            }
            b'"' => {
                self.i += 1;
                let mut out = String::new();
                loop {
                    let c = self.s[self.i];
                    self.i += 1;
                    match c {
                        b'"' => return Json::Str(out),
                        b'\\' => {
                            let e = self.s[self.i];
                            self.i += 1;
                            match e {
                                b'n' => out.push('\n'),
                                b't' => out.push('\t'),
                                b'r' => out.push('\r'),
                                b'b' | b'f' => {}
                                b'u' => {
                                    let h =
                                        std::str::from_utf8(&self.s[self.i..self.i + 4]).unwrap();
                                    self.i += 4;
                                    out.push(
                                        char::from_u32(u32::from_str_radix(h, 16).unwrap())
                                            .unwrap_or('?'),
                                    );
                                }
                                other => out.push(other as char),
                            }
                        }
                        c => out.push(c as char),
                    }
                }
            }
            b't' => {
                self.i += 4;
                Json::Bool(true)
            }
            b'f' => {
                self.i += 5;
                Json::Bool(false)
            }
            b'n' => {
                self.i += 4;
                Json::Null
            }
            _ => {
                let st = self.i;
                while self.i < self.s.len()
                    && matches!(
                        self.s[self.i],
                        b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
                    )
                {
                    self.i += 1;
                }
                Json::Num(
                    std::str::from_utf8(&self.s[st..self.i])
                        .unwrap()
                        .parse()
                        .unwrap(),
                )
            }
        }
    }
}

fn parse(text: &str) -> Json {
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
    };
    let v = p.value();
    p.ws();
    assert_eq!(p.i, text.len(), "trailing data");
    v
}

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd hex");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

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

fn wycheproof(n: u32, kind: &str) -> (String, Json) {
    let name = format!("mlkem_{n}_{kind}.json");
    let path = format!(
        "{}/tests/data/wycheproof_mlkem/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    (name, parse(&text))
}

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
    for g in v.arr("testGroups") {
        let p = params(g.str("parameterSet"));
        sets.insert(g.str("parameterSet").to_string());
        for t in g.arr("tests") {
            let d: [u8; 32] = t.hex("d").try_into().unwrap();
            let z: [u8; 32] = t.hex("z").try_into().unwrap();
            let (ek, dk) = generate_from_seed(p, &d, &z);
            let id = format!("keyGen {} tcId {}", p.name(), t.num("tcId"));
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
    for g in v.arr("testGroups") {
        if g.opt_str("function") != Some("encapsulation") {
            continue;
        }
        let p = params(g.str("parameterSet"));
        for t in g.arr("tests") {
            let id = format!("encapsulation {} tcId {}", p.name(), t.num("tcId"));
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
    for g in v.arr("testGroups") {
        if g.opt_str("function") != Some("decapsulation") {
            continue;
        }
        let p = params(g.str("parameterSet"));
        for t in g.arr("tests") {
            let id = format!("decapsulation {} tcId {}", p.name(), t.num("tcId"));
            let dk = DecapsulationKey::from_bytes(p, &t.hex("dk")).expect(&id);
            let c = t.hex("c");
            let k = decapsulate(&dk, &c).expect(&id);
            assert_eq!(
                hex(k.as_bytes()),
                hex(&t.hex("k")),
                "{id}: K ({})",
                t.str("reason")
            );
            if t.str("reason") == "modified ciphertext" {
                modified += 1;
                // The rejection value is J(z || c) with z the last 32 octets of dk, computed here from SHAKE256.
                let mut input = dk.as_bytes()[dk.as_bytes().len() - 32..].to_vec();
                input.extend_from_slice(&c);
                let mut j = [0u8; 32];
                shake256(&input, &mut j);
                assert_eq!(k.as_bytes(), &j, "{id}: implicit rejection value");
            } else {
                valid += 1;
                assert!(t.bool("testPassed"), "{id}");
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
    for g in v.arr("testGroups") {
        if g.opt_str("function") != Some("encapsulationKeyCheck") {
            continue;
        }
        let p = params(g.str("parameterSet"));
        for t in g.arr("tests") {
            let id = format!(
                "ekCheck {} tcId {} ({})",
                p.name(),
                t.num("tcId"),
                t.str("reason")
            );
            let r = EncapsulationKey::from_bytes(p, &t.hex("ek"));
            if t.bool("testPassed") {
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
    for g in v.arr("testGroups") {
        if g.opt_str("function") != Some("decapsulationKeyCheck") {
            continue;
        }
        let p = params(g.str("parameterSet"));
        for t in g.arr("tests") {
            let id = format!(
                "dkCheck {} tcId {} ({})",
                p.name(),
                t.num("tcId"),
                t.str("reason")
            );
            let r = DecapsulationKey::from_bytes(p, &t.hex("dk"));
            if t.bool("testPassed") {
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

/// Wycheproof key generation from a 64-octet seed.
#[test]
fn wycheproof_keygen_from_seed() {
    for n in [512, 768, 1024] {
        let (name, v) = wycheproof(n, "keygen_seed_test");
        let mut count = 0;
        for g in v.arr("testGroups") {
            let p = params(g.str("parameterSet"));
            for t in g.arr("tests") {
                let id = format!("{name} tcId {}", t.num("tcId"));
                let seed = t.hex("seed");
                assert_eq!(seed.len(), SEED_LEN, "{id}");
                let (ek, dk) = generate_from_seed(
                    p,
                    seed[..32].try_into().unwrap(),
                    seed[32..].try_into().unwrap(),
                );
                assert_eq!(hex(ek.as_bytes()), hex(&t.hex("ek")), "{id}: ek");
                assert_eq!(hex(dk.as_bytes()), hex(&t.hex("dk")), "{id}: dk");
                count += 1;
            }
        }
        assert_eq!(count, 4, "{name}");
    }
}

/// Wycheproof decapsulation from a seed (`MLKEMTest`): valid cases give `K`; a ciphertext of the wrong length is refused;
/// a seed of the wrong length cannot be expressed through [`generate_from_seed`] (arrays of 32), which is checked here
/// as a count, not by a call. The modified-ciphertext cases (`MalleableCiphertext`, `Strcmp`) must take the implicit
/// rejection path and give the published `K`.
#[test]
fn wycheproof_decapsulation_from_seed() {
    for n in [512, 768, 1024] {
        let (name, v) = wycheproof(n, "test");
        let (mut valid, mut bad_ct, mut bad_seed) = (0, 0, 0);
        for g in v.arr("testGroups") {
            let p = params(g.str("parameterSet"));
            for t in g.arr("tests") {
                let id = format!(
                    "{name} tcId {} {:?}",
                    t.num("tcId"),
                    t.opt_str("comment").unwrap_or("")
                );
                let seed = t.hex("seed");
                let c = t.hex("c");
                let valid_case = t.str("result") == "valid";
                if seed.len() != SEED_LEN {
                    assert!(!valid_case, "{id}");
                    bad_seed += 1;
                    continue;
                }
                let (ek, dk) = generate_from_seed(
                    p,
                    seed[..32].try_into().unwrap(),
                    seed[32..].try_into().unwrap(),
                );
                if let Some(e) = t.opt_str("ek").filter(|e| !e.is_empty()) {
                    assert_eq!(hex(ek.as_bytes()), e, "{id}: ek");
                }
                let r = decapsulate(&dk, &c);
                if valid_case {
                    let k = r.unwrap_or_else(|e| panic!("{id}: {e}"));
                    assert_eq!(hex(k.as_bytes()), hex(&t.hex("K")), "{id}: K");
                    valid += 1;
                } else {
                    assert_eq!(r.err(), Some(MlKemError::CiphertextLength), "{id}");
                    bad_ct += 1;
                }
            }
        }
        assert!(
            valid > 30 && bad_ct >= 8 && bad_seed >= 8,
            "{name}: {valid} {bad_ct} {bad_seed}"
        );
    }
}

/// Wycheproof encapsulation (`MLKEMEncapsTest`): valid keys give the published `(c, K)`; keys that are too short, too
/// long or not reduced are refused with the matching typed error.
#[test]
fn wycheproof_encapsulation_and_key_checks() {
    for n in [512, 768, 1024] {
        let (name, v) = wycheproof(n, "encaps_test");
        let (mut valid, mut overflow, mut short_long) = (0, 0, 0);
        for g in v.arr("testGroups") {
            let p = params(g.str("parameterSet"));
            for t in g.arr("tests") {
                let id = format!(
                    "{name} tcId {} {:?}",
                    t.num("tcId"),
                    t.opt_str("comment").unwrap_or("")
                );
                let ek = t.hex("ek");
                let r = EncapsulationKey::from_bytes(p, &ek);
                if t.str("result") == "valid" {
                    let ek = r.unwrap_or_else(|e| panic!("{id}: {e}"));
                    let m: [u8; 32] = t.hex("m").try_into().unwrap();
                    let (c, k) = encapsulate_with_message(&ek, &m);
                    assert_eq!(hex(&c), hex(&t.hex("c")), "{id}: c");
                    assert_eq!(hex(k.as_bytes()), hex(&t.hex("K")), "{id}: K");
                    valid += 1;
                } else if ek.len() == p.encapsulation_key_len() {
                    assert_eq!(r.unwrap_err(), MlKemError::EncapsulationKeyModulus, "{id}");
                    overflow += 1;
                } else {
                    assert_eq!(r.unwrap_err(), MlKemError::EncapsulationKeyLength, "{id}");
                    short_long += 1;
                }
            }
        }
        assert!(
            valid > 15 && overflow >= 8 && short_long >= 8,
            "{name}: {valid} {overflow} {short_long}"
        );
    }
}

/// Wycheproof semi-expanded decapsulation keys (`MLKEMDecapsValidationTest`): the key and ciphertext length checks, the
/// hash check, and the valid and `MalleableCiphertext` cases.
#[test]
fn wycheproof_semi_expanded_decapsulation_keys() {
    for n in [512, 768, 1024] {
        let (name, v) = wycheproof(n, "semi_expanded_decaps_test");
        let mut kinds = std::collections::BTreeMap::<String, usize>::new();
        for g in v.arr("testGroups") {
            let p = params(g.str("parameterSet"));
            for t in g.arr("tests") {
                let id = format!("{name} tcId {} {:?}", t.num("tcId"), t.str("comment"));
                let flags: Vec<&str> = t
                    .arr("flags")
                    .iter()
                    .map(|f| match f {
                        Json::Str(s) => s.as_str(),
                        _ => panic!(),
                    })
                    .collect();
                let dk = DecapsulationKey::from_bytes(p, &t.hex("dk"));
                let c = t.hex("c");
                let flag = flags.first().copied().unwrap_or("valid");
                *kinds.entry(flag.to_string()).or_default() += 1;
                match flag {
                    "IncorrectDecapsulationKeyLength" => {
                        assert_eq!(dk.err(), Some(MlKemError::DecapsulationKeyLength), "{id}");
                    }
                    "InvalidDecapsulationKey" => {
                        assert_eq!(dk.err(), Some(MlKemError::DecapsulationKeyHash), "{id}");
                    }
                    "IncorrectCiphertextLength" => {
                        let dk = dk.unwrap_or_else(|e| panic!("{id}: {e}"));
                        assert_eq!(
                            decapsulate(&dk, &c).err(),
                            Some(MlKemError::CiphertextLength),
                            "{id}"
                        );
                    }
                    _ => {
                        assert_eq!(t.str("result"), "valid", "{id}");
                        let dk = dk.unwrap_or_else(|e| panic!("{id}: {e}"));
                        let k = decapsulate(&dk, &c).unwrap_or_else(|e| panic!("{id}: {e}"));
                        assert_eq!(hex(k.as_bytes()), hex(&t.hex("K")), "{id}: K");
                    }
                }
            }
        }
        for want in [
            "valid",
            "IncorrectCiphertextLength",
            "IncorrectDecapsulationKeyLength",
            "InvalidDecapsulationKey",
            "MalleableCiphertext",
        ] {
            assert!(
                kinds.contains_key(want),
                "{name}: no {want} case: {kinds:?}"
            );
        }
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
    use tlskit::sha3::{sha3_256, sha3_512};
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
    let e: tlskit::Error = MlKemError::CiphertextLength.into();
    assert!(matches!(e, tlskit::Error::Invalid(_)));
    assert!(!MlKemError::EncapsulationKeyModulus.to_string().is_empty());
}

// ---- not built ---------------------------------------------------------------------------------------------------

/// The pure ML-KEM groups (`MLKEM512`, `MLKEM768`, `MLKEM1024`) and the RFC 10024 hybrids are in the TLS 1.3 key exchange
/// (`tests/tls13_mlkem.rs`, `docs/notes/tls-mlkem.md`): this former stub now pins the code points the engines use.
#[test]
fn tls13_mlkem_key_exchange_groups_are_not_built() {
    use tlskit::tls13::NamedGroup;
    assert_eq!(
        [
            NamedGroup::MLKEM512.0,
            NamedGroup::MLKEM768.0,
            NamedGroup::MLKEM1024.0,
            NamedGroup::SECP256R1_MLKEM768.0,
            NamedGroup::X25519_MLKEM768.0,
            NamedGroup::SECP384R1_MLKEM1024.0
        ],
        [0x0200, 0x0201, 0x0202, 0x11EB, 0x11EC, 0x11ED]
    );
}
