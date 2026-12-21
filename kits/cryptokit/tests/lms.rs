//! LM-OTS, LMS and HSS verification (RFC 8554, RFC 9858, NIST SP 800-208) against the published test vectors, NIST ACVP
//! verdicts, the parameter tables of the RFCs and hostile input.
//!
//! Evidence independent of `src/lms.rs`: the test cases of RFC 8554 Appendix F and RFC 9858 Appendix A and the NIST ACVP
//! `LMS-sigVer` vectors, all checked in under `tests/data/lms/` with their provenance (`README.md` there). The tables of
//! typecodes, `p` and `ls` are typed below from the RFC text, not taken from the module.

#![cfg(feature = "lms")]
#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::cast_possible_truncation,
    reason = "test code mirrors the notation of the RFCs"
)]

use cryptokit::Error;
use cryptokit::hash::Hash;
use cryptokit::lms::{
    self, HashFunction, HssPublicKey, LMOTS_PARAMS, LMS_PARAMS, LmsPublicKey, Verifier,
    lmots_params, lms_params,
};
use cryptokit::sha2::Sha256;
use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

// ---------------------------------------------------------------------------------------------------------------------
// data

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn rfc() -> HashMap<String, Vec<u8>> {
    include_str!("data/lms/rfc_vectors.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let (k, v) = l.split_once('\t').unwrap();
            (k.to_string(), unhex(v))
        })
        .collect()
}

/// A JSON value: only what the ACVP files use.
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
    fn get(&self, key: &str) -> &Json {
        match self {
            Json::Obj(members) => {
                &members
                    .iter()
                    .find(|(k, _)| k == key)
                    .unwrap_or_else(|| panic!("no {key}"))
                    .1
            }
            _ => panic!("not an object"),
        }
    }
    fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("not a string: {other:?}"),
        }
    }
    fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            other => panic!("not an array: {other:?}"),
        }
    }
    fn bool(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            other => panic!("not a bool: {other:?}"),
        }
    }
    fn num(&self) -> u64 {
        match self {
            Json::Num(n) => {
                assert!(*n >= 0.0 && n.fract() == 0.0);
                format!("{n}").parse().unwrap()
            }
            other => panic!("not a number: {other:?}"),
        }
    }
}

/// A small JSON reader (RFC 8259 without the escapes the ACVP files never use beyond `\"` and `\\`).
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
                let mut members = Vec::new();
                self.ws();
                if self.s[self.i] == b'}' {
                    self.i += 1;
                    return Json::Obj(members);
                }
                loop {
                    let k = self.string();
                    self.eat(b':');
                    let v = self.value();
                    members.push((k, v));
                    self.ws();
                    if self.s[self.i] == b',' {
                        self.i += 1;
                    } else {
                        self.eat(b'}');
                        return Json::Obj(members);
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.s[self.i] == b']' {
                    self.i += 1;
                    return Json::Arr(items);
                }
                loop {
                    items.push(self.value());
                    self.ws();
                    if self.s[self.i] == b',' {
                        self.i += 1;
                    } else {
                        self.eat(b']');
                        return Json::Arr(items);
                    }
                }
            }
            b'"' => Json::Str(self.string()),
            b't' => {
                assert!(self.s[self.i..].starts_with(b"true"));
                self.i += 4;
                Json::Bool(true)
            }
            b'f' => {
                assert!(self.s[self.i..].starts_with(b"false"));
                self.i += 5;
                Json::Bool(false)
            }
            b'n' => {
                assert!(self.s[self.i..].starts_with(b"null"));
                self.i += 4;
                Json::Null
            }
            _ => {
                let start = self.i;
                while self.i < self.s.len()
                    && matches!(
                        self.s[self.i],
                        b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                    )
                {
                    self.i += 1;
                }
                Json::Num(
                    std::str::from_utf8(&self.s[start..self.i])
                        .unwrap()
                        .parse()
                        .unwrap(),
                )
            }
        }
    }
    fn string(&mut self) -> String {
        self.ws();
        assert_eq!(self.s[self.i], b'"');
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let c = self.s[self.i];
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).unwrap(),
                b'\\' => {
                    let e = self.s[self.i];
                    self.i += 1;
                    out.push(match e {
                        b'"' | b'\\' | b'/' => e,
                        b'n' => b'\n',
                        b't' => b'\t',
                        b'r' => b'\r',
                        other => panic!("unsupported escape {}", other as char),
                    });
                }
                _ => out.push(c),
            }
        }
    }
}

fn parse_json(text: &str) -> Json {
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
    };
    let v = p.value();
    p.ws();
    assert_eq!(p.i, text.len(), "trailing data");
    v
}

// ---------------------------------------------------------------------------------------------------------------------
// the tables, typed from the RFC text

/// RFC 8554 Table 1 and RFC 9858 Table 1: (typecode, name, n, w, p, ls).
const OTS_TABLE: [(u32, &str, usize, u32, usize, u32); 16] = [
    (0x01, "LMOTS_SHA256_N32_W1", 32, 1, 265, 7),
    (0x02, "LMOTS_SHA256_N32_W2", 32, 2, 133, 6),
    (0x03, "LMOTS_SHA256_N32_W4", 32, 4, 67, 4),
    (0x04, "LMOTS_SHA256_N32_W8", 32, 8, 34, 0),
    (0x05, "LMOTS_SHA256_N24_W1", 24, 1, 200, 8),
    (0x06, "LMOTS_SHA256_N24_W2", 24, 2, 101, 6),
    (0x07, "LMOTS_SHA256_N24_W4", 24, 4, 51, 4),
    (0x08, "LMOTS_SHA256_N24_W8", 24, 8, 26, 0),
    (0x09, "LMOTS_SHAKE_N32_W1", 32, 1, 265, 7),
    (0x0A, "LMOTS_SHAKE_N32_W2", 32, 2, 133, 6),
    (0x0B, "LMOTS_SHAKE_N32_W4", 32, 4, 67, 4),
    (0x0C, "LMOTS_SHAKE_N32_W8", 32, 8, 34, 0),
    (0x0D, "LMOTS_SHAKE_N24_W1", 24, 1, 200, 8),
    (0x0E, "LMOTS_SHAKE_N24_W2", 24, 2, 101, 6),
    (0x0F, "LMOTS_SHAKE_N24_W4", 24, 4, 51, 4),
    (0x10, "LMOTS_SHAKE_N24_W8", 24, 8, 26, 0),
];

/// RFC 8554 Table 2 and RFC 9858 Table 2: (typecode, name, m, h).
const LMS_TABLE: [(u32, &str, usize, u32); 20] = [
    (0x05, "LMS_SHA256_M32_H5", 32, 5),
    (0x06, "LMS_SHA256_M32_H10", 32, 10),
    (0x07, "LMS_SHA256_M32_H15", 32, 15),
    (0x08, "LMS_SHA256_M32_H20", 32, 20),
    (0x09, "LMS_SHA256_M32_H25", 32, 25),
    (0x0A, "LMS_SHA256_M24_H5", 24, 5),
    (0x0B, "LMS_SHA256_M24_H10", 24, 10),
    (0x0C, "LMS_SHA256_M24_H15", 24, 15),
    (0x0D, "LMS_SHA256_M24_H20", 24, 20),
    (0x0E, "LMS_SHA256_M24_H25", 24, 25),
    (0x0F, "LMS_SHAKE_M32_H5", 32, 5),
    (0x10, "LMS_SHAKE_M32_H10", 32, 10),
    (0x11, "LMS_SHAKE_M32_H15", 32, 15),
    (0x12, "LMS_SHAKE_M32_H20", 32, 20),
    (0x13, "LMS_SHAKE_M32_H25", 32, 25),
    (0x14, "LMS_SHAKE_M24_H5", 24, 5),
    (0x15, "LMS_SHAKE_M24_H10", 24, 10),
    (0x16, "LMS_SHAKE_M24_H15", 24, 15),
    (0x17, "LMS_SHAKE_M24_H20", 24, 20),
    (0x18, "LMS_SHAKE_M24_H25", 24, 25),
];

#[test]
fn parameter_tables_match_the_rfc_tables() {
    assert_eq!(LMOTS_PARAMS.len(), OTS_TABLE.len());
    for (row, p) in OTS_TABLE.iter().zip(LMOTS_PARAMS.iter()) {
        assert_eq!((p.typecode, p.name, p.n, p.w, p.p, p.ls), *row, "{}", row.1);
        assert_eq!(lmots_params(row.0).unwrap(), p);
        // the signature length formula of RFC 8554 section 4.1: 4 + n (p + 1)
        assert_eq!(p.signature_len(), 4 + row.2 * (row.4 + 1));
    }
    // the four sig_len values RFC 8554 Table 1 prints
    for (code, len) in [(1, 8516), (2, 4292), (3, 2180), (4, 1124)] {
        assert_eq!(lmots_params(code).unwrap().signature_len(), len);
    }
    assert_eq!(LMS_PARAMS.len(), LMS_TABLE.len());
    for (row, p) in LMS_TABLE.iter().zip(LMS_PARAMS.iter()) {
        assert_eq!((p.typecode, p.name, p.m, p.h), *row, "{}", row.1);
        assert_eq!(lms_params(row.0).unwrap(), p);
    }
    // the hash functions: SHA-256 for typecodes 1..4 and LMS 5..9, SHA-256/192, SHAKE256/256, SHAKE256/192 in order
    for (i, p) in LMOTS_PARAMS.iter().enumerate() {
        let want = [
            HashFunction::Sha256,
            HashFunction::Sha256Trunc192,
            HashFunction::Shake256N32,
            HashFunction::Shake256N24,
        ][i / 4];
        assert_eq!(p.hash, want, "{}", p.name);
        assert_eq!(p.hash.output_len(), p.n);
    }
    for (i, p) in LMS_PARAMS.iter().enumerate() {
        let want = [
            HashFunction::Sha256,
            HashFunction::Sha256Trunc192,
            HashFunction::Shake256N32,
            HashFunction::Shake256N24,
        ][i / 5];
        assert_eq!(p.hash, want, "{}", p.name);
    }
    // unassigned typecodes (0, the gaps after the last assigned one, private use)
    for code in [0u32, 0x11, 0x19, 0x1234, 0xDDDD_DDDD, u32::MAX] {
        assert!(lmots_params(code).is_none(), "{code:#x}");
    }
    assert!(
        lmots_params(0).is_none()
            && lmots_params(0x11).is_none()
            && lmots_params(u32::MAX).is_none()
    );
    assert!(
        lms_params(0).is_none()
            && lms_params(4).is_none()
            && lms_params(0x19).is_none()
            && lms_params(u32::MAX).is_none()
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// RFC vectors

struct Case {
    name: &'static str,
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

fn rfc_cases() -> Vec<Case> {
    let v = rfc();
    let get = |k: &str| v.get(k).unwrap_or_else(|| panic!("missing {k}")).clone();
    let mut out = Vec::new();
    for (name, stem) in [
        ("RFC 8554 test case 1", "rfc8554_tc1"),
        ("RFC 8554 test case 2", "rfc8554_tc2"),
        ("RFC 9858 A.1 SHA-256/192 W8 H5", "rfc9858_a1"),
        ("RFC 9858 A.2 SHAKE256/192 W8 H5", "rfc9858_a2"),
        ("RFC 9858 A.3 SHAKE256/256 W8 H5", "rfc9858_a3"),
        ("RFC 9858 A.4 SHA-256/192 W4 H20", "rfc9858_a4"),
    ] {
        out.push(Case {
            name,
            public_key: get(&format!("{stem}_pub")),
            message: get(&format!("{stem}_msg")),
            signature: get(&format!("{stem}_sig")),
        });
    }
    out
}

#[test]
fn rfc8554_appendix_f_signatures_verify() {
    for c in rfc_cases().iter().take(2) {
        lms::verify(&c.public_key, &c.message, &c.signature)
            .unwrap_or_else(|e| panic!("{}: {e}", c.name));
        // two-level keys, both of RFC 8554's published HSS test cases
        assert_eq!(
            HssPublicKey::parse(&c.public_key).unwrap().levels(),
            2,
            "{}",
            c.name
        );
    }
}

#[test]
fn rfc9858_appendix_a_signatures_verify() {
    for c in rfc_cases().iter().skip(2) {
        lms::verify(&c.public_key, &c.message, &c.signature)
            .unwrap_or_else(|e| panic!("{}: {e}", c.name));
        let key = HssPublicKey::parse(&c.public_key).unwrap();
        assert_eq!(key.levels(), 1, "{}", c.name);
        // an HSS key of one level is an LMS key behind a count: the bare form verifies the same signature
        let bare_key = &c.public_key[4..];
        let bare_sig = &c.signature[4..];
        lms::verify_lms(bare_key, &c.message, bare_sig)
            .unwrap_or_else(|e| panic!("{} bare: {e}", c.name));
        assert_eq!(key.top().to_bytes(), bare_key, "{}", c.name);
        assert_eq!(key.to_bytes(), c.public_key, "{}", c.name);
    }
}

#[test]
fn parsed_public_keys_expose_their_parameter_sets_and_reencode() {
    let c = &rfc_cases()[2]; // A.1: LMS_SHA256_M24_H5 with LMOTS_SHA256_N24_W8
    let key = HssPublicKey::parse(&c.public_key).unwrap();
    assert_eq!(key.top().lms_params().name, "LMS_SHA256_M24_H5");
    assert_eq!(key.top().lmots_params().name, "LMOTS_SHA256_N24_W8");
    assert_eq!(
        key.top().id(),
        &unhex("202122232425262728292a2b2c2d2e2f")[..]
    );
    assert_eq!(
        key.top().root(),
        &unhex("2c571450aed99cfb4f4ac285da14882796618314508b12d2")[..]
    );
    let c = &rfc_cases()[3]; // A.2 SHAKE
    let key = HssPublicKey::parse(&c.public_key).unwrap();
    assert_eq!(key.top().lms_params().name, "LMS_SHAKE_M24_H5");
    assert_eq!(key.top().lmots_params().name, "LMOTS_SHAKE_N24_W8");
}

#[test]
fn rfc9802_appendix_a_hss_certificate_signature_verifies() {
    // the self-signed certificate of RFC 9802 Appendix A: HSS with one level, LMS_SHA256_M32_H5 and LMOTS_SHA256_N32_W8
    // (cut out of the RFC text, `tests/data/xmss/README.md`); the signed message is the tbsCertificate
    let data: HashMap<String, Vec<u8>> = include_str!("data/xmss/rfc9802_certs.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let (k, v) = l.split_once('\t').unwrap();
            (k.to_string(), unhex(v))
        })
        .collect();
    let (tbs, key, sig) = (&data["hss_tbs"], &data["hss_pub"], &data["hss_sig"]);
    let parsed = HssPublicKey::parse(key).unwrap();
    assert_eq!(parsed.levels(), 1);
    assert_eq!(parsed.top().lms_params().name, "LMS_SHA256_M32_H5");
    assert_eq!(parsed.top().lmots_params().name, "LMOTS_SHA256_N32_W8");
    assert_eq!(sig.len(), 1296);
    lms::verify(key, tbs, sig).unwrap();
    let mut other = tbs.clone();
    other[100] ^= 1;
    assert!(lms::verify(key, &other, sig).is_err());
}

// ---------------------------------------------------------------------------------------------------------------------
// ACVP

fn acvp_sigver(prompt: &str, expected: &str) -> usize {
    let prompt = parse_json(prompt);
    let expected = parse_json(expected);
    assert_eq!(prompt.get("algorithm").str(), "LMS");
    assert_eq!(prompt.get("mode").str(), "sigVer");
    let mut verdicts: HashMap<u64, bool> = HashMap::new();
    for g in expected.get("testGroups").arr() {
        for t in g.get("tests").arr() {
            verdicts.insert(t.get("tcId").num(), t.get("testPassed").bool());
        }
    }
    let (mut passed, mut failed) = (0, 0);
    let mut count = 0;
    for g in prompt.get("testGroups").arr() {
        let key = unhex(g.get("publicKey").str());
        let lms_name = g.get("lmsMode").str();
        let ots_name = g.get("lmOtsMode").str();
        let parsed = LmsPublicKey::parse(&key).unwrap();
        assert_eq!(parsed.lms_params().name, lms_name);
        assert_eq!(parsed.lmots_params().name, ots_name);
        for t in g.get("tests").arr() {
            let id = t.get("tcId").num();
            let msg = unhex(t.get("message").str());
            let sig = unhex(t.get("signature").str());
            let want = verdicts[&id];
            let got = lms::verify_lms(&key, &msg, &sig).is_ok();
            assert_eq!(got, want, "tcId {id} ({lms_name}, {ots_name})");
            if want {
                passed += 1;
            } else {
                failed += 1;
            }
            count += 1;
        }
    }
    // the vectors must contain both verdicts, or the test shows nothing
    assert!(
        passed > 0 && failed > 0,
        "{passed} passed and {failed} failed"
    );
    count
}

#[test]
fn acvp_lms_sigver_1_0_verdicts() {
    let n = acvp_sigver(
        include_str!("data/lms/acvp/sigver_1.0_prompt.json"),
        include_str!("data/lms/acvp/sigver_1.0_expected.json"),
    );
    assert!(n >= 8, "{n} tests");
}

#[test]
fn acvp_lms_sigver_sp800_208_verdicts() {
    let n = acvp_sigver(
        include_str!("data/lms/acvp/sigver_sp800-208_prompt.json"),
        include_str!("data/lms/acvp/sigver_sp800-208_expected.json"),
    );
    assert!(n >= 8);
}

// ---------------------------------------------------------------------------------------------------------------------
// structure, streaming, hostile input

#[test]
fn streaming_verifier_equals_the_one_shot_for_every_split() {
    for c in rfc_cases() {
        for step in [1usize, 3, 7, 64, 1000] {
            let mut v = Verifier::hss(&c.public_key, &c.signature).unwrap();
            for chunk in c.message.chunks(step) {
                v.update(chunk);
            }
            v.finish()
                .unwrap_or_else(|e| panic!("{} step {step}: {e}", c.name));
        }
        // an empty message update changes nothing, and a different message is refused
        let mut v = Verifier::hss(&c.public_key, &c.signature).unwrap();
        v.update(&[]);
        v.update(&c.message);
        v.finish().unwrap();
        let mut v = Verifier::hss(&c.public_key, &c.signature).unwrap();
        v.update(&c.message[..c.message.len() - 1]);
        assert!(v.finish().is_err(), "{}", c.name);
    }
}

#[test]
fn a_wrong_message_or_key_is_refused() {
    let cases = rfc_cases();
    for c in &cases {
        let mut msg = c.message.clone();
        msg[0] ^= 1;
        assert!(
            lms::verify(&c.public_key, &msg, &c.signature).is_err(),
            "{}",
            c.name
        );
        let mut longer = c.message.clone();
        longer.push(0);
        assert!(
            lms::verify(&c.public_key, &longer, &c.signature).is_err(),
            "{}",
            c.name
        );
        assert!(
            lms::verify(&c.public_key, &[], &c.signature).is_err(),
            "{}",
            c.name
        );
        // every octet of the root, the identifier and both typecodes of the key matters
        for i in 4..c.public_key.len() {
            let mut key = c.public_key.clone();
            key[i] ^= 0x01;
            assert!(
                lms::verify(&key, &c.message, &c.signature).is_err(),
                "{} key octet {i}",
                c.name
            );
        }
    }
    // a signature under another case's key
    assert!(lms::verify(&cases[0].public_key, &cases[0].message, &cases[1].signature).is_err());
    assert!(lms::verify(&cases[2].public_key, &cases[2].message, &cases[3].signature).is_err());
}

fn set_u32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

#[test]
fn structural_rules_refuse_what_the_standards_refuse() {
    let cases = rfc_cases();
    let one = &cases[2]; // L = 1: HSS key 4 + 52 octets, signature Nspk = 0
    let two = &cases[0]; // L = 2
    // the level count of the key against Nspk of the signature
    let mut key = one.public_key.clone();
    set_u32(&mut key, 0, 2);
    assert!(lms::verify(&key, &one.message, &one.signature).is_err());
    let mut sig = one.signature.clone();
    set_u32(&mut sig, 0, 1);
    assert!(lms::verify(&one.public_key, &one.message, &sig).is_err());
    let mut sig = two.signature.clone();
    set_u32(&mut sig, 0, 0);
    assert!(lms::verify(&two.public_key, &two.message, &sig).is_err());
    // L of 0 and of 9 are never valid; with Nspk + 1 = L the count alone must not make them acceptable
    for levels in [0u32, 9, 0x8000_0000, u32::MAX] {
        let mut key = one.public_key.clone();
        set_u32(&mut key, 0, levels);
        assert!(HssPublicKey::parse(&key).is_err(), "L = {levels}");
        let mut sig = one.signature.clone();
        set_u32(&mut sig, 0, levels.wrapping_sub(1));
        assert!(
            lms::verify(&key, &one.message, &sig).is_err(),
            "L = {levels}"
        );
    }
    // trailing octets and a missing octet, for the key and the signature
    let mut sig = one.signature.clone();
    sig.push(0);
    assert!(lms::verify(&one.public_key, &one.message, &sig).is_err());
    let mut key = one.public_key.clone();
    key.push(0);
    assert!(lms::verify(&key, &one.message, &one.signature).is_err());
    assert!(
        lms::verify(
            &one.public_key[..one.public_key.len() - 1],
            &one.message,
            &one.signature
        )
        .is_err()
    );
    assert!(
        lms::verify(
            &one.public_key,
            &one.message,
            &one.signature[..one.signature.len() - 1]
        )
        .is_err()
    );
    // the typecodes inside the signature must be the key's (A.1: q at 4, OTS type at 8, LMS type near the end)
    let m = lms_params(0x0A).unwrap().m; // 24
    let lms_type_at = one.signature.len() - 4 - 5 * m;
    for (at, value) in [
        (8usize, 0x07u32),
        (8, 0),
        (lms_type_at, 0x0B),
        (lms_type_at, 0),
        (lms_type_at, 0x0F),
    ] {
        let mut sig = one.signature.clone();
        set_u32(&mut sig, at, value);
        assert!(
            lms::verify(&one.public_key, &one.message, &sig).is_err(),
            "typecode {value:#x} at {at}"
        );
    }
    // q at or beyond 2^h is refused even though the rest is intact
    for q in [32u32, 33, 0x8000_0000, u32::MAX] {
        let mut sig = one.signature.clone();
        set_u32(&mut sig, 4, q);
        assert_eq!(
            lms::verify(&one.public_key, &one.message, &sig),
            Err(Error::Invalid("lms: leaf number outside the tree")),
            "q = {q}"
        );
    }
    // a different valid q does not verify either (the leaf is wrong)
    let mut sig = one.signature.clone();
    set_u32(&mut sig, 4, 4);
    assert!(lms::verify(&one.public_key, &one.message, &sig).is_err());
    // unassigned parameter set typecodes in the key: Unsupported, never a panic
    for at in [4usize + 4, 4 + 8 - 8] {
        for code in [0u32, 0x11, 0x19, 0xDDDD_DDDD, u32::MAX] {
            let mut key = one.public_key.clone();
            set_u32(&mut key, at, code);
            let err = lms::verify(&key, &one.message, &one.signature).unwrap_err();
            assert!(
                matches!(err, Error::Unsupported(_) | Error::Invalid(_)),
                "{err:?}"
            );
        }
    }
    // an LMS key with one hash function and an LM-OTS parameter set of another is refused (SP 800-208 section 4), at the
    // key, whatever the signature: a SHA-256 LMS tree (type 5, m = 32) with the SHAKE256/256 one-time set (0x0C, n = 32)
    let mismatch =
        Error::Invalid("lms: LMS and LM-OTS parameter sets use different hash functions");
    let mut key = cases[0].public_key.clone();
    set_u32(&mut key, 4 + 4, 0x0C);
    assert_eq!(
        lms::verify(&key, &cases[0].message, &cases[0].signature),
        Err(mismatch)
    );
    let mut bare = cases[0].public_key[4..].to_vec();
    set_u32(&mut bare, 4, 0x0C);
    assert_eq!(LmsPublicKey::parse(&bare).unwrap_err(), mismatch);
    // and the same octets that do not name the same hash function but the same size of one (N24 under M32) are refused
    let mut key = one.public_key.clone();
    set_u32(&mut key, 8, 0x04); // OTS SHA-256 N32 W8 under an LMS_SHA256_M24 tree
    assert!(matches!(
        lms::verify(&key, &one.message, &one.signature),
        Err(Error::Invalid(_))
    ));
    let mut key = one.public_key.clone();
    set_u32(&mut key, 4, 0x0F); // LMS_SHAKE_M32_H5 over N24 OTS
    assert!(lms::verify(&key, &one.message, &one.signature).is_err());
}

#[test]
fn an_hss_chain_that_changes_the_hash_function_between_levels_is_refused() {
    // Build a two-level chain from the two published level-0 / level-1 pieces of different hash functions is not possible
    // without a signer; instead change the typecodes of the second level's public key inside RFC 8554 test case 1 from
    // SHA-256 sets to SHAKE sets (types 5 -> 0x0F and 4 -> 0x0C): the structure is intact, only the hash differs.
    let c = &rfc_cases()[0];
    let sig = &c.signature;
    // Nspk (4) + level-0 LMS signature (4 + 1124 + 4 + 5 * 32 = 1292) = 1296: the next public key starts there
    let at = 4 + 4 + 1124 + 4 + 5 * 32;
    assert_eq!(&sig[at..at + 8], &[0, 0, 0, 5, 0, 0, 0, 4]);
    let mut mutated = sig.clone();
    set_u32(&mut mutated, at, 0x0F);
    set_u32(&mut mutated, at + 4, 0x0C);
    // the level-1 signature after it also has to name SHAKE sets, or it would be refused for that instead
    let lvl1 = at + 56;
    set_u32(&mut mutated, lvl1 + 4, 0x0C);
    let lms_at = mutated.len() - 4 - 5 * 32;
    set_u32(&mut mutated, lms_at, 0x0F);
    let err = lms::verify(&c.public_key, &c.message, &mutated).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Invalid("hss: levels use different hash functions")
        ),
        "{err:?}"
    );
}

#[test]
fn the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to() {
    // Test case A.1: an L=1 key. The candidate Kc from the signature, hashed as a leaf and combined with the path by
    // test code that calls only `sha2`, must give the root of the public key.
    let c = &rfc_cases()[2];
    let sig = &c.signature[4..]; // the bare LMS signature
    let q = u32::from_be_bytes(sig[..4].try_into().unwrap());
    assert_eq!(q, 5);
    let ots_len = lmots_params(8).unwrap().signature_len();
    let ots_sig = &sig[4..4 + ots_len];
    let path = &sig[8 + ots_len..];
    assert_eq!(path.len(), 5 * 24);
    let id: [u8; 16] = c.public_key[4 + 8..4 + 8 + 16].try_into().unwrap();
    let kc = lms::lmots_public_key_candidate(8, &id, q, &c.message, ots_sig).unwrap();
    assert_eq!(kc.len(), 24);
    let h24 = |parts: &[&[u8]]| {
        let mut h = Sha256::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().as_bytes()[..24].to_vec()
    };
    let mut node = 32 + q;
    let mut tmp = h24(&[&id, &node.to_be_bytes(), &[0x82, 0x82], &kc]);
    for sibling in path.chunks(24) {
        let parent = node / 2;
        tmp = if node % 2 == 1 {
            h24(&[&id, &parent.to_be_bytes(), &[0x83, 0x83], sibling, &tmp])
        } else {
            h24(&[&id, &parent.to_be_bytes(), &[0x83, 0x83], &tmp, sibling])
        };
        node = parent;
    }
    assert_eq!(node, 1);
    assert_eq!(tmp, &c.public_key[4 + 24..]);
    // the standalone one-time verification (q is whatever the key says, here the leaf): public key = type || I || q || K
    let mut ots_key = 8u32.to_be_bytes().to_vec();
    ots_key.extend_from_slice(&id);
    ots_key.extend_from_slice(&q.to_be_bytes());
    ots_key.extend_from_slice(&kc);
    lms::verify_lmots(&ots_key, &c.message, ots_sig).unwrap();
    let mut other = c.message.clone();
    other[3] ^= 0x10;
    assert!(lms::verify_lmots(&ots_key, &other, ots_sig).is_err());
    // wrong q in the key, wrong identifier, wrong typecode, wrong length
    let mut bad = ots_key.clone();
    bad[23] ^= 1;
    assert!(lms::verify_lmots(&bad, &c.message, ots_sig).is_err());
    let mut bad = ots_key.clone();
    bad[5] ^= 1;
    assert!(lms::verify_lmots(&bad, &c.message, ots_sig).is_err());
    assert!(lms::verify_lmots(&ots_key[..ots_key.len() - 1], &c.message, ots_sig).is_err());
    assert!(lms::verify_lmots(&ots_key, &c.message, &ots_sig[..ots_sig.len() - 1]).is_err());
    let mut bad = ots_sig.to_vec();
    bad[3] = 7;
    assert!(lms::verify_lmots(&ots_key, &c.message, &bad).is_err());
    assert!(lms::lmots_public_key_candidate(0, &id, q, &c.message, ots_sig).is_err());
    assert!(lms::lmots_public_key_candidate(8, &id, q, &c.message, &[]).is_err());
}

/// Run `f` and require that it returns without panicking.
fn no_panic<T>(what: &str, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| panic!("panic: {what}"))
}

#[test]
fn hostile_sweep_truncations_bit_flips_and_garbage_never_verify_and_never_panic() {
    for c in rfc_cases() {
        let sig = &c.signature;
        // every truncation near the ends and a stride through the middle
        let mut lengths: Vec<usize> = (0..48.min(sig.len())).collect();
        lengths.extend((48..sig.len()).step_by(401));
        lengths.extend(sig.len().saturating_sub(48)..sig.len());
        for len in lengths {
            let r = no_panic(&format!("{} truncated to {len}", c.name), || {
                lms::verify(&c.public_key, &c.message, &sig[..len])
            });
            assert!(r.is_err(), "{} truncated to {len} verified", c.name);
        }
        // the same for the public key
        for len in 0..c.public_key.len() {
            let r = no_panic("short key", || {
                lms::verify(&c.public_key[..len], &c.message, sig)
            });
            assert!(r.is_err(), "{} key truncated to {len}", c.name);
        }
        // one flipped bit in every octet of the first 48 and the last 48 octets, then a stride
        let mut positions: Vec<usize> = (0..48.min(sig.len())).collect();
        positions.extend(sig.len().saturating_sub(48)..sig.len());
        positions.extend((48..sig.len()).step_by(173));
        for (n, at) in positions.into_iter().enumerate() {
            let mut bad = sig.clone();
            bad[at] ^= 1 << (n % 8);
            let r = no_panic(&format!("{} flip at {at}", c.name), || {
                lms::verify(&c.public_key, &c.message, &bad)
            });
            assert!(r.is_err(), "{} bit flip at {at} verified", c.name);
        }
        // appended octets
        for extra in [1usize, 4, 32, 1000] {
            let mut bad = sig.clone();
            bad.extend(std::iter::repeat_n(0xA5, extra));
            assert!(
                no_panic("extended", || lms::verify(&c.public_key, &c.message, &bad)).is_err(),
                "{} extended by {extra}",
                c.name
            );
        }
    }
    // inputs that are not signatures at all
    let key = &rfc_cases()[2].public_key;
    for garbage in [
        vec![],
        vec![0u8; 3],
        vec![0u8; 4],
        vec![0xFF; 100],
        vec![0u8; 5000],
        vec![0xFF; 70_000],
    ] {
        assert!(no_panic("garbage signature", || lms::verify(key, b"m", &garbage)).is_err());
        assert!(no_panic("garbage key", || lms::verify(&garbage, b"m", &garbage)).is_err());
        assert!(no_panic("garbage bare", || lms::verify_lms(&garbage, b"m", &garbage)).is_err());
        assert!(
            no_panic("garbage ots", || lms::verify_lmots(
                &garbage, b"m", &garbage
            ))
            .is_err()
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// an independent one-time signature maker, for every LM-OTS parameter set and long messages

/// `H` of the parameter set, computed straight from `sha2` and `sha3`.
fn h_direct(function: HashFunction, parts: &[&[u8]]) -> Vec<u8> {
    let data: Vec<u8> = parts.concat();
    match function {
        HashFunction::Sha256 => Sha256::digest(&data).as_bytes().to_vec(),
        HashFunction::Sha256Trunc192 => Sha256::digest(&data).as_bytes()[..24].to_vec(),
        HashFunction::Shake256N32 => {
            let mut out = vec![0u8; 32];
            cryptokit::sha3::shake256(&data, &mut out);
            out
        }
        HashFunction::Shake256N24 => {
            let mut out = vec![0u8; 24];
            cryptokit::sha3::shake256(&data, &mut out);
            out
        }
    }
}

/// RFC 8554 Algorithms 1 and 3 written again here from the text, with `p`, `ls`, `w` from the typed table. Returns the
/// LM-OTS public key `type || I || q || K` and the signature `type || C || y[0..p]`.
fn ots_keygen_and_sign(
    row: (u32, &str, usize, u32, usize, u32),
    function: HashFunction,
    message: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let (code, _name, n, w, p, ls) = row;
    let id = [0x5Au8; 16];
    let q = 7u32;
    let max = (1u32 << w) - 1;
    let x: Vec<Vec<u8>> = (0..p)
        .map(|i| {
            h_direct(
                function,
                &[
                    &id,
                    &q.to_be_bytes(),
                    &(i as u16).to_be_bytes(),
                    &[0xFF],
                    &[0x42; 32][..n],
                ],
            )
        })
        .collect();
    let step = |i: usize, j: u32, tmp: &[u8]| {
        h_direct(
            function,
            &[
                &id,
                &q.to_be_bytes(),
                &(i as u16).to_be_bytes(),
                &[j as u8],
                tmp,
            ],
        )
    };
    // K = H(I || q || D_PBLC || y[0] || ... )
    let mut ys = Vec::new();
    for (i, xi) in x.iter().enumerate() {
        let mut tmp = xi.clone();
        for j in 0..max {
            tmp = step(i, j, &tmp);
        }
        ys.push(tmp);
    }
    let mut data: Vec<&[u8]> = vec![&id, &[0u8; 0]];
    let q_bytes = q.to_be_bytes();
    data[1] = &q_bytes;
    data.push(&[0x80, 0x80]);
    for y in &ys {
        data.push(y);
    }
    let k = h_direct(function, &data);
    let mut public = code.to_be_bytes().to_vec();
    public.extend_from_slice(&id);
    public.extend_from_slice(&q_bytes);
    public.extend_from_slice(&k);
    // the signature
    let c = h_direct(function, &[b"randomizer", &[n as u8]]);
    let qh = h_direct(function, &[&id, &q_bytes, &[0x81, 0x81], &c, message]);
    let coef = |s: &[u8], i: usize| -> u32 {
        let per = 8 / w as usize;
        let byte = s[i / per];
        u32::from(byte >> (8 - w as usize * (i % per + 1))) & max
    };
    let mut sum = 0u32;
    for i in 0..(n * 8 / w as usize) {
        sum += max - coef(&qh, i);
    }
    let mut full = qh.clone();
    full.extend_from_slice(&((sum << ls) as u16).to_be_bytes());
    let mut sig = code.to_be_bytes().to_vec();
    sig.extend_from_slice(&c);
    for (i, xi) in x.iter().enumerate() {
        let a = coef(&full, i);
        let mut tmp = xi.clone();
        for j in 0..a {
            tmp = step(i, j, &tmp);
        }
        sig.extend_from_slice(&tmp);
    }
    (public, sig)
}

#[test]
fn every_lm_ots_parameter_set_verifies_what_an_independent_maker_signs_including_long_messages() {
    let long: Vec<u8> = (0..700u32).map(|i| (i * 31 + 7) as u8).collect();
    for row in OTS_TABLE {
        let function = lmots_params(row.0).unwrap().hash;
        // one hash function per row of the typed table: the first four SHA-256, then SHA-256/192, SHAKE256/256, SHAKE256/192
        for message in [&b""[..], &b"abc"[..], &long[..]] {
            let (public, sig) = ots_keygen_and_sign(row, function, message);
            lms::verify_lmots(&public, message, &sig)
                .unwrap_or_else(|e| panic!("{} len {}: {e}", row.1, message.len()));
            let mut other = message.to_vec();
            other.push(1);
            assert!(
                lms::verify_lmots(&public, &other, &sig).is_err(),
                "{}",
                row.1
            );
        }
    }
}
