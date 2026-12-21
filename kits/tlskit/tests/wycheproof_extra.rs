//! Project Wycheproof vectors that `tests/wycheproof.rs` does not carry (RSA PKCS#1 2048/SHA-384 and 4096/SHA-256, PSS
//! 4096/SHA-256, RSAES 3072, ECDSA P-384/SHA-512), from `tests/data/wycheproof_extra/` in a second, simpler line format.
//!
//! The vectors are third-party DATA transcribed once by a script kept outside the repository into
//! `tests/data/wycheproof_extra/*.txt` (provenance and the format are in `tests/data/wycheproof_extra/README.md`,
//! the decisions in `docs/notes/wycheproof.md`). This file reads them with `std` only. Every failure message names the source file and
//! the original `tcId`, so it can be looked up in the upstream JSON. A panic inside the code under test is caught and
//! reported as a failure of that case.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::similar_names
)]

mod common;

use common::{TestHasher, sha1, sha256, sha384, sha512};
use std::panic::{AssertUnwindSafe, catch_unwind};
use tlskit::ecdsa::{p256 as e256, p384 as e384};
use tlskit::rsa::{HashAlg, RsaPrivateKey, RsaPublicKey, RsaVerifyPolicy};
use tlskit::{p256, p384};

macro_rules! data {
    ($name:literal) => {
        (
            $name,
            include_str!(concat!("data/wycheproof_extra/", $name, ".txt")),
        )
    };
}

// ---------------------------------------------------------------------------------------------- reader

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Res {
    Valid,
    Invalid,
    Acceptable,
}

struct Case {
    id: u64,
    res: Res,
    flags: String,
    comment: String,
    fields: Vec<(String, String)>,
}

impl Case {
    fn s(&self, k: &str) -> &str {
        self.fields
            .iter()
            .find(|(n, _)| n == k)
            .unwrap_or_else(|| panic!("tcId {} has no field {k}", self.id))
            .1
            .as_str()
    }
    fn h(&self, k: &str) -> Vec<u8> {
        unhex(self.s(k))
    }
}

struct Group {
    params: Vec<(String, String)>,
    tests: Vec<Case>,
}

impl Group {
    fn s(&self, k: &str) -> &str {
        self.params
            .iter()
            .find(|(n, _)| n == k)
            .unwrap_or_else(|| panic!("group has no field {k}"))
            .1
            .as_str()
    }
    fn h(&self, k: &str) -> Vec<u8> {
        unhex(self.s(k))
    }
    fn n(&self, k: &str) -> usize {
        self.s(k).parse().unwrap()
    }
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn pairs(parts: std::str::Split<'_, char>) -> Vec<(String, String)> {
    parts
        .map(|p| {
            let (k, v) = p.split_once('=').expect("key=value");
            (k.to_string(), v.to_string())
        })
        .collect()
}

fn parse(text: &str) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    for line in text.lines() {
        let mut parts = line.split('\t');
        match parts.next().unwrap() {
            l if l.starts_with('#') => {}
            "G" => groups.push(Group {
                params: pairs(parts),
                tests: Vec::new(),
            }),
            "T" => {
                let mut f = pairs(parts);
                let mut take = |k: &str| {
                    let i = f.iter().position(|(n, _)| n == k).unwrap();
                    f.remove(i).1
                };
                let id = take("tcId").parse().unwrap();
                let res = match take("result").as_str() {
                    "valid" => Res::Valid,
                    "invalid" => Res::Invalid,
                    "acceptable" => Res::Acceptable,
                    r => panic!("result {r}"),
                };
                let flags = take("flags");
                let comment = take("comment");
                groups.last_mut().unwrap().tests.push(Case {
                    id,
                    res,
                    flags,
                    comment,
                    fields: f,
                });
            }
            other => panic!("line kind {other}"),
        }
    }
    groups
}

/// Runs `f` on every case. `Err(msg)` and panics are collected with the file and `tcId`; the run also fails if the
/// number of cases is not `expect` (a file read as empty must not pass).
fn each(
    (name, text): (&str, &str),
    expect: usize,
    mut f: impl FnMut(&Group, &Case) -> Result<(), String>,
) {
    let groups = parse(text);
    let mut n = 0;
    let mut bad: Vec<String> = Vec::new();
    for g in &groups {
        for c in &g.tests {
            n += 1;
            let r = catch_unwind(AssertUnwindSafe(|| f(g, c)))
                .unwrap_or_else(|_| Err("PANIC in the code under test".to_string()));
            if let Err(m) = r {
                bad.push(format!(
                    "{name} tcId {} [{}] ({}): {m}",
                    c.id, c.flags, c.comment
                ));
            }
        }
    }
    assert_eq!(n, expect, "{name}: number of cases run");
    assert!(
        bad.is_empty(),
        "{} of {n} cases failed in {name}:\n{}",
        bad.len(),
        bad.iter().take(12).cloned().collect::<Vec<_>>().join("\n")
    );
}

/// `valid` must be accepted, `invalid` refused; for `acceptable` the documented decision is `policy`.
fn judge(c: &Case, accepted: bool, policy: Option<bool>) -> Result<(), String> {
    let want = match c.res {
        Res::Valid => true,
        Res::Invalid => false,
        Res::Acceptable => {
            policy.unwrap_or_else(|| panic!("no policy for acceptable tcId {}", c.id))
        }
    };
    if accepted == want {
        Ok(())
    } else {
        Err(format!(
            "{:?}: tlskit {} (expected {})",
            c.res,
            if accepted { "accepted" } else { "refused" },
            if want { "accept" } else { "refuse" }
        ))
    }
}

fn expect_eq(what: &str, got: &[u8], want: &[u8]) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!(
            "{what} differs: got {}, want {}",
            common::hex(got),
            common::hex(want)
        ))
    }
}

fn ecdsa_run(src: (&str, &str), expect: usize, p1363: bool) {
    each(src, expect, |g, c| {
        let key = g.h("key");
        let digest = match g.s("sha") {
            "sha256" => sha256(&c.h("msg")),
            "sha384" => sha384(&c.h("msg")),
            "sha512" => sha512(&c.h("msg")),
            s => return Err(format!("hash {s}")),
        };
        let sig = c.h("sig");
        // No `acceptable` ECDSA case exists in this snapshot (checked by the policy: none is allowed to appear).
        let ok = match g.s("curve") {
            "secp256r1" => {
                let k = p256::PublicKey::from_sec1_uncompressed(&key)
                    .map_err(|e| format!("group key refused: {e:?}"))?;
                if p1363 {
                    e256::verify(&k, &digest, &sig).is_ok()
                } else {
                    e256::verify_der(&k, &digest, &sig).is_ok()
                }
            }
            "secp384r1" => {
                let k = p384::PublicKey::from_sec1_uncompressed(&key)
                    .map_err(|e| format!("group key refused: {e:?}"))?;
                if p1363 {
                    e384::verify(&k, &digest, &sig).is_ok()
                } else {
                    e384::verify_der(&k, &digest, &sig).is_ok()
                }
            }
            s => return Err(format!("curve {s}")),
        };
        judge(c, ok, None)
    });
}

fn alg_of(s: &str) -> HashAlg {
    match s {
        "sha1" => HashAlg::Sha1,
        "sha256" => HashAlg::Sha256,
        "sha384" => HashAlg::Sha384,
        "sha512" => HashAlg::Sha512,
        s => panic!("hash {s}"),
    }
}

fn digest_of(alg: HashAlg, msg: &[u8]) -> Vec<u8> {
    match alg {
        HashAlg::Sha1 => sha1(msg),
        HashAlg::Sha256 => sha256(msg),
        HashAlg::Sha384 => sha384(msg),
        HashAlg::Sha512 => sha512(msg),
    }
}

fn rsa_pkcs1_run(src: (&str, &str), expect: usize) {
    each(src, expect, |g, c| {
        let key =
            RsaPublicKey::from_be_bytes(&g.h("n"), &g.h("e")).map_err(|e| format!("key: {e:?}"))?;
        let alg = alg_of(g.s("sha"));
        let d = digest_of(alg, &c.h("msg"));
        let ok = key.verify_pkcs1_v15(alg, &d, &c.h("sig")).is_ok();
        // Policy for `acceptable` (MissingNull, DigestInfo without the NULL): refused. The expected encoding is
        // rebuilt and compared in full, so a BER-style DigestInfo is not accepted.
        judge(c, ok, Some(false))
    });
}

/// The same files under `RsaVerifyPolicy::AcceptMissingNullParameters`: the `acceptable` MissingNull case verifies.
fn rsa_pkcs1_run_accepting_missing_null(src: (&str, &str), expect: usize) {
    each(src, expect, |g, c| {
        let key =
            RsaPublicKey::from_be_bytes(&g.h("n"), &g.h("e")).map_err(|e| format!("key: {e:?}"))?;
        let alg = alg_of(g.s("sha"));
        let d = digest_of(alg, &c.h("msg"));
        let ok = key
            .verify_pkcs1_v15_with_policy(
                alg,
                &d,
                &c.h("sig"),
                RsaVerifyPolicy::AcceptMissingNullParameters,
            )
            .is_ok();
        judge(c, ok, Some(true))
    });
}

fn rsa_pss_run(src: (&str, &str), expect: usize) {
    each(src, expect, |g, c| {
        let key =
            RsaPublicKey::from_be_bytes(&g.h("n"), &g.h("e")).map_err(|e| format!("key: {e:?}"))?;
        let alg = alg_of(g.s("sha"));
        let mgf = alg_of(g.s("mgfSha"));
        let d = digest_of(alg, &c.h("msg"));
        let ok = key
            .verify_pss(&TestHasher, alg, mgf, g.n("sLen"), &d, &c.h("sig"))
            .is_ok();
        judge(c, ok, None)
    });
}

#[test]
fn ecdsa_p384_sha512_der() {
    ecdsa_run(data!("ecdsa_secp384r1_sha512_test"), 364, false);
}
#[test]
fn rsa_pkcs1_v15_2048_sha384() {
    rsa_pkcs1_run(data!("rsa_signature_2048_sha384_test"), 258);
}
#[test]
fn rsa_pkcs1_v15_2048_sha384_accepting_missing_null() {
    rsa_pkcs1_run_accepting_missing_null(data!("rsa_signature_2048_sha384_test"), 258);
}
#[test]
fn rsa_pkcs1_v15_4096_sha256_accepting_missing_null() {
    rsa_pkcs1_run_accepting_missing_null(data!("rsa_signature_4096_sha256_test"), 258);
}
#[test]
fn rsa_pkcs1_v15_4096_sha256() {
    rsa_pkcs1_run(data!("rsa_signature_4096_sha256_test"), 258);
}
#[test]
fn rsa_pss_4096_sha256_mgf1_32() {
    rsa_pss_run(data!("rsa_pss_4096_sha256_mgf1_32_test"), 108);
}

#[test]
fn rsa_pkcs1_v15_decrypt_3072() {
    rsa_decrypt_run(data!("rsa_pkcs1_3072_test"), 67);
}

fn rsa_decrypt_run(src: (&str, &str), expect: usize) {
    each(src, expect, |g, c| {
        let key = RsaPrivateKey::from_be_bytes(&g.h("n"), &g.h("e"), &g.h("d"))
            .map_err(|e| format!("key: {e:?}"))?;
        let (msg, ct) = (c.h("msg"), c.h("ct"));
        let r = key.decrypt_pkcs1_v15(&ct);
        judge(c, r.is_ok(), None)?;
        if let Ok(m) = &r {
            expect_eq("message", m, &msg)?;
        }
        // The fixed-length form (the one the TLS 1.2 engine must use) returns the message for a valid block of the
        // expected length, and the fallback for everything else.
        let fallback = vec![0xa5u8; msg.len().max(1)];
        let f = key.decrypt_pkcs1_v15_fixed(&ct, &fallback);
        if c.res == Res::Valid && !msg.is_empty() {
            expect_eq("fixed(valid)", &f, &msg)?;
        }
        if c.res == Res::Invalid {
            let fb = vec![0x5au8; 16];
            let f = key.decrypt_pkcs1_v15_fixed(&ct, &fb);
            expect_eq("fixed(invalid) is the fallback", &f, &fb)?;
        }
        Ok(())
    });
}
