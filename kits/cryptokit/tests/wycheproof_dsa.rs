//! Project Wycheproof DSA verification, DER and P1363, for 2048/224 with SHA-224 and SHA-256, 2048/256 and 3072/256
//! with SHA-256: every case of every file. The digest is the caller's; the group parameters are the file's. The
//! `acceptable` class is the one `MissingZero` case, a DER signature whose INTEGER lacks its leading zero; it is refused,
//! like the ECDSA parser refuses it. Decisions and counts: `docs/notes/public_key.md`.
#![cfg(all(feature = "dsa", feature = "sha2"))]

#[path = "common/public_key_wycheproof.rs"]
mod wp;

use cryptokit::dsa::{Parameters, PublicKey, verify, verify_der};
use cryptokit::hash::Hash;
use cryptokit::sha2::{Sha224, Sha256};
use wp::{Case, judge, unhex};

fn digest(name: &str, msg: &[u8]) -> Vec<u8> {
    match name {
        "SHA-224" => Sha224::digest(msg).as_bytes().to_vec(),
        "SHA-256" => Sha256::digest(msg).as_bytes().to_vec(),
        other => panic!("unexpected hash {other}"),
    }
}

/// A signed integer in the file's hexadecimal: a leading `00` octet for a set top bit.
fn number(c: &Case<'_>, member: &str) -> Vec<u8> {
    let v = unhex(c.group.field("publicKey").field(member).str());
    let first = v.iter().position(|b| *b != 0).unwrap_or(v.len());
    v[first..].to_vec()
}

fn dsa(file: &str) {
    let p1363 = file.ends_with("_p1363_test");
    wp::run(file, |c: &Case<'_>| {
        let params = Parameters::new(&number(c, "p"), &number(c, "q"), &number(c, "g"))
            .map_err(|e| format!("group parameters refused: {e:?}"))?;
        let key = PublicKey::from_bytes(&params, &number(c, "y"))
            .map_err(|e| format!("group key refused: {e:?}"))?;
        let d = digest(c.group_str("sha"), &c.hex("msg"));
        let sig = c.hex("sig");
        let ok = if p1363 {
            verify(&key, &d, &sig).is_ok()
        } else {
            verify_der(&key, &d, &sig).is_ok()
        };
        // The one acceptable case, `MissingZero`, is refused by strict DER.
        judge(c, ok, Some(false))
    });
}

wp::files!(
    dsa,
    prefixes ["dsa_"],
    d2048_224_sha224_p1363 => "dsa_2048_224_sha224_p1363_test",
    d2048_224_sha224_der => "dsa_2048_224_sha224_test",
    d2048_224_sha256_p1363 => "dsa_2048_224_sha256_p1363_test",
    d2048_224_sha256_der => "dsa_2048_224_sha256_test",
    d2048_256_sha256_p1363 => "dsa_2048_256_sha256_p1363_test",
    d2048_256_sha256_der => "dsa_2048_256_sha256_test",
    d3072_256_sha256_p1363 => "dsa_3072_256_sha256_p1363_test",
    d3072_256_sha256_der => "dsa_3072_256_sha256_test",
);
