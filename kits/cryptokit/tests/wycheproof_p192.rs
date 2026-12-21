//! Project Wycheproof ECDSA over P-192 (secp192r1, legacy; feature `ecc-p192`): every case of both run files, DER and
//! P1363, with SHA-256. P-192 has no ECDH file with raw points, and the crate runs no SPKI-only file for it.
#![cfg(all(feature = "ecc-p192", feature = "sha2", feature = "sha3"))]

#[path = "common/ec_wycheproof.rs"]
mod support;
#[path = "common/public_key_wycheproof.rs"]
mod wp;

use cryptokit::ecdsa::p192 as ecdsa;
use cryptokit::p192;
use support::digest;
use wp::{Case, check, judge, unhex};

fn ecdsa_file(file: &str) {
    let p1363 = file.ends_with("_p1363_test");
    wp::run(file, |c| {
        let c: &Case<'_> = c;
        check(
            c.group.field("publicKey").field("curve").str() == "secp192r1",
            "curve",
        )?;
        let point = unhex(c.group.field("publicKey").field("uncompressed").str());
        let key = p192::PublicKey::from_sec1_uncompressed(&point)
            .map_err(|e| format!("group key refused: {e:?}"))?;
        check(
            p192::PublicKey::from_sec1(&key.to_sec1_compressed()) == Ok(key),
            "compressed round trip",
        )?;
        let d = digest(c.group_str("sha"), &c.hex("msg"));
        let sig = c.hex("sig");
        let ok = if p1363 {
            ecdsa::verify(&key, &d, &sig).is_ok()
        } else {
            ecdsa::verify_der(&key, &d, &sig).is_ok()
        };
        judge(c, ok, None)
    });
}

wp::files!(
    ecdsa_file,
    prefixes ["ecdsa_secp192r1"],
    p192_sha256_p1363 => "ecdsa_secp192r1_sha256_p1363_test",
    p192_sha256_der => "ecdsa_secp192r1_sha256_test",
);
