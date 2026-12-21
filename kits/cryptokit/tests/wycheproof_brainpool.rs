//! Project Wycheproof ECDSA and ECDH over the Brainpool curves (RFC 5639; feature `brainpool`): brainpoolP224r1,
//! P256r1, P320r1, P384r1 and P512r1. ECDSA: every case of every run file, DER and P1363 (the files pair each curve
//! with the SHA-2 and SHA-3 hashes of its size). ECDH: the files carry keys only as SPKI DER, read through a small DER
//! reader of the test; `invalid` keys must be refused, `valid` ones agree on the file's secret, and an `acceptable` key
//! (explicit parameters and the like) is refused or, if accepted, gives the file's secret.
#![cfg(all(feature = "brainpool", feature = "sha2", feature = "sha3"))]

#[path = "common/ec_wycheproof.rs"]
mod support;
#[path = "common/public_key_wycheproof.rs"]
mod wp;

use cryptokit::ecdsa::{
    bp224r1 as e224, bp256r1 as e256, bp320r1 as e320, bp384r1 as e384, bp512r1 as e512,
};
use cryptokit::{bp224r1, bp256r1, bp320r1, bp384r1, bp512r1};
use support::{digest, pad, spki_point};
use wp::{Case, Verdict, check, judge, unhex};

macro_rules! ecdsa_case {
    ($curve:ident, $ecdsa:ident, $c:expr, $p1363:expr) => {{
        let c: &Case<'_> = $c;
        let point = unhex(c.group.field("publicKey").field("uncompressed").str());
        let key = $curve::PublicKey::from_sec1_uncompressed(&point)
            .map_err(|e| format!("group key refused: {e:?}"))?;
        check(
            $curve::PublicKey::from_sec1(&key.to_sec1_compressed()) == Ok(key),
            "compressed round trip",
        )?;
        let d = digest(c.group_str("sha"), &c.hex("msg"));
        let sig = c.hex("sig");
        let ok = if $p1363 {
            $ecdsa::verify(&key, &d, &sig).is_ok()
        } else {
            $ecdsa::verify_der(&key, &d, &sig).is_ok()
        };
        judge(c, ok, None)
    }};
}

fn ecdsa_file(file: &str) {
    let p1363 = file.ends_with("_p1363_test");
    wp::run(file, |c| {
        match c.group.field("publicKey").field("curve").str() {
            "brainpoolP224r1" => ecdsa_case!(bp224r1, e224, c, p1363),
            "brainpoolP256r1" => ecdsa_case!(bp256r1, e256, c, p1363),
            "brainpoolP320r1" => ecdsa_case!(bp320r1, e320, c, p1363),
            "brainpoolP384r1" => ecdsa_case!(bp384r1, e384, c, p1363),
            "brainpoolP512r1" => ecdsa_case!(bp512r1, e512, c, p1363),
            other => Err(format!("curve {other}")),
        }
    });
}

/// `1.3.36.3.3.2.8.1.1.N` (RFC 5639 section 4): `N` is 5, 7, 9, 11 and 13 for the `r1` curves.
fn oid(n: u8) -> Vec<u8> {
    vec![0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, n]
}

macro_rules! ecdh_case {
    ($curve:ident, $n:literal, $c:expr) => {{
        let c: &Case<'_> = $c;
        let sk = $curve::SecretKey::from_bytes(&pad(c.hex("private"), $curve::SCALAR_LEN))
            .map_err(|e| format!("private key refused: {e:?}"))?;
        let peer = spki_point(&c.hex("public"), &oid($n))
            .map_err(str::to_owned)
            .and_then(|point| $curve::PublicKey::from_sec1(point).map_err(|e| format!("{e:?}")));
        match (c.verdict, peer) {
            (Verdict::Valid, Ok(peer)) => {
                let z = $curve::ecdh(&sk, &peer).map_err(|e| format!("ecdh: {e:?}"))?;
                check(
                    z.as_bytes()[..] == c.hex("shared")[..],
                    "wrong shared secret",
                )
            }
            (Verdict::Valid, Err(e)) => Err(format!("valid key refused: {e}")),
            (Verdict::Invalid, Ok(_)) => Err("invalid key accepted".to_owned()),
            (Verdict::Invalid | Verdict::Acceptable, Err(_)) => Ok(()),
            (Verdict::Acceptable, Ok(peer)) => {
                let z = $curve::ecdh(&sk, &peer).map_err(|e| format!("ecdh: {e:?}"))?;
                check(
                    z.as_bytes()[..] == c.hex("shared")[..],
                    "wrong shared secret",
                )
            }
        }
    }};
}

fn ecdh_file(file: &str) {
    wp::run(file, |c| match c.group_str("curve") {
        "brainpoolP224r1" => ecdh_case!(bp224r1, 5, c),
        "brainpoolP256r1" => ecdh_case!(bp256r1, 7, c),
        "brainpoolP320r1" => ecdh_case!(bp320r1, 9, c),
        "brainpoolP384r1" => ecdh_case!(bp384r1, 11, c),
        "brainpoolP512r1" => ecdh_case!(bp512r1, 13, c),
        other => Err(format!("curve {other}")),
    });
}

wp::files!(
    ecdsa_file,
    prefixes ["ecdsa_brainpool"],
    bp224_sha224_p1363 => "ecdsa_brainpoolP224r1_sha224_p1363_test",
    bp224_sha224_der => "ecdsa_brainpoolP224r1_sha224_test",
    bp224_sha3_224_der => "ecdsa_brainpoolP224r1_sha3_224_test",
    bp256_sha256_p1363 => "ecdsa_brainpoolP256r1_sha256_p1363_test",
    bp256_sha256_der => "ecdsa_brainpoolP256r1_sha256_test",
    bp256_sha3_256_der => "ecdsa_brainpoolP256r1_sha3_256_test",
    bp320_sha384_p1363 => "ecdsa_brainpoolP320r1_sha384_p1363_test",
    bp320_sha384_der => "ecdsa_brainpoolP320r1_sha384_test",
    bp320_sha3_384_der => "ecdsa_brainpoolP320r1_sha3_384_test",
    bp384_sha384_p1363 => "ecdsa_brainpoolP384r1_sha384_p1363_test",
    bp384_sha384_der => "ecdsa_brainpoolP384r1_sha384_test",
    bp384_sha3_384_der => "ecdsa_brainpoolP384r1_sha3_384_test",
    bp512_sha512_p1363 => "ecdsa_brainpoolP512r1_sha512_p1363_test",
    bp512_sha512_der => "ecdsa_brainpoolP512r1_sha512_test",
    bp512_sha3_512_der => "ecdsa_brainpoolP512r1_sha3_512_test",
);

mod ecdh {
    use super::*;
    wp::files!(
        ecdh_file,
        prefixes ["ecdh_brainpool"],
        ecdh_bp224 => "ecdh_brainpoolP224r1_test",
        ecdh_bp256 => "ecdh_brainpoolP256r1_test",
        ecdh_bp320 => "ecdh_brainpoolP320r1_test",
        ecdh_bp384 => "ecdh_brainpoolP384r1_test",
        ecdh_bp512 => "ecdh_brainpoolP512r1_test",
    );
}
