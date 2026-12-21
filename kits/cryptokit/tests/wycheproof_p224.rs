//! Project Wycheproof ECDSA and ECDH over P-224 (secp224r1). ECDSA: every case of every run file, DER and P1363, over
//! the digests the files name (SHA-224, SHA-256, SHA-512, SHA3 and SHAKE128). ECDH: the raw SEC1 point file, where the one
//! kind of `acceptable` case (a compressed point) is refused by the uncompressed parser and accepted by `from_sec1`
//! with the file's shared secret (P-224 has `p = 1 mod 4`, so this runs the Tonelli-Shanks root); and the SPKI file,
//! read through a small DER reader of the test.
#![cfg(all(feature = "ecc", feature = "sha2", feature = "sha3"))]

#[path = "common/ec_wycheproof.rs"]
mod support;
#[path = "common/public_key_wycheproof.rs"]
mod wp;

use cryptokit::ecdsa::p224 as ecdsa;
use cryptokit::p224;
use support::{digest, pad, spki_point};
use wp::{Case, Verdict, check, judge, unhex};

/// 1.3.132.0.33
const SECP224R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x21];

fn ecdsa_file(file: &str) {
    let p1363 = file.ends_with("_p1363_test");
    wp::run(file, |c| {
        let c: &Case<'_> = c;
        check(
            c.group.field("publicKey").field("curve").str() == "secp224r1",
            "curve",
        )?;
        let point = unhex(c.group.field("publicKey").field("uncompressed").str());
        let key = p224::PublicKey::from_sec1_uncompressed(&point)
            .map_err(|e| format!("group key refused: {e:?}"))?;
        // the same key through the other two encodings
        check(
            p224::PublicKey::from_sec1(&key.to_sec1_compressed()) == Ok(key),
            "compressed round trip",
        )?;
        check(
            p224::PublicKey::from_xy(&key.to_xy()) == Ok(key),
            "X || Y round trip",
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

fn ecdh_ecpoint(file: &str) {
    wp::run(file, |c| {
        let public = c.hex("public");
        let sk = p224::SecretKey::from_bytes(&pad(c.hex("private"), p224::SCALAR_LEN))
            .map_err(|e| format!("private key refused: {e:?}"))?;
        let peer = p224::PublicKey::from_sec1_uncompressed(&public);
        match c.verdict {
            Verdict::Valid => {
                let peer = peer.map_err(|e| format!("valid point refused: {e:?}"))?;
                let z = p224::ecdh(&sk, &peer).map_err(|e| format!("ecdh: {e:?}"))?;
                check(
                    z.as_bytes()[..] == c.hex("shared")[..],
                    "wrong shared secret",
                )
            }
            Verdict::Invalid => check(peer.is_err(), "invalid point accepted"),
            Verdict::Acceptable => {
                check(
                    c.has_flag("CompressedPoint") && matches!(public.first(), Some(2 | 3)),
                    "an acceptable case that is not a compressed point",
                )?;
                check(
                    peer.is_err(),
                    "compressed point accepted by the uncompressed parser",
                )?;
                let peer = p224::PublicKey::from_sec1(&public)
                    .map_err(|e| format!("compressed point refused: {e:?}"))?;
                let z = p224::ecdh(&sk, &peer).map_err(|e| format!("ecdh: {e:?}"))?;
                check(
                    z.as_bytes()[..] == c.hex("shared")[..],
                    "wrong shared secret",
                )
            }
        }
    });
}

fn ecdh_spki(file: &str) {
    wp::run(file, |c| {
        let sk = p224::SecretKey::from_bytes(&pad(c.hex("private"), p224::SCALAR_LEN))
            .map_err(|e| format!("private key refused: {e:?}"))?;
        let peer = spki_point(&c.hex("public"), SECP224R1)
            .map_err(str::to_owned)
            .and_then(|point| p224::PublicKey::from_sec1(point).map_err(|e| format!("{e:?}")));
        match (c.verdict, peer) {
            (Verdict::Valid, Ok(peer)) => {
                let z = p224::ecdh(&sk, &peer).map_err(|e| format!("ecdh: {e:?}"))?;
                check(
                    z.as_bytes()[..] == c.hex("shared")[..],
                    "wrong shared secret",
                )
            }
            (Verdict::Valid, Err(e)) => Err(format!("valid key refused: {e}")),
            (Verdict::Invalid, Ok(_)) => Err("invalid key accepted".to_owned()),
            // An `acceptable` key may be refused (explicit parameters, a loose encoding); if it is accepted the
            // secret must be the file's.
            (Verdict::Acceptable, Ok(peer)) => {
                let z = p224::ecdh(&sk, &peer).map_err(|e| format!("ecdh: {e:?}"))?;
                check(
                    z.as_bytes()[..] == c.hex("shared")[..],
                    "wrong shared secret",
                )
            }
            (Verdict::Invalid | Verdict::Acceptable, Err(_)) => Ok(()),
        }
    });
}

wp::files!(
    ecdsa_file,
    prefixes ["ecdsa_secp224r1"],
    p224_sha224_p1363 => "ecdsa_secp224r1_sha224_p1363_test",
    p224_sha224_der => "ecdsa_secp224r1_sha224_test",
    p224_sha256_p1363 => "ecdsa_secp224r1_sha256_p1363_test",
    p224_sha256_der => "ecdsa_secp224r1_sha256_test",
    p224_sha3_224_der => "ecdsa_secp224r1_sha3_224_test",
    p224_sha3_256_der => "ecdsa_secp224r1_sha3_256_test",
    p224_sha3_512_der => "ecdsa_secp224r1_sha3_512_test",
    p224_sha512_p1363 => "ecdsa_secp224r1_sha512_p1363_test",
    p224_sha512_der => "ecdsa_secp224r1_sha512_test",
    p224_shake128_p1363 => "ecdsa_secp224r1_shake128_p1363_test",
    p224_shake128_der => "ecdsa_secp224r1_shake128_test",
);

mod ecpoint {
    use super::*;
    wp::files!(
        ecdh_ecpoint,
        prefixes ["ecdh_secp224r1_ecpoint"],
        ecdh_p224_ecpoint => "ecdh_secp224r1_ecpoint_test",
    );
}

mod spki {
    use super::*;
    wp::files!(
        ecdh_spki,
        prefixes ["ecdh_secp224r1_test"],
        ecdh_p224_spki => "ecdh_secp224r1_test",
    );
}
