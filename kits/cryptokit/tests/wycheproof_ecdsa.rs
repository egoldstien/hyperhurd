//! Project Wycheproof ECDSA verification over P-256, P-384 and P-521: every case of every run file, DER and P1363.
//! The digest is the caller's, so SHA-2, SHA-3 and SHAKE files all run; SHAKE128 gives 32 octets and SHAKE256 64.
//! Decisions and counts: `docs/notes/public_key.md`.
#![cfg(all(feature = "ecc", feature = "sha2", feature = "sha3"))]

#[path = "common/public_key_wycheproof.rs"]
mod wp;

use cryptokit::ecdsa::{p256 as e256, p384 as e384, p521 as e521};
use cryptokit::sha2::{sha256, sha384, sha512};
use cryptokit::sha3::{Shake128, Shake256, sha3_256, sha3_384, sha3_512};
use cryptokit::{p256, p384, p521};
use wp::{Case, judge, unhex};

fn digest(name: &str, msg: &[u8]) -> Vec<u8> {
    match name {
        "SHA-256" => sha256(msg).to_vec(),
        "SHA-384" => sha384(msg).to_vec(),
        "SHA-512" => sha512(msg).to_vec(),
        "SHA3-256" => sha3_256(msg).to_vec(),
        "SHA3-384" => sha3_384(msg).to_vec(),
        "SHA3-512" => sha3_512(msg).to_vec(),
        "SHAKE128" => {
            let mut out = vec![0; 32];
            let mut h = Shake128::new();
            h.absorb(msg);
            h.finalize_xof().squeeze(&mut out);
            out
        }
        "SHAKE256" => {
            let mut out = vec![0; 64];
            let mut h = Shake256::new();
            h.absorb(msg);
            h.finalize_xof().squeeze(&mut out);
            out
        }
        other => panic!("unexpected hash {other}"),
    }
}

macro_rules! verify_case {
    ($curve:ident, $ecdsa:ident, $c:expr, $p1363:expr) => {{
        let c: &Case<'_> = $c;
        let point = unhex(c.group.field("publicKey").field("uncompressed").str());
        let key = $curve::PublicKey::from_sec1_uncompressed(&point)
            .map_err(|e| format!("group key refused: {e:?}"))?;
        let d = digest(c.group_str("sha"), &c.hex("msg"));
        let sig = c.hex("sig");
        let ok = if $p1363 {
            $ecdsa::verify(&key, &d, &sig).is_ok()
        } else {
            $ecdsa::verify_der(&key, &d, &sig).is_ok()
        };
        // No `acceptable` ECDSA case exists in these files; one would fail here.
        judge(c, ok, None)
    }};
}

fn ecdsa(file: &str) {
    let p1363 = file.ends_with("_p1363_test");
    wp::run(file, |c| {
        match c.group.field("publicKey").field("curve").str() {
            "secp256r1" => verify_case!(p256, e256, c, p1363),
            "secp384r1" => verify_case!(p384, e384, c, p1363),
            "secp521r1" => verify_case!(p521, e521, c, p1363),
            other => Err(format!("curve {other}")),
        }
    });
}

wp::files!(
    ecdsa,
    prefixes ["ecdsa_secp256r1", "ecdsa_secp384r1", "ecdsa_secp521r1"],
    p256_sha256_p1363 => "ecdsa_secp256r1_sha256_p1363_test",
    p256_sha256_der => "ecdsa_secp256r1_sha256_test",
    p256_sha3_256_der => "ecdsa_secp256r1_sha3_256_test",
    p256_sha3_512_der => "ecdsa_secp256r1_sha3_512_test",
    p256_sha512_p1363 => "ecdsa_secp256r1_sha512_p1363_test",
    p256_sha512_der => "ecdsa_secp256r1_sha512_test",
    p256_shake128_p1363 => "ecdsa_secp256r1_shake128_p1363_test",
    p256_shake128_der => "ecdsa_secp256r1_shake128_test",
    p384_sha256_der => "ecdsa_secp384r1_sha256_test",
    p384_sha384_p1363 => "ecdsa_secp384r1_sha384_p1363_test",
    p384_sha384_der => "ecdsa_secp384r1_sha384_test",
    p384_sha3_384_der => "ecdsa_secp384r1_sha3_384_test",
    p384_sha3_512_der => "ecdsa_secp384r1_sha3_512_test",
    p384_sha512_p1363 => "ecdsa_secp384r1_sha512_p1363_test",
    p384_sha512_der => "ecdsa_secp384r1_sha512_test",
    p384_shake256_p1363 => "ecdsa_secp384r1_shake256_p1363_test",
    p384_shake256_der => "ecdsa_secp384r1_shake256_test",
    p521_sha3_512_der => "ecdsa_secp521r1_sha3_512_test",
    p521_sha512_p1363 => "ecdsa_secp521r1_sha512_p1363_test",
    p521_sha512_der => "ecdsa_secp521r1_sha512_test",
    p521_shake256_p1363 => "ecdsa_secp521r1_shake256_p1363_test",
    p521_shake256_der => "ecdsa_secp521r1_shake256_test",
);
