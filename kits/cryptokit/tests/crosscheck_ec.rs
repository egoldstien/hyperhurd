//! The elliptic curves against OpenSSL 3.5.6 as a second, independent implementation: P-192, P-224, P-256, P-384, P-521,
//! secp256k1, brainpoolP224r1 to P512r1, and the eight NIST binary-field curves K/B-233, 283, 409 and 571.
//!
//! `tests/data/ossl_ec.tsv` is ORACLE DATA made by `tests/data/ossl_ec_oracle.py` with the OpenSSL command line; this test
//! reads only that file and needs no OpenSSL. Per curve (rows described in the script's docstring):
//!
//! * `key`: OpenSSL computed `d G` from a private scalar chosen by the script; cryptokit's public key must be the same point,
//!   in the uncompressed and in the compressed SEC1 form (`02`/`03`, from OpenSSL's `-ec_conv_form compressed`: this settles the
//!   octet convention for the binary curves, `2 + t` with `t` the lowest coefficient of `y / x`, which SEC 1 and
//!   SP 800-186 D.2.2 are not both served for in `docs/sources.md`). Both octets occur for every curve. cryptokit must parse
//!   the compressed form back to the uncompressed point and must give the negated point for the other octet.
//! * `ecdsa`: OpenSSL signed (`dgst -sha1|224|256|384|512 -sign`); cryptokit's `verify_der` accepts the DER signature over the
//!   digest, and refuses it for another digest and with the last octet of `s` changed. Digests are longer and shorter than the
//!   group order, so the `bits2int` truncation is exercised, including for the orders that are not a whole number of octets.
//! * `ecdh`: OpenSSL's `pkeyutl -derive` secret equals cryptokit's from either side.
//!
//! The other direction (cryptokit signs and derives, OpenSSL verifies and derives) is `tests/crosscheck_emit.rs` plus
//! `ossl_ec_oracle.py back`, run by hand, result in `docs/notes/crosscheck-pk.md`.

#![cfg(feature = "ecc")]
#![allow(clippy::pedantic)]

use std::collections::BTreeMap;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// The rows of the table by kind and curve module.
fn rows() -> BTreeMap<(String, String), Vec<Vec<Vec<u8>>>> {
    let text = std::fs::read_to_string("tests/data/ossl_ec.tsv").unwrap();
    let mut out: BTreeMap<(String, String), Vec<Vec<Vec<u8>>>> = BTreeMap::new();
    for l in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let f: Vec<&str> = l.split('\t').collect();
        let fields = f[2..]
            .iter()
            .map(|x| {
                if x.chars().all(|c| c.is_ascii_hexdigit()) {
                    unhex(x)
                } else {
                    x.as_bytes().to_vec()
                }
            })
            .collect();
        out.entry((f[0].to_string(), f[1].to_string()))
            .or_default()
            .push(fields);
    }
    out
}

macro_rules! suite {
    ($feature:literal, $test:ident, $m:ident) => {
        #[cfg(feature = $feature)]
        #[test]
        #[cfg_attr(miri, ignore)]
        fn $test() {
            use cryptokit::ecdsa::$m as ecdsa;
            use cryptokit::$m::{PublicKey, SecretKey, ecdh};
            let all = rows();
            let name = stringify!($m).to_string();
            let key = |k: &str| all.get(&(k.to_string(), name.clone())).unwrap();
            // key rows
            let keys = key("key");
            assert_eq!(keys.len(), 8);
            let (mut saw2, mut saw3) = (false, false);
            for r in keys {
                let (d, unc, comp) = (&r[0], &r[1], &r[2]);
                let sk = SecretKey::from_bytes(d).unwrap();
                let pk = sk.public_key();
                assert_eq!(&pk.to_sec1_uncompressed()[..], &unc[..], "{name}: d G");
                assert_eq!(
                    &pk.to_sec1_compressed()[..],
                    &comp[..],
                    "{name}: compressed point octets"
                );
                assert_eq!(
                    PublicKey::from_sec1(comp).unwrap(),
                    pk,
                    "{name}: decompression"
                );
                assert_eq!(PublicKey::from_sec1(unc).unwrap(), pk);
                let mut other = comp.clone();
                other[0] ^= 1; // 02 <-> 03: the point -P, a different point with the same x
                let neg = PublicKey::from_sec1(&other).unwrap();
                assert_ne!(neg, pk);
                assert_eq!(
                    neg.to_sec1_uncompressed()[1..1 + unc.len() / 2],
                    unc[1..1 + unc.len() / 2]
                );
                assert_eq!(neg.to_sec1_compressed()[0], other[0]);
                match comp[0] {
                    2 => saw2 = true,
                    3 => saw3 = true,
                    b => panic!("{b}"),
                }
            }
            assert!(saw2 && saw3);
            // ecdsa rows
            let mut n = 0;
            for r in key("ecdsa") {
                let (digest, pubkey, sig) = (&r[1], &r[2], &r[3]);
                let pk = PublicKey::from_sec1(pubkey).unwrap();
                ecdsa::verify_der(&pk, digest, sig)
                    .unwrap_or_else(|e| panic!("{name} {}: {e:?}", String::from_utf8_lossy(&r[0])));
                let mut d2 = digest.clone();
                d2[0] ^= 0x80; // the leftmost bits are always inside the truncated integer
                assert!(ecdsa::verify_der(&pk, &d2, sig).is_err());
                let mut s2 = sig.clone();
                *s2.last_mut().unwrap() ^= 1;
                assert!(ecdsa::verify_der(&pk, digest, &s2).is_err());
                n += 1;
            }
            assert_eq!(n, 20);
            // ecdh rows
            let mut n = 0;
            for r in key("ecdh") {
                let (da, qa, db, qb, z) = (&r[0], &r[1], &r[2], &r[3], &r[4]);
                let (a, b) = (
                    SecretKey::from_bytes(da).unwrap(),
                    SecretKey::from_bytes(db).unwrap(),
                );
                let (pa, pb) = (
                    PublicKey::from_sec1(qa).unwrap(),
                    PublicKey::from_sec1(qb).unwrap(),
                );
                assert_eq!(
                    &ecdh(&a, &pb).unwrap().as_bytes()[..],
                    &z[..],
                    "{name}: a with Q_b"
                );
                assert_eq!(
                    &ecdh(&b, &pa).unwrap().as_bytes()[..],
                    &z[..],
                    "{name}: b with Q_a"
                );
                n += 1;
            }
            assert_eq!(n, 3);
        }
    };
}

suite!("ecc-p192", p192, p192);
suite!("ecc", p224, p224);
suite!("ecc", p256, p256);
suite!("ecc", p384, p384);
suite!("ecc", p521, p521);
suite!("secp256k1", secp256k1, secp256k1);
suite!("brainpool", bp224r1, bp224r1);
suite!("brainpool", bp256r1, bp256r1);
suite!("brainpool", bp320r1, bp320r1);
suite!("brainpool", bp384r1, bp384r1);
suite!("brainpool", bp512r1, bp512r1);
suite!("ecc-binary", sectk233, sectk233);
suite!("ecc-binary", sectb233, sectb233);
suite!("ecc-binary", sectk283, sectk283);
suite!("ecc-binary", sectb283, sectb283);
suite!("ecc-binary", sectk409, sectk409);
suite!("ecc-binary", sectb409, sectb409);
suite!("ecc-binary", sectk571, sectk571);
suite!("ecc-binary", sectb571, sectb571);
