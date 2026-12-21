//! The NIST binary-field curves K-233, K-283, K-409, K-571, B-233, B-283, B-409 and B-571 (feature `ecc-binary`): ECDH,
//! ECDSA, SEC1 point encodings, public-key validation.
//!
//! Vectors, none produced by this crate: the 80 ECDSA vectors of RFC 6979 appendix A.2.9 to A.2.17 copied from the RFC text by
//! `tests/data/rfc6979_binary_extract.py` (`tests/data/rfc6979_ecdsa_binary.tsv`, with the group order the RFC prints for each
//! curve); and `tests/data/binary_curves_oracle.tsv`, from a big-integer implementation of GF(2^m) and the group law written
//! from the definition (`tests/data/binary_oracle.py`) on the SP 800-186 section 3.3 parameters. Project Wycheproof's
//! `ecdh_sect*` files are in the pinned upstream list but are not vendored (no copy is available offline): see
//! `docs/notes/ec-binary.md`.
#![cfg(feature = "ecc-binary")]
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect,
    clippy::useless_vec
)]

use std::collections::BTreeMap;
use std::path::Path;

fn text(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex {s}");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

/// `s` as exactly `len` octets (the RFC prints values without the leading zeros of the fixed width).
fn unhex_len(s: &str, len: usize) -> Vec<u8> {
    let s = if s.len() % 2 == 1 {
        format!("0{s}")
    } else {
        s.to_owned()
    };
    let mut v = unhex(&s);
    while v.len() > len && v[0] == 0 {
        v.remove(0);
    }
    assert!(v.len() <= len, "{s} is wider than {len} octets");
    let mut out = vec![0; len - v.len()];
    out.extend(v);
    out
}

type Row = Vec<String>;

fn rows(file: &str) -> Vec<Row> {
    text(file)
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').map(str::to_owned).collect())
        .collect()
}

fn oracle(curve: &str) -> BTreeMap<String, Vec<Row>> {
    let mut out: BTreeMap<String, Vec<Row>> = BTreeMap::new();
    for r in rows("binary_curves_oracle.tsv") {
        if r[1] == curve {
            out.entry(r[0].clone()).or_default().push(r);
        }
    }
    out
}

/// `a - 1` for a big-endian integer that is not zero.
fn be_dec(a: &[u8]) -> Vec<u8> {
    let mut out = a.to_vec();
    for b in out.iter_mut().rev() {
        let (v, borrow) = b.overflowing_sub(1);
        *b = v;
        if !borrow {
            return out;
        }
    }
    panic!("underflow");
}

fn be_inc(a: &[u8]) -> Vec<u8> {
    let mut out = a.to_vec();
    for b in out.iter_mut().rev() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            return out;
        }
    }
    panic!("overflow");
}

#[cfg(all(feature = "hmac", feature = "sha2"))]
mod hashes {
    use cryptokit::hmac::Hmac;
    use cryptokit::sha2::{Sha224, Sha256, Sha384, Sha512, sha224, sha256, sha384, sha512};

    /// RFC 6979 3.2 takes its HMAC from the hash of the digest.
    pub struct HmacOf(pub &'static str);

    impl cryptokit::ecdsa::Hmac for HmacOf {
        fn output_len(&self) -> usize {
            match self.0 {
                "SHA-1" => 20,
                "SHA-224" => 28,
                "SHA-256" => 32,
                "SHA-384" => 48,
                "SHA-512" => 64,
                other => panic!("{other}"),
            }
        }

        fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            macro_rules! with {
                ($h:ty) => {{
                    let mut m = Hmac::<$h>::new(key);
                    parts.iter().for_each(|p| m.update(p));
                    m.finalize().as_bytes().to_vec()
                }};
            }
            match self.0 {
                #[cfg(feature = "sha1")]
                "SHA-1" => with!(cryptokit::sha1::Sha1),
                "SHA-224" => with!(Sha224),
                "SHA-256" => with!(Sha256),
                "SHA-384" => with!(Sha384),
                "SHA-512" => with!(Sha512),
                other => panic!("{other}"),
            }
        }
    }

    pub fn digest(hash: &str, msg: &[u8]) -> Option<Vec<u8>> {
        Some(match hash {
            #[cfg(feature = "sha1")]
            "SHA-1" => cryptokit::sha1::sha1(msg).to_vec(),
            "SHA-224" => sha224(msg).to_vec(),
            "SHA-256" => sha256(msg).to_vec(),
            "SHA-384" => sha384(msg).to_vec(),
            "SHA-512" => sha512(msg).to_vec(),
            _ => return None,
        })
    }
}

macro_rules! suite {
    ($modname:ident, $curve:ident, $name:literal) => {
        mod $modname {
            use super::*;
            use cryptokit::ecdsa::$curve as e;
            use cryptokit::$curve as c;

            const NAME: &str = $name;

            fn params() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
                let r = &oracle(NAME)["param"][0];
                (
                    unhex(&r[2]),
                    unhex_len(&r[3], c::COORD_LEN),
                    unhex_len(&r[4], c::COORD_LEN),
                )
            }

            fn sec1(x: &[u8], y: &[u8]) -> Vec<u8> {
                let mut v = vec![4u8];
                v.extend_from_slice(x);
                v.extend_from_slice(y);
                v
            }

            fn scalar(d: u8) -> Vec<u8> {
                let mut v = vec![0u8; c::SCALAR_LEN];
                *v.last_mut().unwrap() = d;
                v
            }

            /// The generator and the order are the specification's: `G` is accepted as a public key (so it is on the
            /// curve and `n G` is the identity), `d = 1` returns it, `(n - 1) G = -G = (x, x + y)`, the order is also what
            /// RFC 6979 prints as `q` for this curve, and the scalar range is `[1, n - 1]`.
            #[test]
            fn the_domain_parameters_are_the_specifications() {
                let (n, gx, gy) = params();
                assert_eq!(n.len(), c::SCALAR_LEN);
                assert_eq!(gx.len(), c::COORD_LEN);
                let g = c::PublicKey::from_sec1_uncompressed(&sec1(&gx, &gy)).expect("G is valid");
                let one = scalar(1);
                assert_eq!(c::SecretKey::from_bytes(&one).unwrap().public_key(), g);
                let nm1 = be_dec(&n);
                let neg_y: Vec<u8> = gx.iter().zip(&gy).map(|(a, b)| a ^ b).collect();
                assert_eq!(
                    c::SecretKey::from_bytes(&nm1)
                        .unwrap()
                        .public_key()
                        .to_sec1_uncompressed()[..],
                    sec1(&gx, &neg_y)[..],
                    "(n - 1) G = -G"
                );
                let z = c::ecdh(&c::SecretKey::from_bytes(&nm1).unwrap(), &g).unwrap();
                assert_eq!(z.as_bytes()[..], gx[..], "x of -G");
                assert!(c::SecretKey::from_bytes(&n).is_err(), "d = n");
                assert!(c::SecretKey::from_bytes(&be_inc(&n)).is_err(), "d = n + 1");
                assert!(
                    c::SecretKey::from_bytes(&vec![0u8; c::SCALAR_LEN]).is_err(),
                    "d = 0"
                );
                assert!(c::SecretKey::from_bytes(&nm1).is_ok());
                assert!(c::SecretKey::from_bytes(&one[1..]).is_err(), "short");
                let mut long = vec![0u8];
                long.extend_from_slice(&one);
                assert!(c::SecretKey::from_bytes(&long).is_err(), "long");
                // the order RFC 6979 appendix A.2 prints is the order SP 800-186 prints
                let q = rows("rfc6979_ecdsa_binary.tsv")
                    .into_iter()
                    .find(|r| r[0] == "q" && r[1] == NAME)
                    .expect("q row");
                assert_eq!(
                    unhex_len(&q[2], c::SCALAR_LEN),
                    n,
                    "RFC 6979 q equals SP 800-186 n"
                );
            }

            #[test]
            fn scalar_multiples_and_both_point_encodings_match_the_oracle() {
                let o = oracle(NAME);
                assert!(o["mul"].len() >= 12, "{} rows", o["mul"].len());
                let mut odd = 0;
                for r in &o["mul"] {
                    let key = c::SecretKey::from_bytes(&unhex(&r[2])).expect("scalar");
                    let public = key.public_key();
                    assert_eq!(
                        public.to_sec1_uncompressed()[..],
                        unhex(&r[3])[..],
                        "d = {}",
                        r[2]
                    );
                    let comp = unhex(&r[4]);
                    assert_eq!(
                        public.to_sec1_compressed()[..],
                        comp[..],
                        "compressed, d = {}",
                        r[2]
                    );
                    assert_eq!(
                        c::PublicKey::from_sec1_compressed(&comp),
                        Ok(public),
                        "decompress, d = {}",
                        r[2]
                    );
                    assert_eq!(c::PublicKey::from_sec1(&comp), Ok(public));
                    assert_eq!(
                        c::PublicKey::from_sec1(&public.to_sec1_uncompressed()),
                        Ok(public)
                    );
                    assert_eq!(c::PublicKey::from_xy(&public.to_xy()), Ok(public));
                    assert_eq!(public.to_xy()[..], unhex(&r[3])[1..]);
                    odd += usize::from(comp[0] == 3);
                }
                assert!(
                    odd > 0 && odd < o["mul"].len(),
                    "both values of t occur: {odd}"
                );
            }

            #[test]
            fn ecdh_matches_the_oracle_and_is_symmetric() {
                let o = oracle(NAME);
                for r in &o["ecdh"] {
                    let key = c::SecretKey::from_bytes(&unhex(&r[2])).unwrap();
                    let peer = c::PublicKey::from_sec1_uncompressed(&unhex(&r[3])).unwrap();
                    let z = c::ecdh(&key, &peer).unwrap();
                    assert_eq!(z.as_bytes()[..], unhex(&r[4])[..], "d = {}", r[2]);
                    assert_eq!(z.as_bytes().len(), c::COORD_LEN);
                }
                let a = c::SecretKey::from_bytes(&unhex(&o["ecdh"][0][2])).unwrap();
                let b = c::SecretKey::from_bytes(&unhex(&o["ecdh"][1][2])).unwrap();
                assert_eq!(
                    c::ecdh(&a, &b.public_key()).unwrap().as_bytes(),
                    c::ecdh(&b, &a.public_key()).unwrap().as_bytes()
                );
            }

            /// Cofactor ECDH (SP 800-56A rev. 3 section 5.7.1.2, `h d Q`; RFC 5656 section 4) against OpenSSL's
            /// `pkeyutl -derive -pkeyopt ecdh_cofactor_mode:1` (an oracle, `tests/data/ossl_ecdh_cofactor_oracle.py`): the
            /// secret differs from the plain one, is symmetric, equals the plain ECDH of the scalar `h d mod n` (OpenSSL's
            /// own row), and the cofactor is the curve's.
            #[test]
            fn cofactor_ecdh_matches_openssl_and_differs_from_the_plain_primitive() {
                let want_h = if NAME.starts_with('K') { 4 } else { 2 };
                assert_eq!(c::COFACTOR, want_h);
                let table = rows("ossl_ecdh_cofactor.tsv");
                let mine: Vec<_> = table
                    .iter()
                    .filter(|r| r[1] == stringify!($curve))
                    .collect();
                assert_eq!(mine.len(), 3, "{NAME}: three rows");
                for r in mine {
                    assert_eq!(r[2], want_h.to_string());
                    let a = c::SecretKey::from_bytes(&unhex(&r[3])).unwrap();
                    let qa = c::PublicKey::from_sec1_uncompressed(&unhex(&r[4])).unwrap();
                    let b = c::SecretKey::from_bytes(&unhex(&r[5])).unwrap();
                    let qb = c::PublicKey::from_sec1_uncompressed(&unhex(&r[6])).unwrap();
                    let (z_cof, z_plain) = (unhex(&r[7]), unhex(&r[8]));
                    assert_ne!(z_cof, z_plain);
                    assert_eq!(c::ecdh_cofactor(&a, &qb).unwrap().as_bytes()[..], z_cof[..]);
                    assert_eq!(c::ecdh_cofactor(&b, &qa).unwrap().as_bytes()[..], z_cof[..]);
                    assert_eq!(c::ecdh(&a, &qb).unwrap().as_bytes()[..], z_plain[..]);
                    // plain ECDH of h d mod n (the scalar OpenSSL row)
                    let ah = c::SecretKey::from_bytes(&unhex(&r[9])).unwrap();
                    assert_eq!(unhex(&r[10]), z_cof);
                    assert_eq!(c::ecdh(&ah, &qb).unwrap().as_bytes()[..], z_cof[..]);
                    // the policy form is the same function behind its gate
                    let policy = cryptokit::policy::Policy::default();
                    assert_eq!(
                        c::ecdh_cofactor_under_policy(&a, &qb, &policy)
                            .unwrap()
                            .as_bytes()[..],
                        z_cof[..]
                    );
                }
            }

            #[cfg(all(feature = "hmac", feature = "sha2"))]
            #[test]
            fn ecdsa_with_a_nonce_matches_the_oracle_in_raw_and_der_form() {
                let o = oracle(NAME);
                for r in &o["ecdsa"] {
                    let hash = if r[2] == "sha256" {
                        "SHA-256"
                    } else {
                        "SHA-512"
                    };
                    let key = c::SecretKey::from_bytes(&unhex(&r[3])).unwrap();
                    let (k, msg, q, sig) = (unhex(&r[4]), unhex(&r[5]), unhex(&r[6]), unhex(&r[7]));
                    let mut want = sig.clone();
                    want.extend(unhex(&r[8]));
                    let digest = hashes::digest(hash, &msg).unwrap();
                    let got = e::sign_with_nonce(&key, &digest, &k).expect("signs");
                    assert_eq!(got[..], want[..], "d = {}", r[3]);
                    let public = key.public_key();
                    assert_eq!(public.to_sec1_uncompressed()[..], q[..]);
                    assert_eq!(e::verify(&public, &digest, &want), Ok(()));
                    let der = e::encode_der(&want).unwrap();
                    assert!(der.len() <= e::MAX_DER_LEN);
                    assert_eq!(e::parse_der(&der).unwrap()[..], want[..]);
                    assert_eq!(e::verify_der(&public, &digest, &der), Ok(()));
                    let mut bad = digest.clone();
                    bad[0] ^= 1;
                    assert!(e::verify(&public, &bad, &want).is_err());
                    let mut bad = want.clone();
                    *bad.last_mut().unwrap() ^= 1;
                    assert!(e::verify(&public, &digest, &bad).is_err());
                    let other = c::SecretKey::from_bytes(&scalar(7)).unwrap().public_key();
                    assert!(e::verify(&other, &digest, &want).is_err());
                }
            }

            /// RFC 6979 appendix A.2: the RFC's nonce gives the RFC's signature, the RFC 6979 derivation with the
            /// matching HMAC arrives at it, and it verifies.
            #[cfg(all(feature = "hmac", feature = "sha2"))]
            #[test]
            fn the_rfc_6979_vectors_of_appendix_a_2_hold() {
                let mut run = 0;
                let mut skipped = 0;
                for r in rows("rfc6979_ecdsa_binary.tsv")
                    .into_iter()
                    .filter(|r| r[0] == NAME)
                {
                    let hash: &'static str = match r[4].as_str() {
                        "SHA-1" => "SHA-1",
                        "SHA-224" => "SHA-224",
                        "SHA-256" => "SHA-256",
                        "SHA-384" => "SHA-384",
                        "SHA-512" => "SHA-512",
                        other => panic!("{other}"),
                    };
                    let Some(digest) = hashes::digest(hash, r[5].as_bytes()) else {
                        skipped += 1; // SHA-1 without the `sha1` feature
                        continue;
                    };
                    let l = e::SCALAR_LEN;
                    let key = c::SecretKey::from_bytes(&unhex_len(&r[1], c::SCALAR_LEN)).unwrap();
                    let mut public = vec![4u8];
                    public.extend(unhex_len(&r[2], c::COORD_LEN));
                    public.extend(unhex_len(&r[3], c::COORD_LEN));
                    assert_eq!(
                        key.public_key().to_sec1_uncompressed()[..],
                        public[..],
                        "public key"
                    );
                    let mut want = unhex_len(&r[7], l);
                    want.extend(unhex_len(&r[8], l));
                    let with = format!("{} {}", r[4], r[5]);
                    let k = unhex_len(&r[6], l);
                    assert_eq!(
                        e::sign_with_nonce(&key, &digest, &k).unwrap()[..],
                        want[..],
                        "{with}: with k"
                    );
                    let det = e::sign_deterministic(&key, &digest, &hashes::HmacOf(hash)).unwrap();
                    assert_eq!(det[..], want[..], "{with}: RFC 6979 derivation");
                    let pk = c::PublicKey::from_sec1_uncompressed(&public).unwrap();
                    assert_eq!(e::verify(&pk, &digest, &want), Ok(()), "{with}: verify");
                    run += 1;
                }
                assert_eq!(run + skipped, 10, "ten vectors of the appendix");
                assert!(run >= 8, "{run} run");
            }

            #[test]
            fn points_that_are_not_public_keys_are_refused() {
                let (_, gx, gy) = params();
                let l = c::COORD_LEN;
                let good = sec1(&gx, &gy);
                assert!(c::PublicKey::from_sec1_uncompressed(&good).is_ok());
                // off the curve
                let mut off = good.clone();
                *off.last_mut().unwrap() ^= 1;
                assert!(
                    c::PublicKey::from_sec1_uncompressed(&off).is_err(),
                    "y changed"
                );
                assert!(c::PublicKey::from_sec1(&off).is_err());
                assert!(c::PublicKey::from_xy(&off[1..]).is_err());
                assert!(
                    c::PublicKey::from_sec1_uncompressed(&sec1(&vec![0u8; l], &vec![0u8; l]))
                        .is_err(),
                    "(0, 0)"
                );
                // a bit at or above m in a coordinate: not a polynomial of degree below m
                let m_bits = match NAME {
                    "K-233" | "B-233" => 233,
                    "K-283" | "B-283" => 283,
                    "K-409" | "B-409" => 409,
                    _ => 571,
                };
                let spare = 8 * l - m_bits;
                if spare > 0 {
                    let mut x = gx.clone();
                    x[0] |= 1 << (8 - spare);
                    assert!(
                        c::PublicKey::from_sec1_uncompressed(&sec1(&x, &gy)).is_err(),
                        "x with bit m"
                    );
                    let mut y = gy.clone();
                    y[0] |= 1 << (8 - spare);
                    assert!(
                        c::PublicKey::from_sec1_uncompressed(&sec1(&gx, &y)).is_err(),
                        "y with bit m"
                    );
                    let mut v = vec![2u8];
                    v.extend_from_slice(&x);
                    assert!(
                        c::PublicKey::from_sec1_compressed(&v).is_err(),
                        "compressed x with bit m"
                    );
                }
                // points on the curve that are not of order n (the cofactor is 2 or 4) are refused in every form
                let o = oracle(NAME);
                assert_eq!(o["lowpoint"].len(), 3);
                for r in &o["lowpoint"] {
                    let p = unhex(&r[2]);
                    assert!(
                        c::PublicKey::from_sec1_uncompressed(&p).is_err(),
                        "low-order point"
                    );
                    assert!(c::PublicKey::from_sec1(&p).is_err());
                    assert!(c::PublicKey::from_xy(&p[1..]).is_err());
                    // the same point compressed: the form octet is 2 + the low coefficient of y / x; one of the two parities
                    // is this point and the other its negative, and neither is of order n
                    for form in [2u8, 3] {
                        let mut comp = vec![form];
                        comp.extend_from_slice(&p[1..=l]);
                        assert!(
                            c::PublicKey::from_sec1_compressed(&comp).is_err(),
                            "compressed low-order point"
                        );
                    }
                }
                // forms and lengths
                for first in [0u8, 1, 5, 6, 7, 0xff] {
                    let mut v = good.clone();
                    v[0] = first;
                    assert!(
                        c::PublicKey::from_sec1_uncompressed(&v).is_err(),
                        "form {first}"
                    );
                    assert!(c::PublicKey::from_sec1(&v).is_err(), "form {first}");
                }
                assert!(c::PublicKey::from_sec1(&[]).is_err());
                assert!(c::PublicKey::from_sec1(&[0]).is_err(), "the identity");
                assert!(c::PublicKey::from_sec1_uncompressed(&good[..good.len() - 1]).is_err());
                let mut long = good.clone();
                long.push(0);
                assert!(c::PublicKey::from_sec1_uncompressed(&long).is_err());
                assert!(c::PublicKey::from_sec1(&long).is_err());
                assert!(
                    c::PublicKey::from_xy(&good).is_err(),
                    "X || Y with the form octet"
                );
                assert!(c::PublicKey::from_xy(&good[1..good.len() - 1]).is_err());
                // compressed
                let mut comp = vec![2u8];
                comp.extend_from_slice(&gx);
                let mut v = comp.clone();
                v[0] = 4;
                assert!(
                    c::PublicKey::from_sec1_compressed(&v).is_err(),
                    "04 as compressed"
                );
                v[0] = 0;
                assert!(c::PublicKey::from_sec1_compressed(&v).is_err());
                assert!(c::PublicKey::from_sec1_compressed(&comp[..comp.len() - 1]).is_err());
                let mut long = comp.clone();
                long.push(0);
                assert!(c::PublicKey::from_sec1_compressed(&long).is_err());
                // x = 0 compresses only with t = 0 (and its point has order 2, so it is refused as a key either way)
                let zero = [vec![2u8], vec![0u8; l]].concat();
                assert!(c::PublicKey::from_sec1_compressed(&zero).is_err());
                let one = [vec![3u8], vec![0u8; l]].concat();
                assert!(c::PublicKey::from_sec1_compressed(&one).is_err());
                // about half of all x are the abscissa of a point; those that are, and are of order n, round-trip
                let (mut yes, mut no) = (0, 0);
                for x in 1u8..=40 {
                    let mut xs = vec![2u8];
                    xs.extend(vec![0u8; l - 1]);
                    xs.push(x);
                    for form in [2u8, 3] {
                        xs[0] = form;
                        match c::PublicKey::from_sec1_compressed(&xs) {
                            Ok(key) => {
                                yes += 1;
                                assert_eq!(key.to_sec1_compressed()[..], xs[..]);
                                assert_eq!(
                                    c::PublicKey::from_sec1_uncompressed(
                                        &key.to_sec1_uncompressed()
                                    ),
                                    Ok(key)
                                );
                            }
                            Err(_) => no += 1,
                        }
                    }
                }
                assert!(no >= 20, "{yes} points, {no} refusals");
            }

            /// `r` and `s` must be in `[1, n - 1]`: zero, `n`, and `r + n`, `s + n` (a second encoding of a valid
            /// signature, when it still fits the width) are refused.
            #[cfg(all(feature = "hmac", feature = "sha2"))]
            #[test]
            fn r_and_s_outside_the_range_are_refused() {
                let (n, _, _) = params();
                let l = e::SCALAR_LEN;
                let r0 = &oracle(NAME)["ecdsa"][0];
                let key = c::SecretKey::from_bytes(&unhex(&r0[3])).unwrap();
                let digest = hashes::digest("SHA-256", &unhex(&r0[5])).unwrap();
                let sig = e::sign_with_nonce(&key, &digest, &unhex(&r0[4])).unwrap();
                let public = key.public_key();
                assert_eq!(e::verify(&public, &digest, &sig), Ok(()));
                let with = |r: &[u8], s: &[u8]| [r, s].concat();
                let (r, s) = (&sig[..l], &sig[l..]);
                let zero = vec![0u8; l];
                assert!(
                    e::verify(&public, &digest, &with(&zero, s)).is_err(),
                    "r = 0"
                );
                assert!(
                    e::verify(&public, &digest, &with(r, &zero)).is_err(),
                    "s = 0"
                );
                assert!(e::verify(&public, &digest, &with(&n, s)).is_err(), "r = n");
                assert!(e::verify(&public, &digest, &with(r, &n)).is_err(), "s = n");
                let add = |a: &[u8]| {
                    let mut out = vec![0u8; l];
                    let mut carry = 0u16;
                    for i in (0..l).rev() {
                        let v = u16::from(a[i]) + u16::from(n[i]) + carry;
                        out[i] = (v & 0xff) as u8;
                        carry = v >> 8;
                    }
                    (carry == 0).then_some(out)
                };
                let mut tried = 0;
                if let Some(sn) = add(s) {
                    tried += 1;
                    assert!(e::verify(&public, &digest, &with(r, &sn)).is_err(), "s + n");
                }
                if let Some(rn) = add(r) {
                    tried += 1;
                    assert!(e::verify(&public, &digest, &with(&rn, s)).is_err(), "r + n");
                }
                if NAME.starts_with('B') {
                    assert_eq!(tried, 2, "n is within a bit of the width, so both sums fit");
                }
            }

            #[test]
            fn der_signatures_are_strict() {
                let l = e::SCALAR_LEN;
                let mut raw = vec![0u8; 2 * l];
                raw[l - 1] = 1;
                raw[2 * l - 1] = 0x80;
                let der = e::encode_der(&raw).unwrap();
                assert_eq!(e::parse_der(&der).unwrap()[..], raw[..]);
                assert!(e::parse_der(&der[..der.len() - 1]).is_err(), "truncated");
                let mut long = der.clone();
                long.push(0);
                assert!(e::parse_der(&long).is_err(), "trailing octet");
                let mut v = der.clone();
                v[0] = 0x31;
                assert!(e::parse_der(&v).is_err(), "tag");
                // a redundant leading zero, a negative integer and an empty integer
                assert!(
                    e::parse_der(&[0x30, 0x08, 2, 2, 0, 1, 2, 2, 0, 1]).is_err(),
                    "non-minimal"
                );
                assert!(
                    e::parse_der(&[0x30, 0x06, 2, 1, 0x81, 2, 1, 1]).is_err(),
                    "negative"
                );
                assert!(e::parse_der(&[0x30, 0x05, 2, 0, 2, 1, 1]).is_err(), "empty");
                assert!(e::encode_der(&raw[1..]).is_err());
            }
        }
    };
}

suite!(sectk233, sectk233, "K-233");
suite!(sectk283, sectk283, "K-283");
suite!(sectk409, sectk409, "K-409");
suite!(sectk571, sectk571, "K-571");
suite!(sectb233, sectb233, "B-233");
suite!(sectb283, sectb283, "B-283");
suite!(sectb409, sectb409, "B-409");
suite!(sectb571, sectb571, "B-571");

/// The vector files have what they claim: ten RFC 6979 vectors per curve, none dropped by the script that copied them.
#[test]
fn the_vector_files_have_every_vector_of_the_appendix() {
    let all: Vec<_> = rows("rfc6979_ecdsa_binary.tsv")
        .into_iter()
        .filter(|r| r[0] != "q")
        .collect();
    assert_eq!(all.len(), 80);
    for curve in [
        "K-233", "K-283", "K-409", "K-571", "B-233", "B-283", "B-409", "B-571",
    ] {
        let mine: Vec<_> = all.iter().filter(|r| r[0] == curve).collect();
        assert_eq!(mine.len(), 10, "{curve}");
        for hash in ["SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512"] {
            for msg in ["sample", "test"] {
                assert_eq!(
                    mine.iter().filter(|r| r[4] == hash && r[5] == msg).count(),
                    1,
                    "{curve} {hash} {msg}"
                );
            }
        }
    }
    let o = rows("binary_curves_oracle.tsv");
    for kind in ["param", "lowpoint", "ecdh", "ecdsa"] {
        assert!(o.iter().any(|r| r[0] == kind), "{kind}");
    }
}

/// Project Wycheproof's `ecdh_secp256k1*`, `ecdsa_secp256k1_*` and `ecdh_sect*` files are in the pin (`UPSTREAM.tsv`) and are not
/// vendored: fetching them needs the owner's permission. When they are, add them to `manifest/*.tsv` as `run` and write the
/// runner.
#[test]
#[ignore = "not implemented: pk.wycheproof_secp256k1_sect: the files are not vendored (a download needs the owner's permission)"]
fn wycheproof_secp256k1_and_sect_files() {}

/// Prints the time of one scalar multiplication, one signature and one verification per curve:
/// `cargo test --release --features full --test binary_curves timings -- --ignored --nocapture`.
#[cfg(all(feature = "hmac", feature = "sha2"))]
#[test]
#[ignore = "a measurement, not a check"]
fn timings() {
    use std::time::Instant;
    macro_rules! time {
        ($m:ident, $name:literal) => {{
            use cryptokit::ecdsa::$m as e;
            use cryptokit::$m as c;
            let mut d = vec![0x35u8; c::SCALAR_LEN];
            d[0] = 0;
            let key = c::SecretKey::from_bytes(&d).unwrap();
            let t = Instant::now();
            let public = key.public_key();
            let mul = t.elapsed();
            let digest = [7u8; 32];
            let mut k = vec![0x21u8; c::SCALAR_LEN];
            k[0] = 0;
            let t = Instant::now();
            let sig = e::sign_with_nonce(&key, &digest, &k).unwrap();
            let sign = t.elapsed();
            let t = Instant::now();
            e::verify(&public, &digest, &sig).unwrap();
            let verify = t.elapsed();
            let t = Instant::now();
            let _ = c::PublicKey::from_sec1_uncompressed(&public.to_sec1_uncompressed()).unwrap();
            let parse = t.elapsed();
            println!(
                "{:<6} public key {:>9.1?}  sign {:>9.1?}  verify {:>9.1?}  parse {:>9.1?}",
                $name, mul, sign, verify, parse
            );
        }};
    }
    time!(sectk233, "K-233");
    time!(sectk283, "K-283");
    time!(sectk409, "K-409");
    time!(sectk571, "K-571");
    time!(sectb233, "B-233");
    time!(sectb283, "B-283");
    time!(sectb409, "B-409");
    time!(sectb571, "B-571");
}

/// K-163 and B-163 (and the SEC 2 curves sect193 and sect239): the parameters are in no served text (SP 800-186 sections 3.3.1.1
/// and 3.3.2.1 say "see FIPS 186-4"; RFC 6979 prints a key pair and the order of K-163 but neither the field polynomial nor the
/// base point). See `docs/notes/ec-binary.md`.
#[test]
#[ignore = "not implemented: pk.sect163_193_239: their parameters are in no served specification"]
fn sect163_sect193_sect239() {}
