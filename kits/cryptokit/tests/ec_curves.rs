//! The prime-field curves beyond P-256, P-384 and P-521: P-224, P-192 (feature `ecc-p192`) and the Brainpool curves
//! (feature `brainpool`), and what every prime curve shares: SEC1 compressed points, the bare `X || Y` form, the
//! RFC 6979 vectors of appendix A.2.3 to A.2.7 and the DNSSEC examples of RFC 6605 section 6.
//!
//! Three kinds of vector, none produced by this crate: the RFC text (`tests/data/rfc6979_ecdsa.tsv`,
//! `tests/data/rfc6605_dnssec.tsv`), an independent Python implementation of the group law fed the domain parameters of
//! the specifications (`tests/data/ec_curves_oracle.tsv`), and Project Wycheproof (`tests/wycheproof_*.rs`). The domain
//! parameters themselves are checked here against the specification values (`param` rows): the generator is accepted,
//! `d = 1` gives it back, and `(n - 1) G = -G`, which holds exactly when `n G` is the identity.
#![cfg(feature = "ecc")]
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect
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

/// `s` as exactly `len` octets: the RFC prints some values with a leading zero octet fewer or more.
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

/// The oracle rows of one curve, by kind.
fn oracle(curve: &str) -> BTreeMap<String, Vec<Row>> {
    let mut out: BTreeMap<String, Vec<Row>> = BTreeMap::new();
    // `secp256k1_oracle.tsv` has the same layout; it is read for that curve only
    let file = if curve == "secp256k1" {
        "secp256k1_oracle.tsv"
    } else {
        "ec_curves_oracle.tsv"
    };
    for r in rows(file) {
        if r[1] == curve {
            out.entry(r[0].clone()).or_default().push(r);
        }
    }
    out
}

/// `a - b` for equal-width big-endian integers, `a >= b`.
fn be_sub(a: &[u8], b: &[u8]) -> Vec<u8> {
    assert_eq!(a.len(), b.len());
    let mut out = vec![0u8; a.len()];
    let mut borrow = 0i16;
    for i in (0..a.len()).rev() {
        let mut d = i16::from(a[i]) - i16::from(b[i]) - borrow;
        borrow = i16::from(d < 0);
        if d < 0 {
            d += 256;
        }
        out[i] = u8::try_from(d).unwrap();
    }
    assert_eq!(borrow, 0);
    out
}

/// `a + b` for equal-width big-endian integers, or `None` when the sum does not fit.
fn be_add(a: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    assert_eq!(a.len(), b.len());
    let mut out = vec![0u8; a.len()];
    let mut carry = 0u16;
    for i in (0..a.len()).rev() {
        let v = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = u8::try_from(v & 0xff).unwrap();
        carry = v >> 8;
    }
    (carry == 0).then_some(out)
}

/// `a + 1`, which does not overflow for the values used.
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

/// The tests every prime curve of the crate gets, from its module `$curve` and its ECDSA module `$ecdsa`.
macro_rules! suite {
    ($modname:ident, $curve:ident, $ecdsa:ident, $name:literal) => {
        mod $modname {
            use super::*;
            use cryptokit::ecdsa::$ecdsa as e;
            use cryptokit::$curve as c;

            fn params() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
                let r = &oracle($name)["param"][0];
                let l = c::SCALAR_LEN;
                (
                    unhex_len(&r[2], l),
                    unhex_len(&r[3], l),
                    unhex_len(&r[4], l),
                    unhex_len(&r[5], l),
                )
            }

            fn sec1(x: &[u8], y: &[u8]) -> Vec<u8> {
                let mut v = vec![4u8];
                v.extend_from_slice(x);
                v.extend_from_slice(y);
                v
            }

            /// The generator, the order and the prime are the specification's: `G` is accepted as a public key (so it
            /// satisfies `y^2 = x^3 + a x + b` for this `p`, `a` and `b`), `d = 1` returns it, and `(n - 1) G = -G`
            /// (so `n G` is the identity and the order is `n`).
            #[test]
            fn the_domain_parameters_are_the_specifications() {
                let (p, n, gx, gy) = params();
                let g = c::PublicKey::from_sec1_uncompressed(&sec1(&gx, &gy))
                    .expect("G is on the curve");
                let one = {
                    let mut d = vec![0u8; c::SCALAR_LEN];
                    *d.last_mut().unwrap() = 1;
                    d
                };
                assert_eq!(c::SecretKey::from_bytes(&one).unwrap().public_key(), g);
                let nm1 = be_sub(&n, &one);
                let neg_g = sec1(&gx, &be_sub(&p, &gy));
                assert_eq!(
                    c::SecretKey::from_bytes(&nm1)
                        .unwrap()
                        .public_key()
                        .to_sec1_uncompressed()[..],
                    neg_g[..]
                );
                // the shared secret of d = n - 1 with G is the x of -G, which is G's
                let z = c::ecdh(&c::SecretKey::from_bytes(&nm1).unwrap(), &g).unwrap();
                assert_eq!(z.as_bytes()[..], gx[..]);
                // d outside [1, n - 1]
                assert!(c::SecretKey::from_bytes(&n).is_err(), "d = n");
                assert!(c::SecretKey::from_bytes(&be_inc(&n)).is_err(), "d = n + 1");
                assert!(
                    c::SecretKey::from_bytes(&[0u8; c::SCALAR_LEN]).is_err(),
                    "d = 0"
                );
                assert!(c::SecretKey::from_bytes(&nm1).is_ok());
                assert!(c::SecretKey::from_bytes(&one[1..]).is_err(), "short");
                let mut long = vec![0u8];
                long.extend_from_slice(&one);
                assert!(c::SecretKey::from_bytes(&long).is_err(), "long");
            }

            #[test]
            fn scalar_multiples_and_both_point_encodings_match_the_oracle() {
                let o = oracle($name);
                assert!(o["mul"].len() >= 25, "{} rows", o["mul"].len());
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
                }
                // both parities of Y occur among the points, so both branches of decompression ran
                let odd = o["mul"].iter().filter(|r| r[4].starts_with("03")).count();
                assert!(
                    odd > 0 && odd < o["mul"].len(),
                    "parities: {odd} of {}",
                    o["mul"].len()
                );
            }

            #[test]
            fn ecdh_matches_the_oracle_and_is_symmetric() {
                let o = oracle($name);
                for r in &o["ecdh"] {
                    let key = c::SecretKey::from_bytes(&unhex(&r[2])).unwrap();
                    let peer = c::PublicKey::from_sec1_uncompressed(&unhex(&r[3])).unwrap();
                    let z = c::ecdh(&key, &peer).unwrap();
                    assert_eq!(z.as_bytes()[..], unhex(&r[4])[..], "d = {}", r[2]);
                }
                let a = c::SecretKey::from_bytes(&unhex(&o["mul"][12][2])).unwrap();
                let b = c::SecretKey::from_bytes(&unhex(&o["mul"][14][2])).unwrap();
                assert_eq!(
                    c::ecdh(&a, &b.public_key()).unwrap().as_bytes(),
                    c::ecdh(&b, &a.public_key()).unwrap().as_bytes()
                );
            }

            #[test]
            fn ecdsa_with_a_nonce_matches_the_oracle_in_raw_and_der_form() {
                let o = oracle($name);
                for r in &o["sig"] {
                    let key = c::SecretKey::from_bytes(&unhex(&r[2])).unwrap();
                    let (k, digest, sig) = (unhex(&r[3]), unhex(&r[4]), unhex(&r[5]));
                    let got = e::sign_with_nonce(&key, &digest, &k).expect("signs");
                    assert_eq!(got[..], sig[..], "d = {}", r[2]);
                    let public = key.public_key();
                    assert_eq!(e::verify(&public, &digest, &sig), Ok(()));
                    let der = e::encode_der(&sig).unwrap();
                    assert!(der.len() <= e::MAX_DER_LEN);
                    assert_eq!(e::parse_der(&der).unwrap()[..], sig[..]);
                    assert_eq!(e::verify_der(&public, &digest, &der), Ok(()));
                    // a changed digest, signature or key is refused
                    let mut bad = digest.clone();
                    bad[0] ^= 1;
                    assert!(e::verify(&public, &bad, &sig).is_err());
                    let mut bad = sig.clone();
                    *bad.last_mut().unwrap() ^= 1;
                    assert!(e::verify(&public, &digest, &bad).is_err());
                    let other = c::SecretKey::from_bytes(&unhex(&o["mul"][13][2]))
                        .unwrap()
                        .public_key();
                    assert!(e::verify(&other, &digest, &sig).is_err());
                }
            }

            #[test]
            fn points_that_are_not_public_keys_are_refused() {
                let (p, n, gx, gy) = params();
                let l = c::SCALAR_LEN;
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
                    c::PublicKey::from_sec1_uncompressed(&sec1(
                        &[0u8; c::SCALAR_LEN],
                        &[0u8; c::SCALAR_LEN]
                    ))
                    .is_err(),
                    "(0, 0)"
                );
                // coordinates not below p: p itself, and p + 1 (which is the same field element)
                assert!(
                    c::PublicKey::from_sec1_uncompressed(&sec1(&p, &gy)).is_err(),
                    "x = p"
                );
                assert!(
                    c::PublicKey::from_sec1_uncompressed(&sec1(&gx, &p)).is_err(),
                    "y = p"
                );
                assert!(
                    c::PublicKey::from_sec1_uncompressed(&sec1(&be_inc(&p), &gy)).is_err(),
                    "x = p + 1"
                );
                let mut x_plus_p = vec![0u8; l];
                x_plus_p.copy_from_slice(&gx);
                assert!(
                    c::PublicKey::from_sec1_uncompressed(&sec1(&[0xffu8; c::SCALAR_LEN], &gy))
                        .is_err()
                );
                // a valid point whose coordinate is written as `c + p` (when that still fits the field width) is a
                // non-canonical encoding of it and is refused, whichever form it comes in
                let mut shifted = 0;
                for r in &oracle($name)["mul"] {
                    let q = unhex(&r[3]);
                    let (x, y) = (&q[1..=l], &q[1 + l..]);
                    if let Some(xp) = be_add(x, &p) {
                        shifted += 1;
                        assert!(
                            c::PublicKey::from_sec1_uncompressed(&sec1(&xp, y)).is_err(),
                            "x + p"
                        );
                        let mut comp = vec![unhex(&r[4])[0]];
                        comp.extend_from_slice(&xp);
                        assert!(
                            c::PublicKey::from_sec1_compressed(&comp).is_err(),
                            "compressed x + p"
                        );
                    }
                    if let Some(yp) = be_add(y, &p) {
                        shifted += 1;
                        assert!(
                            c::PublicKey::from_sec1_uncompressed(&sec1(x, &yp)).is_err(),
                            "y + p"
                        );
                    }
                }
                // p is within 2^96 of a power of two for P-224 and P-192, where only a tiny coordinate can be shifted
                assert!(
                    shifted > 0 || p[0] == 0xff,
                    "no coordinate could be shifted"
                );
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
                assert!(c::PublicKey::from_sec1_compressed(&comp).is_ok());
                let mut v = comp.clone();
                v[0] = 4;
                assert!(
                    c::PublicKey::from_sec1_compressed(&v).is_err(),
                    "04 as compressed"
                );
                v[0] = 0;
                assert!(c::PublicKey::from_sec1_compressed(&v).is_err());
                let mut v = vec![2u8];
                v.extend_from_slice(&p);
                assert!(c::PublicKey::from_sec1_compressed(&v).is_err(), "x = p");
                v[0] = 3;
                assert!(
                    c::PublicKey::from_sec1_compressed(&v).is_err(),
                    "x = p, odd"
                );
                assert!(c::PublicKey::from_sec1_compressed(&comp[..comp.len() - 1]).is_err());
                let mut long = comp.clone();
                long.push(0);
                assert!(c::PublicKey::from_sec1_compressed(&long).is_err());
                // about half of all x are not the abscissa of a point; the others decompress to a point that is
                // on the curve (re-parsing the uncompressed form checks the equation) with the parity asked for
                let (mut yes, mut no) = (0, 0);
                for x in 1u8..=40 {
                    let mut v = vec![2u8; 1];
                    let mut xs = vec![0u8; l];
                    *xs.last_mut().unwrap() = x;
                    v.extend_from_slice(&xs);
                    for parity in [2u8, 3] {
                        v[0] = parity;
                        match c::PublicKey::from_sec1_compressed(&v) {
                            Ok(key) => {
                                yes += 1;
                                assert_eq!(key.to_sec1_compressed()[..], v[..]);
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
                assert!(yes >= 10 && no >= 10, "{yes} points, {no} refusals");
                let _ = n;
            }
        }
    };
}

suite!(p224, p224, p224, "P-224");
#[cfg(feature = "secp256k1")]
suite!(secp256k1, secp256k1, secp256k1, "secp256k1");
#[cfg(feature = "ecc-p192")]
suite!(p192, p192, p192, "P-192");
#[cfg(feature = "brainpool")]
suite!(bp224r1, bp224r1, bp224r1, "brainpoolP224r1");
#[cfg(feature = "brainpool")]
suite!(bp256r1, bp256r1, bp256r1, "brainpoolP256r1");
#[cfg(feature = "brainpool")]
suite!(bp320r1, bp320r1, bp320r1, "brainpoolP320r1");
#[cfg(feature = "brainpool")]
suite!(bp384r1, bp384r1, bp384r1, "brainpoolP384r1");
#[cfg(feature = "brainpool")]
suite!(bp512r1, bp512r1, bp512r1, "brainpoolP512r1");

// ------------------------------------------------------------------------------------ RFC 6979 appendix A.2.3 to A.2.7

#[cfg(all(feature = "hmac", feature = "sha2"))]
mod rfc6979 {
    use super::*;
    use cryptokit::hmac::Hmac;
    use cryptokit::sha2::{Sha224, Sha256, Sha384, Sha512, sha224, sha256, sha384, sha512};

    /// RFC 6979 3.2 takes its HMAC from the hash of the digest.
    struct HmacOf(&'static str);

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

    fn digest(hash: &str, msg: &[u8]) -> Option<Vec<u8>> {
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

    /// The file has the ten vectors of each appendix section (five hashes, "sample" and "test"), none dropped by the
    /// script that copied them.
    #[test]
    fn the_vector_file_has_the_fifty_vectors_of_the_appendix() {
        let all = rows("rfc6979_ecdsa.tsv");
        assert_eq!(all.len(), 50);
        for curve in ["P-192", "P-224", "P-256", "P-384", "P-521"] {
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
    }

    macro_rules! vectors {
        ($test:ident, $curve:ident, $ecdsa:ident, $name:literal) => {
            #[test]
            fn $test() {
                use cryptokit::ecdsa::$ecdsa as e;
                use cryptokit::$curve as c;
                let mut run = 0;
                let mut skipped = 0;
                for r in rows("rfc6979_ecdsa.tsv")
                    .into_iter()
                    .filter(|r| r[0] == $name)
                {
                    let hash: &'static str = match r[4].as_str() {
                        "SHA-1" => "SHA-1",
                        "SHA-224" => "SHA-224",
                        "SHA-256" => "SHA-256",
                        "SHA-384" => "SHA-384",
                        "SHA-512" => "SHA-512",
                        other => panic!("{other}"),
                    };
                    let Some(digest) = digest(hash, r[5].as_bytes()) else {
                        skipped += 1; // SHA-1 without the `sha1` feature
                        continue;
                    };
                    let l = c::SCALAR_LEN;
                    let key = c::SecretKey::from_bytes(&unhex_len(&r[1], l)).unwrap();
                    let mut public = vec![4u8];
                    public.extend(unhex_len(&r[2], l));
                    public.extend(unhex_len(&r[3], l));
                    assert_eq!(
                        key.public_key().to_sec1_uncompressed()[..],
                        public[..],
                        "public key"
                    );
                    let mut want = unhex_len(&r[7], l);
                    want.extend(unhex_len(&r[8], l));
                    let with = format!("{} {}", r[4], r[5]);
                    // the nonce the RFC derives gives the RFC's signature
                    let k = unhex_len(&r[6], l);
                    assert_eq!(
                        e::sign_with_nonce(&key, &digest, &k).unwrap()[..],
                        want[..],
                        "{with}: with k"
                    );
                    // and the derivation itself arrives at that nonce: the same signature, deterministically
                    let det = e::sign_deterministic(&key, &digest, &HmacOf(hash)).unwrap();
                    assert_eq!(det[..], want[..], "{with}: RFC 6979 derivation");
                    let pk = c::PublicKey::from_sec1_uncompressed(&public).unwrap();
                    assert_eq!(e::verify(&pk, &digest, &want), Ok(()), "{with}: verify");
                    run += 1;
                }
                assert_eq!(run + skipped, 10, "ten vectors of the appendix");
                assert!(run >= 8, "{run} run");
            }
        };
    }

    #[cfg(feature = "ecc-p192")]
    vectors!(p192_a_2_3, p192, p192, "P-192");
    vectors!(p224_a_2_4, p224, p224, "P-224");
    vectors!(p256_a_2_5, p256, p256, "P-256");
    vectors!(p384_a_2_6, p384, p384, "P-384");
    vectors!(p521_a_2_7, p521, p521, "P-521");
}

// ------------------------------------------------------------------------------------------- RFC 6605 DNSSEC examples

/// The DNSKEY of RFC 6605 section 6 is the bare `X || Y` and its RRSIG the bare `r || s`; the signature covers the data
/// of RFC 4034 section 3.1.8.1. Both published examples (algorithms 13 and 14) verify.
#[cfg(feature = "sha2")]
#[test]
fn the_dnssec_examples_of_rfc_6605_verify_from_raw_xy_and_raw_rs() {
    use cryptokit::ecdsa;
    use cryptokit::sha2::{sha256, sha384};
    let mut seen = 0;
    for r in rows("rfc6605_dnssec.tsv") {
        let (key, signed, sig) = (unhex(&r[1]), unhex(&r[2]), unhex(&r[3]));
        match r[0].as_str() {
            "P-256" => {
                let public = cryptokit::p256::PublicKey::from_xy(&key).expect("DNSKEY X || Y");
                assert_eq!(ecdsa::p256::verify(&public, &sha256(&signed), &sig), Ok(()));
                let mut bad = sig.clone();
                bad[0] ^= 1;
                assert!(ecdsa::p256::verify(&public, &sha256(&signed), &bad).is_err());
                assert!(ecdsa::p256::verify(&public, &sha256(&signed[1..]), &sig).is_err());
            }
            "P-384" => {
                let public = cryptokit::p384::PublicKey::from_xy(&key).expect("DNSKEY X || Y");
                assert_eq!(ecdsa::p384::verify(&public, &sha384(&signed), &sig), Ok(()));
                let mut bad = sig.clone();
                bad[0] ^= 1;
                assert!(ecdsa::p384::verify(&public, &sha384(&signed), &bad).is_err());
            }
            other => panic!("{other}"),
        }
        seen += 1;
    }
    assert_eq!(seen, 2);
}

// ------------------------------------------------------------------------------------------------ not built

/// secp256k1 is built from served text: `p` and `y^2 = x^3 + 7` from RFC 9380 section 8.7, the order `n` from RFC 9591
/// section 6.5, and the base point derived (`tests/data/secp256k1_derive_g.py`) from the five (scalar, compressed point)
/// pairs of RFC 9591 appendix E.5, because SEC 2 is not served. This test feeds the same five pairs through the crate:
/// the public key of each scalar is the RFC's point, so `G` is the one the RFC computed with.
#[cfg(feature = "secp256k1")]
#[test]
fn secp256k1_generator_reproduces_the_rfc_9591_appendix_e_5_points() {
    let pairs = [
        (
            "0d004150d27c3bf2a42f312683d35fac7394b1e9e318249c1bfe7f0795a83114",
            "02f37c34b66ced1fb51c34a90bdae006901f10625cc06c4f64663b0eae87d87b4f",
        ),
        (
            "841d3a6450d7580b4da83c8e618414d0f024391f2aeb511d7579224420aa81f0",
            "03c699af97d26bb4d3f05232ec5e1938c12f1e6ae97643c8f8f11c9820303f1904",
        ),
        (
            "8d2624f532af631377f33cf44b5ac5f849067cae2eacb88680a31e77c79b5a80",
            "02fa2aaccd51b948c9dc1a325d77226e98a5a3fe65fe9ba213761a60123040a45e",
        ),
        (
            "2b19b13f193f4ce83a399362a90cdc1e0ddcd83e57089a7af0bdca71d47869b2",
            "03077507ba327fc074d2793955ef3410ee3f03b82b4cdc2370f71d865beb926ef6",
        ),
        (
            "7a443bde83dc63ef52dda354005225ba0e553243402a4705ce28ffaafe0f5b98",
            "02ad53031ddfbbacfc5fbda3d3b0c2445c8e3e99cbc4ca2db2aa283fa68525b135",
        ),
    ];
    for (secret, point) in pairs {
        let key = cryptokit::secp256k1::SecretKey::from_bytes(&unhex(secret)).unwrap();
        assert_eq!(
            key.public_key().to_sec1_compressed()[..],
            unhex(point)[..],
            "{secret}"
        );
    }
}

/// secp160r1, secp160r2, secp160k1, secp192k1 and secp224k1: the same reason.
#[test]
#[ignore = "not implemented: pk.secp_small_curves: their parameters are in no served specification"]
fn secp_small_koblitz_curves() {}
