//! DSA and finite-field Diffie-Hellman against OpenSSL 3.5.6 (through its command line and the Python `cryptography` package
//! that links it) as a second, independent implementation.
//!
//! `tests/data/ossl_dsa.tsv` and `tests/data/ossl_dh.tsv` are ORACLE DATA made by `tests/data/ossl_ff_oracle.py`; this test
//! reads only them and needs no OpenSSL. The other direction (cryptokit signs and derives, OpenSSL verifies and derives) is
//! `tests/crosscheck_emit.rs` plus `ossl_ff_oracle.py back`, run by hand, result in `docs/notes/crosscheck-pk.md`.
//!
//! * DSA: parameters OpenSSL generated for (L, N) of (1024, 160), (2048, 224), (2048, 256) and (3072, 256) are accepted by
//!   `dsa::Parameters::new` and pass its strong validation; the public key of each private value is OpenSSL's; and
//!   `verify_der` accepts OpenSSL's signature over SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512 digests (shorter and longer
//!   than `q`, so the leftmost-bits rule is exercised) and refuses it for another digest.
//! * DH: for every named group of OpenSSL's table (`modp_1536` to `modp_8192`, `dh_1024_160`, `dh_2048_224`, `dh_2048_256`,
//!   `ffdhe2048` to `ffdhe8192`) the prime, generator and subgroup order are cryptokit's named constants, and the public
//!   values and the shared secret are the same from both sides, through `dh`, and through `ffdhe` for the RFC 7919 groups.
//!   OpenSSL has no table entry for the Oakley groups 1 and 2 (768 and 1024 bits); those are not cross-checked here.

#![cfg(all(feature = "dsa", feature = "ffdh"))]
#![allow(clippy::pedantic)]

use cryptokit::{dh, dsa, ffdhe, modp};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn lines(path: &str) -> Vec<Vec<String>> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').map(str::to_string).collect())
        .collect()
}

/// `s` without leading zero octets (OpenSSL's numbers are minimal, cryptokit's constants are padded).
fn trim(v: &[u8]) -> &[u8] {
    let i = v.iter().position(|&b| b != 0).unwrap_or(v.len());
    &v[i..]
}

#[test]
#[cfg_attr(miri, ignore)]
fn dsa_agrees_with_openssl_3_5_6() {
    let mut params: Option<dsa::Parameters> = None;
    let mut key: Option<dsa::PublicKey> = None;
    let mut checked = 0;
    let mut sizes = std::collections::BTreeSet::new();
    for r in lines("tests/data/ossl_dsa.tsv") {
        match r[0].as_str() {
            "dsaparams" => {
                let p = dsa::Parameters::new(&unhex(&r[3]), &unhex(&r[4]), &unhex(&r[5])).unwrap();
                p.validate_strong(8).unwrap();
                assert_eq!(
                    (p.l(), p.n()),
                    (r[1].parse().unwrap(), r[2].parse().unwrap())
                );
                sizes.insert((p.l(), p.n()));
                params = Some(p);
            }
            "key" => {
                let p = params.as_ref().unwrap();
                let sk = dsa::SecretKey::from_bytes(p, &unhex(&r[3])).unwrap();
                let pk = sk.public_key();
                assert_eq!(trim(&pk.y_be()), trim(&unhex(&r[4])), "y = g^x mod p");
                key = Some(dsa::PublicKey::from_bytes(p, &unhex(&r[4])).unwrap());
            }
            "sig" => {
                let (digest, der) = (unhex(&r[5]), unhex(&r[6]));
                let pk = key.as_ref().unwrap();
                dsa::verify_der(pk, &digest, &der)
                    .unwrap_or_else(|e| panic!("{} {}: {e:?}", r[1], r[4]));
                let mut other = digest.clone();
                other[0] ^= 0x80;
                assert!(dsa::verify_der(pk, &other, &der).is_err());
                let mut bad = der.clone();
                *bad.last_mut().unwrap() ^= 1;
                assert!(dsa::verify_der(pk, &digest, &bad).is_err());
                checked += 1;
            }
            k => panic!("{k}"),
        }
    }
    assert_eq!(sizes.len(), 4);
    assert_eq!(checked, 4 * 2 * 5 * 2);
}

#[test]
#[cfg_attr(miri, ignore)]
fn dh_agrees_with_openssl_3_5_6() {
    let mut seen = 0;
    for r in lines("tests/data/ossl_dh.tsv") {
        let name = r[0].as_str();
        let (p, g) = (unhex(&r[1]), unhex(&r[2]));
        let q = (r[3] != "-").then(|| unhex(&r[3]));
        // OpenSSL's group is cryptokit's named constant
        let named = match name {
            "modp_1536" => Some(modp::NamedGroup::Modp1536),
            "modp_2048" => Some(modp::NamedGroup::Modp2048),
            "modp_3072" => Some(modp::NamedGroup::Modp3072),
            "modp_4096" => Some(modp::NamedGroup::Modp4096),
            "modp_6144" => Some(modp::NamedGroup::Modp6144),
            "modp_8192" => Some(modp::NamedGroup::Modp8192),
            "dh_1024_160" => Some(modp::NamedGroup::Rfc5114_1024_160),
            "dh_2048_224" => Some(modp::NamedGroup::Rfc5114_2048_224),
            "dh_2048_256" => Some(modp::NamedGroup::Rfc5114_2048_256),
            _ => None,
        };
        let ffdhe_group = match name {
            "ffdhe2048" => Some(ffdhe::Group::Ffdhe2048),
            "ffdhe3072" => Some(ffdhe::Group::Ffdhe3072),
            "ffdhe4096" => Some(ffdhe::Group::Ffdhe4096),
            "ffdhe6144" => Some(ffdhe::Group::Ffdhe6144),
            "ffdhe8192" => Some(ffdhe::Group::Ffdhe8192),
            _ => None,
        };
        let group = if let Some(n) = named {
            assert_eq!(n.prime_be(), p, "{name}: p");
            assert_eq!(n.generator_be(), g, "{name}: g");
            if let Some(q) = &q {
                assert_eq!(trim(&n.subgroup_order_be()), trim(q), "{name}: q");
            }
            n.group()
        } else {
            let f = ffdhe_group.unwrap();
            assert_eq!(f.prime_be(), p, "{name}: p");
            assert!(
                q.is_none()
                    || trim(&q.clone().unwrap())
                        == trim(&{
                            // q = (p - 1) / 2: p is a safe prime, and OpenSSL prints it for ffdhe groups
                            let mut half = p.clone();
                            *half.last_mut().unwrap() -= 1;
                            let mut carry = 0u8;
                            for b in half.iter_mut() {
                                let v = *b;
                                *b = (v >> 1) | carry;
                                carry = (v & 1) << 7;
                            }
                            half
                        })
            );
            dh::Group::safe_prime(&p, &g).unwrap()
        };
        let (xa, xb) = (unhex(&r[4]), unhex(&r[6]));
        let (ya, yb, z) = (unhex(&r[5]), unhex(&r[7]), unhex(&r[8]));
        // the exponent as given: x = c + 1 with c the octets (the clause of `dh::SecretKey`), so pass x - 1
        let make = |x: &[u8]| {
            let bits = x.len() * 8 - x[0].leading_zeros() as usize;
            let grp = group.clone().with_exponent_bits(bits).unwrap();
            let mut c = x[x.len() - bits.div_ceil(8)..].to_vec();
            for b in c.iter_mut().rev() {
                let (v, borrow) = b.overflowing_sub(1);
                *b = v;
                if !borrow {
                    break;
                }
            }
            dh::SecretKey::from_random_octets(&grp, &c).unwrap()
        };
        let (a, b) = (make(&xa), make(&xb));
        assert_eq!(a.public_key().as_bytes(), &ya[..], "{name}: g^xa");
        assert_eq!(b.public_key().as_bytes(), &yb[..], "{name}: g^xb");
        let z1 = dh::agree(&a, &dh::PublicKey::from_bytes(b.group(), &yb).unwrap()).unwrap();
        let z2 = dh::agree(&b, &dh::PublicKey::from_bytes(a.group(), &ya).unwrap()).unwrap();
        assert_eq!(z1.as_bytes(), &z[..], "{name}: shared secret from a");
        assert_eq!(z2.as_bytes(), &z[..], "{name}: shared secret from b");
        // the RFC 7919 module, whose exponent has exactly 8 * exponent_len bits with the top one set
        if let Some(f) = ffdhe_group {
            assert_eq!(xa.len(), f.exponent_len());
            assert!(xa[0] & 0x80 != 0 && xb[0] & 0x80 != 0);
            let fa = ffdhe::SecretKey::from_random_octets(f, &xa).unwrap();
            let fb = ffdhe::SecretKey::from_random_octets(f, &xb).unwrap();
            assert_eq!(fa.public_key().as_bytes(), &ya[..]);
            let pb = ffdhe::PublicKey::from_bytes(f, &yb).unwrap();
            assert_eq!(ffdhe::agree(&fa, &pb).unwrap().as_bytes(), &z[..]);
            let pa = ffdhe::PublicKey::from_bytes(f, &ya).unwrap();
            assert_eq!(ffdhe::agree(&fb, &pa).unwrap().as_bytes(), &z[..]);
        }
        seen += 1;
    }
    assert_eq!(seen, 14);
}
