//! RSA against OpenSSL 3.5.6 (through the Python `cryptography` package that links it and, for the exponent 17, the command
//! line) as a second, independent implementation: RSASSA-PSS with a salt of 0, `hLen` and the largest length and a MGF1 hash
//! that differs from the hash, RSAES-OAEP with every pair of SHA-1/224/256/384/512 and an empty and a non-empty label,
//! RSASSA-PKCS1-v1_5 with every hash of `HashAlg` that OpenSSL offers (SHA-512/224, SHA-512/256 and SHA3 included), and
//! RSAES-PKCS1-v1_5, on two keys OpenSSL generated (3072 bits with `e = 65537`, 2048 bits with `e = 17`).
//!
//! `tests/data/ossl_rsa.tsv` is ORACLE DATA made by `tests/data/ossl_rsa_oracle.py`; this test reads only it and needs no
//! OpenSSL. The keys are loaded as CRT keys (`from_components_be_bytes`, which checks that `n = p q` and that the
//! exponents agree) and as `(n, e, d)` with the factors recovered, and `check_pair` must hold. The earlier table
//! `rsa_ext_oracle.tsv` (`tests/rsa_ext.rs`) has `MGF1` equal to the hash. The other direction (cryptokit signs and encrypts,
//! OpenSSL verifies and decrypts) is `tests/crosscheck_emit.rs` plus `ossl_rsa_oracle.py back`, run by hand, result in
//! `docs/notes/crosscheck-pk.md`.
#![cfg(all(
    feature = "rsa",
    feature = "sha1",
    feature = "sha2",
    feature = "sha3",
    feature = "md2",
    feature = "md5"
))]
#![allow(clippy::pedantic)]
#![allow(
    dead_code,
    unused_variables,
    unused_mut,
    unused_imports,
    reason = "built under feature subsets: the parts for an absent feature are unused"
)]
#[path = "common/rsa_hashes.rs"]
mod hashes;

use cryptokit::rsa::{HashAlg, RsaPrivateKey, RsaPublicKey};
use hashes::{AllHasher, digest};
use std::collections::BTreeMap;

fn unhex(s: &str) -> Vec<u8> {
    let s = if s.len() % 2 == 1 {
        format!("0{s}")
    } else {
        s.to_string()
    };
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn hash_named(name: &str) -> HashAlg {
    match name {
        "sha1" => HashAlg::Sha1,
        "sha224" => HashAlg::Sha224,
        "sha256" => HashAlg::Sha256,
        "sha384" => HashAlg::Sha384,
        "sha512" => HashAlg::Sha512,
        "sha512_224" => HashAlg::Sha512_224,
        "sha512_256" => HashAlg::Sha512_256,
        "sha3_224" => HashAlg::Sha3_224,
        "sha3_256" => HashAlg::Sha3_256,
        "sha3_384" => HashAlg::Sha3_384,
        "sha3_512" => HashAlg::Sha3_512,
        other => panic!("unknown hash {other}"),
    }
}

struct Key {
    n: Vec<u8>,
    e: Vec<u8>,
    d: Vec<u8>,
    crt: RsaPrivateKey,
}

fn load() -> (BTreeMap<String, Key>, Vec<Vec<String>>) {
    let text = std::fs::read_to_string("tests/data/ossl_rsa.tsv").unwrap();
    let mut keys = BTreeMap::new();
    let mut rows = vec![];
    for l in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let f: Vec<String> = l.split('\t').map(str::to_string).collect();
        if f[0] == "key" {
            let v: Vec<Vec<u8>> = f[2..].iter().map(|x| unhex(x)).collect();
            let crt = RsaPrivateKey::from_components_be_bytes(
                &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7],
            )
            .unwrap();
            assert!(crt.check_pair().unwrap());
            let plain = RsaPrivateKey::from_be_bytes_with_factors(&v[0], &v[1], &v[2]).unwrap();
            assert!(plain.check_pair().unwrap());
            keys.insert(
                f[1].clone(),
                Key {
                    n: v[0].clone(),
                    e: v[1].clone(),
                    d: v[2].clone(),
                    crt,
                },
            );
        } else {
            rows.push(f);
        }
    }
    (keys, rows)
}

#[test]
#[cfg_attr(miri, ignore)]
fn rsa_agrees_with_openssl_3_5_6() {
    let (keys, rows) = load();
    assert_eq!(keys.len(), 2);
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for r in rows {
        let key = &keys[&r[1]];
        let public = RsaPublicKey::from_be_bytes(&key.n, &key.e).unwrap();
        match r[0].as_str() {
            "pss" => {
                let (alg, mgf, salt) = (
                    hash_named(&r[2]),
                    hash_named(&r[3]),
                    r[4].parse::<usize>().unwrap(),
                );
                let (msg, sig) = (unhex(&r[5]), unhex(&r[6]));
                let dg = digest(alg, &msg);
                public
                    .verify_pss(&AllHasher, alg, mgf, salt, &dg, &sig)
                    .unwrap_or_else(|e| panic!("{} {} {} salt {salt}: {e:?}", r[1], r[2], r[3]));
                // refused for another salt length, another MGF1 hash, another digest
                assert!(
                    public
                        .verify_pss(&AllHasher, alg, mgf, salt + 1, &dg, &sig)
                        .is_err()
                );
                let mut other = dg.clone();
                other[0] ^= 1;
                assert!(
                    public
                        .verify_pss(&AllHasher, alg, mgf, salt, &other, &sig)
                        .is_err()
                );
                let wrong = if mgf == HashAlg::Sha1 {
                    HashAlg::Sha256
                } else {
                    HashAlg::Sha1
                };
                assert!(
                    public
                        .verify_pss(&AllHasher, alg, wrong, salt, &dg, &sig)
                        .is_err()
                );
            }
            "oaep" => {
                let (alg, mgf) = (hash_named(&r[2]), hash_named(&r[3]));
                let (label, msg, ct) = (unhex(&r[4]), unhex(&r[5]), unhex(&r[6]));
                let got = key
                    .crt
                    .decrypt_oaep(&AllHasher, alg, mgf, &label, &ct)
                    .unwrap_or_else(|e| panic!("{} {} {}: {e:?}", r[1], r[2], r[3]));
                assert_eq!(got, msg);
                // a different label is a decryption error
                let mut other = label.clone();
                other.push(1);
                assert!(
                    key.crt
                        .decrypt_oaep(&AllHasher, alg, mgf, &other, &ct)
                        .is_err()
                );
            }
            "pkcs1" => {
                let alg = hash_named(&r[2]);
                let (msg, sig) = (unhex(&r[3]), unhex(&r[4]));
                let dg = digest(alg, &msg);
                assert_eq!(
                    key.crt.sign_pkcs1_v15(alg, &dg).unwrap(),
                    sig,
                    "{} {}",
                    r[1],
                    r[2]
                );
                public.verify_pkcs1_v15(alg, &dg, &sig).unwrap();
                let mut other = dg.clone();
                other[0] ^= 1;
                assert!(public.verify_pkcs1_v15(alg, &other, &sig).is_err());
                let plain = RsaPrivateKey::from_be_bytes(&key.n, &key.e, &key.d).unwrap();
                assert_eq!(plain.sign_pkcs1_v15(alg, &dg).unwrap(), sig);
            }
            "pkcs1enc" => {
                let (msg, ct) = (unhex(&r[2]), unhex(&r[3]));
                assert_eq!(key.crt.decrypt_pkcs1_v15(&ct).unwrap(), msg);
            }
            k => panic!("{k}"),
        }
        *counts.entry(r[0].clone()).or_default() += 1;
    }
    assert_eq!(counts["pss"], 162);
    assert_eq!(counts["oaep"], 100);
    assert_eq!(counts["pkcs1"], 22);
    assert_eq!(counts["pkcs1enc"], 6);
}
