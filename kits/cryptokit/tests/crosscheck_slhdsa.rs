//! SLH-DSA (FIPS 205) against OpenSSL 3.5.6 as a second, independent implementation, all twelve parameter sets.
//!
//! `tests/data/ossl_slhdsa.tsv` is ORACLE DATA made by `tests/data/ossl_slhdsa_oracle.py` with the OpenSSL command line
//! (keys from the seed `SK.seed || SK.prf || PK.seed`, deterministic, hedged and `message-encoding:0` signing). This test reads
//! only that file and needs no OpenSSL. For every row: the public key of the seed must be OpenSSL's; cryptokit must reproduce
//! OpenSSL's signature bit for bit (all four kinds), and where the row carries the whole signature, cryptokit's *verifier*
//! must accept it (and reject it with one bit flipped). The other direction (cryptokit signs, OpenSSL verifies) is
//! `tests/crosscheck_emit.rs` plus `tests/data/ossl_slhdsa_oracle.py back`, run by hand, result in
//! `docs/notes/crosscheck-pk.md`.

#![cfg(feature = "slhdsa")]
#![allow(clippy::pedantic)]

use cryptokit::sha2::sha256;
use cryptokit::slhdsa::{ParameterSet, PublicKey, SlhDsaKey};

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").unwrap();
        s
    })
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn set_of(name: &str) -> ParameterSet {
    ParameterSet::ALL
        .into_iter()
        .find(|s| s.name() == name)
        .unwrap()
}

#[test]
#[cfg_attr(miri, ignore)]
fn openssl_3_5_6_and_cryptokit_agree_on_every_slh_dsa_set() {
    let text = std::fs::read_to_string("tests/data/ossl_slhdsa.tsv").unwrap();
    let mut rows = 0;
    let mut full = 0;
    let mut sets = std::collections::BTreeSet::new();
    for line in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 8);
        let set = set_of(f[0]);
        let n = set.n();
        let seed = unhex(f[1]);
        let pk = unhex(f[2]);
        let (msg, ctx) = (unhex(f[4]), unhex(f[5]));
        let key = SlhDsaKey::from_seeds(set, &seed[..n], &seed[n..2 * n], &seed[2 * n..]).unwrap();
        assert_eq!(key.public_key().as_bytes(), &pk[..], "{}: public key", f[0]);
        let sig = match f[3] {
            "det" => key.sign_deterministic(&msg, &ctx).unwrap(),
            "hedged" => key.sign_with_rand(&msg, &ctx, &unhex(f[6])).unwrap(),
            "internal" => key.sign_internal(&msg, Some(&seed[2 * n..])).unwrap(),
            k => panic!("kind {k}"),
        };
        if let Some(d) = f[7].strip_prefix("sha256:") {
            assert_eq!(hex(&sha256(&sig)), d, "{} {}: signature", f[0], f[3]);
        } else {
            let theirs = unhex(f[7]);
            assert_eq!(sig, theirs, "{} {}: signature", f[0], f[3]);
            // the verifier on OpenSSL's own bytes
            let pubkey = PublicKey::from_bytes(set, &pk).unwrap();
            pubkey.verify(&msg, &ctx, &theirs).unwrap();
            let mut bad = theirs.clone();
            bad[theirs.len() / 3] ^= 0x10;
            assert!(pubkey.verify(&msg, &ctx, &bad).is_err());
            full += 1;
        }
        sets.insert(f[0].to_string());
        rows += 1;
    }
    assert_eq!(sets.len(), 12);
    assert_eq!(rows, 48);
    assert_eq!(full, 12);
}
