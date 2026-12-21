//! ML-KEM (FIPS 203) and ML-DSA (FIPS 204) against OpenSSL 3.5.6 as a second, independent implementation.
//!
//! `tests/data/ossl_mlkem.tsv` and `tests/data/ossl_mldsa.tsv` are ORACLE DATA made by `tests/data/ossl_pq_oracle.py` with the
//! OpenSSL command line; this test reads only them and needs no OpenSSL. The other direction (cryptokit produces, OpenSSL
//! checks) is `tests/crosscheck_emit.rs` plus `ossl_pq_oracle.py back`, run by hand, result in `docs/notes/crosscheck-pk.md`.
//!
//! ML-KEM, per row: key generation from the seed `d || z` gives OpenSSL's encapsulation key and its expanded decapsulation key
//! (FIPS 203 section 7.1) byte for byte; encapsulating the message `m` gives OpenSSL's ciphertext and shared secret;
//! decapsulating OpenSSL's ciphertext gives the shared secret; and a ciphertext with one bit flipped gives the same
//! implicit-rejection secret `J(z || c)` as OpenSSL's.
//!
//! ML-DSA, per row: key generation from `xi` gives OpenSSL's public key and expanded private key; signing (deterministic,
//! hedged with a given `rnd`, over a caller-built `M'`, over an external `mu`) gives OpenSSL's signature bit for bit; and the
//! verifier accepts OpenSSL's signature and rejects it with one bit flipped.

#![cfg(all(feature = "mlkem", feature = "mldsa"))]
#![allow(clippy::pedantic)]

use cryptokit::{mldsa, mlkem};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn rows(path: &str) -> Vec<Vec<String>> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').map(str::to_string).collect())
        .collect()
}

fn arr<const N: usize>(b: &[u8]) -> [u8; N] {
    b.try_into().unwrap()
}

#[test]
#[cfg_attr(miri, ignore)]
fn ml_kem_agrees_with_openssl_3_5_6() {
    let mut n = 0;
    for f in rows("tests/data/ossl_mlkem.tsv") {
        let set = match f[0].as_str() {
            "ML-KEM-512" => mlkem::ParameterSet::MlKem512,
            "ML-KEM-768" => mlkem::ParameterSet::MlKem768,
            "ML-KEM-1024" => mlkem::ParameterSet::MlKem1024,
            s => panic!("{s}"),
        };
        let seed = unhex(&f[1]);
        let (ek, dk) = mlkem::generate_from_seed(set, &arr(&seed[..32]), &arr(&seed[32..]));
        assert_eq!(ek.as_bytes(), &unhex(&f[2])[..], "{} ek", f[0]);
        assert_eq!(dk.as_bytes(), &unhex(&f[3])[..], "{} dk", f[0]);
        // the encapsulation key as OpenSSL wrote it is accepted (the FIPS 203 section 7.2 input check)
        let ek2 = mlkem::EncapsulationKey::from_bytes(set, &unhex(&f[2])).unwrap();
        let (ct, ss) = mlkem::encapsulate_with_message(&ek2, &arr(&unhex(&f[4])));
        assert_eq!(ct, unhex(&f[5]), "{} ciphertext", f[0]);
        assert_eq!(
            ss.as_bytes()[..],
            unhex(&f[6])[..],
            "{} shared secret",
            f[0]
        );
        // the decapsulation key as OpenSSL wrote it is accepted (the section 7.3 checks) and decapsulates
        let dk2 = mlkem::DecapsulationKey::from_bytes(set, &unhex(&f[3])).unwrap();
        let got = mlkem::decapsulate(&dk2, &unhex(&f[5])).unwrap();
        assert_eq!(got.as_bytes()[..], unhex(&f[6])[..]);
        // implicit rejection
        let mut bad = unhex(&f[5]);
        let idx: usize = f[8].parse().unwrap();
        let bit: u32 = f[9].parse().unwrap();
        bad[idx] ^= 1 << bit;
        let rej = mlkem::decapsulate(&dk, &bad).unwrap();
        assert_eq!(
            rej.as_bytes()[..],
            unhex(&f[7])[..],
            "{} implicit rejection",
            f[0]
        );
        assert_ne!(rej.as_bytes()[..], unhex(&f[6])[..]);
        n += 1;
    }
    assert_eq!(n, 9);
}

#[test]
#[cfg_attr(miri, ignore)]
fn ml_dsa_agrees_with_openssl_3_5_6() {
    let mut n = 0;
    for f in rows("tests/data/ossl_mldsa.tsv") {
        let set = match f[0].as_str() {
            "ML-DSA-44" => mldsa::ParameterSet::MlDsa44,
            "ML-DSA-65" => mldsa::ParameterSet::MlDsa65,
            "ML-DSA-87" => mldsa::ParameterSet::MlDsa87,
            s => panic!("{s}"),
        };
        let key = mldsa::MlDsaKey::from_seed(set, &arr(&unhex(&f[1])));
        assert_eq!(
            key.public_key().as_bytes(),
            &unhex(&f[2])[..],
            "{} pk",
            f[0]
        );
        assert_eq!(key.private_key_bytes(), &unhex(&f[3])[..], "{} sk", f[0]);
        // the expanded private key as OpenSSL wrote it is accepted and is the same key
        let sk2 = mldsa::MlDsaKey::from_private_key_bytes(set, &unhex(&f[3])).unwrap();
        assert_eq!(sk2.public_key().as_bytes(), key.public_key().as_bytes());
        let (msg, ctx) = (unhex(&f[5]), unhex(&f[6]));
        let theirs = unhex(&f[8]);
        let mine = match f[4].as_str() {
            "det" => key.sign_deterministic(&msg, &ctx).unwrap(),
            "hedged" => key.sign_with_rnd(&msg, &ctx, &arr(&unhex(&f[7]))).unwrap(),
            "internal" => key.sign_internal(&msg, &arr(&unhex(&f[7]))).unwrap(),
            "mu" => key.sign_mu(&arr(&msg), &[0u8; 32]).unwrap(),
            k => panic!("{k}"),
        };
        assert_eq!(mine, theirs, "{} {} signature", f[0], f[4]);
        // the verifier on OpenSSL's own bytes, and with one bit flipped
        let pk = key.public_key();
        let verifies = |sig: &[u8]| match f[4].as_str() {
            "internal" => pk.verify_internal(&msg, sig),
            "mu" => pk.verify_mu(&arr(&msg), sig),
            _ => pk.verify(&msg, &ctx, sig),
        };
        verifies(&theirs).unwrap();
        let mut bad = theirs.clone();
        bad[theirs.len() / 2] ^= 0x04;
        assert!(verifies(&bad).is_err());
        n += 1;
    }
    assert_eq!(n, 24);
}
