//! SM2 (feature `sm2`): signature and public-key encryption over `curveSM2`.
//!
//! **Oracle**, not published vectors: `tests/data/sm2_oracle.tsv`, made by `tests/data/sm2_oracle.py`, holds 42 rows in which OpenSSL 3.5's SM2
//! and a textbook big-integer implementation agree in both directions (see the generator). GB/T 32918 is not served; the curve parameters
//! (RFC 8998 section 3.2.1) are, and `the_base_point_has_order_n_and_a_is_minus_3` in the unit tests holds the constants to a group law.
//! The key exchange (GB/T 32918.3) is not built.
#![cfg(feature = "sm2")]
#![allow(clippy::pedantic)]

use cryptokit::policy::Policy;
use cryptokit::sm2::{CipherLayout, DEFAULT_ID, PublicKey, SecretKey, Signature, TLS13_ID};

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

struct Row {
    kind: String,
    id: Vec<u8>,
    msg: Vec<u8>,
    d: Vec<u8>,
    pubkey: Vec<u8>,
    nonce: Vec<u8>,
    out: Vec<u8>,
}

fn rows() -> Vec<Row> {
    include_str!("data/sm2_oracle.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let c: Vec<&str> = l.split('\t').collect();
            assert_eq!(c.len(), 7);
            Row {
                kind: c[0].to_string(),
                id: unhex(c[1]),
                msg: unhex(c[2]),
                d: unhex(c[3]),
                pubkey: unhex(c[4]),
                nonce: unhex(c[5]),
                out: unhex(c[6]),
            }
        })
        .collect()
}

#[test]
fn signatures_match_the_oracle_in_both_directions() {
    let mut n = 0;
    for r in rows().iter().filter(|r| r.kind.starts_with("sig_")) {
        let sk = SecretKey::from_bytes(&r.d).unwrap();
        let pk = sk.public_key();
        assert_eq!(pk.to_xy().to_vec(), r.pubkey, "public key");
        assert_eq!(PublicKey::from_xy(&r.pubkey).unwrap(), pk);
        let sig = Signature::from_bytes(&r.out).unwrap();
        assert!(pk.verify(&r.id, &r.msg, &sig).unwrap(), "{}", r.kind);
        if r.kind == "sig_ours" {
            // nothing but the nonce varies: the signature is reproduced bit for bit
            let again = sk.sign_with_nonce(&r.id, &r.msg, &r.nonce).unwrap();
            assert_eq!(again.to_bytes().to_vec(), r.out);
        }
        // every single-bit change in the message, the identity or the signature is refused
        let mut m = r.msg.clone();
        m.push(0);
        assert!(!pk.verify(&r.id, &m, &sig).unwrap());
        let mut id = r.id.clone();
        id.push(b'x');
        assert!(!pk.verify(&id, &r.msg, &sig).unwrap());
        for bit in [0usize, 255, 256, 511] {
            let mut b = r.out.clone();
            b[bit / 8] ^= 1 << (bit % 8);
            assert!(
                !pk.verify(&r.id, &r.msg, &Signature::from_bytes(&b).unwrap())
                    .unwrap()
            );
        }
        n += 1;
    }
    assert_eq!(n, 24);
}

#[test]
fn encryption_matches_the_oracle_in_both_directions_and_both_layouts() {
    let mut n = 0;
    for r in rows().iter().filter(|r| r.kind.starts_with("enc_")) {
        let sk = SecretKey::from_bytes(&r.d).unwrap();
        let pk = sk.public_key();
        assert_eq!(
            sk.decrypt(&r.out, CipherLayout::C1C3C2).unwrap(),
            r.msg,
            "{}",
            r.kind
        );
        if r.kind == "enc_ours" {
            assert_eq!(
                pk.encrypt_with_nonce(&r.msg, &r.nonce, CipherLayout::C1C3C2)
                    .unwrap(),
                r.out
            );
        }
        // the first-edition layout is the same three parts in another order
        let old = pk
            .encrypt_with_nonce(&r.msg, &r.nonce_or_one(), CipherLayout::C1C2C3)
            .unwrap();
        assert_eq!(sk.decrypt(&old, CipherLayout::C1C2C3).unwrap(), r.msg);
        let mut new = pk
            .encrypt_with_nonce(&r.msg, &r.nonce_or_one(), CipherLayout::C1C3C2)
            .unwrap();
        assert_eq!(&old[..65], &new[..65]);
        assert_eq!(&old[old.len() - 32..], &new[65..97]);
        // a flipped bit anywhere in C2 or C3 is refused
        for at in [65usize, 96, new.len() - 1] {
            new[at] ^= 1;
            assert!(
                sk.decrypt(&new, CipherLayout::C1C3C2).is_err(),
                "bit at {at}"
            );
            new[at] ^= 1;
        }
        n += 1;
    }
    assert_eq!(n, 18);
}

impl Row {
    fn nonce_or_one(&self) -> Vec<u8> {
        if self.nonce.is_empty() {
            let mut k = vec![0u8; 32];
            k[31] = 7;
            k
        } else {
            self.nonce.clone()
        }
    }
}

#[test]
fn the_identity_of_rfc_8998_and_the_tls_identity_are_the_constants() {
    assert_eq!(DEFAULT_ID, b"1234567812345678");
    assert_eq!(TLS13_ID, b"TLSv1.3+GM+Cipher+Suite");
    // an empty identity is allowed (ENTL = 0), and one of 8192 octets does not fit the 16-bit bit length
    let sk = SecretKey::from_bytes(&[3u8; 32]).unwrap();
    let pk = sk.public_key();
    assert!(sk.sign_with_nonce(b"", b"m", &[5u8; 32]).is_ok());
    assert!(
        sk.sign_with_nonce(&vec![0u8; 8191], b"m", &[5u8; 32])
            .is_ok()
    );
    assert!(
        sk.sign_with_nonce(&vec![0u8; 8192], b"m", &[5u8; 32])
            .is_err()
    );
    assert!(cryptokit::sm2::identity_hash(&vec![0u8; 8192], &pk).is_err());
}

#[test]
fn keys_nonces_and_points_are_validated() {
    let n_hex = "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123";
    let n = unhex(n_hex);
    let mut n_minus_1 = n.clone();
    n_minus_1[31] -= 1;
    let mut n_minus_2 = n.clone();
    n_minus_2[31] -= 2;
    // d in [1, n - 2]
    assert!(SecretKey::from_bytes(&[0u8; 32]).is_err());
    assert!(SecretKey::from_bytes(&n).is_err());
    assert!(
        SecretKey::from_bytes(&n_minus_1).is_err(),
        "1 + d = n has no inverse"
    );
    assert!(SecretKey::from_bytes(&n_minus_2).is_ok());
    assert!(SecretKey::from_bytes(&[1u8; 31]).is_err());
    let mut one = vec![0u8; 32];
    one[31] = 1;
    let sk = SecretKey::from_bytes(&one).unwrap();
    // k in [1, n - 1]
    assert!(sk.sign_with_nonce(DEFAULT_ID, b"m", &[0u8; 32]).is_err());
    assert!(sk.sign_with_nonce(DEFAULT_ID, b"m", &n).is_err());
    assert!(sk.sign_with_nonce(DEFAULT_ID, b"m", &[1u8; 31]).is_err());
    // the public key of d = 1 is the base point; (x, y + 1) is not on the curve
    let g = sk.public_key();
    let mut bad = g.to_xy();
    bad[63] ^= 1;
    assert!(PublicKey::from_xy(&bad).is_err());
    assert!(PublicKey::from_xy(&[0u8; 64]).is_err());
    assert!(PublicKey::from_xy(&bad[..63]).is_err());
    assert!(PublicKey::from_sec1_uncompressed(&[2u8; 65]).is_err());
    assert_eq!(
        PublicKey::from_sec1_uncompressed(&g.to_sec1_uncompressed()).unwrap(),
        g
    );
    // r = 0 or s = 0 and an out-of-range signature verify as false, not as an error
    let sig0 = Signature::from_bytes(&[0u8; 64]).unwrap();
    assert!(!g.verify(DEFAULT_ID, b"m", &sig0).unwrap());
    let mut big = n.clone();
    big.extend_from_slice(&n);
    assert!(
        !g.verify(DEFAULT_ID, b"m", &Signature::from_bytes(&big).unwrap())
            .unwrap()
    );
    assert!(Signature::from_bytes(&[0u8; 63]).is_err());
    // a ciphertext shorter than C1 || C3, or with C1 off the curve
    assert!(sk.decrypt(&[4u8; 96], CipherLayout::C1C3C2).is_err());
    assert!(sk.decrypt(&[4u8; 97], CipherLayout::C1C3C2).is_err());
}

#[test]
fn the_policy_names_sm2_and_the_debug_output_hides_the_key() {
    let sk = SecretKey::from_bytes(&[9u8; 32]).unwrap();
    let pk = sk.public_key();
    let sig = sk
        .sign_with_nonce_under_policy(DEFAULT_ID, b"m", &[4u8; 32], &Policy::PERMISSIVE)
        .unwrap();
    assert!(
        pk.verify_under_policy(DEFAULT_ID, b"m", &sig, &Policy::PERMISSIVE)
            .unwrap()
    );
    assert!(
        pk.encrypt_with_nonce_under_policy(
            b"m",
            &[4u8; 32],
            CipherLayout::C1C3C2,
            &Policy::PERMISSIVE
        )
        .is_ok()
    );
    for p in [&Policy::FIPS, &Policy::CNSA2] {
        assert!(
            sk.sign_with_nonce_under_policy(DEFAULT_ID, b"m", &[4u8; 32], p)
                .is_err()
        );
        assert!(pk.verify_under_policy(DEFAULT_ID, b"m", &sig, p).is_err());
        assert!(
            pk.encrypt_with_nonce_under_policy(b"m", &[4u8; 32], CipherLayout::C1C3C2, p)
                .is_err()
        );
    }
    let shown = format!("{sk:?}");
    assert!(!shown.contains("09") && shown.contains(".."), "{shown}");
}
