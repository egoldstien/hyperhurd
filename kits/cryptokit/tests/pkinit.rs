//! `octetstring2key` of PKINIT (RFC 4556 section 3.2.3.1) and the AS reply key derived from a Diffie-Hellman shared secret.
//!
//! Published values: RFC 4556 Appendix B, the four input strings and the 32 octets of `K-truncate` for each. The values for
//! other seed lengths (the 21 octets of des3, 16 of AES-128, and the reply key from a shared secret with nonces) are
//! **oracle data**: an independent Python implementation (hashlib) of the same text, which itself reproduces the four
//! published values first.
#![cfg(feature = "kerberos")]
#![allow(clippy::doc_markdown, clippy::too_many_lines)]

use cryptokit::Error;
use cryptokit::kerberos::{
    Enctype, OCTETSTRING2KEY_MAX_SEED, des3_random_to_key, octetstring2key, octetstring2key_seed,
    pkinit_dh_reply_key,
};

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// RFC 4556 Appendix B: (input, 32 octets of K-truncate). Sets 1 and 2 are all zeros (256 and 128 octets); sets 3 and 4 are
/// `00 01 .. 10` repeated (128 and 77 octets).
fn appendix_b() -> Vec<(Vec<u8>, &'static str)> {
    let cyc = |n: usize| -> Vec<u8> { (0..n).map(|i| u8::try_from(i % 17).unwrap()).collect() };
    vec![
        (
            vec![0u8; 256],
            "5ee50d675c809fe59e4a7762c54b65837547eafb159bd8cdc75ffca5911e4c41",
        ),
        (
            vec![0u8; 128],
            "acf7707c08973ddfdb27cd361442ccfba355c8884cb472f37da636d07d56787e",
        ),
        (
            cyc(128),
            "c442da585fcb80e43b47946f254093e37329d99001380db78371db3acf5c797e",
        ),
        (
            cyc(77),
            "0053953b84c896f4eb385c3f2e751c4a590ed6ffadca6ff64f47ebeb8d780ffc",
        ),
    ]
}

#[test]
fn rfc_4556_appendix_b() {
    for (x, want) in appendix_b() {
        let k = octetstring2key_seed(&x, 32).unwrap();
        assert_eq!(k.as_bytes(), h(want), "input of {} octets", x.len());
        // the AES-256 reply key is that seed (identity random-to-key)
        let k = octetstring2key(&x, Enctype::Aes256CtsSha1).unwrap();
        assert_eq!(k.as_bytes(), h(want));
        let k = octetstring2key(&x, Enctype::Aes256CtsSha384).unwrap();
        assert_eq!(k.as_bytes(), h(want));
    }
}

#[test]
fn the_other_enctypes_take_their_seed_length() {
    let x = &appendix_b()[2].0;
    // a shorter seed is a prefix of a longer one: K-truncate
    let k128 = octetstring2key(x, Enctype::Aes128CtsSha1).unwrap();
    assert_eq!(k128.as_bytes(), h("c442da585fcb80e43b47946f254093e3"));
    let k128b = octetstring2key(x, Enctype::Aes128CtsSha256).unwrap();
    assert_eq!(k128b.as_bytes(), k128.as_bytes());
    // des3: 168 bits (21 octets), then DES3random-to-key (RFC 3961 6.3.1)
    let seed: [u8; 21] = h("c442da585fcb80e43b47946f254093e37329d99001")
        .try_into()
        .unwrap();
    let d3 = octetstring2key(x, Enctype::Des3CbcSha1Kd).unwrap();
    assert_eq!(d3.len(), 24);
    assert_eq!(d3.as_bytes(), des3_random_to_key(&seed).as_bytes());
    // the seed lengths of 20 and 21 octets straddle a SHA-1 block: 21 octets use two blocks
    let s20 = octetstring2key_seed(x, 20).unwrap();
    let s21 = octetstring2key_seed(x, 21).unwrap();
    assert_eq!(s20.as_bytes(), &s21.as_bytes()[..20]);
    let s40 = octetstring2key_seed(x, 40).unwrap();
    assert_eq!(
        s40.as_bytes()[..32],
        *octetstring2key_seed(x, 32).unwrap().as_bytes()
    );
}

#[test]
fn seed_lengths_are_bounded() {
    assert!(matches!(
        octetstring2key_seed(b"x", 0),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        octetstring2key_seed(b"x", OCTETSTRING2KEY_MAX_SEED + 1),
        Err(Error::Invalid(_))
    ));
    // the largest seed uses all 256 counter values and every block differs
    let big = octetstring2key_seed(b"x", OCTETSTRING2KEY_MAX_SEED).unwrap();
    assert_eq!(big.len(), OCTETSTRING2KEY_MAX_SEED);
    assert_ne!(big.as_bytes()[..20], big.as_bytes()[20..40]);
    assert_ne!(
        big.as_bytes()[..20],
        big.as_bytes()[OCTETSTRING2KEY_MAX_SEED - 20..]
    );
    // an empty input is an input
    assert_eq!(octetstring2key_seed(&[], 20).unwrap().len(), 20);
}

/// `k = octetstring2key (DHSharedSecret | n_c | n_k)`: the secret, then the client nonce, then the server nonce.
#[test]
fn the_reply_key_from_a_shared_secret_and_nonces() {
    let z: Vec<u8> = (0..128u8)
        .map(|i| i.wrapping_mul(3).wrapping_add(1))
        .collect();
    let nc: Vec<u8> = (0..32u8).map(|i| 0xa0 ^ i).collect();
    let nk: Vec<u8> = (0..32u8).map(|i| 0x50 ^ i).collect();
    // no reuse: both nonces empty, the key is octetstring2key of the secret alone
    let plain = pkinit_dh_reply_key(&z, &[], &[], Enctype::Aes256CtsSha1).unwrap();
    assert_eq!(
        plain.as_bytes(),
        octetstring2key(&z, Enctype::Aes256CtsSha1)
            .unwrap()
            .as_bytes()
    );
    // with nonces: the concatenation in order
    let mut x = z.clone();
    x.extend_from_slice(&nc);
    x.extend_from_slice(&nk);
    let with = pkinit_dh_reply_key(&z, &nc, &nk, Enctype::Aes128CtsSha1).unwrap();
    assert_eq!(
        with.as_bytes(),
        octetstring2key(&x, Enctype::Aes128CtsSha1)
            .unwrap()
            .as_bytes()
    );
    assert_ne!(with.as_bytes(), &plain.as_bytes()[..16]);
    // the order of the nonces matters
    let swapped = pkinit_dh_reply_key(&z, &nk, &nc, Enctype::Aes128CtsSha1).unwrap();
    assert_ne!(swapped.as_bytes(), with.as_bytes());
    // oracle data
    assert_eq!(
        with.as_bytes(),
        h(ORACLE_REPLY_KEY_AES128),
        "reply key from the shared secret and the two nonces"
    );
}

const ORACLE_REPLY_KEY_AES128: &str = "18b49f435e9f588b361d5e5375444219";

#[cfg(feature = "ffdh")]
mod dh_plumbing {
    //! The shared secret of `dh` is padded to the modulus, as RFC 4556 3.2.3.1 says, and goes straight in.
    use super::*;

    #[test]
    fn the_shared_secret_is_the_padded_value() {
        // RFC 4556 3.2.3.1: DHSharedSecret is padded with leading zeros to the size of the modulus
        use cryptokit::dh::{Group, PublicKey, SecretKey, agree};
        // a 64-bit safe prime group (test size only): p = 2^64 - 59 is prime, g = 2
        let p = h("ffffffffffffffc5");
        let group = Group::new(&p, &[2], None).unwrap();
        // the secret exponents are chosen so that the shared secret has leading zero octets in 8
        let mut found = false;
        for a in 2u8..200 {
            let ska = SecretKey::from_random_octets(&group, &[a; 8]).unwrap();
            let skb = SecretKey::from_random_octets(&group, &[a ^ 0x5a; 8]).unwrap();
            let pa = ska.public_key();
            let pb: PublicKey = skb.public_key();
            let z1 = agree(&ska, &pb).unwrap();
            let z2 = agree(&skb, &pa).unwrap();
            assert_eq!(z1.as_bytes(), z2.as_bytes());
            assert_eq!(z1.as_bytes().len(), group.prime_len());
            if z1.as_bytes()[0] == 0 {
                found = true;
                assert!(z1.trimmed().len() < group.prime_len());
                // the key from the padded value is not the key from the trimmed one: the padding is part of the input
                let k1 =
                    pkinit_dh_reply_key(z1.as_bytes(), &[], &[], Enctype::Aes128CtsSha1).unwrap();
                let k2 =
                    pkinit_dh_reply_key(z1.trimmed(), &[], &[], Enctype::Aes128CtsSha1).unwrap();
                assert_ne!(k1.as_bytes(), k2.as_bytes());
                break;
            }
        }
        assert!(
            found,
            "no shared secret with a leading zero octet in the search"
        );
    }
}

/// RFC 8636 section 6 and 8: the SP 800-56A hash KDFs of PKINIT. Open: the section 8 vectors use an `OtherInfo` that carries
/// the pre-publication `ticket` field (erratum 8638) and 8.4.2 is corrected by erratum 8642; see `docs/sources.md`.
#[test]
#[ignore = "open row kerberos.pkinit_kdf_agility: RFC 8636 KDFs read, not built"]
fn rfc_8636_kdf_vectors() {
    unimplemented!("RFC 8636 section 8");
}
