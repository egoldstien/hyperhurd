//! Tests added by the mutation audit of 2026-12-04 (`docs/notes/audit.md`): each one kills a mutant that survived the
//! suite that existed before it, or pins a value the earlier tests only compared against itself.

// Test code: narrowing casts on small test values.
#![allow(clippy::pedantic)]

mod support;

use pemkit::base64;
use pemkit::key::{self, Encoding};
use pemkit::pem;
use pemkit::{KeyError, PemError};

#[test]
fn only_the_sixty_four_alphabet_octets_decode_in_any_quad_position() {
    // Mutant: the upper-case range `A..=Z` widened to `A..=[` made `[` a digit of value 26. Every octet outside Table
    // 1 and `=` must be `BadBase64` in each of the four positions of a quad, so no range can widen unseen.
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for c in 0..=255u8 {
        if alphabet.contains(&c) || c == b'=' {
            continue;
        }
        for pos in 0..4 {
            let mut quad = *b"AAAA";
            quad[pos] = c;
            assert_eq!(
                base64::decode(&quad),
                Err(PemError::BadBase64),
                "octet {c:#04x} at position {pos}"
            );
        }
    }
    // And every alphabet octet decodes to its table index (first position, so the index shows in the first octet).
    for (v, &c) in alphabet.iter().enumerate() {
        let out = base64::decode(&[c, b'A', b'A', b'A']).unwrap();
        assert_eq!(out[0], (v as u8) << 2, "octet {c:#04x}");
    }
}

#[test]
fn the_input_and_block_bounds_are_the_documented_policy_values() {
    // Mutants: `MAX_INPUT` and `MAX_BLOCKS` each moved by one step. The earlier test built its oversized inputs from
    // the constants themselves, so it followed the mutation; the values are a published policy (`docs/notes/pem.md`).
    assert_eq!(pem::MAX_INPUT, 16 * 1024 * 1024);
    assert_eq!(pem::MAX_BLOCKS, 4096);
}

#[test]
fn the_bounds_are_inclusive_at_their_literal_values() {
    // Exactly 4096 blocks parse, 4097 do not; exactly 16 MiB of text is read (and has no block), one more octet is
    // `TooLarge`. Literal numbers, so a moved constant and a moved comparison both show.
    let one = "-----BEGIN X-----\nQUJD\n-----END X-----\n";
    assert_eq!(pem::parse_all(&one.repeat(4096)).unwrap().len(), 4096);
    assert_eq!(
        pem::parse_all(&one.repeat(4097)).unwrap_err(),
        PemError::TooLarge
    );
    let spaces = " ".repeat(16 * 1024 * 1024);
    assert_eq!(pem::parse_all(&spaces).unwrap_err(), PemError::NoBlock);
    let over = " ".repeat(16 * 1024 * 1024 + 1);
    assert_eq!(pem::parse_all(&over).unwrap_err(), PemError::TooLarge);
}

fn der_of(pem_text: &str) -> Vec<u8> {
    pem::parse_one(pem_text).unwrap().data.clone()
}

/// Length octets for `n`.
fn len(n: usize) -> Vec<u8> {
    if n < 128 {
        vec![n as u8]
    } else if n < 256 {
        vec![0x81, n as u8]
    } else {
        vec![0x82, (n >> 8) as u8, n as u8]
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend(len(content.len()));
    v.extend_from_slice(content);
    v
}

/// The (tag, whole TLV) children of the DER value `d` that is a constructed type.
fn children(d: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let (hdr, mut rest) = match d[1] {
        0x81 => (3, &d[3..]),
        0x82 => (4, &d[4..]),
        _ => (2, &d[2..]),
    };
    let _ = hdr;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let (h, l) = match rest[1] {
            0x81 => (3, rest[2] as usize),
            0x82 => (4, ((rest[2] as usize) << 8) | rest[3] as usize),
            n => (2, n as usize),
        };
        out.push((rest[0], rest[..h + l].to_vec()));
        rest = &rest[h + l..];
    }
    out
}

fn sequence_of(kids: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &kids.concat())
}

#[test]
fn rsa_encryption_parameters_must_be_exactly_a_null() {
    // Mutant: `tag == NULL && content empty` as `||`. Replace the NULL (05 00) after the rsaEncryption OID by an
    // empty OCTET STRING (04 00), which has an empty content but is not a NULL.
    let der = der_of(support::RSA_PK8);
    let null_at = der
        .windows(13)
        .position(|w| {
            w == [
                0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1, 0x05, 0x00,
            ]
        })
        .expect("rsaEncryption with NULL")
        + 11;
    assert!(key::parse_pkcs8(&der, Encoding::Der).is_ok());
    for bad in [[0x04, 0x00], [0x30, 0x00], [0x01, 0x00]] {
        let mut d = der.clone();
        d[null_at..null_at + 2].copy_from_slice(&bad);
        assert_eq!(
            key::parse_pkcs8(&d, Encoding::Der).unwrap_err(),
            KeyError::Invalid("rsaEncryption parameters must be NULL"),
            "{bad:02x?}"
        );
    }
}

#[test]
fn an_ec_private_key_takes_each_context_field_once_and_no_other() {
    // Mutant: `[1] && no public key yet` as `||`. A second publicKey, and a field with another tag when no publicKey
    // has been seen, are both "unexpected field", not a silently accepted overwrite.
    let der = der_of(support::P256_SEC1);
    let kids = children(&der);
    let tags: Vec<u8> = kids.iter().map(|k| k.0).collect();
    assert_eq!(tags, [0x02, 0x04, 0xa0, 0xa1], "fixture shape");
    assert!(key::parse_ec_sec1(&der, Encoding::Der, None).is_ok());
    let all: Vec<Vec<u8>> = kids.iter().map(|k| k.1.clone()).collect();
    let mut twice = all.clone();
    twice.push(all[3].clone());
    assert_eq!(
        key::parse_ec_sec1(&sequence_of(&twice), Encoding::Der, None).unwrap_err(),
        KeyError::Invalid("unexpected field in ECPrivateKey")
    );
    // A [2] field that wraps a well-formed point BIT STRING where no [1] precedes it.
    let point_bits = tlv(0x03, &[0x00, 0x04]);
    let odd = tlv(0xa2, &point_bits);
    let without_public = vec![all[0].clone(), all[1].clone(), all[2].clone(), odd];
    assert_eq!(
        key::parse_ec_sec1(&sequence_of(&without_public), Encoding::Der, None).unwrap_err(),
        KeyError::Invalid("unexpected field in ECPrivateKey")
    );
}

#[test]
fn the_writers_refuse_a_parameters_element_that_is_ber_but_not_der() {
    // Mutants: `Mode::Der` as `Mode::Ber` where the writers check a caller's parameters element. `05 81 00` is a NULL
    // whose length is written in the long form, which BER allows and DER does not.
    use pemkit::key::{OtherPrivate, PrivateKey};
    use pemkit::spki::{self, PublicKeyInfo};
    let long_null = vec![0x05, 0x81, 0x00];
    let info = |p: Option<Vec<u8>>| PublicKeyInfo {
        algorithm_oid: pemkit::oids::ID_ED25519.to_vec(),
        parameters: p,
        key_bits: vec![1; 32],
    };
    assert!(spki::write_der(&info(Some(vec![0x05, 0x00]))).is_ok());
    assert_eq!(
        spki::write_der(&info(Some(long_null.clone()))).unwrap_err(),
        KeyError::Invalid("parameters is not one well formed element")
    );
    let other = |p: Option<Vec<u8>>| {
        PrivateKey::Other(OtherPrivate {
            algorithm_oid: pemkit::oids::ID_ED25519.to_vec(),
            parameters: p,
            private_key: vec![1; 32],
            public_key: None,
        })
    };
    assert!(pemkit::write::pkcs8(&other(Some(vec![0x05, 0x00]))).is_ok());
    assert!(pemkit::write::pkcs8(&other(Some(long_null))).is_err());
}
