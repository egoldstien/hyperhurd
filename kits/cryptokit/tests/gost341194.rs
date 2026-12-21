//! GOST R 34.11-94 (feature `gost341194`, RFC 5831) and the GOST 28147-89 it is built on (feature `gost28147`, RFC 5830):
//! the examples of RFC 5831 section 7, with the step values the RFC prints (keys, the encrypted words, `S`, `chi`),
//! and the cipher on the same keys.
#![cfg(feature = "gost341194")]
#![allow(clippy::pedantic, clippy::too_many_lines)]

use cryptokit::blockcipher::BlockCipher;
use cryptokit::gost28147::{Gost28147, ParamSet};
use cryptokit::gost341194::{Gost341194CryptoPro, Gost341194Test, gost341194_test};
use cryptokit::hash::Hash;

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    assert!(s.len() % 2 == 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// RFC 5831 prints a 256-bit or 64-bit value as one big-endian number; the octet string is the printed octets reversed.
fn rfc(s: &str) -> Vec<u8> {
    let mut v = unhex(s);
    v.reverse();
    v
}

/// RFC 5831 section 7.3.1: the 32-octet message and its hash.
#[test]
fn rfc_5831_section_7_3_1() {
    let m = rfc("73657479 62203233 3D687467 6E656C20 2C656761 7373656D 20736920 73696854");
    assert_eq!(m, b"This is message, length=32 bytes");
    let want = rfc("FAFF37A6 15A81669 1CFF3EF8 B68CA247 E09525F3 9F811983 2EB81975 D366C4B1");
    assert_eq!(gost341194_test(&m).to_vec(), want);
    // the digest as implementations print it (reverse of the RFC's number)
    assert_eq!(
        want,
        unhex("b1c466d37519b82e8319819ff32595e047a28cb6f83eff1c6916a815a637fffa")
    );
}

/// RFC 5831 section 7.3.2: a 50-octet message, two blocks, the second padded.
#[test]
fn rfc_5831_section_7_3_2() {
    let m = rfc(
        "7365 74796220 3035203D 20687467 6E656C20 73616820 65676173 73656D20 6C616E69 \
         6769726F 20656874 2065736F 70707553",
    );
    assert_eq!(m, b"Suppose the original message has length = 50 bytes");
    let want = rfc("0852F562 3B89DD57 AEB4781F E54DF14E EAFBC135 0613763A 0D770AA6 57BA1A47");
    assert_eq!(gost341194_test(&m).to_vec(), want);
}

/// RFC 5831 section 7.3.1: the encryptions `s[i] = E (K[i], 0)` of the first `chi (M, H)`, which exercise the cipher with
/// the substitution of section 7.1 and the four keys the key generation produced.
#[test]
fn rfc_5831_section_7_3_1_cipher_steps() {
    // K[1] with erratum 2863 (the words 326c6568 and 79676120 are swapped in the printed text)
    let keys = [
        (
            "733D2C20 65686573 74746769 79676120 626E7373 20657369 326c6568 33206D54",
            "42ABBCCE 32BC0B1B",
        ),
        (
            "110C733D 0D166568 130E7474 06417967 1D00626E 161A2065 090D326C 4D393320",
            "5203EBC8 5D9BCFFD",
        ),
        (
            "80B111F3 730DF216 850013F1 C7E1F941 620C1DFF 3ABAE91A 3FA109F2 F513B239",
            "8D345899 00FF0E28",
        ),
        (
            "A0E2804E FF1B73F2 ECE27A00 E7B8C7E1 EE1D620C AC0CC5BA A804C05E A18B0AEC",
            "E7860419 0D2A562D",
        ),
    ];
    for (k, s) in keys {
        let c = Gost28147::new(&rfc(k), ParamSet::Hash94Test).unwrap();
        let mut b = [0u8; 8];
        c.encrypt_block(&mut b);
        assert_eq!(b.to_vec(), rfc(s));
        c.decrypt_block(&mut b);
        assert_eq!(b, [0u8; 8]);
    }
}

#[test]
fn streaming_equals_one_shot_around_the_block_boundary() {
    for len in [0usize, 1, 31, 32, 33, 63, 64, 65, 100] {
        let m: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        let want = Gost341194CryptoPro::digest(&m);
        let mut h = Gost341194CryptoPro::new();
        for c in m.chunks(5) {
            h.update(c);
        }
        assert_eq!(h.finalize(), want, "len {len}");
        let mut h = Gost341194Test::new();
        h.update(&m);
        assert_ne!(h.finalize_reset(), want);
    }
}
