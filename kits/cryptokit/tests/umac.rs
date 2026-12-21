//! UMAC (RFC 4418): the appendix test vectors for 32-, 64- and 96-bit tags over the eight messages, with the corrected
//! value of the `'a' * 2^25` row (RFC Errata ID 3507, status verified), and the checks that the text itself implies for
//! the 128-bit tag (the appendix has none): UMAC-128 and UMAC-96 are the same function in their first 12 octets.

#![cfg(feature = "umac")]

use cryptokit::Error;
use cryptokit::policy::Policy;
use cryptokit::umac::Umac;

const KEY: &[u8; 16] = b"abcdefghijklmnop";
const NONCE: &[u8; 8] = b"bcdefghi";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn message(name: &str) -> Vec<u8> {
    match name {
        "empty" => Vec::new(),
        "a*3" => vec![b'a'; 3],
        "a*2^10" => vec![b'a'; 1 << 10],
        "a*2^15" => vec![b'a'; 1 << 15],
        "a*2^20" => vec![b'a'; 1 << 20],
        "a*2^25" => vec![b'a'; 1 << 25],
        "abc*1" => b"abc".to_vec(),
        "abc*500" => b"abc".repeat(500),
        _ => unreachable!(),
    }
}

/// RFC 4418 appendix, "Test Vectors": message, 32-bit tag, 64-bit tag, 96-bit tag.
const ROWS: [(&str, &str, &str, &str); 8] = [
    (
        "empty",
        "113145FB",
        "6E155FAD26900BE1",
        "32FEDB100C79AD58F07FF764",
    ),
    (
        "a*3",
        "3B91D102",
        "44B5CB542F220104",
        "185E4FE905CBA7BD85E4C2DC",
    ),
    (
        "a*2^10",
        "599B350B",
        "26BF2F5D60118BD9",
        "7A54ABE04AF82D60FB298C3C",
    ),
    (
        "a*2^15",
        "58DCF532",
        "27F8EF643B0D118D",
        "7B136BD911E4B734286EF2BE",
    ),
    (
        "a*2^20",
        "DB6364D1",
        "A4477E87E9F55853",
        "F8ACFA3AC31CFEEA047F7B11",
    ),
    // the printed row (5109A660, 2E2DBC36860A0A5F, 72C6388BACE3ACE6FBF062D9) is wrong; this is Errata ID 3507
    (
        "a*2^25",
        "85EE5CAE",
        "FACA46F856E9B45F",
        "A621C2457C0012E64F3FDAE9",
    ),
    (
        "abc*1",
        "ABF3A3A0",
        "D4D7B9F6BD4FBFCF",
        "883C3D4B97A61976FFCF2323",
    ),
    (
        "abc*500",
        "ABEB3C8B",
        "D4CF26DDEFD5C01A",
        "8824A260C53C66A36C9260A6",
    ),
];

fn check_rows(rows: &[(&str, &str, &str, &str)]) {
    let u32_ = Umac::new(KEY, 4).unwrap();
    let u64_ = Umac::new(KEY, 8).unwrap();
    let u96 = Umac::new(KEY, 12).unwrap();
    for (name, t32, t64, t96) in rows {
        let m = message(name);
        assert_eq!(
            u32_.tag(NONCE, &m).unwrap(),
            unhex(t32),
            "UMAC-32 of {name}"
        );
        assert_eq!(
            u64_.tag(NONCE, &m).unwrap(),
            unhex(t64),
            "UMAC-64 of {name}"
        );
        assert_eq!(u96.tag(NONCE, &m).unwrap(), unhex(t96), "UMAC-96 of {name}");
        u64_.verify(NONCE, &m, &unhex(t64)).unwrap();
    }
}

#[test]
fn rfc_4418_appendix_rows_up_to_a_megabyte() {
    let rows: Vec<_> = ROWS.iter().copied().filter(|r| r.0 != "a*2^25").collect();
    check_rows(&rows);
}

/// 32 MiB of `a`: past the 2^17 octets of L1 output at which L2-HASH switches to the 128-bit prime. Slow under Miri.
#[test]
fn rfc_4418_appendix_row_32_mebibytes_reaches_the_128_bit_poly() {
    let rows: Vec<_> = ROWS.iter().copied().filter(|r| r.0 == "a*2^25").collect();
    check_rows(&rows);
}

/// The appendix has no 128-bit tag. UHASH iteration `i` uses the same key slices whatever the tag length (the KDF is a
/// counter mode, so a shorter request is a prefix of a longer one), and the PDF of a 12- and a 16-octet tag is the same
/// block with no index: so the first 12 octets of UMAC-128 are UMAC-96, which the appendix does give.
#[test]
fn umac_128_starts_with_umac_96() {
    let u96 = Umac::new(KEY, 12).unwrap();
    let u128_ = Umac::new(KEY, 16).unwrap();
    for (name, _, _, t96) in ROWS.iter().filter(|r| r.0 != "a*2^25") {
        let m = message(name);
        let t = u128_.tag(NONCE, &m).unwrap();
        assert_eq!(t.len(), 16);
        assert_eq!(&t[..12], &unhex(t96)[..], "UMAC-128 of {name}");
        assert_eq!(&t[..12], &u96.tag(NONCE, &m).unwrap()[..]);
    }
}

/// Lengths around the chunk (1024) and NH (32) boundaries: a tag differs for every length and the tag of a message is
/// not the tag of the message with zero octets appended (the bit length is added in L1-HASH).
#[test]
fn lengths_around_the_boundaries_all_differ() {
    let u = Umac::new(KEY, 8).unwrap();
    let mut seen = std::collections::BTreeSet::new();
    for len in [
        0usize, 1, 31, 32, 33, 63, 64, 1023, 1024, 1025, 1056, 2047, 2048, 2049, 4096,
    ] {
        let m = vec![0u8; len];
        assert!(
            seen.insert(u.tag(NONCE, &m).unwrap()),
            "zero message of {len} octets repeats a tag"
        );
    }
}

#[test]
fn nonce_rules() {
    let u = Umac::new(KEY, 8).unwrap();
    assert_eq!(
        u.tag(&[], b"x"),
        Err(Error::Invalid("UMAC nonce must be 1 to 16 octets"))
    );
    assert!(u.tag(&[0u8; 17], b"x").is_err());
    let t1 = u.tag(&[1u8], b"x").unwrap();
    assert_ne!(t1, u.tag(&[2u8], b"x").unwrap());
    assert!(u.tag(&[7u8; 16], b"x").is_ok());
    // an 8-octet tag takes half a cipher block: nonces that differ only in the last bit share a block, and use its two
    // halves (RFC 4418 section 3.3), so their pads differ and the tags differ
    let (even, odd) = (
        u.tag(&[0, 0, 0, 0, 0, 0, 0, 8], b"x").unwrap(),
        u.tag(&[0, 0, 0, 0, 0, 0, 0, 9], b"x").unwrap(),
    );
    assert_ne!(even, odd);
    // a 4-octet tag has four quarters
    let u4 = Umac::new(KEY, 4).unwrap();
    let quarters: Vec<_> = (8u8..12).map(|n| u4.tag(&[n], b"").unwrap()).collect();
    for i in 0..4 {
        for j in i + 1..4 {
            assert_ne!(quarters[i], quarters[j]);
        }
    }
}

#[test]
fn key_and_tag_length_rules() {
    assert!(Umac::new(&KEY[..15], 8).is_err());
    assert!(Umac::new(&[0u8; 17], 8).is_err());
    for bad in [0usize, 1, 3, 5, 6, 7, 9, 10, 11, 13, 15, 17, 20] {
        assert!(Umac::new(KEY, bad).is_err(), "tag length {bad}");
    }
    let u = Umac::new(KEY, 8).unwrap();
    assert_eq!(u.tag_len(), 8);
    let mut short = [0u8; 4];
    assert!(u.tag_into(NONCE, b"x", &mut short).is_err());
}

#[test]
fn verify_is_exact() {
    let u = Umac::new(KEY, 8).unwrap();
    let tag = u.tag(NONCE, b"message").unwrap();
    u.verify(NONCE, b"message", &tag).unwrap();
    // a prefix is refused (section 6.5), and so are a longer tag, a flipped bit, another message and another nonce
    assert!(u.verify(NONCE, b"message", &tag[..4]).is_err());
    assert!(
        u.verify(NONCE, b"message", &[&tag[..], &[0]].concat())
            .is_err()
    );
    for i in 0..8 {
        let mut bad = tag.clone();
        bad[i] ^= 1;
        assert!(u.verify(NONCE, b"message", &bad).is_err());
    }
    assert!(u.verify(NONCE, b"messagf", &tag).is_err());
    assert!(u.verify(b"bcdefghj", b"message", &tag).is_err());
    assert!(u.verify(&[], b"message", &tag).is_err());
}

#[test]
fn debug_prints_no_key() {
    let u = Umac::new(KEY, 12).unwrap();
    let s = format!("{u:?}");
    assert!(s.contains("redacted") && !s.contains("abcdef"), "{s}");
}

#[test]
fn policy() {
    let permissive = Policy::PERMISSIVE;
    assert!(Umac::new_under_policy(KEY, 8, &permissive).is_ok());
    let u = Umac::new(KEY, 4).unwrap();
    let tag = u.tag(NONCE, b"m").unwrap();
    assert!(
        u.verify_under_policy(NONCE, b"m", &tag, &permissive)
            .is_ok()
    );
    let fips = Policy::FIPS;
    assert!(matches!(
        Umac::new_under_policy(KEY, 8, &fips),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        u.verify_under_policy(NONCE, b"m", &tag, &fips),
        Err(Error::Policy(_))
    ));
    let cnsa = Policy::CNSA2;
    assert!(matches!(
        Umac::new_under_policy(KEY, 16, &cnsa),
        Err(Error::Policy(_))
    ));
}
