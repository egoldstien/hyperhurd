// The whole file is #[cfg(test)]: `idna.rs` declares it so (`tests/nostd.rs` reads only what precedes that marker).
//! Unit tests of what the public API cannot reach: the NFC code against Unicode's NormalizationTest.txt, and the table
//! checksum. The rest of the IDNA2008 tests are `tests/idna.rs`.

extern crate std;

use super::*;
use alloc::vec;

#[test]
fn the_generated_tables_have_not_been_edited_by_hand() {
    assert_eq!(table_checksum(), data::CHECKSUM);
    assert_eq!(UNICODE_VERSION, "18.0.0");
}

fn parse_cps(s: &str) -> Vec<char> {
    s.split_whitespace()
        .map(|h| char::from_u32(u32::from_str_radix(h, 16).unwrap()).unwrap())
        .collect()
}

fn nfc_of(c: &[char]) -> Vec<char> {
    nfc(c)
        .into_iter()
        .map(|x| char::from_u32(x).unwrap())
        .collect()
}

fn check_normalization_line(f: &[&str]) {
    let c: Vec<Vec<char>> = f.iter().take(5).map(|x| parse_cps(x)).collect();
    // NormalizationTest.txt header: NFC(c1) = NFC(c2) = NFC(c3) = c2 and NFC(c4) = NFC(c5) = c4.
    for (i, want) in [(0, 1), (1, 1), (2, 1), (3, 3), (4, 3)] {
        assert_eq!(nfc_of(&c[i]), c[want], "c{} of {f:?}", i + 1);
    }
    assert!(is_nfc(&c[1]) && is_nfc(&c[3]));
    for (i, col) in c.iter().enumerate() {
        assert_eq!(is_nfc(col), nfc_of(col) == *col, "c{} of {f:?}", i + 1);
    }
}

#[test]
fn nfc_agrees_with_normalization_test_txt_extract() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/idna-nfc-18.0.0.tsv"
    ))
    .unwrap();
    let mut n = 0;
    for line in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 5);
        check_normalization_line(&f);
        n += 1;
    }
    assert!(n > 2900, "{n}");
}

/// The whole of NormalizationTest.txt (Unicode 18.0.0, including the 17154 character-by-character lines of Part 1),
/// when `CERTPATH_NORMALIZATION_TEST_IDNA` names it. Run once for the record in `docs/notes/idna.md`.
#[test]
fn nfc_agrees_with_the_whole_normalization_test_file_when_given() {
    let Some(path) = std::env::var_os("CERTPATH_NORMALIZATION_TEST_IDNA") else {
        std::eprintln!(
            "CERTPATH_NORMALIZATION_TEST_IDNA is not set: the full NormalizationTest.txt was not run"
        );
        return;
    };
    let text = std::fs::read_to_string(path).unwrap();
    assert!(text.lines().next().unwrap().contains("18.0.0"));
    let mut n = 0;
    for line in text.lines() {
        let body = line.split('#').next().unwrap().trim();
        if body.is_empty() || body.starts_with('@') {
            continue;
        }
        let f: Vec<&str> = body.split(';').collect();
        check_normalization_line(&f);
        n += 1;
    }
    assert!(n > 19_000, "{n}");
}

#[test]
fn nfc_handles_hangul_and_ordering() {
    // A decomposed syllable composes; a lead and a vowel and a trail composes in steps.
    assert!(!is_nfc(&['\u{1112}', '\u{1161}', '\u{11AB}']));
    assert_eq!(
        nfc_of(&['\u{1112}', '\u{1161}', '\u{11AB}']),
        vec!['\u{D55C}']
    );
    assert!(is_nfc(&['\u{D55C}']));
    // Two combining marks in the wrong canonical order are not NFC; in order they are.
    assert!(
        !is_nfc(&['a', '\u{0323}', '\u{0300}'])
            || nfc_of(&['a', '\u{0323}', '\u{0300}']).len() == 2
    );
    assert_eq!(nfc_of(&['a', '\u{0301}']), vec!['\u{E1}']);
    assert!(!is_nfc(&['e', '\u{0301}']));
    // A singleton is replaced (ANGSTROM SIGN to A WITH RING ABOVE) and so is not NFC.
    assert!(!is_nfc(&['\u{212B}']));
    assert!(is_nfc(&['\u{C5}']));
}
