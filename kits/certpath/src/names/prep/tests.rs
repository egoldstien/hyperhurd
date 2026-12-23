// The whole file is #[cfg(test)]: `prep.rs` declares it so (`tests/nostd.rs` reads only what precedes that marker).
//! Unit tests of the preparation steps: the RFC examples, the tables against the RFC text, and the NFKC differential
//! against the vectors of `tools/nfkc_oracle.py` (`docs/notes/oracles.md`).

extern crate std;

use super::*;
use alloc::format;
use alloc::vec;
use std::collections::BTreeMap;

fn p(s: &str) -> Result<String, PrepError> {
    prepare(s)
}

fn cps(s: &str) -> Vec<u32> {
    s.chars().map(u32::from).collect()
}

fn parse_cps(s: &str) -> Vec<u32> {
    s.split_whitespace()
        .map(|h| u32::from_str_radix(h, 16).unwrap())
        .collect()
}

#[test]
fn rfc_4518_2_6_1_examples() {
    // Paragraph 3: "foo<SPACE>bar<SPACE><SPACE>" gives "<SPACE>foo<SPACE><SPACE>bar<SPACE>".
    assert_eq!(p("foo bar  "), Ok(" foo  bar ".into()));
    // No non-space character: exactly two SPACEs, for any number of spaces and the empty string.
    assert_eq!(p(""), Ok("  ".into()));
    assert_eq!(p(" "), Ok("  ".into()));
    assert_eq!(p("     "), Ok("  ".into()));
    // Inner runs become exactly two, leading and trailing runs exactly one.
    assert_eq!(p("   a    b   "), Ok(" a  b ".into()));
    assert_eq!(p("a"), Ok(" a ".into()));
}

#[test]
fn rfc_4518_2_2_map() {
    // Paragraph 1 (nothing): SOFT HYPHEN, MONGOLIAN TODO SOFT HYPHEN, CGJ, the variation selectors (erratum 860:
    // FE00-FE0F), OBJECT REPLACEMENT CHARACTER.
    for c in [
        "\u{ad}", "\u{1806}", "\u{34f}", "\u{180b}", "\u{180d}", "\u{fe00}", "\u{fe0f}", "\u{fffc}",
    ] {
        assert_eq!(p(&format!("a{c}b")), Ok(" ab ".into()), "{c:?}");
    }
    // The erratum's wrong range is not a range: U+FF00 is FULLWIDTH EXCLAMATION MARK? No, U+FF01 is; U+FF00 is
    // unassigned, so it is prohibited, not mapped away.
    assert_eq!(p("a\u{ff00}"), Err(PrepError::Prohibited));
    // Paragraph 2: TAB, LF, VT, FF, CR, NEL are SPACE.
    assert_eq!(p("a\tb"), Ok(" a  b ".into()));
    assert_eq!(p("a\u{85}b"), Ok(" a  b ".into()));
    for c in 9u8..=13 {
        assert_eq!(p(&format!("a{}b", char::from(c))), Ok(" a  b ".into()));
    }
    // Paragraph 3: controls and format characters vanish.
    for c in [
        "\0",
        "\u{8}",
        "\u{e}",
        "\u{1f}",
        "\u{7f}",
        "\u{84}",
        "\u{86}",
        "\u{9f}",
        "\u{6dd}",
        "\u{70f}",
        "\u{180e}",
        "\u{200c}",
        "\u{200f}",
        "\u{202a}",
        "\u{202e}",
        "\u{2060}",
        "\u{2063}",
        "\u{206a}",
        "\u{206f}",
        "\u{feff}",
        "\u{fff9}",
        "\u{fffb}",
        "\u{1d173}",
        "\u{1d17a}",
        "\u{e0001}",
        "\u{e0020}",
        "\u{e007f}",
    ] {
        assert_eq!(p(&format!("a{c}b")), Ok(" ab ".into()), "{c:?}");
    }
    // Paragraph 4: ZERO WIDTH SPACE vanishes, every other separator is SPACE.
    assert_eq!(p("a\u{200b}b"), Ok(" ab ".into()));
    for c in [
        "\u{a0}", "\u{1680}", "\u{2000}", "\u{2005}", "\u{200a}", "\u{2028}", "\u{2029}",
        "\u{202f}", "\u{205f}", "\u{3000}",
    ] {
        assert_eq!(p(&format!("a{c}b")), Ok(" a  b ".into()), "{c:?}");
    }
    // Paragraph 5: case folding by RFC 3454 B.2 (including a multi-code-point entry and one that needs NFKC).
    assert_eq!(p("ABC"), Ok(" abc ".into()));
    assert_eq!(p("Stra\u{df}e"), Ok(" strasse ".into()));
    assert_eq!(p("\u{130}"), Ok(" i\u{307} ".into()));
    // B.2 Additional folding: U+037A GREEK YPOGEGRAMMENI is SPACE, IOTA, and the SPACE counts as a space.
    assert_eq!(p("\u{37a}"), Ok(" \u{3b9} ".into()));
    assert_eq!(p("a\u{37a}"), Ok(" a  \u{3b9} ".into()));
}

#[test]
fn rfc_4518_2_3_normalize_and_2_4_prohibit() {
    // Form KC: composition, compatibility, singletons, ordering, Hangul.
    assert_eq!(nfkc("e\u{301}"), "\u{e9}");
    assert_eq!(nfkc("\u{fb01}"), "fi");
    assert_eq!(nfkc("\u{212b}"), "\u{c5}");
    assert_eq!(nfkc("\u{1100}\u{1161}\u{11a8}"), "\u{ac01}");
    assert_eq!(nfkc("a\u{323}\u{307}"), "\u{1ea1}\u{307}");
    assert_eq!(nfkc("a\u{307}\u{323}"), "\u{1ea1}\u{307}");
    assert_eq!(p("Caf\u{c9}"), p("cafe\u{301}"));
    assert_eq!(p("\u{ff21}\u{ff22}"), Ok(" ab ".into())); // fullwidth capital letters: fold, then NFKC
    // Prohibit after normalization: unassigned (A.1), private use (C.3), non-characters (C.4), U+FFFD, C.8.
    for c in [
        "\u{221}",
        "\u{378}",
        "\u{e000}",
        "\u{f8ff}",
        "\u{f0000}",
        "\u{10fffd}",
        "\u{fdd0}",
        "\u{fffe}",
        "\u{1ffff}",
        "\u{fffd}",
        "\u{e0080}",
        "\u{2fff}",
    ] {
        assert_eq!(p(&format!("a{c}b")), Err(PrepError::Prohibited), "{c:?}");
    }
    // C.8 0340 and 0341 are canonical singletons, so they are gone after step 3; the others of C.8 are mapped away
    // by step 2 (200E, 200F, 202A-202E, 206A-206F). The prohibition of C.8 is therefore reached by none of them.
    assert_eq!(p("a\u{340}"), Ok(" \u{e0} ".into()));
    assert_eq!(p("a\u{200e}"), Ok(" a ".into()));
    // U+2FF0 (C.7) is not prohibited by RFC 4518 2.4.
    assert_eq!(p("\u{2ff0}"), Ok(" \u{2ff0} ".into()));
}

#[test]
fn composition_is_blocked_by_an_equal_class_and_hangul_edges() {
    // A mark of the same combining class between the starter and a mark that would compose blocks it (UAX #15):
    // U+0324 and U+0323 are both class 220; a + U+0323 is U+1EA1 but only when nothing of class 220 precedes it.
    assert_eq!(nfkc("a\u{323}"), "\u{1ea1}");
    assert_eq!(nfkc("a\u{324}\u{323}"), "a\u{324}\u{323}");
    // The trailing consonant index 0 (U+11A7) is not a jamo T: it never composes with an LV syllable.
    assert_eq!(nfkc("\u{ac00}\u{11a7}"), "\u{ac00}\u{11a7}");
    assert_eq!(nfkc("\u{ac00}\u{11a8}"), "\u{ac01}");
    assert_eq!(nfkc("\u{ac01}\u{11a8}"), "\u{ac01}\u{11a8}");
}

#[test]
fn a_space_before_a_combining_mark_is_not_a_space() {
    // RFC 4518 2.6.1 paragraph 1: a space is SPACE followed by no combining marks (Appendix A).
    // "<SPACE><COMBINING ACUTE>" is one non-space character: the string has no space at all, so it is bracketed by one
    // SPACE on each side and nothing inside is changed.
    assert_eq!(p(" \u{301}"), Ok("  \u{301} ".into()));
    // The SPACE before the mark is not part of the run of spaces before it.
    assert_eq!(p("a  \u{301}"), Ok(" a   \u{301} ".into()));
    assert_eq!(p("a \u{301} b"), Ok(" a \u{301}  b ".into()));
}

#[test]
fn tables_agree_with_the_rfc_text() {
    // RFC 4518 2.2 covers every character of RFC 3454 B.1 (map to nothing).
    for &(lo, hi) in &data::MAPPED_TO_NOTHING_B1 {
        for c in lo..=hi {
            assert!(in_pairs(&MAP_TO_NOTHING, c), "{c:X}");
        }
    }
    // No B.2 key is also mapped by the other lists of 2.2.
    for &(k, _, _) in &data::CASE_FOLD {
        assert!(
            !in_pairs(&MAP_TO_NOTHING, k) && !in_pairs(&MAP_TO_SPACE, k),
            "{k:X}"
        );
    }
    // Sorted and non-overlapping, so the binary searches are sound.
    for t in [
        &data::UNASSIGNED[..],
        &data::PRIVATE_USE,
        &data::NON_CHARACTER,
        &data::SURROGATES,
        &data::DISPLAY_OR_DEPRECATED,
        &data::COMBINING_MARKS,
    ] {
        assert!(t.windows(2).all(|w| w[0].1 < w[1].0));
        assert!(t.iter().all(|&(lo, hi)| lo <= hi));
    }
    assert!(data::CASE_FOLD.windows(2).all(|w| w[0].0 < w[1].0));
    assert!(data::DECOMP.windows(2).all(|w| w[0].0 < w[1].0));
    assert!(
        data::COMPOSE
            .windows(2)
            .all(|w| (w[0].0, w[0].1) < (w[1].0, w[1].1))
    );
    assert!(data::CCC.windows(2).all(|w| w[0].1 < w[1].0));
    // Rows read from the RFC text (rfc_read, 2026-12-04): A.1 first and last, B.2 samples, C.3, C.4, C.5, C.8.
    assert_eq!(data::UNASSIGNED[0], (0x221, 0x221));
    assert_eq!(*data::UNASSIGNED.last().unwrap(), (0xE0080, 0xEFFFD));
    assert!(
        in_sorted_ranges(&data::UNASSIGNED, 0x0234) && in_sorted_ranges(&data::UNASSIGNED, 0x024F)
    );
    assert!(
        !in_sorted_ranges(&data::UNASSIGNED, 0x0233)
            && !in_sorted_ranges(&data::UNASSIGNED, 0x0250)
    );
    let fold = |c: u32| {
        let i = data::CASE_FOLD.binary_search_by_key(&c, |e| e.0).unwrap();
        let (_, o, l) = data::CASE_FOLD[i];
        data::CASE_FOLD_POOL[usize::from(o)..usize::from(o) + usize::from(l)].to_vec()
    };
    assert_eq!(fold(0x41), [0x61]);
    assert_eq!(fold(0xB5), [0x3BC]);
    assert_eq!(fold(0xDF), [0x73, 0x73]);
    assert_eq!(fold(0x130), [0x69, 0x307]);
    assert_eq!(fold(0x37A), [0x20, 0x3B9]);
    assert_eq!(fold(0xFB03), [0x66, 0x66, 0x69]);
    assert_eq!(fold(0x1F80), [0x1F00, 0x3B9]);
    assert_eq!(data::CASE_FOLD.len(), 1371);
    assert_eq!(
        data::PRIVATE_USE,
        [(0xE000, 0xF8FF), (0xF0000, 0xFFFFD), (0x10_0000, 0x10_FFFD)]
    );
    assert_eq!(data::SURROGATES, [(0xD800, 0xDFFF)]);
    assert_eq!(data::NON_CHARACTER.len(), 18);
    assert_eq!(data::NON_CHARACTER[0], (0xFDD0, 0xFDEF));
    assert_eq!(data::DISPLAY_OR_DEPRECATED[0], (0x340, 0x341));
    assert_eq!(data::DISPLAY_OR_DEPRECATED[1], (0x200E, 0x200F));
    // RFC 4518 Appendix A begins and ends as the text does.
    assert_eq!(data::COMBINING_MARKS[0], (0x300, 0x34F));
    assert_eq!(*data::COMBINING_MARKS.last().unwrap(), (0x1D1AA, 0x1D1AD));
    assert_eq!(data::UNICODE_VERSION, "3.2.0");
}

fn len32(n: usize) -> u32 {
    u32::try_from(n).unwrap()
}

/// The same fold as `tools/gen_unidata.py`: FNV-1a over the little-endian bytes of the tables, in this order.
fn table_checksum() -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    let mut word = |w: u32| {
        for b in w.to_le_bytes() {
            h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01B3);
        }
    };
    macro_rules! pairs {
        ($t:expr) => {
            word(len32($t.len()));
            for &(a, b) in &$t {
                word(a);
                word(b);
            }
        };
    }
    pairs!(data::UNASSIGNED);
    pairs!(data::PRIVATE_USE);
    pairs!(data::NON_CHARACTER);
    pairs!(data::SURROGATES);
    pairs!(data::DISPLAY_OR_DEPRECATED);
    pairs!(data::MAPPED_TO_NOTHING_B1);
    pairs!(data::COMBINING_MARKS);
    macro_rules! triples {
        ($t:expr) => {
            word(len32($t.len()));
            for &(a, b, c) in &$t {
                word(a);
                word(u32::from(b));
                word(u32::from(c));
            }
        };
    }
    triples!(data::CASE_FOLD);
    word(len32(data::CASE_FOLD_POOL.len()));
    for &w in &data::CASE_FOLD_POOL {
        word(w);
    }
    triples!(data::CCC);
    triples!(data::DECOMP);
    word(len32(data::DECOMP_POOL.len()));
    for &w in &data::DECOMP_POOL {
        word(w);
    }
    word(len32(data::COMPOSE.len()));
    for &(a, b, c) in &data::COMPOSE {
        word(a);
        word(b);
        word(c);
    }
    h
}

#[test]
fn the_generated_tables_carry_their_checksum() {
    assert_eq!(table_checksum(), data::CHECKSUM);
}

#[test]
fn nfkc_agrees_with_the_unicode_3_2_0_oracle() {
    // tests/data/nfkc-3.2.0-oracle.tsv: Python's unicodedata.ucd_3_2_0, one run (docs/notes/oracles.md).
    let vectors = include_str!("../../../tests/data/nfkc-3.2.0-oracle.tsv");
    let mut changed: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut strings = 0usize;
    for line in vectors.lines().filter(|l| !l.starts_with('#')) {
        if let Some(rest) = line.strip_prefix("C ") {
            let v = parse_cps(rest);
            changed.insert(v[0], v[1..].to_vec());
        } else if let Some(rest) = line.strip_prefix("S ") {
            let (a, b) = rest.split_once(';').unwrap();
            let input = parse_cps(a);
            assert_eq!(nfkc_code_points(&input), parse_cps(b), "{a}");
            strings += 1;
        }
    }
    assert!(changed.len() > 4000 && strings >= 4000);
    // Every code point, one by one.
    for cp in (0..=0x10_FFFFu32).filter(|c| !(0xD800..=0xDFFF).contains(c)) {
        let want = changed.get(&cp).cloned().unwrap_or_else(|| vec![cp]);
        assert_eq!(nfkc_code_points(&[cp]), want, "{cp:X}");
    }
}

/// The conformance file NormalizationTest-3.2.0.txt, when `CERTPATH_NORMALIZATION_TEST` names it (not committed:
/// 2 MB, `docs/notes/oracles.md`). Invariant: c4 == NFKC(c1) == ... == NFKC(c5).
#[test]
fn nfkc_agrees_with_unicode_normalization_test_when_present() {
    let Some(path) = std::env::var_os("CERTPATH_NORMALIZATION_TEST") else {
        return;
    };
    let text = std::fs::read_to_string(path).unwrap();
    let mut lines = 0;
    for line in text.lines() {
        let line = line.split('#').next().unwrap().trim();
        if line.is_empty() || line.starts_with('@') {
            continue;
        }
        let cols: Vec<Vec<u32>> = line.split(';').take(5).map(parse_cps).collect();
        for (i, c) in cols.iter().enumerate() {
            assert_eq!(nfkc_code_points(c), cols[3], "column {} of {line}", i + 1);
        }
        lines += 1;
    }
    assert!(lines > 10_000);
}

#[test]
fn ascii_preparation_agrees_with_the_full_one() {
    // The ASCII-only path of `names::prepare_ascii` is the six steps restricted to ASCII.
    for a in 0..128u8 {
        for b in 0..128u8 {
            let s: String = [char::from(a), char::from(b)].iter().collect();
            assert_eq!(
                p(&s).ok().map(String::into_bytes),
                super::super::prepare_ascii(&s),
                "{a} {b}"
            );
            let t = format!("x{s}y {s}");
            assert_eq!(
                p(&t).ok().map(String::into_bytes),
                super::super::prepare_ascii(&t)
            );
        }
    }
    assert_eq!(cps("ab"), [0x61, 0x62]);
}
