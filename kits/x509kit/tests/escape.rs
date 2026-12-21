//! `display::escape_rfc4514` and `display::Escaped`: the RFC 4514 section 2.4 escapes for a string value, the C1
//! controls, and the renderer's use of the same function.
#![allow(clippy::doc_markdown)]

mod common;

use common::*;
use std::fmt::{self, Write};
use x509kit::display::{Escaped, Rfc4514, escape_rfc4514};
use x509kit::{Name, Policy, oids};

fn esc(s: &str) -> String {
    let mut out = String::new();
    escape_rfc4514(s, &mut out).unwrap();
    out
}

/// RFC 4514 2.4 paragraph 5: the seven characters that always need escaping, each with a backslash.
#[test]
fn each_special_character_of_section_2_4_gets_a_backslash_in_every_position() {
    for c in ['"', '+', ',', ';', '<', '>', '\\'] {
        let want = format!("\\{c}");
        assert_eq!(esc(&c.to_string()), want, "alone {c:?}");
        assert_eq!(esc(&format!("a{c}b")), format!("a{want}b"), "inside {c:?}");
        assert_eq!(esc(&format!("{c}b")), format!("{want}b"), "leading {c:?}");
        assert_eq!(esc(&format!("a{c}")), format!("a{want}"), "trailing {c:?}");
        assert_eq!(
            esc(&format!("{c}{c}")),
            format!("{want}{want}"),
            "twice {c:?}"
        );
    }
}

/// RFC 4514 2.4 paragraphs 3 and 4: a space or `#` at the start, a space at the end.
#[test]
fn leading_and_trailing_space_and_leading_hash_follow_the_positions_of_section_2_4() {
    let cases: &[(&str, &str)] = &[
        (" a", "\\ a"),
        ("a ", "a\\ "),
        (" a ", "\\ a\\ "),
        ("a b", "a b"),
        ("  a  ", "\\  a \\ "),
        (" ", "\\ "),
        ("  ", "\\ \\ "),
        ("   ", "\\  \\ "),
        ("#a", "\\#a"),
        ("a#", "a#"),
        ("a#b", "a#b"),
        ("#", "\\#"),
        ("##", "\\##"),
        (" #", "\\ #"),
        ("# ", "\\#\\ "),
        ("", ""),
    ];
    for &(input, want) in cases {
        assert_eq!(esc(input), want, "{input:?}");
    }
    // A middle space and `=` are never escaped.
    assert_eq!(esc("a=b c"), "a=b c");
}

/// RFC 4514 2.4 paragraph 6: the null character.
#[test]
fn nul_is_escaped_as_00() {
    assert_eq!(esc("\0"), "\\00");
    assert_eq!(esc("a\0b"), "a\\00b");
    assert_eq!(esc("\0\0"), "\\00\\00");
}

/// RFC 4514 2.4 paragraph 7 ("other characters may be escaped"): every C0 control and DEL as one octet, every C1
/// control as the two octets of its UTF-8 encoding, upper-case hex.
#[test]
fn every_control_character_is_escaped_per_utf8_octet() {
    for u in (0u32..=0x1f).chain([0x7f]) {
        let c = char::from_u32(u).unwrap();
        assert_eq!(esc(&format!("x{c}y")), format!("x\\{u:02X}y"), "U+{u:04X}");
    }
    for u in 0x80u32..=0x9f {
        let c = char::from_u32(u).unwrap();
        let want = format!("x\\C2\\{u:02X}y");
        assert_eq!(esc(&format!("x{c}y")), want, "U+{u:04X}");
    }
    assert_eq!(esc("\u{9b}"), "\\C2\\9B");
    assert_eq!(esc("\u{85}\u{85}"), "\\C2\\85\\C2\\85");
}

/// The neighbours of the escaped ranges, and everything else, pass through.
#[test]
fn other_characters_pass_through_unchanged() {
    for s in [
        "plain",
        "\u{a0}",
        "\u{a1}",
        "\u{ff}",
        "\u{100}",
        "\u{20ac}",
        "\u{4e2d}\u{6587}",
        "\u{1f600}",
        "\u{2028}",
        "'",
        "=",
        "!",
        "~",
        "/",
        "%",
    ] {
        assert_eq!(esc(s), s);
    }
    // A leading U+00A0 is not a space and is not escaped.
    assert_eq!(esc("\u{a0}x"), "\u{a0}x");
}

#[test]
fn escaped_is_the_same_text_as_the_function() {
    for s in [" a#,\0\u{85}\u{9f}z ", "", "#"] {
        assert_eq!(Escaped(s).to_string(), esc(s));
    }
    // It composes inside a larger format string.
    assert_eq!(format!("CN={}", Escaped("a,b")), "CN=a\\,b");
}

struct FailsAfter(usize);

impl Write for FailsAfter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if s.len() > self.0 {
            return Err(fmt::Error);
        }
        self.0 -= s.len();
        Ok(())
    }
}

#[test]
fn a_failing_writer_is_reported_at_every_kind_of_character() {
    for s in ["abc", " ", "#", ",", "\0", "\u{85}"] {
        let mut w = FailsAfter(0);
        assert!(escape_rfc4514(s, &mut w).is_err(), "{s:?}");
    }
    let mut w = FailsAfter(1);
    assert!(escape_rfc4514("a,", &mut w).is_err());
    let mut ok = FailsAfter(100);
    assert!(escape_rfc4514("a,b", &mut ok).is_ok());
}

/// The renderer uses the same escaper: a C1 control inside a name is escaped, for every string type it decodes.
#[test]
fn the_name_renderer_escapes_c1_controls() {
    let render = |value: Vec<u8>| {
        let der = name(&[rdn(&[atv(oids::AT_COMMON_NAME, &value)])]);
        Rfc4514(Name::decode(&der, &Policy::LENIENT).unwrap()).to_string()
    };
    assert_eq!(render(utf8("a\u{9b}b")), "CN=a\\C2\\9Bb");
    assert_eq!(render(utf8("\u{85}")), "CN=\\C2\\85");
    // BMPString (UTF-16BE) and UniversalString (UCS-4BE) go through the same path.
    assert_eq!(render(tlv(0x1e, &[0x00, 0x61, 0x00, 0x9b])), "CN=a\\C2\\9B");
    assert_eq!(
        render(tlv(0x1c, &[0, 0, 0, 0x61, 0, 0, 0, 0x85])),
        "CN=a\\C2\\85"
    );
    assert_eq!(render(utf8("a\u{a0}b")), "CN=a\u{a0}b");
}
