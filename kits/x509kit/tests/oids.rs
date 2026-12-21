//! The OID table: every arc checked against berkit's encoder and decoder, names and arcs unique, display.
#![allow(
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::explicit_iter_loop,
    clippy::items_after_statements,
    clippy::needless_pass_by_value,
    clippy::redundant_clone,
    clippy::too_many_lines,
    clippy::cast_sign_loss,
    clippy::similar_names,
    clippy::many_single_char_names
)]

mod common;

use berkit::Mode;
use berkit::oid::{ObjectIdentifier, encode_object_identifier_u64};
use x509kit::display::Oid;
use x509kit::oids::{self, TABLE};

fn encoded(arcs: &[u64]) -> Vec<u8> {
    let mut buf = [0u8; 64];
    let n = encode_object_identifier_u64(arcs, &mut buf).unwrap();
    buf[..n].to_vec()
}

#[test]
fn every_entry_round_trips_through_berkits_encoder() {
    assert!(TABLE.len() > 60);
    for k in TABLE {
        let bytes = encoded(k.arcs);
        let oid = ObjectIdentifier::decode(&bytes, Mode::Der).unwrap();
        assert!(oids::is(&oid, k.arcs), "{}", k.name);
        assert_eq!(oids::name(&oid), Some(k.name));
        assert_eq!(oids::lookup(&oid).map(|e| e.arcs), Some(k.arcs));
        let dotted: Vec<String> = k.arcs.iter().map(u64::to_string).collect();
        assert_eq!(Oid(oid).to_string(), dotted.join("."), "{}", k.name);
        // The test writer in tests/common agrees with berkit's encoder.
        assert_eq!(common::oid_contents(k.arcs), bytes, "{}", k.name);
    }
}

#[test]
fn names_and_arcs_are_unique() {
    for (i, a) in TABLE.iter().enumerate() {
        for b in &TABLE[i + 1..] {
            assert_ne!(a.name, b.name);
            assert_ne!(a.arcs, b.arcs, "{} and {}", a.name, b.name);
        }
    }
}

#[test]
fn is_requires_the_whole_arc_list() {
    let bytes = encoded(oids::KEY_USAGE);
    let oid = ObjectIdentifier::decode(&bytes, Mode::Der).unwrap();
    assert!(oids::is(&oid, &[2, 5, 29, 15]));
    assert!(!oids::is(&oid, &[2, 5, 29]));
    assert!(!oids::is(&oid, &[2, 5, 29, 15, 0]));
    assert!(!oids::is(&oid, &[2, 5, 29, 16]));
    assert!(!oids::is(&oid, &[1, 5, 29, 15]));
    let unknown = encoded(&[1, 2, 3, 4]);
    let oid = ObjectIdentifier::decode(&unknown, Mode::Der).unwrap();
    assert_eq!(oids::name(&oid), None);
    assert_eq!(Oid(oid).to_string(), "1.2.3.4");
}

#[test]
fn arcs_beyond_u64_are_displayed_when_they_fit_128_bits() {
    // 2.100000000000000000000 : the second arc 10^20 does not fit u64 and is not in the table.
    let big: u128 = 100_000_000_000_000_000_000;
    let mut contents = vec![];
    let mut v = big + 80;
    let mut groups = vec![(v & 0x7f) as u8];
    v >>= 7;
    while v > 0 {
        groups.push((v & 0x7f) as u8 | 0x80);
        v >>= 7;
    }
    groups.reverse();
    contents.extend(groups);
    let oid = ObjectIdentifier::decode(&contents, Mode::Der).unwrap();
    assert_eq!(Oid(oid).to_string(), "2.100000000000000000000");
    assert_eq!(oids::name(&oid), None);
    assert!(!oids::is(&oid, &[2, 5]));
}

#[test]
fn every_entry_matches_the_captured_openssl_name() {
    // `tests/data/oid_oracle.tsv`: for each table entry, the dotted arcs, this crate's name, and the name
    // `openssl asn1parse -genstr OID:<dotted>` (OpenSSL 3.5.6) gave. The pairs were compared by eye once
    // (docs/notes/oracles.md): every OpenSSL name is the same object (a few differ in spelling: `prime256v1` for
    // `secp256r1`, `X509v3 Key Usage` for `id-ce-keyUsage`). The test fails when an arc in the table changes.
    let text = String::from_utf8(common::fixture("oid_oracle.tsv")).unwrap();
    let mut seen = 0;
    for line in text.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 3, "{line}");
        let entry = TABLE
            .iter()
            .find(|k| k.name == cols[1])
            .unwrap_or_else(|| panic!("{line}"));
        let dotted: Vec<String> = entry.arcs.iter().map(u64::to_string).collect();
        assert_eq!(dotted.join("."), cols[0], "{}", cols[1]);
        assert!(
            !cols[2].is_empty() && !cols[2].starts_with(|c: char| c.is_ascii_digit()),
            "{line}"
        );
        seen += 1;
    }
    assert_eq!(seen, TABLE.len());
}
