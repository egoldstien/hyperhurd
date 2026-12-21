//! PEM: the RFC 7468 examples byte for byte, tolerances, refusals, bundles, bounds.

// Test code: narrowing casts on small test values and format arguments kept readable.
#![allow(clippy::pedantic)]

mod support;

use pemkit::pem::{self, Block, Mode};
use pemkit::{Label, PemError, base64};
use support::*;

fn err(text: &str) -> PemError {
    pem::parse_all(text).unwrap_err()
}

#[test]
fn rfc7468_figures_decode_and_re_encode_byte_for_byte() {
    // The RFC prints 64-column text; encode must reproduce each figure exactly (Figures 6, 8 to 19).
    for &(n, text, label) in RFC7468_FIGURES {
        let block = pem::parse_one(text).unwrap_or_else(|e| panic!("figure {n}: {e}"));
        assert_eq!(block.label, label, "figure {n}");
        assert_eq!(
            pem::encode(&block.label, &block.data).unwrap(),
            text,
            "figure {n}"
        );
    }
    // Figure 12 starts with the SEQUENCE header the base64 "MIGE" spells: 30 81 84.
    assert_eq!(&data_of(RFC7468_FIG12)[..3], [0x30, 0x81, 0x84]);
    // The figures the RFC prints twice with another label carry the same octets.
    assert_eq!(data_of(RFC7468_FIG16), data_of(RFC7468_FIG17));
    assert_eq!(data_of(RFC7468_FIG9), data_of(RFC7468_FIG18));
    assert_eq!(data_of(RFC7468_FIG10), data_of(RFC7468_FIG19));
}

#[test]
fn figure_7_explanatory_text_before_the_boundary_is_ignored() {
    // RFC 7468 §2¶1 and §5.2¶2.
    let b = pem::parse_one(RFC7468_FIG7).unwrap();
    assert_eq!(b.label, "CERTIFICATE");
    assert_eq!(b.data.len(), 0x199 + 4);
}

#[test]
fn line_ends_blanks_and_a_missing_final_newline_are_tolerated() {
    let lf = RFC7468_FIG15;
    let want = pem::parse_one(lf).unwrap();
    let crlf = lf.replace('\n', "\r\n");
    let cr = lf.replace('\n', "\r");
    let blanks = lf.replace('\n', " \t\n"); // blanks at line ends, RFC 7468 §2¶7
    let no_final = lf.trim_end();
    for variant in [crlf.as_str(), cr.as_str(), blanks.as_str(), no_final] {
        assert_eq!(pem::parse_one(variant).unwrap(), want, "{variant:?}");
    }
}

#[test]
fn other_line_widths_are_accepted_in_whole_groups() {
    // RFC 7468 §2¶8: "Parsers MAY handle other line sizes". 76-character (MIME) lines.
    let data = vec![0xa5u8; 200];
    let b64 = base64::encode(&data);
    let mut text = String::from("-----BEGIN DATA-----\n");
    for c in b64.as_bytes().chunks(76) {
        text.push_str(std::str::from_utf8(c).unwrap());
        text.push('\n');
    }
    text.push_str("-----END DATA-----\n");
    assert_eq!(pem::parse_one(&text).unwrap().data, data);
    // A short line that is not last is refused.
    let bad = "-----BEGIN DATA-----\nQUJD\nQU\nQUJD\n-----END DATA-----\n";
    assert_eq!(err(bad), PemError::BadLine);
}

#[test]
fn strict_allows_text_only_before_the_first_block() {
    let one = RFC7468_FIG15;
    let with_preamble = format!("Subject: something\nIssuer: else\n\n{one}");
    assert_eq!(pem::parse_all(&with_preamble).unwrap().len(), 1);
    // Blank lines between blocks and after the last are fine.
    let two = format!("{one}\n\n{}\n\n", RFC7468_FIG12);
    let blocks = pem::parse_all(&two).unwrap();
    assert_eq!(
        blocks.iter().map(|b| b.label.as_str()).collect::<Vec<_>>(),
        ["PUBLIC KEY", "PRIVATE KEY"]
    );
    // Garbage between and after is refused.
    assert_eq!(
        err(&format!("{one}# comment\n{}", RFC7468_FIG12)),
        PemError::Garbage
    );
    assert_eq!(err(&format!("{one}trailing\n")), PemError::Garbage);
    // parse_one refuses a second block.
    assert_eq!(pem::parse_one(&two).unwrap_err(), PemError::Garbage);
}

#[test]
fn lenient_ignores_text_between_and_after_blocks() {
    // RFC 7468 §5.2¶1 says tools emit explanatory text before and after.
    let text = format!("{RFC7468_FIG15}# note\n{}after the end\n", RFC7468_FIG12);
    let blocks = pem::parse_all_with(&text, Mode::Lenient).unwrap();
    assert_eq!(blocks.len(), 2);
    assert_eq!(err(&text), PemError::Garbage);
    // Lenient still checks the inside of a block and the boundaries.
    let bad = "text\n-----BEGIN X-----\nQUJD\n\nQUJD\n-----END X-----\n";
    assert_eq!(
        pem::parse_all_with(bad, Mode::Lenient).unwrap_err(),
        PemError::BadLine
    );
    assert_eq!(
        pem::parse_all_with("-----BEGIN X----\nQUJD\n-----END X-----\n", Mode::Lenient)
            .unwrap_err(),
        PemError::BadBegin
    );
    assert_eq!(
        pem::parse_all_with("nothing\n", Mode::Lenient).unwrap_err(),
        PemError::NoBlock
    );
}

#[test]
fn a_bundle_keeps_order_and_labels() {
    let bundle = format!("{RFC7468_FIG6}{RFC7468_FIG12}{RFC7468_FIG6}{RFC7468_FIG15}");
    let blocks = pem::parse_all(&bundle).unwrap();
    let kinds: Vec<Label> = blocks.iter().map(Block::kind).collect();
    assert_eq!(
        kinds,
        [
            Label::Certificate,
            Label::PrivateKey,
            Label::Certificate,
            Label::PublicKey
        ]
    );
    assert_eq!(blocks[0], blocks[2]);
}

#[test]
fn malformed_boundaries_labels_and_bodies_are_refused() {
    assert_eq!(err(""), PemError::NoBlock);
    assert_eq!(err("nothing here\n"), PemError::NoBlock);
    assert_eq!(err("-----BEGIN X-----\nQUJD\n"), PemError::MissingEnd);
    assert_eq!(
        err("-----BEGIN X-----\nQUJD\n-----END Y-----\n"),
        PemError::LabelMismatch
    );
    assert_eq!(
        err("-----BEGIN X----\nQUJD\n-----END X-----\n"),
        PemError::BadBegin
    );
    assert_eq!(
        err("-----BEGIN X-----\n-----END X-----\n"),
        PemError::EmptyBody
    );
    // Label rules, RFC 7468 §3¶8, ¶9: no double space or hyphen, none at the ends.
    assert_eq!(
        err("-----BEGIN A  B-----\nQUJD\n-----END A  B-----\n"),
        PemError::BadLabel
    );
    assert_eq!(
        err("-----BEGIN -A-----\nQUJD\n-----END -A-----\n"),
        PemError::BadLabel
    );
    assert_eq!(
        err("-----BEGIN A--B-----\nQUJD\n-----END A--B-----\n"),
        PemError::BadLabel
    );
    assert!(pem::parse_all("-----BEGIN A-B C-----\nQUJD\n-----END A-B C-----\n").is_ok());
    // Case matters (RFC 7468 errata 4508 note): lower-case "begin" is not a boundary.
    assert_eq!(
        err("-----begin X-----\nQUJD\n-----end X-----\n"),
        PemError::NoBlock
    );
    // Headers of legacy PEM (RFC 7468 §2¶5 forbids them).
    assert_eq!(
        err(
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nQUJD\n-----END RSA PRIVATE KEY-----\n"
        ),
        PemError::EncapsulatedHeader
    );
    // Blank line or inner space inside the base64.
    assert_eq!(
        err("-----BEGIN X-----\nQUJD\n\nQUJD\n-----END X-----\n"),
        PemError::BadLine
    );
    assert_eq!(
        err("-----BEGIN X-----\nQU JD\n-----END X-----\n"),
        PemError::BadBase64
    );
    // Padding in the middle.
    assert_eq!(
        err("-----BEGIN X-----\nQQ==QUJD\n-----END X-----\n"),
        PemError::BadBase64
    );
    // Non-canonical base64 inside a block.
    assert_eq!(
        err("-----BEGIN X-----\nZh==\n-----END X-----\n"),
        PemError::NonCanonical
    );
}

#[test]
fn an_empty_label_is_allowed_by_the_grammar() {
    // RFC 7468 §3¶9: "empty ok".
    let text = "-----BEGIN -----\nQUJD\n-----END -----\n";
    assert_eq!(pem::parse_one(text).unwrap().label, "");
    assert_eq!(pem::encode("", b"ABC").unwrap(), text);
}

#[test]
fn encode_wraps_at_64_and_round_trips_every_length() {
    for len in 1..=200usize {
        let data: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        let text = pem::encode("TEST DATA", &data).unwrap();
        let body: Vec<&str> = text.lines().collect();
        assert_eq!(body.first(), Some(&"-----BEGIN TEST DATA-----"));
        assert_eq!(body.last(), Some(&"-----END TEST DATA-----"));
        let lines = &body[1..body.len() - 1];
        assert!(lines.iter().all(|l| l.len() <= 64));
        assert!(
            lines[..lines.len() - 1].iter().all(|l| l.len() == 64),
            "len {len}"
        );
        assert!(text.ends_with('\n') && !text.contains('\r'));
        assert_eq!(pem::parse_one(&text).unwrap().data, data);
    }
    assert_eq!(pem::encode("bad  label", b"x"), Err(PemError::BadLabel));
    assert_eq!(
        pem::encode_labeled(Label::Other, b"x"),
        Err(PemError::BadLabel)
    );
    assert_eq!(
        pem::encode_labeled(Label::Certificate, b"x").unwrap(),
        pem::encode("CERTIFICATE", b"x").unwrap()
    );
}

#[test]
fn a_block_shows_no_octets_in_debug() {
    let b = pem::parse_one(RFC7468_FIG12).unwrap();
    let shown = format!("{b:?}");
    assert!(
        shown.contains("PRIVATE KEY") && shown.contains("135 octets"),
        "{shown}"
    );
    assert!(!shown.contains("304") && !shown.contains("0x"));
}

#[test]
fn oversized_and_overfull_inputs_are_bounded() {
    let big = " ".repeat(pem::MAX_INPUT + 1);
    assert_eq!(err(&big), PemError::TooLarge);
    let many = RFC7468_FIG15.repeat(pem::MAX_BLOCKS + 1);
    assert_eq!(err(&many), PemError::TooLarge);
    let long_line = format!(
        "-----BEGIN X-----\n{}\n-----END X-----\n",
        "QUJD".repeat(300)
    );
    assert_eq!(err(&long_line), PemError::BadLine);
}
