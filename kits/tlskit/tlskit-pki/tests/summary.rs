//! The display summary: fields collected from x509kit's accessors, SAN, basic constraints, the terminal-safety
//! rule. DISPLAY ONLY. (Names, times and extension decoding are x509kit's own tests.)

// Test code: narrowing casts on small test values and short names from the specifications.
#![allow(clippy::pedantic)]

mod support;

use std::net::IpAddr;
use support::*;
use tlskit_pki::summary::{self, BasicConstraints, SanEntry};

/// The text and the Unix seconds of a UTC time, the seconds from x509kit's day count.
fn at(y: i32, mo: u8, d: u8, h: i64, mi: i64, s: i64) -> (String, i64) {
    (
        format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z"),
        x509kit::days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + s,
    )
}

#[test]
fn the_rsa_certificate_summary_matches_openssl() {
    let s = summary::summarize(&der_of(RSA_CRT)).unwrap();
    assert_eq!(s.version, Some(3));
    assert_eq!(s.serial_hex, "3E75C2D226085EF213CB677E9D52F5F344B8C0B0");
    // `openssl x509 -subject -nameopt RFC2253` printed exactly this string.
    assert_eq!(
        s.subject,
        r"CN=rsa.example.test,OU=Test\+Dev,O=Acme\, Inc.,C=US"
    );
    assert_eq!(s.issuer, s.subject);
    assert_eq!(
        (s.not_before.clone(), s.not_before_unix),
        at(2026, 12, 4, 20, 28, 36)
    );
    assert_eq!(
        (s.not_after.clone(), s.not_after_unix),
        at(2036, 12, 1, 20, 28, 36)
    );
    assert_eq!(s.signature_algorithm, "1.2.840.113549.1.1.11"); // sha256WithRSAEncryption
    assert_eq!(s.public_key, "RSA 2048 bits");
    assert_eq!(spki_hex(&s.fingerprint_sha256), RSA_FP);
    assert_eq!(tlskit_pki::spki::pin_text(&s.spki_sha256), RSA_PIN);
    assert_eq!(
        s.san,
        vec![
            SanEntry::Dns("rsa.example.test".into()),
            SanEntry::Dns("*.example.test".into()),
            SanEntry::Ip("192.0.2.7".parse::<IpAddr>().unwrap()),
            SanEntry::Ip("2001:db8::1".parse::<IpAddr>().unwrap()),
        ]
    );
    assert_eq!(s.san_other, 1); // the rfc822Name a@example.test
    assert_eq!(
        s.basic_constraints,
        Some(BasicConstraints {
            ca: true,
            path_len: Some(2),
            critical: true
        })
    );
    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
}

fn spki_hex(d: &[u8; 32]) -> String {
    tlskit_pki::spki::colon_hex(d)
}

#[test]
fn ec_certificates_summarise() {
    let s = summary::summarize(&der_of(P256_CRT)).unwrap();
    assert_eq!(s.serial_hex, "552FD7D7D13E99E6F07DA22F7DDF86F2C8255427");
    assert_eq!(s.public_key, "EC P-256");
    assert_eq!(s.signature_algorithm, "1.2.840.10045.4.3.2"); // ecdsa-with-SHA256
    assert_eq!(s.san, vec![SanEntry::Dns("p256.example.test".into())]);
    // A multi-valued RDN: both attributes, joined by '+', in encoded order (RFC 4514 §2.2 "any order").
    assert_eq!(s.subject, "OU=Unit+CN=p256.example.test");
    assert_eq!(
        s.basic_constraints,
        Some(BasicConstraints {
            ca: true,
            path_len: None,
            critical: true
        })
    );
    let s = summary::summarize(&der_of(P384_CRT)).unwrap();
    assert_eq!(s.subject, "CN=p384.example.test,L=Mitte,ST=Berlin,C=DE");
    assert_eq!(s.public_key, "EC P-384");
    assert_eq!(
        (s.not_before.clone(), s.not_before_unix),
        at(2026, 12, 4, 20, 28, 27)
    );
    assert!(s.san.is_empty() && s.san_other == 0);
}

#[test]
fn the_rfc7468_figure_16_certificate() {
    // RFC 7468 Appendix A Figure 16: a v3 certificate whose subject is CN=PKIX! as a TeletexString, which
    // RFC 4514 §2.4¶1 prints as `#` and the hex of the encoding.
    let s = summary::summarize(&der_of(RFC7468_FIG16)).unwrap();
    assert_eq!(s.version, Some(3));
    assert_eq!(s.serial_hex, "1CC7");
    assert_eq!(s.subject, "CN=#1405504B495821");
    assert_eq!(
        (s.not_before.clone(), s.not_before_unix),
        at(2014, 9, 14, 6, 15, 50)
    );
    assert_eq!(
        (s.not_after.clone(), s.not_after_unix),
        at(2024, 9, 14, 6, 15, 50)
    );
    assert_eq!(s.signature_algorithm, "1.2.840.10045.4.1"); // ecdsa-with-SHA1
    assert_eq!(
        s.basic_constraints,
        Some(BasicConstraints {
            ca: false,
            path_len: None,
            critical: true
        })
    );
}

#[test]
fn display_text_has_the_disclaimer_and_every_field() {
    let text = summary::summarize(&der_of(RSA_CRT)).unwrap().to_string();
    for needle in [
        "display only, not a trust decision",
        "subject:     CN=rsa.example.test",
        "not after:   2036-12-01T20:28:36Z",
        "sha256:      7A:66:18",
        "san dns:     *.example.test",
        "san ip:      2001:db8::1",
        "san other:   1 entries not shown",
        "basic constraints: CA=TRUE, pathlen 2 (critical)",
    ] {
        assert!(text.contains(needle), "{needle}\n{text}");
    }
}

/// Replace every occurrence of `needle` (or only the last) by `with`, which has the same length.
fn patch(der: &mut [u8], needle: &[u8], with: &[u8], last_only: bool) {
    assert_eq!(needle.len(), with.len());
    let hits: Vec<usize> = (0..der.len() - needle.len())
        .filter(|&i| &der[i..i + needle.len()] == needle)
        .collect();
    assert!(!hits.is_empty());
    let chosen: Vec<usize> = if last_only {
        vec![*hits.last().unwrap()]
    } else {
        hits
    };
    for at in chosen {
        der[at..at + with.len()].copy_from_slice(with);
    }
}

#[test]
fn a_hostile_name_cannot_inject_terminal_controls() {
    // ESC replaces the first character, in both the issuer and the subject: x509kit writes it as `\1B`.
    let mut der = der_of(P384_CRT);
    patch(
        &mut der,
        b"p384.example.test",
        b"\x1b384.example.test",
        false,
    );
    let s = summary::summarize(&der).unwrap();
    assert!(s.subject.contains("\\1B"), "{}", s.subject);
    assert!(s.issuer.contains("\\1B"), "{}", s.issuer);
    assert!(!s.to_string().contains('\u{1b}'));
}

#[test]
fn c1_controls_are_hidden_too() {
    // U+0085 and U+009B (the 8-bit CSI) are C1 controls a terminal may act on; x509kit leaves them in a name, so
    // the adapter writes them as `\XX` per UTF-8 octet (`docs/notes/tlskit-pki.md`, request 2).
    let mut der = der_of(P384_CRT);
    patch(&mut der, b"p3", &[0xc2, 0x9b], false);
    let s = summary::summarize(&der).unwrap();
    assert!(
        s.subject.contains("\\C2\\9B") && s.issuer.contains("\\C2\\9B"),
        "{} / {}",
        s.subject,
        s.issuer
    );
    let text = s.to_string();
    assert!(
        !text.contains('\u{9b}') && !text.contains('\u{1b}'),
        "{text}"
    );
}

#[test]
fn a_dns_name_with_a_control_character_is_shown_escaped() {
    // IA5String allows every ASCII control character; the SAN entry must not carry one to the terminal.
    let mut der = der_of(P256_CRT);
    patch(
        &mut der,
        b"p256.example.test",
        b"\x1b256.example.test",
        true,
    );
    let s = summary::summarize(&der).unwrap();
    assert_eq!(s.san, vec![SanEntry::Dns("\\1B256.example.test".into())]);
    assert!(!s.to_string().contains('\u{1b}'));
}

#[test]
fn a_leaf_has_its_own_subject_and_its_issuers_name() {
    // Signed by the RSA certificate: issuer and subject differ, so a swap shows.
    let s = summary::summarize(&der_of(LEAF_CRT)).unwrap();
    assert_eq!(s.subject, "CN=leaf.example.test,O=Leaf Org");
    assert_eq!(
        s.issuer,
        r"CN=rsa.example.test,OU=Test\+Dev,O=Acme\, Inc.,C=US"
    );
    assert_eq!(s.serial_hex, LEAF_SERIAL);
    assert_eq!(spki_hex(&s.fingerprint_sha256), LEAF_FP);
    assert_eq!(
        (s.not_before.clone(), s.not_before_unix),
        at(2026, 12, 4, 20, 45, 50)
    );
    assert_eq!(
        (s.not_after.clone(), s.not_after_unix),
        at(2027, 12, 4, 20, 45, 50)
    );
    assert_eq!(s.signature_algorithm, "1.2.840.113549.1.1.11");
    assert_eq!(s.public_key, "EC P-256");
    assert_eq!(
        s.basic_constraints,
        Some(BasicConstraints {
            ca: false,
            path_len: None,
            critical: true
        })
    );
    assert_eq!(s.san, vec![SanEntry::Dns("leaf.example.test".into())]);
}

#[test]
fn a_dns_name_that_is_not_ia5_is_a_warning_not_a_name() {
    // Replace "p2" in the SAN (the last occurrence) by U+00E9, valid UTF-8 but not IA5String.
    let mut der = der_of(P256_CRT);
    patch(&mut der, b"p2", &[0xc3, 0xa9], true);
    let s = summary::summarize(&der).unwrap();
    assert!(s.san.is_empty());
    assert_eq!(s.warnings, ["subjectAltName is malformed"]);
}

#[test]
fn a_certificate_x509kit_refuses_is_a_certificate_error() {
    let mut der = der_of(P256_CRT);
    der.push(0);
    assert!(matches!(
        summary::summarize(&der),
        Err(tlskit_pki::Error::Certificate(_))
    ));
}

#[test]
fn a_key_tlskit_cannot_use_is_named_by_its_algorithm_not_an_error() {
    // An Ed25519 key (1.3.101.112, RFC 8410): the certificate is fine, so the summary still prints, and says so.
    let alg = tlv(0x30, &tlv(0x06, &[0x2b, 0x65, 0x70]));
    let spki = tlv(
        0x30,
        &[alg, tlv(0x03, &[&[0x00][..], &[7u8; 32]].concat())].concat(),
    );
    let s = summary::summarize(&cert_around(&spki)).unwrap();
    assert_eq!(s.public_key, "unsupported (1.3.101.112)");
}

/// Every control character a terminal may act on: C0, DEL and C1.
fn controls() -> impl Iterator<Item = char> {
    ('\u{0}'..='\u{1f}')
        .chain(['\u{7f}'])
        .chain('\u{80}'..='\u{9f}')
}

/// `\XX` per UTF-8 octet.
fn escaped(c: char) -> String {
    let mut b = [0u8; 4];
    c.encode_utf8(&mut b)
        .bytes()
        .map(|o| format!("\\{o:02X}"))
        .collect()
}

fn no_control_but_newline(text: &str) -> bool {
    !text.chars().any(|x| x.is_control() && x != '\n')
}

#[test]
fn every_control_character_in_a_name_is_escaped_per_octet() {
    // C0 (NUL, LF, CR, TAB, ESC, US ...), DEL and C1 each replace the start of the subject and issuer CN.
    for c in controls() {
        let mut der = der_of(P384_CRT);
        let mut buf = [0u8; 4];
        let enc = c.encode_utf8(&mut buf).as_bytes().to_vec();
        // Same length: a one-octet control replaces `p`, a two-octet one replaces `p3`.
        let tail: &[u8] = if enc.len() == 1 { b"384.ex" } else { b"84.ex" };
        let needle = b"p384.ex";
        let with = [&enc[..], tail].concat();
        assert_eq!(needle.len(), with.len());
        patch(&mut der, needle, &with, false);
        let s = summary::summarize(&der).unwrap();
        let want = escaped(c);
        for (what, text) in [("subject", &s.subject), ("issuer", &s.issuer)] {
            assert!(text.contains(&want), "U+{:04X} {what}: {text}", c as u32);
            assert!(
                no_control_but_newline(text),
                "U+{:04X} {what}: {text:?}",
                c as u32
            );
        }
        assert!(no_control_but_newline(&s.to_string()), "U+{:04X}", c as u32);
    }
}

#[test]
fn every_ascii_control_character_in_a_dns_name_is_escaped() {
    // A dNSName is an IA5String: C0 and DEL can appear (C1 cannot, see the next test).
    for c in ('\u{0}'..='\u{1f}').chain(['\u{7f}']) {
        let mut der = der_of(P256_CRT);
        let mut with = *b"p256.example.test";
        with[0] = c as u8;
        patch(&mut der, b"p256.example.test", &with, true);
        let s = summary::summarize(&der).unwrap();
        let want = format!("{}256.example.test", escaped(c));
        assert_eq!(s.san, vec![SanEntry::Dns(want)], "U+{:04X}", c as u32);
        assert!(no_control_but_newline(&s.to_string()), "U+{:04X}", c as u32);
    }
}

#[test]
fn a_c1_control_in_a_dns_name_is_not_a_name() {
    // Not IA5: x509kit refuses the extension, the summary warns and shows no name.
    let mut der = der_of(P256_CRT);
    patch(&mut der, b"p2", &[0xc2, 0x9b], true);
    let s = summary::summarize(&der).unwrap();
    assert!(s.san.is_empty(), "{:?}", s.san);
    assert!(
        s.warnings.contains(&"subjectAltName is malformed"),
        "{:?}",
        s.warnings
    );
}
