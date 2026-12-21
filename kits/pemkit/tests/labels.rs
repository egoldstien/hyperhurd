//! PEM labels: what RFC 7468 §4 lists, the traditional labels, and the legacy spellings that are not aliases.

// Test code: narrowing casts on small test values and format arguments kept readable.
#![allow(clippy::pedantic)]

mod support;

use pemkit::Label;

#[test]
fn rfc7468_figure_4_labels_are_recognised() {
    // RFC 7468 §4 Figure 4, in order of its sections 5 to 13.
    for (text, want) in [
        ("CERTIFICATE", Label::Certificate),
        ("X509 CRL", Label::X509Crl),
        ("CERTIFICATE REQUEST", Label::CertificateRequest),
        ("PKCS7", Label::Pkcs7),
        ("CMS", Label::Cms),
        ("PRIVATE KEY", Label::PrivateKey),
        ("ENCRYPTED PRIVATE KEY", Label::EncryptedPrivateKey),
        ("ATTRIBUTE CERTIFICATE", Label::AttributeCertificate),
        ("PUBLIC KEY", Label::PublicKey),
    ] {
        assert_eq!(Label::of(text), want, "{text}");
        assert_eq!(want.as_str(), Some(text));
    }
}

#[test]
fn the_traditional_key_labels_are_recognised() {
    // RFC 5915 §4¶4 names EC PRIVATE KEY; RSA PRIVATE KEY is the OpenSSL convention (unverified against an RFC).
    assert_eq!(Label::of("EC PRIVATE KEY"), Label::EcPrivateKey);
    assert_eq!(Label::of("RSA PRIVATE KEY"), Label::RsaPrivateKey);
    assert_eq!(Label::EcPrivateKey.as_str(), Some("EC PRIVATE KEY"));
    assert_eq!(Label::RsaPrivateKey.as_str(), Some("RSA PRIVATE KEY"));
}

#[test]
fn legacy_spellings_are_not_aliases_and_matching_is_exact() {
    // RFC 7468 §5.1¶4, §6¶4, §7¶4, §8¶4: parsers SHOULD NOT treat these as equivalent.
    for legacy in [
        "X509 CERTIFICATE",
        "X.509 CERTIFICATE",
        "CRL",
        "NEW CERTIFICATE REQUEST",
        "CERTIFICATE CHAIN",
        "certificate",
        "ec private key",
        "rsa private key",
        "Ec Private Key",
        "Certificate",
        "CERTIFICATE ",
        "",
    ] {
        assert_eq!(Label::of(legacy), Label::Other, "{legacy:?}");
    }
    assert_eq!(Label::Other.as_str(), None);
}

#[test]
fn only_the_key_labels_are_private() {
    assert!(Label::PrivateKey.is_private());
    assert!(Label::EncryptedPrivateKey.is_private());
    assert!(Label::RsaPrivateKey.is_private());
    assert!(Label::EcPrivateKey.is_private());
    assert!(!Label::PublicKey.is_private());
    assert!(!Label::Certificate.is_private());
    assert!(!Label::Other.is_private());
}
