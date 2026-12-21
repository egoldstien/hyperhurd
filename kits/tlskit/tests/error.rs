//! The `Error` and `Alert` types.

use tlskit::{Alert, Error};

/// The RFC 9846 section 6 enumeration, copied as pairs; the second reader of the table in `src/error.rs`.
const TABLE: &[(u8, &str)] = &[
    (0, "CloseNotify"),
    (10, "UnexpectedMessage"),
    (20, "BadRecordMac"),
    (22, "RecordOverflow"),
    (40, "HandshakeFailure"),
    (42, "BadCertificate"),
    (43, "UnsupportedCertificate"),
    (44, "CertificateRevoked"),
    (45, "CertificateExpired"),
    (46, "CertificateUnknown"),
    (47, "IllegalParameter"),
    (48, "UnknownCa"),
    (49, "AccessDenied"),
    (50, "DecodeError"),
    (51, "DecryptError"),
    (70, "ProtocolVersion"),
    (71, "InsufficientSecurity"),
    (80, "InternalError"),
    (86, "InappropriateFallback"),
    (90, "UserCanceled"),
    (109, "MissingExtension"),
    (110, "UnsupportedExtension"),
    (112, "UnrecognizedName"),
    (113, "BadCertificateStatusResponse"),
    (115, "UnknownPskIdentity"),
    (116, "CertificateRequired"),
    (117, "GeneralError"),
    (100, "NoRenegotiation"),
    (120, "NoApplicationProtocol"),
];

#[test]
fn alert_code_points_match_the_rfc_9846_enumeration() {
    for &(code, name) in TABLE {
        let a = Alert::from_u8(code);
        assert_eq!(format!("{a:?}"), name, "code {code}");
        assert_eq!(a.to_u8(), code);
    }
}

#[test]
fn every_octet_round_trips_and_unlisted_ones_are_unknown() {
    for code in 0..=255u8 {
        let a = Alert::from_u8(code);
        assert_eq!(a.to_u8(), code);
        let listed = TABLE.iter().any(|&(c, _)| c == code);
        assert_eq!(matches!(a, Alert::Unknown(_)), !listed, "code {code}");
    }
}

#[test]
fn only_close_notify_and_user_canceled_are_closure_alerts() {
    for code in 0..=255u8 {
        assert_eq!(
            Alert::from_u8(code).is_closure(),
            code == 0 || code == 90,
            "code {code}"
        );
    }
}

#[test]
fn error_text_names_the_rule_and_nothing_else() {
    assert_eq!(Error::Truncated.to_string(), "truncated input");
    assert_eq!(
        Error::Invalid("bad length").to_string(),
        "invalid: bad length"
    );
    assert_eq!(
        Error::Alert(Alert::DecodeError).to_string(),
        "alert DecodeError (50)"
    );
}

#[test]
fn a_primitive_error_converts_variant_for_variant() {
    use cryptokit::Error as Primitive;
    for (from, to) in [
        (Primitive::Truncated, Error::Truncated),
        (Primitive::Invalid("a"), Error::Invalid("a")),
        (Primitive::Unsupported("b"), Error::Unsupported("b")),
        (Primitive::TooLong("c"), Error::TooLong("c")),
    ] {
        assert_eq!(Error::from(from), to);
    }
    let kem = tlskit::mlkem::MlKemError::CiphertextLength;
    assert_eq!(Error::from(kem), Error::from(Primitive::from(kem)));
    assert!(matches!(Error::from(kem), Error::Invalid(_)));
}
