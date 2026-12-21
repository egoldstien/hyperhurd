//! Tests for the `ieit` group of rows in ROADMAP.md (UEFI 2.11 32.4.2, Table 32.5).

use sbkit::ieit::{
    AUTHENTICATION, Action, Evidence, Gap, INITIALIZED, Outcome, classify, is_initialized,
};

const ALL: [(Action, u32); 6] = [
    (Action::AuthUntested, 0),
    (Action::SigFailed, 1),
    (Action::SigPassed, 2),
    (Action::SigNotFound, 3),
    (Action::SigFound, 4),
    (Action::PolicyFailed, 5),
];

fn signed() -> Evidence {
    Evidence {
        certificate_count: 1,
        ..Evidence::default()
    }
}

#[test]
fn dbx_hash_hit_maps_to_sig_found() {
    let e = Evidence {
        image_digest_in_dbx: true,
        ..signed()
    };
    assert_eq!(classify(&e), Outcome::Action(Action::SigFound));
    // The forbidden hit wins over an authorizing certificate.
    let e = Evidence {
        certificate_in_db: true,
        image_digest_in_db: true,
        ..e
    };
    assert_eq!(classify(&e), Outcome::Action(Action::SigFound));
}

#[test]
fn unsigned_maps_to_auth_untested() {
    assert_eq!(
        classify(&Evidence::default()),
        Outcome::Action(Action::AuthUntested)
    );
}

#[test]
fn certificate_in_dbx_maps_to_sig_failed() {
    let e = Evidence {
        certificate_or_digest_in_dbx: true,
        ..signed()
    };
    assert_eq!(classify(&e), Outcome::Action(Action::SigFailed));
    // Certificate forbidden wins over the image digest hit and over db.
    let e = Evidence {
        image_digest_in_dbx: true,
        certificate_in_db: true,
        ..e
    };
    assert_eq!(classify(&e), Outcome::Action(Action::SigFailed));
}

#[test]
fn numeric_values_and_masks() {
    assert_eq!(AUTHENTICATION, 7);
    assert_eq!(INITIALIZED, 8);
    for (a, n) in ALL {
        assert_eq!(a.to_u32(), n);
        assert_eq!(Action::from_u32(n), Some(a));
        assert_eq!(Action::from_u32(n | INITIALIZED), Some(a));
        assert_eq!(a.to_word(true), n | 8);
        assert_eq!(a.to_word(false), n);
    }
    assert!(is_initialized(0x8));
    assert!(!is_initialized(0x7));
}

#[test]
fn undefined_values_are_rejected() {
    assert_eq!(Action::from_u32(6), None);
    assert_eq!(Action::from_u32(7 | INITIALIZED), None);
    assert_eq!(Action::from_u32(0x10), None);
    assert_eq!(Action::from_u32(0x8000_0001), None);
}

#[test]
fn signature_check_failed_and_policy() {
    let e = Evidence {
        signature_check_failed: true,
        certificate_in_db: true,
        ..signed()
    };
    assert_eq!(classify(&e), Outcome::Action(Action::SigFailed));
    let e = Evidence {
        policy_failure: true,
        certificate_or_digest_in_dbx: true,
        ..signed()
    };
    assert_eq!(classify(&e), Outcome::Action(Action::PolicyFailed));
    let e = Evidence {
        policy_failure: true,
        ..Evidence::default()
    };
    assert_eq!(classify(&e), Outcome::Action(Action::PolicyFailed));
}

#[test]
fn overlap_precedence_dbx_digest_before_failed_signature() {
    let e = Evidence {
        image_digest_in_dbx: true,
        signature_check_failed: true,
        ..signed()
    };
    assert_eq!(classify(&e), Outcome::Action(Action::SigFound));
}

#[test]
fn passed_and_not_found() {
    let by_cert = Evidence {
        certificate_in_db: true,
        ..signed()
    };
    assert_eq!(classify(&by_cert), Outcome::Action(Action::SigPassed));
    let by_digest = Evidence {
        image_digest_in_db: true,
        ..signed()
    };
    assert_eq!(classify(&by_digest), Outcome::Action(Action::SigPassed));
    assert_eq!(classify(&signed()), Outcome::Action(Action::SigNotFound));
}

#[test]
fn unsigned_with_db_hash_is_a_gap() {
    let e = Evidence {
        image_digest_in_db: true,
        ..Evidence::default()
    };
    assert_eq!(classify(&e), Outcome::Gap(Gap::UnsignedWithEvidence));
    let e = Evidence {
        image_digest_in_dbx: true,
        ..Evidence::default()
    };
    assert_eq!(classify(&e), Outcome::Gap(Gap::UnsignedWithEvidence));
}
