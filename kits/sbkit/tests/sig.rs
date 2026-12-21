//! The `sig` group of rows in ROADMAP.md. A test is `#[ignore]` until its row is built; the ignore reason names the row
//! id. Do not delete a stub: fill it in. Digests and certificates are patterns, not captures.

use common::eval::{DIGEST, Scenario, pkcs};
use sbkit::authorize::{
    CertType, CertificateForm, IMAGE_HASH_KINDS, Refusal, Selection, UnsignedGap, select, unsigned,
};
use sbkit::hash::{HashAlg, HashEntry};
use sbkit::model::{CertEntry, Database, Image, ImageDigest, Signature};
use sbkit::types::EntryKind;
use sbkit::verdict::{Rule, Verdict};

/// The certificate row of Table 32.4 for both PKCS #7 forms.
const PKCS7_KINDS: [EntryKind; 6] = [
    EntryKind::X509,
    EntryKind::Rsa2048,
    EntryKind::X509Sha256,
    EntryKind::X509Sha384,
    EntryKind::X509Sha512,
    EntryKind::X509Sm3,
];

#[test]
fn pkcs_signed_data_checks_x509_entries() {
    for (selection, form) in [
        (select(0x0002, None), CertificateForm::PkcsSignedData),
        // `CertType` is read only for 0x0EF1.
        (
            select(0x0002, Some(CertType::Other)),
            CertificateForm::PkcsSignedData,
        ),
        (
            select(0x0EF1, Some(CertType::Pkcs7)),
            CertificateForm::UefiPkcs7,
        ),
    ] {
        assert_eq!(selection, Selection::Supported(form));
        assert_eq!(form.database_kinds(), PKCS7_KINDS);
    }
    // The image-hash types are the table's last row, apart from any certificate.
    assert_eq!(
        IMAGE_HASH_KINDS,
        [
            EntryKind::Sha1,
            EntryKind::Sha224,
            EntryKind::Sha256,
            EntryKind::Sha384,
            EntryKind::Sha512,
            EntryKind::Sm3,
        ]
    );
}

#[test]
fn efi_pkcs115_checks_rsa2048_entries() {
    for (selection, form) in [
        (select(0x0EF0, None), CertificateForm::EfiPkcs115),
        (
            select(0x0EF1, Some(CertType::Rsa2048Sha256)),
            CertificateForm::UefiRsa2048Sha256,
        ),
    ] {
        // Recognised and classified, but not checked (D7).
        assert_eq!(selection, Selection::Unsupported(form));
        assert_eq!(form.database_kinds(), [EntryKind::Rsa2048]);
    }
}

#[test]
fn unknown_certificate_type_is_refused() {
    for t in [0x0000, 0x0001, 0x0003, 0x0EEF, 0x0EF2, 0x0EFF, 0xFFFF] {
        assert_eq!(
            select(t, Some(CertType::Pkcs7)),
            Selection::Refused(Refusal::UnknownCertificateType(t))
        );
    }
    assert_eq!(
        select(0x0EF1, Some(CertType::Other)),
        Selection::Refused(Refusal::UnknownCertType)
    );
    assert_eq!(
        select(0x0EF1, None),
        Selection::Refused(Refusal::MissingCertType)
    );
}

#[test]
fn unsigned_with_hash_in_db_is_allowed() {
    let sha1 = [1u8; 20];
    let sha256 = [2u8; 32];
    let digests = [
        ImageDigest {
            alg: HashAlg::Sha256,
            digest: &sha256,
        },
        ImageDigest {
            alg: HashAlg::Sha1,
            digest: &sha1,
        },
    ];
    let image = Image {
        digests: &digests,
        signatures: &[],
    };
    let other = [9u8; 32];
    let listed = [
        HashEntry::new([1; 16], HashAlg::Sha256, &other).unwrap(),
        HashEntry::new([2; 16], HashAlg::Sha256, &sha256).unwrap(),
    ];
    let db = Database {
        hashes: &listed,
        ..Database::default()
    };
    let got = unsigned(&image, &db, &Database::default()).unwrap();
    assert_eq!(got.step.result, Verdict::Allowed);
    assert_eq!(got.step.rule, Rule::DbHash);
    assert_eq!(got.step.entry, Some(1));
    assert_eq!(got.step.owner, Some([2; 16]));
    assert_eq!(got.step.signature, None);
    assert_eq!(got.alg, Some(HashAlg::Sha256));

    // With several digests listed, the first of the image's digests is the one reported.
    let both = [
        HashEntry::new([4; 16], HashAlg::Sha1, &sha1).unwrap(),
        HashEntry::new([2; 16], HashAlg::Sha256, &sha256).unwrap(),
    ];
    let two = Database {
        hashes: &both,
        ..Database::default()
    };
    let got = unsigned(&image, &two, &Database::default()).unwrap();
    assert_eq!(got.alg, Some(HashAlg::Sha256));
    assert_eq!(got.step.entry, Some(1));

    // `dbx` holding another of the image's digests still forbids it, although `db` matched an earlier one.
    let revoked = [HashEntry::new([3; 16], HashAlg::Sha1, &sha1).unwrap()];
    let dbx = Database {
        hashes: &revoked,
        ..Database::default()
    };
    let got = unsigned(&image, &db, &dbx).unwrap();
    assert_eq!(got.step.result, Verdict::Forbidden);
    assert_eq!(got.step.rule, Rule::DbxHash);
    assert_eq!(got.step.owner, Some([3; 16]));
    assert_eq!(got.alg, Some(HashAlg::Sha1));

    // An image with a signature is not this function's case.
    let blob: &[u8] = &[0x30, 0x00];
    let signatures = [Signature {
        certificate_type: 2,
        cert_type: None,
        blob,
    }];
    let signed = Image {
        digests: &digests,
        signatures: &signatures,
    };
    assert_eq!(unsigned(&signed, &db, &Database::default()), None);
}

#[test]
fn unsigned_without_match_is_not_found_and_says_why() {
    let digest = [2u8; 32];
    let digests = [ImageDigest {
        alg: HashAlg::Sha256,
        digest: &digest,
    }];
    let image = Image {
        digests: &digests,
        signatures: &[],
    };
    // Neither a certificate entry holding the digest's bytes nor another image's hash authorises it.
    let other = [9u8; 32];
    let hashes = [HashEntry::new([1; 16], HashAlg::Sha256, &other).unwrap()];
    let certificates = [CertEntry {
        owner: [2; 16],
        der: &digest,
    }];
    let db = Database {
        hashes: &hashes,
        certificates: &certificates,
        revocations: &[],
        unhandled: 0,
    };
    let got = unsigned(&image, &db, &Database::default()).unwrap();
    assert_eq!(got.step.result, Verdict::NotFound);
    assert_eq!(got.step.rule, Rule::NoMatch);
    assert_eq!(got.step.entry, None);
    assert_eq!(got.alg, None);
    assert_eq!(
        got.gaps,
        [UnsignedGap::NoRule, UnsignedGap::NoExecutionStatus]
    );
    assert_eq!(got.gaps[0].cite(), "UEFI 2.11 32.5.3.3");
    assert_eq!(got.gaps[1].cite(), "UEFI 2.11 32.4.2, Table 32.5");

    // With no digest at all no `dbx` question was asked: left to the firmware, as `evaluate` answers it.
    let got = unsigned(&Image::default(), &db, &Database::default()).unwrap();
    assert_eq!(got.step.result, Verdict::FirmwareDefined);
}

mod common;

const LEAF_A: &[u8] = b"ca:1:leaf-a";
const LEAF_B: &[u8] = b"ca:2:leaf-b";

#[test]
fn one_db_match_suffices() {
    let scenario = Scenario {
        signatures: vec![pkcs(LEAF_A), pkcs(LEAF_B)],
        db_certs: vec![CertEntry {
            owner: [1; 16],
            der: LEAF_B,
        }],
        ..Scenario::default()
    };
    assert_eq!(scenario.run().verdict, Verdict::Allowed);
    // With no db entry for either signer the same image is not found.
    let none = Scenario {
        signatures: vec![pkcs(LEAF_A), pkcs(LEAF_B)],
        ..Scenario::default()
    };
    assert_eq!(none.run().verdict, Verdict::NotFound);
}

#[test]
fn any_signature_in_dbx_blocks_the_image() {
    // The first signature is authorised, the second is revoked by certificate: dbx wins.
    let scenario = Scenario {
        signatures: vec![pkcs(LEAF_A), pkcs(LEAF_B)],
        db_certs: vec![CertEntry {
            owner: [1; 16],
            der: LEAF_A,
        }],
        dbx_certs: vec![CertEntry {
            owner: [2; 16],
            der: LEAF_B,
        }],
        ..Scenario::default()
    };
    let report = scenario.run();
    assert_eq!(report.verdict, Verdict::Forbidden);
    assert!(report.trace.steps().iter().any(|s| {
        s.rule == Rule::DbxCertificate && s.signature == Some(1) && s.owner == Some([2; 16])
    }));
    // Without a verifier the revoked signature cannot be seen: never Allowed, even with the image hash in db.
    let blind = Scenario {
        signatures: scenario.signatures.clone(),
        db_hashes: vec![HashEntry::new([1; 16], HashAlg::Sha256, &DIGEST).unwrap()],
        dbx_certs: scenario.dbx_certs.clone(),
        no_verifier: true,
        ..Scenario::default()
    };
    assert_eq!(blind.run().verdict, Verdict::NeedsVerifier);
    // With no certificate entries in dbx there is nothing to revoke, and the hash match stands.
    let hash_only = Scenario {
        signatures: scenario.signatures.clone(),
        db_hashes: blind.db_hashes.clone(),
        no_verifier: true,
        ..Scenario::default()
    };
    assert_eq!(hash_only.run().verdict, Verdict::Allowed);
    // An entry of dbx the caller could not pass in also keeps the answer from being Allowed.
    let unhandled = Scenario {
        db_hashes: blind.db_hashes.clone(),
        dbx_unhandled: 1,
        ..Scenario::default()
    };
    assert_eq!(unhandled.run().verdict, Verdict::FirmwareDefined);
}

#[test]
fn unparseable_signature_is_reported_not_silently_ignored() {
    let scenario = Scenario {
        signatures: vec![pkcs(LEAF_A), pkcs(b"bad")],
        db_certs: vec![CertEntry {
            owner: [1; 16],
            der: LEAF_A,
        }],
        dbx_certs: vec![CertEntry {
            owner: [2; 16],
            der: LEAF_B,
        }],
        ..Scenario::default()
    };
    let report = scenario.run();
    assert_eq!(report.verdict, Verdict::FirmwareDefined);
    assert!(report.trace.steps().iter().any(|s| {
        s.rule == Rule::Signature && s.signature == Some(1) && s.result == Verdict::FirmwareDefined
    }));
}
