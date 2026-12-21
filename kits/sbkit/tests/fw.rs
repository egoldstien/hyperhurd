//! The `fw` group of rows in ROADMAP.md. Every test still `#[ignore]`d is a stub whose ignore reason names its row id.
//! Do not delete a stub: fill it in.

mod common;

use common::eval::{Scenario, pkcs, user_mode};
use common::{FakeHasher, FakeReader};
use sbkit::authorize::unsigned;
use sbkit::evaluate::{Input, MAX_CHAIN, MAX_SIGNATURES, Report, Seam, evaluate};
use sbkit::hash::HashAlg;
use sbkit::mode::Modes;
use sbkit::model::{CertEntry, Database, Image, ImageDigest, Signature};
use sbkit::seam::{Capability, Pkcs7Verifier, SignerResult, VerifyError, VerifyRequest};
use sbkit::verdict::{Gap, Reason, Rule, Shortfall, Step, Verdict};

const LEAF: &[u8] = b"ca:1:leaf";

/// Every step that says `FirmwareDefined` says why, and the reason cites something; a report that ends
/// `FirmwareDefined` holds at least one such step. Returns those steps.
fn firmware_steps(report: &Report) -> Vec<Step> {
    let steps: Vec<Step> = report
        .trace
        .steps()
        .iter()
        .filter(|s| s.result == Verdict::FirmwareDefined)
        .copied()
        .collect();
    for s in report.trace.steps() {
        assert_eq!(
            s.reason.is_some(),
            s.result == Verdict::FirmwareDefined,
            "a reason belongs to exactly the FirmwareDefined steps: {s:?}"
        );
    }
    for s in &steps {
        let reason = s.reason.expect("checked above");
        assert!(reason.cite().contains("UEFI 2.11"), "{reason:?}");
    }
    if report.uefi == Verdict::FirmwareDefined {
        assert!(!steps.is_empty(), "FirmwareDefined with no step to say why");
    }
    steps
}

fn only_reason(report: &Report) -> Reason {
    let steps = firmware_steps(report);
    assert_eq!(steps.len(), 1, "{steps:?}");
    steps[0].reason.unwrap()
}

struct Unsupported;

impl Pkcs7Verifier for Unsupported {
    fn verify(&self, _: &VerifyRequest<'_>) -> Result<SignerResult, VerifyError> {
        Err(VerifyError::Unsupported(Capability::ContainerForm))
    }
}

fn db_leaf() -> Vec<CertEntry<'static>> {
    vec![CertEntry {
        owner: [1; 16],
        der: LEAF,
    }]
}

fn dbx_leaf() -> Vec<CertEntry<'static>> {
    vec![CertEntry {
        owner: [2; 16],
        der: b"ca:2:other",
    }]
}

#[test]
fn every_firmware_defined_reason_cites_a_section_or_a_source() {
    // dbx holds an entry the caller could not pass.
    let unhandled = Scenario {
        dbx_unhandled: 1,
        ..Scenario::default()
    }
    .run();
    assert_eq!(
        only_reason(&unhandled),
        Reason::CouldNotAsk(Shortfall::UnhandledDatabaseEntries)
    );

    // Too many certificate-table entries.
    let many = Scenario {
        signatures: vec![pkcs(LEAF); MAX_SIGNATURES + 1],
        db_certs: db_leaf(),
        ..Scenario::default()
    }
    .run();
    assert!(
        firmware_steps(&many)
            .iter()
            .any(|s| s.reason == Some(Reason::CouldNotAsk(Shortfall::TooManySignatures)))
    );

    // A chain longer than the cap.
    let long = [LEAF; MAX_CHAIN + 1].join(&b'\n');
    let deep = Scenario {
        signatures: vec![pkcs(&long)],
        db_certs: db_leaf(),
        ..Scenario::default()
    }
    .run();
    assert_eq!(
        only_reason(&deep),
        Reason::CouldNotAsk(Shortfall::ChainTooLong)
    );

    // One signature that fails: the verifier's answer, not a gap in UEFI.
    let single = Scenario {
        signatures: vec![pkcs(b"bad")],
        dbx_certs: dbx_leaf(),
        ..Scenario::default()
    }
    .run();
    assert_eq!(
        only_reason(&single),
        Reason::CouldNotAsk(Shortfall::VerificationFailed)
    );

    // Several signatures, one failing: the one place recorded as left to the firmware.
    let several = Scenario {
        signatures: vec![pkcs(LEAF), pkcs(b"bad")],
        db_certs: db_leaf(),
        dbx_certs: dbx_leaf(),
        ..Scenario::default()
    }
    .run();
    assert_eq!(
        only_reason(&several),
        Reason::LeftToFirmware(Gap::FailingSignatureAmongSeveral)
    );

    // A certificate-table entry of a form sbkit does not read.
    let legacy = Scenario {
        signatures: vec![Signature {
            certificate_type: 1,
            cert_type: None,
            blob: b"x",
        }],
        dbx_certs: dbx_leaf(),
        ..Scenario::default()
    }
    .run();
    assert_eq!(
        only_reason(&legacy),
        Reason::CouldNotAsk(Shortfall::UnknownCertificateType)
    );

    direct_inputs();
}

/// The verifier lacks a capability, the mode values are contradictory, there is no digest, and the unsigned path.
fn direct_inputs() {
    let digests = [ImageDigest {
        alg: HashAlg::Sha256,
        digest: &[7; 32],
    }];
    let signatures = [pkcs(LEAF)];
    let dbx_certs = dbx_leaf();
    let input = Input {
        image: Image {
            digests: &digests,
            signatures: &signatures,
        },
        db: Database::default(),
        dbx: Database {
            certificates: &dbx_certs,
            ..Database::default()
        },
        dbt: Database::default(),
        modes: user_mode(),
        timestamps_supported: false,
        sbat: None,
    };
    let seam = Seam {
        verifier: Some(&Unsupported),
        reader: Some(&FakeReader),
        hasher: Some(&FakeHasher),
    };
    assert_eq!(
        only_reason(&evaluate(&input, &seam)),
        Reason::CouldNotAsk(Shortfall::VerifierUnsupported)
    );
    let contradictory = Input {
        modes: Modes {
            setup_mode: true,
            ..user_mode()
        },
        ..input
    };
    assert_eq!(
        only_reason(&evaluate(&contradictory, &seam)),
        Reason::CouldNotAsk(Shortfall::InconsistentModes)
    );
    let no_digest = Input {
        image: Image::default(),
        ..contradictory
    };
    let no_digest = Input {
        modes: user_mode(),
        ..no_digest
    };
    assert_eq!(
        only_reason(&evaluate(&no_digest, &seam)),
        Reason::CouldNotAsk(Shortfall::NoDigest)
    );

    // The unsigned-image path says the same.
    let step = unsigned(
        &Image::default(),
        &Database::default(),
        &Database::default(),
    )
    .unwrap()
    .step;
    assert_eq!(step.result, Verdict::FirmwareDefined);
    assert_eq!(step.rule, Rule::DbxHash);
    assert_eq!(step.reason, Some(Reason::CouldNotAsk(Shortfall::NoDigest)));
    let blind = Database {
        unhandled: 1,
        ..Database::default()
    };
    let digest_image = Image {
        digests: &digests,
        signatures: &[],
    };
    let step = unsigned(&digest_image, &Database::default(), &blind)
        .unwrap()
        .step;
    assert_eq!(
        step.reason,
        Some(Reason::CouldNotAsk(Shortfall::UnhandledDatabaseEntries))
    );
}
