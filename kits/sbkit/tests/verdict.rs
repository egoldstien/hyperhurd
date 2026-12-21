//! Rows `sb.verdict.shape` and `sb.sbat.in-verdict`: the trace names what matched and why, and SBAT is its own stage.
//! Signatures and certificates are fakes (`tests/common`).

mod common;

use common::eval::{DIGEST, Scenario, pkcs};
use sbkit::evaluate::{SbatInput, SbatSection, SbatStage};
use sbkit::hash::{HashAlg, HashEntry};
use sbkit::model::CertEntry;
use sbkit::sbat::{LoaderKind, parse_image, parse_level};
use sbkit::verdict::{Rule, Verdict};

#[test]
fn trace_names_entry_owner_and_rule() {
    let other = [1u8; 32];
    let scenario = Scenario {
        db_hashes: vec![
            HashEntry::new([3; 16], HashAlg::Sha256, &other).unwrap(),
            HashEntry::new([4; 16], HashAlg::Sha256, &DIGEST).unwrap(),
        ],
        ..Scenario::default()
    };
    let report = scenario.run();
    let step = report.trace.steps()[0];
    assert_eq!(step.rule, Rule::DbHash);
    assert_eq!((step.entry, step.owner), (Some(1), Some([4; 16])));
    assert!(step.rule.cite().contains("32.5.3.3"));
}

#[test]
fn forbidden_trace_names_the_dbx_entry() {
    let scenario = Scenario {
        db_hashes: vec![HashEntry::new([1; 16], HashAlg::Sha256, &DIGEST).unwrap()],
        dbx_hashes: vec![HashEntry::new([9; 16], HashAlg::Sha256, &DIGEST).unwrap()],
        ..Scenario::default()
    };
    let report = scenario.run();
    assert_eq!(report.verdict, Verdict::Forbidden);
    let first = report.trace.steps()[0];
    assert_eq!(
        (first.rule, first.result),
        (Rule::DbxHash, Verdict::Forbidden)
    );
    assert_eq!((first.entry, first.owner), (Some(0), Some([9; 16])));
}

#[test]
fn allowed_trace_names_the_matching_db_entry() {
    let leaf: &[u8] = b"ca:1:leaf";
    let root: &[u8] = b"ca:0:root";
    let blob = [leaf, b"\n", root].concat();
    let scenario = Scenario {
        signatures: vec![pkcs(&blob)],
        db_certs: vec![CertEntry {
            owner: [5; 16],
            der: root,
        }],
        ..Scenario::default()
    };
    let report = scenario.run();
    assert_eq!(report.verdict, Verdict::Allowed);
    let step = report
        .trace
        .steps()
        .iter()
        .find(|s| s.rule == Rule::DbCertificate)
        .unwrap();
    assert_eq!(
        (step.signature, step.chain_index, step.entry),
        (Some(0), Some(1), Some(0))
    );
    assert_eq!(step.owner, Some([5; 16]));
}

#[test]
fn sbat_revocation_is_its_own_stage() {
    let image = parse_image(b"grub,1,a,b,c,d\n").unwrap();
    let level = parse_level(b"grub,7\n").unwrap();
    let scenario = Scenario {
        db_hashes: vec![HashEntry::new([1; 16], HashAlg::Sha256, &DIGEST).unwrap()],
        sbat: Some(SbatInput {
            image: SbatSection::Rows(&image),
            level: &level,
            loader: LoaderKind::Shim,
        }),
        ..Scenario::default()
    };
    let report = scenario.run();
    // UEFI allows it, SBAT does not; both answers are visible.
    assert_eq!(report.uefi, Verdict::Allowed);
    assert_eq!(report.verdict, Verdict::Forbidden);
    assert!(matches!(report.sbat, Some(SbatStage::Revoked { .. })));
    let last = *report.trace.steps().last().unwrap();
    assert_eq!((last.rule, last.result), (Rule::Sbat, Verdict::Forbidden));
    assert!(last.rule.cite().contains("not UEFI"));
    // A missing section under shim is refused too.
    let missing = Scenario {
        db_hashes: scenario.db_hashes.clone(),
        sbat: Some(SbatInput {
            image: SbatSection::Missing,
            level: &level,
            loader: LoaderKind::Shim,
        }),
        ..Scenario::default()
    };
    assert!(matches!(
        missing.run().sbat,
        Some(SbatStage::MissingSection)
    ));
}

#[test]
fn sbat_stage_is_skipped_when_no_level_supplied() {
    let scenario = Scenario {
        db_hashes: vec![HashEntry::new([1; 16], HashAlg::Sha256, &DIGEST).unwrap()],
        ..Scenario::default()
    };
    let report = scenario.run();
    assert_eq!(report.sbat, None);
    assert!(report.trace.steps().iter().all(|s| s.rule != Rule::Sbat));
    assert_eq!(report.verdict, Verdict::Allowed);
}
