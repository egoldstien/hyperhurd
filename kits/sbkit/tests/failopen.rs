//! Regression tests for the ways the 2026-12-12 review got `Allowed` for an image that must not be (ROADMAP.md rows
//! `sb.dbx.x509-sha.time`, `sb.dbt.timestamps`, `sb.sig.unsigned`, `sb.seam.traits`, `sb.hostile.alloc`).

mod common;

use common::eval::{DIGEST, Scenario, pkcs};
use common::fake_hash;
use sbkit::authorize::unsigned;
use sbkit::evaluate::{MAX_CHAIN, MAX_SIGNATURES, SbatInput, SbatSection, SbatStage};
use sbkit::hash::{HashAlg, HashEntry};
use sbkit::model::{CertEntry, Database, Image, ImageDigest, RevocationEntry, Time};
use sbkit::sbat::{LoaderKind, parse_level};
use sbkit::seam::TimestampEvidence;
use sbkit::verdict::Verdict;

const LEAF: &[u8] = b"ca:1:leaf";
const TSA: &[u8] = b"tsaca:9:tsa";
const TSA_CA: &[u8] = b"root:1:tsaca";

fn stamp(tsa_chain: &[&[u8]]) -> TimestampEvidence {
    TimestampEvidence {
        year: 2025,
        month: 1,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
        tsa_chain: tsa_chain.iter().map(|c| c.to_vec()).collect(),
    }
}

/// A signer revoked from 2030, authorised by `db`, with a 2025 timestamp from an authority in `dbt`.
fn rescued_scenario(tbs: &[u8], timestamp: TimestampEvidence) -> Scenario<'_> {
    Scenario {
        signatures: vec![pkcs(LEAF)],
        db_certs: vec![CertEntry {
            owner: [1; 16],
            der: LEAF,
        }],
        dbx_revocations: vec![RevocationEntry {
            owner: [2; 16],
            alg: HashAlg::Sha256,
            tbs_hash: tbs,
            time_of_revocation: Time {
                year: 2030,
                month: 1,
                day: 1,
                ..Time::default()
            },
        }],
        dbt_certs: vec![CertEntry {
            owner: [3; 16],
            der: TSA,
        }],
        timestamp: Some(timestamp),
        ..Scenario::default()
    }
}

#[test]
fn a_revoked_timestamp_authority_rescues_nothing() {
    let tbs = fake_hash(HashAlg::Sha256, b"leaf");
    let good = rescued_scenario(&tbs, stamp(&[TSA, TSA_CA]));
    assert_eq!(good.run().verdict, Verdict::Allowed);
    // The authority's issuer is in dbx.
    let mut issuer = rescued_scenario(&tbs, stamp(&[TSA, TSA_CA]));
    issuer.dbx_certs = vec![CertEntry {
        owner: [4; 16],
        der: TSA_CA,
    }];
    assert_eq!(issuer.run().verdict, Verdict::Forbidden);
    // The same issuer, serial and To-Be-Signed part as the authority, other bytes: rule C, not byte equality.
    let reader_equal: &[u8] = b"tsaca:9:tsa|another signature";
    let mut by_hash = rescued_scenario(&tbs, stamp(&[TSA]));
    by_hash.dbx_certs = vec![CertEntry {
        owner: [4; 16],
        der: reader_equal,
    }];
    assert_eq!(by_hash.run().verdict, Verdict::Forbidden);
    // No chain reported: no rescue.
    let none = rescued_scenario(&tbs, stamp(&[]));
    assert_eq!(none.run().verdict, Verdict::Forbidden);
}

#[test]
fn unsigned_does_not_allow_when_dbx_was_not_fully_asked() {
    let digests = [ImageDigest {
        alg: HashAlg::Sha256,
        digest: &DIGEST,
    }];
    let image = Image {
        digests: &digests,
        signatures: &[],
    };
    let listed = [HashEntry::new([1; 16], HashAlg::Sha256, &DIGEST).unwrap()];
    let db = Database {
        hashes: &listed,
        ..Database::default()
    };
    let unhandled = Database {
        unhandled: 1,
        ..Database::default()
    };
    let other = [1u8; 48];
    let sha384 = [HashEntry::new([2; 16], HashAlg::Sha384, &other).unwrap()];
    let no_digest = Database {
        hashes: &sha384,
        ..Database::default()
    };
    for dbx in [unhandled, no_digest] {
        let got = unsigned(&image, &db, &dbx).unwrap();
        assert_eq!(got.step.result, Verdict::FirmwareDefined);
    }
    let got = unsigned(&image, &db, &Database::default()).unwrap();
    assert_eq!(got.step.result, Verdict::Allowed);
}

#[test]
fn the_signer_certificate_is_asked_about_and_a_wrong_sized_revocation_blocks() {
    let short = [0u8; 20];
    let mut wrong = rescued_scenario(&short, stamp(&[TSA]));
    wrong.timestamp = None;
    assert_eq!(wrong.run().verdict, Verdict::FirmwareDefined);
}

#[test]
fn oversize_signature_tables_and_chains_are_never_allowed() {
    let db_certs = vec![CertEntry {
        owner: [1; 16],
        der: LEAF,
    }];
    let many = Scenario {
        signatures: vec![pkcs(LEAF); MAX_SIGNATURES + 1],
        db_certs: db_certs.clone(),
        ..Scenario::default()
    };
    assert_eq!(many.run().verdict, Verdict::FirmwareDefined);
    let long = [LEAF; MAX_CHAIN + 1].join(&b'\n');
    let deep = Scenario {
        signatures: vec![pkcs(&long)],
        db_certs,
        ..Scenario::default()
    };
    assert_eq!(deep.run().verdict, Verdict::FirmwareDefined);
}

#[test]
fn a_dbx_issuer_that_the_signature_does_not_embed_is_found() {
    const CA: &[u8] = b"root:1:ca";
    let db_certs = vec![CertEntry {
        owner: [1; 16],
        der: LEAF,
    }];
    let clean = Scenario {
        signatures: vec![pkcs(LEAF)],
        db_certs: db_certs.clone(),
        ..Scenario::default()
    };
    assert_eq!(clean.run().verdict, Verdict::Allowed);
    let revoked = Scenario {
        signatures: vec![pkcs(LEAF)],
        db_certs,
        dbx_certs: vec![CertEntry {
            owner: [4; 16],
            der: CA,
        }],
        ..Scenario::default()
    };
    assert_eq!(revoked.run().verdict, Verdict::Forbidden);
    // The same for the timestamp authority: its issuer is only in dbx, so the timestamp rescues nothing.
    let tbs = fake_hash(HashAlg::Sha256, b"leaf");
    let mut stamped = rescued_scenario(&tbs, stamp(&[TSA]));
    assert_eq!(stamped.run().verdict, Verdict::Allowed);
    stamped.dbx_certs = vec![CertEntry {
        owner: [4; 16],
        der: TSA_CA,
    }];
    assert_eq!(stamped.run().verdict, Verdict::Forbidden);
}

#[test]
fn an_unreadable_sbat_section_is_refused() {
    let level = parse_level(b"grub,1\n").unwrap();
    for loader in [LoaderKind::Shim, LoaderKind::ShimLockProtocol] {
        let scenario = Scenario {
            db_hashes: vec![HashEntry::new([1; 16], HashAlg::Sha256, &DIGEST).unwrap()],
            sbat: Some(SbatInput {
                image: SbatSection::Unreadable,
                level: &level,
                loader,
            }),
            ..Scenario::default()
        };
        let report = scenario.run();
        assert_eq!(report.verdict, Verdict::Forbidden);
        assert_eq!(report.sbat, Some(SbatStage::Unreadable));
    }
}

#[test]
fn a_dbt_certificate_never_builds_the_signers_chain_to_db() {
    // leaf <- T (in dbt) <- R (in db). T is neither embedded nor in db, so no path from the signature to db exists.
    const T: &[u8] = b"mid:1:ca";
    const R: &[u8] = b"root:1:mid";
    let scenario = |signature: &'static [u8]| Scenario {
        signatures: vec![pkcs(signature)],
        db_certs: vec![CertEntry {
            owner: [1; 16],
            der: R,
        }],
        dbt_certs: vec![CertEntry {
            owner: [3; 16],
            der: T,
        }],
        ..Scenario::default()
    };
    assert_eq!(scenario(LEAF).run().verdict, Verdict::NotFound);
    // The control: with T embedded the path exists and db authorises it.
    assert_eq!(
        scenario(b"ca:1:leaf\nmid:1:ca").run().verdict,
        Verdict::Allowed
    );
}
