//! The `dbx` rows: `sb.dbx.hash`, `sb.dbx.other-hashes`, `sb.dbx.x509-sha`, `sb.dbx.x509-sha.time`, `sb.dbx.x509-cert`. UEFI 2.11 32.5.3.3: when dbx holds the image's
//! SHA-256 the image must not be authorised, whatever db says. Entries are hand-built patterns;
//! the hasher and certificate reader are fakes (not cryptography, not DER).

mod common;

use common::{FakeHasher, FakeReader, fake_hash};
use sbkit::hash::{Decision, HashAlg, HashEntry, decide};
use sbkit::model::{CertEntry, ImageDigest, RevocationEntry, Time};
use sbkit::revocation::{
    CertRef, ForbidReason, HashPolicy, Problem, TimestampFacts, TimestampOutcome, certificate_hits,
    image_hash_hits, tbs_hash_hits, timestamp_rule,
};
use sbkit::seam::HashError;

#[test]
fn image_hash_in_dbx_beats_db_match() {
    let d = [0x42u8; 32];
    let db = [HashEntry::new([1; 16], HashAlg::Sha256, &d).unwrap()];
    let dbx = [
        HashEntry::new([9; 16], HashAlg::Sha256, &[0u8; 32]).unwrap(),
        HashEntry::new([2; 16], HashAlg::Sha256, &d).unwrap(),
    ];
    let r = decide(&db, &dbx, HashAlg::Sha256, &d);
    let Decision::Forbidden(hit) = r else {
        panic!("dbx must win, got {r:?}")
    };
    assert_eq!((hit.index, hit.owner), (1, [2; 16]));
}

#[test]
fn absent_from_dbx_is_not_forbidden() {
    let d = [0x42u8; 32];
    let other = [0x43u8; 32];
    let dbx = [HashEntry::new([2; 16], HashAlg::Sha256, &other).unwrap()];
    // Not in db either: NotFound, which leaves the signature path open.
    assert_eq!(decide(&[], &dbx, HashAlg::Sha256, &d), Decision::NotFound);
    // In db and not in dbx: Allowed.
    let db = [HashEntry::new([1; 16], HashAlg::Sha256, &d).unwrap()];
    assert!(matches!(
        decide(&db, &dbx, HashAlg::Sha256, &d),
        Decision::Allowed(_)
    ));
}

const ON: HashPolicy = HashPolicy { other_hashes: true };
const OFF: HashPolicy = HashPolicy {
    other_hashes: false,
};

/// Fake certificates are `issuer:serial:tbs`.
const LEAF: &[u8] = b"Sub CA:01:leaf body";
const CA: &[u8] = b"Root:02:ca body";

fn revocation(owner: u8, alg: HashAlg, tbs_hash: &[u8], at: Time) -> RevocationEntry<'_> {
    RevocationEntry {
        owner: [owner; 16],
        alg,
        tbs_hash,
        time_of_revocation: at,
    }
}

fn date(year: u16, month: u8, day: u8) -> Time {
    Time {
        year,
        month,
        day,
        ..Time::default()
    }
}

/// Facts under which a timestamp at `time` is fully acceptable.
fn stamped(time: Time) -> TimestampFacts {
    TimestampFacts {
        supported: true,
        time: Some(time),
        authorized_by_dbt: true,
        forbidden_by_dbx: false,
    }
}

#[test]
fn sha384_entry_follows_policy_flag() {
    let d256 = [0x11u8; 32];
    let d384 = [0x22u8; 48];
    let dbx = [HashEntry::new([3; 16], HashAlg::Sha384, &d384).unwrap()];
    let digests = [
        ImageDigest {
            alg: HashAlg::Sha256,
            digest: &d256,
        },
        ImageDigest {
            alg: HashAlg::Sha384,
            digest: &d384,
        },
    ];
    let on = image_hash_hits(&dbx, &digests, ON);
    assert_eq!(on.hits.len(), 1);
    assert_eq!((on.hits[0].entry_index, on.hits[0].owner), (0, [3; 16]));
    assert_eq!(on.problems.len(), 0);
    let off = image_hash_hits(&dbx, &digests, OFF);
    assert_eq!((off.hits.len(), off.problems.len()), (0, 0));
    // D4: matching is the default.
    assert_eq!(HashPolicy::default(), ON);
    // With the switch on, a SHA-384 entry and no SHA-384 digest is an unanswered question, not a miss.
    let missing = image_hash_hits(&dbx, &digests[..1], ON);
    assert_eq!(
        missing.problems,
        [Problem::MissingDigest {
            alg: HashAlg::Sha384
        }]
    );
}

#[test]
fn other_hash_hit_carries_firmware_defined_note() {
    let d256 = [0x11u8; 32];
    let d512 = [0x22u8; 64];
    let dbx = [
        HashEntry::new([5; 16], HashAlg::Sha512, &d512).unwrap(),
        HashEntry::new([6; 16], HashAlg::Sha256, &d256).unwrap(),
    ];
    let digests = [
        ImageDigest {
            alg: HashAlg::Sha512,
            digest: &d512,
        },
        ImageDigest {
            alg: HashAlg::Sha256,
            digest: &d256,
        },
    ];
    let hits = image_hash_hits(&dbx, &digests, ON).hits;
    let got: Vec<_> = hits
        .iter()
        .map(|h| (h.entry_index, h.alg, h.firmware_defined))
        .collect();
    // The SHA-256 hit, which the text requires, comes first and carries no note.
    assert_eq!(
        got,
        [(1, HashAlg::Sha256, false), (0, HashAlg::Sha512, true)]
    );
    // SHA-256 is matched whatever the switch says.
    assert_eq!(image_hash_hits(&dbx, &digests, OFF).hits, hits[..1]);
}

#[test]
fn x509_sha256_hit_on_chain_certificate_forbids() {
    let h = fake_hash(HashAlg::Sha256, b"ca body");
    let other = fake_hash(HashAlg::Sha256, b"someone else");
    let dbx = [
        revocation(1, HashAlg::Sha256, &other, Time::default()),
        revocation(2, HashAlg::Sha256, &h, Time::default()),
    ];
    let scan = tbs_hash_hits(&FakeReader, &FakeHasher, &[LEAF, CA], &dbx);
    assert_eq!(scan.problems.len(), 0);
    let [hit] = scan.hits[..] else {
        panic!("one hit, got {:?}", scan.hits)
    };
    assert_eq!(
        (hit.chain_index, hit.entry_index, hit.owner),
        (1, 1, [2; 16])
    );
    assert_eq!(
        timestamp_rule(hit.time_of_revocation, &stamped(date(2020, 1, 1))),
        TimestampOutcome::Forbidden(ForbidReason::AlwaysRevoked)
    );
    // The other two entry types work the same way, each with its own algorithm.
    for alg in [HashAlg::Sha384, HashAlg::Sha512] {
        let h = fake_hash(alg, b"leaf body");
        let dbx = [revocation(4, alg, &h, Time::default())];
        let scan = tbs_hash_hits(&FakeReader, &FakeHasher, &[LEAF, CA], &dbx);
        assert_eq!((scan.hits.len(), scan.hits[0].chain_index), (1, 0));
    }
}

#[test]
fn x509_sha_hash_length_must_match_entry_type() {
    let h = fake_hash(HashAlg::Sha256, b"leaf body");
    let mut long = h.clone();
    long.extend_from_slice(&[0; 16]);
    let dbx = [
        revocation(1, HashAlg::Sha256, &long, Time::default()),
        revocation(2, HashAlg::Sha256, &h[..20], Time::default()),
        // The right hash under the wrong type never matches.
        revocation(3, HashAlg::Sha384, &h, Time::default()),
    ];
    let scan = tbs_hash_hits(&FakeReader, &FakeHasher, &[LEAF], &dbx);
    assert_eq!(scan.hits.len(), 0);
    let bad: Vec<_> = scan
        .problems
        .iter()
        .map(|p| match p {
            Problem::WrongHashLength {
                entry_index, got, ..
            } => (*entry_index, *got),
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(bad, [(0, 48), (1, 20), (2, 32)]);
}

#[test]
fn hit_on_unrelated_certificate_is_ignored() {
    let h = fake_hash(HashAlg::Sha256, b"not in this chain");
    let dbx = [revocation(1, HashAlg::Sha256, &h, Time::default())];
    let scan = tbs_hash_hits(&FakeReader, &FakeHasher, &[LEAF, CA], &dbx);
    assert_eq!((scan.hits.len(), scan.problems.len()), (0, 0));
}

#[test]
fn x509_sha_scan_reports_what_it_cannot_check() {
    let h = fake_hash(HashAlg::Sha256, b"ca body");
    let dbx = [revocation(1, HashAlg::Sha256, &h, Time::default())];
    // An unreadable certificate is reported, and the rest of the chain is still compared.
    let scan = tbs_hash_hits(&FakeReader, &FakeHasher, &[b"junk".as_slice(), CA], &dbx);
    assert_eq!(scan.hits.len(), 1);
    assert_eq!(
        scan.problems,
        [Problem::UnreadableCertificate(CertRef::Chain(0))]
    );
    // An algorithm the hasher lacks is reported once per certificate, not once per entry.
    let h384 = [0u8; 48];
    let two = [
        revocation(1, HashAlg::Sha384, &h384, Time::default()),
        revocation(2, HashAlg::Sha384, &h384, Time::default()),
    ];
    let scan = tbs_hash_hits(&FakeReader, &common::Sha256Only, &[LEAF], &two);
    assert_eq!(
        scan.problems,
        [Problem::HashFailed {
            certificate: CertRef::Chain(0),
            alg: HashAlg::Sha384,
            error: HashError::Unsupported(HashAlg::Sha384),
        }]
    );
    // No chain at all cannot clear an entry; no entry asks nothing.
    let none: [&[u8]; 0] = [];
    assert_eq!(
        tbs_hash_hits(&FakeReader, &FakeHasher, &none, &dbx).problems,
        [Problem::EmptyChain]
    );
    assert_eq!(
        tbs_hash_hits(&FakeReader, &FakeHasher, &[b"junk"], &[])
            .problems
            .len(),
        0
    );
}

#[test]
fn zero_revocation_time_always_forbids() {
    for t in [date(1, 1, 1), date(2020, 1, 1), date(9999, 12, 31)] {
        assert_eq!(
            timestamp_rule(Time::default(), &stamped(t)),
            TimestampOutcome::Forbidden(ForbidReason::AlwaysRevoked)
        );
    }
}

#[test]
fn timestamp_before_revocation_rescues() {
    let revoked = Time {
        hour: 12,
        minute: 30,
        second: 30,
        ..date(2024, 6, 15)
    };
    // One step earlier in each field, with every later field larger.
    let earlier = [
        Time {
            year: 2023,
            month: 12,
            ..revoked
        },
        Time {
            month: 5,
            day: 31,
            ..revoked
        },
        Time {
            day: 14,
            hour: 23,
            ..revoked
        },
        Time {
            hour: 11,
            minute: 59,
            ..revoked
        },
        Time {
            minute: 29,
            second: 59,
            ..revoked
        },
        Time {
            second: 29,
            ..revoked
        },
    ];
    for time in earlier {
        assert_eq!(
            timestamp_rule(revoked, &stamped(time)),
            TimestampOutcome::Rescued { time },
            "{time:?}"
        );
    }
}

#[test]
fn timestamp_at_or_after_revocation_forbids() {
    let revoked = date(2024, 6, 15);
    let later = Time {
        second: 1,
        ..revoked
    };
    for time in [revoked, later, date(2025, 1, 1)] {
        assert_eq!(
            timestamp_rule(revoked, &stamped(time)),
            TimestampOutcome::Forbidden(ForbidReason::RevokedByThen),
            "{time:?}"
        );
    }
}

#[test]
fn no_timestamp_support_forbids() {
    let revoked = date(2024, 6, 15);
    let good = stamped(date(2020, 1, 1));
    let cases = [
        (
            TimestampFacts {
                supported: false,
                ..good
            },
            ForbidReason::Unsupported,
        ),
        (TimestampFacts::default(), ForbidReason::Unsupported),
        // Supported, but the signature carries no verified timestamp (the D5 reading).
        (
            TimestampFacts { time: None, ..good },
            ForbidReason::NoTimestamp,
        ),
        (stamped(Time::default()), ForbidReason::NoTimestamp),
    ];
    for (facts, why) in cases {
        assert_eq!(
            timestamp_rule(revoked, &facts),
            TimestampOutcome::Forbidden(why),
            "{facts:?}"
        );
    }
}

#[test]
fn x509_entry_needs_issuer_serial_and_tbs_hash_all_equal() {
    let entry = |der| CertEntry {
        owner: [7; 16],
        der,
    };
    let entries = [
        entry(b"Other:02:ca body".as_slice()),
        entry(b"Root:03:ca body"),
        entry(b"Root:02:other body"),
        entry(CA),
    ];
    let scan = certificate_hits(&FakeReader, &FakeHasher, &[LEAF, CA], &entries);
    assert_eq!(scan.problems.len(), 0);
    let [hit] = scan.hits[..] else {
        panic!("only the exact entry, got {:?}", scan.hits)
    };
    assert_eq!(
        (hit.chain_index, hit.entry_index, hit.owner),
        (1, 3, [7; 16])
    );
}

#[test]
fn same_serial_different_issuer_is_not_a_hit() {
    let entries = [CertEntry {
        owner: [7; 16],
        der: b"Elsewhere:02:ca body",
    }];
    let scan = certificate_hits(&FakeReader, &FakeHasher, &[LEAF, CA], &entries);
    assert_eq!((scan.hits.len(), scan.problems.len()), (0, 0));
}

#[test]
fn x509_cert_scan_reports_what_it_cannot_read() {
    let entries = [
        CertEntry {
            owner: [1; 16],
            der: b"junk",
        },
        CertEntry {
            owner: [2; 16],
            der: CA,
        },
    ];
    let scan = certificate_hits(
        &FakeReader,
        &FakeHasher,
        &[b"junk".as_slice(), CA],
        &entries,
    );
    assert_eq!(scan.hits.len(), 1);
    assert_eq!(
        scan.problems,
        [
            Problem::UnreadableCertificate(CertRef::Chain(0)),
            Problem::UnreadableCertificate(CertRef::Entry(0)),
        ]
    );
    // A hasher without SHA-1 does not matter here: the comparison is SHA-256.
    let scan = certificate_hits(&FakeReader, &common::Sha256Only, &[CA], &entries[1..]);
    assert_eq!((scan.hits.len(), scan.problems.len()), (1, 0));
    let none: [&[u8]; 0] = [];
    assert_eq!(
        certificate_hits(&FakeReader, &FakeHasher, &none, &entries[1..]).problems,
        [Problem::EmptyChain]
    );
}
