//! Rows `sb.db.hash` and `sb.db.cert-match`. Entries are hand-built: UEFI 2.11 32.4.1.1 gives no
//! test vector, so the digests are patterns, not captures of a real image.

use sbkit::authorize::{CertMatch, cert_match};
use sbkit::hash::{Decision, Error, HashAlg, HashEntry, decide};
use sbkit::model::{CertEntry, Database, RevocationEntry, Time};
use sbkit::seam::SignerResult;

const OWNER_A: [u8; 16] = [0xA1; 16];
const OWNER_B: [u8; 16] = [0xB2; 16];

// Stand-ins for DER certificates: sbkit compares the bytes and parses none.
const LEAF: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x01];
const INTERMEDIATE: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x02];
const ROOT: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x03];

fn signer(chain: &[&[u8]]) -> SignerResult {
    SignerResult {
        signer_cert_der: chain.first().map(|c| c.to_vec()).unwrap_or_default(),
        chain: chain.iter().map(|c| c.to_vec()).collect(),
        verified_timestamp: None,
        signed_alg: None,
    }
}

fn certificates<'a>(certificates: &'a [CertEntry<'a>]) -> Database<'a> {
    Database {
        certificates,
        ..Database::default()
    }
}

#[test]
fn sha256_digest_matches_sha256_entry() {
    let other = [1u8; 32];
    let wanted = [2u8; 32];
    let db = [
        HashEntry::new(OWNER_A, HashAlg::Sha256, &other).unwrap(),
        HashEntry::new(OWNER_B, HashAlg::Sha256, &wanted).unwrap(),
    ];
    let d = decide(&db, &[], HashAlg::Sha256, &wanted);
    let Decision::Allowed(hit) = d else {
        panic!("expected Allowed, got {d:?}")
    };
    assert_eq!(hit.index, 1);
    // A digest that differs in one byte is not a match.
    let mut near = wanted;
    near[31] ^= 1;
    assert_eq!(decide(&db, &[], HashAlg::Sha256, &near), Decision::NotFound);
}

#[test]
fn sha384_digest_does_not_match_sha256_entry() {
    // A SHA-384 digest whose first 32 bytes equal a SHA-256 entry must not match it: no prefix match, no re-hash.
    let short = [7u8; 32];
    let mut long = [7u8; 48];
    long[40] = 9;
    let db = [HashEntry::new(OWNER_A, HashAlg::Sha256, &short).unwrap()];
    assert_eq!(decide(&db, &[], HashAlg::Sha384, &long), Decision::NotFound);
    // Same bytes, same algorithm tag but another algorithm's entry: the tag decides, not the length alone.
    let sha224 = [3u8; 28];
    let db224 = [HashEntry::new(OWNER_A, HashAlg::Sha224, &sha224).unwrap()];
    assert_eq!(
        decide(&db224, &[], HashAlg::Sha256, &sha224),
        Decision::NotFound
    );
    // An entry with the wrong digest length cannot be built.
    assert_eq!(
        HashEntry::new(OWNER_A, HashAlg::Sha256, &long),
        Err(Error::BadLength {
            alg: HashAlg::Sha256,
            got: 48
        })
    );
}

#[test]
fn entry_owner_is_reported() {
    let d = [5u8; 32];
    let db = [HashEntry::new(OWNER_B, HashAlg::Sha256, &d).unwrap()];
    let Decision::Allowed(hit) = decide(&db, &[], HashAlg::Sha256, &d) else {
        panic!("expected Allowed")
    };
    assert_eq!(hit.owner, OWNER_B);
}

#[test]
fn signer_equal_to_x509_entry_authorises() {
    let chain = signer(&[LEAF, INTERMEDIATE, ROOT]);
    let entries = [CertEntry {
        owner: OWNER_A,
        der: LEAF,
    }];
    assert_eq!(
        cert_match(&chain, &certificates(&entries)),
        Some(CertMatch {
            chain_index: 0,
            entry: 0,
            owner: OWNER_A
        })
    );
    // The first chain certificate wins, whatever the order of the database.
    let both = [
        CertEntry {
            owner: OWNER_B,
            der: ROOT,
        },
        CertEntry {
            owner: OWNER_A,
            der: LEAF,
        },
    ];
    assert_eq!(
        cert_match(&chain, &certificates(&both)),
        Some(CertMatch {
            chain_index: 0,
            entry: 1,
            owner: OWNER_A
        })
    );
    // A prefix, an extension and a one-byte difference are not the certificate.
    let mut longer = LEAF.to_vec();
    longer.push(0);
    let mut changed = LEAF.to_vec();
    changed[4] ^= 0x80;
    for der in [&LEAF[..4], &longer, &changed] {
        let near = [CertEntry {
            owner: OWNER_A,
            der,
        }];
        assert_eq!(cert_match(&chain, &certificates(&near)), None);
    }
    // An empty entry matches nothing, not even an empty chain element.
    let empty = [CertEntry {
        owner: OWNER_A,
        der: &[],
    }];
    assert_eq!(cert_match(&signer(&[&[]]), &certificates(&empty)), None);
    assert_eq!(cert_match(&signer(&[]), &certificates(&entries)), None);
}

#[test]
fn intermediate_equal_to_x509_entry_authorises() {
    let chain = signer(&[LEAF, INTERMEDIATE, ROOT]);
    let other: &[u8] = &[0x30, 0x00];
    for (chain_index, der) in [(1, INTERMEDIATE), (2, ROOT)] {
        let entries = [
            CertEntry {
                owner: OWNER_A,
                der: other,
            },
            CertEntry {
                owner: OWNER_B,
                der,
            },
        ];
        assert_eq!(
            cert_match(&chain, &certificates(&entries)),
            Some(CertMatch {
                chain_index,
                entry: 1,
                owner: OWNER_B
            })
        );
    }
}

#[test]
fn hash_entries_do_not_authorise_a_signature() {
    // A "certificate" of 32 bytes, so that hash and revocation entries can hold exactly its bytes.
    let cert = [0x5Au8; 32];
    let chain = signer(&[&cert]);
    let hashes = [HashEntry::new(OWNER_A, HashAlg::Sha256, &cert).unwrap()];
    let revocations = [RevocationEntry {
        owner: OWNER_B,
        alg: HashAlg::Sha256,
        tbs_hash: &cert,
        time_of_revocation: Time::default(),
    }];
    let db = Database {
        hashes: &hashes,
        certificates: &[],
        revocations: &revocations,
        unhandled: 0,
    };
    assert_eq!(cert_match(&chain, &db), None);
    // The same bytes as an X.509 entry do match, so the refusal above is about the entry type.
    let entries = [CertEntry {
        owner: OWNER_A,
        der: &cert,
    }];
    assert!(cert_match(&chain, &certificates(&entries)).is_some());
}
