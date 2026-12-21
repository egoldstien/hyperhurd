//! Row `sb.in.model`: the types the caller fills hold what the policy reads, and borrow the caller's bytes.

use sbkit::hash::{HashAlg, HashEntry};
use sbkit::model::{CertEntry, Database, Image, ImageDigest, RevocationEntry, Signature, Time};

#[test]
fn input_holds_every_field_the_policy_reads() {
    let digest = [1u8; 32];
    let signature: &[u8] = &[0x30, 0x01];
    let der: &[u8] = &[0x30, 0x02];
    let tbs = [3u8; 48];
    let revoked_at = Time {
        year: 2024,
        month: 3,
        day: 4,
        hour: 5,
        minute: 6,
        second: 7,
    };
    let digests = [ImageDigest {
        alg: HashAlg::Sha256,
        digest: &digest,
    }];
    let signatures = [Signature {
        certificate_type: 2,
        cert_type: None,
        blob: signature,
    }];
    let image = Image {
        digests: &digests,
        signatures: &signatures,
    };
    let hashes = [HashEntry::new([1; 16], HashAlg::Sha256, &digest).unwrap()];
    let certificates = [CertEntry {
        owner: [2; 16],
        der,
    }];
    let revocations = [RevocationEntry {
        owner: [3; 16],
        alg: HashAlg::Sha384,
        tbs_hash: &tbs,
        time_of_revocation: revoked_at,
    }];
    let db = Database {
        hashes: &hashes,
        certificates: &certificates,
        revocations: &revocations,
        unhandled: 0,
    };

    assert_eq!(image.digests[0].alg, HashAlg::Sha256);
    assert_eq!(image.digests[0].digest, digest);
    assert_eq!(image.signatures[0].blob, signature);
    assert_eq!(image.signatures[0].certificate_type, 2);
    assert_eq!(db.hashes[0].owner(), [1; 16]);
    assert_eq!(db.hashes[0].alg(), HashAlg::Sha256);
    assert_eq!(db.hashes[0].digest(), digest);
    assert_eq!(db.certificates[0].owner, [2; 16]);
    assert_eq!(db.certificates[0].der, der);
    assert_eq!(db.revocations[0].owner, [3; 16]);
    assert_eq!(db.revocations[0].alg, HashAlg::Sha384);
    assert_eq!(db.revocations[0].tbs_hash, tbs);
    assert_eq!(db.revocations[0].time_of_revocation, revoked_at);

    // Zero means "always revoked": any one non-zero field makes it a real time.
    assert!(Time::default().is_zero());
    let one = Time {
        second: 1,
        ..Time::default()
    };
    assert!(!one.is_zero());
    // Times order by year first, then month, down to the second.
    let earlier = Time {
        year: 2023,
        month: 12,
        day: 31,
        hour: 23,
        minute: 59,
        second: 59,
    };
    assert!(earlier < revoked_at);
    let a_second_later = Time {
        second: 8,
        ..revoked_at
    };
    assert!(a_second_later > revoked_at);
    let next_month = Time {
        month: 4,
        day: 1,
        ..revoked_at
    };
    assert!(next_month > revoked_at);
}

#[test]
fn borrowed_slices_do_not_allocate() {
    // A `Copy` type cannot own heap memory, so none of these can hold a `Vec` or a `Box`.
    fn assert_copy<T: Copy>() {}
    assert_copy::<Image<'_>>();
    assert_copy::<ImageDigest<'_>>();
    assert_copy::<Database<'_>>();
    assert_copy::<CertEntry<'_>>();
    assert_copy::<RevocationEntry<'_>>();
    assert_copy::<HashEntry<'_>>();
    // And what they hand back is the caller's own memory.
    let bytes = vec![4u8; 32];
    let hash = HashEntry::new([0; 16], HashAlg::Sha256, &bytes).unwrap();
    let cert = CertEntry {
        owner: [0; 16],
        der: &bytes,
    };
    let digest = ImageDigest {
        alg: HashAlg::Sha256,
        digest: &bytes,
    };
    assert!(std::ptr::eq(hash.digest(), bytes.as_slice()));
    assert!(std::ptr::eq(cert.der, bytes.as_slice()));
    assert!(std::ptr::eq(digest.digest, bytes.as_slice()));
}
