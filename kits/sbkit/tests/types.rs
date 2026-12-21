//! Row `sb.type.known`: the fifteen signature types of UEFI 2.11 32.4.1.1 and the data size each requires. The sizes
//! are those of 32.4.1.1 (read from the index 2026-12-05); `X509Sm3` is the one the text prints inconsistently.

use sbkit::types::{Entry, EntryKind, Ignored, classify_entry};

#[test]
fn sha256_entry_needs_32_bytes() {
    assert_eq!(
        classify_entry(Some(EntryKind::Sha256), 32),
        Entry::Usable(EntryKind::Sha256)
    );
    for bad in [0, 20, 31, 33, 48, 64] {
        assert_eq!(
            classify_entry(Some(EntryKind::Sha256), bad),
            Entry::Ignored(Ignored::WrongSize {
                kind: EntryKind::Sha256,
                expected: 32,
                got: bad
            })
        );
    }
    // Every fixed-size kind accepts exactly its length and nothing next to it.
    for kind in EntryKind::ALL {
        if let Some(n) = kind.data_len() {
            assert_eq!(classify_entry(Some(kind), n), Entry::Usable(kind));
            assert!(matches!(
                classify_entry(Some(kind), n + 1),
                Entry::Ignored(Ignored::WrongSize { .. })
            ));
            assert!(matches!(
                classify_entry(Some(kind), n - 1),
                Entry::Ignored(Ignored::WrongSize { .. })
            ));
        }
    }
    let table = [
        (EntryKind::Sha1, 20),
        (EntryKind::Sha224, 28),
        (EntryKind::Sha256, 32),
        (EntryKind::Sha384, 48),
        (EntryKind::Sha512, 64),
        (EntryKind::Rsa2048, 256),
        (EntryKind::Rsa2048Sha256, 256),
        (EntryKind::Rsa2048Sha1, 256),
        (EntryKind::Sm3, 32),
        (EntryKind::ExternalManagement, 1),
    ];
    for (k, n) in table {
        assert_eq!(k.data_len(), Some(n), "{k:?}");
    }
}

#[test]
fn x509_sha_entry_sizes_48_64_80() {
    // Hash plus the 16-byte EFI_TIME.
    assert_eq!(EntryKind::X509Sha256.data_len(), Some(48));
    assert_eq!(EntryKind::X509Sha384.data_len(), Some(64));
    assert_eq!(EntryKind::X509Sha512.data_len(), Some(80));
    // A bare hash without the time is refused, not matched.
    assert!(matches!(
        classify_entry(Some(EntryKind::X509Sha256), 32),
        Entry::Ignored(Ignored::WrongSize {
            expected: 48,
            got: 32,
            ..
        })
    ));
    // EFI_CERT_X509 is any non-empty DER.
    assert_eq!(EntryKind::X509.data_len(), None);
    for n in [1, 700, 1 << 20] {
        assert_eq!(
            classify_entry(Some(EntryKind::X509), n),
            Entry::Usable(EntryKind::X509)
        );
    }
    assert_eq!(
        classify_entry(Some(EntryKind::X509), 0),
        Entry::Ignored(Ignored::EmptyCertificate)
    );
    // The inconsistent one: the structure (32 + 16) wins and the dispute is flagged; no other kind is.
    assert_eq!(EntryKind::X509Sm3.data_len(), Some(48));
    for kind in EntryKind::ALL {
        assert_eq!(kind.size_is_disputed(), kind == EntryKind::X509Sm3);
    }
    assert_eq!(EntryKind::ALL.len(), 15);
}

#[test]
fn unknown_type_is_ignored_and_reported() {
    for n in [0, 1, 32, 1000] {
        assert_eq!(
            classify_entry(None, n),
            Entry::Ignored(Ignored::UnknownType)
        );
    }
}
