//! Signature list rows (ROADMAP.md `sig.*`). Every buffer is **hand-built** from the field list of UEFI 2.11
//! 32.4.1.1; none comes from a real `db` or `dbx` (none was available), and the GUID byte order is the assumed
//! `EFI_GUID` layout, so `sig.guid.bytes` stays open.

use efikit::Error;
use efikit::Guid;
use efikit::sig::{Database, EfiTime, SignatureList, SignatureType};

const SHA256_TYPE: [u8; 16] = [
    0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
];
const X509_TYPE: [u8; 16] = [
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
];
const X509_SHA256_TYPE: [u8; 16] = [
    0x92, 0xa4, 0xd2, 0x3b, 0xc0, 0x96, 0x79, 0x40, 0xb4, 0x20, 0xfc, 0xf9, 0x8e, 0xf1, 0x03, 0xed,
];
const OWNER_A: [u8; 16] = [0xA0; 16];
const OWNER_B: [u8; 16] = [0xB0; 16];

fn list(kind: [u8; 16], header: &[u8], sig_size: u32, sigs: &[&[u8]]) -> Vec<u8> {
    let total = 28 + header.len() + sigs.iter().map(|s| s.len()).sum::<usize>();
    let mut v = Vec::new();
    v.extend_from_slice(&kind);
    v.extend_from_slice(&u32::try_from(total).unwrap().to_le_bytes());
    v.extend_from_slice(&u32::try_from(header.len()).unwrap().to_le_bytes());
    v.extend_from_slice(&sig_size.to_le_bytes());
    v.extend_from_slice(header);
    for s in sigs {
        v.extend_from_slice(s);
    }
    v
}

fn entry(owner: [u8; 16], data: &[u8]) -> Vec<u8> {
    let mut v = owner.to_vec();
    v.extend_from_slice(data);
    v
}

#[test]
fn sig_list_header() {
    let e = entry(OWNER_A, &[7; 32]);
    let buf = list(SHA256_TYPE, &[], 48, &[&e]);
    let (l, rest) = SignatureList::parse(&buf).unwrap();
    assert_eq!(rest, &[] as &[u8]);
    assert_eq!(l.kind(), SignatureType::Sha256);
    assert_eq!((l.len(), l.signature_size()), (1, 48));
    assert_eq!(l.header(), &[] as &[u8]);

    // The list size field is little-endian at offset 16: change it by hand and each failure is distinct.
    let mut small = buf.clone();
    small[16..20].copy_from_slice(&27u32.to_le_bytes());
    assert_eq!(
        SignatureList::parse(&small).unwrap_err(),
        Error::BadListSize
    );
    let mut past = buf.clone();
    past[16..20].copy_from_slice(&1000u32.to_le_bytes());
    assert_eq!(SignatureList::parse(&past).unwrap_err(), Error::Truncated);
    let mut hdr = buf.clone();
    hdr[20..24].copy_from_slice(&1000u32.to_le_bytes());
    assert_eq!(
        SignatureList::parse(&hdr).unwrap_err(),
        Error::BadHeaderSize
    );
    let mut tiny = buf.clone();
    tiny[24..28].copy_from_slice(&15u32.to_le_bytes());
    assert_eq!(
        SignatureList::parse(&tiny).unwrap_err(),
        Error::BadSignatureSize
    );
    // 45 bytes of signatures divide evenly by 15, so only the lower bound of 16 refuses it.
    let even = list([0x55; 16], &[], 15, &[&[0; 45]]);
    assert_eq!(
        SignatureList::parse(&even).unwrap_err(),
        Error::BadSignatureSize
    );
    let mut zero = buf.clone();
    zero[24..28].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        SignatureList::parse(&zero).unwrap_err(),
        Error::BadSignatureSize
    );
    // 28 + 48 + 1 trailing byte inside the list: the area is not a multiple of SignatureSize.
    let mut ragged = list(SHA256_TYPE, &[], 48, &[&e, &[0]]);
    assert_eq!(
        SignatureList::parse(&ragged).unwrap_err(),
        Error::BadSignatureSize
    );
    ragged.truncate(20);
    assert_eq!(SignatureList::parse(&ragged).unwrap_err(), Error::Truncated);
    // The list may be followed by other bytes: they are returned, not consumed.
    let mut more = buf.clone();
    more.extend_from_slice(&[9, 9]);
    assert_eq!(SignatureList::parse(&more).unwrap().1, &[9, 9]);
}

#[test]
fn sig_db_walk() {
    let a = entry(OWNER_A, &[1; 32]);
    let b = entry(OWNER_B, &[2; 32]);
    let mut db = list(SHA256_TYPE, &[], 48, &[&a, &b]);
    let empty = list(SHA256_TYPE, &[], 48, &[]);
    db.extend_from_slice(&empty);
    db.extend_from_slice(&list(SHA256_TYPE, &[], 48, &[&b]));
    let lists: Vec<_> = Database::new(&db).collect::<Result<_, _>>().unwrap();
    assert_eq!(
        lists.iter().map(SignatureList::len).collect::<Vec<_>>(),
        [2, 0, 1]
    );
    assert!(lists[1].is_empty());
    assert_eq!(Database::new(&[]).count(), 0);

    // A corrupt tail yields one error and then ends; it cannot loop.
    let mut bad = db.clone();
    bad.extend_from_slice(&[0; 10]);
    let items: Vec<_> = Database::new(&bad).collect();
    assert_eq!(items.len(), 4);
    assert_eq!(items[3].as_ref().unwrap_err(), &Error::Truncated);
    // A list that says its size is zero cannot advance the cursor: it is an error, then the walk ends.
    let zeros = [0u8; 40];
    let items: Vec<_> = Database::new(&zeros).collect();
    assert_eq!(items.len(), 1);
    assert!(items[0].is_err());
}

#[test]
fn sig_type_known() {
    let table = [
        (
            SignatureType::Sha1,
            "826ca512-cf10-4ac9-b187-be01496631bd",
            Some(36),
        ),
        (
            SignatureType::Sha224,
            "0b6e5233-a65c-44c9-9407-d9ab83bfc8bd",
            Some(44),
        ),
        (
            SignatureType::Sha256,
            "c1c41626-504c-4092-aca9-41f936934328",
            Some(48),
        ),
        (
            SignatureType::Sha384,
            "ff3e5307-9fd0-48c9-85f1-8ad56c701e01",
            Some(64),
        ),
        (
            SignatureType::Sha512,
            "093e0fae-a6c4-4f50-9f1b-d41e2b89c19a",
            Some(80),
        ),
        (
            SignatureType::Sm3,
            "57347f87-7a9b-403a-b93c-dc4afb7a0ebc",
            Some(48),
        ),
        (
            SignatureType::Rsa2048,
            "3c5766e8-269c-4e34-aa14-ed776e85b3b6",
            Some(272),
        ),
        (
            SignatureType::Rsa2048Sha1,
            "67f8444f-8743-48f1-a328-1eaab8736080",
            Some(272),
        ),
        (
            SignatureType::Rsa2048Sha256,
            "e2b36190-879b-4a3d-ad8d-f2e7bba32784",
            Some(272),
        ),
        (
            SignatureType::X509,
            "a5c059a1-94e4-4aa7-87b5-ab155c2bf072",
            None,
        ),
        (
            SignatureType::X509Sha256,
            "3bd2a492-96c0-4079-b420-fcf98ef103ed",
            Some(64),
        ),
        (
            SignatureType::X509Sha384,
            "7076876e-80c2-4ee6-aad2-28b349a6865b",
            Some(80),
        ),
        (
            SignatureType::X509Sha512,
            "446dbf63-2502-4cda-bcfa-2465d2b0fe9d",
            Some(96),
        ),
        (
            SignatureType::X509Sm3,
            "60d807e5-10b4-49a9-9331-e40437888d37",
            None,
        ),
        (
            SignatureType::ExternalManagement,
            "452e8ced-dfff-4b8c-ae01-5118862e682c",
            Some(17),
        ),
    ];
    for (kind, text, size) in table {
        assert_eq!(kind.guid().to_string(), text, "{kind:?}");
        assert_eq!(SignatureType::from_guid(kind.guid()), kind);
        assert_eq!(kind.signature_size(), size, "{kind:?}");
    }
    // The bytes of one GUID, derived by hand: 0xc1c41626 little-endian is 26 16 c4 c1.
    assert_eq!(SignatureType::Sha256.guid().as_bytes(), &SHA256_TYPE);
    // Fixed-size type with the wrong SignatureSize is refused; unknown types are not size-checked.
    let e = entry(OWNER_A, &[0; 33]);
    assert_eq!(
        SignatureList::parse(&list(SHA256_TYPE, &[], 49, &[&e])).unwrap_err(),
        Error::BadSignatureSize
    );
    let unknown = [0x55; 16];
    let buf = list(unknown, &[], 49, &[&e]);
    let (l, _) = SignatureList::parse(&buf).unwrap();
    assert_eq!(l.kind(), SignatureType::Unknown(Guid::from_bytes(unknown)));
}

#[test]
fn sig_type_header_zero() {
    let e = entry(OWNER_A, &[0; 32]);
    assert_eq!(
        SignatureList::parse(&list(SHA256_TYPE, &[1, 2, 3], 48, &[&e])).unwrap_err(),
        Error::UnexpectedHeader
    );
    let buf = list([0x55; 16], &[1, 2, 3], 48, &[&e]);
    let (l, _) = SignatureList::parse(&buf).unwrap();
    assert_eq!(l.header(), &[1, 2, 3]);
    assert_eq!(l.len(), 1);
}

#[test]
fn sig_entry_owner() {
    let a = entry(OWNER_A, &[1; 32]);
    let b = entry(OWNER_B, &[2; 32]);
    let buf = list(SHA256_TYPE, &[], 48, &[&a, &b]);
    let (l, _) = SignatureList::parse(&buf).unwrap();
    let got: Vec<_> = l.signatures().collect();
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].owner.as_bytes(), &OWNER_A);
    assert_eq!(got[0].data, &[1; 32]);
    assert_eq!(got[1].owner.as_bytes(), &OWNER_B);
    assert_eq!(got[1].data, &[2; 32]);
}

#[test]
fn sig_x509() {
    let der = [0x30, 0x82, 0x01, 0x00, 0xde, 0xad];
    let buf = list(X509_TYPE, &[], 22, &[&entry(OWNER_A, &der)]);
    let (l, _) = SignatureList::parse(&buf).unwrap();
    assert_eq!(l.kind(), SignatureType::X509);
    assert_eq!(l.signatures().next().unwrap().data, &der);
    // A certificate of zero bytes is not a certificate.
    let none = list(X509_TYPE, &[], 16, &[&OWNER_A]);
    assert_eq!(
        SignatureList::parse(&none).unwrap_err(),
        Error::BadSignatureSize
    );
    // Other types have no revocation view.
    assert!(l.x509_revocations().is_none());
}

#[test]
fn sig_x509_hash() {
    let mut time = vec![0u8; 16];
    time[..2].copy_from_slice(&2024u16.to_le_bytes());
    time[2] = 5;
    time[3] = 17;
    time[8..12].copy_from_slice(&999u32.to_le_bytes());
    time[12..14].copy_from_slice(&(-60i16).to_le_bytes());
    let mut data = vec![0x11; 32];
    data.extend_from_slice(&time);
    let zero = {
        let mut d = vec![0x22; 32];
        d.extend_from_slice(&[0; 16]);
        d
    };
    let buf = list(
        X509_SHA256_TYPE,
        &[],
        64,
        &[&entry(OWNER_A, &data), &entry(OWNER_B, &zero)],
    );
    let (l, _) = SignatureList::parse(&buf).unwrap();
    let r: Vec<_> = l.x509_revocations().unwrap().collect();
    assert_eq!(r[0].to_be_signed_hash, &[0x11; 32]);
    let t = r[0].time_of_revocation;
    assert_eq!((t.year, t.month, t.day), (2024, 5, 17));
    assert_eq!((t.nanosecond, t.time_zone), (999, -60));
    assert!(!t.is_zero());
    assert_eq!(r[1].to_be_signed_hash, &[0x22; 32]);
    assert!(r[1].time_of_revocation.is_zero());
    assert_eq!(
        r[1].time_of_revocation,
        EfiTime {
            year: 0,
            month: 0,
            day: 0,
            hour: 0,
            minute: 0,
            second: 0,
            pad1: 0,
            nanosecond: 0,
            time_zone: 0,
            daylight: 0,
            pad2: 0
        }
    );
}

#[test]
fn sig_guid_bytes() {
    // The SHA-256 type GUID as it sits in a real signature list: the bytes a Windows Server 2025 `dbxupdate.bin` carries
    // at the start of its list (a public constant, not content). Fields are little-endian, the last eight bytes in order.
    let on_disk = [
        0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43,
        0x28,
    ];
    assert_eq!(
        SignatureType::from_guid(Guid::from_bytes(on_disk)),
        SignatureType::Sha256
    );
    assert_eq!(
        Guid::from_bytes(on_disk).to_string(),
        "c1c41626-504c-4092-aca9-41f936934328"
    );
    // A big-endian reading of the same text would not match.
    let swapped = [
        0xc1, 0xc4, 0x16, 0x26, 0x50, 0x4c, 0x40, 0x92, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43,
        0x28,
    ];
    assert_eq!(
        SignatureType::from_guid(Guid::from_bytes(swapped)),
        SignatureType::Unknown(Guid::from_bytes(swapped))
    );
}

#[test]
fn guid_layout_is_the_assumed_one() {
    // Hand-derived, not observed: fields little-endian, Data4 in order.
    let g = Guid::from_fields(0x0102_0304, 0x0506, 0x0708, [9, 10, 11, 12, 13, 14, 15, 16]);
    assert_eq!(
        g.as_bytes(),
        &[4, 3, 2, 1, 6, 5, 8, 7, 9, 10, 11, 12, 13, 14, 15, 16]
    );
    assert_eq!(g.to_string(), "01020304-0506-0708-090a-0b0c0d0e0f10");
}

#[test]
fn sig_hostile() {
    let a = entry(OWNER_A, &[1; 32]);
    let xe = entry(OWNER_B, &[3; 20]);
    let mut db = list(SHA256_TYPE, &[], 48, &[&a, &a]);
    db.extend_from_slice(&list(X509_TYPE, &[], 36, &[&xe]));
    db.extend_from_slice(&list([0x55; 16], &[9; 5], 21, &[&xe[..21]]));
    let walk = |b: &[u8]| {
        for l in Database::new(b).flatten() {
            let _ = l.signatures().count();
            let _ = l.x509_revocations().map(Iterator::count);
        }
    };
    for n in 0..=db.len() {
        walk(&db[..n]);
    }
    for i in 0..db.len() {
        for v in [0x00, 0xff, db[i] ^ 0x01, db[i].wrapping_add(1)] {
            let mut m = db.clone();
            m[i] = v;
            walk(&m);
        }
    }
    // Every size field at its extreme, in every position.
    for at in [16, 20, 24] {
        for v in [0u32, 1, 15, 16, 0x7fff_ffff, 0xffff_ffff] {
            let mut m = db.clone();
            m[at..at + 4].copy_from_slice(&v.to_le_bytes());
            walk(&m);
            assert!(Database::new(&m).next().is_some());
        }
    }
    // A 0xFFFFFFFF list size on a short buffer is refused, not allocated.
    let mut huge = list(SHA256_TYPE, &[], 48, &[]);
    huge[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(SignatureList::parse(&huge).is_err());
}

#[test]
fn sig_noverify() {
    let manifest =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let mut in_deps = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_deps = line.contains("dependencies");
        } else if in_deps && !line.is_empty() && !line.starts_with('#') {
            panic!(
                "a dependency was added: {line}; efikit verifies nothing, so none is needed for signatures"
            );
        }
    }
    for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src")).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        for word in [
            "std::fs",
            "std::net",
            "unsafe {",
            "sha2",
            "ring::",
            "rsa::",
            "x509_parser",
        ] {
            assert!(!text.contains(word), "{} mentions {word}", path.display());
        }
    }
}
