//! Variable rows (`var.*`, `sb.pk`). Inputs are hand-built from UEFI 2.11 8.2, 3.3 and 32.3; see `docs/sources.md`.

use efikit::sig::{Database, SignatureType};
use efikit::var::{
    Attributes, EFI_DEVICE_SECURITY_DATABASE_GUID, EFI_GLOBAL_VARIABLE,
    EFI_IMAGE_SECURITY_DATABASE_GUID, VariableName, flag_byte, is_device_db, is_well_known,
    pk_entry, signature_support,
};
use efikit::{Error, Guid};

fn u16z(s: &str) -> Vec<u8> {
    let mut v: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
    v.extend_from_slice(&[0, 0]);
    v
}

#[test]
fn var_attrs() {
    let a = Attributes(0x07);
    assert!(a.contains(
        Attributes::NON_VOLATILE | Attributes::BOOTSERVICE_ACCESS | Attributes::RUNTIME_ACCESS
    ));
    assert!(!a.contains(Attributes::APPEND_WRITE));
    assert_eq!(Attributes::TIME_BASED_AUTHENTICATED_WRITE_ACCESS, 0x20);
    assert_eq!(Attributes::APPEND_WRITE, 0x40);
    assert_eq!(Attributes::ENHANCED_AUTHENTICATED_ACCESS, 0x80);
    assert_eq!(Attributes::HARDWARE_ERROR_RECORD, 0x08);
    // 0x10 is reserved and unknown bits survive.
    assert_eq!(Attributes(0x1000_0017).unknown_bits(), 0x1000_0010);
    assert_eq!(Attributes(0x27).unknown_bits(), 0);
}

#[test]
fn var_name() {
    let mut buf = u16z("PK");
    buf.extend_from_slice(&[9]);
    let (n, rest) = VariableName::parse(&buf).unwrap();
    assert!(n.text().equals("PK"));
    assert_eq!(n.bytes(), &[b'P', 0, b'K', 0]);
    assert_eq!(rest, &[9]);
    assert!(VariableName::parse(&u16z("")).is_err());
    assert_eq!(
        VariableName::parse(&[b'P', 0, b'K', 0]).unwrap_err(),
        Error::Truncated
    );
    // A lone high surrogate is refused; a valid pair decodes.
    assert!(VariableName::parse(&[0x00, 0xd8, 0, 0]).is_err());
    let buf1 = u16z("\u{1F600}");
    let (pair, _) = VariableName::parse(&buf1).unwrap();
    assert!(pair.text().equals("\u{1F600}"));
    // A string that was validated elsewhere can be wrapped; an empty one cannot.
    let again = VariableName::new(pair.text()).unwrap();
    assert!(again.text().equals("\u{1F600}"));
    let empty = u16z("");
    let (nothing, _) = efikit::text::Utf16Str::parse_nul_terminated(&empty).unwrap();
    assert!(VariableName::new(nothing).is_none());
    // Odd trailing byte: no terminator unit.
    assert!(VariableName::parse(&[b'P', 0, 0]).is_err());
}

#[test]
fn var_global() {
    let devauth = u16z("devAuthBoot");
    let buf2 = u16z("db");
    let (db, _) = VariableName::parse(&buf2).unwrap();
    let buf3 = u16z("PK");
    let (pk, _) = VariableName::parse(&buf3).unwrap();
    let buf4 = u16z("devdb");
    let (dev, _) = VariableName::parse(&buf4).unwrap();
    assert!(is_well_known(&pk, EFI_GLOBAL_VARIABLE));
    assert!(!is_well_known(&pk, EFI_IMAGE_SECURITY_DATABASE_GUID));
    assert!(is_well_known(&db, EFI_IMAGE_SECURITY_DATABASE_GUID));
    assert!(!is_well_known(&db, EFI_GLOBAL_VARIABLE));
    assert!(is_device_db(&dev, EFI_DEVICE_SECURITY_DATABASE_GUID));
    assert!(!is_device_db(&dev, EFI_GLOBAL_VARIABLE));
    assert_eq!(
        EFI_GLOBAL_VARIABLE.to_string(),
        "8be4df61-93ca-11d2-aa0d-00e098032b8c"
    );
    assert_eq!(
        EFI_IMAGE_SECURITY_DATABASE_GUID.to_string(),
        "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
    );
    assert_eq!(
        EFI_DEVICE_SECURITY_DATABASE_GUID.to_string(),
        "b9c2b4f4-bf5f-462d-8adf-c5c70ac35dad"
    );
    for (name, vendor) in efikit::var::WELL_KNOWN {
        let buf5 = u16z(name);
        let (n, _) = VariableName::parse(&buf5).unwrap();
        assert!(is_well_known(&n, vendor), "{name}");
    }
    assert_eq!(efikit::var::WELL_KNOWN.len(), 20);
    let (auth_boot, _) = VariableName::parse(&devauth).unwrap();
    assert!(is_well_known(&auth_boot, EFI_GLOBAL_VARIABLE));
}

fn sha_list(entries: u8) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(SignatureType::Sha256.guid().as_bytes());
    v.extend_from_slice(&(28 + 48 * u32::from(entries)).to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&48u32.to_le_bytes());
    for i in 0..entries {
        v.extend_from_slice(&[i + 1; 16]);
        v.extend_from_slice(&[0xcc; 32]);
    }
    v
}

#[test]
fn sb_pk() {
    let one = sha_list(1);
    assert_eq!(pk_entry(&one).unwrap().owner, Guid::from_bytes([1; 16]));
    assert!(pk_entry(&[]).is_err());
    assert!(pk_entry(&sha_list(0)).is_err());
    assert!(pk_entry(&sha_list(2)).is_err());
    let mut two_lists = one.clone();
    two_lists.extend_from_slice(&one);
    assert!(pk_entry(&two_lists).is_err());
    assert_eq!(Database::new(&two_lists).count(), 2);
    assert_eq!(pk_entry(&one[..40]).unwrap_err(), Error::Truncated);
    assert_eq!(flag_byte(&[0]), Ok(false));
    assert_eq!(flag_byte(&[1]), Ok(true));
    assert!(flag_byte(&[2]).is_err());
    assert!(flag_byte(&[]).is_err());
    assert!(flag_byte(&[1, 0]).is_err());
    let two = [[1u8; 16], [2u8; 16]].concat();
    assert_eq!(signature_support(&two).unwrap().count(), 2);
    assert!(signature_support(&two[..31]).is_err());
}
