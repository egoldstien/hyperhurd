//! Boot option rows (`boot.*`). Inputs are hand-built from UEFI 2.11 3.1 and 10.3; the hard drive and file path node
//! layouts and `BootNext` and friends are summary-only facts (`docs/sources.md`).

use efikit::Error;
use efikit::boot::{
    HardDrive, LoadAttributes, LoadOption, OptionKind, device_path, file_path, option_name,
    u16_array, u16_value,
};
use efikit::var::VariableName;

fn u16z(s: &str) -> Vec<u8> {
    let mut v: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
    v.extend_from_slice(&[0, 0]);
    v
}

fn named(s: &str) -> Option<(OptionKind, u16)> {
    let buf = u16z(s);
    let (n, _) = VariableName::parse(&buf).unwrap();
    option_name(&n)
}

#[test]
fn boot_name() {
    assert_eq!(named("Boot0001"), Some((OptionKind::Boot, 1)));
    assert_eq!(named("BootFFFF"), Some((OptionKind::Boot, 0xffff)));
    assert_eq!(named("Boot00aB"), None);
    assert_eq!(named("Boot000a"), None);
    assert_eq!(named("Boot001"), None);
    assert_eq!(named("Boot00001"), None);
    assert_eq!(named("Boot"), None);
    assert_eq!(named("BootOrder"), None);
    assert_eq!(named("Driver0010"), Some((OptionKind::Driver, 0x10)));
    assert_eq!(named("SysPrep00A0"), Some((OptionKind::SysPrep, 0xa0)));
    assert_eq!(named("OsRecovery0000"), Some((OptionKind::OsRecovery, 0)));
    assert_eq!(
        named("PlatformRecovery1234"),
        Some((OptionKind::PlatformRecovery, 0x1234))
    );
    assert_eq!(named("boot0001"), None);
    assert_eq!(named("Boot000G"), None);
    // Names with 32 or more characters are not option names and must not overflow the matcher.
    assert_eq!(named(&"B".repeat(40)), None);
}

#[test]
fn boot_order() {
    let order = [3u8, 0, 1, 0, 0xff, 0xff];
    assert_eq!(
        u16_array(&order).unwrap().collect::<Vec<_>>(),
        [3, 1, 0xffff]
    );
    assert_eq!(u16_array(&[]).unwrap().count(), 0);
    assert!(u16_array(&order[..5]).is_err());
    assert_eq!(u16_value(&[0x34, 0x12]), Ok(0x1234));
    assert!(u16_value(&[1]).is_err());
    assert!(u16_value(&[1, 2, 3]).is_err());
}

fn option(attributes: u32, desc: &str, path: &[u8], optional: &[u8]) -> Vec<u8> {
    let mut v = attributes.to_le_bytes().to_vec();
    v.extend_from_slice(&u16::try_from(path.len()).unwrap().to_le_bytes());
    v.extend_from_slice(&u16z(desc));
    v.extend_from_slice(path);
    v.extend_from_slice(optional);
    v
}

const END: [u8; 4] = [0x7f, 0xff, 4, 0];

#[test]
fn boot_option() {
    let buf = option(1, "Windows Boot Manager", &END, b"opt");
    let o = LoadOption::parse(&buf).unwrap();
    assert!(o.description.equals("Windows Boot Manager"));
    assert_eq!(o.file_path_list, &END);
    assert_eq!(o.optional_data, b"opt");
    assert_eq!(o.attributes, LoadAttributes(1));
    // The path list length is measured after the terminator of the description.
    let empty = option(0, "", &[], &[]);
    let o = LoadOption::parse(&empty).unwrap();
    assert!(o.description.is_empty());
    assert!(o.file_path_list.is_empty() && o.optional_data.is_empty());
    // A path list longer than 255 bytes: the length field is 16 bits wide.
    let long_path = vec![0x55u8; 300];
    let wide = option(1, "x", &long_path, b"tail");
    let o = LoadOption::parse(&wide).unwrap();
    assert_eq!(
        (o.file_path_list.len(), o.optional_data),
        (300, &b"tail"[..])
    );
    // Length past the buffer, no terminator, and too short.
    let mut long = buf.clone();
    long[4..6].copy_from_slice(&1000u16.to_le_bytes());
    assert_eq!(LoadOption::parse(&long).unwrap_err(), Error::Truncated);
    assert_eq!(LoadOption::parse(&buf[..10]).unwrap_err(), Error::Truncated);
    assert_eq!(LoadOption::parse(&buf[..5]).unwrap_err(), Error::Truncated);
}

#[test]
fn boot_attrs() {
    assert_eq!(LoadAttributes::ACTIVE, 1);
    assert_eq!(LoadAttributes::FORCE_RECONNECT, 2);
    assert_eq!(LoadAttributes::HIDDEN, 8);
    assert_eq!(LoadAttributes::CATEGORY, 0x1f00);
    assert_eq!(LoadAttributes::CATEGORY_APP, 0x100);
    let boot = LoadAttributes(0x0001);
    assert_eq!(boot.category(), LoadAttributes::CATEGORY_BOOT);
    assert!(boot.category_is_defined());
    let app = LoadAttributes(0x0101);
    assert_eq!(app.category(), LoadAttributes::CATEGORY_APP);
    assert!(app.category_is_defined());
    let reserved = LoadAttributes(0x0301);
    assert_eq!(reserved.category(), 0x300);
    assert!(!reserved.category_is_defined());
}

fn node(t: u8, s: u8, data: &[u8]) -> Vec<u8> {
    let mut v = vec![t, s];
    v.extend_from_slice(&u16::try_from(4 + data.len()).unwrap().to_le_bytes());
    v.extend_from_slice(data);
    v
}

#[test]
fn boot_devpath() {
    // Hard drive node: 42 bytes, GPT, GUID signature.
    let mut hd = Vec::new();
    hd.extend_from_slice(&1u32.to_le_bytes());
    hd.extend_from_slice(&0x800u64.to_le_bytes());
    hd.extend_from_slice(&0x10_0000u64.to_le_bytes());
    hd.extend_from_slice(&[0x77; 16]);
    hd.extend_from_slice(&[2, 2]);
    let path = [
        node(4, 1, &hd),
        node(4, 4, &u16z("\\EFI\\BOOT\\BOOTx64.EFI")),
        END.to_vec(),
        node(1, 1, &[0; 2]), // after the end node: never reached
    ]
    .concat();
    let nodes: Vec<_> = device_path(&path).collect::<Result<_, _>>().unwrap();
    assert_eq!(nodes.len(), 3);
    assert!(nodes[2].is_end());
    let drive = HardDrive::from_node(&nodes[0]).unwrap().unwrap();
    assert_eq!(
        (
            drive.partition_number,
            drive.partition_start,
            drive.partition_size
        ),
        (1, 0x800, 0x10_0000)
    );
    assert_eq!((drive.format, drive.signature_type), (2, 2));
    assert_eq!(drive.guid().unwrap().as_bytes(), &[0x77; 16]);
    assert!(
        file_path(&nodes[1])
            .unwrap()
            .unwrap()
            .equals("\\EFI\\BOOT\\BOOTx64.EFI")
    );
    assert!(HardDrive::from_node(&nodes[1]).unwrap().is_none());
    assert!(file_path(&nodes[0]).unwrap().is_none());
    // A hard drive node of the wrong size.
    let short = node(4, 1, &hd[..30]);
    let n = device_path(&short).next().unwrap().unwrap();
    assert!(HardDrive::from_node(&n).is_err());
    // End-this-instance does not stop the walk.
    let two = [node(0x7f, 1, &[]), node(2, 1, &[0; 8]), END.to_vec()].concat();
    assert_eq!(device_path(&two).count(), 3);
    // Lengths of 0..3, past the buffer, and a truncated header are one error, then the walk ends.
    for bad in [
        vec![4, 1, 0, 0],
        vec![4, 1, 3, 0],
        vec![4, 1, 9, 0, 0, 0],
        vec![4, 1],
    ] {
        let items: Vec<_> = device_path(&bad).collect();
        assert_eq!(items.len(), 1, "{bad:?}");
        assert!(items[0].is_err());
    }
    assert_eq!(device_path(&[]).count(), 0);
}
