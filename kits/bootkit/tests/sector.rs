//! Row `sector.facts`.

use bootkit::sector::{self, Jump};

fn blank() -> [u8; 512] {
    let mut s = [0u8; 512];
    s[510] = 0x55;
    s[511] = 0xAA;
    s
}

#[test]
fn sector_facts() {
    let mut s = blank();
    s[0] = 0xEB;
    s[1] = 0x3C;
    s[2] = 0x90;
    s[3..11].copy_from_slice(b"MSWIN4.1");
    s[62] = 0xFA;
    s[440..444].copy_from_slice(&[1, 2, 3, 4]);
    let f = sector::facts(&s).unwrap();
    assert!(f.signature_ok);
    assert_eq!(f.jump, Jump::ShortWithNop);
    assert_eq!(&f.oem_name, b"MSWIN4.1");
    assert!(!f.ntfs_oem);
    assert_eq!(f.disk_signature_field, [1, 2, 3, 4]);
    assert_eq!(
        f.code_extent,
        Some((0, 62)),
        "extent covers jump, name and code, not the signature field"
    );

    let mut n = blank();
    n[0] = 0xE9;
    n[3..11].copy_from_slice(b"NTFS    ");
    let f = sector::facts(&n).unwrap();
    assert_eq!(f.jump, Jump::Near);
    assert!(f.ntfs_oem);

    let mut o = blank();
    o[0] = 0xEB;
    o[2] = 0x00;
    assert_eq!(sector::facts(&o).unwrap().jump, Jump::Other);
    o[511] = 0;
    assert!(!sector::facts(&o).unwrap().signature_ok);
    assert_eq!(sector::facts(&o[..511]), None);
    assert_eq!(sector::facts(&[0u8; 512]).unwrap().code_extent, None);
}
