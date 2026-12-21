//! Rows `vbr.fat.code` and `vbr.ntfs.code` (built) and `vbr.exfat.code` (a stub: it stays `#[ignore]` with its row id
//! until the row is built; never delete one).

use bootkit::sector::Jump;
use bootkit::vbr::{self, FatKind, VbrError};

fn put16(s: &mut [u8], at: usize, v: u16) {
    s[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(s: &mut [u8], at: usize, v: u32) {
    s[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Common BPB fields; the caller sets the kind-specific ones. Offsets are fatgen103's (`fatkit` S2 to S8).
fn base(rsvd: u16, root_ent: u16, media: u8) -> [u8; 512] {
    let mut s = [0u8; 512];
    s[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    s[3..11].copy_from_slice(b"MSWIN4.1");
    put16(&mut s, 11, 512);
    s[13] = 1;
    put16(&mut s, 14, rsvd);
    s[16] = 2;
    put16(&mut s, 17, root_ent);
    s[21] = media;
    s[510] = 0x55;
    s[511] = 0xAA;
    s
}

/// 2,847 data clusters: FAT12.
fn fat12() -> [u8; 512] {
    let mut s = base(1, 224, 0xF0);
    put16(&mut s, 19, 2880);
    put16(&mut s, 22, 9);
    s[54..62].copy_from_slice(b"FAT12   ");
    s
}

/// 9,971 data clusters: FAT16.
fn fat16() -> [u8; 512] {
    let mut s = base(1, 512, 0xF8);
    s[13] = 4;
    put16(&mut s, 19, 40000);
    put16(&mut s, 22, 40);
    s[54..62].copy_from_slice(b"FAT16   ");
    s
}

/// 68,768 data clusters: FAT32. The volume is 35 MB; only its first sector is supplied.
fn fat32() -> [u8; 512] {
    let mut s = base(32, 0, 0xF8);
    put32(&mut s, 32, 70000);
    put32(&mut s, 36, 600);
    put32(&mut s, 44, 2);
    put16(&mut s, 48, 1);
    put16(&mut s, 50, 6);
    s[82..90].copy_from_slice(b"FAT32   ");
    s
}

#[test]
fn vbr_fat_code() {
    // FAT12 and FAT16: the code starts at 62, after `BS_FilSysType`, whose bytes are not code.
    for (mut s, kind) in [(fat12(), FatKind::Fat12), (fat16(), FatKind::Fat16)] {
        let r = vbr::fat_code(&s).unwrap();
        assert_eq!((r.kind, r.code_start, r.code_end), (kind, 62, 510));
        assert_eq!(r.extent, None, "BPB bytes are not code");
        s[62] = 0xFA;
        s[509] = 0x01;
        s[510] = 0x55;
        let r = vbr::fat_code(&s).unwrap();
        assert_eq!(
            r.extent,
            Some((62, 509)),
            "the signature at 510 is not code"
        );
        s[62] = 0;
        s[61] = 0x20;
        assert_eq!(vbr::fat_code(&s).unwrap().extent, Some((509, 509)));
    }

    // FAT32: the code starts at 90, decided from the sector alone although the volume is not supplied.
    let mut s = fat32();
    assert_eq!(vbr::fat_code(&s).unwrap().kind, FatKind::Fat32);
    assert_eq!(vbr::fat_code(&s).unwrap().extent, None);
    s[90] = 0xFA;
    s[200] = 0x07;
    let r = vbr::fat_code(&s).unwrap();
    assert_eq!((r.code_start, r.code_end), (90, 510));
    assert_eq!(r.extent, Some((90, 200)));
    // The same bytes at 89 belong to the type string, not to the code.
    s[90] = 0;
    s[89] = 0x20;
    assert_eq!(vbr::fat_code(&s).unwrap().extent, Some((200, 200)));
    // A FAT16 sector's offsets 62..90 are code on FAT16 and BPB on FAT32: the kind decides.
    let mut t = fat16();
    t[70] = 0x42;
    assert_eq!(vbr::fat_code(&t).unwrap().extent, Some((70, 70)));

    // The jump form is reported, not required.
    let mut j = fat16();
    j[0..3].copy_from_slice(&[0xE9, 0x10, 0x00]);
    assert_eq!(vbr::fat_code(&j).unwrap().jump, Jump::Near);
    j[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    assert_eq!(vbr::fat_code(&j).unwrap().jump, Jump::ShortWithNop);
    j[0..3].copy_from_slice(&[0x00, 0x00, 0x00]);
    assert_eq!(vbr::fat_code(&j).unwrap().jump, Jump::Other);

    // Only the first 512 bytes are read: a longer sector's later bytes change nothing.
    let mut long = [0u8; 4096];
    long[..512].copy_from_slice(&fat16());
    long[600] = 0xFF;
    long[4095] = 0xFF;
    assert_eq!(vbr::fat_code(&long).unwrap().extent, None);

    // Not FAT, and not long enough.
    assert!(matches!(
        vbr::fat_code(&[0u8; 512]),
        Err(VbrError::NotFat(_))
    ));
    let mut ntfs = [0u8; 512];
    ntfs[3..11].copy_from_slice(b"NTFS    ");
    ntfs[510] = 0x55;
    ntfs[511] = 0xAA;
    assert!(matches!(vbr::fat_code(&ntfs), Err(VbrError::NotFat(_))));
    let mut nosig = fat16();
    nosig[511] = 0;
    assert_eq!(
        vbr::fat_code(&nosig),
        Err(VbrError::NotFat("boot sector signature"))
    );
    for n in 0..512 {
        assert_eq!(vbr::fat_code(&fat16()[..n]), Err(VbrError::TooShort), "{n}");
    }
}

/// Every byte of the first 90 set to each of a few values, and every prefix: no panic, and what is reported is
/// inside the sector. Nothing is allocated (the result is a plain value).
#[test]
fn vbr_fat_code_hostile() {
    for base in [fat12(), fat16(), fat32()] {
        for at in 0..90 {
            for v in [0x00, 0x01, 0x7F, 0x80, 0xFF] {
                let mut s = base;
                s[at] = v;
                if let Ok(r) = vbr::fat_code(&s) {
                    assert!(r.code_start == 62 || r.code_start == 90);
                    assert_eq!(r.code_end, 510);
                    if let Some((a, b)) = r.extent {
                        assert!(r.code_start <= a && a <= b && b < 510);
                    }
                }
            }
        }
    }
    // Huge declared sizes: total sectors, FAT size and root entries all at their maximum.
    let mut s = fat32();
    put32(&mut s, 32, u32::MAX);
    put32(&mut s, 36, u32::MAX);
    let _ = vbr::fat_code(&s);
    let mut s = fat16();
    put16(&mut s, 17, u16::MAX);
    put16(&mut s, 19, u16::MAX);
    let _ = vbr::fat_code(&s);
}

/// A boot sector `ntfskit` accepts: 512-byte sectors, 4 KiB clusters, 1 MiB volume, 1,024-byte records. The field
/// offsets are `ntfskit`'s (`ntfs.boot.bpb`); the code region around them is libfsntfs's (secondary).
fn ntfs() -> [u8; 512] {
    let mut s = [0u8; 512];
    s[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    s[3..11].copy_from_slice(b"NTFS    ");
    put16(&mut s, 11, 512);
    s[13] = 8;
    s[21] = 0xF8;
    s[40..48].copy_from_slice(&2048u64.to_le_bytes());
    s[48..56].copy_from_slice(&4u64.to_le_bytes());
    s[56..64].copy_from_slice(&100u64.to_le_bytes());
    s[64] = 0xF6;
    s[68] = 0xF6;
    s[72..80].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    s[510] = 0x55;
    s[511] = 0xAA;
    s
}

#[test]
fn vbr_ntfs_code() {
    let s = ntfs();
    let r = vbr::ntfs_code(&s).unwrap();
    assert_eq!((r.code_start, r.code_end), (84, 510));
    assert_eq!(r.jump, Jump::ShortWithNop);
    assert_eq!(
        r.extent, None,
        "the BPB, the serial and the checksum are not code"
    );

    // The first byte of the code is 84 and the last is 509; neighbours belong to the BPB and the signature.
    let mut t = ntfs();
    t[84] = 0xFA;
    t[509] = 0x01;
    assert_eq!(vbr::ntfs_code(&t).unwrap().extent, Some((84, 509)));
    let mut t = ntfs();
    t[83] = 0xFF;
    assert_eq!(
        vbr::ntfs_code(&t).unwrap().extent,
        None,
        "83 is the checksum field"
    );
    let mut t = ntfs();
    t[200] = 0x33;
    t[300] = 0x44;
    assert_eq!(vbr::ntfs_code(&t).unwrap().extent, Some((200, 300)));

    // The jump form is reported, not required.
    let mut j = ntfs();
    j[0..3].copy_from_slice(&[0xE9, 0x10, 0x00]);
    assert_eq!(vbr::ntfs_code(&j).unwrap().jump, Jump::Near);
    j[0..3].copy_from_slice(&[0, 0, 0]);
    assert_eq!(vbr::ntfs_code(&j).unwrap().jump, Jump::Other);

    // Only the first 512 bytes are read.
    let mut long = [0u8; 4096];
    long[..512].copy_from_slice(&ntfs());
    long[600] = 0xFF;
    assert_eq!(vbr::ntfs_code(&long).unwrap().extent, None);

    // Not NTFS: a FAT sector, no signature, a zero sector, and a geometry `ntfskit` refuses.
    assert!(matches!(
        vbr::ntfs_code(&fat16()),
        Err(VbrError::NotNtfs(_))
    ));
    assert!(matches!(
        vbr::ntfs_code(&[0u8; 512]),
        Err(VbrError::NotNtfs(_))
    ));
    let mut nosig = ntfs();
    nosig[510] = 0;
    assert_eq!(
        vbr::ntfs_code(&nosig),
        Err(VbrError::NotNtfs("boot sector signature"))
    );
    let mut bad = ntfs();
    put16(&mut bad, 11, 500);
    assert_eq!(
        vbr::ntfs_code(&bad),
        Err(VbrError::NotNtfs("bytes per sector"))
    );
    // And the converse: an NTFS sector is not FAT.
    assert!(matches!(vbr::fat_code(&ntfs()), Err(VbrError::NotFat(_))));
    for n in 0..512 {
        assert_eq!(vbr::ntfs_code(&ntfs()[..n]), Err(VbrError::TooShort), "{n}");
    }
}

/// Every byte of the first 84 set to a few values, and the declared sizes at their maxima: no panic, and what is
/// reported is inside the sector. The result is a plain value, so nothing is allocated from a declared size.
#[test]
fn vbr_ntfs_code_hostile() {
    for at in 0..84 {
        for v in [0x00, 0x01, 0x7F, 0x80, 0xFF] {
            let mut s = ntfs();
            s[at] = v;
            if let Ok(r) = vbr::ntfs_code(&s) {
                assert_eq!((r.code_start, r.code_end), (84, 510));
                if let Some((a, b)) = r.extent {
                    assert!(84 <= a && a <= b && b < 510);
                }
            }
        }
    }
    let mut s = ntfs();
    s[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
    s[48..56].copy_from_slice(&u64::MAX.to_le_bytes());
    s[56..64].copy_from_slice(&u64::MAX.to_le_bytes());
    s[64] = 0x7F;
    s[68] = 0x80;
    let _ = vbr::ntfs_code(&s);
    let mut s = [0xFFu8; 512];
    let _ = vbr::ntfs_code(&s);
    s[3..11].copy_from_slice(b"NTFS    ");
    let _ = vbr::ntfs_code(&s);
}

#[test]
#[ignore = "vbr.exfat.code: not built; see ROADMAP.md"]
fn vbr_exfat_code() {}
