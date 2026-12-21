//! A Windows-written GPT, read from bytes dumped out of a real disk. Gated on `DISKKIT_REAL_GPT_DIR`: skipped when unset
//! (CI never has the image, and none of its bytes are stored in this repository).
//!
//! The directory holds `head.bin` (the first 34 sectors of the virtual disk), `tail.bin` (the last 33) and `disk_blocks`
//! (the disk length in 512-byte blocks, as text). They were produced by a scratch tool outside this repository that
//! opens the VHDX through `vhdkit` read-only with positioned reads; `diskkit` takes no dependency on `vhdkit` (that would
//! break a clone that does not sit next to it). The image is a Windows Server 2025 evaluation disk, 512-byte sectors.
//!
//! What this settles is recorded in `docs/sources.md`, "Real-image check": the GPT integer byte order, the CRC-32
//! variant, and the mixed-endian GUID storage, against GUIDs Microsoft documents.

use std::path::PathBuf;

use diskkit::Guid;
use diskkit::crc::crc32;
use diskkit::gpt::{Copy, Header, Used, select};
use diskkit::probe::{Kind, Protection, check_protective, probe_kind};
use diskkit::readers::{GptCaps, read_gpt};
use diskkit::source::{ByteSource, Error as SourceError};

const BLOCK: usize = 512;

fn dir() -> Option<PathBuf> {
    std::env::var_os("DISKKIT_REAL_GPT_DIR").map(PathBuf::from)
}

fn load(dir: &std::path::Path) -> (Vec<u8>, Vec<u8>, u64) {
    let head = std::fs::read(dir.join("head.bin")).unwrap();
    let tail = std::fs::read(dir.join("tail.bin")).unwrap();
    let blocks = std::fs::read_to_string(dir.join("disk_blocks"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(head.len(), 34 * BLOCK);
    assert_eq!(tail.len(), 33 * BLOCK);
    (head, tail, blocks)
}

// Type GUIDs as Microsoft documents them (learn.microsoft.com, PARTITION_INFORMATION_GPT and the Windows and GPT FAQ,
// DEFINE_GUID field form): Data1, Data2, Data3, Data4. The ESP is also UEFI 2.10 Table 5.7.
const ESP: Guid = Guid::from_fields(
    0xC12A_7328,
    0xF81F,
    0x11D2,
    [0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B],
);
const MSR: Guid = Guid::from_fields(
    0xE3C9_E316,
    0x0B5C,
    0x4DB8,
    [0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE],
);
const BASIC: Guid = Guid::from_fields(
    0xEBD0_A0A2,
    0xB9E5,
    0x4433,
    [0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7],
);

#[test]
fn windows_written_gpt_header_array_and_guids() {
    let Some(dir) = dir() else {
        return;
    };
    let (head, tail, blocks) = load(&dir);

    // Protective MBR and the probe.
    assert_eq!(check_protective(&head[..BLOCK]), Protection::Protective);
    assert_eq!(
        probe_kind(&head[..BLOCK], &head[BLOCK..2 * BLOCK], None),
        Kind::Gpt
    );

    // Primary header at LBA 1: little-endian fields parse, and both CRCs are the zlib CRC-32.
    let primary_block = &head[BLOCK..2 * BLOCK];
    let primary = Header::parse(primary_block, 1).expect("primary header");
    assert_eq!(primary.my_lba, 1);
    assert_eq!(primary.alternate_lba, blocks - 1);
    assert_eq!(primary.size_of_entry, 128);
    assert_eq!(primary.verify_header_crc(primary_block), Ok(()));
    let array = &head[usize::try_from(primary.partition_entry_lba).unwrap() * BLOCK..];
    assert_eq!(primary.verify_array_crc(array, 1 << 20), Ok(()));
    assert_eq!(primary.check_no_overlap(array, 1 << 20), Ok(()));

    // Backup header in the last block: swapped MyLBA and AlternateLBA, the same array CRC, its own header CRC.
    let backup_block = &tail[32 * BLOCK..];
    let backup = Header::parse(backup_block, blocks - 1).expect("backup header");
    assert_eq!(backup.alternate_lba, 1);
    assert_eq!(backup.verify_header_crc(backup_block), Ok(()));
    assert_eq!(backup.entry_array_crc32, primary.entry_array_crc32);
    assert_eq!(backup.disk_guid, primary.disk_guid);
    let backup_array = &tail[..32 * BLOCK];
    assert_eq!(backup.verify_array_crc(backup_array, 1 << 20), Ok(()));
    assert_eq!(&backup_array[..128 * 128], &array[..128 * 128]);

    // GUID storage: the stored bytes equal the field encoding of the documented values (mixed endian), and the
    // documented types are present.
    let types: Vec<Guid> = primary
        .entries(array, 1 << 20)
        .unwrap()
        .map(|e| e.unwrap().type_guid)
        .collect();
    assert!(types.contains(&ESP), "EFI system partition");
    assert!(types.contains(&MSR), "Microsoft reserved partition");
    assert!(types.contains(&BASIC), "basic data partition");
    assert_eq!(
        ESP.as_bytes(),
        &[
            0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E,
            0xC9, 0x3B
        ]
    );

    // Independent of the crate's table: the same CRC from a bit-by-bit loop over the header with the field zeroed.
    let mut z = primary_block[..92].to_vec();
    z[16..20].fill(0);
    let mut c = 0xFFFF_FFFFu32;
    for &b in &z {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    assert_eq!(!c, primary.header_crc32);
    assert_eq!(crc32(&z), primary.header_crc32);

    // Selection over the real pair: both copies valid and in agreement, primary used; with the primary damaged the
    // backup is used and the report says why.
    let p = Copy {
        block: primary_block,
        array,
    };
    let b = Copy {
        block: backup_block,
        array: backup_array,
    };
    let sel = select(Some(p), Some(b), blocks, BLOCK, 1 << 20).expect("select");
    assert_eq!(sel.used, Used::Primary);
    assert_eq!(sel.agree, Some(true));
    let mut bad = primary_block.to_vec();
    bad[40] ^= 1; // FirstUsableLBA, inside the CRC
    let sel = select(
        Some(Copy { block: &bad, array }),
        Some(b),
        blocks,
        BLOCK,
        1 << 20,
    )
    .expect("select");
    assert_eq!(sel.used, Used::BackupOnly);
    assert!(sel.primary_fault.is_some());
}

/// The dumped head and tail of the disk as a source: reads inside them succeed, any other read fails, so a reader that
/// wandered outside the GPT structures would be caught.
struct Sparse<'a> {
    head: &'a [u8],
    tail: &'a [u8],
    blocks: u64,
}

impl ByteSource for Sparse<'_> {
    fn len(&self) -> u64 {
        self.blocks * BLOCK as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SourceError> {
        let end = offset + buf.len() as u64;
        let tail_start = self.len() - self.tail.len() as u64;
        if end <= self.head.len() as u64 {
            let o = usize::try_from(offset).unwrap();
            buf.copy_from_slice(&self.head[o..o + buf.len()]);
            Ok(())
        } else if offset >= tail_start && end <= self.len() {
            let o = usize::try_from(offset - tail_start).unwrap();
            buf.copy_from_slice(&self.tail[o..o + buf.len()]);
            Ok(())
        } else {
            Err(SourceError::Source)
        }
    }
}

#[test]
fn read_gpt_over_the_real_disk() {
    let Some(dir) = dir() else {
        return;
    };
    let (head, tail, blocks) = load(&dir);
    let src = Sparse {
        head: &head,
        tail: &tail,
        blocks,
    };
    let table = read_gpt(&src, BLOCK, GptCaps::default()).expect("read_gpt");
    assert_eq!(table.used, Used::Primary);
    assert_eq!(table.agree, Some(true));
    assert_eq!(table.partitions.len(), 3);
    // Entries 0 to 2 in order: ESP, MSR, basic data; the ranges are the entries' LBAs times 512, inside the disk.
    let types: Vec<Guid> = table.partitions.iter().map(|(e, _)| e.type_guid).collect();
    assert_eq!(types, [ESP, MSR, BASIC]);
    for (e, r) in &table.partitions {
        assert_eq!(r.offset, e.starting_lba * 512);
        assert_eq!(r.len, (e.ending_lba - e.starting_lba + 1) * 512);
        assert!(r.offset + r.len <= src.len());
    }
}
