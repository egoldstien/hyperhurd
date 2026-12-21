//! Probe (`probe.*`, M2). Every image is hand-built with `tests/common` from docs/sources.md (UEFI 2.10 Tables 5.1 to
//! 5.5, Inside Macintosh Devices-126): no specification gives a test vector. The byte orders are those of the parsers
//! the probe calls: APM big-endian from Apple's `IOApplePartitionScheme` source, GPT little-endian from a real
//! Windows-written disk, MBR little-endian from util-linux code and an `sfdisk`-written image (`docs/sources.md`).

use diskkit::probe::{Defect, Kind, Protection, check_protective, probe_block_size, probe_kind};

mod common;
use common::{apm_entry, blank_mbr, gpt_disk_prefix, protective_mbr, put_record};

#[test]
fn gpt_before_mbr() {
    let d = gpt_disk_prefix(512, 2048);
    assert_eq!(probe_kind(&d[..512], &d[512..1024], None), Kind::Gpt);
    // The same disk with 4096-byte blocks: LBA 1 is the block at byte 4096; block 1 of a 512-byte APM is elsewhere.
    let d4 = gpt_disk_prefix(4096, 256);
    assert_eq!(
        probe_kind(&d4[..512], &d4[4096..8192], Some(&d4[512..1024])),
        Kind::Gpt
    );
    // A malformed protective MBR does not stop GPT from winning; check_protective carries the detail.
    let mut m = gpt_disk_prefix(512, 2048);
    m[440] = 9;
    assert_eq!(probe_kind(&m[..512], &m[512..1024], None), Kind::Gpt);
    assert_eq!(
        check_protective(&m),
        Protection::Malformed(Defect::DiskSignatureNotZero)
    );

    // A protective MBR with no GPT header is not reported as an MBR.
    assert_eq!(
        probe_kind(&d[..512], &[0u8; 512], None),
        Kind::ProtectiveWithoutGpt
    );
    assert_eq!(probe_kind(&d[..512], &[], None), Kind::ProtectiveWithoutGpt);
    let mut bad = d.clone();
    bad[512] = b'X'; // signature broken
    assert_eq!(
        probe_kind(&bad[..512], &bad[512..1024], None),
        Kind::ProtectiveWithoutGpt
    );

    // A real MBR is an MBR, even with a stale GPT header at LBA 1 (it has no protective record).
    let mut real = blank_mbr();
    put_record(&mut real, 0, 0x83, 2048, 1000);
    assert_eq!(probe_kind(&real, &[0u8; 512], None), Kind::Mbr);
    assert_eq!(probe_kind(&real, &d[512..1024], None), Kind::Mbr);

    // A hybrid is reported as such, with or without a header.
    let mut hybrid = protective_mbr(2048);
    put_record(&mut hybrid, 1, 0x83, 2048, 1000);
    assert_eq!(probe_kind(&hybrid, &d[512..1024], None), Kind::Hybrid);
    assert_eq!(probe_kind(&hybrid, &[], None), Kind::Hybrid);
}

#[test]
fn apm_detected() {
    // No 0xAA55 in block 0 (`sbSIGWord` is $4552 per Inside Macintosh Devices-125 and `IOApplePartitionScheme`) and a
    // partition map entry at block 1.
    let mut block0 = [0u8; 512];
    block0[..2].copy_from_slice(b"ER");
    let e = apm_entry(2, "Apple_partition_map");
    assert_eq!(probe_kind(&block0, &e, Some(&e)), Kind::Apm);
    assert_eq!(probe_kind(&[0u8; 512], &[], Some(&e)), Kind::Apm);
    // The older signature 0x5453 is accepted by the entry parser.
    let mut old = e;
    old[..2].copy_from_slice(&0x5453u16.to_be_bytes());
    assert_eq!(probe_kind(&block0, &[], Some(&old)), Kind::Apm);

    // Not detected from block 0 alone, from a bad entry, or from a short one.
    assert_eq!(probe_kind(&block0, &[], None), Kind::None);
    let mut bad = e;
    bad[0] = 0;
    assert_eq!(probe_kind(&block0, &[], Some(&bad)), Kind::None);
    let mut padded = e;
    padded[3] = 1; // pmSigPad must be zero
    assert_eq!(probe_kind(&block0, &[], Some(&padded)), Kind::None);
    assert_eq!(probe_kind(&block0, &[], Some(&e[..511])), Kind::None);
    // Documented order: a valid MBR in block 0 wins over an entry at block 1.
    let mut real = blank_mbr();
    put_record(&mut real, 0, 0x83, 2048, 1000);
    assert_eq!(probe_kind(&real, &e, Some(&e)), Kind::Mbr);
}

#[test]
fn unknown_source_is_none() {
    assert_eq!(probe_kind(&[], &[], None), Kind::None);
    assert_eq!(
        probe_kind(&[0u8; 512], &[0u8; 512], Some(&[0u8; 512])),
        Kind::None
    );
    assert_eq!(
        probe_kind(&[0xFF; 4096], &[0xFF; 4096], Some(&[0xFF; 512])),
        Kind::None
    );
    // A GPT header without any MBR signature in block 0 is not GPT here: GPT is header plus protective MBR.
    let d = gpt_disk_prefix(512, 2048);
    assert_eq!(probe_kind(&[0u8; 512], &d[512..1024], None), Kind::None);
    // One byte short of a signed block 0.
    assert_eq!(probe_kind(&d[..511], &d[512..1024], None), Kind::None);
}

/// Truncated and bit-flipped inputs never panic any probe function (no assertion on the verdict).
#[test]
fn truncation_and_bitflip_sweep_never_panics() {
    let mut mbr = blank_mbr();
    put_record(&mut mbr, 0, 0x83, 2048, 1000);
    let mut hybrid = gpt_disk_prefix(512, 2048);
    hybrid[446 + 16 + 4] = 0x83;
    hybrid[446 + 16 + 12] = 9;
    let mut apm = vec![0u8; 8192];
    apm[512..1024].copy_from_slice(&apm_entry(2, "Apple_partition_map"));
    let images = [
        gpt_disk_prefix(512, 2048),
        gpt_disk_prefix(4096, 256),
        hybrid,
        apm,
        mbr.to_vec(),
    ];
    let run = |img: &[u8]| {
        let at = |a: usize, b: usize| img.get(a..b).unwrap_or(&[]);
        let _ = check_protective(img);
        let _ = probe_block_size(img);
        let _ = probe_kind(at(0, 512), at(512, 1024), Some(at(512, 1024)));
        let _ = probe_kind(img, img.get(4096..).unwrap_or(&[]), img.get(512..));
        let _ = probe_kind(at(0, 512), at(4096, 8192), None);
    };
    for img in &images {
        for len in 0..=img.len() {
            run(&img[..len]);
        }
        // Every bit of the first 1536 bytes and of the start of the 4096-byte block 1.
        for byte in (0..1536).chain(4096..4096 + 128) {
            if byte >= img.len() {
                continue;
            }
            for bit in 0..8 {
                let mut m = img.clone();
                m[byte] ^= 1 << bit;
                run(&m);
            }
        }
    }
}

/// The `sfdisk`-written 4096-byte-block disk (`tests/common/gpt4096/mod.rs`): a tool's protective MBR and header, not
/// this project's reading of them.
#[test]
fn sfdisk_disk_is_gpt() {
    let d = common::gpt4096::image();
    assert_eq!(check_protective(&d[..512]), Protection::Protective);
    assert_eq!(
        probe_kind(&d[..512], &d[4096..8192], Some(&d[512..1024])),
        Kind::Gpt
    );
    // Handed the 512-byte block 1 instead, the protective MBR is seen and no header: never reported as an MBR.
    assert_eq!(
        probe_kind(&d[..512], &d[512..1024], None),
        Kind::ProtectiveWithoutGpt
    );
    // A damaged header CRC does not change what the source starts with; `gpt::select` decides validity.
    let mut bad = d;
    bad[4096 + 16] ^= 1;
    assert_eq!(probe_kind(&bad[..512], &bad[4096..8192], None), Kind::Gpt);
}
