//! ROADMAP rows of the `pe` area. Every image here is synthesised. The `RSDS` layout is unconfirmed (see `src/pe.rs`).

use pdbkit::pe::{MAX_PDB_PATH, PeError, debug_summary, read};

const GUID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const LFANEW: usize = 0x80;
const OPTIONAL: usize = LFANEW + 24;
/// File offset and RVA of the one section.
const RAW: usize = 0x400;
const RVA: u32 = 0x1000;
const RAW_LEN: usize = 0x2000;

fn put16(f: &mut [u8], at: usize, v: u16) {
    f[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(f: &mut [u8], at: usize, v: u32) {
    f[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn len32(n: usize) -> u32 {
    u32::try_from(n).unwrap()
}

fn rsds(age: u32, path: &[u8]) -> Vec<u8> {
    let mut out = b"RSDS".to_vec();
    out.extend(GUID);
    out.extend(age.to_le_bytes());
    out.extend(path);
    out.push(0);
    out
}

/// An image with one section holding the debug directory and then the data of each `(type, data)` entry.
fn image(plus: bool, entries: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let (fixed, magic, machine) = if plus {
        (112, 0x20b, 0x8664)
    } else {
        (96, 0x10b, 0x14c)
    };
    let optional_len = fixed + 128;
    let mut f = vec![0; RAW + RAW_LEN];
    f[..2].copy_from_slice(b"MZ");
    put32(&mut f, 0x3c, len32(LFANEW));
    f[LFANEW..LFANEW + 4].copy_from_slice(b"PE\0\0");
    put16(&mut f, LFANEW + 4, machine);
    put16(&mut f, LFANEW + 6, 1);
    put32(&mut f, LFANEW + 8, 0x0A8F_40E1);
    put16(&mut f, LFANEW + 20, u16::try_from(optional_len).unwrap());
    put16(&mut f, OPTIONAL, magic);
    put32(&mut f, OPTIONAL + 32, 0x1000);
    put32(&mut f, OPTIONAL + 36, 0x200);
    put32(&mut f, OPTIONAL + 56, 0x3000);
    put32(&mut f, OPTIONAL + 60, len32(RAW));
    put32(&mut f, OPTIONAL + fixed - 4, 16);
    if !entries.is_empty() {
        put32(&mut f, OPTIONAL + fixed + 48, RVA);
        put32(&mut f, OPTIONAL + fixed + 52, len32(28 * entries.len()));
    }
    let section = OPTIONAL + optional_len;
    put32(&mut f, section + 8, len32(RAW_LEN));
    put32(&mut f, section + 12, RVA);
    put32(&mut f, section + 16, len32(RAW_LEN));
    put32(&mut f, section + 20, len32(RAW));

    let mut data_at = RAW + 28 * entries.len();
    for (i, (kind, data)) in entries.iter().enumerate() {
        let entry = RAW + 28 * i;
        put32(&mut f, entry + 12, *kind);
        put32(&mut f, entry + 16, len32(data.len()));
        put32(&mut f, entry + 24, len32(data_at));
        f[data_at..data_at + data.len()].copy_from_slice(data);
        data_at += data.len();
    }
    f
}

#[test]
fn row_pe_rsds() {
    for plus in [false, true] {
        let file = image(plus, &[(2, rsds(0x1a, br"C:\build\out\app.pdb"))]);
        let record = read(&file).unwrap().codeview.unwrap();
        assert_eq!((record.guid, record.age), (GUID, 0x1a));
        assert_eq!(record.path, br"C:\build\out\app.pdb");
        assert_eq!(record.pdb_file_name().unwrap().as_str(), "app.pdb");
        assert_eq!(
            record.pdb_id().unwrap().as_str(),
            "0403020106050807090A0B0C0D0E0F101A"
        );
    }
    // Another CodeView format is passed over; no debug directory is not an error.
    let other = image(false, &[(2, b"NB10 older".to_vec())]);
    assert_eq!(read(&other).unwrap().codeview, None);
    assert_eq!(read(&image(true, &[])).unwrap().codeview, None);
}

#[test]
fn row_pe_ids() {
    for plus in [false, true] {
        let plain = image(plus, &[(2, rsds(1, b"a.pdb"))]);
        let repro = image(plus, &[(2, rsds(1, b"a.pdb")), (16, Vec::new())]);
        let (plain, repro) = (read(&plain).unwrap(), read(&repro).unwrap());
        assert_eq!(
            (plain.time_date_stamp, plain.size_of_image),
            (0x0A8F_40E1, 0x3000)
        );
        assert_eq!((plain.reproducible, repro.reproducible), (false, true));
        assert_eq!(plain.id().unwrap().as_str(), "0A8F40E13000");
        assert_eq!(repro.id(), plain.id());
    }
}

#[test]
fn row_pe_limits() {
    let good = || image(false, &[(2, rsds(1, b"a.pdb"))]);
    assert!(read(&good()).unwrap().codeview.is_some());
    let dir = OPTIONAL + 96 + 48;
    // Counts and addresses out of range, and records cut short.
    // A declared debug directory that cannot be read is refused, not reported as absent: an address no section maps,
    // a range crossing the end of the section, and a size under one entry.
    for (at, v) in [
        (dir, 0x9000),
        (dir, u32::MAX),
        (dir, RVA + len32(RAW_LEN) - 10),
        (dir + 4, 27),
    ] {
        let mut file = good();
        put32(&mut file, at, v);
        assert!(
            matches!(read(&file), Err(PeError::Debug(_))),
            "{at:#x} {v:#x}"
        );
        assert!(
            matches!(debug_summary(&file), Err(PeError::Debug(_))),
            "{at:#x} {v:#x}"
        );
    }
    // A size of zero declares no directory, whatever the address says.
    let mut empty = good();
    put32(&mut empty, dir, 0x9000);
    put32(&mut empty, dir + 4, 0);
    assert_eq!(read(&empty).unwrap().codeview, None);
    assert_eq!(debug_summary(&empty).unwrap().entries, Vec::new());
    for (at, v) in [
        (dir + 4, 28 * 65),
        (dir + 4, u32::MAX),
        (RAW + 16, u32::MAX),
        (RAW + 24, u32::MAX),
        (RAW + 24, len32(RAW + RAW_LEN)),
        (RAW + 16, 23),
        (RAW + 16, 24),
    ] {
        let mut file = good();
        put32(&mut file, at, v);
        assert!(read(&file).is_err(), "{at:#x} {v:#x}");
    }

    let mut no_sections = good();
    put16(&mut no_sections, LFANEW + 6, 0);
    assert_eq!(read(&no_sections), Err(PeError::NoSections));

    // Two entries over the same bytes, and two records that disagree.
    let two = image(false, &[(2, rsds(1, b"a.pdb")), (16, vec![0; 8])]);
    assert!(read(&two).is_ok());
    let mut overlapping = two;
    overlapping.copy_within(RAW + 24..RAW + 28, RAW + 28 + 24);
    assert!(matches!(read(&overlapping), Err(PeError::Debug(_))));
    let disagree = image(false, &[(2, rsds(1, b"a.pdb")), (2, rsds(2, b"a.pdb"))]);
    assert!(matches!(read(&disagree), Err(PeError::Debug(_))));

    // The path cap, and a path with no end.
    let longest = image(false, &[(2, rsds(1, &vec![b'a'; MAX_PDB_PATH]))]);
    assert!(read(&longest).is_ok());
    let over = image(false, &[(2, rsds(1, &vec![b'a'; MAX_PDB_PATH + 1]))]);
    assert!(matches!(read(&over), Err(PeError::Debug(_))));
    let mut unterminated = rsds(1, b"a.pdb");
    unterminated.pop();
    let unterminated = image(false, &[(2, unterminated)]);
    assert!(matches!(read(&unterminated), Err(PeError::Debug(_))));

    // Truncated or damaged anywhere: an answer or a refusal, never a panic.
    let file = good();
    for len in 0..file.len() {
        let _ = read(&file[..len]);
    }
    for at in 0..RAW + 64 {
        for byte in [0x00, 0x7F, 0xFF] {
            let mut damaged = file.clone();
            damaged[at] = byte;
            let _ = read(&damaged);
        }
    }
}
