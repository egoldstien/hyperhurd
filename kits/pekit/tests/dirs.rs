//! Tests for the data directory rows of `ROADMAP.md`. Images are hand-built from
//! `docs/sources.md` (P7, P9, P13); none is from a real file.

use pekit::Limits;
use pekit::header::{DataDirectory, Headers};

/// A minimal image: `plus` selects the layout, `count` is `NumberOfRvaAndSizes`, `room` the number
/// of 8-byte directory slots that `SizeOfOptionalHeader` provides. Entry i is (0x1000 + i, 0x10 + i).
fn image(plus: bool, count: u32, room: usize) -> Vec<u8> {
    let (fixed, count_at) = if plus { (112usize, 108usize) } else { (96, 92) };
    let opt_size = fixed + 8 * room;
    let lfanew = 0x40usize;
    let opt_at = lfanew + 24;
    let mut v = vec![0u8; opt_at + opt_size];
    v[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    v[lfanew..lfanew + 4].copy_from_slice(b"PE\0\0");
    v[lfanew + 20..lfanew + 22].copy_from_slice(&u16::try_from(opt_size).unwrap().to_le_bytes());
    let magic: u16 = if plus { 0x20b } else { 0x10b };
    v[opt_at..opt_at + 2].copy_from_slice(&magic.to_le_bytes());
    v[opt_at + 32..opt_at + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    v[opt_at + 36..opt_at + 40].copy_from_slice(&0x200u32.to_le_bytes());
    v[opt_at + count_at..opt_at + count_at + 4].copy_from_slice(&count.to_le_bytes());
    for i in 0..room {
        let at = opt_at + fixed + 8 * i;
        let i = u32::try_from(i).unwrap();
        v[at..at + 4].copy_from_slice(&(0x1000 + i).to_le_bytes());
        v[at + 4..at + 8].copy_from_slice(&(0x10 + i).to_le_bytes());
    }
    v
}

#[test]
fn entries_at_96_and_112() {
    for plus in [false, true] {
        let h = Headers::parse(&image(plus, 16, 16), &Limits::default()).unwrap();
        assert_eq!(h.directory_count(), 16);
        for i in 0..16u32 {
            assert_eq!(
                h.directory(i as usize),
                Some(DataDirectory {
                    virtual_address: 0x1000 + i,
                    size: 0x10 + i
                }),
                "plus={plus} i={i}"
            );
        }
        // Entry 4 is the certificate table (derived, P13): optional header + 128 / 144.
        assert_eq!(
            h.certificate_directory(),
            Some(DataDirectory {
                virtual_address: 0x1004,
                size: 0x14
            })
        );
        let expect = 0x40 + 24 + if plus { 144 } else { 128 };
        assert_eq!(h.certificate_entry_offset(), Some(expect));
        let v = image(plus, 16, 16);
        let at = usize::try_from(expect).unwrap();
        assert_eq!(v[at..at + 4], 0x1004u32.to_le_bytes());
    }
}

#[test]
fn absent_entries_beyond_the_count_read_as_none() {
    for plus in [false, true] {
        // Declared 4: entries 0..=3 exist, the certificate entry (4) does not.
        let h = Headers::parse(&image(plus, 4, 16), &Limits::default()).unwrap();
        assert_eq!(h.directory_count(), 4);
        assert!(h.directory(3).is_some());
        assert_eq!(h.directory(4), None);
        assert_eq!(h.certificate_directory(), None);
        assert_eq!(h.certificate_entry_offset(), None);
        assert_eq!(h.directory(16), None);
        assert_eq!(h.directory(usize::MAX), None);
        // Declared 16 but room for five: entry 4 is the last one.
        let h = Headers::parse(&image(plus, 16, 5), &Limits::default()).unwrap();
        assert_eq!(h.directory_count(), 5);
        assert!(h.certificate_directory().is_some());
        assert_eq!(h.directory(5), None);
        // Declared 0.
        let h = Headers::parse(&image(plus, 0, 16), &Limits::default()).unwrap();
        assert_eq!(h.directory_count(), 0);
        assert_eq!(h.directory(0), None);
    }
}
