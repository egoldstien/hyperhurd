#![allow(clippy::doc_markdown)]
//! Tests for the dos, PE signature, COFF header and optional header rows of `ROADMAP.md`.
//! Images are hand-built from `docs/sources.md` (P1 to P11); none is from a real file.

use pekit::header::{Headers, Violation};
use pekit::{Error, Limits};

/// A hand-built image description. Offsets in `build` are the literals of P1, P3, P9.
struct Spec {
    lfanew: u32,
    plus: bool,
    magic: Option<u16>,
    machine: u16,
    nsec: u16,
    chars: u16,
    opt_size: u16,
    image_base: u64,
    salign: u32,
    falign: u32,
    soimage: u32,
    sohdrs: u32,
    checksum: u32,
    subsystem: u16,
    dllc: u16,
    win32: u32,
    loader: u32,
    nrva: u32,
    dirs: Vec<(u32, u32)>,
}

impl Spec {
    fn new(plus: bool) -> Self {
        Self {
            lfanew: 0x80,
            plus,
            magic: None,
            machine: 0x8664,
            nsec: 3,
            chars: 0x0022,
            opt_size: if plus { 112 + 128 } else { 96 + 128 },
            image_base: 0x40_0000,
            salign: 0x1000,
            falign: 0x200,
            soimage: 0x5000,
            sohdrs: 0x400,
            checksum: 0xAABB_CCDD,
            subsystem: 10,
            dllc: 0x8160,
            win32: 0,
            loader: 0,
            nrva: 16,
            dirs: (0..16).map(|i| (0x1000 + i, 0x10 + i)).collect(),
        }
    }

    fn build(&self) -> Vec<u8> {
        let opt_at = self.lfanew as usize + 24;
        let mut v = vec![0u8; opt_at + usize::from(self.opt_size)];
        v[0] = b'M';
        v[1] = b'Z';
        v[0x3c..0x40].copy_from_slice(&self.lfanew.to_le_bytes());
        let p = self.lfanew as usize;
        v[p..p + 4].copy_from_slice(b"PE\0\0");
        v[p + 4..p + 6].copy_from_slice(&self.machine.to_le_bytes());
        v[p + 6..p + 8].copy_from_slice(&self.nsec.to_le_bytes());
        v[p + 20..p + 22].copy_from_slice(&self.opt_size.to_le_bytes());
        v[p + 22..p + 24].copy_from_slice(&self.chars.to_le_bytes());
        let magic = self.magic.unwrap_or(if self.plus { 0x20b } else { 0x10b });
        let end = v.len();
        let mut put = |off: usize, b: &[u8]| {
            if opt_at + off + b.len() <= end {
                v[opt_at + off..opt_at + off + b.len()].copy_from_slice(b);
            }
        };
        put(0, &magic.to_le_bytes());
        if self.plus {
            put(24, &self.image_base.to_le_bytes());
        } else {
            put(28, &u32::try_from(self.image_base).unwrap().to_le_bytes());
        }
        put(32, &self.salign.to_le_bytes());
        put(36, &self.falign.to_le_bytes());
        put(52, &self.win32.to_le_bytes());
        put(56, &self.soimage.to_le_bytes());
        put(60, &self.sohdrs.to_le_bytes());
        put(64, &self.checksum.to_le_bytes());
        put(68, &self.subsystem.to_le_bytes());
        put(70, &self.dllc.to_le_bytes());
        let (flags, count, fixed) = if self.plus {
            (104, 108, 112)
        } else {
            (88, 92, 96)
        };
        put(flags, &self.loader.to_le_bytes());
        put(count, &self.nrva.to_le_bytes());
        for (i, (a, s)) in self.dirs.iter().enumerate() {
            put(fixed + 8 * i, &a.to_le_bytes());
            put(fixed + 8 * i + 4, &s.to_le_bytes());
        }
        v
    }
}

fn parse(v: &[u8]) -> Result<Headers, Error> {
    Headers::parse(v, &Limits::default())
}

#[test]
fn dos_pointer_is_read_from_0x3c() {
    let mut s = Spec::new(false);
    s.lfanew = 0x1c8;
    let h = parse(&s.build()).unwrap();
    // The section table follows the optional header: lfanew + 4 + 20 + SizeOfOptionalHeader.
    assert_eq!(h.section_table_offset(), 0x1c8 + 24 + u64::from(s.opt_size));
    assert_eq!(h.checksum_offset(), 0x1c8 + 24 + 64);
}

#[test]
fn pointer_past_the_buffer_is_refused() {
    let v = Spec::new(false).build();
    // Pointer beyond the buffer.
    let mut a = v.clone();
    a[0x3c..0x40].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
    assert_eq!(parse(&a), Err(Error::Truncated));
    // Buffer too short to hold even the pointer.
    assert_eq!(parse(&v[..0x3e]), Err(Error::Truncated));
    // Signature fits but the COFF header does not.
    assert_eq!(parse(&v[..0x80 + 4 + 10]), Err(Error::Truncated));
    // Optional header cut short.
    assert_eq!(parse(&v[..v.len() - 1]), Err(Error::Truncated));
}

#[test]
fn mz_check_is_a_recorded_crate_choice() {
    // Recorded choice: `MZ` is NOT required (P1: the page never states the magic). The
    // PE signature at the pointer is the only gate.
    let mut v = Spec::new(false).build();
    v[0] = 0;
    v[1] = 0;
    assert!(parse(&v).is_ok());
}

#[test]
fn wrong_signature_is_refused() {
    for bad in [*b"PE\0\x01", *b"pe\0\0", *b"\0\0\0\0", *b"PE\0 "] {
        let mut v = Spec::new(false).build();
        v[0x80..0x84].copy_from_slice(&bad);
        assert!(matches!(parse(&v), Err(Error::Invalid(_))), "{bad:?}");
    }
}

#[test]
fn coff_fields_at_spec_offsets() {
    let mut s = Spec::new(true);
    s.machine = 0xaa64;
    s.nsec = 7;
    s.chars = 0x2123;
    let h = parse(&s.build()).unwrap();
    assert_eq!(h.machine(), 0xaa64);
    assert_eq!(h.number_of_sections(), 7);
    // Every bit is kept, including unnamed ones.
    assert_eq!(h.characteristics(), 0x2123);
}

#[test]
fn machine_names_for_known_values_and_raw_for_unknown() {
    let names = [
        (0x0, "UNKNOWN"),
        (0x14c, "I386"),
        (0x8664, "AMD64"),
        (0x1c0, "ARM"),
        (0x1c4, "ARMNT"),
        (0xaa64, "ARM64"),
        (0xA641, "ARM64EC"),
        (0xA64E, "ARM64X"),
        (0xebc, "EBC"),
        (0x200, "IA64"),
        (0x1c2, "THUMB"),
        (0x5032, "RISCV32"),
        (0x5064, "RISCV64"),
        (0x5128, "RISCV128"),
        (0x6232, "LOONGARCH32"),
        (0x6264, "LOONGARCH64"),
    ];
    for (m, n) in names {
        let mut s = Spec::new(true);
        s.machine = m;
        let h = parse(&s.build()).unwrap();
        assert_eq!(h.machine_name(), Some(n), "{m:#x}");
    }
    let mut s = Spec::new(true);
    s.machine = 0x1234;
    let h = parse(&s.build()).unwrap();
    assert_eq!(h.machine(), 0x1234);
    assert_eq!(h.machine_name(), None);
}

#[test]
fn more_than_the_section_cap_is_refused() {
    let mut s = Spec::new(false);
    s.nsec = 96;
    assert!(parse(&s.build()).is_ok());
    s.nsec = 97;
    assert!(matches!(parse(&s.build()), Err(Error::Limit(_))));
    // The cap is tunable.
    s.nsec = 5;
    let lim = Limits {
        max_sections: 4,
        ..Limits::default()
    };
    assert!(matches!(
        Headers::parse(&s.build(), &lim),
        Err(Error::Limit(_))
    ));
}

#[test]
fn pe32_fields_at_spec_offsets() {
    let mut s = Spec::new(false);
    s.image_base = 0x1234_0000;
    s.salign = 0x2000;
    s.falign = 0x400;
    s.soimage = 0x6000;
    s.sohdrs = 0x800;
    s.checksum = 0x0102_0304;
    s.subsystem = 3;
    s.dllc = 0x4140;
    let h = parse(&s.build()).unwrap();
    assert!(!h.is_pe32_plus());
    assert_eq!(h.image_base(), 0x1234_0000);
    assert_eq!(h.section_alignment(), 0x2000);
    assert_eq!(h.file_alignment(), 0x400);
    assert_eq!(h.size_of_image(), 0x6000);
    assert_eq!(h.size_of_headers(), 0x800);
    assert_eq!(h.checksum(), 0x0102_0304);
    assert_eq!(h.subsystem(), 3);
    assert_eq!(h.dll_characteristics(), 0x4140);
    assert_eq!(h.number_of_rva_and_sizes_declared(), 16);
    // Loader flags at 88 and NumberOfRvaAndSizes at 92 in PE32 (P9).
    s.loader = 7;
    s.nrva = 9;
    let h = parse(&s.build()).unwrap();
    assert_eq!(h.violations(), &[Violation::LoaderFlagsNotZero]);
    assert_eq!(h.number_of_rva_and_sizes_declared(), 9);
    assert_eq!(h.directory_count(), 9);
    // The checksum field really is at that file offset (P9: 64 into the optional header).
    let v = s.build();
    let at = usize::try_from(h.checksum_offset()).unwrap();
    assert_eq!(v[at..at + 4], 0x0102_0304u32.to_le_bytes());
}

#[test]
fn pe32plus_fields_at_spec_offsets() {
    let mut s = Spec::new(true);
    s.image_base = 0x1_4000_0000;
    s.salign = 0x2000;
    s.falign = 0x400;
    s.soimage = 0x6000;
    s.sohdrs = 0x800;
    s.checksum = 0x0A0B_0C0D;
    s.subsystem = 11;
    s.dllc = 0x0160;
    let h = parse(&s.build()).unwrap();
    assert!(h.is_pe32_plus());
    // ImageBase is 8 bytes in PE32+ (P9).
    assert_eq!(h.image_base(), 0x1_4000_0000);
    assert_eq!(h.section_alignment(), 0x2000);
    assert_eq!(h.file_alignment(), 0x400);
    assert_eq!(h.size_of_image(), 0x6000);
    assert_eq!(h.size_of_headers(), 0x800);
    // CheckSum is at 64 in both layouts (P9).
    assert_eq!(h.checksum(), 0x0A0B_0C0D);
    assert_eq!(h.subsystem(), 11);
    assert_eq!(h.dll_characteristics(), 0x0160);
    // Loader flags at 104 and NumberOfRvaAndSizes at 108 in PE32+ (P9).
    s.loader = 1;
    s.nrva = 12;
    let h = parse(&s.build()).unwrap();
    assert_eq!(h.violations(), &[Violation::LoaderFlagsNotZero]);
    assert_eq!(h.directory_count(), 12);
    let v = s.build();
    let at = usize::try_from(h.checksum_offset()).unwrap();
    assert_eq!(v[at..at + 4], 0x0A0B_0C0Du32.to_le_bytes());
}

#[test]
fn unknown_magic_is_unsupported() {
    for m in [0x107u16, 0x0, 0x10a, 0x20c, 0xFFFF] {
        let mut s = Spec::new(false);
        s.magic = Some(m);
        assert!(
            matches!(parse(&s.build()), Err(Error::Unsupported(_))),
            "{m:#x}"
        );
    }
}

#[test]
fn optional_header_shorter_than_the_fixed_part_is_refused() {
    let mut s = Spec::new(false);
    s.opt_size = 95;
    assert!(matches!(parse(&s.build()), Err(Error::Invalid(_))));
    s.opt_size = 96;
    s.nrva = 0;
    s.dirs.clear();
    assert!(parse(&s.build()).is_ok());
    let mut s = Spec::new(true);
    s.opt_size = 111;
    assert!(matches!(parse(&s.build()), Err(Error::Invalid(_))));
    s.opt_size = 112;
    s.nrva = 0;
    s.dirs.clear();
    assert!(parse(&s.build()).is_ok());
    // Too short to hold a Magic at all.
    s.opt_size = 1;
    assert!(matches!(parse(&s.build()), Err(Error::Invalid(_))));
    // Declared size past the buffer.
    let v = Spec::new(true).build();
    assert_eq!(parse(&v[..v.len() - 8]), Err(Error::Truncated));
}

#[test]
fn directory_count_beyond_the_optional_header_is_clamped() {
    // Declared 0xFFFF_FFFF, but only 3 entries fit after the fixed part.
    let mut s = Spec::new(false);
    s.opt_size = 96 + 24;
    s.nrva = 0xFFFF_FFFF;
    let h = parse(&s.build()).unwrap();
    assert_eq!(h.number_of_rva_and_sizes_declared(), 0xFFFF_FFFF);
    assert_eq!(h.directory_count(), 3);
    // Seventeen declared and room for twenty: at most sixteen are read.
    let mut s = Spec::new(true);
    s.opt_size = 112 + 8 * 20;
    s.nrva = 17;
    assert_eq!(parse(&s.build()).unwrap().directory_count(), 16);
    // A partial trailing entry does not count.
    let mut s = Spec::new(true);
    s.opt_size = 112 + 8 * 2 + 7;
    s.nrva = 16;
    assert_eq!(parse(&s.build()).unwrap().directory_count(), 2);
}

#[test]
fn file_alignment_out_of_range_is_refused() {
    // Alignments that break P10 are reported as violations, not refused: real signed Windows drivers
    // (FileAlignment = SectionAlignment = 0x80) must open. Zero alignments must not divide by zero.
    for fa in [0u32, 1, 256, 511, 513, 768, 0x2_0000, 0x1_0001] {
        let mut s = Spec::new(false);
        s.falign = fa;
        s.salign = 0x4_0000;
        let h = parse(&s.build()).unwrap_or_else(|e| panic!("{fa}: {e}"));
        assert!(
            h.violations().contains(&Violation::FileAlignmentOutOfRange),
            "{fa}"
        );
    }
    for fa in [512u32, 1024, 65536] {
        let mut s = Spec::new(false);
        s.falign = fa;
        s.salign = 0x1_0000;
        let h = parse(&s.build()).unwrap();
        assert!(
            !h.violations().contains(&Violation::FileAlignmentOutOfRange),
            "{fa}"
        );
    }
    // FileAlignment equal to a power-of-two SectionAlignment below 512 is allowed (the P10 case).
    let mut s = Spec::new(false);
    s.falign = 0x80;
    s.salign = 0x80;
    assert!(
        !parse(&s.build())
            .unwrap()
            .violations()
            .contains(&Violation::FileAlignmentOutOfRange)
    );
    // Zero alignments: no panic.
    let mut s = Spec::new(true);
    s.falign = 0;
    s.salign = 0;
    assert!(parse(&s.build()).is_ok());
    // SectionAlignment below FileAlignment.
    let mut s = Spec::new(true);
    s.falign = 0x1000;
    s.salign = 0x800;
    assert!(
        parse(&s.build())
            .unwrap()
            .violations()
            .contains(&Violation::SectionAlignmentBelowFileAlignment)
    );
    // Equal is fine.
    s.salign = 0x1000;
    assert!(
        !parse(&s.build())
            .unwrap()
            .violations()
            .contains(&Violation::SectionAlignmentBelowFileAlignment)
    );
}

#[test]
fn soft_violations_are_reported_not_fatal() {
    let clean = Spec::new(true);
    assert_eq!(parse(&clean.build()).unwrap().violations(), &[]);

    let mut s = Spec::new(true);
    s.image_base = 0x40_1000;
    assert_eq!(
        parse(&s.build()).unwrap().violations(),
        &[Violation::ImageBaseNotMultipleOf64K]
    );
    let mut s = Spec::new(true);
    s.soimage = 0x5001;
    assert_eq!(
        parse(&s.build()).unwrap().violations(),
        &[Violation::SizeOfImageNotMultipleOfSectionAlignment]
    );
    let mut s = Spec::new(true);
    s.sohdrs = 0x401;
    assert_eq!(
        parse(&s.build()).unwrap().violations(),
        &[Violation::SizeOfHeadersNotMultipleOfFileAlignment]
    );
    let mut s = Spec::new(false);
    s.win32 = 1;
    assert_eq!(
        parse(&s.build()).unwrap().violations(),
        &[Violation::Win32VersionValueNotZero]
    );
    let mut s = Spec::new(false);
    s.loader = 1;
    assert_eq!(
        parse(&s.build()).unwrap().violations(),
        &[Violation::LoaderFlagsNotZero]
    );
}

#[test]
fn subsystem_names_from_the_page() {
    let names = [
        (0u16, "UNKNOWN"),
        (1, "NATIVE"),
        (2, "WINDOWS_GUI"),
        (3, "WINDOWS_CUI"),
        (5, "OS2_CUI"),
        (7, "POSIX_CUI"),
        (8, "NATIVE_WINDOWS"),
        (9, "WINDOWS_CE_GUI"),
        (10, "EFI_APPLICATION"),
        (11, "EFI_BOOT_SERVICE_DRIVER"),
        (12, "EFI_RUNTIME_DRIVER"),
        (13, "EFI_ROM"),
        (14, "XBOX"),
        (16, "WINDOWS_BOOT_APPLICATION"),
    ];
    for (v, n) in names {
        let mut s = Spec::new(false);
        s.subsystem = v;
        let h = parse(&s.build()).unwrap();
        assert_eq!(h.subsystem_name(), Some(n), "{v}");
    }
    // 4, 6 and 15 are not listed by the page: kept raw, unnamed.
    for v in [4u16, 6, 15, 99] {
        let mut s = Spec::new(false);
        s.subsystem = v;
        let h = parse(&s.build()).unwrap();
        assert_eq!(h.subsystem(), v);
        assert_eq!(h.subsystem_name(), None);
    }
}
