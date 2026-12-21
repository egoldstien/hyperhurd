//! The `ident.*` rows of `ROADMAP.md`. Rows not built yet are `#[ignore]` stubs and are never deleted.

mod common;
#[path = "common/dtb.rs"]
mod dtb;

use common::{Bz, arm64, elf, leak, pe, put};
use dtb::{Opts, build, node, pstr};
use vmlinuxkit::{
    Arch, Compression, ElfType, Endian, Error, Kind, PageSize, PayloadFormat, identify,
};

#[test]
fn ident_kind() {
    assert_eq!(identify(&Bz::default().build()).kind, Kind::X86Boot);
    assert_eq!(identify(&arm64(0, 0x1000, 0, 0)).kind, Kind::Arm64Image);
    assert_eq!(identify(&elf(2, 1, 2, 62, 0x1000)).kind, Kind::Elf);
    assert_eq!(identify(&pe(0x8664, 0x40, true)).kind, Kind::Pe);
    assert_eq!(
        identify(&[0x1f, 0x8b, 0x08, 0, 0, 0]).kind,
        Kind::Compressed(Compression::Gzip)
    );
    assert_eq!(identify(&[]).kind, Kind::Unknown);
    assert_eq!(identify(b"hello, world").kind, Kind::Unknown);

    // A bzImage that starts with an EFI stub's "MZ" is still an x86 kernel, not a bare PE.
    let r = identify(leak(
        Bz {
            efi_stub: Some(0x8664),
            ..Bz::default()
        }
        .build(),
    ));
    assert_eq!(r.kind, Kind::X86Boot);
    assert!(r.efi_stub.is_some());
}

#[test]
fn ident_report() {
    let img = Bz {
        xloadflags: 0x01,
        efi_stub: Some(0x8664),
        ..Bz::default()
    }
    .build();
    let r = identify(leak(img));
    assert_eq!(r.arch, Some(Arch::X86));
    assert_eq!(r.bits, Some(64));
    assert_eq!(r.endian, Some(Endian::Little));
    assert_eq!(r.issue, None);
    let x = r.x86.unwrap();
    assert_eq!(x.protocol, 0x020f);
    assert_eq!(
        x.version_string,
        Some(&b"6.1.0-test (builder@host) #1 SMP"[..])
    );
    assert_eq!(
        r.payload.unwrap().format,
        PayloadFormat::Compressed(Compression::Gzip)
    );

    // 32-bit when the 64-bit entry flag is clear (protocol 2.12 and later).
    let r = identify(leak(
        Bz {
            xloadflags: 0,
            ..Bz::default()
        }
        .build(),
    ));
    assert_eq!(r.bits, Some(32));
    // Unknown before 2.12 unless the stub says.
    let r = identify(leak(
        Bz {
            protocol: 0x020b,
            ..Bz::default()
        }
        .build(),
    ));
    assert_eq!(r.bits, None);
    // The stub's machine fills the width when the setup header cannot.
    let r = identify(leak(
        Bz {
            protocol: 0x020b,
            efi_stub: Some(0x14c),
            ..Bz::default()
        }
        .build(),
    ));
    assert_eq!(r.bits, Some(32));

    // arm64: big-endian flag, page size, load offset rule.
    let r = identify(leak(arm64(0x8_0000, 0x20_0000, 0b1011, 0)));
    assert_eq!(r.arch, Some(Arch::Arm64));
    assert_eq!(r.bits, Some(64));
    assert_eq!(r.endian, Some(Endian::Big));
    assert_eq!(r.arm64.unwrap().page_size, PageSize::K4);

    // ELF: architecture, width, order, entry point.
    let r = identify(leak(elf(2, 1, 2, 62, 0xffff_ffff_8100_0000)));
    assert_eq!(r.arch, Some(Arch::X86));
    assert_eq!(r.bits, Some(64));
    assert_eq!(r.elf.unwrap().entry, 0xffff_ffff_8100_0000);
}

#[test]
fn ident_x86() {
    // Both marks are needed; the byte at offset 0 is irrelevant.
    let good = Bz::default().build();
    assert_eq!(identify(&good).kind, Kind::X86Boot);
    let mut no_flag = good.clone();
    put(&mut no_flag, 0x1fe, &[0, 0]);
    assert_eq!(identify(&no_flag).kind, Kind::Unknown);
    let mut no_hdrs = good.clone();
    put(&mut no_hdrs, 0x202, b"Hdr?");
    assert_eq!(identify(&no_hdrs).kind, Kind::Unknown);
    // A zImage-style image that begins with real-mode code is detected the same way.
    let mut code = good.clone();
    put(&mut code, 0, &[0xea, 0x05, 0x00, 0xc0, 0x07]);
    assert_eq!(identify(&code).kind, Kind::X86Boot);
}

#[test]
fn ident_pe_front() {
    let cases = [
        (0x8664u16, Arch::X86, Some(64u8)),
        (0x14c, Arch::X86, Some(32)),
        (0xaa64, Arch::Arm64, Some(64)),
        (0x1c4, Arch::Arm, Some(32)),
        (0x5064, Arch::RiscV, Some(64)),
        (0x6264, Arch::LoongArch, Some(64)),
    ];
    for (machine, arch, bits) in cases {
        let r = identify(leak(pe(machine, 0x40, true)));
        assert_eq!(r.kind, Kind::Pe, "{machine:#x}");
        assert_eq!((r.arch, r.bits), (Some(arch), bits), "{machine:#x}");
        assert_eq!(r.efi_stub.unwrap().machine, machine);
    }
    assert_eq!(
        identify(&pe(0x1234, 0x40, true)).arch,
        Some(Arch::Other(0x1234))
    );
    // A wrong PE signature, or a pointer outside the file, leaves an MZ blob unidentified.
    assert_eq!(identify(&pe(0x8664, 0x40, false)).kind, Kind::Unknown);
    assert_eq!(identify(&pe(0x8664, 0xffff_fff0, true)).kind, Kind::Unknown);
    assert_eq!(identify(&pe(0x8664, 0xff, true)).kind, Kind::Unknown);
    // e_lfanew itself is at 0x3c: a different value there is honoured.
    assert_eq!(
        identify(&pe(0x8664, 0x80, true))
            .efi_stub
            .unwrap()
            .pe_offset,
        0x80
    );
}

#[test]
fn ident_arm64() {
    let r = identify(leak(arm64(0, 0x1234, 0b0, 0))).arm64.unwrap();
    assert!(!r.big_endian && !r.placement_anywhere);
    assert_eq!(r.page_size, PageSize::Unspecified);
    for (flags, size) in [
        (0b010, PageSize::K4),
        (0b100, PageSize::K16),
        (0b110, PageSize::K64),
    ] {
        assert_eq!(
            identify(&arm64(0, 1, flags, 0)).arm64.unwrap().page_size,
            size,
            "{flags:#b}"
        );
    }
    assert!(
        identify(&arm64(0, 1, 0b1000, 0))
            .arm64
            .unwrap()
            .placement_anywhere
    );
    assert!(identify(&arm64(0, 1, 0b0001, 0)).arm64.unwrap().big_endian);
    // image_size 0: the documented default load offset is 0x80000, whatever text_offset says.
    assert_eq!(
        identify(&arm64(0x1234, 0, 0, 0))
            .arm64
            .unwrap()
            .effective_text_offset(),
        0x8_0000
    );
    assert_eq!(
        identify(&arm64(0x1234, 5, 0, 0))
            .arm64
            .unwrap()
            .effective_text_offset(),
        0x1234
    );
    // The word at 0x3c is the PE header offset; an EFI "MZ" image is still an Image.
    let mut efi = arm64(0, 0x1000, 0, 0x40);
    put(&mut efi, 0, b"MZ");
    efi.resize(0x100, 0);
    put(&mut efi, 0x40, b"PE\0\0");
    put(&mut efi, 0x44, &0xaa64u16.to_le_bytes());
    let r = identify(leak(efi));
    assert_eq!(r.kind, Kind::Arm64Image);
    assert_eq!(r.arm64.unwrap().pe_offset, 0x40);
    assert_eq!(r.efi_stub.unwrap().machine, 0xaa64);
    // Wrong magic is not arm64.
    let mut bad = arm64(0, 1, 0, 0);
    bad[0x38] = b'X';
    assert_eq!(identify(&bad).kind, Kind::Unknown);
}

#[test]
fn ident_elf() {
    let r = identify(leak(elf(2, 1, 2, 62, 0xffff_ffff_8100_0000)));
    let h = r.elf.unwrap();
    assert_eq!(
        (h.bits, h.endian, h.file_type, h.machine),
        (64, Endian::Little, ElfType::Executable, 62)
    );
    assert_eq!(h.entry, 0xffff_ffff_8100_0000);

    let h = identify(&elf(1, 2, 3, 40, 0x8000)).elf.unwrap();
    assert_eq!(
        (h.bits, h.endian, h.file_type, h.machine, h.entry),
        (32, Endian::Big, ElfType::Dynamic, 40, 0x8000)
    );
    assert_eq!(identify(&elf(1, 2, 3, 40, 0x8000)).arch, Some(Arch::Arm));

    for (m, a) in [
        (3u16, Arch::X86),
        (183, Arch::Arm64),
        (243, Arch::RiscV),
        (258, Arch::LoongArch),
        (999, Arch::Other(999)),
    ] {
        assert_eq!(identify(&elf(2, 1, 2, m, 0)).arch, Some(a), "machine {m}");
    }
    assert_eq!(
        identify(&elf(2, 1, 1, 62, 0)).elf.unwrap().file_type,
        ElfType::Relocatable
    );
    assert_eq!(
        identify(&elf(2, 1, 9, 62, 0)).elf.unwrap().file_type,
        ElfType::Other(9)
    );

    // Invalid class or data encoding: still an ELF by magic, with the reason recorded.
    for (class, data) in [(0, 1), (3, 1), (2, 0), (2, 3)] {
        let r = identify(leak(elf(class, data, 2, 62, 0)));
        assert_eq!(r.kind, Kind::Elf);
        assert_eq!(r.issue, Some(Error::BadMagic));
        assert!(r.elf.is_none());
    }
    // Magic only: truncated.
    let r = identify(b"\x7fELF\x02\x01");
    assert_eq!(r.kind, Kind::Elf);
    assert_eq!(r.issue, Some(Error::Truncated));
}

#[test]
fn ident_wrapper() {
    let cases: [(&[u8], Compression); 7] = [
        (&[0x1f, 0x8b, 0x08, 0x00], Compression::Gzip),
        (&[0xfd, b'7', b'z', b'X', b'Z', 0x00, 1], Compression::Xz),
        (b"BZh9", Compression::Bzip2),
        (&[0x5d, 0, 0, 0, 1], Compression::Lzma),
        (&[0x89, 0x4c, 0x5a, 0x4f], Compression::Lzo),
        (&[0x02, 0x21, 0x4c, 0x18, 0], Compression::Lz4),
        (&[0x28, 0xb5, 0x2f, 0xfd, 0], Compression::Zstd),
    ];
    for (bytes, c) in cases {
        assert_eq!(identify(bytes).kind, Kind::Compressed(c), "{c:?}");
    }
    // Two bytes are not enough at the start of a file: these are accidents, not wrappers.
    assert_eq!(identify(&[0x1f, 0x8b]).kind, Kind::Unknown);
    assert_eq!(identify(&[0x1f, 0x8b, 0x09]).kind, Kind::Unknown);
    assert_eq!(identify(b"BZ").kind, Kind::Unknown);
    assert_eq!(identify(&[0x5d, 0x00, 0x00]).kind, Kind::Unknown);
}

#[test]
fn ident_hostile() {
    let images = [
        Bz {
            efi_stub: Some(0x8664),
            ..Bz::default()
        }
        .build(),
        arm64(0, 0x1000, 0b1011, 0x40),
        elf(2, 1, 2, 62, 1),
        pe(0xaa64, 0x40, true),
    ];
    for img in &images {
        for len in 0..img.len().min(0x400) {
            let _ = identify(&img[..len]);
        }
    }
    // Hostile pointers: e_lfanew at the top of the range and the largest payload fields.
    let mut b = pe(0x8664, 0x40, true);
    put(&mut b, 0x3c, &u32::MAX.to_le_bytes());
    assert_eq!(identify(&b).kind, Kind::Unknown);
    let mut b = Bz::default().build();
    put(&mut b, 0x248, &u32::MAX.to_le_bytes());
    put(&mut b, 0x24c, &u32::MAX.to_le_bytes());
    let r = identify(leak(b));
    assert_eq!(r.kind, Kind::X86Boot);
    assert_eq!(r.issue, Some(Error::OutOfRange));
    assert!(r.payload.is_none());
    // A truncated setup header keeps the kind and records why it stopped.
    let b = Bz::default().build();
    let r = identify(&b[..0x260]);
    assert_eq!(r.kind, Kind::X86Boot);
    assert_eq!(r.issue, Some(Error::Truncated));
}

#[test]
#[ignore = "ident.real: needs real inputs R1 to R6; set VMLINUXKIT_REAL_BZIMAGE to a real bzImage and run x86_real with --ignored"]
fn ident_real() {}

fn riscv_image(flags: u64, magic: u64, magic2: u32) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    put(&mut b, 8, &0x20_0000u64.to_le_bytes());
    put(&mut b, 0x10, &0x40_0000u64.to_le_bytes());
    put(&mut b, 0x18, &flags.to_le_bytes());
    put(&mut b, 0x20, &2u32.to_le_bytes());
    put(&mut b, 0x30, &magic.to_le_bytes());
    put(&mut b, 0x38, &magic2.to_le_bytes());
    b
}

#[test]
fn ident_riscv() {
    let r = identify(leak(riscv_image(0, 0x56_4353_4952, 0x0543_5352)));
    assert_eq!(r.kind, Kind::RiscvImage);
    assert_eq!(r.arch, Some(Arch::RiscV));
    assert_eq!((r.bits, r.endian), (None, Some(Endian::Little)));
    assert!(r.arm64.is_none() && r.issue.is_none());
    let h = r.riscv.unwrap();
    assert_eq!(
        (h.text_offset, h.image_size, h.version),
        (0x20_0000, 0x40_0000, 2)
    );

    // Endianness from bit 0 of the flags.
    let r = identify(leak(riscv_image(1, 0, 0x0543_5352)));
    assert_eq!(r.endian, Some(Endian::Big));
    // magic2 alone, and the deprecated magic alone, both identify.
    assert_eq!(
        identify(&riscv_image(0, 0, 0x0543_5352)).kind,
        Kind::RiscvImage
    );
    let old = identify(leak(riscv_image(0, 0x56_4353_4952, 0)));
    assert_eq!(old.kind, Kind::RiscvImage);
    assert!(old.riscv.unwrap().has_legacy_magic);
    // Neither magic: nothing.
    assert_eq!(identify(&riscv_image(0, 0, 0)).kind, Kind::Unknown);

    // With an EFI stub: MZ, e_lfanew in the word at 0x3C, PE machine RISC-V 64. Still a RISC-V image.
    let mut b = pe(0x5064, 0x40, true);
    put(&mut b, 8, &0x20_0000u64.to_le_bytes());
    put(&mut b, 0x10, &0x40_0000u64.to_le_bytes());
    put(&mut b, 0x20, &2u32.to_le_bytes());
    put(&mut b, 0x38, b"RSC\x05");
    let r = identify(&b);
    assert_eq!(r.kind, Kind::RiscvImage);
    assert!(r.efi_stub.is_some());
    assert_eq!((r.arch, r.bits), (Some(Arch::RiscV), Some(64)));
    assert_eq!(r.riscv.unwrap().pe_offset, 0x40);

    // The neighbours stay what they were: arm64 is not RISC-V and the reverse.
    assert_eq!(identify(&arm64(0, 1, 0, 0)).kind, Kind::Arm64Image);
    assert!(identify(&riscv_image(0, 0, 0x0543_5352)).arm64.is_none());
    // Every truncation is Unknown or the kind, never a panic.
    let full = riscv_image(0, 0, 0x0543_5352);
    for len in 0..full.len() {
        assert_eq!(identify(&full[..len]).kind, Kind::Unknown, "{len}");
    }
}

/// The words of a zImage from `head.S` (v6.12): the magic at 0x24, start, end, the flag, the marker, the table.
fn arm_zimage(flag_be: bool, magic_be: bool) -> Vec<u8> {
    let w = |v: u32| {
        if magic_be {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let mut b = vec![0u8; 0x100];
    put(&mut b, 0x24, &w(0x016f_2818));
    put(&mut b, 0x28, &w(0));
    put(&mut b, 0x2c, &w(0x2000));
    let lit = |v: u32| {
        if flag_be {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    put(&mut b, 0x30, &lit(0x0403_0201));
    put(&mut b, 0x34, &lit(0x4545_4545));
    put(&mut b, 0x38, &w(0x1000));
    b
}

#[test]
fn ident_arm_zimage() {
    for (flag_be, magic_be, endian) in [
        (false, false, Endian::Little),
        (true, false, Endian::Big), // BE8
        (true, true, Endian::Big),  // BE32
    ] {
        let d = arm_zimage(flag_be, magic_be);
        let r = identify(&d);
        assert_eq!(r.kind, Kind::ArmZImage);
        assert_eq!(
            (r.arch, r.bits, r.endian),
            (Some(Arch::Arm), Some(32), Some(endian))
        );
        assert_eq!(r.arm_zimage.unwrap().end, 0x2000);
        assert_eq!((r.issue, r.efi_stub), (None, None));
    }

    // The EFI stub: `MZ` in the first word and a PE header at 0x40 (Thumb, 0x1c2) is still a zImage.
    let mut d = arm_zimage(false, false);
    put(&mut d, 0, b"MZ");
    put(&mut d, 0x3c, &0x40u32.to_le_bytes());
    put(&mut d, 0x40, b"PE\0\0");
    put(&mut d, 0x44, &0x1c2u16.to_le_bytes());
    let r = identify(&d);
    assert_eq!((r.kind, r.arch), (Kind::ArmZImage, Some(Arch::Arm)));
    assert_eq!(r.efi_stub.unwrap().machine, 0x1c2);
    // The same file without the magic is a bare PE for Thumb.
    put(&mut d, 0x24, &[0; 4]);
    let r = identify(&d);
    assert_eq!(
        (r.kind, r.arch, r.bits),
        (Kind::Pe, Some(Arch::Arm), Some(32))
    );

    // Cut short after the magic: the kind with the reason; before it: not a zImage.
    let full = arm_zimage(false, false);
    let r = identify(&full[..0x3b]);
    assert_eq!(
        (r.kind, r.issue, r.arm_zimage),
        (Kind::ArmZImage, Some(Error::Truncated), None)
    );
    for len in 0..0x28 {
        assert_eq!(identify(&full[..len]).kind, Kind::Unknown, "{len}");
    }
}

// `ident.uimage` is built: its test lives in `tests/uimage.rs` beside the uImage fixture.

fn dtb_fit() -> Vec<u8> {
    let t = node(
        "",
        vec![
            node(
                "images",
                vec![node(
                    "k",
                    vec![pstr("type", "kernel"), pstr("arch", "arm64")],
                )],
            ),
            node("configurations", vec![node("c", vec![pstr("kernel", "k")])]),
        ],
    );
    build(&t, &Opts::default())
}

fn dtb_plain() -> Vec<u8> {
    build(
        &node("", vec![pstr("model", "board"), node("chosen", vec![])]),
        &Opts::default(),
    )
}

#[test]
fn ident_fdt_fit() {
    let plain = dtb_plain();
    let r = identify(&plain);
    assert_eq!(r.kind, Kind::Fdt);
    assert!(r.issue.is_none());
    let h = r.fdt.unwrap();
    assert_eq!((h.version, h.last_comp_version), (17, 16));
    assert_eq!(h.totalsize as usize, plain.len());
    assert_eq!((r.arch, r.bits, r.endian), (None, None, None));

    let fit = dtb_fit();
    let r = identify(&fit);
    assert_eq!(r.kind, Kind::Fit);
    assert!(r.issue.is_none());
    assert_eq!(r.fdt.unwrap().totalsize as usize, fit.len());

    // Only one of the two top-level nodes: a plain devicetree, not a damaged FIT.
    let half = build(&node("", vec![node("images", vec![])]), &Opts::default());
    let r = identify(&half);
    assert_eq!((r.kind, r.issue), (Kind::Fdt, None));

    // The magic matched but the header or the tree does not hold: still an FDT, with the reason.
    let r = identify(&fit[..fit.len() - 1]);
    assert_eq!((r.kind, r.issue), (Kind::Fdt, Some(Error::Truncated)));
    assert!(r.fdt.is_some());
    let r = identify(&fit[..4]);
    assert_eq!((r.kind, r.issue), (Kind::Fdt, Some(Error::Truncated)));
    assert!(r.fdt.is_none());
    let mut old = fit.clone();
    old[20..24].copy_from_slice(&16u32.to_be_bytes());
    let r = identify(&old);
    assert_eq!((r.kind, r.issue), (Kind::Fdt, Some(Error::Unsupported)));
    // A token the format does not have inside the structure block.
    let mut bad = fit.clone();
    let st = u32::from_be_bytes(bad[8..12].try_into().unwrap()) as usize;
    bad[st..st + 4].copy_from_slice(&7u32.to_be_bytes());
    let r = identify(&bad);
    assert_eq!((r.kind, r.issue), (Kind::Fdt, Some(Error::Malformed)));

    // The little-endian spelling of the magic is not an FDT.
    let mut le = plain.clone();
    le[..4].copy_from_slice(&0xd00d_feedu32.to_le_bytes());
    assert_eq!(identify(&le).kind, Kind::Unknown);
    // Every truncation and a few corruptions: no panic, and a kind that starts with the magic.
    for len in 0..fit.len() {
        let k = identify(&fit[..len]).kind;
        assert_eq!(k == Kind::Unknown, len < 4, "{len}");
    }
    for i in 4..fit.len() {
        let mut c = fit.clone();
        c[i] ^= 0xff;
        let _ = identify(&c);
    }
}

/// An EFI zboot image typed from `zboot-header.S` (v6.12): the DOS stub fields, the compression name at 0x18,
/// `LINUX_PE_MAGIC` at 0x38, the PE header at 0x40 and the payload at 0x1000 with four size bytes after it.
fn zboot(machine: u16, comp: &str, stream: &[u8], size_len: usize) -> Vec<u8> {
    let mut b = vec![0u8; 0x1000];
    put(&mut b, 0, b"MZ\0\0zimg");
    put(&mut b, 8, &0x1000u32.to_le_bytes());
    put(
        &mut b,
        0x0c,
        &u32::try_from(stream.len() - size_len)
            .unwrap()
            .to_le_bytes(),
    );
    put(&mut b, 0x18, comp.as_bytes());
    put(&mut b, 0x38, &0x8182_23cdu32.to_le_bytes());
    put(&mut b, 0x3c, &0x40u32.to_le_bytes());
    put(&mut b, 0x40, b"PE\0\0");
    put(&mut b, 0x44, &machine.to_le_bytes());
    b.extend_from_slice(stream);
    b
}

#[test]
fn ident_zboot() {
    // A stream followed by its appended size, 0x0012_3000.
    let other = [0x28, 0xb5, 0x2f, 0xfd, 1, 2, 3, 4, 0x00, 0x30, 0x12, 0x00];
    for (machine, arch) in [
        (0xaa64, Arch::Arm64),
        (0x5064, Arch::RiscV),
        (0x6264, Arch::LoongArch),
    ] {
        let d = zboot(machine, "zstd22", &other, 4);
        let r = identify(&d);
        assert_eq!(r.kind, Kind::Zboot);
        assert_eq!(
            (r.arch, r.bits, r.endian),
            (Some(arch), Some(64), Some(Endian::Little))
        );
        let h = r.zboot.unwrap();
        assert_eq!((h.payload_offset, h.payload_size), (0x1000, 8));
        assert_eq!(h.compression_name, b"zstd22");
        assert!(h.linux_pe_magic);
        assert_eq!(h.uncompressed_size(&d), Ok(0x0012_3000));
        let p = r.payload.unwrap();
        assert_eq!(
            (p.offset, p.length, p.format),
            (0x1000, 8, PayloadFormat::Compressed(Compression::Zstd))
        );
        assert_eq!(r.issue, None);
    }

    // Every name of Makefile.zboot.
    for (name, c) in [
        ("gzip", Compression::Gzip),
        ("lz4", Compression::Lz4),
        ("lzma", Compression::Lzma),
        ("lzo", Compression::Lzo),
        ("xzkern", Compression::Xz),
        ("zstd22", Compression::Zstd),
        // v6.13 and later.
        ("zstd", Compression::Zstd),
    ] {
        let d = zboot(0xaa64, name, &other, 4);
        assert_eq!(identify(&d).zboot.unwrap().compression(), Some(c), "{name}");
    }

    // gzip: the size is the last word of the stream, which the payload size includes.
    let gz = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0x78, 0x56, 0x34, 0x12];
    let d = zboot(0xaa64, "gzip", &gz, 0);
    let h = identify(&d).zboot.unwrap();
    assert_eq!(h.payload_size, 12);
    assert_eq!(h.uncompressed_size(&d), Ok(0x1234_5678));

    // An unknown name: the payload is still located and its bytes say what they can.
    let d = zboot(0xaa64, "brotli", &other, 4);
    let r = identify(&d);
    assert_eq!(r.zboot.unwrap().compression(), None);
    assert_eq!(
        r.payload.unwrap().format,
        PayloadFormat::Compressed(Compression::Zstd)
    );
    assert_eq!(
        r.zboot.unwrap().uncompressed_size(&d),
        Err(Error::Unsupported)
    );

    // Before v6.2 there is no Linux PE magic.
    let mut old = zboot(0xaa64, "gzip", &gz, 0);
    put(&mut old, 0x38, &[0; 4]);
    let r = identify(&old);
    assert_eq!(r.kind, Kind::Zboot);
    assert!(!r.zboot.unwrap().linux_pe_magic);

    // Hostile: a payload outside the file, inside the header or empty, an unterminated name, a lost PE header
    // and every truncation.
    for (offset, size) in [(0x1000u32, 13u32), (u32::MAX, 4), (8, 4), (0x1000, 0)] {
        let mut d = zboot(0xaa64, "gzip", &gz, 0);
        put(&mut d, 8, &offset.to_le_bytes());
        put(&mut d, 0x0c, &size.to_le_bytes());
        let r = identify(&d);
        assert_eq!(
            (r.kind, r.issue, r.payload),
            (Kind::Zboot, Some(Error::OutOfRange), None),
            "{offset} {size}"
        );
    }
    let mut d = zboot(0xaa64, "gzip", &gz, 0);
    put(&mut d, 0x18, &[b'a'; 0x20]);
    assert_eq!(identify(&d).issue, Some(Error::Malformed));
    let mut d = zboot(0xaa64, "gzip", &gz, 0);
    put(&mut d, 0x40, b"PX");
    let r = identify(&d);
    assert_eq!(
        (r.kind, r.arch, r.issue),
        (Kind::Zboot, None, Some(Error::BadMagic))
    );
    let mut d = zboot(0xaa64, "zstd22", &other, 4);
    d.truncate(0x1000 + 10);
    assert_eq!(
        identify(&d).zboot.unwrap().uncompressed_size(&d),
        Err(Error::OutOfRange)
    );
    let full = zboot(0xaa64, "gzip", &gz, 0);
    for len in 0..full.len() {
        let r = identify(&full[..len]);
        if len >= 8 {
            assert_eq!(r.kind, Kind::Zboot, "{len}");
            assert!(r.issue.is_some(), "{len}");
        } else {
            assert_eq!(r.kind, Kind::Unknown, "{len}");
        }
    }
}

#[test]
#[ignore = "ident.other-arch: not built (M1); blocked on a source (docs/sources.md)"]
fn ident_other_arch() {}

/// At v6.2 and v6.3 `Makefile.zboot` appends no size: after the stream come the `SizeOfHeaders`, `SizeOfCode` and
/// `SizeOfImage` words of the compressed kernel's PE header, and the payload size leaves all three out.
#[test]
fn ident_zboot_v6_2() {
    let stream = [0x28, 0xb5, 0x2f, 0xfd, 1, 2, 3, 4];
    let image = |headers: u32, code: u32, size: u32| {
        let mut body = stream.to_vec();
        for word in [headers, code, size] {
            body.extend_from_slice(&word.to_le_bytes());
        }
        zboot(0xaa64, "zstd22", &body, 12)
    };
    // SizeOfHeaders is 64 KiB on arm64 and LoongArch, 4 KiB on RISC-V.
    for headers in [0x1_0000, 0x1000] {
        let d = image(headers, 0x0150_0000, 0x0220_0000);
        let r = identify(&d);
        assert_eq!(r.zboot.unwrap().uncompressed_size(&d), Ok(0x0220_0000));
        let p = r.payload.unwrap();
        assert_eq!((p.length, p.size_trailer(&d)), (8, None));
    }
    // Words that do not fit a PE header: the size is not known, and is not SizeOfHeaders.
    for (code, size) in [
        (0, 0x0220_0000),
        (0x0300_0000, 0x0220_0000),
        (u32::MAX, 0x0220_0000),
    ] {
        let d = image(0x1_0000, code, size);
        let r = identify(&d);
        assert_eq!(
            r.zboot.unwrap().uncompressed_size(&d),
            Err(Error::Unsupported)
        );
        assert_eq!(r.payload.unwrap().size_trailer(&d), None);
    }
    // A small word that is not a multiple of 512 is no SizeOfHeaders: it is an appended size like any other.
    let mut body = stream.to_vec();
    body.extend_from_slice(&1000u32.to_le_bytes());
    let d = zboot(0xaa64, "zstd22", &body, 4);
    let r = identify(&d);
    assert_eq!(r.zboot.unwrap().uncompressed_size(&d), Ok(1000));
    assert_eq!(r.payload.unwrap().size_trailer(&d), Some(1000));
    // The three words cut off.
    let mut d = image(0x1_0000, 0x0150_0000, 0x0220_0000);
    d.truncate(d.len() - 1);
    assert_eq!(
        identify(&d).zboot.unwrap().uncompressed_size(&d),
        Err(Error::OutOfRange)
    );
}
