//! The `x86.*` rows of `ROADMAP.md`. Rows not built yet are `#[ignore]` stubs and are never deleted.

mod common;

use common::Bz;
use vmlinuxkit::{Error, X86Setup};

fn parse(img: &[u8]) -> X86Setup<'_> {
    X86Setup::parse(img).unwrap()
}

#[test]
fn x86_hdr_fields() {
    let img = Bz {
        loader: 0x07,
        ..Bz::default()
    }
    .build();
    let s = parse(&img);
    assert_eq!(s.protocol, 0x020f);
    assert_eq!(s.setup_sects_raw, 15);
    assert_eq!(s.syssize, Some(0x0001_2345));
    assert_eq!(s.type_of_loader, 7);
    assert_eq!(s.code32_start, 0x0010_0000);
    assert_eq!(s.kernel_alignment, Some(0x0100_0000));
    assert_eq!(s.relocatable, Some(true));
    assert_eq!(s.min_alignment, Some(21));
    assert_eq!(s.cmdline_size, Some(2047));
    assert_eq!(s.hardware_subarch, Some(2));
    assert_eq!(s.payload_offset, Some(0x40));
    assert_eq!(s.payload_length, Some(10));
    assert_eq!(s.pref_address, Some(0x0100_0000));
    assert_eq!(s.init_size, Some(0x0200_0000));
    assert_eq!(s.handover_offset, Some(0x1000));
    assert_eq!(s.kernel_info_offset, Some(0x2000));

    // Each field appears at the protocol version that introduced it, and not before.
    let gates: [(u16, &str); 9] = [
        (0x0204, "syssize"),
        (0x0205, "alignment"),
        (0x0206, "cmdline_size"),
        (0x0207, "hardware_subarch"),
        (0x0208, "payload"),
        (0x020a, "init_size"),
        (0x020b, "handover"),
        (0x020c, "xloadflags"),
        (0x020f, "kernel_info"),
    ];
    for (version, name) in gates {
        let at = parse(common::leak(
            Bz {
                protocol: version,
                ..Bz::default()
            }
            .build(),
        ));
        let before = parse(common::leak(
            Bz {
                protocol: version - 1,
                ..Bz::default()
            }
            .build(),
        ));
        let present = |s: &X86Setup<'_>| match name {
            "syssize" => s.syssize.is_some(),
            "alignment" => s.kernel_alignment.is_some() && s.relocatable.is_some(),
            "cmdline_size" => s.cmdline_size.is_some(),
            "hardware_subarch" => s.hardware_subarch.is_some(),
            "payload" => s.payload_offset.is_some() && s.payload_length.is_some(),
            "init_size" => {
                s.init_size.is_some() && s.pref_address.is_some() && s.min_alignment.is_some()
            }
            "handover" => s.handover_offset.is_some(),
            "xloadflags" => s.xloadflags.is_some(),
            "kernel_info" => s.kernel_info_offset.is_some(),
            _ => unreachable!(),
        };
        assert!(present(&at), "{name} missing at {version:#x}");
        assert!(!present(&before), "{name} present before {version:#x}");
    }

    // The signature is mandatory: both the boot flag and "HdrS".
    let mut bad = Bz::default().build();
    bad[0x1fe] = 0;
    assert_eq!(X86Setup::parse(&bad), Err(Error::BadMagic));
    let mut bad = Bz::default().build();
    bad[0x202] = b'X';
    assert_eq!(X86Setup::parse(&bad), Err(Error::BadMagic));
}

#[test]
fn x86_hdr_setup_sects() {
    for (raw, real) in [
        (0u8, 4usize),
        (1, 1),
        (4, 4),
        (15, 15),
        (31, 31),
        (255, 255),
    ] {
        let img = Bz {
            setup_sects: raw,
            version_ptr: 0,
            ..Bz::default()
        }
        .build();
        let s = parse(&img);
        assert_eq!(s.setup_sects_raw, raw);
        assert_eq!(s.setup_sects() as usize, real, "raw {raw}");
        assert_eq!(s.protected_mode_offset(), (real + 1) * 512, "raw {raw}");
    }
}

#[test]
fn x86_hdr_version_string() {
    let v = b"6.1.0-test (builder@host) #1 SMP";
    let img = Bz::default().build();
    assert_eq!(parse(&img).version_string, Some(&v[..]));

    // A zero pointer means no string.
    let img = Bz {
        version_ptr: 0,
        ..Bz::default()
    }
    .build();
    assert_eq!(parse(&img).version_string, None);

    // The pointer must be below 0x200 * setup_sects: the last byte allowed works, the boundary does not.
    let last: u16 = 15 * 0x200 - 1;
    let img = Bz {
        version_ptr: last,
        version: b"",
        ..Bz::default()
    }
    .build();
    assert_eq!(parse(&img).version_string, Some(&b""[..]));
    let img = Bz {
        version_ptr: last + 1,
        ..Bz::default()
    }
    .build();
    assert_eq!(parse(&img).version_string, None);

    // With setup_sects 0 the real value 4 sets the bound at 0x800.
    let img = Bz {
        setup_sects: 0,
        version_ptr: 0x7ff,
        version: b"x",
        ..Bz::default()
    }
    .build();
    assert_eq!(parse(&img).version_string, Some(&b"x"[..]));
    let img = Bz {
        setup_sects: 0,
        version_ptr: 0x800,
        version: b"x",
        ..Bz::default()
    }
    .build();
    assert_eq!(parse(&img).version_string, None);

    // A string that is never terminated inside the image, or inside the scan cap, is not returned.
    let mut img = Bz::default().build();
    let start = 0x200 + 0x1c00;
    for b in &mut img[start..] {
        *b = b'a';
    }
    assert_eq!(parse(&img).version_string, None);
}

#[test]
fn x86_hdr_loadflags() {
    let bits = [
        (0x01u8, "loaded_high"),
        (0x02, "kaslr"),
        (0x20, "quiet"),
        (0x40, "keep"),
        (0x80, "heap"),
    ];
    for (mask, name) in bits {
        let img = Bz {
            loadflags: mask,
            ..Bz::default()
        }
        .build();
        let f = parse(&img).loadflags;
        let set = [
            f.loaded_high,
            f.kaslr,
            f.quiet,
            f.keep_segments,
            f.can_use_heap,
        ];
        let expect = bits.iter().map(|(m, _)| *m == mask).collect::<Vec<_>>();
        assert_eq!(set.to_vec(), expect, "{name}");
        assert_eq!(f.raw, mask);
    }
    let img = Bz {
        loadflags: 0x1c,
        ..Bz::default()
    }
    .build();
    let f = parse(&img).loadflags;
    assert!(!f.loaded_high && !f.kaslr && !f.quiet && !f.keep_segments && !f.can_use_heap);

    let xbits = [0x01u16, 0x02, 0x04, 0x08, 0x10];
    for mask in xbits {
        let img = Bz {
            xloadflags: mask,
            ..Bz::default()
        }
        .build();
        let x = parse(&img).xloadflags.unwrap();
        let set = [
            x.kernel_64,
            x.can_be_loaded_above_4g,
            x.efi_handover_32,
            x.efi_handover_64,
            x.efi_kexec,
        ];
        let expect = xbits.iter().map(|m| *m == mask).collect::<Vec<_>>();
        assert_eq!(set.to_vec(), expect, "xloadflags {mask:#x}");
        assert_eq!(x.raw, mask);
    }
}

#[test]
fn x86_hdr_sizes() {
    let img = Bz::default().build();
    let s = parse(&img);
    assert_eq!(s.syssize, Some(0x0001_2345));
    assert_eq!(s.init_size, Some(0x0200_0000));
    assert_eq!(s.pref_address, Some(0x0100_0000));
    assert_eq!(s.kernel_alignment, Some(0x0100_0000));
    assert_eq!(s.min_alignment, Some(21));
    assert_eq!(s.cmdline_size, Some(2047));
}

#[test]
fn x86_hostile() {
    // Every prefix of a full-protocol image either parses or fails with Truncated; none panics.
    let img = Bz::default().build();
    for len in 0..0x270 {
        match X86Setup::parse(&img[..len]) {
            Ok(_) => assert!(len >= 0x26c, "parsed at {len}"),
            Err(e) => assert!(
                matches!(e, Error::Truncated | Error::BadMagic),
                "{e:?} at {len}"
            ),
        }
    }
    // An image whose version claims 2.15 but stops after the 2.14 area is reported truncated.
    assert_eq!(X86Setup::parse(&img[..0x268]), Err(Error::Truncated));
    // Extreme offsets do not overflow or panic.
    let img = Bz {
        payload_offset: 0,
        payload_length: Some(u32::MAX),
        ..Bz::default()
    }
    .build();
    let mut huge = img.clone();
    huge[0x248..0x24c].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(parse(&huge).payload(&huge), Err(Error::OutOfRange));
    let mut ptr = Bz::default().build();
    ptr[0x20e..0x210].copy_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(parse(&ptr).version_string, None);

    // The scan for the terminator stops after 512 bytes, however much of the image follows.
    for (len, found) in [(511usize, true), (512, false)] {
        let long = vec![b'v'; len];
        let mut img = Bz {
            version_ptr: 0x400,
            ..Bz::default()
        }
        .build();
        common::put(&mut img, 0x600, &long);
        img[0x600 + len] = 0;
        assert_eq!(parse(&img).version_string.is_some(), found, "{len}");
    }
}

#[test]
#[ignore = "x86.real: needs a real bzImage; set VMLINUXKIT_REAL_BZIMAGE to its path and run with --ignored"]
fn x86_real() {
    let path = std::env::var("VMLINUXKIT_REAL_BZIMAGE").expect("VMLINUXKIT_REAL_BZIMAGE");
    let data = std::fs::read(path).unwrap();
    let report = vmlinuxkit::identify(&data);
    assert_eq!(report.kind, vmlinuxkit::Kind::X86Boot);
    assert_eq!(report.issue, None);
    let s = report.x86.expect("setup header");
    assert!(s.protocol >= 0x0200);
    let v = s.version_string.expect("version string");
    assert!(v.iter().all(|b| (0x20..0x7f).contains(b)), "printable");
    let p = report.payload.expect("payload");
    assert!(p.offset + p.length <= data.len());
    assert!(matches!(
        p.format,
        vmlinuxkit::PayloadFormat::Compressed(_) | vmlinuxkit::PayloadFormat::Elf
    ));
    if let (Some(pe), Some(x)) = (report.efi_stub, s.xloadflags) {
        assert_eq!(pe.machine == 0x8664, x.kernel_64);
    }
    // The loader, kernel_info and PE section table of the same file (the loader byte is whatever the build left).
    let _ = s.boot_loader();
    if let Some(k) = s.kernel_info(&data).expect("kernel_info") {
        assert!(k.size >= 12 && k.size_total >= k.size);
    }
    if report.efi_stub.is_some() {
        let pe = vmlinuxkit::PeImage::parse(&data).expect("PE image");
        let text = pe.section(b".text").expect(".text");
        assert!(text.virtual_address <= pe.entry_rva);
        assert!(pe.entry_file_offset().is_some());
        assert!(pe.section(b".setup").is_some());
    }
}

/// The same real bzImage against `file(1)`, which reads the setup header on its own: `VMLINUXKIT_REAL_BZIMAGE_FILE` is
/// the text of `file -b <image>` (file 5.x with the Linux kernel magic), made outside this crate.
#[test]
#[allow(clippy::many_single_char_names)]
#[ignore = "x86.real: set VMLINUXKIT_REAL_BZIMAGE and VMLINUXKIT_REAL_BZIMAGE_FILE (the output of `file -b`)"]
fn x86_real_file_tool() {
    let data = std::fs::read(std::env::var("VMLINUXKIT_REAL_BZIMAGE").unwrap()).unwrap();
    let text =
        std::fs::read_to_string(std::env::var("VMLINUXKIT_REAL_BZIMAGE_FILE").unwrap()).unwrap();
    let report = vmlinuxkit::identify(&data);
    let s = report.x86.expect("setup header");
    let num = |s: &str| {
        let s = s.trim();
        s.strip_prefix("0x").map_or_else(
            || s.parse::<u64>().unwrap(),
            |h| u64::from_str_radix(h, 16).unwrap(),
        )
    };
    let after = |key: &str| -> &str {
        let at = text.find(key).unwrap_or_else(|| panic!("{key} in {text}")) + key.len();
        text[at..].split([',', ' ']).next().unwrap()
    };
    // version <string>, RO-rootFS
    let v = text
        .split_once("version ")
        .unwrap()
        .1
        .split_once(", RO-rootFS")
        .unwrap()
        .0;
    // file(1) stops reading the string at a limit of its own, so a longer string is compared by prefix.
    let ours = s.version_string.unwrap();
    assert!(ours.starts_with(v.as_bytes()), "{v}");
    if ours.len() > v.len() {
        eprintln!(
            "file(1) shortened the version string by {} bytes",
            ours.len() - v.len()
        );
    }
    let (major, minor) = after("protocol ").split_once('.').unwrap();
    assert_eq!(
        s.protocol,
        (u16::try_from(num(major)).unwrap() << 8) | u16::try_from(num(minor)).unwrap()
    );
    let sects = num(after("setup size 512*"));
    assert_eq!(
        u64::from(if s.setup_sects_raw == 0 {
            4
        } else {
            s.setup_sects_raw
        }),
        sects
    );
    assert_eq!(u64::from(s.syssize.unwrap()), num(after("syssize ")));
    // "from protected-mode code at offset 0x2cc 0x115d5e4 bytes ZST compressed"
    let tail = text.split_once("protected-mode code at offset ").unwrap().1;
    let mut w = tail.split_whitespace();
    assert_eq!(u64::from(s.payload_offset.unwrap()), num(w.next().unwrap()));
    assert_eq!(u64::from(s.payload_length.unwrap()), num(w.next().unwrap()));
    let p = report.payload.unwrap();
    let name = match p.format {
        vmlinuxkit::PayloadFormat::Compressed(c) => format!("{c:?}"),
        other => panic!("{other:?}"),
    };
    let tool = tail
        .split_once(" bytes ")
        .unwrap()
        .1
        .split_whitespace()
        .next()
        .unwrap();
    let want = match name.as_str() {
        "Zstd" => "ZST",
        "Xz" => "XZ",
        "Gzip" => "gzip",
        "Lz4" => "LZ4",
        "Bzip2" => "bzip2",
        "Lzma" => "LZMA",
        "Lzo" => "LZO",
        n => n,
    };
    assert_eq!(tool, want);
    if text.contains("handover offset ") {
        assert_eq!(
            u64::from(s.handover_offset.unwrap()),
            num(after("handover offset "))
        );
    }
}

/// A bzImage with the loader bytes `type_of_loader`, `ext_loader_ver` (0x226) and `ext_loader_type` (0x227).
fn with_loader(protocol: u16, t: u8, ver: u8, ext: u8) -> Vec<u8> {
    let mut img = Bz {
        protocol,
        loader: t,
        ..Bz::default()
    }
    .build();
    img[0x226] = ver;
    img[0x227] = ext;
    img
}

#[test]
fn x86_hdr_loader() {
    // The assigned ids, typed from the table in boot.rst (v6.12 and v6.18 agree); `T` is the high nibble.
    let assigned: [(u8, &str); 16] = [
        (0x0, "LILO"),
        (0x1, "Loadlin"),
        (0x2, "bootsect-loader"),
        (0x3, "Syslinux"),
        (0x4, "Etherboot/gPXE/iPXE"),
        (0x5, "ELILO"),
        (0x7, "GRUB"),
        (0x8, "U-Boot"),
        (0x9, "Xen"),
        (0xa, "Gujin"),
        (0xb, "Qemu"),
        (0xc, "Arcturus Networks uCbootloader"),
        (0xd, "kexec-tools"),
        (0x11, "Minimal Linux Bootloader"),
        (0x12, "OVMF UEFI virtualization stack"),
        (0x13, "barebox"),
    ];
    for (id, name) in assigned {
        // Ids up to 0xD are the high nibble; larger ids go through 0xE and `ext_loader_type = id - 0x10`.
        let img = if id <= 0xd {
            with_loader(0x020f, (id << 4) | 0x3, 0, 0)
        } else {
            with_loader(0x020f, 0xe3, 0, id - 0x10)
        };
        let l = parse(&img).boot_loader();
        assert_eq!(l.id, Some(u16::from(id)), "{name}");
        assert_eq!(l.name, Some(name));
        assert_eq!(l.version, Some(3));
        assert!(!l.undefined);
    }

    // The worked example in boot.rst: T = 0x15, V = 0x234 is 0xE4, ext_loader_type 0x05, ext_loader_ver 0x23.
    let l = parse(&with_loader(0x020f, 0xe4, 0x23, 0x05)).boot_loader();
    assert_eq!((l.raw, l.id, l.version), (0xe4, Some(0x15), Some(0x234)));
    assert_eq!(
        l.name, None,
        "0x15 is not assigned: the number is the report"
    );

    // Unassigned and reserved ids carry a number and no name; id 6 has no table entry, 0x10 is reserved.
    let l = parse(&with_loader(0x020f, 0x60, 0, 0)).boot_loader();
    assert_eq!((l.id, l.name), (Some(6), None));
    let l = parse(&with_loader(0x020f, 0xe0, 0, 0)).boot_loader();
    assert_eq!((l.id, l.name), (Some(0x10), None));
    let l = parse(&with_loader(0x020f, 0xe0, 0, 0xff)).boot_loader();
    assert_eq!(l.id, Some(0x10f));

    // At rest no boot loader has run: the build leaves 0 (header.S), which is not a statement that LILO loaded it.
    let l = parse(&with_loader(0x020f, 0x00, 0, 0)).boot_loader();
    assert!(l.is_unset() && !l.undefined);
    assert_eq!((l.raw, l.id, l.name, l.version), (0, None, None, None));
    let l = parse(common::leak(with_loader(0x0201, 0x00, 0, 0))).boot_loader();
    assert!(l.is_unset());
    // A loader that wrote a version (in either place) did write the field, so type 0 is LILO again.
    for (t, ext_ver, version) in [(0x01, 0, 0x1), (0x00, 0x1, 0x10)] {
        let l = parse(&with_loader(0x020f, t, ext_ver, 0)).boot_loader();
        assert!(!l.is_unset());
        assert_eq!(
            (l.id, l.name, l.version),
            (Some(0), Some("LILO"), Some(version))
        );
    }

    // 0xFF is "undefined", with no id and no version.
    let l = parse(&with_loader(0x020f, 0xff, 7, 7)).boot_loader();
    assert!(l.undefined);
    assert_eq!((l.id, l.name, l.version), (None, None, None));

    // ext_loader_ver widens the version for any loader, and ext_loader_type is ignored unless T is 0xE.
    let l = parse(&with_loader(0x020f, 0x75, 0x02, 0x13)).boot_loader();
    assert_eq!(
        (l.id, l.name, l.version),
        (Some(7), Some("GRUB"), Some(0x25))
    );

    // Before 2.02 there are no extended fields: the bytes there are not read, and an 0xE? id cannot be resolved.
    let img = with_loader(0x0201, 0xe4, 0x23, 0x05);
    let s = parse(&img);
    assert_eq!((s.ext_loader_ver, s.ext_loader_type), (None, None));
    let l = s.boot_loader();
    assert_eq!((l.id, l.version), (None, Some(4)));
    let s = parse(common::leak(with_loader(0x0202, 0xe4, 0x23, 0x05)));
    assert_eq!((s.ext_loader_ver, s.ext_loader_type), (Some(0x23), Some(5)));
}

/// An x86-64 bzImage with the EFI stub laid out the way `header.S` (v6.12, `CONFIG_EFI_MIXED`, and v6.18's
/// `.sbat`) lays it out: `MZ`, `e_lfanew` 0x40, a PE32+ optional header with six data directories, then
/// `.setup`, `.compat`, `.text`, `.data` and (when `sbat`) `.sbat`. The setup is 0x2000 bytes (15 sectors).
fn pe_bz(sbat: bool) -> Vec<u8> {
    let mut b = Bz {
        xloadflags: 0x0b,
        ..Bz::default()
    }
    .build();
    b.resize(0x2100, 0);
    let w16 = |b: &mut Vec<u8>, at: usize, v: u16| common::put(b, at, &v.to_le_bytes());
    let w32 = |b: &mut Vec<u8>, at: usize, v: u32| common::put(b, at, &v.to_le_bytes());
    common::put(&mut b, 0, b"MZ");
    common::put(&mut b, 0x38, b"\xb6\x82\x00\x00"); // LINUX_PE_MAGIC's place; not read
    w32(&mut b, 0x3c, 0x40);
    common::put(&mut b, 0x40, b"PE\0\0");
    w16(&mut b, 0x44, 0x8664); // Machine: AMD64
    w16(&mut b, 0x46, if sbat { 5 } else { 4 }); // NumberOfSections
    w16(&mut b, 0x54, 160); // SizeOfOptionalHeader
    w16(&mut b, 0x58, 0x20b); // PE32+
    w32(&mut b, 0x58 + 16, 0x2010); // AddressOfEntryPoint
    // Section table at 0x58 + 160. Each header: name, VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData.
    let mut at = 0x58 + 160;
    let mut section =
        |b: &mut Vec<u8>, name: &[u8], vs: u32, va: u32, raw: u32, ptr: u32, ch: u32| {
            common::put(b, at, name);
            w32(b, at + 8, vs);
            w32(b, at + 12, va);
            w32(b, at + 16, raw);
            w32(b, at + 20, ptr);
            w32(b, at + 36, ch);
            at += 40;
        };
    section(&mut b, b".setup", 0x800, 0x1000, 0x800, 0x1000, 0x4200_0040);
    section(&mut b, b".compat", 9, 0x1800, 9, 0x1800, 0x4200_0040);
    section(&mut b, b".text", 0x40, 0x2000, 0x40, 0x2000, 0x6000_0020);
    section(&mut b, b".data", 0x100, 0x2040, 0x8, 0x2040, 0xc000_0040);
    if sbat {
        section(&mut b, b".sbat", 3, 0x2048, 3, 0x2048, 0x4200_0040);
        common::put(&mut b, 0x2048, b"sb\n");
    }
    // The .compat payload: version 1, size 8, IA-32, entry point, then the sentinel.
    common::put(&mut b, 0x1800, &[1, 8, 0x4c, 0x01, 0x20, 0x20, 0, 0, 0]);
    b
}

#[test]
fn x86_pe() {
    use vmlinuxkit::PeImage;
    for sbat in [false, true] {
        let img = pe_bz(sbat);
        let pe = PeImage::parse(&img).unwrap();
        assert_eq!(
            (pe.pe_offset, pe.machine, pe.optional_magic),
            (0x40, 0x8664, 0x20b)
        );
        assert_eq!(pe.section_count, if sbat { 5 } else { 4 });
        assert_eq!(pe.entry_rva, 0x2010);
        // `name()` borrows each temporary section, so compare through owned copies.
        let owned: Vec<Vec<u8>> = pe.sections().map(|s| s.name().to_vec()).collect();
        let want: &[&[u8]] = if sbat {
            &[b".setup", b".compat", b".text", b".data", b".sbat"]
        } else {
            &[b".setup", b".compat", b".text", b".data"]
        };
        assert_eq!(owned.iter().map(Vec::as_slice).collect::<Vec<_>>(), want);

        let text = pe.section(b".text").unwrap();
        assert_eq!(
            (
                text.virtual_address,
                text.size_of_raw_data,
                text.pointer_to_raw_data
            ),
            (0x2000, 0x40, 0x2000)
        );
        assert_eq!(text.characteristics, 0x6000_0020);
        assert_eq!(text.raw_data(&img).unwrap().len(), 0x40);
        assert_eq!(pe.section(b".sbat").is_some(), sbat);
        if sbat {
            assert_eq!(
                pe.section(b".sbat").unwrap().raw_data(&img).unwrap(),
                b"sb\n"
            );
        }
        assert!(pe.section(b".nope").is_none());
        assert_eq!(pe.section_at(99), None);
        // The entry point is inside .text, at the same file offset because the stub maps RVA to file offset.
        assert_eq!(pe.entry_file_offset(), Some(0x2010));
        let compat: Vec<_> = pe.compat_entries().collect();
        assert_eq!(compat.len(), 1);
        assert_eq!((compat[0].machine, compat[0].entry_rva), (0x14c, 0x2020));

        // The setup header of the same file agrees: MZ is still an x86 kernel and the PE machine is x86-64.
        let r = vmlinuxkit::identify(&img);
        assert_eq!(r.kind, vmlinuxkit::Kind::X86Boot);
        let s = r.x86.unwrap();
        assert_eq!(r.efi_stub.unwrap().machine, 0x8664);
        assert!(s.xloadflags.unwrap().kernel_64);
        let h = s.efi_handover().unwrap();
        // handover_offset is 0x1000 in the fixture; xloadflags 0x0b sets bits 0, 1 and 3 but not bit 2.
        assert_eq!((h.entry_32, h.entry_64), (None, Some(0x1200)));
    }

    // Handover flags are independent.
    let mut img = pe_bz(false);
    img[0x236] = 0x04;
    let h = parse(&img).efi_handover().unwrap();
    assert_eq!((h.entry_32, h.entry_64), (Some(0x1000), None));
    img[0x236] = 0x0c;
    let h = parse(&img).efi_handover().unwrap();
    assert_eq!((h.entry_32, h.entry_64), (Some(0x1000), Some(0x1200)));
    img[0x236] = 0x01;
    assert_eq!(parse(&img).efi_handover(), None, "no handover flag");
    img[0x236] = 0x0c;
    img[0x264..0x268].fill(0);
    assert_eq!(parse(&img).efi_handover(), None, "handover_offset 0");
    img[0x206] = 0x0a; // protocol 2.10: no handover_offset yet
    img[0x207] = 0x02;
    assert_eq!(parse(&img).efi_handover(), None);

    // The entry RVA outside every section maps to nothing; so does one in a section cut off by the file end.
    let mut img = pe_bz(false);
    img[0x68..0x6c].copy_from_slice(&0x9000u32.to_le_bytes());
    assert_eq!(PeImage::parse(&img).unwrap().entry_file_offset(), None);
    img[0x68..0x6c].copy_from_slice(&0x203fu32.to_le_bytes());
    assert_eq!(
        PeImage::parse(&img).unwrap().entry_file_offset(),
        Some(0x203f)
    );
    img[0x68..0x6c].copy_from_slice(&0x2040u32.to_le_bytes());
    // 0x2040 is in .data (raw size 8), and its file offset is the same.
    assert_eq!(
        PeImage::parse(&img).unwrap().entry_file_offset(),
        Some(0x2040)
    );
}

#[test]
fn x86_pe_hostile() {
    use vmlinuxkit::PeImage;
    let good = pe_bz(true);
    assert!(PeImage::parse(&good).is_ok());
    let patch = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = good.clone();
        f(&mut b);
        PeImage::parse(common::leak(b)).map(|p| p.section_count)
    };
    assert_eq!(patch(&|b| b[0] = b'X'), Err(Error::BadMagic));
    assert_eq!(patch(&|b| b[0x40] = b'X'), Err(Error::BadMagic));
    assert_eq!(
        patch(&|b| b[0x58] = 0x0c),
        Err(Error::BadMagic),
        "optional magic"
    );
    // e_lfanew beyond the file, or so large that adding to it would overflow.
    for v in [0x2100u32, 0x20fe, u32::MAX, u32::MAX - 3] {
        assert_eq!(
            patch(&|b| b[0x3c..0x40].copy_from_slice(&v.to_le_bytes())),
            Err(Error::OutOfRange),
            "{v:#x}"
        );
    }
    // More than 96 sections is refused, as is a table that runs past the file.
    assert_eq!(patch(&|b| b[0x46] = 97), Err(Error::OutOfRange));
    assert_eq!(
        patch(&|b| b[0x46..0x48].copy_from_slice(&u16::MAX.to_le_bytes())),
        Err(Error::OutOfRange)
    );
    assert_eq!(patch(&|b| b[0x46] = 96), Ok(96));
    assert_eq!(
        patch(&|b| b.truncate(0x58 + 160 + 4 * 40 + 39)),
        Err(Error::OutOfRange)
    );
    // An optional header too small for the entry point, or longer than the file.
    assert_eq!(patch(&|b| b[0x54] = 19), Err(Error::OutOfRange));
    assert_eq!(
        patch(&|b| b[0x54..0x56].copy_from_slice(&u16::MAX.to_le_bytes())),
        Err(Error::OutOfRange)
    );
    // Every prefix of the image is handled without a panic, and a section whose raw data runs off the file
    // reports an error rather than a slice.
    for n in 0..good.len().min(0x300) {
        if let Ok(pe) = PeImage::parse(&good[..n]) {
            for s in pe.sections() {
                let _ = s.raw_data(&good[..n]);
            }
            let _ = pe.entry_file_offset();
            let _ = pe.compat_entries().count();
        }
    }
    let mut b = good.clone();
    b[0x58 + 160 + 40 * 2 + 16..0x58 + 160 + 40 * 2 + 20].copy_from_slice(&u32::MAX.to_le_bytes());
    b[0x58 + 160 + 40 * 2 + 20..0x58 + 160 + 40 * 2 + 24].copy_from_slice(&u32::MAX.to_le_bytes());
    let pe = PeImage::parse(&b).unwrap();
    assert_eq!(
        pe.section(b".text").unwrap().raw_data(&b),
        Err(Error::OutOfRange)
    );
    assert_eq!(pe.entry_file_offset(), None);

    // .compat: an unknown version or size ends the list instead of being guessed at; a missing sentinel is fine.
    let mut b = good.clone();
    b[0x1800] = 2;
    assert_eq!(PeImage::parse(&b).unwrap().compat_entries().count(), 0);
    let mut b = good.clone();
    b[0x1801] = 9;
    assert_eq!(PeImage::parse(&b).unwrap().compat_entries().count(), 0);
    let mut b = good.clone();
    b[0x1808] = 1; // a second entry that is cut off by the 9-byte section
    assert_eq!(PeImage::parse(&b).unwrap().compat_entries().count(), 1);
}

/// Appends a `kernel_info` at protected-mode offset `rel` (0x2000 is where the protected-mode code starts).
fn with_kernel_info(rel: u32, words: &[u32], var: &[u8]) -> Vec<u8> {
    let mut img = Bz::default().build();
    img[0x268..0x26c].copy_from_slice(&rel.to_le_bytes());
    let at = 0x2000 + rel as usize;
    let mut blob = b"LToP".to_vec();
    for w in words {
        blob.extend_from_slice(&w.to_le_bytes());
    }
    blob.extend_from_slice(var);
    if img.len() < at + blob.len() {
        img.resize(at + blob.len(), 0);
    }
    common::put(&mut img, at, &blob);
    img
}

#[test]
fn x86_kernel_info() {
    // size 16 (header, size, size_total, setup_type_max), size_total 16 + 12 bytes of variable data.
    let var = b"ABCD\x0c\0\0\0xyzw";
    let img = with_kernel_info(0x100, &[16, 28, 3], var);
    let k = parse(&img).kernel_info(&img).unwrap().unwrap();
    assert_eq!(k.offset, 0x2100);
    assert_eq!((k.size, k.size_total), (16, 28));
    assert_eq!(k.setup_type_max, Some(3));
    assert_eq!(k.variable, &var[..12]);

    // A smaller fixed part has no setup_type_max.
    let img = with_kernel_info(0x100, &[12, 12], b"");
    let k = parse(&img).kernel_info(&img).unwrap().unwrap();
    assert_eq!((k.size, k.size_total, k.setup_type_max), (12, 12, None));
    assert_eq!(k.variable, b"");

    // The offset is from the protected-mode start, which depends on setup_sects.
    let mut img = with_kernel_info(0x100, &[16, 16, 9], b"");
    img[0x1f1] = 14;
    img.copy_within(0x2100..0x2110, 0x1e00 + 0x100);
    let s = parse(&img);
    assert_eq!(s.kernel_info(&img).unwrap().unwrap().offset, 0x1e00 + 0x100);

    // Before protocol 2.15 there is no field, so nothing is read.
    let mut img = with_kernel_info(0x100, &[16, 16, 3], b"");
    img[0x206..0x208].copy_from_slice(&0x020eu16.to_le_bytes());
    assert_eq!(parse(&img).kernel_info(&img), Ok(None));

    // Hostile values: no magic, inconsistent sizes, and ranges that leave the file are errors, never reads.
    let img = with_kernel_info(0x100, &[16, 16, 3], b"");
    let mut bad = img.clone();
    bad[0x2100] = b'X';
    assert_eq!(parse(&bad).kernel_info(&bad), Err(Error::BadMagic));
    for words in [
        [11u32, 16, 0],    // size smaller than the three fixed words
        [16, 15, 0],       // size_total smaller than size
        [16, u32::MAX, 0], // size_total beyond the file
        [u32::MAX, u32::MAX, 0],
    ] {
        let img = with_kernel_info(0x100, &words, b"");
        assert_eq!(
            parse(&img).kernel_info(&img),
            Err(Error::OutOfRange),
            "{words:?}"
        );
    }
    for rel in [u32::MAX, 0x0fff_ffff, 0x10_0000] {
        let mut img = img.clone();
        img[0x268..0x26c].copy_from_slice(&rel.to_le_bytes());
        assert_eq!(
            parse(&img).kernel_info(&img),
            Err(Error::OutOfRange),
            "{rel:#x}"
        );
    }
    // A file that ends inside the fixed part.
    let short = &img[..0x2100 + 10];
    assert_eq!(parse(short).kernel_info(short), Err(Error::OutOfRange));
    // size_total reaching exactly the end is fine; one more byte is not.
    let img = with_kernel_info(0x100, &[16, 20, 3], b"abcd");
    assert!(parse(&img).kernel_info(&img).unwrap().is_some());
    let cut = &img[..img.len() - 1];
    assert_eq!(parse(cut).kernel_info(cut), Err(Error::OutOfRange));
}
