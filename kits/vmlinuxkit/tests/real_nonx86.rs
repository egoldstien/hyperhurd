//! Real non-x86 kernels (inputs R3 and R5 of `ROADMAP.md`): an arm64 EFI zboot `vmlinuz` and the `Image` inside
//! it, a 32-bit ARM `zImage` and the kernel inside it, a RISC-V `Image.gz` and a `LoongArch` zboot, each with the
//! `System.map` of its build. Every test is
//! ignored and reads paths from environment variables; nothing here is committed. The payloads are inflated
//! outside the crate (the crate carries no decompressor, owner decision D2) and the results passed in.

#![allow(clippy::many_single_char_names, clippy::type_complexity)]

use std::collections::{BTreeMap, BTreeSet};

use vmlinuxkit::{
    AddressEncoding, Arch, ArmEra, BaseMethod, Compression, DEFAULT_BASES, Endian, GzipMember,
    Kallsyms, KernelBase, Kind, KsymImage, Ksymtab, LoongArchHeader, Mapping, PageSize,
    PayloadScan, Vmlinux, ZbootHeader, arm_inflated_size, crc32, find_banner, identify,
};

/// The labels of the tables themselves, which the generator leaves out of the table up to v6.3.
const OWN_LABELS: [&str; 9] = [
    "kallsyms_addresses",
    "kallsyms_offsets",
    "kallsyms_relative_base",
    "kallsyms_num_syms",
    "kallsyms_names",
    "kallsyms_markers",
    "kallsyms_token_table",
    "kallsyms_token_index",
    "kallsyms_seqs_of_names",
];

fn read(var: &str) -> Vec<u8> {
    let path = std::env::var_os(var).unwrap_or_else(|| panic!("set {var}"));
    std::fs::read(path).unwrap_or_else(|e| panic!("read {var}: {e}"))
}

/// `(address, type letter, name)` of every `System.map` line.
fn map_lines(var: &str) -> Vec<(u64, u8, String)> {
    let path = std::env::var_os(var).unwrap_or_else(|| panic!("set {var}"));
    let text = std::fs::read_to_string(path).expect("read System.map");
    text.lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let addr = u64::from_str_radix(f.next()?, 16).ok()?;
            let kind = f.next()?.bytes().next()?;
            Some((addr, kind, f.next()?.to_string()))
        })
        .collect()
}

fn sym(map: &[(u64, u8, String)], name: &str) -> u64 {
    map.iter()
        .find(|(_, _, n)| n == name)
        .unwrap_or_else(|| panic!("{name} in System.map"))
        .0
}

/// The kallsyms of a raw image, placed at `_text`, must equal `System.map` less what the generator drops
/// (types `u`, `n` and absolute symbols). Returns how many symbols matched.
fn check_against_map(image: &[u8], map: &[(u64, u8, String)]) -> usize {
    check_against_map_at(image, map, sym(map, "_text"), None)
}

/// As [`check_against_map`] with the address of the image's first byte. With `Some(must)` (a kernel built
/// without `KALLSYMS_ALL`, which drops data and the head code) the recovered set need not equal the map's: every
/// recovered symbol must still be a line of the map, and every line `must` accepts must be recovered.
fn check_against_map_at(
    image: &[u8],
    map: &[(u64, u8, String)],
    text: u64,
    must: Option<&dyn Fn(&(u64, u8, String)) -> bool>,
) -> usize {
    let mut all: Vec<(u64, u8, String)> = map
        .iter()
        .filter(|(_, k, _)| !matches!(k, b'u' | b'n' | b'A' | b'a'))
        .cloned()
        .collect();
    // Without a base the addresses of a v7.0 table are image offsets.
    // (A table of offsets from a stored `relative_base` that is zero in the file has no addresses without one.)
    match Kallsyms::find(image) {
        Ok(k) => println!("without a base: {:?}", k.evidence()),
        Err(e) => println!("without a base: {e:?}"),
    }
    let k = Kallsyms::find_with_base(image, text).expect("a table with a base");
    println!("{} symbols, {:?}", k.len(), k.evidence());
    let mut got: Vec<(u64, u8, String)> = k
        .symbols()
        .map(|s| (s.address, u8::try_from(s.kind).unwrap(), s.name.to_string()))
        .collect();
    got.sort();
    all.sort();
    let want: Vec<_> = all
        .iter()
        .filter(|s| must.is_none_or(|m| m(s)))
        .cloned()
        .collect();
    let missing: Vec<_> = want
        .iter()
        .filter(|s| got.binary_search(s).is_err())
        .take(5)
        .collect();
    let extra: Vec<_> = got
        .iter()
        .filter(|s| all.binary_search(s).is_err())
        .take(5)
        .collect();
    println!(
        "System.map {} lines, {} must be recovered; recovered {}; missing {missing:?}; extra {extra:?}",
        map.len(),
        want.len(),
        got.len()
    );
    assert!(missing.is_empty() && extra.is_empty());
    if must.is_none() {
        assert_eq!(got, all);
    }
    got.len()
}

/// The exports found in a raw image must be the `__ksymtab_*` symbols of the map: same entry address, same
/// name, and a value equal to the symbol of that name. Returns the count.
fn check_exports(image: &KsymImage<'_>, map: &[(u64, u8, String)]) -> usize {
    check_exports_zero(image, map, false)
}

/// As [`check_exports`]; with `unrelocated` a value that is zero in the file (as in the s390 kernels before v7.0) is
/// accepted, and counted and printed.
fn check_exports_zero(
    image: &KsymImage<'_>,
    map: &[(u64, u8, String)],
    unrelocated: bool,
) -> usize {
    let mut symbols: BTreeMap<&str, BTreeSet<u64>> = BTreeMap::new();
    for (a, _, n) in map {
        symbols.entry(n.as_str()).or_default().insert(*a);
    }
    let want: BTreeSet<(u64, &str)> = symbols
        .iter()
        .filter_map(|(n, a)| Some((n.strip_prefix("__ksymtab_")?, a)))
        .filter(|(n, _)| !n.is_empty())
        .flat_map(|(n, a)| a.iter().map(move |&a| (a, n)))
        .collect();
    let k = Ksymtab::search(image).expect("exports");
    println!(
        "{:?} {} exports, tables {:?}, crc {:?}",
        k.layout(),
        k.len(),
        k.tables(),
        k.crc_state()
    );
    let got: BTreeSet<(u64, &str)> = k
        .exports()
        .map(|e| (e.entry, std::str::from_utf8(e.name).unwrap()))
        .collect();
    assert_eq!(got.len(), k.len());
    assert_eq!(got.len(), want.len());
    assert!(got == want, "entry address and name sets differ");
    let wrong = k
        .exports()
        .filter(|e| {
            let n = std::str::from_utf8(e.name).unwrap();
            !(symbols.get(n).is_some_and(|a| a.contains(&e.value)) || unrelocated && e.value == 0)
        })
        .count();
    println!(
        "{} values are zero in the file",
        k.exports().filter(|e| e.value == 0).count()
    );
    assert_eq!(wrong, 0, "values that differ from the symbol of the name");
    let at = |n: &str| symbols.get(n).and_then(|a| a.iter().next().copied());
    assert_eq!(k.tables()[0].vaddr, at("__start___ksymtab").unwrap());
    got.len()
}

/// `VMLINUXKIT_REAL_ARM64_ZBOOT` (the EFI zboot `vmlinuz`), `VMLINUXKIT_REAL_ARM64_IMAGE` (the `Image` its gzip
/// payload inflates to, made with gzip or python outside the crate) and `VMLINUXKIT_REAL_ARM64_MAP`.
#[test]
#[ignore = "ident.real, vmlinux.base, kallsyms.* on arm64: set VMLINUXKIT_REAL_ARM64_ZBOOT, _IMAGE and _MAP"]
fn arm64_real() {
    let zboot = read("VMLINUXKIT_REAL_ARM64_ZBOOT");
    let image = read("VMLINUXKIT_REAL_ARM64_IMAGE");
    let map = map_lines("VMLINUXKIT_REAL_ARM64_MAP");

    // The EFI zboot wrapper.
    let r = identify(&zboot);
    assert_eq!(r.kind, Kind::Zboot);
    assert_eq!(r.issue, None);
    assert_eq!(
        (r.arch, r.bits, r.endian),
        (Some(Arch::Arm64), Some(64), Some(Endian::Little))
    );
    assert!(r.efi_stub.is_some());
    let z = ZbootHeader::parse(&zboot).expect("zboot header");
    assert_eq!(z.compression(), Some(Compression::Gzip));
    assert!(z.linux_pe_magic);
    let payload = z.payload(&zboot).expect("payload range");
    let member = GzipMember::parse(payload).expect("one gzip member exactly");
    // The caller inflated it; the stream's own trailer agrees with the result.
    assert!(member.trailer.verify(&image), "gzip CRC-32 and ISIZE");
    assert_eq!(
        z.uncompressed_size(&zboot),
        Ok(u32::try_from(image.len()).unwrap())
    );
    assert_eq!(
        r.payload.map(|p| (p.offset, p.length)),
        Some((
            payload.as_ptr() as usize - zboot.as_ptr() as usize,
            payload.len()
        ))
    );

    // The Image.
    let r = identify(&image);
    assert_eq!(r.kind, Kind::Arm64Image);
    assert_eq!(r.issue, None);
    assert_eq!(
        (r.arch, r.bits, r.endian),
        (Some(Arch::Arm64), Some(64), Some(Endian::Little))
    );
    let h = r.arm64.expect("arm64 header");
    assert_eq!(h.page_size, PageSize::K4);
    assert!(!h.big_endian);
    let text = sym(&map, "_text");
    let end = sym(&map, "_end");
    assert_eq!(h.image_size, end - text, "image_size is _end - _text");
    assert_eq!(h.text_offset, 0);
    assert_eq!(h.image_size, image.len() as u64);
    assert!(h.efi_image(&image).expect("pe").is_some());

    // vmlinux.base: a v7 raw image stores no base; the documented default is the one the map has.
    assert_eq!(KernelBase::find(&image), None);
    let want = DEFAULT_BASES
        .iter()
        .find(|d| d.arch == Arch::Arm64 && d.since == Some((6, 5)) && d.until.is_none())
        .expect("the v6.5 arm64 default");
    assert_eq!(want.vaddr, text);

    // kallsyms against the map.
    let n = check_against_map(&image, &map);
    println!("{n} symbols equal System.map");
    let flat = KsymImage::flat(&image, text, h.image_size, 64, Endian::Little, Some(183)).unwrap();
    println!("{} exports equal the map", check_exports(&flat, &map));
    let k = Kallsyms::find(&image).unwrap();
    assert_eq!(k.evidence().mapping, Mapping::ImageRelative);
    assert_eq!(k.evidence().endian, Endian::Little);
    assert_eq!(k.evidence().pointer_bytes, 8);
    assert_eq!(KernelBase::from_symbols(&k), None);
    let b = find_banner(&image).expect("banner");
    println!("{}", String::from_utf8_lossy(b.release));
    assert_eq!(
        b.release,
        "7.3.9-0-virt".as_bytes(),
        "release of the Alpine aarch64 virt kernel"
    );
}

/// `VMLINUXKIT_REAL_ARM_ZIMAGE`, `VMLINUXKIT_REAL_ARM_IMAGE` (the kernel its gzip stream inflates to) and
/// `VMLINUXKIT_REAL_ARM_MAP`.
#[test]
#[ignore = "ident.real, arm.zimage.*, kallsyms.* on 32-bit ARM: set VMLINUXKIT_REAL_ARM_ZIMAGE, _IMAGE and _MAP"]
fn arm_zimage_real() {
    let z = read("VMLINUXKIT_REAL_ARM_ZIMAGE");
    let image = read("VMLINUXKIT_REAL_ARM_IMAGE");
    let map = map_lines("VMLINUXKIT_REAL_ARM_MAP");

    let r = identify(&z);
    assert_eq!(r.kind, Kind::ArmZImage);
    assert_eq!(r.issue, None);
    assert_eq!(
        (r.arch, r.bits, r.endian),
        (Some(Arch::Arm), Some(32), Some(Endian::Little))
    );
    let h = r.arm_zimage.expect("zImage header");
    assert!(h.endian_flag_ok && h.marker_ok && !h.be8);
    assert_eq!(h.start, 0);
    assert_eq!(
        h.size(),
        Some(u32::try_from(z.len()).unwrap()),
        "end - start is the file size"
    );
    assert_eq!(h.appended_dtb(&z), Ok(None));
    let pe = vmlinuxkit::ArmZImage::efi_image(&z)
        .expect("pe")
        .expect("an EFI stub");
    assert!(pe.sections().count() >= 2);
    assert_eq!(h.era(), ArmEra::From4_15);

    // The compressed kernel: the gzip candidate whose trailer is the inflated kernel's CRC and size.
    let mut trailer = crc32(&image).to_le_bytes().to_vec();
    trailer.extend_from_slice(&u32::try_from(image.len()).unwrap().to_le_bytes());
    let at = z
        .windows(8)
        .position(|w| w == trailer)
        .expect("trailer in the zImage");
    let found: Vec<_> = PayloadScan::new(&z)
        .filter(|c| c.format == Compression::Gzip && c.header_ok == Some(true) && c.offset < at)
        .collect();
    println!("gzip candidates: {found:?}, stream ends at {}", at + 8);
    assert_eq!(found.len(), 1, "one gzip stream in the zImage");
    let stream = &z[found[0].offset..at + 8];
    let member = GzipMember::parse(stream).expect("one member");
    assert!(member.trailer.verify(&image));
    assert_eq!(
        arm_inflated_size(stream),
        Ok(u32::try_from(image.len()).unwrap())
    );
    assert!(
        at + 8 < z.len(),
        "the stream does not end at the end of the file"
    );

    // The inflated kernel.
    let r = identify(&image);
    println!("inflated kernel is {:?}", r.kind);
    let text = sym(&map, "_text");
    assert_eq!(text, 0x8000_8000);
    assert!(
        image.len() as u64 <= sym(&map, "_end") - text,
        "the file is _text to _edata, bss follows"
    );
    // The table stores absolute addresses (no CONFIG_KALLSYMS_BASE_RELATIVE on this build), so a raw image
    // carries its own base.
    let b = KernelBase::find(&image).expect("a stored base");
    assert_eq!(
        (b.vaddr, b.bits, b.method),
        (text, 32, BaseMethod::SymbolText)
    );
    let n = check_against_map(&image, &map);
    println!("{n} symbols equal System.map");
    let flat = KsymImage::flat(
        &image,
        text,
        sym(&map, "_end") - text,
        32,
        Endian::Little,
        Some(40),
    )
    .unwrap();
    println!("{} exports equal the map", check_exports(&flat, &map));
    let k = Kallsyms::find(&image).unwrap();
    assert_eq!(k.evidence().mapping, Mapping::Stored);
    assert_eq!(k.evidence().encoding, AddressEncoding::Absolute32);
    assert_eq!(k.evidence().endian, Endian::Little);
    assert_eq!(k.evidence().pointer_bytes, 4);
    let b = find_banner(&image).expect("banner");
    assert_eq!(b.release, "7.3.9-0-lts".as_bytes());
}

/// `VMLINUXKIT_REAL_RISCV_GZ` (the `Image.gz`, a gzip file Alpine calls `vmlinuz-lts`), `VMLINUXKIT_REAL_RISCV_IMAGE`
/// (what gzip makes of it) and `VMLINUXKIT_REAL_RISCV_MAP`. The kernel is built without `KALLSYMS_ALL`.
#[test]
#[ignore = "ident.real, kallsyms.* on RISC-V: set VMLINUXKIT_REAL_RISCV_GZ, _IMAGE and _MAP"]
fn riscv_real() {
    let gz = read("VMLINUXKIT_REAL_RISCV_GZ");
    let image = read("VMLINUXKIT_REAL_RISCV_IMAGE");
    let map = map_lines("VMLINUXKIT_REAL_RISCV_MAP");
    let r = identify(&gz);
    assert_eq!(r.kind, Kind::Compressed(Compression::Gzip));
    let member = GzipMember::parse(&gz).expect("one member");
    assert!(member.trailer.verify(&image));

    let r = identify(&image);
    assert_eq!(r.kind, Kind::RiscvImage);
    assert_eq!(r.issue, None);
    assert_eq!(
        (r.arch, r.bits, r.endian),
        (Some(Arch::RiscV), Some(64), Some(Endian::Little))
    );
    let h = r.riscv.expect("riscv header");
    println!("{h:?}");
    let start = sym(&map, "_start");
    let text = sym(&map, "_text");
    assert_eq!(
        h.image_size,
        sym(&map, "_end") - start,
        "image_size is _end - _start"
    );
    assert!(h.image_size > image.len() as u64);
    assert_eq!(h.text_offset, 0x20_0000);
    assert_eq!(text - start, 0x2000);

    // A v7.0 table has no base: its addresses are offsets from the first byte, which is `_start` here.
    let k = Kallsyms::find(&image).unwrap();
    assert_eq!(k.evidence().mapping, Mapping::ImageRelative);
    assert_eq!(k.text_address(), Some(text - start));
    assert_eq!(KernelBase::find(&image), None);
    let (stext, etext) = (sym(&map, "_stext"), sym(&map, "_etext"));
    let (sinit, einit) = (sym(&map, "_sinittext"), sym(&map, "_einittext"));
    let in_text = |s: &(u64, u8, String)| {
        b"TtWw".contains(&s.1) && ((stext..etext).contains(&s.0) || (sinit..einit).contains(&s.0))
    };
    let n = check_against_map_at(&image, &map, start, Some(&in_text));
    println!("{n} text symbols equal System.map");
    // The exports are absolute (riscv does not select place-relative export entries): they need the caller's
    // base, which the image does not state.
    let flat = KsymImage::flat(
        &image,
        start,
        sym(&map, "_end") - start,
        64,
        Endian::Little,
        Some(243),
    )
    .unwrap();
    println!("{} exports equal the map", check_exports(&flat, &map));
    let wrong = KsymImage::flat(&image, 0, 0, 64, Endian::Little, Some(243)).unwrap();
    assert!(
        Ksymtab::search(&wrong).is_err(),
        "no base, no absolute exports"
    );
}

/// `VMLINUXKIT_REAL_LOONGARCH_ZBOOT` (the EFI zboot `vmlinuz`), `VMLINUXKIT_REAL_LOONGARCH_IMAGE` (its gzip
/// payload inflated outside the crate) and `VMLINUXKIT_REAL_LOONGARCH_MAP`.
#[test]
#[ignore = "ident.zboot, loongarch.header, kallsyms.* on LoongArch: set VMLINUXKIT_REAL_LOONGARCH_ZBOOT, _IMAGE and _MAP"]
fn loongarch_real() {
    let zboot = read("VMLINUXKIT_REAL_LOONGARCH_ZBOOT");
    let image = read("VMLINUXKIT_REAL_LOONGARCH_IMAGE");
    let map = map_lines("VMLINUXKIT_REAL_LOONGARCH_MAP");

    let r = identify(&zboot);
    assert_eq!(r.kind, Kind::Zboot);
    assert_eq!(r.issue, None);
    assert_eq!(
        (r.arch, r.bits, r.endian),
        (Some(Arch::LoongArch), Some(64), Some(Endian::Little))
    );
    let z = ZbootHeader::parse(&zboot).expect("zboot header");
    assert_eq!(z.compression(), Some(Compression::Gzip));
    assert!(z.linux_pe_magic);
    let member = GzipMember::parse(z.payload(&zboot).unwrap()).expect("one member");
    assert!(member.trailer.verify(&image));
    assert_eq!(
        z.uncompressed_size(&zboot),
        Ok(u32::try_from(image.len()).unwrap())
    );

    // The inflated Image is a PE image with the LoongArch header words.
    let r = identify(&image);
    assert_eq!(r.kind, Kind::Pe);
    assert_eq!(r.arch, Some(Arch::LoongArch));
    let h = LoongArchHeader::parse(&image).expect("LoongArch header");
    println!("{h:?}");
    let text = sym(&map, "_text");
    assert_eq!(
        h.image_size,
        sym(&map, "_end") - text,
        "effective size is _end - _text"
    );
    assert_eq!(h.load_offset, text & 0xffff_ffff_ffff);

    // The tables of a v7.0 kernel are place-relative; the image's first byte is `_text`.
    let k = Kallsyms::find(&image).unwrap();
    assert_eq!(k.evidence().mapping, Mapping::ImageRelative);
    assert_eq!(k.text_address(), Some(0));
    assert_eq!(KernelBase::find(&image), None);
    let n = check_against_map(&image, &map);
    println!("{n} symbols equal System.map");
    let flat = KsymImage::flat(&image, text, h.image_size, 64, Endian::Little, Some(258)).unwrap();
    println!("{} exports equal the map", check_exports(&flat, &map));
}

/// The recovered exports against the build's `Module.symvers` (`vmlinux` lines: name, CRC, GPL flag, namespace).
/// Returns how many lines matched; every difference is listed.
fn check_symvers(image: &KsymImage<'_>, var: &str) -> usize {
    let path = std::env::var_os(var).unwrap_or_else(|| panic!("set {var}"));
    let text = std::fs::read_to_string(path).expect("read Module.symvers");
    let mut want: BTreeMap<&str, (u32, bool, &str)> = BTreeMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 4 || f[2] != "vmlinux" {
            continue;
        }
        let crc = u32::from_str_radix(f[0].trim_start_matches("0x"), 16).unwrap();
        let gpl = match f[3] {
            "EXPORT_SYMBOL" => false,
            "EXPORT_SYMBOL_GPL" => true,
            other => panic!("unknown export type {other}"),
        };
        assert!(
            want.insert(f[1], (crc, gpl, f.get(4).copied().unwrap_or("")))
                .is_none(),
            "{line}"
        );
    }
    let k = Ksymtab::search(image).expect("exports");
    println!("crc {:?}", k.crc_state());
    let mut got: BTreeMap<&str, (Option<u32>, Option<bool>, &str)> = BTreeMap::new();
    for e in k.exports() {
        let name = std::str::from_utf8(e.name).unwrap();
        let ns = e.namespace.map_or("", |n| std::str::from_utf8(n).unwrap());
        assert!(
            got.insert(name, (e.crc, e.gpl_only, ns)).is_none(),
            "{name} twice"
        );
    }
    let mut problems: Vec<String> = Vec::new();
    for (n, w) in &want {
        match got.get(n) {
            None => problems.push(format!("missing {n}")),
            Some((crc, gpl, ns)) => {
                if *crc != Some(w.0) || *gpl != Some(w.1) || *ns != w.2 {
                    problems.push(format!("{n}: got {crc:x?} {gpl:?} {ns:?}, want {w:x?}"));
                }
            }
        }
    }
    for n in got.keys().filter(|n| !want.contains_key(*n)) {
        problems.push(format!("extra {n}"));
    }
    println!(
        "{} exports, {} Module.symvers lines, {} problems",
        got.len(),
        want.len(),
        problems.len()
    );
    assert!(
        problems.is_empty(),
        "first 20: {:#?}",
        &problems[..problems.len().min(20)]
    );
    want.len()
}

/// Alpine 7.3.10 s390x (big-endian, 64-bit): `VMLINUXKIT_REAL_S390X_IMAGE` is the kernel the gzip stream of the
/// `vmlinuz-lts` inflates to (a flat image loaded at `_text`), `_MAP` its `System.map`, `_SYMVERS` the
/// `Module.symvers` of the `-dev` package and `_RELEASE` the release string (`7.3.10-0-lts`).
#[test]
#[ignore = "kallsyms.endian-width, kallsyms.system-map, ksymtab.layout, ksymtab.kcrctab on s390x: set VMLINUXKIT_REAL_S390X_IMAGE, _MAP and _SYMVERS"]
fn s390x_real() {
    let image = read("VMLINUXKIT_REAL_S390X_IMAGE");
    let map = map_lines("VMLINUXKIT_REAL_S390X_MAP");
    let text = sym(&map, "_text");
    let k = Kallsyms::find_with_base(&image, text).expect("a table");
    println!("{} symbols, {:?}", k.len(), k.evidence());
    assert_eq!(k.evidence().endian, Endian::Big);
    // v7.0 on the table is place-relative; before, offsets from `kallsyms_relative_base`, which the s390 kernels read
    // store as zero in the file (the caller's base stands in for it).
    if map.iter().any(|(_, _, n)| n == "kallsyms_relative_base") {
        assert_eq!(k.evidence().encoding, AddressEncoding::BaseRelative);
        assert_eq!(k.evidence().mapping, Mapping::CallerBase);
        assert_eq!(k.evidence().relative_base, Some(0));
        assert_eq!(k.evidence().pointer_bytes, 8);
    } else {
        // A raw place-relative table cannot tell 4 from 8 byte pointers; the caller's width decides.
        assert_eq!(k.evidence().encoding, AddressEncoding::PlaceRelative);
    }
    // Up to v6.3 the generator leaves the tables' own labels out of the table (`is_ignored_symbol`, docs/sources.md).
    let own = OWN_LABELS;
    let table_map: Vec<_> = if map.iter().any(|(_, _, n)| n == "kallsyms_relative_base") {
        map.iter()
            .filter(|(_, _, n)| !own.contains(&n.as_str()))
            .cloned()
            .collect()
    } else {
        map.clone()
    };
    let n = check_against_map_at(&image, &table_map, text, None);
    println!("{n} symbols equal System.map");
    let flat = KsymImage::flat(
        &image,
        text,
        sym(&map, "_end") - text,
        64,
        Endian::Big,
        Some(22),
    )
    .unwrap();
    // The s390 kernels before v7.0 hold zero in the value of some `__ksymtab` entries.
    let unrelocated = map.iter().any(|(_, _, n)| n == "kallsyms_relative_base");
    println!(
        "{} exports equal the map",
        check_exports_zero(&flat, &map, unrelocated)
    );
    println!(
        "{} exports equal Module.symvers",
        check_symvers(&flat, "VMLINUXKIT_REAL_S390X_SYMVERS")
    );
    let b = find_banner(&image).expect("banner");
    let release =
        std::env::var("VMLINUXKIT_REAL_S390X_RELEASE").expect("set VMLINUXKIT_REAL_S390X_RELEASE");
    assert_eq!(b.release, release.as_bytes());
}

/// Debian 10 (buster) `4.19.0-21-4kc-malta`, MIPS32 big-endian, from the `linux-image` package (`boot/vmlinux-*`,
/// an ELF file, and `boot/System.map-*`) and the `linux-headers` package (`Module.symvers`):
/// `VMLINUXKIT_REAL_MIPS_VMLINUX`, `_MAP` and `_SYMVERS`. Built without `KALLSYMS_ALL`, so the table holds the text
/// symbols of the map and nothing else.
#[test]
#[ignore = "ident.real, kallsyms.endian-width, kallsyms.system-map, ksymtab.*: set VMLINUXKIT_REAL_MIPS_VMLINUX, _MAP and _SYMVERS"]
fn mips_be_real() {
    let elf = read("VMLINUXKIT_REAL_MIPS_VMLINUX");
    let map = map_lines("VMLINUXKIT_REAL_MIPS_MAP");
    let r = identify(&elf);
    assert_eq!(r.kind, Kind::Elf);
    assert_eq!((r.bits, r.endian), (Some(32), Some(Endian::Big)));
    let k = Kallsyms::find(&elf).expect("a table");
    println!("{} symbols, {:?}", k.len(), k.evidence());
    assert_eq!(k.evidence().endian, Endian::Big);
    assert_eq!(k.evidence().pointer_bytes, 4);
    assert_eq!(k.evidence().encoding, AddressEncoding::BaseRelative);
    // The first symbol is `_stext`, 0x400 bytes above the stored `relative_base`, which is `_text`.
    assert_eq!(k.evidence().relative_base, Some(sym(&map, "_text")));
    assert_eq!(k.symbol(0).unwrap().address, sym(&map, "_stext"));
    let (stext, etext) = (sym(&map, "_stext"), sym(&map, "_etext"));
    let (sinit, einit) = (sym(&map, "_sinittext"), sym(&map, "_einittext"));
    let in_text = |s: &(u64, u8, String)| {
        b"TtWw".contains(&s.1) && ((stext..etext).contains(&s.0) || (sinit..einit).contains(&s.0))
    };
    // Up to v6.3 the generator leaves the tables' own labels out of the table.
    let table_map: Vec<_> = map
        .iter()
        .filter(|(_, _, n)| !OWN_LABELS.contains(&n.as_str()))
        .cloned()
        .collect();
    let n = check_against_map_at(&elf, &table_map, sym(&map, "_text"), Some(&in_text));
    println!("{n} text symbols equal System.map");
    let vm = Vmlinux::parse(&elf).unwrap();
    let image = KsymImage::from_vmlinux(&elf, &vm).unwrap();
    println!("{} exports equal the map", check_exports(&image, &map));
    println!(
        "{} exports equal Module.symvers",
        check_symvers(&image, "VMLINUXKIT_REAL_MIPS_SYMVERS")
    );
    let b = find_banner(&elf).expect("banner");
    assert_eq!(b.release, "4.19.0-21-4kc-malta".as_bytes());
}
