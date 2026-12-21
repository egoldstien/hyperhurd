//! Real kernels of the older generations (`ROADMAP.md` rows `ksymtab.layout`, `ksymtab.kcrctab`,
//! `kallsyms.addresses`, `kallsyms.layout-order`, `kallsyms.base-address`): 8-byte prel32 entries (v4.19 to
//! v5.3), 32-bit and arm64 base-relative tables, a raw image that stores its own base. Every test is ignored and
//! reads paths from environment variables; nothing here is committed. Payloads are inflated outside the crate.
//!
//! The ELF kernels use the `ksymtab_real_*` and `kallsyms_system_map` tests; what those do not state is the entry
//! layout, the entry size and the table encoding, which `real_generation_elf` asserts.

#![allow(clippy::type_complexity)]

use std::collections::{BTreeMap, BTreeSet};

use vmlinuxkit::{
    AddressEncoding, Endian, Kallsyms, KernelBase, KsymImage, Ksymtab, Layout, Mapping, Vmlinux,
};

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("set {name}"))
}

/// `(address, type letter, name)` of every `System.map` line.
fn map_lines(path: &str) -> Vec<(u64, u8, String)> {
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

/// `Module.symvers` `vmlinux` lines: name -> (crc, gpl, namespace).
fn symvers(path: &str) -> BTreeMap<String, (u32, bool, String)> {
    let text = std::fs::read_to_string(path).expect("read Module.symvers");
    let mut want = BTreeMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 4 || f[2] != "vmlinux" {
            continue;
        }
        let crc = u32::from_str_radix(f[0].trim_start_matches("0x"), 16).unwrap();
        let gpl = f[3] == "EXPORT_SYMBOL_GPL";
        let ns = f.get(4).copied().unwrap_or("").to_string();
        assert!(want.insert(f[1].to_string(), (crc, gpl, ns)).is_none());
    }
    want
}

/// What the generation looks like, from the environment: the entry layout and size, and the kallsyms encoding.
fn expect_ksymtab(k: &Ksymtab<'_>) {
    println!(
        "ksymtab: {:?}, entry {} bytes, {} exports, tables {:?}, crc {:?}",
        k.layout(),
        k.entry_size(),
        k.len(),
        k.tables(),
        k.crc_state()
    );
    if let Ok(want) = std::env::var("VMLINUXKIT_EXPECT_LAYOUT") {
        assert_eq!(format!("{:?}", k.layout()), want);
    }
    if let Ok(want) = std::env::var("VMLINUXKIT_EXPECT_ENTRY_SIZE") {
        assert_eq!(k.entry_size().to_string(), want);
    }
}

fn expect_kallsyms(k: &Kallsyms<'_>) {
    let e = k.evidence();
    println!("kallsyms: {} symbols, {e:?}", k.len());
    if let Ok(want) = std::env::var("VMLINUXKIT_EXPECT_ENCODING") {
        assert_eq!(format!("{:?}", e.encoding), want);
    }
    if let Ok(want) = std::env::var("VMLINUXKIT_EXPECT_ORDER") {
        assert_eq!(format!("{:?}", e.layout), want);
    }
}

/// Exports against the map (entry address, name, value) and, when given, `Module.symvers` (CRC, GPL, namespace).
fn check_exports(k: &Ksymtab<'_>, map: &[(u64, u8, String)], sv: Option<&str>) -> usize {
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
            !symbols.get(n).is_some_and(|a| a.contains(&e.value))
        })
        .count();
    assert_eq!(wrong, 0, "values that differ from the symbol of the name");
    if let Some(path) = sv {
        let want = symvers(path);
        let mut problems = Vec::new();
        let mut seen = BTreeSet::new();
        for e in k.exports() {
            let n = std::str::from_utf8(e.name).unwrap();
            seen.insert(n);
            let ns = e.namespace.map_or("", |n| std::str::from_utf8(n).unwrap());
            match want.get(n) {
                None => problems.push(format!("extra {n}")),
                Some((crc, gpl, wns)) => {
                    if e.crc != Some(*crc) {
                        problems.push(format!("{n}: crc {:x?} want {crc:#x}", e.crc));
                    }
                    if e.gpl_only != Some(*gpl) {
                        problems.push(format!("{n}: gpl {:?} want {gpl}", e.gpl_only));
                    }
                    if ns != wns {
                        problems.push(format!("{n}: namespace {ns:?} want {wns:?}"));
                    }
                }
            }
        }
        for n in want.keys().filter(|n| !seen.contains(n.as_str())) {
            problems.push(format!("missing {n}"));
        }
        println!(
            "{} exports, {} Module.symvers lines, {} problems",
            k.len(),
            want.len(),
            problems.len()
        );
        assert!(
            problems.is_empty(),
            "{:#?}",
            &problems[..problems.len().min(20)]
        );
    }
    got.len()
}

/// An ELF `vmlinux` of an older generation: the stripped-image search reads the layout, entry size and CRCs that
/// `Module.symvers` has, and kallsyms has the encoding and table order named in the environment. Set
/// `VMLINUXKIT_REAL_VMLINUX`, `_SYSTEM_MAP`, `_MODULE_SYMVERS` and any of `VMLINUXKIT_EXPECT_LAYOUT`,
/// `_ENTRY_SIZE`, `_ENCODING` and `_ORDER` (the `Debug` names).
#[test]
#[ignore = "ksymtab.layout, ksymtab.kcrctab, kallsyms.layout-order: set VMLINUXKIT_REAL_VMLINUX, _SYSTEM_MAP, _MODULE_SYMVERS"]
fn real_generation_elf() {
    let d = std::fs::read(var("VMLINUXKIT_REAL_VMLINUX")).unwrap();
    let map = map_lines(&var("VMLINUXKIT_REAL_SYSTEM_MAP"));
    let vm = Vmlinux::parse(&d).unwrap();
    let image = KsymImage::from_vmlinux(&d, &vm).unwrap();
    let k = Ksymtab::search(&image).unwrap();
    expect_ksymtab(&k);
    let n = check_exports(
        &k,
        &map,
        std::env::var("VMLINUXKIT_REAL_MODULE_SYMVERS")
            .ok()
            .as_deref(),
    );
    println!("{n} exports equal the map");
    let ks = Kallsyms::find(&d).unwrap();
    expect_kallsyms(&ks);
    assert_eq!(ks.text_address(), Some(sym(&map, "_text")));

    // The same kernel as a raw image (its first load segment): the table that stores its base is placed by it.
    let load = vm.load_segments().next().unwrap();
    let from = usize::try_from(load.offset).unwrap();
    let raw = &d[from..from + usize::try_from(load.filesz).unwrap()];
    let r = Kallsyms::find(raw).unwrap();
    println!("raw: {:?}", r.evidence());
    assert_eq!(r.evidence().mapping, Mapping::Stored);
    assert_eq!(r.text_address(), Some(sym(&map, "_text")));
    assert_eq!(r.len(), ks.len());
}

/// A raw image (an arm64 `Image`, or what a zImage inflates to): the table stores its base (`relative_base` or
/// absolute addresses), so no caller base is needed; kallsyms and the exports equal the map and `Module.symvers`.
/// `VMLINUXKIT_REAL_RAW`, `_RAW_BITS` (32 or 64), `_RAW_MACHINE` (an ELF `e_machine`), `_SYSTEM_MAP`, optionally
/// `_MODULE_SYMVERS`, and the `VMLINUXKIT_EXPECT_*` names of `real_generation_elf`.
#[test]
#[ignore = "kallsyms.base-address, kallsyms.addresses, kallsyms.layout-order, ksymtab.layout: set VMLINUXKIT_REAL_RAW, _RAW_BITS, _RAW_MACHINE, _SYSTEM_MAP"]
fn real_generation_raw() {
    let raw = std::fs::read(var("VMLINUXKIT_REAL_RAW")).unwrap();
    let bits: u8 = var("VMLINUXKIT_REAL_RAW_BITS").parse().unwrap();
    let machine: u16 = var("VMLINUXKIT_REAL_RAW_MACHINE").parse().unwrap();
    let endian = if std::env::var("VMLINUXKIT_REAL_RAW_ENDIAN").is_ok_and(|e| e == "big") {
        Endian::Big
    } else {
        Endian::Little
    };
    let map = map_lines(&var("VMLINUXKIT_REAL_SYSTEM_MAP"));
    let text = sym(&map, "_text");

    // The base comes from the table, with no help from the caller.
    let k = Kallsyms::find(&raw).unwrap();
    expect_kallsyms(&k);
    assert_eq!(k.evidence().mapping, Mapping::Stored);
    assert_eq!(
        k.evidence().relative_base.is_some(),
        k.evidence().encoding != AddressEncoding::Absolute
            && k.evidence().encoding != AddressEncoding::Absolute32
    );
    assert_eq!(k.text_address(), Some(text), "_text from the table");
    let b = KernelBase::find(&raw).expect("a base");
    println!("KernelBase {b:?}");
    assert_eq!(b.vaddr, text);

    // Every symbol: name and address; the type letter too, except where nm's letter is the map's.
    let mut want: Vec<(u64, String)> = map
        .iter()
        .filter(|(_, kind, n)| {
            !matches!(kind, b'u' | b'n' | b'A' | b'a')
                && !n.starts_with(".L")
                && !n.starts_with("L0")
                && !n.starts_with('$')
                && !n.contains("__crc_")
                // `scripts/kallsyms.c` v4.19.118, `special_prefixes`: the arm64 EFI stub namespace is not a symbol.
                && !n.starts_with("__efistub_")
        })
        .map(|(a, _, n)| (*a, n.clone()))
        .collect();
    let own = [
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
    if k.evidence().layout == Layout::AddressesFirst {
        want.retain(|(_, n)| !own.contains(&n.as_str()));
    }
    let mut got: Vec<(u64, String)> = k
        .symbols()
        .filter(|s| !s.name.to_string().starts_with(".L"))
        .map(|s| (s.address, s.name.to_string()))
        .collect();
    got.sort();
    want.sort();
    got.dedup();
    want.dedup();
    let missing: Vec<_> = want
        .iter()
        .filter(|s| got.binary_search(s).is_err())
        .take(5)
        .collect();
    let extra: Vec<_> = got
        .iter()
        .filter(|s| want.binary_search(s).is_err())
        .take(5)
        .collect();
    println!(
        "{} table symbols, {} map symbols; missing {missing:?}; extra {extra:?}",
        got.len(),
        want.len()
    );
    assert!(missing.is_empty() && extra.is_empty());

    let img = KsymImage::flat(
        &raw,
        text,
        sym(&map, "_end") - text,
        bits,
        endian,
        Some(machine),
    )
    .unwrap();
    let kt = Ksymtab::search(&img).unwrap();
    expect_ksymtab(&kt);
    let n = check_exports(
        &kt,
        &map,
        std::env::var("VMLINUXKIT_REAL_MODULE_SYMVERS")
            .ok()
            .as_deref(),
    );
    println!("{n} exports equal the map");
}

/// A relocatable kernel with its relocations unapplied: s390x 5.4.143 stores 0 in `kallsyms_relative_base` and in
/// every pointer of `__ksymtab` (the values are `R_390_64` entries of `.rela.dyn`, which the boot code applies), so
/// a raw image has no address to read. The search must say so, not return a table at made-up addresses.
/// `VMLINUXKIT_REAL_RAW` is the inflated kernel, `_RAW_BASE` its `_text`.
#[test]
#[ignore = "kallsyms.base-address, ksymtab.kcrctab: set VMLINUXKIT_REAL_RAW and VMLINUXKIT_REAL_RAW_BASE (s390x 5.4.143, unrelocated)"]
fn real_generation_unrelocated() {
    let raw = std::fs::read(var("VMLINUXKIT_REAL_RAW")).unwrap();
    let base =
        u64::from_str_radix(var("VMLINUXKIT_REAL_RAW_BASE").trim_start_matches("0x"), 16).unwrap();
    println!("{:?}", Kallsyms::find(&raw).err());
    println!("{:?}", Kallsyms::find_with_base(&raw, base).err());
    let img = KsymImage::flat(&raw, base, raw.len() as u64, 64, Endian::Big, Some(22)).unwrap();
    println!(
        "{:?}",
        Ksymtab::search(&img).map(|k| (k.layout(), k.len(), k.crc_state()))
    );
    assert!(matches!(
        Kallsyms::find(&raw),
        Err(vmlinuxkit::KallsymsError::NoAddresses { .. })
    ));
}
