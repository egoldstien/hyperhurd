//! Tests for the `kallsyms` rows of `ROADMAP.md`. The images come from `tests/common/kallsyms.rs`, an
//! emitter written from the descriptions, never from the search code. The ignored tests at the end read a
//! real `vmlinux` and, where there is one, the `System.map` of its build.

#[path = "common/kallsyms.rs"]
mod emit;

use emit::{Built, Encoding, Order, Spec, Sym, build, symbols, symbols_for};
use std::collections::BTreeMap;
use vmlinuxkit::AddressEncoding as E;
use vmlinuxkit::{
    AddressEncoding, Endian, Kallsyms, KallsymsError, Layout, MIN_SYMBOLS, Mapping, SeqsCheck,
    identify,
};

fn found(b: &Built) -> Kallsyms<'_> {
    Kallsyms::find(&b.image).expect("a table")
}

fn listed(k: &Kallsyms<'_>) -> Vec<Sym> {
    k.symbols()
        .map(|s| Sym {
            addr: s.address,
            kind: u8::try_from(s.kind).unwrap(),
            name: s.name.to_string(),
        })
        .collect()
}

fn v7() -> Built {
    let spec = Spec::v7();
    build(&spec, &symbols_for(&spec))
}

/// Every layout variant the descriptions give, with a name for the failure message.
#[allow(clippy::too_many_lines)]
fn variants() -> Vec<(&'static str, Spec, AddressEncoding)> {
    let v7 = Spec::v7();
    // v6.4 to v6.19 and before: `.balign 8` on 64-bit.
    let v6 = Spec { align: 8, ..v7 };
    let old = Spec {
        order: Order::AddressesFirst,
        ..v6
    };
    let v32 = Spec {
        pointer: 4,
        align: 4,
        base: 0xc100_0000,
        ..v6
    };
    let based = |s: Spec| Spec {
        encoding: Encoding::BaseRelative,
        ..s
    };
    let percpu = |s: Spec| Spec {
        encoding: Encoding::Percpu,
        ..s
    };
    let absolute = |s: Spec| Spec {
        encoding: Encoding::Absolute,
        ..s
    };
    vec![
        ("v7.0 64-bit", v7, E::PlaceRelative),
        (
            "v7.0 32-bit relocatable",
            Spec {
                pointer: 4,
                base: 0xc100_0000,
                ..v7
            },
            E::PlaceRelative,
        ),
        (
            "v7.0 32-bit fixed",
            Spec {
                pointer: 4,
                base: 0xc100_0000,
                encoding: Encoding::Absolute32,
                ..v7
            },
            E::Absolute32,
        ),
        ("v6.15", based(v6), E::BaseRelative),
        ("v6.4 per-CPU", percpu(v6), E::BaseRelativePercpu),
        ("v6.4 absolute", absolute(v6), E::Absolute),
        ("v6.2 base", based(old), E::BaseRelative),
        ("v6.2 per-CPU", percpu(old), E::BaseRelativePercpu),
        (
            "v4.20 per-CPU",
            Spec {
                seqs: false,
                ..percpu(old)
            },
            E::BaseRelativePercpu,
        ),
        (
            "v4.20 base",
            Spec {
                seqs: false,
                ..based(old)
            },
            E::BaseRelative,
        ),
        (
            "v4.20 absolute",
            Spec {
                seqs: false,
                ..absolute(old)
            },
            E::Absolute,
        ),
        (
            "v4.5 to v4.19, pointer-width count and markers",
            Spec {
                seqs: false,
                count: 8,
                ..absolute(old)
            },
            E::Absolute,
        ),
        (
            "v4.6 base, pointer-width count",
            Spec {
                seqs: false,
                count: 8,
                ..based(old)
            },
            E::BaseRelative,
        ),
        ("v6.15 32-bit", based(v32), E::BaseRelative),
        (
            "v4.20 32-bit ARM `.align 4`",
            Spec {
                order: Order::AddressesFirst,
                seqs: false,
                align: 16,
                ..based(v32)
            },
            E::BaseRelative,
        ),
        // Up to v4.20 the generator writes `.align 8`: 256 bytes on arm64, PowerPC, MIPS and RISC-V.
        (
            "v4.20 arm64 `.align 8`",
            Spec {
                seqs: false,
                align: 256,
                ..based(old)
            },
            E::BaseRelative,
        ),
        (
            "v4.5 to v4.19 arm64 `.align 8`",
            Spec {
                seqs: false,
                align: 256,
                count: 8,
                ..absolute(old)
            },
            E::Absolute,
        ),
        (
            "v6.15 big-endian 64-bit",
            Spec {
                big_endian: true,
                ..based(v6)
            },
            E::BaseRelative,
        ),
        (
            "v4.20 big-endian 32-bit",
            Spec {
                order: Order::AddressesFirst,
                seqs: false,
                big_endian: true,
                ..absolute(v32)
            },
            E::Absolute,
        ),
    ]
}

fn check(name: &str, b: &Built, k: &Kallsyms<'_>) {
    let t = k.table_offsets();
    assert_eq!(t.num_syms, b.num_syms, "{name}: num_syms");
    assert_eq!(t.names, b.names, "{name}: names");
    assert_eq!(t.markers, b.markers, "{name}: markers");
    assert_eq!(t.token_table, b.token_table, "{name}: token_table");
    assert_eq!(t.token_index, b.token_index, "{name}: token_index");
    assert_eq!(t.addresses, b.addresses, "{name}: addresses");
    assert_eq!(t.relative_base, b.relative_base, "{name}: relative_base");
    assert_eq!(t.seqs_of_names, b.seqs, "{name}: seqs_of_names");
    assert_eq!(listed(k), b.syms, "{name}: symbols");
}

#[test]
fn kallsyms_synthetic() {
    for (name, spec, encoding) in variants() {
        for elf in [true, false] {
            let spec = Spec { elf, ..spec };
            let b = build(&spec, &symbols_for(&spec));
            let name = format!("{name} (elf {elf})");
            // A raw image with place-relative entries needs the base from the caller.
            let k = if elf {
                Kallsyms::find(&b.image)
            } else {
                Kallsyms::find_with_base(&b.image, spec.base)
            };
            let k = k.unwrap_or_else(|e| panic!("{name}: {e}"));
            check(&name, &b, &k);
            let ev = k.evidence();
            assert_eq!(ev.encoding, encoding, "{name}");
            assert_eq!(
                ev.pointer_bytes,
                u8::try_from(spec.pointer).unwrap(),
                "{name}"
            );
        }
    }
}

#[test]
fn kallsyms_token_index() {
    let b = v7();
    assert_eq!(found(&b).table_offsets().token_index, b.token_index);
    // Not starting at 0, or not increasing, is not an index.
    for (at, byte) in [(b.token_index, 1), (b.token_index + 2 * 200 + 1, 0)] {
        let mut image = b.image.clone();
        image[at] = byte;
        assert_eq!(
            Kallsyms::find(&image).unwrap_err(),
            KallsymsError::NoTokenTable
        );
    }
}

#[test]
fn kallsyms_token_table() {
    let b = v7();
    let k = found(&b);
    assert_eq!(k.table_offsets().token_table, b.token_table);
    // A character that stands alone stands for itself.
    assert_eq!(k.token(b'T'), b"T");
    let mut at = b.token_table;
    for code in 0..=255u8 {
        let end = at + b.image[at..].iter().position(|&c| c == 0).unwrap();
        assert_eq!(k.token(code), &b.image[at..end], "token {code}");
        at = end + 1;
    }
    // A string cut short no longer matches the index.
    let t = (b.token_table..b.token_index)
        .find(|&i| b.image[i] != 0 && b.image[i + 1] != 0)
        .unwrap();
    let mut image = b.image.clone();
    image[t + 1] = 0;
    assert_eq!(
        Kallsyms::find(&image).unwrap_err(),
        KallsymsError::NoTokenTable
    );
    // A single-character token that is not its own code.
    let mut at = b.token_table;
    for _ in 0..b'T' {
        at += b.image[at..].iter().position(|&c| c == 0).unwrap() + 1;
    }
    let mut image = b.image.clone();
    image[at] = b'U';
    assert_eq!(
        Kallsyms::find(&image).unwrap_err(),
        KallsymsError::NoTokenTable
    );
}

#[test]
fn kallsyms_names() {
    let b = v7();
    let k = found(&b);
    // The emitter's long names need the two-byte length.
    assert!(b.records.iter().any(|&r| b.image[r] & 0x80 != 0));
    assert!(b.syms.iter().any(|s| s.name.len() > 300));
    assert_eq!(listed(&k), b.syms);
    assert_eq!(
        k.symbol(k.len() - 1).unwrap().name.to_string(),
        "some_data_19"
    );
    assert!(k.symbol(k.len()).is_none());
    // A length that runs on, or a type that is no letter, breaks the walk.
    for (at, byte) in [(b.records[300], 0x7f), (b.records[300] + 1, b'7')] {
        let mut image = b.image.clone();
        image[at] = byte;
        assert_eq!(Kallsyms::find(&image).unwrap_err(), KallsymsError::NoNames);
    }
}

#[test]
fn kallsyms_markers() {
    let b = v7();
    assert_eq!(found(&b).table_offsets().markers, b.markers);
    assert!(b.syms.len() > 512, "three markers");
    for k in 0..3 {
        let mut image = b.image.clone();
        image[b.markers + 4 * k] ^= 1;
        assert_eq!(
            Kallsyms::find(&image).unwrap_err(),
            KallsymsError::NoNames,
            "marker {k}"
        );
    }
}

#[test]
fn kallsyms_num_syms() {
    let spec = Spec::v7();
    // One marker, the edges of a block and several blocks.
    for n in [21 + 2, 255, 256, 257, 512, 513] {
        let syms = symbols(n - 20, 0xffff_ffff_8100_0000, false);
        assert_eq!(syms.len(), n);
        let b = build(&spec, &syms);
        let k = found(&b);
        assert_eq!(k.len(), u32::try_from(n).unwrap());
        assert_eq!(listed(&k), syms);
    }
    let b = v7();
    for wrong in [-1i32, 1, 256] {
        let mut image = b.image.clone();
        let v = i32::try_from(b.syms.len()).unwrap() + wrong;
        image[b.num_syms..b.num_syms + 4].copy_from_slice(&v.to_le_bytes());
        assert_eq!(
            Kallsyms::find(&image).unwrap_err(),
            KallsymsError::NoNames,
            "off by {wrong}"
        );
    }
}

#[test]
fn kallsyms_layout_order() {
    for (name, spec, _) in variants() {
        let b = build(&spec, &symbols_for(&spec));
        let k = found(&b);
        let want = match spec.order {
            Order::AddressesFirst => Layout::AddressesFirst,
            Order::CountFirst => Layout::CountFirst,
        };
        assert_eq!(k.evidence().layout, want, "{name}");
    }
}

/// The offsets rule of each version range rejects a table that breaks it.
#[test]
fn kallsyms_offsets() {
    for (name, spec, encoding) in variants() {
        let syms = symbols_for(&spec);
        let b = build(&spec, &syms);
        assert_eq!(found(&b).evidence().encoding, encoding, "{name}");
        if spec.encoding == Encoding::Absolute {
            continue;
        }
        // One entry out of address order.
        let mut image = b.image.clone();
        let at = b.addresses + 4 * 400;
        let low = if spec.big_endian { at } else { at + 3 };
        image[low] ^= 0x40;
        let symbols = u32::try_from(syms.len()).unwrap();
        assert_eq!(
            Kallsyms::find(&image).unwrap_err(),
            KallsymsError::NoAddresses { symbols },
            "{name}"
        );
    }
}

#[test]
fn kallsyms_addresses() {
    let mut seen = 0;
    for (name, spec, encoding) in variants() {
        if encoding != AddressEncoding::Absolute {
            continue;
        }
        seen += 1;
        let b = build(&spec, &symbols_for(&spec));
        let k = found(&b);
        assert_eq!(k.evidence().encoding, AddressEncoding::Absolute, "{name}");
        assert_eq!(k.evidence().relative_base, None, "{name}");
        assert_eq!(listed(&k), b.syms, "{name}");
        // A pointer that goes backwards.
        let mut image = b.image.clone();
        let at = b.addresses + spec.pointer * 400;
        image[at..at + spec.pointer].fill(0);
        assert!(Kallsyms::find(&image).is_err(), "{name}");
    }
    assert!(seen >= 4);
}

#[test]
fn kallsyms_relative_base() {
    let b = build(&variants()[3].1, &symbols_for(&variants()[3].1));
    let k = found(&b);
    assert_eq!(k.evidence().relative_base, Some(b.syms[0].addr));
    assert_eq!(k.symbol(0).unwrap().address, b.syms[0].addr);
    assert!(k.table_offsets().relative_base.is_some());
    // Moving the base moves every address with it.
    let mut image = b.image.clone();
    let at = b.relative_base.unwrap();
    image[at + 1] ^= 0x01;
    let moved = Kallsyms::find(&image).unwrap();
    assert_eq!(moved.symbol(5).unwrap().address, b.syms[5].addr ^ 0x100);
    // To an address the ELF file loads nothing at, it is no base.
    let mut away = b.image.clone();
    away[at + 3] ^= 0x10;
    assert!(Kallsyms::find(&away).is_err());
    // A base that is no address.
    image[at..at + 8].fill(0);
    assert!(Kallsyms::find(&image).is_err());
    // v7.0 has none.
    assert_eq!(found(&v7()).evidence().relative_base, None);
}

#[test]
fn kallsyms_seqs_of_names() {
    let b = v7();
    let k = found(&b);
    assert_eq!(k.evidence().seqs, SeqsCheck::Verified);
    assert_eq!(k.table_offsets().seqs_of_names, b.seqs);
    // Lookup goes through the index: the first of equal names, as the generator orders them.
    for s in b.syms.iter().step_by(13) {
        let got = k.lookup(s.name.as_bytes()).unwrap();
        let first = b.syms.iter().find(|x| x.name == s.name).unwrap();
        assert_eq!(
            (got.address, got.name.to_string()),
            (first.addr, s.name.clone())
        );
    }
    assert!(k.lookup(b"no_such_symbol").is_none());
    assert!(k.lookup(b"").is_none());
    assert!(k.lookup(b"zzzz").is_none());

    // Two entries exchanged, a repeated index and one out of range are mismatches, not errors.
    let at = b.seqs.unwrap();
    let mut swapped = b.image.clone();
    for i in 0..3 {
        swapped.swap(at + 300 + i, at + 303 + i);
    }
    let mut repeated = b.image.clone();
    repeated.copy_within(at + 300..at + 303, at + 303);
    let mut wild = b.image.clone();
    wild[at + 300] = 0xff;
    for image in [swapped, repeated, wild] {
        let k = Kallsyms::find(&image).unwrap();
        assert_eq!(k.evidence().seqs, SeqsCheck::Mismatch);
        assert_eq!(k.lookup(b"_stext").unwrap().address, b.syms[1].addr);
    }
    // Before v6.2 there is none.
    let spec = variants()[9].1;
    assert!(!spec.seqs);
    let old = build(&spec, &symbols_for(&spec));
    assert_eq!(found(&old).evidence().seqs, SeqsCheck::Absent);
    assert_eq!(
        found(&old).lookup(b"_stext").unwrap().address,
        old.syms[1].addr
    );
}

#[test]
fn kallsyms_decode() {
    for (name, spec, _) in variants() {
        let b = build(&spec, &symbols_for(&spec));
        let k = found(&b);
        assert_eq!(k.len() as usize, b.syms.len(), "{name}");
        assert!(!k.is_empty());
        // Random access agrees with the walk, across the marker blocks.
        for i in [0, 1, 255, 256, 257, 511, 512, b.syms.len() - 1] {
            let s = k.symbol(u32::try_from(i).unwrap()).unwrap();
            assert_eq!(s.index as usize, i);
            assert_eq!(s.address, b.syms[i].addr, "{name} {i}");
            assert_eq!(s.kind, char::from(b.syms[i].kind), "{name} {i}");
            assert!(s.name.is(b.syms[i].name.as_bytes()), "{name} {i}");
            assert!(!s.name.is(b"x"));
        }
    }
}

#[test]
fn kallsyms_endian_width() {
    for (name, spec, _) in variants() {
        for elf in [true, false] {
            let spec = Spec { elf, ..spec };
            let b = build(&spec, &symbols_for(&spec));
            let k = Kallsyms::find_with_base(&b.image, spec.base).unwrap();
            let ev = k.evidence();
            let endian = if spec.big_endian {
                Endian::Big
            } else {
                Endian::Little
            };
            assert_eq!(ev.endian, endian, "{name}");
            assert_eq!(usize::from(ev.pointer_bytes), spec.pointer, "{name}");
            assert_eq!(usize::from(ev.count_bytes), spec.count, "{name}");
            assert!(ev.hypotheses >= 1);
        }
    }
}

#[test]
fn kallsyms_base_address() {
    let text = 0xffff_ffff_8100_0000;
    // An ELF image places the entries through its load segment, whatever the caller says.
    let b = v7();
    let k = Kallsyms::find_with_base(&b.image, 0x1234_0000).unwrap();
    assert_eq!(k.evidence().mapping, Mapping::ElfSegments);
    assert_eq!(k.text_address(), Some(text));
    // A raw image: the caller's base, else offsets from the start of the image.
    let spec = Spec {
        elf: false,
        ..Spec::v7()
    };
    let b = build(&spec, &symbols_for(&spec));
    let k = Kallsyms::find_with_base(&b.image, text).unwrap();
    assert_eq!(k.evidence().mapping, Mapping::CallerBase);
    assert_eq!(k.text_address(), Some(text));
    let k = found(&b);
    assert_eq!(k.evidence().mapping, Mapping::ImageRelative);
    assert_eq!(k.text_address(), Some(0));
    assert_eq!(k.symbol(5).unwrap().address, b.syms[5].addr - text);
    // A relative base stores the address itself.
    let spec = Spec {
        elf: false,
        ..variants()[3].1
    };
    let b = build(&spec, &symbols_for(&spec));
    let k = found(&b);
    assert_eq!(k.evidence().mapping, Mapping::Stored);
    assert_eq!(k.text_address(), Some(text));
}

/// The raw image of an s390 kernel before v7.0 stores `kallsyms_relative_base` as zero (Alpine 5.10.180 and 6.1.175
/// s390x: the offsets are from the first byte of the image and the word is 0). With the caller's base that word is
/// the base; without one there are no addresses. An ELF image or a base that is no address stays refused.
#[test]
fn kallsyms_unrelocated_relative_base() {
    for big_endian in [true, false] {
        let spec = Spec {
            elf: false,
            big_endian,
            ..variants()[3].1
        };
        let b = build(&spec, &symbols_for(&spec));
        assert_eq!(b.syms[0].addr, spec.base);
        let mut image = b.image.clone();
        let at = b.relative_base.unwrap();
        image[at..at + spec.pointer].fill(0);
        assert!(Kallsyms::find(&image).is_err(), "no base, no addresses");
        let k = Kallsyms::find_with_base(&image, spec.base).unwrap();
        assert_eq!(k.evidence().mapping, Mapping::CallerBase);
        assert_eq!(k.evidence().relative_base, Some(0));
        assert_eq!(k.evidence().endian == Endian::Big, big_endian);
        assert_eq!(k.len() as usize, b.syms.len());
        for (i, s) in b.syms.iter().enumerate() {
            assert_eq!(
                k.symbol(u32::try_from(i).unwrap()).unwrap().address,
                s.addr,
                "{i}"
            );
        }
        // A caller's base that is itself small is no address either.
        assert!(Kallsyms::find_with_base(&image, 0x10).is_err());
    }
}

/// `relative_base` is `_text`; without `KALLSYMS_ALL` the first symbol is `_stext`, above it (Debian 4.19 MIPS32
/// big-endian: 0x400). Offsets that start at zero are not required.
#[test]
fn kallsyms_first_symbol_above_base() {
    for big_endian in [true, false] {
        let spec = Spec {
            big_endian,
            ..variants()[3].1
        };
        let b = build(&spec, &symbols_for(&spec));
        let put = |image: &mut [u8], at: usize, v: u32| {
            let w = if big_endian {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            };
            image[at..at + 4].copy_from_slice(&w);
        };
        let get = |image: &[u8], at: usize| {
            let w: [u8; 4] = image[at..at + 4].try_into().unwrap();
            if big_endian {
                u32::from_be_bytes(w)
            } else {
                u32::from_le_bytes(w)
            }
        };
        // Move the base down by `by` and every offset up by it.
        let shifted = |by: u32| {
            let mut image = b.image.clone();
            for i in 0..b.syms.len() {
                let at = b.addresses + 4 * i;
                let v = get(&image, at);
                put(&mut image, at, v + by);
            }
            let at = b.relative_base.unwrap();
            let width = spec.pointer;
            let base = spec.base - u64::from(by);
            let bytes = if big_endian {
                base.to_be_bytes()[8 - width..].to_vec()
            } else {
                base.to_le_bytes()[..width].to_vec()
            };
            image[at..at + width].copy_from_slice(&bytes);
            image
        };
        let image = shifted(0x400);
        let k = Kallsyms::find(&image).unwrap();
        assert_eq!(k.evidence().relative_base, Some(spec.base - 0x400));
        for (i, s) in b.syms.iter().enumerate() {
            assert_eq!(
                k.symbol(u32::try_from(i).unwrap()).unwrap().address,
                s.addr,
                "{i}"
            );
        }
        // A first symbol a megabyte or more above the base is not the head code of a kernel.
        assert!(Kallsyms::find(&shifted(1 << 20)).is_err());
    }
}

/// An odd symbol count leaves 4 bytes of padding between a 64-bit image's offsets and its `relative_base`.
#[test]
fn kallsyms_relative_base_after_padding() {
    let text = 0xffff_ffff_8100_0000;
    for (encoding, elf) in [E::BaseRelative, E::BaseRelativePercpu]
        .into_iter()
        .flat_map(|e| [(e, true), (e, false)])
    {
        let percpu = encoding == E::BaseRelativePercpu;
        let spec = Spec {
            align: 8,
            encoding: if percpu {
                Encoding::Percpu
            } else {
                Encoding::BaseRelative
            },
            elf,
            ..Spec::v7()
        };
        for count in [700, 701] {
            let b = build(&spec, &symbols(count, text, percpu));
            let k = found(&b);
            assert_eq!(k.evidence().relative_base, Some(text), "{}", b.syms.len());
            check("after padding", &b, &k);
        }
    }
}

/// `symbols_for` with names short enough for the one-byte lengths before v6.1.
fn short_names(count: usize, text: u64, percpu: bool) -> Vec<Sym> {
    let mut syms = symbols(count, text, percpu);
    for s in &mut syms {
        s.name.truncate(100);
    }
    syms
}

#[test]
fn kallsyms_power_of_two_align() {
    let text = 0xffff_0000_1008_0000;
    let old = Spec {
        order: Order::AddressesFirst,
        seqs: false,
        align: 256,
        base: text,
        ..Spec::v7()
    };
    // Every padding length that the symbol count can give.
    for n in (600..664).step_by(7) {
        for count in [4, 8] {
            for encoding in [Encoding::BaseRelative, Encoding::Absolute] {
                for elf in [true, false] {
                    let spec = Spec {
                        encoding,
                        count,
                        elf,
                        ..old
                    };
                    let b = build(&spec, &short_names(n, text, false));
                    let what = format!("{n} symbols, {count}-byte counts, {encoding:?}, elf {elf}");
                    let k = Kallsyms::find(&b.image).unwrap_or_else(|e| panic!("{what}: {e}"));
                    check(&what, &b, &k);
                }
            }
        }
    }
}

/// Up to v4.20 a 32-bit kernel on arm, MIPS or PowerPC pads `relative_base` to 16 bytes, so eight bytes there
/// read as a pointer too. The image is 32-bit all the same, whatever its byte order and with or without a base.
#[test]
fn kallsyms_padded_relative_base_width() {
    for big_endian in [false, true] {
        for text in [0x8000_0000u64, 0xc000_8000, 0xc100_0aa0] {
            for align in [16, 256] {
                let spec = Spec {
                    order: Order::AddressesFirst,
                    encoding: Encoding::BaseRelative,
                    seqs: false,
                    pointer: 4,
                    elf: false,
                    big_endian,
                    align,
                    base: text,
                    ..Spec::v7()
                };
                for count in [608, 609] {
                    let b = build(&spec, &short_names(count, text, false));
                    let what = format!("big {big_endian} text {text:#x} align {align} n {count}");
                    for k in [
                        Kallsyms::find(&b.image),
                        Kallsyms::find_with_base(&b.image, text),
                    ] {
                        let k = k.unwrap_or_else(|e| panic!("{what}: {e}"));
                        assert_eq!(k.evidence().pointer_bytes, 4, "{what}");
                        assert_eq!(k.evidence().relative_base, Some(text), "{what}");
                        check(&what, &b, &k);
                    }
                }
            }
        }
    }
}

/// A 64-bit big-endian table with an even count also reads as a 32-bit one shifted by one entry, whose last
/// offset is the high half of `relative_base`. A 32-bit address cannot pass the top of the address space.
#[test]
fn kallsyms_shifted_narrow_reading() {
    let text = 0xffff_ffff_8100_0000;
    let spec = Spec {
        order: Order::AddressesFirst,
        encoding: Encoding::BaseRelative,
        seqs: false,
        big_endian: true,
        elf: false,
        align: 8,
        ..Spec::v7()
    };
    for count in [608, 609] {
        let b = build(&spec, &short_names(count, text, false));
        let k = found(&b);
        assert_eq!(k.evidence().pointer_bytes, 8, "{count}");
        check("shifted", &b, &k);
    }
}

/// A 64-bit big-endian PowerPC kernel is linked at 0xc000000000000000, whose low half is zero as padding is.
/// Its raw image must not be reported as the 32-bit kernel at 0xc0000000 that the same bytes could be.
#[test]
fn kallsyms_powerpc64_base_is_not_padding() {
    let text = 0xc000_0000_0000_0000;
    let spec = Spec {
        order: Order::AddressesFirst,
        encoding: Encoding::BaseRelative,
        seqs: false,
        big_endian: true,
        elf: false,
        align: 256,
        base: text,
        ..Spec::v7()
    };
    let b = build(&spec, &short_names(608, text, false));
    assert_eq!(
        Kallsyms::find(&b.image).unwrap_err(),
        KallsymsError::Ambiguous { symbols: 628 }
    );
    // A 64-bit ELF file says which it is.
    let b = build(&Spec { elf: true, ..spec }, &short_names(608, text, false));
    check("elf", &b, &found(&b));
}

/// `_text` off a page boundary: the per-CPU reading of a base-relative table starts at 0, which looks more
/// aligned than the truth.
#[test]
fn kallsyms_unaligned_text() {
    let text = 0xffff_ffff_8100_0400;
    let v6 = Spec {
        align: 8,
        encoding: Encoding::BaseRelative,
        ..Spec::v7()
    };
    let old = Spec {
        order: Order::AddressesFirst,
        ..v6
    };
    let older = Spec { seqs: false, ..old };
    for (name, spec) in [("v6.15", v6), ("v6.2", old), ("v4.20", older)] {
        for elf in [true, false] {
            let spec = Spec {
                elf,
                base: text,
                ..spec
            };
            let b = build(&spec, &short_names(700, text, false));
            let k = Kallsyms::find_with_base(&b.image, text).unwrap();
            assert_eq!(k.evidence().encoding, E::BaseRelative, "{name} elf {elf}");
            check(name, &b, &k);
        }
    }
    // A raw 32-bit image needs no base: a per-CPU table with no negative entry is none.
    let spec = Spec {
        elf: false,
        pointer: 4,
        align: 4,
        base: 0x8000_0000,
        ..v6
    };
    let b = build(&spec, &symbols(700, 0x8000_0400, false));
    check("v6.15 32-bit raw", &b, &found(&b));
    // Without a name index or a base, the per-CPU reading of such a 64-bit image does not outrank the truth.
    let spec = Spec {
        elf: false,
        base: text,
        ..older
    };
    let b = build(&spec, &short_names(700, text, false));
    check("v4.20 raw", &b, &found(&b));
}

/// Without every symbol in the table (`CONFIG_KALLSYMS_ALL` off) the first one need not be on a page boundary.
/// The offsets of a base-relative table then also read as 32-bit absolute addresses rising from 0, which no
/// 32-bit kernel writes: a raw image needs no base for that.
#[test]
fn kallsyms_raw_offsets_are_not_addresses() {
    let v6 = Spec {
        encoding: Encoding::BaseRelative,
        elf: false,
        ..Spec::v7()
    };
    let narrow = Spec {
        pointer: 4,
        align: 4,
        ..v6
    };
    let wide = Spec { align: 8, ..v6 };
    for (name, spec, text) in [
        ("v6.15 32-bit", narrow, 0xc000_8240),
        (
            "v6.2 32-bit",
            Spec {
                order: Order::AddressesFirst,
                ..narrow
            },
            0xc000_8240,
        ),
        ("v6.15 64-bit", wide, 0xffff_ffff_8100_07c0),
        (
            "v6.2 64-bit",
            Spec {
                order: Order::AddressesFirst,
                ..wide
            },
            0xffff_ffff_8100_07c0,
        ),
    ] {
        let spec = Spec { base: text, ..spec };
        for count in [600, 601] {
            let b = build(&spec, &symbols(count, text, false));
            let k = Kallsyms::find(&b.image).unwrap_or_else(|e| panic!("{name} {count}: {e}"));
            assert_eq!(k.evidence().encoding, E::BaseRelative, "{name}");
            assert_eq!(usize::from(k.evidence().pointer_bytes), spec.pointer);
            check(name, &b, &k);
        }
    }
}

/// A 32-bit fixed-address kernel: the absolute words also read as place-relative ones.
#[test]
fn kallsyms_absolute32_unaligned() {
    let text = 0x8000_0400;
    for big_endian in [false, true] {
        for elf in [true, false] {
            let spec = Spec {
                pointer: 4,
                base: 0x8000_0000,
                encoding: Encoding::Absolute32,
                elf,
                big_endian,
                ..Spec::v7()
            };
            let b = build(&spec, &symbols(700, text, false));
            if elf {
                let k = found(&b);
                assert_eq!(k.evidence().encoding, E::Absolute32);
                check("elf", &b, &k);
                continue;
            }
            // The caller's base tells them apart.
            let k = Kallsyms::find_with_base(&b.image, spec.base).unwrap();
            assert_eq!(k.evidence().encoding, E::Absolute32);
            check("with base", &b, &k);
            // Nothing does without it.
            let e = Kallsyms::find(&b.image).unwrap_err();
            assert_eq!(e, KallsymsError::Ambiguous { symbols: 720 });
            assert!(e.to_string().starts_with("720 "));
        }
    }
}

/// The first negative entry of a per-CPU table is the base itself, stored as -1.
#[test]
fn kallsyms_percpu_first_negative() {
    let spec = variants()[4].1;
    assert_eq!(spec.encoding, Encoding::Percpu);
    let b = build(&spec, &symbols_for(&spec));
    let mut image = b.image.clone();
    // `_text` and every alias of it, after the four per-CPU symbols: all -1, made -2.
    let aliases = b.syms.iter().filter(|s| s.addr == b.syms[4].addr).count();
    assert!(aliases >= 2);
    for i in 4..4 + aliases {
        let at = b.addresses + 4 * i;
        assert_eq!(image[at..at + 4], [0xff; 4]);
        image[at] = 0xfe;
    }
    assert_eq!(
        Kallsyms::find(&image).unwrap_err(),
        KallsymsError::NoAddresses { symbols: 720 }
    );
}

/// A link-time-optimised v6.2 or v6.3 kernel sorts names with the text from the first `.` cut off.
#[test]
fn kallsyms_lto_name_order() {
    let spec = variants()[6].1;
    assert_eq!((spec.order, spec.seqs), (Order::AddressesFirst, true));
    let mut syms = symbols_for(&spec);
    for (i, name) in ["x.d", "x.c", "x.b", "x.a"].into_iter().enumerate() {
        syms.push(Sym {
            addr: syms.last().unwrap().addr + 0x10,
            kind: b't',
            name: name.to_string(),
        });
        assert_eq!(syms.len(), 721 + i);
    }
    let b = build(&spec, &syms);
    let clean = |i: usize| syms[i].name.split('.').next().unwrap();
    let mut order: Vec<usize> = (0..syms.len()).collect();
    order.sort_by_key(|&i| (clean(i), syms[i].addr, i));
    let mut image = b.image.clone();
    let at = b.seqs.unwrap();
    for (k, &i) in order.iter().enumerate() {
        image[at + 3 * k..at + 3 * k + 3]
            .copy_from_slice(&u32::try_from(i).unwrap().to_be_bytes()[1..]);
    }
    let k = Kallsyms::find(&image).unwrap();
    assert_eq!(k.evidence().seqs, SeqsCheck::Verified);
    // The binary search cannot find these by their whole names; the walk does.
    for s in &syms[720..] {
        let got = k.lookup(s.name.as_bytes()).expect(&s.name);
        assert_eq!(got.address, s.addr, "{}", s.name);
    }
}

#[test]
fn kallsyms_min_symbols() {
    let spec = Spec::v7();
    let text = 0xffff_ffff_8100_0000;
    let few = |n: usize| {
        let mut syms = symbols(40, text, false);
        syms.truncate(n);
        build(&spec, &syms)
    };
    assert_eq!(MIN_SYMBOLS, 16);
    assert_eq!(found(&few(16)).len(), 16);
    for n in [1, 2, 15] {
        assert!(Kallsyms::find(&few(n).image).is_err(), "{n}");
    }
}

/// A name is at most `KSYM_NAME_LEN` (512) characters with its type letter, so a longer expansion is no name.
#[test]
fn kallsyms_name_length_cap() {
    let spec = Spec::v7();
    for (len, ok) in [(511, true), (512, false), (600, false)] {
        let mut syms = symbols_for(&spec);
        syms[6].name = "x".repeat(len);
        let b = build(&spec, &syms);
        match Kallsyms::find(&b.image) {
            Ok(k) => {
                assert!(ok, "{len} accepted");
                assert_eq!(k.symbol(6).unwrap().name.bytes().count(), len);
            }
            Err(e) => assert!(!ok, "{len}: {e}"),
        }
    }
}

/// Names tables whose records claim 32767 tokens: each was walked to its end and charged as one record.
#[test]
fn kallsyms_long_records_are_bounded() {
    let mut image = Vec::new();
    while image.len() < 98_816 {
        image.extend_from_slice(&[1, 0, 0, 0, 0xff, 0xff, 0x41, 0x41]);
    }
    image.resize(image.len() + 32_784, 0x41);
    image.resize(image.len() + 768, 0);
    let table = image.len();
    let mut starts = Vec::new();
    for c in 0..=255u8 {
        starts.push(u16::try_from(image.len() - table).unwrap());
        if (0x41..0x49).contains(&c) {
            image.push(c);
        } else {
            image.extend_from_slice(b"zz");
        }
        image.push(0);
    }
    while image.len() % 4 != 0 {
        image.push(0);
    }
    for s in starts {
        image.extend_from_slice(&s.to_le_bytes());
    }
    let start = std::time::Instant::now();
    assert!(Kallsyms::find(&image).is_err());
    // Minutes before the records were bounded, well under a second now, in a debug build.
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
}

/// Deterministic noise.
fn noise(len: usize, mut seed: u64) -> Vec<u8> {
    (0..len)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 24).to_le_bytes()[0]
        })
        .collect()
}

#[test]
fn kallsyms_negative() {
    for image in [
        Vec::new(),
        vec![0; 100_000],
        vec![0xff; 100_000],
        noise(1 << 20, 7),
        b"Linux version 6.1.0 (a@b) #1\n".repeat(1000),
    ] {
        assert_eq!(
            Kallsyms::find(&image).unwrap_err(),
            KallsymsError::NoTokenTable
        );
    }
    let b = v7();
    // Cut anywhere before the end of the last table: a typed error, never a table.
    let end = b.seqs.unwrap();
    for cut in [
        b.num_syms + 2,
        b.names + 100,
        b.markers,
        b.token_table,
        b.token_index + 100,
        b.addresses + 4,
        end - 1,
    ] {
        assert!(Kallsyms::find(&b.image[..cut]).is_err(), "cut at {cut}");
    }
    // Cut in the name index: the table is recovered and says the check failed.
    let k = Kallsyms::find(&b.image[..end + 30]);
    if let Ok(k) = k {
        assert_eq!(k.evidence().seqs, SeqsCheck::Mismatch);
        assert_eq!(listed(&k).len(), b.syms.len());
    }
    let mut image = b.image.clone();
    image[b.markers + 4] ^= 4;
    assert_eq!(Kallsyms::find(&image).unwrap_err(), KallsymsError::NoNames);
    // The address table gone: the names alone are no answer.
    let mut image = b.image.clone();
    image[b.addresses..b.seqs.unwrap()].fill(0);
    let symbols = u32::try_from(b.syms.len()).unwrap();
    assert_eq!(
        Kallsyms::find(&image).unwrap_err(),
        KallsymsError::NoAddresses { symbols }
    );
    assert!(
        KallsymsError::NoAddresses { symbols: 3 }
            .to_string()
            .starts_with('3')
    );
}

#[test]
fn kallsyms_hostile() {
    let b = v7();
    // A count past the cap, or past what the image could hold.
    for n in [u32::MAX, 1 << 24, (1 << 24) + 1, 0] {
        let mut image = b.image.clone();
        image[b.num_syms..b.num_syms + 4].copy_from_slice(&n.to_le_bytes());
        assert_eq!(Kallsyms::find(&image).unwrap_err(), KallsymsError::NoNames);
    }
    // Flipped bytes anywhere in the tables, and images cut at any point, never panic.
    for (name, spec, _) in variants() {
        let spec = Spec { elf: false, ..spec };
        let b = build(&spec, &symbols(300, 0xc100_0000, false));
        let r = noise(8 * 60, 99);
        for c in r.chunks_exact(8) {
            let at = u32::from_le_bytes(c[..4].try_into().unwrap()) as usize % b.image.len();
            let mut image = b.image.clone();
            image[at] ^= c[4] | 1;
            if let Ok(k) = Kallsyms::find(&image) {
                assert!(k.symbols().count() <= image.len(), "{name}");
                let _ = k.text_address();
                let _ = k.lookup(b"init_page_1");
            }
            let _ = Kallsyms::find(&b.image[..at]);
        }
    }
    // Index-shaped noise is bounded: many candidates, each of them rejected, then the search stops.
    let index: Vec<u8> = (0..256u16).flat_map(|i| (2 * i).to_le_bytes()).collect();
    let image = index.repeat(10_000);
    assert_eq!(Kallsyms::find(&image).unwrap_err(), KallsymsError::Limit);
    // `identify` is unchanged by any of it.
    let _ = identify(&image);
}

fn real() -> Option<Vec<u8>> {
    let path = std::env::var_os("VMLINUXKIT_REAL_VMLINUX")?;
    Some(std::fs::read(path).expect("read VMLINUXKIT_REAL_VMLINUX"))
}

/// A real `vmlinux` without a `System.map`: the table is checked against itself. It names its own tables
/// (`KALLSYMS_ALL`) and the banner, so their recovered addresses must be where the search found them.
#[test]
#[ignore = "needs a real vmlinux: set VMLINUXKIT_REAL_VMLINUX"]
fn kallsyms_real_self_check() {
    let image = real().expect("VMLINUXKIT_REAL_VMLINUX");
    let k = Kallsyms::find(&image).expect("a table");
    let ev = k.evidence();
    let t = k.table_offsets();
    println!("{} symbols, {ev:?}", k.len());
    assert_ne!(ev.seqs, SeqsCheck::Mismatch);
    let elf = vmlinuxkit::Vmlinux::parse(&image).expect("an ELF vmlinux");
    let offset_of = |addr: u64| {
        elf.load_segments()
            .find(|s| addr >= s.vaddr && addr - s.vaddr < s.filesz)
            .map(|s| usize::try_from(addr - s.vaddr + s.offset).unwrap())
    };
    let mut own = 0;
    for (name, at) in [
        ("kallsyms_num_syms", Some(t.num_syms)),
        ("kallsyms_names", Some(t.names)),
        ("kallsyms_markers", Some(t.markers)),
        ("kallsyms_token_table", Some(t.token_table)),
        ("kallsyms_token_index", Some(t.token_index)),
        ("kallsyms_offsets", Some(t.addresses)),
        ("kallsyms_relative_base", t.relative_base),
        ("kallsyms_seqs_of_names", t.seqs_of_names),
    ] {
        if let Some(s) = k.lookup(name.as_bytes()) {
            assert_eq!(offset_of(s.address), at, "{name} at {:#x}", s.address);
            own += 1;
        }
    }
    // `linux_banner` is a symbol only where the kernel's own symbol table lists it; some (an Android or a Docker
    // Desktop build) leave it out, and then only the claim that holds for every kernel is checked: the image
    // carries the banner text.
    if let Some(banner) = k.lookup(b"linux_banner") {
        let at = offset_of(banner.address).expect("in a segment");
        assert!(image[at..].starts_with(b"Linux version "));
        println!("{own} of the tables' own symbols agree; linux_banner agrees");
    } else {
        println!("{own} of the tables' own symbols agree; linux_banner is not a symbol");
        assert!(image.windows(14).any(|w| w == b"Linux version "));
    }
    assert_eq!(k.text_address(), elf.link_base().map(|l| l.vaddr));
}

/// Whether the kernel is older than v5.4, whose `scripts/mksysmap` has the loose `.L` pattern.
fn old_mksysmap(image: &[u8]) -> bool {
    let release =
        vmlinuxkit::find_banner(image).map(|b| String::from_utf8_lossy(b.release).into_owned());
    release.is_some_and(|r| {
        let mut n = r
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|x| x.parse::<u32>().ok());
        (n.next(), n.next()) < (Some(5), Some(4))
    })
}

/// The names `scripts/mksysmap` keeps out of `System.map`.
///
/// Up to v4.19.118 the pattern is `\( .L\)` with an unescaped dot (scripts/mksysmap at v4.4.59, v4.9.33, v4.14.167 and
/// v4.19.118; escaped at v5.4.143), so a name whose second byte is `L` is dropped too (`LLess_than_1` on an i386
/// 4.4.59 kernel); `old` is true for such a kernel.
fn dropped_by_mksysmap(n: &str, old: bool) -> bool {
    n.starts_with(".L")
        || n.starts_with("L0")
        || (old && n.as_bytes().get(1) == Some(&b'L'))
        || ["$a", "$d", "$t"].iter().any(|p| n.starts_with(p))
        || n.contains("__crc_")
}

/// The recovered (type, name, address) set must equal `System.map`, less what the generator drops: types
/// `u`, `n` and absolute symbols other than the four it keeps (`is_ignored_symbol`).
#[test]
#[ignore = "needs VMLINUXKIT_REAL_VMLINUX and VMLINUXKIT_REAL_SYSTEM_MAP"]
#[allow(clippy::too_many_lines)]
fn kallsyms_system_map() {
    let image = real().expect("VMLINUXKIT_REAL_VMLINUX");
    let map = std::env::var("VMLINUXKIT_REAL_SYSTEM_MAP").expect("VMLINUXKIT_REAL_SYSTEM_MAP");
    let map = std::fs::read_to_string(map).expect("read System.map");
    let kept = [
        "__kernel_syscall_via_break",
        "__kernel_syscall_via_epc",
        "__kernel_sigtramp",
        "__gp",
    ];
    let mut excluded = 0;
    let mut want: Vec<Sym> = map
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let addr = u64::from_str_radix(f.next()?, 16).ok()?;
            let kind = f.next()?.bytes().next()?;
            let name = f.next()?.to_string();
            // `is_ignored_symbol`, `ignored_matches` (scripts/kallsyms.c v5.15.208): the PowerPC linker stubs.
            if matches!(kind, b'u' | b'n')
                || (kind.eq_ignore_ascii_case(&b'A') && !kept.contains(&name.as_str()))
                || name.contains(".long_branch.")
                || name.contains(".plt_branch.")
            {
                excluded += 1;
                return None;
            }
            Some(Sym { addr, kind, name })
        })
        .collect();
    let k = Kallsyms::find(&image).expect("a table");
    // With `--absolute-percpu` (x86-64 SMP, v4.4 to v6.14) the generator rewrites the type of every symbol in
    // `__per_cpu_start..=__per_cpu_end` to `A` (`make_percpus_absolute`, scripts/kallsyms.c v6.12.122 and v4.4.59, read in
    // docs/sources.md "Ground truth for symbol recovery"); the map keeps nm's letter. That is the one documented
    // difference of type, applied only to that range; a table that kept nm's letter there fails the comparison.
    // Up to v6.3 `is_ignored_symbol` also drops the generator's own tables by exact name, because they exist only
    // from the second pass (scripts/kallsyms.c v6.1.175, `ignored_symbols`; in v6.12.122 the list is gone and the
    // tables are in the table). The order of the tables tells which of the two a kernel is.
    let own_tables = [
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
        let before = want.len();
        want.retain(|s| !own_tables.contains(&s.name.as_str()));
        println!(
            "{} of the generator's own tables left out",
            before - want.len()
        );
    }
    // `is_ignored_symbol` (scripts/kallsyms.c v6.1.175) also leaves out the linker's powerpc stubs, `.long_branch.` and
    // `.plt_branch.` anywhere in the name, and `_SDA_BASE_` and `_SDA2_BASE_`.
    let before = want.len();
    want.retain(|s| {
        !(s.name.contains(".long_branch.")
            || s.name.contains(".plt_branch.")
            || s.name == "_SDA_BASE_"
            || s.name == "_SDA2_BASE_")
    });
    println!("{} powerpc linker stubs left out", before - want.len());
    let mut percpu_rewritten = 0;
    // The v7.3 kernel read keeps nm's letters there, so the override is applied to the two encodings that carry
    // it (absolute addresses and the percpu base-relative form), not to the place-relative one.
    // The generator is told `--absolute-percpu` only on x86-64 (`CONFIG_X86_64` in scripts/link-vmlinux.sh v4.4.59;
    // `KALLSYMS_ABSOLUTE_PERCPU` is `default X86_64 && SMP` in init/Kconfig v4.19, both read in docs/sources.md): an
    // i386 or PowerPC table with absolute addresses keeps nm's letters.
    let x86_64 = vmlinuxkit::Vmlinux::parse(&image).is_ok_and(|v| v.header().machine == 62);
    if x86_64
        && matches!(
            k.evidence().encoding,
            AddressEncoding::BaseRelativePercpu | AddressEncoding::Absolute
        )
    {
        let at = |n: &str| want.iter().find(|s| s.name == n).map(|s| s.addr);
        let (lo, hi) = (at("__per_cpu_start"), at("__per_cpu_end"));
        if let (Some(lo), Some(hi)) = (lo, hi) {
            for s in want.iter_mut().filter(|s| (lo..=hi).contains(&s.addr)) {
                if s.kind != b'A' {
                    s.kind = b'A';
                    percpu_rewritten += 1;
                }
            }
        }
    }
    let mut got = listed(&k);
    // `System.map` is `nm -n vmlinux` through `scripts/mksysmap`, which drops local labels (a name beginning `.L` or
    // `L0`, `$a`, `$d`, `$t`) and any name containing `__crc_` (scripts/mksysmap v5.15.208); the generator reads nm
    // directly and keeps them, as `/proc/kallsyms` shows. Only table symbols that rule would drop are left out.
    let before = got.len();
    {
        let old = old_mksysmap(&image);
        got.retain(|s| !dropped_by_mksysmap(&s.name, old));
    }
    println!("{} table symbols mksysmap would drop", before - got.len());
    println!("{percpu_rewritten} percpu symbols read as type A, the generator's override");
    println!(
        "kallsyms {} symbols, System.map {} kept and {excluded} excluded, {:?}",
        got.len(),
        want.len(),
        k.evidence()
    );
    got.sort();
    want.sort();
    // Where only the type letter differs (same address and name), say so before failing: a table that stores a
    // different letter than the map is a finding of its own, not a missing symbol.
    let mut kinds: BTreeMap<(char, char), usize> = BTreeMap::new();
    {
        let by_key: BTreeMap<(u64, &str), u8> = got
            .iter()
            .map(|s| ((s.addr, s.name.as_str()), s.kind))
            .collect();
        for w in &want {
            if let Some(&g) = by_key.get(&(w.addr, w.name.as_str())) {
                if g != w.kind {
                    *kinds
                        .entry((char::from(w.kind), char::from(g)))
                        .or_default() += 1;
                }
            }
        }
    }
    if !kinds.is_empty() {
        println!("type letters that differ, (System.map, table) -> count: {kinds:?}");
    }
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
    assert!(
        missing.is_empty() && extra.is_empty(),
        "missing {missing:?}, extra {extra:?}"
    );
    assert_eq!(got.len(), want.len());
    assert_eq!(got, want);
    // `seqs_of_names` exists from v6.2 (and in the v6.1 stable series); a kernel before it has none to verify.
    if k.evidence().layout == Layout::CountFirst {
        assert_eq!(k.evidence().seqs, SeqsCheck::Verified);
    } else {
        assert_ne!(k.evidence().seqs, SeqsCheck::Mismatch);
    }
    let text = want.iter().find(|s| s.name == "_text").map(|s| s.addr);
    assert_eq!(k.text_address(), text);

    // The same kernel as a raw image (its first load segment, no ELF header), placed by the caller's base.
    let elf = vmlinuxkit::Vmlinux::parse(&image).expect("an ELF vmlinux");
    let load = elf.load_segments().next().expect("a segment");
    let from = usize::try_from(load.offset).unwrap();
    let raw = &image[from..from + usize::try_from(load.filesz).unwrap()];
    let k = Kallsyms::find_with_base(raw, load.vaddr).expect("a table in the raw image");
    // A table that stores its own `relative_base` (v4.6 to v6.19) or absolute addresses is placed by them; the
    // caller's base decides only when the image stores neither (v7.0 on).
    let stored =
        k.evidence().relative_base.is_some() || k.evidence().encoding == AddressEncoding::Absolute;
    assert_eq!(
        k.evidence().mapping,
        if stored {
            Mapping::Stored
        } else {
            Mapping::CallerBase
        }
    );
    let mut got = listed(&k);
    {
        let old = old_mksysmap(&image);
        got.retain(|s| !dropped_by_mksysmap(&s.name, old));
    }
    got.sort();
    assert_eq!(got, want);
}

/// A real file in which there is nothing to find: a kernel built without `CONFIG_KALLSYMS`, or one still
/// compressed.
#[test]
#[ignore = "needs VMLINUXKIT_REAL_NO_KALLSYMS"]
fn kallsyms_real_negative() {
    let path =
        std::env::var_os("VMLINUXKIT_REAL_NO_KALLSYMS").expect("VMLINUXKIT_REAL_NO_KALLSYMS");
    let image = std::fs::read(path).expect("read VMLINUXKIT_REAL_NO_KALLSYMS");
    assert_eq!(
        Kallsyms::find(&image).unwrap_err(),
        KallsymsError::NoTokenTable
    );
}
