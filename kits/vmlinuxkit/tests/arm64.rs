//! The `arm64`, `riscv`, `fdt` and `fit` rows of `ROADMAP.md`; the rest are `#[ignore]` stubs, filled in
//! when their row is built and never deleted.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names
)]

mod common;
#[path = "common/dtb.rs"]
mod dtb;

use common::{arm64, put};
use dtb::{Item, Opts, build, node, prop, pstr, pstrs, pu32, pu64, set_word};
use vmlinuxkit::{
    Arm64Header, ArmEra, ArmZImage, Configuration, DigestAlgorithm, DigestProvider, Endian, Error,
    Event, Fdt, FdtHeader, Fit, HashCheck, ImageData, MAX_PROPERTY_NAME, NoDigests, PageSize,
    Reservation, RiscvHeader, identify,
};

#[test]
fn arm64_header() {
    // Every field gets its own value so a wrong offset shows.
    let mut b = arm64(0x1_2345_6789, 0xabcd_0000_1111, 0, 0x40);
    put(&mut b, 0, &0x1122_3344u32.to_le_bytes());
    put(&mut b, 4, &0x5566_7788u32.to_le_bytes());
    let h = Arm64Header::parse(&b).unwrap();
    assert_eq!(h.code0, 0x1122_3344);
    assert_eq!(h.code1, 0x5566_7788);
    assert_eq!(h.text_offset, 0x1_2345_6789);
    assert_eq!(h.image_size, 0xabcd_0000_1111);
    assert_eq!(h.flags, 0);
    assert_eq!(h.pe_offset, 0x40);
    assert_eq!(h.effective_text_offset(), 0x1_2345_6789);

    // Flags: bit 0 endianness, bits 1-2 page size, bit 3 placement, the rest reserved.
    for (flags, big, size, anywhere) in [
        (0b0000u64, false, PageSize::Unspecified, false),
        (0b0001, true, PageSize::Unspecified, false),
        (0b0010, false, PageSize::K4, false),
        (0b0100, false, PageSize::K16, false),
        (0b0110, false, PageSize::K64, false),
        (0b1000, false, PageSize::Unspecified, true),
        (0b1111, true, PageSize::K64, true),
        (0xffff_ffff_ffff_fff0, false, PageSize::Unspecified, false),
    ] {
        let h = Arm64Header::parse(&arm64(0, 1, flags, 0)).unwrap();
        assert_eq!(
            (h.big_endian, h.page_size, h.placement_anywhere),
            (big, size, anywhere),
            "{flags:#b}"
        );
        assert_eq!(h.flags, flags);
    }

    // image_size 0: a pre-3.17 image, text_offset is to be taken as 0x80000.
    let h = Arm64Header::parse(&arm64(0x1234, 0, 0, 0)).unwrap();
    assert_eq!(h.effective_text_offset(), 0x8_0000);
    assert_eq!(h.text_offset, 0x1234);

    // The magic is the only gate; 63 bytes is short.
    let mut bad = arm64(0, 1, 0, 0);
    bad[0x38] ^= 1;
    assert_eq!(Arm64Header::parse(&bad), Err(Error::BadMagic));
    assert_eq!(Arm64Header::parse(&b[..63]), Err(Error::Truncated));
    assert_eq!(Arm64Header::parse(&[]), Err(Error::Truncated));
}

/// A RISC-V header typed from the field table of `boot-image-header.rst` (offsets 0x00 to 0x3C).
#[allow(clippy::too_many_arguments)]
fn riscv(
    text_offset: u64,
    image_size: u64,
    flags: u64,
    version: u32,
    magic: u64,
    magic2: u32,
    pe: u32,
) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    put(&mut b, 0, &0xa1b2_c3d4u32.to_le_bytes());
    put(&mut b, 4, &0x0506_0708u32.to_le_bytes());
    put(&mut b, 8, &text_offset.to_le_bytes());
    put(&mut b, 0x10, &image_size.to_le_bytes());
    put(&mut b, 0x18, &flags.to_le_bytes());
    put(&mut b, 0x20, &version.to_le_bytes());
    put(&mut b, 0x30, &magic.to_le_bytes());
    put(&mut b, 0x38, &magic2.to_le_bytes());
    put(&mut b, 0x3c, &pe.to_le_bytes());
    b
}

#[test]
fn riscv_header() {
    let b = riscv(
        0x20_0000,
        0x40_0000,
        0,
        2,
        0x56_4353_4952,
        0x0543_5352,
        0x80,
    );
    let h = RiscvHeader::parse(&b).unwrap();
    assert_eq!((h.code0, h.code1), (0xa1b2_c3d4, 0x0506_0708));
    assert_eq!(h.text_offset, 0x20_0000);
    assert_eq!(h.image_size, 0x40_0000);
    assert!(!h.big_endian);
    assert_eq!(h.version, 2);
    assert_eq!((h.version_major(), h.version_minor()), (0, 2));
    assert!(h.has_magic2 && h.has_legacy_magic);
    assert_eq!(h.pe_offset, 0x80);
    // The magics are the documented byte strings.
    assert_eq!(&b[0x30..0x38], b"RISCV\0\0\0");
    assert_eq!(&b[0x38..0x3c], b"RSC\x05");

    // Version: minor in bits 0 to 15, major in 16 to 31.
    let h = RiscvHeader::parse(&riscv(0, 1, 0, 0x0003_0004, 0, 0x0543_5352, 0)).unwrap();
    assert_eq!((h.version_major(), h.version_minor()), (3, 4));
    assert!(h.has_magic2 && !h.has_legacy_magic);

    // Flags: bit 0 is big-endian; it is the only defined bit.
    let h = RiscvHeader::parse(&riscv(0, 1, 1, 2, 0, 0x0543_5352, 0)).unwrap();
    assert!(h.big_endian);
    let h = RiscvHeader::parse(&riscv(0, 1, 0xffff_fffe, 2, 0, 0x0543_5352, 0)).unwrap();
    assert!(!h.big_endian);

    // An image from before magic2 carries only the deprecated magic; it is accepted and says so.
    let h = RiscvHeader::parse(&riscv(0, 1, 0, 1, 0x56_4353_4952, 0, 0)).unwrap();
    assert!(h.has_legacy_magic && !h.has_magic2);

    // Neither magic: not RISC-V. A wrong byte in either, truncation, and an arm64 image.
    assert_eq!(
        RiscvHeader::parse(&riscv(0, 1, 0, 2, 0, 0, 0)),
        Err(Error::BadMagic)
    );
    assert_eq!(
        RiscvHeader::parse(&riscv(0, 1, 0, 2, 0x56_4353_4953, 0x0543_5353, 0)),
        Err(Error::BadMagic)
    );
    assert_eq!(RiscvHeader::parse(&b[..63]), Err(Error::Truncated));
    assert_eq!(RiscvHeader::parse(&arm64(0, 1, 0, 0)), Err(Error::BadMagic));
}

fn small_tree() -> Item {
    node(
        "",
        vec![
            pstr("compatible", "acme,board"),
            pu32("#address-cells", 2),
            node(
                "cpus",
                vec![
                    pu32("#size-cells", 0),
                    node("cpu@0", vec![pstr("device_type", "cpu"), pu32("reg", 0)]),
                    node("cpu@1", vec![pstr("device_type", "cpu"), pu32("reg", 1)]),
                ],
            ),
            node("chosen", vec![pstr("bootargs", "console=ttyS0")]),
        ],
    )
}

fn read_u32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}

#[test]
fn fdt_header() {
    let opts = Opts {
        gap: 8,
        rsv: vec![(0x8000_0000, 0x1000), (0x9000_0000, 0x2000)],
        ..Opts::default()
    };
    let b = build(&small_tree(), &opts);
    let fdt = Fdt::parse(&b).unwrap();
    let h = fdt.header();
    // The emitter put the blocks in the documented order: header, rsvmap, struct, strings.
    assert_eq!(h.totalsize as usize, b.len());
    assert_eq!(h.off_mem_rsvmap, 40);
    assert_eq!(h.off_dt_struct, 40 + 3 * 16 + 8);
    assert_eq!(h.off_dt_strings, h.off_dt_struct + h.size_dt_struct + 8);
    assert_eq!(h.totalsize, h.off_dt_strings + h.size_dt_strings + 8);
    assert_eq!(
        (h.version, h.last_comp_version, h.boot_cpuid_phys),
        (17, 16, 0)
    );
    // The values came from the bytes, field by field.
    assert_eq!(h.totalsize, read_u32(&b, 4));
    assert_eq!(h.off_dt_struct, read_u32(&b, 8));
    assert_eq!(h.off_dt_strings, read_u32(&b, 12));
    assert_eq!(h.off_mem_rsvmap, read_u32(&b, 16));
    assert_eq!(h.size_dt_strings, read_u32(&b, 32));
    assert_eq!(h.size_dt_struct, read_u32(&b, 36));
    assert_eq!(FdtHeader::parse(&b).unwrap(), *h);

    let r: Result<Vec<Reservation>, Error> = fdt.reservations().collect();
    assert_eq!(
        r.unwrap(),
        vec![
            Reservation {
                address: 0x8000_0000,
                size: 0x1000
            },
            Reservation {
                address: 0x9000_0000,
                size: 0x2000
            }
        ]
    );
    // No entries: only the terminator.
    let b0 = build(&small_tree(), &Opts::default());
    assert_eq!(Fdt::parse(&b0).unwrap().reservations().count(), 0);

    // The blob may be followed by other data; free space inside totalsize is fine.
    let mut longer = b.clone();
    longer.extend_from_slice(&[0xee; 100]);
    assert_eq!(Fdt::parse(&longer).unwrap().header(), h);

    // Version rules: 17 with last_comp 16 or 17 is read; older, or incompatible, is not.
    let with = |i: usize, v: u32| {
        let mut c = b.clone();
        set_word(&mut c, i, v);
        c
    };
    assert!(Fdt::parse(&with(6, 17)).is_ok());
    assert!(Fdt::parse(&with(5, 18)).is_ok());
    assert_eq!(Fdt::parse(&with(5, 16)).err(), Some(Error::Unsupported));
    assert_eq!(Fdt::parse(&with(6, 18)).err(), Some(Error::Unsupported));
    assert_eq!(
        FdtHeader::parse(&{
            let mut c = with(5, 18);
            set_word(&mut c, 6, 19);
            c
        })
        .err(),
        Some(Error::Unsupported)
    );
    assert_eq!(
        Fdt::parse(&with(0, 0xd00d_feec)).err(),
        Some(Error::BadMagic)
    );

    // Bounds: totalsize beyond the input, every block, alignment, and blocks inside the header.
    assert_eq!(Fdt::parse(&b[..b.len() - 1]).err(), Some(Error::Truncated));
    assert_eq!(Fdt::parse(&b[..39]).err(), Some(Error::Truncated));
    assert_eq!(Fdt::parse(&with(1, 39)).err(), Some(Error::OutOfRange));
    let total = h.totalsize;
    let far = 0x7fff_fff8; // aligned, and far outside the blob
    assert_eq!(Fdt::parse(&with(2, far)).err(), Some(Error::OutOfRange));
    assert_eq!(
        Fdt::parse(&with(3, total - 1)).err(),
        Some(Error::OutOfRange)
    );
    assert_eq!(Fdt::parse(&with(3, far)).err(), Some(Error::OutOfRange));
    assert_eq!(Fdt::parse(&with(4, far)).err(), Some(Error::OutOfRange));
    assert_eq!(
        Fdt::parse(&with(8, 0xffff_fff8)).err(),
        Some(Error::OutOfRange)
    );
    assert_eq!(
        Fdt::parse(&with(9, 0xffff_fff8)).err(),
        Some(Error::OutOfRange)
    );
    assert_eq!(
        Fdt::parse(&with(2, h.off_dt_struct + 2)).err(),
        Some(Error::Malformed)
    );
    assert_eq!(Fdt::parse(&with(4, 44)).err(), Some(Error::Malformed));
    assert_eq!(Fdt::parse(&with(2, 36)).err(), Some(Error::Malformed));
    assert_eq!(Fdt::parse(&with(3, 8)).err(), Some(Error::Malformed));
    assert_eq!(Fdt::parse(&with(4, 32)).err(), Some(Error::Malformed));

    // A reservation block with no terminator inside the blob is an error, not an endless read.
    let c = with(4, total & !7);
    let r = Fdt::parse(&c).unwrap();
    let all: Vec<_> = r.reservations().collect();
    assert_eq!(all, [Err(Error::Truncated)]);
}

fn ev(f: &Fdt<'_>) -> Vec<String> {
    f.walk()
        .map(|e| match e.unwrap() {
            Event::BeginNode { depth, name } => {
                format!("{depth}+{}", String::from_utf8_lossy(name))
            }
            Event::Property { depth, prop } => format!(
                "{depth}:{}={}",
                String::from_utf8_lossy(prop.name),
                prop.value.len()
            ),
            Event::EndNode { depth } => format!("{depth}-"),
            _ => unreachable!(),
        })
        .collect()
}

#[test]
fn fdt_walk() {
    let expected = [
        "0+",
        "0:compatible=11",
        "0:#address-cells=4",
        "1+cpus",
        "1:#size-cells=4",
        "2+cpu@0",
        "2:device_type=4",
        "2:reg=4",
        "2-",
        "2+cpu@1",
        "2:device_type=4",
        "2:reg=4",
        "2-",
        "1-",
        "1+chosen",
        "1:bootargs=14",
        "1-",
        "0-",
    ];
    // Same events with and without FDT_NOP before every token, with and without free space.
    for opts in [
        Opts::default(),
        Opts {
            nops: true,
            gap: 16,
            ..Opts::default()
        },
    ] {
        let b = build(&small_tree(), &opts);
        assert_eq!(ev(&Fdt::parse(&b).unwrap()), expected);
    }

    // Node API over the same tree.
    let b = build(
        &small_tree(),
        &Opts {
            nops: true,
            ..Opts::default()
        },
    );
    let f = Fdt::parse(&b).unwrap();
    let root = f.root().unwrap();
    assert_eq!(root.name(), b"");
    let names: Vec<_> = root
        .children()
        .map(|c| c.unwrap().name_str().unwrap().to_string())
        .collect();
    assert_eq!(names, ["cpus", "chosen"]);
    let p = root.property("compatible").unwrap().unwrap();
    assert_eq!(p.as_str(), Some("acme,board"));
    assert_eq!(
        root.property("#address-cells").unwrap().unwrap().as_u32(),
        Some(2)
    );
    assert_eq!(
        root.property("#address-cells").unwrap().unwrap().as_cells(),
        Some(2)
    );
    assert!(root.property("nope").unwrap().is_none());
    // A name that exists only on a descendant is not a property of the root.
    assert!(root.property("bootargs").unwrap().is_none());
    let cpus = root.child("cpus").unwrap().unwrap();
    assert_eq!(cpus.children().count(), 2);
    let cpu1 = cpus.child("cpu@1").unwrap().unwrap();
    assert_eq!(cpu1.property("reg").unwrap().unwrap().as_u32(), Some(1));
    assert!(root.child("cpu@1").unwrap().is_none());
    let chosen = root.child("chosen").unwrap().unwrap();
    assert_eq!(
        chosen.property("bootargs").unwrap().unwrap().as_str(),
        Some("console=ttyS0")
    );
    assert_eq!(chosen.properties().count(), 1);

    // Value helpers: a 64-bit cell, a string list, and what is not a string.
    let t = node(
        "",
        vec![
            pu64("big", 0x1_0000_0002),
            pstrs("list", &["a", "bc", ""]),
            prop("raw", &[1, 2, 3]),
            prop("embedded", b"a\0b\0"),
            prop("unterminated", b"abc"),
        ],
    );
    let b = build(&t, &Opts::default());
    let r = Fdt::parse(&b).unwrap().root().unwrap();
    let big = r.property("big").unwrap().unwrap();
    assert_eq!((big.as_u32(), big.as_cells()), (None, Some(0x1_0000_0002)));
    let l = r.property("list").unwrap().unwrap();
    assert_eq!(l.strings().unwrap().collect::<Vec<_>>(), ["a", "bc", ""]);
    assert_eq!(l.as_str(), None);
    let raw = r.property("raw").unwrap().unwrap();
    assert_eq!(
        (raw.as_u32(), raw.as_cells(), raw.as_str()),
        (None, None, None)
    );
    assert_eq!(r.property("embedded").unwrap().unwrap().as_str(), None);
    assert_eq!(r.property("unterminated").unwrap().unwrap().as_str(), None);
    assert!(
        r.property("unterminated")
            .unwrap()
            .unwrap()
            .strings()
            .is_none()
    );
}

/// The struct block of `b`, as a range of the blob.
fn struct_range(b: &[u8]) -> std::ops::Range<usize> {
    let off = read_u32(b, 8) as usize;
    off..off + read_u32(b, 36) as usize
}

fn walk_err(b: &[u8]) -> Option<Error> {
    Fdt::parse(b).ok()?.walk().find_map(Result::err)
}

#[test]
fn fdt_walk_hostile() {
    let good = build(&small_tree(), &Opts::default());
    assert_eq!(walk_err(&good), None);
    let st = struct_range(&good);

    // An unknown token, a stray END_NODE, a property outside any node, a second root, END too early.
    let patch = |at: usize, tok: u32| {
        let mut c = good.clone();
        c[st.start + at..st.start + at + 4].copy_from_slice(&tok.to_be_bytes());
        c
    };
    assert_eq!(walk_err(&patch(0, 7)), Some(Error::Malformed));
    assert_eq!(walk_err(&patch(0, 2)), Some(Error::Malformed));
    assert_eq!(walk_err(&patch(0, 9)), Some(Error::Malformed));
    assert_eq!(walk_err(&patch(0, 4)), Some(Error::Malformed));
    assert!(walk_err(&patch(0, 3)).is_some());
    // The token stream ends without FDT_END: the last word (END) replaced by a NOP.
    assert_eq!(walk_err(&patch(st.len() - 4, 4)), Some(Error::Truncated));
    // END in the middle: depth is not zero.
    assert_eq!(walk_err(&patch(st.len() - 8, 9)), Some(Error::Malformed));

    // A property whose length runs past the block, and whose name offset is outside the strings.
    // The root's BEGIN_NODE token (4 bytes) and its empty name padded to 4 come first.
    let first_prop = 8;
    let mut c = good.clone();
    c[st.start + first_prop + 4..st.start + first_prop + 8]
        .copy_from_slice(&0xffff_fff0u32.to_be_bytes());
    assert_eq!(walk_err(&c), Some(Error::Truncated));
    let mut c = good.clone();
    c[st.start + first_prop + 8..st.start + first_prop + 12]
        .copy_from_slice(&0x00ff_ffffu32.to_be_bytes());
    assert_eq!(walk_err(&c), Some(Error::OutOfRange));

    // A strings block whose last name has no NUL.
    let mut c = good.clone();
    let sb = read_u32(&c, 12) as usize + read_u32(&c, 32) as usize;
    c[sb - 1] = b'x';
    assert_eq!(walk_err(&c), Some(Error::OutOfRange));

    // A node name with no NUL before the block ends.
    let mut c = good.clone();
    let name_at = st.start + 4;
    for x in &mut c[name_at..st.end] {
        if *x == 0 {
            *x = b'a';
        }
    }
    assert!(walk_err(&c).is_some());

    // Nesting: 64 levels walk, 65 stop with Limit; the Node API stops too and never recurses.
    let nest = |n: usize| {
        let mut t = node("leaf", vec![pu32("x", 1)]);
        for _ in 0..n {
            t = node("n", vec![t]);
        }
        build(&t, &Opts::default())
    };
    assert_eq!(walk_err(&nest(63)), None);
    assert_eq!(walk_err(&nest(64)), Some(Error::Limit));
    assert_eq!(walk_err(&nest(500)), Some(Error::Limit));
    let deep = nest(500);
    let f = Fdt::parse(&deep).unwrap();
    let r = f.root().unwrap().child("n").unwrap_err();
    assert_eq!(r, Error::Limit);

    // Every truncation of the structure block, every single-byte corruption of the blob: no panic, and
    // the walks and node iterators end.
    for cut in 0..st.len() {
        let mut c = good.clone();
        c[36..40].copy_from_slice(&u32::try_from(cut).unwrap().to_be_bytes());
        if let Ok(f) = Fdt::parse(&c) {
            let _ = f.walk().count();
            let _ = Fit::parse(&c);
            if let Ok(r) = f.root() {
                let _ = r.children().count() + r.properties().count();
            }
        }
    }
    let mut seed = 0x1234_5678u32;
    for i in 0..good.len() {
        for _ in 0..8 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let mut c = good.clone();
            c[i] = (seed >> 24) as u8;
            if let Ok(f) = Fdt::parse(&c) {
                let _ = f.walk().count();
                let _ = f.reservations().count();
                if let Ok(r) = f.root() {
                    for n in r.children().flatten() {
                        let _ = n.properties().count();
                    }
                }
            }
        }
    }
}

fn kernel_node(name: &str, desc: &str, extra: Vec<Item>) -> Item {
    let mut v = vec![
        pstr("description", desc),
        pstr("type", "kernel"),
        pstr("arch", "arm64"),
        pstr("os", "linux"),
        pstr("compression", "gzip"),
    ];
    v.extend(extra);
    node(name, v)
}

fn fit_tree(images: Vec<Item>, configs: Vec<Item>, default: Option<&str>) -> Item {
    let mut c = Vec::new();
    if let Some(d) = default {
        c.push(pstr("default", d));
    }
    c.extend(configs);
    node(
        "",
        vec![
            pstr("description", "test fit"),
            pu32("timestamp", 1_700_000_000),
            pu32("#address-cells", 1),
            node("images", images),
            node("configurations", c),
        ],
    )
}

fn conf(name: &str, kernel: &str, fdt: &[&str]) -> Item {
    node(
        name,
        vec![
            pstr("description", name),
            pstr("kernel", kernel),
            pstrs("fdt", fdt),
        ],
    )
}

#[test]
fn fit_configs() {
    let t = fit_tree(
        vec![
            kernel_node("kernel-1", "first", vec![]),
            kernel_node("kernel-2", "second", vec![]),
            node("fdt-1", vec![pstr("type", "flat_dt")]),
            node("fdt-2", vec![pstr("type", "flat_dt")]),
        ],
        vec![
            conf("conf-1", "kernel-1", &["fdt-1"]),
            conf("conf-2", "kernel-2", &["fdt-2", "fdt-1"]),
            node("conf-fw", vec![pstr("firmware", "u-boot")]),
            node("conf-dangling", vec![pstr("kernel", "kernel-9")]),
        ],
        Some("conf-2"),
    );
    let b = build(
        &t,
        &Opts {
            nops: true,
            ..Opts::default()
        },
    );
    let fit = Fit::parse(&b).unwrap();
    assert_eq!(fit.default_name().unwrap(), Some("conf-2"));
    let confs: Vec<Configuration> = fit.configurations().map(Result::unwrap).collect();
    let names: Vec<_> = confs.iter().map(|c| c.name).collect();
    assert_eq!(names, ["conf-1", "conf-2", "conf-fw", "conf-dangling"]);
    assert_eq!(confs[0].kernel, Some("kernel-1"));
    assert_eq!(confs[0].fdt, Some("fdt-1"));
    assert_eq!(confs[1].kernel, Some("kernel-2"));
    assert_eq!(confs[1].fdt, Some("fdt-2"), "the first of the fdt list");
    assert_eq!(confs[1].description, Some("conf-2"));
    assert_eq!((confs[2].kernel, confs[2].firmware), (None, Some("u-boot")));

    // The default configuration picks the kernel; the other configuration picks the other one.
    let d = fit.default_configuration().unwrap().unwrap();
    assert_eq!(d.name, "conf-2");
    let k = fit.default_kernel().unwrap().unwrap();
    assert_eq!((k.name, k.description), ("kernel-2", Some("second")));
    assert!(k.is_kernel());
    assert_eq!(fit.kernel_of(&confs[0]).unwrap().unwrap().name, "kernel-1");
    // A configuration with no kernel, and one naming an image that is not there.
    assert!(fit.kernel_of(&confs[2]).unwrap().is_none());
    assert!(fit.kernel_of(&confs[3]).unwrap().is_none());
    assert!(fit.image("fdt-1").unwrap().is_some_and(|i| !i.is_kernel()));
    assert_eq!(fit.images().count(), 4);

    // No default, or a default naming nothing.
    let b = build(
        &fit_tree(
            vec![kernel_node("k", "k", vec![])],
            vec![conf("c", "k", &[])],
            None,
        ),
        &Opts::default(),
    );
    let fit = Fit::parse(&b).unwrap();
    assert_eq!(fit.default_name().unwrap(), None);
    assert!(fit.default_kernel().unwrap().is_none());
    let b = build(
        &fit_tree(
            vec![kernel_node("k", "k", vec![])],
            vec![conf("c", "k", &[])],
            Some("zzz"),
        ),
        &Opts::default(),
    );
    let fit = Fit::parse(&b).unwrap();
    assert_eq!(fit.default_name().unwrap(), Some("zzz"));
    assert!(fit.default_configuration().unwrap().is_none());

    // `default` that is not a string is a format error, not an absent default.
    let t = node(
        "",
        vec![
            node("images", vec![]),
            node("configurations", vec![pu32("default", 1)]),
        ],
    );
    let b = build(&t, &Opts::default());
    assert_eq!(
        Fit::parse(&b).unwrap().default_name(),
        Err(Error::Malformed)
    );

    // A plain devicetree, and one with only one of the two nodes, is not a FIT.
    let b = build(&small_tree(), &Opts::default());
    assert_eq!(Fit::parse(&b).err(), Some(Error::Missing));
    for only in ["images", "configurations"] {
        let b = build(&node("", vec![node(only, vec![])]), &Opts::default());
        assert_eq!(Fit::parse(&b).err(), Some(Error::Missing), "{only}");
    }
    // A node named like the mandatory one but nested deeper does not count.
    let b = build(
        &node(
            "",
            vec![node(
                "x",
                vec![node("images", vec![]), node("configurations", vec![])],
            )],
        ),
        &Opts::default(),
    );
    assert_eq!(Fit::parse(&b).err(), Some(Error::Missing));
    assert_eq!(Fit::parse(b"not a tree").err(), Some(Error::Truncated));
}

#[test]
fn fit_image() {
    let k = kernel_node(
        "kernel@1",
        "Linux kernel",
        vec![
            prop("data", &[0x1f, 0x8b, 8, 0, 1, 2]),
            pu32("load", 0x8000_0000),
            pu32("entry", 0x8000_0040),
            node(
                "hash-1",
                vec![pstr("algo", "crc32"), prop("value", &[1, 2, 3, 4])],
            ),
            node(
                "hash-2",
                vec![pstr("algo", "sha256"), prop("value", &[7; 32])],
            ),
            node("signature-1", vec![pstr("algo", "sha256,rsa2048")]),
            node("header", vec![pstr("algo", "crc32")]),
            node("hash-3", vec![]),
        ],
    );
    let wide = node(
        "wide",
        vec![
            pstr("type", "kernel_noload"),
            pstr("os", "linux"),
            pu64("load", 0xffff_0000_0000_1000),
            pu64("entry", 0xffff_0000_0000_1004),
            prop("data", b""),
        ],
    );
    let none = node("none", vec![pstr("type", "ramdisk")]);
    let b = build(
        &fit_tree(
            vec![k, wide, none],
            vec![conf("c", "kernel@1", &[])],
            Some("c"),
        ),
        &Opts::default(),
    );
    let fit = Fit::parse(&b).unwrap();
    let i = fit.image("kernel@1").unwrap().unwrap();
    assert_eq!(i.name, "kernel@1");
    assert_eq!(i.description, Some("Linux kernel"));
    assert_eq!(i.image_type, Some("kernel"));
    assert_eq!(
        (i.os, i.arch, i.compression),
        (Some("linux"), Some("arm64"), Some("gzip"))
    );
    assert_eq!((i.load, i.entry), (Some(0x8000_0000), Some(0x8000_0040)));
    assert_eq!(i.data, ImageData::Inline(&[0x1f, 0x8b, 8, 0, 1, 2]));
    assert_eq!(i.data().unwrap(), &[0x1f, 0x8b, 8, 0, 1, 2]);
    let hs: Vec<_> = i.hashes().map(Result::unwrap).collect();
    assert_eq!(hs.len(), 3, "signature-1 is not a hash");
    assert_eq!(
        (hs[0].name, hs[0].algo, hs[0].value),
        ("hash-1", Some("crc32"), Some(&[1u8, 2, 3, 4][..]))
    );
    assert_eq!(hs[1].algo, Some("sha256"));
    assert_eq!(hs[1].value.map(<[u8]>::len), Some(32));
    assert_eq!((hs[2].algo, hs[2].value), (None, None));

    // Eight-byte load and entry; an empty inline data is present, not absent.
    let w = fit.image("wide").unwrap().unwrap();
    assert!(w.is_kernel());
    assert_eq!(
        (w.load, w.entry),
        (Some(0xffff_0000_0000_1000), Some(0xffff_0000_0000_1004))
    );
    assert_eq!(w.data(), Ok(&[0u8; 0][..]));
    // A bare node: nothing is invented.
    let n = fit.image("none").unwrap().unwrap();
    assert_eq!(
        (n.os, n.arch, n.load, n.entry, n.compression),
        (None, None, None, None, None)
    );
    assert_eq!(n.data, ImageData::Absent);
    assert_eq!(n.data(), Err(Error::Missing));
    assert!(!n.is_kernel());
    assert!(fit.image("absent").unwrap().is_none());

    // External data: data-offset counts from the 4-byte boundary after the devicetree.
    let ext = |extra: Vec<Item>| {
        let t = fit_tree(
            vec![kernel_node("k", "k", extra)],
            vec![conf("c", "k", &[])],
            Some("c"),
        );
        let probe = build(&t, &Opts::default());
        let pad = (4 - probe.len() % 4) % 4;
        let mut store = vec![0u8; pad];
        store.extend_from_slice(&[0xaa; 4]);
        store.extend_from_slice(b"KERNEL");
        build(
            &t,
            &Opts {
                store,
                ..Opts::default()
            },
        )
    };
    let b = ext(vec![pu32("data-offset", 4), pu32("data-size", 6)]);
    let k = Fit::parse(&b).unwrap().image("k").unwrap().unwrap();
    assert_eq!(k.data, ImageData::External { offset: 4, size: 6 });
    assert_eq!(k.data().unwrap(), b"KERNEL");
    let b = ext(vec![pu32("data-offset", 0), pu32("data-size", 4)]);
    let k = Fit::parse(&b).unwrap().image("k").unwrap().unwrap();
    assert_eq!(k.data().unwrap(), &[0xaa; 4]);
    // Past the end of the input, an overflowing range, and a size missing.
    let b = ext(vec![pu32("data-offset", 4), pu32("data-size", 7)]);
    let k = Fit::parse(&b).unwrap().image("k").unwrap().unwrap();
    assert_eq!(k.data(), Err(Error::OutOfRange));
    let b = ext(vec![pu64("data-offset", u64::MAX), pu32("data-size", 7)]);
    let k = Fit::parse(&b).unwrap().image("k").unwrap().unwrap();
    assert_eq!(k.data(), Err(Error::OutOfRange));
    let b = ext(vec![pu32("data-offset", 0), pu64("data-size", u64::MAX)]);
    let k = Fit::parse(&b).unwrap().image("k").unwrap().unwrap();
    assert_eq!(k.data(), Err(Error::OutOfRange));
    let b = ext(vec![pu32("data-offset", 4)]);
    assert_eq!(
        Fit::parse(&b).unwrap().image("k").err(),
        Some(Error::Malformed)
    );
    // data-position counts from the start of the FIT (U-Boot `fit_image_get_data`, v2025.10), which is what
    // `mkimage -E -p` writes.
    // "KERNEL" ends the blob, and the value of the property does not change the length of the tree.
    let probe = ext(vec![pu32("data-position", 0), pu32("data-size", 6)]);
    let position = u32::try_from(probe.len() - b"KERNEL".len()).unwrap();
    let b = ext(vec![pu32("data-position", position), pu32("data-size", 6)]);
    let k = Fit::parse(&b).unwrap().image("k").unwrap().unwrap();
    assert_eq!(
        k.data,
        ImageData::Position {
            offset: position.into(),
            size: 6
        }
    );
    assert_eq!(k.data().unwrap(), b"KERNEL");
    let b = ext(vec![
        pu32("data-position", 0x4000_0000),
        pu32("data-size", 6),
    ]);
    let k = Fit::parse(&b).unwrap().image("k").unwrap().unwrap();
    assert_eq!(k.data(), Err(Error::OutOfRange));
    let b = ext(vec![pu64("data-position", u64::MAX), pu32("data-size", 6)]);
    let k = Fit::parse(&b).unwrap().image("k").unwrap().unwrap();
    assert_eq!(k.data(), Err(Error::OutOfRange));
    let b = ext(vec![pu32("data-position", 0)]);
    assert_eq!(
        Fit::parse(&b).unwrap().image("k").err(),
        Some(Error::Malformed)
    );
    // U-Boot looks for data-position, then data-offset, then inline data: the first one present wins.
    for (extra, expected) in [
        (
            vec![
                prop("data", b"INLINE"),
                pu32("data-offset", 4),
                pu32("data-size", 6),
            ],
            ImageData::External { offset: 4, size: 6 },
        ),
        (
            vec![
                prop("data", b"INLINE"),
                pu32("data-offset", 4),
                pu32("data-position", 0x30),
                pu32("data-size", 6),
            ],
            ImageData::Position {
                offset: 0x30,
                size: 6,
            },
        ),
    ] {
        let b = ext(extra);
        let k = Fit::parse(&b).unwrap().image("k").unwrap().unwrap();
        assert_eq!(k.data, expected);
    }

    // A property of the wrong shape is a format error.
    for bad in [
        prop("type", b"kernel"),
        prop("load", &[1, 2, 3]),
        prop("os", b"li\0nux\0"),
    ] {
        let name = match &bad {
            Item::Prop(n, _) => n.clone(),
            Item::Node(..) => unreachable!(),
        };
        let t = fit_tree(vec![node("k", vec![bad])], vec![conf("c", "k", &[])], None);
        let b = build(&t, &Opts::default());
        assert_eq!(
            Fit::parse(&b).unwrap().image("k").err(),
            Some(Error::Malformed),
            "{name}"
        );
    }
}

#[test]
fn arm64_pe() {
    // `head.S` and `efi-header.S` (v6.12): a `ccmp` whose low half is "MZ", `ARM\x64` at 0x38, the PE header
    // offset at 0x3C, a PE32+ header for ARM64 with `.text` and `.data`.
    let mut b = arm64(0, 0x2000, 0xa, 0x40);
    put(&mut b, 0, &0xfa40_5a4du32.to_le_bytes());
    b.resize(0x1200, 0);
    let pe = pe32(
        0xaa64,
        0x1010,
        &[(b".text", 0x1000, 0x100), (b".data", 0x1100, 0x100)],
    );
    put(&mut b, 0x40, &pe);
    let h = Arm64Header::parse(&b).unwrap();
    let img = h.efi_image(&b).unwrap().unwrap();
    assert_eq!(
        (
            img.pe_offset,
            img.machine,
            img.optional_magic,
            img.entry_rva
        ),
        (0x40, 0xaa64, 0x20b, 0x1010)
    );
    assert_eq!(img.section_count, 2);
    assert_eq!(img.section(b".data").unwrap().pointer_to_raw_data, 0x1100);
    assert_eq!(img.entry_file_offset(), Some(0x1010));

    // No "MZ": no EFI stub, whatever the word at 0x3C says.
    let mut plain = b.clone();
    put(&mut plain, 0, &0xd503_201fu32.to_le_bytes());
    let h_plain = Arm64Header::parse(&plain).unwrap();
    assert_eq!(h_plain.efi_image(&plain), Ok(None));

    // A PE header for another machine, a bad signature and a section table cut short are errors.
    let mut x86 = b.clone();
    put(&mut x86, 0x44, &0x8664u16.to_le_bytes());
    assert_eq!(h.efi_image(&x86).err(), Some(Error::Malformed));
    let mut bad = b.clone();
    put(&mut bad, 0x40, b"PX");
    assert_eq!(h.efi_image(&bad).err(), Some(Error::BadMagic));
    assert_eq!(h.efi_image(&b[..0xb0]).err(), Some(Error::OutOfRange));
    let mut far = b.clone();
    put(&mut far, 0x3c, &u32::MAX.to_le_bytes());
    assert_eq!(h.efi_image(&far).err(), Some(Error::OutOfRange));
}

#[test]
fn loongarch_header() {
    // `head.S` (v6.12): "MZ" and a zero word, entry, size, load offset, `LINUX_PE_MAGIC` at 0x38, PE at 0x3C.
    let mut b = vec![0u8; 0x40];
    put(&mut b, 0, b"MZ");
    put(&mut b, 8, &0x0000_0000_0145_1000u64.to_le_bytes());
    put(&mut b, 0x10, &0x0000_0001_0203_0405u64.to_le_bytes());
    put(&mut b, 0x18, &0x0000_0000_0020_0000u64.to_le_bytes());
    put(&mut b, 0x38, &[0xcd, 0x23, 0x82, 0x81]);
    put(&mut b, 0x3c, &0x40u32.to_le_bytes());
    let h = vmlinuxkit::LoongArchHeader::parse(&b).unwrap();
    assert_eq!(
        (h.kernel_entry, h.image_size, h.load_offset, h.pe_offset),
        (0x145_1000, 0x1_0203_0405, 0x20_0000, 0x40)
    );
    let parse = vmlinuxkit::LoongArchHeader::parse;
    assert_eq!(parse(&b[..0x3f]), Err(Error::Truncated));
    for (at, value) in [(0usize, b'N'), (4, b'z'), (0x38, 0)] {
        let mut bad = b.clone();
        bad[at] = value;
        assert_eq!(parse(&bad), Err(Error::BadMagic), "{at}");
    }
    assert_eq!(parse(&arm64(0, 1, 0, 0)), Err(Error::BadMagic));
}

#[test]
fn arm_zimage_header() {
    // Branch word and the `MZ` EFI variant, typed from `head.S` and `efi-header.S` (v6.12).
    let mut b = zimage(false, 0x016f_2818, 0, 0x2000, 0x40);
    put(&mut b, 0x20, &0xea00_0005u32.to_le_bytes());
    let h = ArmZImage::parse(&b).unwrap();
    assert_eq!(
        (h.branch, h.be8, h.endian),
        (0xea00_0005, false, Endian::Little)
    );
    assert_eq!(h.era(), ArmEra::From4_15);
    assert_eq!(ArmZImage::efi_image(&b), Ok(None));

    // A BE8 build: `ZIMAGE_MAGIC` keeps the magic, start, end and table words reading little-endian and the two
    // literal words are stored big-endian.
    let mut be8 = zimage(false, 0x016f_2818, 0x8000, 0x9_8000, 0x1_2340);
    put(&mut be8, 0x30, &0x0403_0201u32.to_be_bytes());
    let h = ArmZImage::parse(&be8).unwrap();
    assert_eq!((h.be8, h.endian), (true, Endian::Big));
    assert_eq!(
        (h.start, h.end, h.table_offset),
        (0x8000, 0x9_8000, 0x1_2340)
    );
    assert!(h.endian_flag_ok && h.marker_ok);
    assert_eq!(h.era(), ArmEra::From4_15);

    // The eras: v3.16 has no flag word, v3.17 to v4.14 no marker.
    let mut v317 = zimage(false, 0x016f_2818, 0, 0x2000, 0);
    put(&mut v317, 0x34, &0xe10f_9000u32.to_le_bytes());
    assert_eq!(ArmZImage::parse(&v317).unwrap().era(), ArmEra::From3_17);
    let mut old = v317.clone();
    put(&mut old, 0x30, &0xe321_f0d3u32.to_le_bytes());
    let h = ArmZImage::parse(&old).unwrap();
    assert_eq!((h.era(), h.endian), (ArmEra::Before3_17, Endian::Little));
    // A marker without the flag does not make an old image a new one.
    put(&mut old, 0x34, &0x4545_4545u32.to_le_bytes());
    assert_eq!(ArmZImage::parse(&old).unwrap().era(), ArmEra::Before3_17);
    assert!(ArmZImage::is_present(&old));
    assert!(ArmZImage::is_present(&zimage(true, 0x016f_2818, 0, 0, 0)));
    assert!(!ArmZImage::is_present(&old[..0x27]));
    assert!(!ArmZImage::is_present(&zimage(false, 0x016f_2819, 0, 0, 0)));

    // With the EFI stub: `MZ` in the first word, `e_lfanew` at 0x3C, a PE32 header for Thumb (0x1c2) with
    // `.text` and `.data`.
    let efi = efi_zimage();
    let h = ArmZImage::parse(&efi).unwrap();
    assert_eq!(h.era(), ArmEra::From4_15);
    let pe = ArmZImage::efi_image(&efi).unwrap().unwrap();
    assert_eq!(
        (pe.pe_offset, pe.machine, pe.optional_magic, pe.entry_rva),
        (0x40, 0x1c2, 0x10b, 0x1010)
    );
    let names: Vec<Vec<u8>> = pe.sections().map(|s| s.name().to_vec()).collect();
    assert_eq!(names, [b".text".to_vec(), b".data".to_vec()]);
    assert_eq!(pe.entry_file_offset(), Some(0x1010));
    assert_eq!(
        ArmZImage::efi_image(&efi[..0x80]).err(),
        Some(Error::OutOfRange)
    );
    let mut bad = efi.clone();
    put(&mut bad, 0x40, b"PX");
    assert_eq!(ArmZImage::efi_image(&bad).err(), Some(Error::BadMagic));
}

/// A zImage prefix typed from `head.S` and `vmlinux.lds.S` (v6.12): eight nops, the branch, then six words.
fn zimage(big: bool, magic: u32, start: u32, end: u32, table: u32) -> Vec<u8> {
    let w = |v: u32| {
        if big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let mut b = vec![0u8; 0x40];
    put(&mut b, 0x24, &w(magic));
    put(&mut b, 0x28, &w(start));
    put(&mut b, 0x2c, &w(end));
    put(&mut b, 0x30, &w(0x0403_0201));
    put(&mut b, 0x34, &w(0x4545_4545));
    put(&mut b, 0x38, &w(table));
    b
}

#[test]
fn arm_zimage_magic() {
    let le = ArmZImage::parse(&zimage(false, 0x016f_2818, 0x8000, 0x9_8000, 0x1_2340)).unwrap();
    assert_eq!(le.endian, Endian::Little);
    assert_eq!(
        (le.start, le.end, le.table_offset),
        (0x8000, 0x9_8000, 0x1_2340)
    );
    assert!(le.endian_flag_ok && le.marker_ok);
    assert_eq!(le.size(), Some(0x9_0000));
    // The magic is the documented byte string: 18 28 6f 01 in a little-endian image.
    assert_eq!(
        &zimage(false, 0x016f_2818, 0, 0, 0)[0x24..0x28],
        &[0x18, 0x28, 0x6f, 0x01]
    );

    // A BE8 build stores every word swapped; the same fields come out.
    let be = ArmZImage::parse(&zimage(true, 0x016f_2818, 0x8000, 0x9_8000, 0x1_2340)).unwrap();
    assert_eq!(be.endian, Endian::Big);
    assert_eq!(
        (be.start, be.end, be.table_offset),
        (0x8000, 0x9_8000, 0x1_2340)
    );
    assert!(be.endian_flag_ok && be.marker_ok);

    // The two flag words are reported, not assumed; a reversed range has no size.
    let mut b = zimage(false, 0x016f_2818, 9, 4, 0);
    b[0x30] ^= 1;
    b[0x34] ^= 1;
    let h = ArmZImage::parse(&b).unwrap();
    assert!(!h.endian_flag_ok && !h.marker_ok);
    assert_eq!(h.size(), None);

    // Anything else at 0x24, a one-bit difference, short input and an arm64 image are not zImages.
    assert_eq!(
        ArmZImage::parse(&zimage(false, 0x016f_2819, 0, 0, 0)),
        Err(Error::BadMagic)
    );
    assert_eq!(
        ArmZImage::parse(&zimage(false, 0, 0, 0, 0)),
        Err(Error::BadMagic)
    );
    assert_eq!(ArmZImage::parse(&arm64(0, 1, 0, 0)), Err(Error::BadMagic));
    let ok = zimage(false, 0x016f_2818, 1, 2, 3);
    assert_eq!(ArmZImage::parse(&ok[..0x3b]), Err(Error::Truncated));
    assert_eq!(ArmZImage::parse(&ok[..0x3c]).map(|h| h.table_offset), Ok(3));
}

#[test]
#[ignore = "arm.zimage.table: not built (M7); the meaning of the extension table is not documented in anything read"]
fn arm_zimage_table() {}

/// A zImage with the EFI stub: `MZ` as the first word of the image, the header words and a PE32 header at 0x40,
/// typed from `efi-header.S` (v6.12).
fn efi_zimage() -> Vec<u8> {
    let mut b = zimage(false, 0x016f_2818, 0, 0x2000, 0x2000);
    b.resize(0x1200, 0);
    put(&mut b, 0, &(0x5a4du32 | (0xe225 << 16)).to_le_bytes());
    put(&mut b, 0x3c, &0x40u32.to_le_bytes());
    let pe = pe32(
        0x1c2,
        0x1010,
        &[(b".text", 0x1000, 0x100), (b".data", 0x1100, 0x100)],
    );
    put(&mut b, 0x40, &pe);
    b
}

/// A PE header (signature, COFF header, a PE32 or PE32+ optional header of 0x60 bytes by machine, and the section
/// table), typed from the PE format's field tables. Sections have the same RVA and file offset.
fn pe32(machine: u16, entry: u32, sections: &[(&[u8], u32, u32)]) -> Vec<u8> {
    let magic: u16 = if machine == 0xaa64 { 0x20b } else { 0x10b };
    let opt = 0x60usize;
    let mut p = vec![0u8; 24 + opt + sections.len() * 40];
    put(&mut p, 0, b"PE\0\0");
    put(&mut p, 4, &machine.to_le_bytes());
    put(
        &mut p,
        6,
        &u16::try_from(sections.len()).unwrap().to_le_bytes(),
    );
    put(&mut p, 20, &u16::try_from(opt).unwrap().to_le_bytes());
    put(&mut p, 24, &magic.to_le_bytes());
    put(&mut p, 24 + 16, &entry.to_le_bytes());
    for (i, (name, at, size)) in sections.iter().enumerate() {
        let s = 24 + opt + i * 40;
        put(&mut p, s, name);
        put(&mut p, s + 8, &size.to_le_bytes());
        put(&mut p, s + 12, &at.to_le_bytes());
        put(&mut p, s + 16, &size.to_le_bytes());
        put(&mut p, s + 20, &at.to_le_bytes());
    }
    p
}

// `uimage.header` and `uimage.codes` are built: their tests moved to `tests/uimage.rs`.

#[test]
#[ignore = "uimage.multi: not built (M7); blocked on a source (docs/sources.md)"]
fn uimage_multi() {}

#[test]
fn fit_hash() {
    // The data and its digests, computed with Python's `hashlib` and `zlib`.
    const DATA: &[u8] = b"vmlinuxkit fit kernel data\x00\x01\x02";
    const CRC: [u8; 4] = [0xc2, 0xd9, 0x33, 0x07];
    const SHA1: [u8; 20] = [
        0xe0, 0x5f, 0x92, 0xe6, 0xcd, 0x55, 0x11, 0x51, 0x59, 0x52, 0xcb, 0x4b, 0xb6, 0x64, 0x03,
        0x80, 0x2a, 0xf5, 0x8a, 0xa7,
    ];
    const SHA256: [u8; 32] = [
        0xce, 0x11, 0x93, 0x9e, 0x28, 0xd5, 0x43, 0xe5, 0xf4, 0x47, 0x2a, 0xb7, 0x5a, 0x06, 0xf8,
        0x99, 0xe8, 0xdc, 0x8a, 0xa9, 0xda, 0x4d, 0x4a, 0x50, 0x27, 0x96, 0x02, 0x3e, 0xa3, 0x07,
        0x34, 0x47,
    ];

    /// Returns the recorded digest, and only for exactly the recorded bytes.
    struct Recorded {
        sha256: bool,
        calls: Vec<(DigestAlgorithm, usize)>,
    }
    impl DigestProvider for Recorded {
        fn digest(&mut self, a: DigestAlgorithm, data: &[u8], out: &mut [u8]) -> bool {
            self.calls.push((a, out.len()));
            assert_eq!(data, DATA);
            match a {
                DigestAlgorithm::Sha1 => out.copy_from_slice(&SHA1),
                DigestAlgorithm::Sha256 if self.sha256 => out.copy_from_slice(&SHA256),
                _ => return false,
            }
            true
        }
    }

    let hash =
        |n: &str, algo: &str, value: &[u8]| node(n, vec![pstr("algo", algo), prop("value", value)]);
    let mut wrong_crc = CRC;
    wrong_crc[3] ^= 1;
    let mut wrong_sha1 = SHA1;
    wrong_sha1[19] ^= 1;
    let mut long_crc = CRC.to_vec();
    long_crc.push(0);
    let k = kernel_node(
        "kernel",
        "k",
        vec![
            prop("data", DATA),
            hash("hash-1", "crc32", &CRC),
            hash("hash-2", "crc32", &wrong_crc),
            hash("hash-3", "crc32", &CRC[..3]),
            hash("hash-4", "sha1", &SHA1),
            hash("hash-5", "sha1", &wrong_sha1),
            hash("hash-6", "sha256", &SHA256),
            hash("hash-7", "sha256", &SHA256[..31]),
            hash("hash-8", "md5", &[0; 16]),
            hash("hash-9", "CRC32", &CRC),
            node("hash-10", vec![prop("value", &CRC)]),
            node("hash-11", vec![pstr("algo", "crc32")]),
            hash("hash-12", "crc32", &long_crc),
        ],
    );
    let b = build(&fit_tree(vec![k], vec![], None), &Opts::default());
    let fit = Fit::parse(&b).unwrap();
    let image = fit.image("kernel").unwrap().unwrap();
    let hashes: Vec<_> = image.hashes().map(Result::unwrap).collect();
    let mut with = Recorded {
        sha256: true,
        calls: Vec::new(),
    };
    let got: Vec<_> = hashes
        .iter()
        .map(|h| image.check_hash(h, &mut with))
        .collect();
    let (ok, bad, other) = (
        Ok(HashCheck::Match),
        Ok(HashCheck::Mismatch),
        Ok(HashCheck::Unsupported),
    );
    let missing = Err(Error::Missing);
    assert_eq!(
        got,
        [
            ok, bad, bad, ok, bad, ok, bad, other, other, missing, missing, bad
        ]
    );
    assert_eq!(with.calls[0], (DigestAlgorithm::Sha1, 20));
    assert_eq!(with.calls[2], (DigestAlgorithm::Sha256, 32));

    // Without SHA-256, or without any digest, only what is implemented is answered; CRC-32 always is.
    let mut without = Recorded {
        sha256: false,
        calls: Vec::new(),
    };
    assert_eq!(image.check_hash(&hashes[5], &mut without), other);
    assert_eq!(image.check_hash(&hashes[0], &mut NoDigests), ok);
    assert_eq!(image.check_hash(&hashes[3], &mut NoDigests), other);

    // Data that is not in the file is an error, not a mismatch.
    let gone = node(
        "gone",
        vec![
            pstr("type", "kernel"),
            pu32("data-offset", 0x1000),
            pu32("data-size", 4),
            hash("hash-1", "crc32", &CRC),
        ],
    );
    let b = build(&fit_tree(vec![gone], vec![], None), &Opts::default());
    let image = Fit::parse(&b).unwrap().image("gone").unwrap().unwrap();
    let h = image.hashes().next().unwrap().unwrap();
    assert_eq!(image.check_hash(&h, &mut NoDigests), Err(Error::OutOfRange));
}

/// A property name is looked up in the strings block once per property, so the lookup is bounded: without the bound
/// one long name shared by every property makes reading the tree quadratic (a 4 MiB input took minutes).
#[test]
fn fdt_property_name_cap() {
    let tree = |len: usize| {
        let name = "n".repeat(len);
        build(&node("", vec![prop(&name, &[])]), &Opts::default())
    };
    let longest = tree(MAX_PROPERTY_NAME);
    let fdt = Fdt::parse(&longest).unwrap();
    let p = fdt.root().unwrap().properties().next().unwrap().unwrap();
    assert_eq!(p.name.len(), MAX_PROPERTY_NAME);
    let long = tree(MAX_PROPERTY_NAME + 1);
    let fdt = Fdt::parse(&long).unwrap();
    assert_eq!(walk_err(&long), Some(Error::Limit));
    let first = fdt.root().unwrap().properties().next().unwrap();
    assert_eq!(first.err(), Some(Error::Limit));
    assert_eq!(identify(&long).issue, Some(Error::Limit));
}
