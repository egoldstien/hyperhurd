//! Built rows have tests; the others are stubs that stay `#[ignore]` with their row id until built, never deleted.

use bootkit::sbat::{self, SbatError};

mod common;
use common::{AMD64, Sec, build, name};

#[test]
fn sbat_csv() {
    // Examples printed in shim SBAT.md: a .sbat section and a SbatLevel payload.
    let sbat = b"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n\
        grub.debian,2,Debian,grub2,2.04-13,https://packages.debian.org/source/sid/grub2\n";
    let v = sbat::parse(sbat).unwrap();
    assert_eq!(v.len(), 2);
    assert_eq!(v[0].component, "sbat");
    assert_eq!(v[0].generation, 1);
    assert_eq!(v[0].vendor_name, Some("SBAT Version"));
    assert_eq!(v[1].component, "grub.debian");
    assert_eq!(v[1].generation, 2);
    assert_eq!(v[1].package_name, Some("grub2"));
    assert_eq!(v[1].version, Some("2.04-13"));
    assert_eq!(
        v[1].url,
        Some("https://packages.debian.org/source/sid/grub2")
    );

    let level = sbat::parse(b"sbat,1\nshim,1\ngrub,2\ngrub.fedora,2\n").unwrap();
    assert_eq!(level.len(), 4);
    assert_eq!(level[3].component, "grub.fedora");
    assert_eq!(level[3].generation, 2);
    assert_eq!(level[3].vendor_name, None);

    // section padding is ignored; an extra comma stays in the url
    let padded = sbat::parse(b"a,1,v,p,1,http://x/?a,b\n\0\0\0").unwrap();
    assert_eq!(padded.len(), 1);
    assert_eq!(padded[0].url, Some("http://x/?a,b"));

    assert_eq!(sbat::parse(b"grub\n"), Err(SbatError::MissingGeneration(1)));
    assert_eq!(
        sbat::parse(b"sbat,1\ngrub,x\n"),
        Err(SbatError::BadGeneration(2))
    );
    assert_eq!(sbat::parse(b",1\n"), Err(SbatError::EmptyComponent(1)));
    assert_eq!(
        sbat::parse("g,1,\u{e9}\n".as_bytes()),
        Err(SbatError::NotAscii)
    );
    assert_eq!(sbat::parse(b"").unwrap().len(), 0);
}

#[test]
fn sbat_section() {
    let text = b"sbat,1,SBAT Version,sbat,1,u\ngrub,2\n";
    let img = build(
        AMD64,
        10,
        &[
            Sec {
                name: name(".text"),
                data: b"code",
            },
            Sec {
                name: name(".sbat"),
                data: text,
            },
        ],
    );
    // The raw range is returned whole: the text and the zero padding to the file alignment.
    let raw = sbat::section(&img).unwrap();
    assert_eq!(raw.len(), 0x200);
    assert_eq!(&raw[..text.len()], text);
    assert!(raw[text.len()..].iter().all(|&b| b == 0));
    let v = sbat::parse_image(&img).unwrap();
    assert_eq!(v.len(), 2);
    assert_eq!((v[1].component, v[1].generation), ("grub", 2));

    // Name matching is exact: neither a longer name nor a different case is `.sbat`.
    for n in [".sbatx", ".SBAT", "sbat", ".sba", ".sbat.x"] {
        let img = build(
            AMD64,
            10,
            &[Sec {
                name: name(n),
                data: text,
            }],
        );
        assert_eq!(sbat::section(&img), Err(sbat::SectionError::Missing), "{n}");
    }
    // A name that fills all eight bytes has no terminator and is not `.sbat`.
    let img = build(
        AMD64,
        10,
        &[Sec {
            name: *b".sbat123",
            data: text,
        }],
    );
    assert_eq!(sbat::section(&img), Err(sbat::SectionError::Missing));
    // Two sections of that name: none is chosen.
    let img = build(
        AMD64,
        10,
        &[
            Sec {
                name: name(".sbat"),
                data: text,
            },
            Sec {
                name: name(".sbat"),
                data: text,
            },
        ],
    );
    assert_eq!(sbat::section(&img), Err(sbat::SectionError::Duplicate));
    // An empty section is an empty slice and no entries.
    let img = build(
        AMD64,
        10,
        &[Sec {
            name: name(".sbat"),
            data: b"",
        }],
    );
    assert_eq!(sbat::section(&img), Ok(&[][..]));
    assert_eq!(sbat::parse_image(&img), Ok(vec![]));
    // The section's text is still judged by `parse`.
    let img = build(
        AMD64,
        10,
        &[Sec {
            name: name(".sbat"),
            data: b"grub,x\n",
        }],
    );
    assert_eq!(
        sbat::parse_image(&img),
        Err(sbat::ImageError::Text(sbat::SbatError::BadGeneration(1)))
    );
}

#[test]
fn sbat_section_hostile() {
    let text = b"sbat,1\n";
    let img = build(
        AMD64,
        10,
        &[Sec {
            name: name(".sbat"),
            data: text,
        }],
    );
    let table = 0x84 + 20 + 112;
    // Every prefix: an error or the text, never a panic; a cut inside the data is refused.
    for n in 0..=img.len() {
        let r = sbat::section(&img[..n]);
        if n < img.len() {
            assert!(r.is_err(), "prefix {n}");
        }
    }
    // SizeOfRawData and PointerToRawData of u32::MAX: refused, not allocated or sliced.
    for (at, v) in [
        (table + 16, u32::MAX),
        (table + 20, u32::MAX),
        (table + 20, 0x201),
    ] {
        let mut bad = img.clone();
        bad[at..at + 4].copy_from_slice(&v.to_le_bytes());
        assert!(sbat::section(&bad).is_err(), "{at} {v:#x}");
    }
    // A raw size of zero ignores the pointer, as pekit documents.
    let mut zero = img.clone();
    zero[table + 16..table + 20].copy_from_slice(&0u32.to_le_bytes());
    zero[table + 20..table + 24].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(sbat::section(&zero), Ok(&[][..]));
    // A huge declared section count: refused by pekit's cap.
    let mut many = img.clone();
    many[0x84 + 2..0x84 + 4].copy_from_slice(&u16::MAX.to_le_bytes());
    assert!(sbat::section(&many).is_err());
    // A table that claims more sections than the buffer holds.
    let mut some = img[..table + 40].to_vec();
    some[0x84 + 2..0x84 + 4].copy_from_slice(&90u16.to_le_bytes());
    assert!(sbat::section(&some).is_err());
    // Not a PE at all.
    assert!(sbat::section(&[]).is_err());
    assert!(sbat::section(&[0xFF; 512]).is_err());
}

#[test]
fn sbat_level() {
    // The payloads printed in shim SBAT.md, "UEFI SBAT Variable content".
    let start = sbat::parse_level(b"sbat,1\nshim,1\ngrub,1\ngrub.fedora,2\n").unwrap();
    assert_eq!(start.format_generation(), Some(1));
    let seen: Vec<_> = start
        .minimums
        .iter()
        .map(|m| (m.name, m.generation, m.rest, m.product_specific()))
        .collect();
    assert_eq!(
        seen,
        [
            ("sbat", 1, None, None),
            ("shim", 1, None, None),
            ("grub", 1, None, None),
            ("grub.fedora", 2, None, Some(("grub", "fedora"))),
        ]
    );
    let reduced = sbat::parse_level(b"sbat,1\nshim,1\ngrub,3\n").unwrap();
    assert_eq!(reduced.minimums.len(), 3);
    assert_eq!(reduced.minimums[2].generation, 3);

    // not in the examples: further fields are kept as written; padding is ignored
    let more = sbat::parse_level(b"grub,4,x,y\nsbat,7\n\0\0").unwrap();
    assert_eq!(more.minimums[0].rest, Some("x,y"));
    assert_eq!(more.format_generation(), Some(7));
    // no `sbat` line, repeated names kept, dots at the edges are not a product
    let odd = sbat::parse_level(b".a,1\nb.,1\nc.d.e,1\nc.d.e,2\n").unwrap();
    assert_eq!(odd.format_generation(), None);
    assert_eq!(odd.minimums.len(), 4);
    assert_eq!(odd.minimums[0].product_specific(), None);
    assert_eq!(odd.minimums[1].product_specific(), None);
    assert_eq!(odd.minimums[2].product_specific(), Some(("c", "d.e")));

    assert_eq!(
        sbat::parse_level(b"sbat,1\ngrub\n"),
        Err(SbatError::MissingGeneration(2))
    );
    assert_eq!(
        sbat::parse_level(b"grub,-1\n"),
        Err(SbatError::BadGeneration(1))
    );
    assert_eq!(sbat::parse_level(&[0xFF]), Err(SbatError::NotAscii));
}

/// `sbat.grub` is a documentation row. GRUB's manual says only that a CSV file is copied as is into the `.sbat`
/// section; this file is the crate's own construction (names, numbers and URLs are made up, it is not a GRUB or
/// distribution example) shaped as that CSV: the upstream `grub` line first, then a vendor line.
#[test]
fn sbat_grub() {
    let csv = b"sbat,1,SBAT Version,sbat,1,https://example.invalid/SBAT.md\n\
        grub,3,Free Software Foundation,grub,2.14,https://example.invalid/grub\n\
        grub.example,1,Example Vendor,grub2,2.14-1,https://example.invalid/pkg/grub2\n";
    let v = sbat::parse(csv).unwrap();
    assert_eq!(v.len(), 3);
    // file order is kept, so a caller can see which line is the `grub` line and which is the vendor's
    assert_eq!(v[1].component, "grub");
    assert_eq!(v[1].generation, 3);
    assert_eq!(v[1].vendor_name, Some("Free Software Foundation"));
    assert_eq!(v[1].version, Some("2.14"));
    assert_eq!(v[2].component, "grub.example");
    assert_eq!(v[2].generation, 1);
    assert_eq!(v[2].package_name, Some("grub2"));
    assert_eq!(v[2].version, Some("2.14-1"));
    assert_eq!(v[2].url, Some("https://example.invalid/pkg/grub2"));
    // the dot form of the vendor line is the one `sbat.level` already describes
    let level = sbat::parse_level(csv).unwrap();
    assert_eq!(level.minimums[1].name, "grub");
    assert_eq!(level.minimums[1].product_specific(), None);
    assert_eq!(
        level.minimums[2].product_specific(),
        Some(("grub", "example"))
    );
}

/// The certificate table directory entries that are wrong in each way a signature block can be: past the end of
/// the file, a size that runs past it, overlapping the `.sbat` section, and inside the headers.
#[test]
fn sbat_section_survives_bad_certificate_table() {
    use common::build_cert;
    use pekit::header::{DataDirectory, Headers};

    let text = b"sbat,1,SBAT Version,sbat,1,u\ngrub,2\n";
    let secs = [
        Sec {
            name: name(".text"),
            data: b"code",
        },
        Sec {
            name: name(".sbat"),
            data: text,
        },
    ];
    // `.sbat` is the second section: raw data at 0x400.
    for (offset, size) in [
        (0xFFFF_FFF0, 0x100),
        (0x200, 0xFFFF_FFFF),
        (0xFFFF_FFFF, 0xFFFF_FFFF),
        (0x400, 0x200),
        (0x300, 0x400),
        (0x10, 0x10),
    ] {
        let img = build_cert(AMD64, 10, &secs, Some((offset, size)));
        // The builder put the entry where pekit reads it.
        let h = Headers::parse(&img, &pekit::Limits::default()).unwrap();
        assert_eq!(
            h.certificate_directory(),
            Some(DataDirectory {
                virtual_address: offset,
                size
            })
        );
        let raw = sbat::section(&img).unwrap_or_else(|e| panic!("{offset:#x},{size:#x}: {e:?}"));
        assert_eq!(&raw[..text.len()], text, "{offset:#x},{size:#x}");
        assert_eq!(sbat::parse_image(&img).unwrap().len(), 2);
    }
}

/// A name field of `.sbat`, a NUL, then more bytes matches: `pekit`'s `name_bytes()` stops at the first NUL.
/// This pins today's behaviour; it is not a claim that such an image is well formed.
#[test]
fn sbat_section_name_with_bytes_after_the_nul_matches() {
    let text = b"sbat,1\n";
    for n in [*b".sbat\0X\0", *b".sbat\0\0\0", *b".sbat\0\xFF\xFF"] {
        let img = build(
            AMD64,
            10,
            &[Sec {
                name: n,
                data: text,
            }],
        );
        let raw = sbat::section(&img).unwrap_or_else(|e| panic!("{n:?}: {e:?}"));
        assert_eq!(&raw[..text.len()], text, "{n:?}");
    }
}
