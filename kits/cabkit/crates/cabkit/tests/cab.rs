//! Tests for the cabinet structure rows. Layouts come from `cabread` (the cabinet page is not in
//! `primarysource`), so these are evidence for this crate's reading, not a confirmation of the page.

#![allow(clippy::many_single_char_names)]

use cabkit::cab::{Cabinet, Compression, checksum};
use cabkit::{Error, Limits};

/// "Microsoft Cabinet Format", "A Sample Cabinet File" as reproduced in cabread's tests: two stored text files.
const SAMPLE: [u8; 253] = {
    let hex = "4D534346000000 00FD000000000000002C00000000000000030101000200000022060000 5E00000001000000 4D000000 00000000 00006C22BA59 20006865 6C6C6F2E 6300 4A000000 4D000000 00006C22E759 200077656C636F6D652E6300 BD5AA630 97009700 \
2369 6E636C75 6465203C 73746469 6F2E683E 0D0A0D0A 766F6964 206D6169 6E28766F 6964290D 0A7B0D0A 20202020 7072696E 74662822 48656C6C 6F2C2077 6F726C64 215C6E22 293B0D0A 7D0D0A23 696E636C 75646520 3C737464 696F2E68 3E0D0A0D 0A766F69 64206D61 696E2876 6F696429 0D0A7B0D 0A202020 20707269 6E746628 2257656C 636F6D65 215C6E22 293B0D0A 7D0D0A0D 0A";
    let b = hex.as_bytes();
    let mut out = [0u8; 253];
    let (mut i, mut n, mut hi) = (0, 0, true);
    let mut cur = 0u8;
    while i < b.len() {
        let c = b[i];
        i += 1;
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'A'..=b'F' => c - b'A' + 10,
            _ => continue,
        };
        if hi {
            cur = v << 4;
        } else {
            out[n] = cur | v;
            n += 1;
        }
        hi = !hi;
    }
    assert!(n == 253 && hi);
    out
};

const HELLO: &[u8] =
    b"#include <stdio.h>\r\n\r\nvoid main(void)\r\n{\r\n    printf(\"Hello, world!\\n\");\r\n}\r\n";
const WELCOME: &[u8] =
    b"#include <stdio.h>\r\n\r\nvoid main(void)\r\n{\r\n    printf(\"Welcome!\\n\");\r\n}\r\n\r\n";

struct FileSpec {
    name: Vec<u8>,
    folder: u16,
    offset: u32,
    size: u32,
    attribs: u16,
}

#[derive(Default)]
struct Spec {
    /// (typeCompress, stored payload per block, cbUncomp override)
    folders: Vec<(u16, Vec<Vec<u8>>)>,
    files: Vec<FileSpec>,
    reserve: Option<(Vec<u8>, u8, u8)>,
    csum: bool,
}

fn file(name: &str, folder: u16, offset: u32, size: u32) -> FileSpec {
    FileSpec {
        name: name.as_bytes().to_vec(),
        folder,
        offset,
        size,
        attribs: 0x20,
    }
}

fn put16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn put32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn build(s: &Spec) -> Vec<u8> {
    let (hres, fres, dres) = s.reserve.clone().unwrap_or((vec![], 0, 0));
    let flags: u16 = if s.reserve.is_some() { 4 } else { 0 };
    let mut head = Vec::new();
    if s.reserve.is_some() {
        put16(&mut head, u16::try_from(hres.len()).unwrap());
        head.push(fres);
        head.push(dres);
        head.extend_from_slice(&hres);
    }
    let folder_stride = 8 + usize::from(fres);
    let mut files = Vec::new();
    for f in &s.files {
        put32(&mut files, f.size);
        put32(&mut files, f.offset);
        put16(&mut files, f.folder);
        put16(&mut files, 0x226C);
        put16(&mut files, 0x59BA);
        put16(&mut files, f.attribs);
        files.extend_from_slice(&f.name);
        files.push(0);
    }
    let coff_files = 36 + head.len() + s.folders.len() * folder_stride;
    let data_start = coff_files + files.len();
    let mut folder_bytes = Vec::new();
    let mut data = Vec::new();
    for (tc, blocks) in &s.folders {
        put32(
            &mut folder_bytes,
            u32::try_from(data_start + data.len()).unwrap(),
        );
        put16(&mut folder_bytes, u16::try_from(blocks.len()).unwrap());
        put16(&mut folder_bytes, *tc);
        folder_bytes.extend(std::iter::repeat_n(0xAB, usize::from(fres)));
        for p in blocks {
            let mut sizes = Vec::new();
            put16(&mut sizes, u16::try_from(p.len()).unwrap());
            put16(&mut sizes, u16::try_from(p.len()).unwrap());
            let c = if s.csum && dres == 0 {
                checksum(&sizes, checksum(p, 0))
            } else {
                0
            };
            put32(&mut data, c);
            data.extend_from_slice(&sizes);
            data.extend(std::iter::repeat_n(0xCD, usize::from(dres)));
            data.extend_from_slice(p);
        }
    }
    let total = data_start + data.len();
    let mut out = b"MSCF".to_vec();
    put32(&mut out, 0);
    put32(&mut out, u32::try_from(total).unwrap());
    put32(&mut out, 0);
    put32(&mut out, u32::try_from(coff_files).unwrap());
    put32(&mut out, 0);
    out.extend_from_slice(&[3, 1]);
    put16(&mut out, u16::try_from(s.folders.len()).unwrap());
    put16(&mut out, u16::try_from(s.files.len()).unwrap());
    put16(&mut out, flags);
    put16(&mut out, 0x0622);
    put16(&mut out, 0);
    out.extend(head);
    out.extend(folder_bytes);
    out.extend(files);
    out.extend(data);
    out
}

fn simple() -> Spec {
    Spec {
        folders: vec![(0, vec![b"hello ".to_vec(), b"world".to_vec()])],
        files: vec![file("a.txt", 0, 0, 5), file("b.txt", 0, 6, 5)],
        reserve: None,
        csum: true,
    }
}

fn lim() -> Limits {
    Limits::default()
}

fn parse_err(bytes: &[u8]) -> Error {
    Cabinet::parse(bytes, &lim()).unwrap_err()
}

#[test]
fn row_cab_header() {
    // The sample from the page parses and its header fields read back.
    let c = Cabinet::parse(&SAMPLE, &lim()).unwrap();
    assert_eq!(c.version(), (1, 3));
    assert_eq!(c.set_id(), 0x0622);
    assert_eq!(c.cabinet_index(), 0);
    assert_eq!(c.folders().len(), 1);
    assert_eq!(c.files().len(), 2);

    let good = build(&simple());
    // wrong signature
    let mut b = good.clone();
    b[0] = b'X';
    assert!(matches!(parse_err(&b), Error::Malformed(_)));
    // cbCabinet is not the input length
    let mut b = good.clone();
    b[8] ^= 1;
    assert!(matches!(parse_err(&b), Error::Malformed(m) if m.contains("cbCabinet")));
    assert!(matches!(
        parse_err(&good[..good.len() - 1]),
        Error::Malformed(_)
    ));
    // major version 2
    let mut b = good.clone();
    b[25] = 2;
    assert!(matches!(parse_err(&b), Error::Unsupported(_)));
    // reserved flag bit
    let mut b = good.clone();
    b[30] = 0x08;
    assert!(matches!(parse_err(&b), Error::Malformed(m) if m.contains("reserved")));
    // set flags are refused by name (cab.set is another row)
    let mut b = good.clone();
    b[30] = 0x01;
    assert!(matches!(parse_err(&b), Error::Unsupported(_)));
    // coffFiles pointing outside the input, and into the folder array
    let mut b = good.clone();
    b[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(parse_err(&b), Error::Malformed(_)));
    let mut b = good.clone();
    b[16..20].copy_from_slice(&36u32.to_le_bytes());
    assert!(matches!(parse_err(&b), Error::Malformed(_)));
    // a count that cannot fit
    let mut b = good;
    b[26..28].copy_from_slice(&1000u16.to_le_bytes());
    assert!(matches!(parse_err(&b), Error::Malformed(_)));
    // too short for a header
    assert!(matches!(parse_err(b"MSCF"), Error::Malformed(_)));
}

#[test]
fn row_cab_reserve() {
    let mut s = simple();
    s.reserve = Some((vec![1, 2, 3], 2, 4));
    s.csum = false;
    let b = build(&s);
    let c = Cabinet::parse(&b, &lim()).unwrap();
    assert_eq!(c.header_reserve(), &[1, 2, 3]);
    assert_eq!(c.folders()[0].reserve, &[0xAB, 0xAB]);
    let blocks: Vec<_> = c.blocks(0).unwrap().collect::<Result<_, _>>().unwrap();
    assert_eq!(blocks[0].reserve, &[0xCD; 4]);
    assert_eq!(blocks[0].payload, b"hello ");
    assert_eq!(c.member("b.txt", &lim()).unwrap(), b"world");

    // cbCFHeader above 60,000 is refused
    let mut b = build(&s);
    b[36..38].copy_from_slice(&60_001u16.to_le_bytes());
    assert!(matches!(parse_err(&b), Error::Malformed(m) if m.contains("60,000")));
    // a header reserve that runs past the end
    let mut b = build(&s);
    b[36..38].copy_from_slice(&60_000u16.to_le_bytes());
    assert!(matches!(parse_err(&b), Error::Malformed(_)));
    // a checksum with a per-block reserve is refused, not guessed
    let mut b = build(&s);
    let at = u32::from_le_bytes(b[40 + 3..40 + 3 + 4].try_into().unwrap()); // coffCabStart of folder 0
    b[at as usize] = 1;
    let c = Cabinet::parse(&b, &lim()).unwrap();
    assert!(matches!(
        c.blocks(0).unwrap().next().unwrap(),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn row_cab_folder() {
    let c = Cabinet::parse(&SAMPLE, &lim()).unwrap();
    let f = c.folders()[0];
    assert_eq!(f.data_offset, 0x5E);
    assert_eq!(f.block_count, 1);
    assert_eq!(f.compression, Compression::Stored);
    assert_eq!(f.uncompressed_size, 0x97);

    let s = Spec {
        folders: vec![
            (0, vec![b"x".to_vec()]),
            (1, vec![b"y".to_vec()]),
            (0x1503, vec![b"z".to_vec()]),
            (0x0002, vec![b"q".to_vec()]),
        ],
        files: vec![],
        reserve: None,
        csum: false,
    };
    // MSZIP block of one byte violates nothing at the header level (cbData <= 32 KB + 12).
    let b = build(&s);
    let c = Cabinet::parse(&b, &lim()).unwrap();
    let kinds: Vec<_> = c.folders().iter().map(|f| f.compression).collect();
    assert_eq!(
        kinds,
        [
            Compression::Stored,
            Compression::Mszip,
            Compression::Lzx { window: 21 },
            Compression::Quantum
        ]
    );
    // coffCabStart past the end
    let mut b = build(&simple());
    b[36..40].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(parse_err(&b), Error::Malformed(_)));
    // cCFData larger than the data present
    let mut b = build(&simple());
    b[40..42].copy_from_slice(&9u16.to_le_bytes());
    assert!(matches!(parse_err(&b), Error::Malformed(_)));
    // folder cap
    let l = Limits {
        max_folders: 3,
        ..lim()
    };
    assert!(matches!(
        Cabinet::parse(&build(&s), &l),
        Err(Error::LimitExceeded(_))
    ));
    // unknown typeCompress and a bad LZX window are refused by name
    for tc in [0x0004u16, 0x0E03, 0x2203, 0x1513] {
        let mut s2 = simple();
        s2.folders[0].0 = tc;
        assert!(
            matches!(parse_err(&build(&s2)), Error::Unsupported(_)),
            "{tc:#x}"
        );
    }
}

#[test]
fn row_cab_file() {
    let c = Cabinet::parse(&SAMPLE, &lim()).unwrap();
    let f = c.files();
    assert_eq!(
        (f[0].name, f[0].size, f[0].offset, f[0].folder),
        ("hello.c", 0x4D, 0, 0)
    );
    assert_eq!(
        (f[1].name, f[1].size, f[1].offset),
        ("welcome.c", 0x4A, 0x4D)
    );
    assert_eq!((f[0].date, f[0].time, f[0].attribs), (0x226C, 0x59BA, 0x20));
    assert_eq!(f[1].time, 0x59E7);

    // a member that lies outside its folder
    let mut s = simple();
    s.files[1].size = 6;
    assert!(matches!(parse_err(&build(&s)), Error::Malformed(m) if m.contains("outside")));
    // offset + size overflowing u32 does not wrap
    let mut s = simple();
    s.files[1].offset = u32::MAX;
    s.files[1].size = 5;
    assert!(matches!(parse_err(&build(&s)), Error::Malformed(_)));
    // iFolder past the count
    let mut s = simple();
    s.files[0].folder = 7;
    assert!(matches!(parse_err(&build(&s)), Error::Malformed(_)));
    // continuation values are refused by name
    for v in [0xFFFDu16, 0xFFFE, 0xFFFF] {
        let mut s = simple();
        s.files[0].folder = v;
        assert!(
            matches!(parse_err(&build(&s)), Error::Unsupported(_)),
            "{v:#x}"
        );
    }
    // a file table that is cut short
    let b = build(&simple());
    let coff = u32::from_le_bytes(b[16..20].try_into().unwrap()) as usize;
    let mut cut = b[..coff + 10].to_vec();
    let n = u32::try_from(cut.len()).unwrap();
    cut[8..12].copy_from_slice(&n.to_le_bytes());
    assert!(matches!(parse_err(&cut), Error::Malformed(_)));
}

#[test]
fn row_cab_name() {
    let with = |name: &[u8], attribs: u16| {
        let mut s = simple();
        s.files = vec![FileSpec {
            name: name.to_vec(),
            folder: 0,
            offset: 0,
            size: 1,
            attribs,
        }];
        build(&s)
    };
    let b = with(b"dir\\a.txt", 0x20);
    assert_eq!(
        Cabinet::parse(&b, &lim()).unwrap().files()[0].name,
        "dir\\a.txt"
    );
    // UTF-8 with the flag
    let b = with("caf\u{e9}.txt".as_bytes(), 0xA0);
    assert_eq!(
        Cabinet::parse(&b, &lim()).unwrap().files()[0].name,
        "caf\u{e9}.txt"
    );
    // the same octets without the flag are locale-dependent: refused
    let b = with("caf\u{e9}.txt".as_bytes(), 0x20);
    assert!(matches!(parse_err(&b), Error::Unsupported(_)));
    // invalid UTF-8 with the flag
    assert!(matches!(
        parse_err(&with(&[0xFF, 0xFE], 0x80)),
        Error::Malformed(_)
    ));
    // a character above U+FFFF
    assert!(matches!(
        parse_err(&with("\u{1F600}".as_bytes(), 0x80)),
        Error::Malformed(_)
    ));
    // empty name
    assert!(matches!(parse_err(&with(b"", 0x20)), Error::Malformed(_)));
    // over-long name against Limits, and no NUL before the end of the input
    let l = Limits {
        max_name: 4,
        ..lim()
    };
    assert!(matches!(
        Cabinet::parse(&with(b"abcdefgh", 0x20), &l),
        Err(Error::LimitExceeded(_))
    ));
    // the file table is last in a cabinet with no data blocks: overwrite the final NUL
    let mut s = simple();
    s.folders[0].1 = vec![];
    s.files = vec![file("abc", 0, 0, 0)];
    let mut b = build(&s);
    let n = b.len();
    b[n - 1] = b'x';
    let e = parse_err(&b);
    assert!(
        matches!(e, Error::Malformed(m) if m.contains("NUL")),
        "{e:?}"
    );
}

#[test]
fn row_cab_data() {
    let b = build(&simple());
    let c = Cabinet::parse(&b, &lim()).unwrap();
    let got: Vec<_> = c.blocks(0).unwrap().map(|r| r.unwrap()).collect();
    assert_eq!(got.len(), 2);
    assert_eq!((got[0].cb_uncomp, got[0].payload), (6, &b"hello "[..]));
    assert_eq!((got[1].cb_uncomp, got[1].payload), (5, &b"world"[..]));
    assert!(matches!(c.blocks(1), Err(Error::Malformed(_))));

    let start = u32::from_le_bytes(b[36..40].try_into().unwrap()) as usize;
    // stored block whose cbData != cbUncomp
    let mut m = b.clone();
    m[start + 6] = 7;
    assert!(matches!(parse_err(&m), Error::Malformed(_)));
    // cbData running past the end
    let mut m = b.clone();
    m[start + 4] = 0xFF;
    m[start + 5] = 0x7F;
    m[start + 6] = 0xFF;
    m[start + 7] = 0x7F;
    assert!(matches!(parse_err(&m), Error::Malformed(_)));
    // cbUncomp of zero is a continuation: refused by name
    let mut m = b.clone();
    m[start + 4..start + 8].copy_from_slice(&[0, 0, 0, 0]);
    assert!(matches!(parse_err(&m), Error::Unsupported(_)));
    // cbUncomp above 32768
    let mut s = simple();
    s.folders[0].1 = vec![vec![0u8; 40_000]];
    s.files = vec![];
    assert!(matches!(parse_err(&build(&s)), Error::Malformed(_)));
    // MSZIP payload above 32 KB + 12 is refused at the header
    let mut s = simple();
    s.folders[0] = (1, vec![vec![0u8; 32 * 1024 + 13]]);
    s.files = vec![];
    // the builder writes cbUncomp = cbData, so the 32768 cap fires first; either way it is refused
    assert!(matches!(parse_err(&build(&s)), Error::Malformed(_)));
}

#[test]
fn row_cab_checksum() {
    // The sample's stored csum 0x30A65ABD pins the method (cabread's test does the same).
    let c = Cabinet::parse(&SAMPLE, &lim()).unwrap();
    let blocks: Vec<_> = c.blocks(0).unwrap().collect::<Result<_, _>>().unwrap();
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].payload.len(), 0x97);
    assert_eq!(
        checksum(&[0x97, 0, 0x97, 0], checksum(blocks[0].payload, 0)),
        0x30A6_5ABD
    );
    // odd tails pack first byte highest
    assert_eq!(checksum(&[1, 2, 3], 0), 0x0001_0203);
    assert_eq!(checksum(&[1, 2], 0), 0x0102);
    assert_eq!(checksum(&[1], 7), 6);
    assert_eq!(checksum(&[1, 0, 0, 0, 2], 0), 3);

    // a flipped payload byte is a checksum error, from the iterator and from member()
    let mut m = SAMPLE;
    m[0x5E + 8] ^= 1;
    let c = Cabinet::parse(&m, &lim()).unwrap();
    assert_eq!(
        c.blocks(0).unwrap().next().unwrap().unwrap_err(),
        Error::Checksum
    );
    assert_eq!(c.member("hello.c", &lim()).unwrap_err(), Error::Checksum);
    // csum zero means "not checked"
    let mut m = SAMPLE;
    m[0x5E..0x5E + 4].copy_from_slice(&[0; 4]);
    m[0x5E + 8] ^= 1;
    Cabinet::parse(&m, &lim())
        .unwrap()
        .member("hello.c", &lim())
        .unwrap();
}

#[test]
fn row_cab_stored() {
    let c = Cabinet::parse(&SAMPLE, &lim()).unwrap();
    assert_eq!(c.member("hello.c", &lim()).unwrap(), HELLO);
    assert_eq!(c.member("welcome.c", &lim()).unwrap(), WELCOME);
    // a member spanning two blocks, and a member in the middle of a block
    let b = build(&simple());
    let c = Cabinet::parse(&b, &lim()).unwrap();
    assert_eq!(c.member("a.txt", &lim()).unwrap(), b"hello");
    assert_eq!(c.member("b.txt", &lim()).unwrap(), b"world");
    let mut s = simple();
    s.files = vec![file("all", 0, 0, 11), file("mid", 0, 4, 4)];
    let b = build(&s);
    let c = Cabinet::parse(&b, &lim()).unwrap();
    assert_eq!(c.member("all", &lim()).unwrap(), b"hello world");
    assert_eq!(c.member("mid", &lim()).unwrap(), b"o wo");
    // an unknown name is an error, not a panic
    assert!(c.member("nope", &lim()).is_err());
    // Quantum is parsed and refused at use, by name; MSZIP and LZX folders reach their decoders, which refuse a
    // payload that is only stored text (the end-to-end tests are in `folders.rs`).
    for (tc, what) in [(1u16, "MSZIP"), (0x1503, "LZX"), (2, "Quantum")] {
        let mut s = simple();
        s.folders[0].0 = tc;
        let b = build(&s);
        let c = Cabinet::parse(&b, &lim()).unwrap();
        let r = c.member("a.txt", &lim());
        if what == "Quantum" {
            assert!(
                matches!(r, Err(Error::Unsupported(m)) if m.contains(what)),
                "{what}"
            );
        } else {
            assert!(r.is_err(), "{what}");
        }
    }
}

#[test]
fn row_cab_limits() {
    let d = Limits::default();
    for v in [
        d.max_input,
        d.max_folders,
        d.max_files,
        d.max_blocks_per_folder,
        d.max_name,
        d.max_member,
        d.max_output,
        d.max_ratio,
    ] {
        assert!(v > 0 && v < usize::MAX);
    }
    let b = build(&simple());
    let over = |l: Limits| matches!(Cabinet::parse(&b, &l), Err(Error::LimitExceeded(_)));
    assert!(over(Limits {
        max_input: b.len() - 1,
        ..d
    }));
    assert!(over(Limits { max_files: 1, ..d }));
    assert!(over(Limits {
        max_blocks_per_folder: 1,
        ..d
    }));
    assert!(over(Limits {
        max_output: 10,
        ..d
    }));
    assert!(!over(Limits {
        max_input: b.len(),
        max_output: 11,
        ..d
    }));
    // member size is checked before the member is read
    let c = Cabinet::parse(&b, &d).unwrap();
    assert!(matches!(
        c.member("a.txt", &Limits { max_member: 4, ..d }),
        Err(Error::LimitExceeded(_))
    ));
    // a huge declared cbFile with a huge limit still cannot allocate more than the folder holds
    let mut s = simple();
    s.files = vec![file("big", 0, 0, u32::MAX)];
    assert!(matches!(parse_err(&build(&s)), Error::Malformed(_)));
    // a cabinet with 65,535 declared files in 40 bytes of input is refused without allocating for them
    let mut m = build(&Spec {
        folders: vec![(0, vec![b"x".to_vec()])],
        ..Spec::default()
    });
    m[28..30].copy_from_slice(&u16::MAX.to_le_bytes());
    assert!(matches!(parse_err(&m), Error::Malformed(_)));
}

#[test]
fn row_io_sans() {
    // Only a slice goes in; blocks come out one at a time and later ones are not touched until asked for.
    let mut s = simple();
    s.folders[0].1 = vec![b"aa".to_vec(), b"bb".to_vec(), b"cc".to_vec()];
    s.files = vec![file("f", 0, 0, 2)];
    let mut b = build(&s);
    let c = Cabinet::parse(&b, &lim()).unwrap();
    let mut it = c.blocks(0).unwrap();
    assert_eq!(it.next().unwrap().unwrap().payload, b"aa");
    // member() of a member in the first block reads only that block
    assert_eq!(c.member("f", &lim()).unwrap(), b"aa");
    // damage the middle block's payload (each block is 8 + 2 bytes): later blocks are not read until asked for,
    // member() of a first-block member still works, and the iterator stops after the error
    let n = b.len();
    b[n - 11] ^= 1;
    let c = Cabinet::parse(&b, &lim()).unwrap();
    assert_eq!(c.member("f", &lim()).unwrap(), b"aa");
    let mut it = c.blocks(0).unwrap();
    assert!(it.next().unwrap().is_ok());
    assert_eq!(it.next().unwrap().unwrap_err(), Error::Checksum);
    assert!(it.next().is_none(), "the iterator is fused after an error");
}

/// Truncated and bit-flipped copies of the sample never panic and never yield a member that differs silently.
#[test]
fn no_panic_on_mutation() {
    let l = lim();
    let exercise = |bytes: &[u8]| {
        if let Ok(c) = Cabinet::parse(bytes, &l) {
            for f in c.files() {
                let _ = c.member(f.name, &l);
            }
            for i in 0..c.folders().len() {
                if let Ok(it) = c.blocks(i) {
                    for r in it {
                        let _ = r;
                    }
                }
            }
        }
    };
    for src in [SAMPLE.to_vec(), build(&simple())] {
        for n in 0..src.len() {
            exercise(&src[..n]);
        }
        for i in 0..src.len() {
            for bit in 0..8 {
                let mut m = src.clone();
                m[i] ^= 1 << bit;
                exercise(&m);
            }
        }
        // cbCabinet kept in step so structure, not the length check, is what gets exercised
        for n in 0..src.len() {
            let mut t = src[..n].to_vec();
            if t.len() >= 12 {
                let len = u32::try_from(t.len()).unwrap();
                t[8..12].copy_from_slice(&len.to_le_bytes());
            }
            exercise(&t);
        }
    }
}
