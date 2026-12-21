//! Tests for the `str.*` rows of `ROADMAP.md` (string tables, E17 and E10). Images are hand-built from
//! `docs/sources.md`; none is from a real file except in `real.rs`.

#[allow(dead_code)]
mod common;

use common::{DATA, Sh, Spec, all_specs};
use elfobjkit::shdr::{SHT_PROGBITS, SHT_STRTAB, SHT_SYMTAB};
use elfobjkit::strtab::{StringTable, string_at};
use elfobjkit::{Elf, Error, Violation};

/// The 25-byte table of the gABI's string-table figure (E17), written out byte by byte.
const FIGURE: [u8; 25] = [
    0, b'n', b'a', b'm', b'e', b'.', 0, b'V', b'a', b'r', b'i', b'a', b'b', b'l', b'e', 0, b'a',
    b'b', b'l', b'e', 0, 0, b'x', b'x', 0,
];

/// An image with section 0 null and section 1 of type `sh_type` holding `table` at `DATA`.
fn image(spec: &Spec, sh_type: u32, table: &[u8]) -> Vec<u8> {
    let sh = Sh {
        sh_type,
        offset: DATA as u64,
        size: table.len() as u64,
        ..Sh::default()
    };
    let mut img = spec.build(&[], &[Sh::default(), sh], DATA + table.len() + 8);
    img[DATA..DATA + table.len()].copy_from_slice(table);
    img
}

#[test]
fn string_at_index_stops_at_nul() {
    assert_eq!(string_at(&FIGURE, 1).unwrap(), b"name.");
    assert_eq!(string_at(&FIGURE, 7).unwrap(), b"Variable");
    assert_eq!(string_at(&FIGURE, 16).unwrap(), b"able");
    assert_eq!(string_at(&FIGURE, 22).unwrap(), b"xx");
    // The NUL itself is never part of the string; index 0, 20, 21 and 24 hold the empty string.
    for i in [0, 20, 21, 24] {
        assert_eq!(string_at(&FIGURE, i).unwrap(), b"", "index {i}");
    }
    // The same through a string-table section of a file, in every class and byte order.
    for spec in all_specs() {
        let img = image(&spec, SHT_STRTAB, &FIGURE);
        let elf = Elf::parse(&img).unwrap();
        let t = elf.string_table_at(1).unwrap();
        assert_eq!(t.bytes(), &FIGURE[..]);
        assert_eq!(t.get(7).unwrap(), b"Variable");
        assert_eq!(t.get(1).unwrap(), b"name.");
    }
}

#[test]
fn index_past_the_section_is_refused() {
    assert_eq!(string_at(&FIGURE, 24).unwrap(), b"");
    assert_eq!(
        string_at(&FIGURE, 25),
        Err(Error::BadStringIndex {
            index: 25,
            size: 25
        })
    );
    assert_eq!(
        string_at(&FIGURE, 26),
        Err(Error::BadStringIndex {
            index: 26,
            size: 25
        })
    );
    for huge in [u64::from(u32::MAX), u64::MAX, 1 << 63] {
        assert_eq!(
            string_at(&FIGURE, huge),
            Err(Error::BadStringIndex {
                index: huge,
                size: 25
            })
        );
    }
    // The table is the section, not the buffer: bytes that follow the section are never reached.
    let spec = Spec::elf64();
    let mut img = image(&spec, SHT_STRTAB, b"\0ab\0");
    img[DATA + 4..DATA + 8].copy_from_slice(b"cd\0\0");
    let elf = Elf::parse(&img).unwrap();
    let t = elf.string_table_at(1).unwrap();
    assert_eq!(t.get(2).unwrap(), b"b");
    assert_eq!(t.get(3).unwrap(), b"");
    assert_eq!(t.get(4), Err(Error::BadStringIndex { index: 4, size: 4 }));
}

#[test]
fn unterminated_string_is_refused() {
    let table = b"\0abc";
    assert_eq!(string_at(table, 0).unwrap(), b"");
    for i in 1..4 {
        assert_eq!(
            string_at(table, i),
            Err(Error::Unterminated { what: "string" }),
            "index {i}"
        );
    }
    // Bytes after the section hold a NUL, but the search stops at the section's end.
    for spec in all_specs() {
        let mut img = image(&spec, SHT_STRTAB, b"\0abc");
        img[DATA + 4] = 0;
        let elf = Elf::parse(&img).unwrap();
        assert_eq!(
            elf.string_table_at(1).unwrap().get(1),
            Err(Error::Unterminated { what: "string" })
        );
    }
}

#[test]
fn empty_table_accepts_only_zero() {
    assert_eq!(string_at(&[], 0).unwrap(), b"");
    for i in [1, 2, u64::MAX] {
        assert_eq!(
            string_at(&[], i),
            Err(Error::BadStringIndex { index: i, size: 0 })
        );
    }
    for spec in all_specs() {
        let img = image(&spec, SHT_STRTAB, &[]);
        let elf = Elf::parse(&img).unwrap();
        let t = elf.string_table_at(1).unwrap();
        assert_eq!(t.get(0).unwrap(), b"");
        assert_eq!(t.get(1), Err(Error::BadStringIndex { index: 1, size: 0 }));
        // An empty table is allowed, so neither end rule applies to it.
        assert_eq!(elf.string_table_violations(), Vec::new());
    }
}

#[test]
fn suffix_indexes_work() {
    // 11 and 16 are "able" (the tail of "Variable", and its own copy), 8 is a suffix of "Variable".
    assert_eq!(string_at(&FIGURE, 11).unwrap(), b"able");
    assert_eq!(string_at(&FIGURE, 8).unwrap(), b"ariable");
    assert_eq!(string_at(&FIGURE, 14).unwrap(), b"e");
    assert_eq!(string_at(&FIGURE, 2).unwrap(), b"ame.");
    assert_eq!(string_at(&FIGURE, 5).unwrap(), b".");
    // A suffix of the last string reaches its NUL, which is empty.
    assert_eq!(string_at(&FIGURE, 23).unwrap(), b"x");
}

#[test]
fn non_strtab_is_refused() {
    for spec in all_specs() {
        for ty in [SHT_PROGBITS, SHT_SYMTAB, 0x6000_0000] {
            let img = image(&spec, ty, &FIGURE);
            let elf = Elf::parse(&img).unwrap();
            assert_eq!(
                elf.string_table_at(1),
                Err(Error::NotStringTable { sh_type: ty }),
                "type {ty}"
            );
            // The explicit request reads the same bytes.
            let sh = elf.section_headers().unwrap().get(1).unwrap();
            let t = elf.string_table_any_type(&sh).unwrap();
            assert_eq!(t.get(7).unwrap(), b"Variable");
        }
        let img = image(&spec, SHT_STRTAB, &FIGURE);
        assert!(Elf::parse(&img).unwrap().string_table_at(1).is_ok());
        let elf = Elf::parse(&img).unwrap();
        assert_eq!(
            elf.string_table_at(2),
            Err(Error::IndexOutOfRange {
                what: "string table",
                index: 2,
                count: 2
            })
        );
    }
}

#[test]
fn missing_leading_or_trailing_nul_is_a_violation() {
    let v = |t: &[u8]| StringTable::new(t).violations(5);
    assert_eq!(v(&FIGURE), Vec::new());
    assert_eq!(v(b"\0"), Vec::new());
    assert_eq!(v(b""), Vec::new());
    assert_eq!(
        v(b"a\0b\0"),
        vec![Violation::StringTableFirstByte { section: 5 }]
    );
    assert_eq!(
        v(b"\0a\0b"),
        vec![Violation::StringTableLastByte { section: 5 }]
    );
    assert_eq!(
        v(b"a"),
        vec![
            Violation::StringTableFirstByte { section: 5 },
            Violation::StringTableLastByte { section: 5 }
        ]
    );
    // Reported through the file, with the section's own index, and lookups still work (not a refusal).
    for spec in all_specs() {
        let img = image(&spec, SHT_STRTAB, b"ab\0cd");
        let elf = Elf::parse(&img).unwrap();
        assert_eq!(
            elf.string_table_violations(),
            vec![
                Violation::StringTableFirstByte { section: 1 },
                Violation::StringTableLastByte { section: 1 }
            ]
        );
        assert_eq!(elf.string_table_at(1).unwrap().get(0).unwrap(), b"");
        assert_eq!(elf.string_table_at(1).unwrap().get(1).unwrap(), b"b");
        // A section that is not a string table is not judged by this rule.
        let img = image(&spec, SHT_PROGBITS, b"ab\0cd");
        assert_eq!(Elf::parse(&img).unwrap().string_table_violations(), vec![]);
    }
}
