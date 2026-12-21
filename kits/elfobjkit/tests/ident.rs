//! Tests for the `ident.*` rows of `ROADMAP.md` (the 16-byte identification). Images are hand-built from
//! `docs/sources.md` E7 and E8; none is from a real file.

#[allow(dead_code)]
mod common;

use common::Spec;
use elfobjkit::ident::{osabi_is_arch_specific, osabi_name};
use elfobjkit::{Class, Data, Error, Header, Ident, Violation};

#[test]
fn wrong_magic_is_not_elf() {
    let mut v = Spec::elf64().bytes();
    for (i, bad) in [(0, 0x7e), (1, b'e'), (2, b'l'), (3, b'G')] {
        let keep = v[i];
        v[i] = bad;
        assert_eq!(Ident::parse(&v), Err(Error::NotElf), "byte {i}");
        assert_eq!(Header::parse(&v), Err(Error::NotElf), "byte {i}");
        v[i] = keep;
    }
    // A short buffer whose present bytes already differ is not ELF, however short.
    assert_eq!(Ident::parse(b"MZ"), Err(Error::NotElf));
    assert_eq!(Ident::parse(b"\x7fEX"), Err(Error::NotElf));
    assert!(Ident::parse(&v).is_ok());
}

#[test]
fn buffer_shorter_than_ident_is_refused() {
    let v = Spec::elf64().bytes();
    for n in 0..16 {
        assert_eq!(
            Ident::parse(&v[..n]),
            Err(Error::Truncated {
                need: 16,
                have: n as u64
            }),
            "{n} bytes"
        );
    }
    assert!(Ident::parse(&v[..16]).is_ok());
}

#[test]
fn class_1_and_2_select_layouts() {
    let v32 = Spec::elf32().bytes();
    let v64 = Spec::elf64().bytes();
    assert_eq!(Ident::parse(&v32).unwrap().class, Class::Elf32);
    assert_eq!(Ident::parse(&v64).unwrap().class, Class::Elf64);
    assert_eq!(v32.len(), 52);
    assert_eq!(v64.len(), 64);
    assert_eq!(Header::parse(&v32).unwrap().header_size(), 52);
    assert_eq!(Header::parse(&v64).unwrap().header_size(), 64);
    // One byte short of the class's header is Truncated, not a read of the wrong layout.
    assert_eq!(
        Header::parse(&v32[..51]),
        Err(Error::Truncated { need: 52, have: 51 })
    );
    assert_eq!(
        Header::parse(&v64[..63]),
        Err(Error::Truncated { need: 64, have: 63 })
    );
}

#[test]
fn class_0_and_3_are_refused() {
    for c in [0u8, 3, 4, 0x80, 0xff] {
        let mut s = Spec::elf64();
        s.class = c;
        assert_eq!(
            Ident::parse(&s.bytes()),
            Err(Error::BadClass(c)),
            "class {c}"
        );
        assert_eq!(
            Header::parse(&s.bytes()),
            Err(Error::BadClass(c)),
            "class {c}"
        );
    }
}

#[test]
fn class_comes_from_ident_not_machine() {
    // x32: AMD64 machine (62) in a 32-bit file (X1, X2).
    let mut s = Spec::elf32();
    s.machine = 62;
    let h = Header::parse(&s.image(64)).unwrap();
    assert_eq!(h.ident.class, Class::Elf32);
    assert_eq!(h.machine, 62);
    // And a 64-bit file with an i386 machine number.
    let mut s = Spec::elf64();
    s.machine = 3;
    let h = Header::parse(&s.bytes()).unwrap();
    assert_eq!(h.ident.class, Class::Elf64);
    assert_eq!(h.machine, 3);
}

#[test]
fn data_1_and_2_select_byte_order() {
    for base in [Spec::elf32(), Spec::elf64()] {
        let mut lsb = base.clone();
        lsb.etype = 0x0102;
        let mut msb = lsb.clone().msb();
        msb.etype = 0x0102;
        let (l, m) = (lsb.bytes(), msb.bytes());
        // E8: LSB puts the low byte first, MSB the high byte first.
        assert_eq!(l[16..18], [0x02, 0x01]);
        assert_eq!(m[16..18], [0x01, 0x02]);
        assert_eq!(Ident::parse(&l).unwrap().data, Data::Lsb);
        assert_eq!(Ident::parse(&m).unwrap().data, Data::Msb);
        assert_eq!(Header::parse(&l).unwrap().e_type, 0x0102);
        assert_eq!(Header::parse(&m).unwrap().e_type, 0x0102);
    }
}

#[test]
fn data_0_and_3_are_refused() {
    for d in [0u8, 3, 0xff] {
        let mut s = Spec::elf64();
        s.data = d;
        assert_eq!(Ident::parse(&s.bytes()), Err(Error::BadData(d)), "data {d}");
    }
}

#[test]
fn same_file_in_both_orders_reads_equal() {
    for base in [Spec::elf32(), Spec::elf64()] {
        let mut a = base.clone();
        a.phoff = 0x40;
        a.shoff = 0x80;
        a.phnum = 0x0102;
        a.shnum = 0x0304;
        a.shstrndx = 0x0506;
        let b = a.clone().msb();
        let (ha, hb) = (
            Header::parse(&a.bytes()).unwrap(),
            Header::parse(&b.bytes()).unwrap(),
        );
        assert_eq!(ha.ident.data, Data::Lsb);
        assert_eq!(hb.ident.data, Data::Msb);
        let mut hb_as_lsb = hb.clone();
        hb_as_lsb.ident.data = Data::Lsb;
        assert_eq!(ha, hb_as_lsb);
        assert_ne!(a.bytes(), b.bytes());
    }
}

#[test]
fn osabi_and_abiversion_kept_raw() {
    let mut s = Spec::elf64();
    s.osabi = 0x41;
    s.abi_version = 7;
    let id = Ident::parse(&s.bytes()).unwrap();
    assert_eq!(id.osabi, 0x41);
    assert_eq!(id.abi_version, 7);
    assert_eq!(id.version, 1);
    assert_eq!(osabi_name(id.osabi), None);
    assert!(osabi_is_arch_specific(id.osabi));
}

#[test]
fn osabi_named_from_the_table() {
    let table = [
        (0, "NONE"),
        (1, "HPUX"),
        (2, "NETBSD"),
        (3, "GNU"),
        (6, "SOLARIS"),
        (7, "AIX"),
        (8, "IRIX"),
        (9, "FREEBSD"),
        (10, "TRU64"),
        (11, "MODESTO"),
        (12, "OPENBSD"),
        (13, "OPENVMS"),
        (14, "NSK"),
        (15, "AROS"),
        (16, "FENIXOS"),
        (17, "CLOUDABI"),
        (18, "OPENVOS"),
    ];
    for (v, n) in table {
        assert_eq!(osabi_name(v), Some(n), "osabi {v}");
        assert!(!osabi_is_arch_specific(v));
    }
    // 4, 5 and 19 to 63 are in no table; 64 to 255 are architecture-specific.
    for v in [4u8, 5, 19, 63] {
        assert_eq!(osabi_name(v), None, "osabi {v}");
        assert!(!osabi_is_arch_specific(v));
    }
    for v in 64..=255u8 {
        assert_eq!(osabi_name(v), None);
        assert!(osabi_is_arch_specific(v));
    }
}

#[test]
fn version_not_1_and_nonzero_pad_are_violations_not_errors() {
    assert_eq!(
        Header::parse(&Spec::elf64().bytes()).unwrap().violations(),
        Vec::new()
    );

    let mut s = Spec::elf64();
    s.ident_version = 0;
    let h = Header::parse(&s.bytes()).unwrap();
    assert_eq!(h.violations(), vec![Violation::IdentVersion(0)]);

    let mut s = Spec::elf64();
    s.pad[3] = 1;
    let h = Header::parse(&s.bytes()).unwrap();
    assert_eq!(h.violations(), vec![Violation::IdentPadNonZero]);
    assert_eq!(h.ident.pad, [0, 0, 0, 1, 0, 0, 0]);

    let mut s = Spec::elf32();
    s.ident_version = 2;
    s.pad[6] = 0xff;
    let v = Header::parse(&s.bytes()).unwrap().violations();
    assert_eq!(
        v,
        vec![Violation::IdentVersion(2), Violation::IdentPadNonZero]
    );
}
