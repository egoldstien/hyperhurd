//! Tests for the `vmlinux` rows of `ROADMAP.md`; stubs for unbuilt rows are filled in when the row is built,
#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::doc_markdown,
    clippy::assert_is_empty
)]
//! never deleted. The ELF images are written by an emitter typed from the gABI figures (4-3 and 5-1 for the
//! headers, 5-7 for notes), not from the reader.

mod common;
#[path = "common/kallsyms.rs"]
#[allow(dead_code)]
mod emit;

use common::{Bz, put};
use emit::{Encoding, Order, Spec, build, symbols, symbols_for};
use vmlinuxkit::{
    Arch, BaseMethod, DEFAULT_BASES, Error, Kallsyms, KernelBase, KnownNote, LinkBase, MAX_NAME,
    MAX_NOTE_NAME, MAX_NOTE_SEGMENTS, MAX_NOTES, MAX_SECTIONS, Note, PT_LOAD, PT_NOTE, SHN_ABS,
    SHN_XINDEX, SHT_NOBITS, SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX, Section, Sections, Vmlinux,
    X86Setup,
};

struct Phdr {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    paddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

fn w16(b: &mut [u8], at: usize, v: u16, be: bool) {
    let x = if be { v.to_be_bytes() } else { v.to_le_bytes() };
    b[at..at + 2].copy_from_slice(&x);
}
fn w32(b: &mut [u8], at: usize, v: u32, be: bool) {
    let x = if be { v.to_be_bytes() } else { v.to_le_bytes() };
    b[at..at + 4].copy_from_slice(&x);
}
fn w64(b: &mut [u8], at: usize, v: u64, be: bool) {
    let x = if be { v.to_be_bytes() } else { v.to_le_bytes() };
    b[at..at + 8].copy_from_slice(&x);
}

/// Elf64_Ehdr (64 bytes) then `phdrs` at `phoff`, with the image padded to `len`.
fn elf64(entry: u64, phdrs: &[Phdr], phentsize: u16, len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    w16(&mut b, 16, 2, false); // e_type ET_EXEC
    w16(&mut b, 18, 62, false); // e_machine EM_X86_64
    w32(&mut b, 20, 1, false);
    w64(&mut b, 24, entry, false);
    w64(&mut b, 32, 64, false); // e_phoff
    w16(&mut b, 52, 64, false); // e_ehsize
    w16(&mut b, 54, phentsize, false);
    w16(&mut b, 56, u16::try_from(phdrs.len()).unwrap(), false);
    for (i, p) in phdrs.iter().enumerate() {
        let at = 64 + i * usize::from(phentsize);
        if at + 56 > b.len() {
            break;
        }
        w32(&mut b, at, p.kind, false);
        w32(&mut b, at + 4, p.flags, false);
        w64(&mut b, at + 8, p.offset, false);
        w64(&mut b, at + 16, p.vaddr, false);
        w64(&mut b, at + 24, p.paddr, false);
        w64(&mut b, at + 32, p.filesz, false);
        w64(&mut b, at + 40, p.memsz, false);
        w64(&mut b, at + 48, p.align, false);
    }
    b
}

/// Elf32_Ehdr (52 bytes), big-endian, then Elf32_Phdr entries.
fn elf32_be(entry: u32, phdrs: &[Phdr], len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 1;
    b[5] = 2;
    b[6] = 1;
    w16(&mut b, 16, 2, true);
    w16(&mut b, 18, 8, true); // EM_MIPS
    w32(&mut b, 20, 1, true);
    w32(&mut b, 24, entry, true);
    w32(&mut b, 28, 52, true); // e_phoff
    w16(&mut b, 40, 52, true);
    w16(&mut b, 42, 32, true); // e_phentsize
    w16(&mut b, 44, u16::try_from(phdrs.len()).unwrap(), true);
    for (i, p) in phdrs.iter().enumerate() {
        let at = 52 + i * 32;
        w32(&mut b, at, p.kind, true);
        w32(&mut b, at + 4, u32::try_from(p.offset).unwrap(), true);
        w32(&mut b, at + 8, u32::try_from(p.vaddr).unwrap(), true);
        w32(&mut b, at + 12, u32::try_from(p.paddr).unwrap(), true);
        w32(&mut b, at + 16, u32::try_from(p.filesz).unwrap(), true);
        w32(&mut b, at + 20, u32::try_from(p.memsz).unwrap(), true);
        w32(&mut b, at + 24, p.flags, true);
        w32(&mut b, at + 28, u32::try_from(p.align).unwrap(), true);
    }
    b
}

fn load(offset: u64, vaddr: u64, paddr: u64, filesz: u64, memsz: u64) -> Phdr {
    Phdr {
        kind: 1,
        flags: 5,
        offset,
        vaddr,
        paddr,
        filesz,
        memsz,
        align: 0x20_0000,
    }
}

fn note_seg(offset: u64, size: u64, align: u64) -> Phdr {
    Phdr {
        kind: 4,
        flags: 4,
        offset,
        vaddr: 0,
        paddr: 0,
        filesz: size,
        memsz: size,
        align,
    }
}

#[test]
fn vmlinux_elf() {
    // The x86-64 default: text at __START_KERNEL (0xffffffff81000000) over physical 0x1000000, a data
    // segment above it, a memsz-0 load, a note segment. Listed with the highest load first to show that the
    // link base is a minimum and not the first entry.
    let phdrs = [
        load(0x1000, 0xffff_ffff_8200_0000, 0x200_0000, 0x100, 0x400),
        load(0x2000, 0xffff_ffff_8100_0000, 0x100_0000, 0x200, 0x200),
        load(0x3000, 0xffff_ffff_8000_0000, 0, 0, 0),
        note_seg(0x4000, 0x10, 4),
        // The per-CPU segment of an x86-64 SMP kernel: read-write, linked at 0.
        Phdr {
            flags: 6,
            ..load(0x4010, 0, 0x300_0000, 0x10, 0x30)
        },
    ];
    let img = elf64(0xffff_ffff_8100_0123, &phdrs, 56, 0x5000);
    let v = Vmlinux::parse(&img).expect("vmlinux");
    assert_eq!(v.entry(), 0xffff_ffff_8100_0123);
    assert_eq!(v.header().machine, 62);
    assert_eq!(v.segment_count(), 5);
    let loads: Vec<_> = v.load_segments().collect();
    assert_eq!(loads.len(), 4);
    assert_eq!(loads[0].vaddr, 0xffff_ffff_8200_0000);
    assert_eq!(loads[0].paddr, 0x200_0000);
    assert_eq!((loads[0].filesz, loads[0].memsz), (0x100, 0x400));
    assert_eq!(loads[0].offset, 0x1000);
    assert_eq!(loads[0].align, 0x20_0000);
    assert_eq!(loads[0].flags, 5);
    assert!(loads[0].is_load());
    assert_eq!(
        v.link_base(),
        Some(LinkBase {
            vaddr: 0xffff_ffff_8100_0000,
            paddr: 0x100_0000
        })
    );
    assert_eq!(v.segments().count(), 5);
    assert_eq!(v.segment(3).unwrap().kind, PT_NOTE);
    assert!(v.segment(5).is_none());
    assert_eq!(loads[1].data(&img).unwrap().len(), 0x200);
    // A larger e_phentsize is allowed (the table is read by stride).
    let wide = elf64(1, &phdrs, 64, 0x5000);
    let v = Vmlinux::parse(&wide).unwrap();
    assert_eq!(v.segment(1).unwrap().vaddr, 0xffff_ffff_8100_0000);
    assert_eq!(v.segment(3).unwrap().kind, PT_NOTE);

    // With no executable load the lowest loadable segment is the base.
    let rw = elf64(
        0,
        &[
            Phdr {
                flags: 6,
                ..load(0x1000, 0x9000, 0x9000, 4, 4)
            },
            Phdr {
                flags: 6,
                ..load(0x1010, 0x8000, 0x8000, 4, 4)
            },
        ],
        56,
        0x2000,
    );
    assert_eq!(
        Vmlinux::parse(&rw).unwrap().link_base(),
        Some(LinkBase {
            vaddr: 0x8000,
            paddr: 0x8000
        })
    );

    // Only a memsz-0 load: there is no link base.
    let none = elf64(0, &[load(0x1000, 0x1000, 0x1000, 0, 0)], 56, 0x2000);
    assert_eq!(Vmlinux::parse(&none).unwrap().link_base(), None);

    // A 32-bit big-endian ELF reads through the other program header layout (Figure 5-1).
    let phdrs32 = [
        load(0x1000, 0x8000_0000, 0x0010_0000, 0x40, 0x80),
        note_seg(0x1100, 0x20, 4),
    ];
    let img32 = elf32_be(0x8000_0400, &phdrs32, 0x2000);
    let v = Vmlinux::parse(&img32).unwrap();
    assert_eq!(v.header().bits, 32);
    assert_eq!(v.entry(), 0x8000_0400);
    let s = v.segment(0).unwrap();
    assert_eq!(
        (
            s.kind, s.offset, s.vaddr, s.paddr, s.filesz, s.memsz, s.flags
        ),
        (PT_LOAD, 0x1000, 0x8000_0000, 0x10_0000, 0x40, 0x80, 5)
    );
    assert_eq!(
        v.link_base(),
        Some(LinkBase {
            vaddr: 0x8000_0000,
            paddr: 0x10_0000
        })
    );
}

#[test]
fn vmlinux_elf_hostile() {
    let phdrs = [load(0x1000, 0x1000, 0x1000, 0x10, 0x10)];
    let good = elf64(0, &phdrs, 56, 0x1100);
    assert!(Vmlinux::parse(&good).is_ok());
    // Not an ELF, empty, one-byte-short at every length: typed errors, no panic.
    assert_eq!(Vmlinux::parse(b"").err(), Some(Error::Truncated));
    assert_eq!(Vmlinux::parse(b"MZ").err(), Some(Error::Truncated));
    assert_eq!(Vmlinux::parse(&[0; 128]).err(), Some(Error::BadMagic));
    for n in 0..good.len().min(0x200) {
        let v = Vmlinux::parse(&good[..n]);
        if let Ok(v) = v {
            for s in v.segments() {
                let _ = s.data(&good[..n]);
            }
            for n in v.notes() {
                let _ = n;
            }
        }
    }
    // No program headers.
    let none = elf64(0, &[], 56, 0x100);
    assert_eq!(Vmlinux::parse(&none).err(), Some(Error::Missing));
    // e_phentsize smaller than the class's program header.
    let small = elf64(0, &phdrs, 55, 0x1100);
    assert_eq!(Vmlinux::parse(&small).err(), Some(Error::Malformed));
    // The table does not fit: e_phoff past the end, and a count that runs off the end.
    let mut far = good.clone();
    w64(&mut far, 32, 0xffff_ffff_ffff_fff0, false);
    assert_eq!(Vmlinux::parse(&far).err(), Some(Error::OutOfRange));
    let mut many = good.clone();
    w16(&mut many, 56, 0xffff, false);
    assert_eq!(Vmlinux::parse(&many).err(), Some(Error::OutOfRange));
    // A segment whose file range lies outside the image: data() says so, the table still reads.
    let mut out = good.clone();
    w64(&mut out, 64 + 8, u64::MAX - 4, false);
    let v = Vmlinux::parse(&out).unwrap();
    assert_eq!(v.segment(0).unwrap().data(&out), Err(Error::OutOfRange));
    let mut out = good.clone();
    w64(&mut out, 64 + 32, 1 << 40, false); // p_filesz
    let v = Vmlinux::parse(&out).unwrap();
    assert_eq!(v.segment(0).unwrap().data(&out), Err(Error::OutOfRange));
    // An unknown ELF class or data encoding is a bad magic from the shared header reader.
    let mut class = good.clone();
    class[4] = 3;
    assert_eq!(Vmlinux::parse(&class).err(), Some(Error::BadMagic));
}

/// One note as Figure 5-7 lays it out: three words, the name, padding, the descriptor, padding.
fn note(name: &[u8], kind: u32, desc: &[u8], align: usize, be: bool) -> Vec<u8> {
    let pad = |v: &mut Vec<u8>| {
        while v.len() % align != 0 {
            v.push(0);
        }
    };
    let mut v = Vec::new();
    for w in [
        u32::try_from(name.len()).unwrap(),
        u32::try_from(desc.len()).unwrap(),
        kind,
    ] {
        v.extend_from_slice(&if be { w.to_be_bytes() } else { w.to_le_bytes() });
    }
    v.extend_from_slice(name);
    pad(&mut v);
    v.extend_from_slice(desc);
    pad(&mut v);
    v
}

fn with_notes(blob: &[u8], align: u64) -> Vec<u8> {
    let mut img = elf64(
        0,
        &[note_seg(0x200, blob.len() as u64, align)],
        56,
        0x200 + blob.len(),
    );
    img[0x200..].copy_from_slice(blob);
    img
}

fn collect(img: &[u8]) -> Vec<Result<Note<'_>, Error>> {
    Vmlinux::parse(img).unwrap().notes().collect()
}

#[test]
fn vmlinux_notes() {
    let build_id: Vec<u8> = (0u8..20).collect();
    let mut blob = Vec::new();
    // `Linux` type 0x100: the build salt, `.asciz`; here "salt" and its NUL.
    blob.extend(note(b"Linux\0", 0x100, b"salt\0", 4, false));
    // A `Linux` note of a type this crate does not decode stays raw.
    blob.extend(note(b"Linux\0", 0x101, &[0, 0, 0, 0], 4, false));
    // Xen: PHYS32_ENTRY (18), a pointer-sized value; PHYS32_RELOC (19), three words; a type not decoded.
    blob.extend(note(
        b"Xen\0",
        18,
        &0x0100_0000_dead_u64.to_le_bytes(),
        4,
        false,
    ));
    let mut reloc = Vec::new();
    for w in [0x20_0000u32, 0x100_0000, 0x3fff_ffff] {
        reloc.extend_from_slice(&w.to_le_bytes());
    }
    blob.extend(note(b"Xen\0", 19, &reloc, 4, false));
    blob.extend(note(b"Xen\0", 6, b"linux\0", 4, false));
    // GNU build-id (type 3), a zero-length name and a note with an empty descriptor.
    blob.extend(note(b"GNU\0", 3, &build_id, 4, false));
    blob.extend(note(b"", 7, &[1, 2, 3], 4, false));
    blob.extend(note(b"GNU\0", 5, &[], 4, false));
    let img = with_notes(&blob, 4);
    let notes = collect(&img);
    assert_eq!(notes.len(), 8);
    let n: Vec<Note<'_>> = notes.into_iter().map(Result::unwrap).collect();
    assert_eq!(n[0].name, b"Linux");
    assert_eq!(n[0].kind, 0x100);
    assert_eq!(n[0].known(), KnownNote::LinuxBuildSalt(b"salt"));
    assert_eq!(n[0].desc, b"salt\0");
    assert_eq!(n[1].known(), KnownNote::Unknown);
    assert_eq!(n[1].desc, &[0, 0, 0, 0]);
    assert_eq!(n[2].known(), KnownNote::XenPhys32Entry(0x0100_0000_dead));
    assert_eq!(
        n[3].known(),
        KnownNote::XenPhys32Reloc {
            align: Some(0x20_0000),
            min_addr: Some(0x100_0000),
            max_addr: Some(0x3fff_ffff)
        }
    );
    assert_eq!(n[4].known(), KnownNote::Unknown);
    assert_eq!(n[4].desc, b"linux\0");
    assert_eq!(n[5].known(), KnownNote::GnuBuildId(&build_id));
    assert_eq!(
        (n[6].name, n[6].kind, n[6].desc),
        (&b""[..], 7, &[1, 2, 3][..])
    );
    assert_eq!(n[6].known(), KnownNote::Unknown);
    assert_eq!((n[7].name, n[7].kind, n[7].desc.len()), (&b"GNU"[..], 5, 0));
    assert_eq!(n[7].known(), KnownNote::Unknown);

    // Descriptor sizes decide the Xen readings: a 4-byte entry, a one-word reloc, an odd size.
    let mut blob = note(b"Xen\0", 18, &0x1000u32.to_le_bytes(), 4, false);
    blob.extend(note(b"Xen\0", 19, &0x1000u32.to_le_bytes(), 4, false));
    blob.extend(note(b"Xen\0", 19, &[], 4, false));
    blob.extend(note(b"Xen\0", 18, &[1, 2, 3], 4, false));
    blob.extend(note(b"Xen\0", 19, &[0; 16], 4, false));
    let img = with_notes(&blob, 4);
    let n: Vec<_> = collect(&img).into_iter().map(Result::unwrap).collect();
    assert_eq!(n[0].known(), KnownNote::XenPhys32Entry(0x1000));
    assert_eq!(
        n[1].known(),
        KnownNote::XenPhys32Reloc {
            align: Some(0x1000),
            min_addr: None,
            max_addr: None
        }
    );
    assert_eq!(
        n[2].known(),
        KnownNote::XenPhys32Reloc {
            align: None,
            min_addr: None,
            max_addr: None
        }
    );
    assert_eq!(n[3].known(), KnownNote::Unknown);
    assert_eq!(n[4].known(), KnownNote::Unknown);

    // A segment that says p_align 8 pads names and descriptors to 8 (the gABI text for 64-bit files).
    let mut blob = note(b"Linux\0", 0x100, b"s\0", 8, false);
    blob.extend(note(b"GNU\0", 3, &build_id, 8, false));
    let img = with_notes(&blob, 8);
    let n: Vec<_> = collect(&img).into_iter().map(Result::unwrap).collect();
    assert_eq!(n.len(), 2);
    assert_eq!(n[0].known(), KnownNote::LinuxBuildSalt(b"s"));
    assert_eq!(n[1].known(), KnownNote::GnuBuildId(&build_id));
    // The same blob read as 4-byte aligned does not line up: the second note is not found where it was written.
    let img = with_notes(&blob, 4);
    assert_ne!(
        collect(&img)
            .into_iter()
            .filter_map(Result::ok)
            .map(|n| n.known())
            .collect::<Vec<_>>(),
        n.iter().map(Note::known).collect::<Vec<_>>()
    );

    // The last note may stop short of its padding.
    let mut blob = note(b"GNU\0", 3, &[9; 5], 4, false);
    blob.truncate(blob.len() - 3);
    let img = with_notes(&blob, 4);
    let n = collect(&img);
    assert_eq!(n.len(), 1);
    assert_eq!(n[0].unwrap().desc, &[9; 5]);

    // Big-endian 32-bit: words are read in the file's byte order.
    let blob = note(b"GNU\0", 3, &build_id, 4, true);
    let mut img = elf32_be(
        0,
        &[note_seg(0x100, blob.len() as u64, 4)],
        0x100 + blob.len(),
    );
    img[0x100..].copy_from_slice(&blob);
    let n = collect(&img);
    assert_eq!(n[0].unwrap().known(), KnownNote::GnuBuildId(&build_id));

    // Notes of several PT_NOTE segments are read in program header order, other segments skipped.
    let a = note(b"GNU\0", 3, &[1; 4], 4, false);
    let b = note(b"Linux\0", 0x100, b"\0", 4, false);
    let mut img = elf64(
        0,
        &[
            note_seg(0x300, a.len() as u64, 4),
            load(0x300, 0x1000, 0x1000, 4, 4),
            note_seg(0x300 + a.len() as u64, b.len() as u64, 4),
        ],
        56,
        0x300 + a.len() + b.len(),
    );
    img[0x300..0x300 + a.len()].copy_from_slice(&a);
    img[0x300 + a.len()..].copy_from_slice(&b);
    let n: Vec<_> = collect(&img).into_iter().map(Result::unwrap).collect();
    assert_eq!(n.len(), 2);
    assert_eq!(n[0].known(), KnownNote::GnuBuildId(&[1; 4]));
    assert_eq!(n[1].known(), KnownNote::LinuxBuildSalt(b""));

    // No PT_NOTE: no notes.
    let img = elf64(0, &[load(0x100, 0x1000, 0x1000, 0, 0)], 56, 0x200);
    assert!(collect(&img).is_empty());
}

#[test]
fn vmlinux_notes_hostile() {
    // namesz and descsz larger than the segment, in each position.
    for (ns, ds) in [
        (u32::MAX, 0u32),
        (0, u32::MAX),
        (0x1000, 0),
        (4, 0x1000),
        (u32::MAX - 2, u32::MAX - 2),
    ] {
        let mut blob = Vec::new();
        for w in [ns, ds, 3u32] {
            blob.extend_from_slice(&w.to_le_bytes());
        }
        blob.extend_from_slice(b"GNU\0");
        let img = with_notes(&blob, 4);
        let r = collect(&img);
        assert_eq!(r.len(), 1, "{ns:#x} {ds:#x}");
        assert_eq!(r[0].as_ref().err(), Some(&Error::OutOfRange));
    }
    // A segment shorter than a note header.
    let img = with_notes(&[1, 2, 3, 4, 5], 4);
    assert_eq!(collect(&img)[0].as_ref().err(), Some(&Error::Truncated));
    // A good note followed by an overrunning one: the first is returned, then one error, then the end.
    let mut blob = note(b"GNU\0", 3, &[1, 2, 3, 4], 4, false);
    for w in [100u32, 0, 1] {
        blob.extend_from_slice(&w.to_le_bytes());
    }
    let img = with_notes(&blob, 4);
    let r = collect(&img);
    assert_eq!(r.len(), 2);
    assert!(r[0].is_ok());
    assert_eq!(r[1].as_ref().err(), Some(&Error::OutOfRange));
    // A note segment outside the image: one error, and the next note segment is still read.
    let good = note(b"GNU\0", 3, &[7; 4], 4, false);
    let mut img = elf64(
        0,
        &[
            note_seg(0x10_0000, 64, 4),
            note_seg(0x300, good.len() as u64, 4),
        ],
        56,
        0x300 + good.len(),
    );
    img[0x300..].copy_from_slice(&good);
    let r = collect(&img);
    assert_eq!(r.len(), 2);
    assert_eq!(r[0].as_ref().err(), Some(&Error::OutOfRange));
    assert!(r[1].is_ok());
    // 65535 note segments, all empty: bounded by the table, which was checked against the image.
    let n = 0xffffu16;
    let phdrs: Vec<Phdr> = (0..n).map(|_| note_seg(0, 0, 4)).collect();
    let len = 64 + usize::from(n) * 56;
    let img = elf64(0, &phdrs, 56, len);
    assert_eq!(Vmlinux::parse(&img).unwrap().notes().count(), 0);
}

#[test]
#[ignore = "vmlinux.elf real input: set VMLINUXKIT_REAL_VMLINUX to an inflated x86-64 vmlinux"]
fn vmlinux_real() {
    let data =
        std::fs::read(std::env::var("VMLINUXKIT_REAL_VMLINUX").expect("VMLINUXKIT_REAL_VMLINUX"))
            .unwrap();
    let v = Vmlinux::parse(&data).expect("vmlinux");
    assert!(v.load_segments().count() >= 2);
    let base = v.link_base().expect("link base");
    // x86-64 default: facts-kallsyms section 6, `__START_KERNEL` over `LOAD_PHYSICAL_ADDR`.
    assert_eq!(base.vaddr - base.paddr, 0xffff_ffff_8000_0000);
    let mut kinds = Vec::new();
    for n in v.notes() {
        kinds.push(n.expect("note").known());
    }
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, KnownNote::GnuBuildId(b) if b.len() == 20))
    );
    // Whether a kernel carries Xen notes depends on its configuration (CONFIG_XEN, CONFIG_PVH): an Android or a
    // Docker Desktop kernel has none, a distribution kernel has some. What holds for every kernel is that each
    // Xen note of a type the crate decodes (18, 19) is decoded, and no other note is taken for one.
    let xen = |ty: u32| {
        v.notes()
            .filter_map(Result::ok)
            .filter(|n| n.name == b"Xen" && n.kind == ty)
            .count()
    };
    let entries = kinds
        .iter()
        .filter(|k| matches!(k, KnownNote::XenPhys32Entry(_)))
        .count();
    let relocs = kinds
        .iter()
        .filter(|k| matches!(k, KnownNote::XenPhys32Reloc { .. }))
        .count();
    assert_eq!(entries, xen(18));
    assert_eq!(relocs, xen(19));
    println!("xen notes: {entries} entry, {relocs} reloc");
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, KnownNote::LinuxBuildSalt(_)))
    );
    println!("{base:?} entry {:#x} notes {kinds:?}", v.entry());
}

/// `KernelBase` with the fields a test expects.
fn parts(b: KernelBase) -> (u64, Option<u64>, u8, BaseMethod, bool) {
    (b.vaddr, b.paddr, b.bits, b.method, b.assumes_default)
}

/// A raw (headerless) `kallsyms` image of the layout `encoding`, with `_text` at `text`.
fn raw_tables(order: Order, encoding: Encoding, pointer: usize, text: u64) -> Vec<u8> {
    let spec = Spec {
        order,
        encoding,
        seqs: false,
        pointer,
        elf: false,
        base: text,
        ..Spec::v7()
    };
    let mut syms = symbols(300, text, encoding == Encoding::Percpu);
    for s in &mut syms {
        s.name.truncate(100);
    }
    build(&spec, &syms).image
}

#[test]
fn vmlinux_base() {
    use BaseMethod::{ProgramHeaders, SetupHeader, SymbolText};
    const TEXT64: u64 = 0xffff_ffff_8100_0000;

    // ELF: the lowest executable PT_LOAD, over its physical address where that differs.
    let phdrs = [
        load(0x1000, TEXT64, 0x100_0000, 0x100, 0x100),
        Phdr {
            flags: 6,
            ..load(0x1000, 0, 0x2c0_0000, 0x100, 0x100)
        },
    ];
    let img = elf64(0x100_0000, &phdrs, 56, 0x1100);
    let b = KernelBase::find(&img).unwrap();
    assert_eq!(
        parts(b),
        (TEXT64, Some(0x100_0000), 64, ProgramHeaders, false)
    );
    assert_eq!(b.delta(), Some(0xffff_ffff_8000_0000));
    // p_paddr equal to p_vaddr (arm64, arm) states no physical address, so no delta.
    let v = 0xffff_8000_8000_0000;
    let img = elf64(v, &[load(0x1000, v, v, 0x100, 0x100)], 56, 0x1100);
    let b = KernelBase::find(&img).unwrap();
    assert_eq!(parts(b), (v, None, 64, ProgramHeaders, false));
    assert_eq!(b.delta(), None);
    // 32-bit, big-endian.
    let img = elf32_be(
        0x8000_0400,
        &[load(0x100, 0x8000_0000, 0, 0x100, 0x100)],
        0x200,
    );
    let b = KernelBase::find(&img).unwrap();
    assert_eq!(parts(b), (0x8000_0000, Some(0), 32, ProgramHeaders, false));
    assert_eq!(b.delta(), Some(0x8000_0000));

    // x86 setup header: pref_address over the mapping constant, 64-bit and 32-bit by xloadflags.
    let bz = |xloadflags: u16, protocol: u16, pref: u64| {
        let mut img = Bz {
            protocol,
            xloadflags,
            ..Bz::default()
        }
        .build();
        put(&mut img, 0x258, &pref.to_le_bytes());
        KernelBase::find(&img)
    };
    let b = bz(1, 0x020f, 0x100_0000).unwrap();
    assert_eq!(parts(b), (TEXT64, Some(0x100_0000), 64, SetupHeader, false));
    assert_eq!(b.delta(), Some(0xffff_ffff_8000_0000));
    let b = bz(0, 0x020f, 0x10_0000).unwrap();
    assert_eq!(
        parts(b),
        (0xc010_0000, Some(0x10_0000), 32, SetupHeader, true)
    );
    assert_eq!(b.delta(), Some(0xc000_0000));
    // No xloadflags (before 2.12), no pref_address (before 2.10), a zero or an unmappable one: no answer.
    assert_eq!(bz(1, 0x020b, 0x100_0000), None);
    assert_eq!(bz(1, 0x0209, 0x100_0000), None);
    assert_eq!(bz(1, 0x020f, 0), None);
    assert_eq!(bz(1, 0x020f, 0x4000_0000), None);
    assert_eq!(bz(1, 0x020f, u64::MAX), None);
    assert_eq!(
        bz(1, 0x020f, 0x3fff_f000).unwrap().vaddr,
        0xffff_ffff_bfff_f000
    );
    assert_eq!(bz(0, 0x020f, 0x4000_0000), None);
    assert_eq!(bz(0, 0x020f, u64::MAX), None);
    let setup = Bz::default().build();
    assert_eq!(
        KernelBase::from_x86_setup(&X86Setup::parse(&setup).unwrap()),
        KernelBase::find(&setup)
    );

    // Search: `_text` of a recovered table, in raw images whose tables store addresses.
    for (order, encoding, pointer, text) in [
        (Order::AddressesFirst, Encoding::Absolute, 8, TEXT64),
        (Order::AddressesFirst, Encoding::BaseRelative, 8, TEXT64),
        (Order::CountFirst, Encoding::Percpu, 8, TEXT64),
        (Order::CountFirst, Encoding::BaseRelative, 4, 0xc010_8000),
    ] {
        let img = raw_tables(order, encoding, pointer, text);
        let b = KernelBase::find(&img).expect("_text");
        let bits = if pointer == 8 { 64 } else { 32 };
        assert_eq!(
            parts(b),
            (text, None, bits, SymbolText, false),
            "{encoding:?}"
        );
    }
    // A v7.0 ELF file: the headers answer, and the table agrees.
    let spec = Spec::v7();
    let elf = build(&spec, &symbols_for(&spec)).image;
    let by_headers = KernelBase::find(&elf).unwrap();
    assert_eq!(by_headers.method, ProgramHeaders);
    let by_symbols = KernelBase::from_symbols(&Kallsyms::find(&elf).unwrap()).unwrap();
    assert_eq!(
        (by_symbols.method, by_symbols.vaddr),
        (SymbolText, by_headers.vaddr)
    );

    // Negative controls. A raw v7.0 image stores no base: its addresses are image offsets, and a base the
    // caller supplied is not something the image says.
    let raw = build(
        &Spec {
            elf: false,
            ..Spec::v7()
        },
        &symbols_for(&Spec::v7()),
    )
    .image;
    assert!(Kallsyms::find(&raw).is_ok());
    assert_eq!(KernelBase::find(&raw), None);
    let k = Kallsyms::find_with_base(&raw, TEXT64).unwrap();
    assert_eq!(KernelBase::from_symbols(&k), None);
    // A `_text` off a page boundary is not taken for a text base.
    let odd = raw_tables(Order::AddressesFirst, Encoding::Absolute, 8, TEXT64 + 0x800);
    assert!(Kallsyms::find(&odd).is_ok());
    assert_eq!(KernelBase::find(&odd), None);
    // Nothing to say: empty, zeros, noise, a bare ELF header, a truncated table, a flipped token index.
    let mut x = 0x2545_f491_4f6c_dd1d_u64;
    let noise: Vec<u8> = (0..1 << 16)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()[3]
        })
        .collect();
    let good = raw_tables(Order::AddressesFirst, Encoding::Absolute, 8, TEXT64);
    for bad in [
        &[][..],
        &[0u8; 4096],
        &noise,
        &img[..52],
        &good[..good.len() / 2],
    ] {
        assert_eq!(KernelBase::find(bad), None, "{} bytes", bad.len());
    }

    // The documented defaults, rebuilt from the constants they come from.
    let got: Vec<_> = DEFAULT_BASES
        .iter()
        .map(|d| (d.arch, d.bits, d.vaddr, d.since, d.until))
        .collect();
    // arm64: `_PAGE_END(48)` plus the BPF and module regions below the image.
    let page_end = 0u64.wrapping_sub(1 << 47);
    let (m128, g2) = (128u64 << 20, 2u64 << 30);
    assert_eq!(
        got,
        [
            (
                Arch::X86,
                64,
                0xffff_ffff_8000_0000 + 0x100_0000,
                None,
                None
            ),
            (Arch::X86, 32, 0xc000_0000 + 0x100_0000, None, None),
            (
                Arch::Arm64,
                64,
                page_end + 2 * m128,
                Some((5, 4)),
                Some((5, 16))
            ),
            (
                Arch::Arm64,
                64,
                page_end + m128,
                Some((5, 17)),
                Some((6, 4))
            ),
            (Arch::Arm64, 64, page_end + g2, Some((6, 5)), None),
            (Arch::Arm, 32, 0xc000_0000 + 0x8000, None, None),
        ]
    );
}

/// The bytes of a `vmlinux` as a flat image: its `PT_LOAD` segments at their physical offsets from the text's.
fn flatten(v: &Vmlinux<'_>, data: &[u8]) -> Vec<u8> {
    let base = v.link_base().unwrap().paddr;
    let mut out = Vec::new();
    for s in v.load_segments().filter(|s| s.paddr >= base) {
        let at = usize::try_from(s.paddr - base).unwrap();
        let bytes = s.data(data).unwrap();
        if out.len() < at + bytes.len() {
            out.resize(at + bytes.len(), 0);
        }
        out[at..at + bytes.len()].copy_from_slice(bytes);
    }
    out
}

#[test]
#[ignore = "vmlinux.base real input: set VMLINUXKIT_REAL_VMLINUX, and VMLINUXKIT_REAL_BZIMAGE or VMLINUXKIT_REAL_SYSTEM_MAP"]
fn vmlinux_base_real() {
    let var = |n: &str| std::env::var(n).ok();
    let data =
        std::fs::read(var("VMLINUXKIT_REAL_VMLINUX").expect("VMLINUXKIT_REAL_VMLINUX")).unwrap();
    let v = Vmlinux::parse(&data).expect("vmlinux");
    let base = KernelBase::from_vmlinux(&v).expect("link base");
    println!("headers: {base:x?} delta {:x?}", base.delta());
    if let Some(path) = var("VMLINUXKIT_REAL_BZIMAGE") {
        // The setup header of the bzImage this vmlinux came out of: a second record of the same build.
        let bz = std::fs::read(path).unwrap();
        let b = KernelBase::find(&bz).expect("base from the setup header");
        println!("setup header: {b:x?}");
        assert_eq!(b.method, BaseMethod::SetupHeader);
        assert_eq!(
            (b.vaddr, b.paddr, b.bits),
            (base.vaddr, base.paddr, base.bits)
        );
    }
    if let Some(path) = var("VMLINUXKIT_REAL_SYSTEM_MAP") {
        let map = std::fs::read_to_string(path).unwrap();
        let sym = |name: &str| {
            map.lines()
                .find_map(|l| {
                    let mut f = l.split_whitespace();
                    let (a, _, n) = (f.next()?, f.next()?, f.next()?);
                    (n == name).then(|| u64::from_str_radix(a, 16).unwrap())
                })
                .unwrap_or_else(|| panic!("{name} in System.map"))
        };
        assert_eq!(base.vaddr, sym("_text"));
        // x86-64: the entry point's virtual and physical symbols give the delta.
        assert_eq!(
            base.delta(),
            Some(sym("startup_64") - sym("phys_startup_64"))
        );
    }
    let flat = flatten(&v, &data);
    match Kallsyms::find(&data) {
        Ok(k) => {
            let b = KernelBase::from_symbols(&k).expect("_text");
            assert_eq!(b.vaddr, base.vaddr);
            // Without its headers: the same address from the stored tables (v4.6 to v6.19), or no answer for a
            // v7.0 image, which stores none.
            match KernelBase::find(&flat) {
                Some(b) => {
                    println!("search, headerless: {b:x?}");
                    assert_eq!((b.vaddr, b.method), (base.vaddr, BaseMethod::SymbolText));
                }
                None => println!("search, headerless: no base stored"),
            }
        }
        Err(e) => {
            println!("no kallsyms: {e}");
            assert_eq!(KernelBase::find(&flat), None);
        }
    }
}

// ---- vmlinux.sections ----

/// A section for the emitter: the header words and the bytes it owns.
#[derive(Clone)]
struct Sec {
    name: &'static str,
    kind: u32,
    flags: u64,
    addr: u64,
    link: u32,
    info: u32,
    entsize: u64,
    body: Vec<u8>,
    /// `sh_size` when it differs from the body (NOBITS).
    size: Option<u64>,
}

fn sec(name: &'static str, kind: u32, body: Vec<u8>) -> Sec {
    Sec {
        name,
        kind,
        flags: 0,
        addr: 0,
        link: 0,
        info: 0,
        entsize: 0,
        body,
        size: None,
    }
}

/// An ELF file with the given sections after index 0 and a `.shstrtab` appended last, typed from gABI figures 4-3
/// and 4-8. `extended` uses the section-0 escape for `e_shnum` and `e_shstrndx`.
fn elf_with_sections(bits: u8, be: bool, secs: &[Sec], extended: bool) -> Vec<u8> {
    let mut names = vec![0u8];
    let mut name_at = Vec::new();
    for s in secs.iter().map(|s| s.name).chain([".shstrtab"]) {
        name_at.push(u32::try_from(names.len()).unwrap());
        names.extend_from_slice(s.as_bytes());
        names.push(0);
    }
    let mut all: Vec<Sec> = secs.to_vec();
    all.push(sec(".shstrtab", SHT_STRTAB, names));
    let (ehsize, shsize) = if bits == 64 { (64, 64) } else { (52, 40) };
    let mut b = vec![0u8; ehsize];
    let mut offsets = Vec::new();
    for s in &all {
        while b.len() % 8 != 0 {
            b.push(0);
        }
        offsets.push(b.len() as u64);
        b.extend_from_slice(&s.body);
    }
    while b.len() % 8 != 0 {
        b.push(0);
    }
    let shoff = b.len();
    let count = all.len() + 1;
    b.resize(shoff + count * shsize, 0);
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = if bits == 64 { 2 } else { 1 };
    b[5] = if be { 2 } else { 1 };
    b[6] = 1;
    w16(&mut b, 16, 2, be);
    w16(&mut b, 18, 62, be);
    let (snum, sstr) = if extended {
        (0, SHN_XINDEX)
    } else {
        (
            u16::try_from(count).unwrap(),
            u16::try_from(count - 1).unwrap(),
        )
    };
    let entry_width = u16::try_from(shsize).unwrap();
    if bits == 64 {
        w64(&mut b, 40, shoff as u64, be);
        w16(&mut b, 58, entry_width, be);
        w16(&mut b, 60, snum, be);
        w16(&mut b, 62, sstr, be);
    } else {
        w32(&mut b, 32, u32::try_from(shoff).unwrap(), be);
        w16(&mut b, 46, entry_width, be);
        w16(&mut b, 48, snum, be);
        w16(&mut b, 50, sstr, be);
    }
    let header = |b: &mut [u8], i: usize, name: u32, s: &Sec, off: u64| {
        let at = shoff + i * shsize;
        let size = s.size.unwrap_or(s.body.len() as u64);
        w32(b, at, name, be);
        w32(b, at + 4, s.kind, be);
        if bits == 64 {
            w64(b, at + 8, s.flags, be);
            w64(b, at + 16, s.addr, be);
            w64(b, at + 24, off, be);
            w64(b, at + 32, size, be);
            w32(b, at + 40, s.link, be);
            w32(b, at + 44, s.info, be);
            w64(b, at + 56, s.entsize, be);
        } else {
            let n = |v: u64| u32::try_from(v).unwrap();
            w32(b, at + 8, n(s.flags), be);
            w32(b, at + 12, n(s.addr), be);
            w32(b, at + 16, n(off), be);
            w32(b, at + 20, n(size), be);
            w32(b, at + 24, s.link, be);
            w32(b, at + 28, s.info, be);
            w32(b, at + 36, n(s.entsize), be);
        }
    };
    for (i, s) in all.iter().enumerate() {
        header(&mut b, i + 1, name_at[i], s, offsets[i]);
    }
    if extended {
        let zero = Sec {
            size: Some(count as u64),
            link: u32::try_from(count - 1).unwrap(),
            ..sec("", 0, Vec::new())
        };
        header(&mut b, 0, 0, &zero, 0);
    }
    b
}

/// One symbol in the gABI's field order (figure 4-18).
fn sym(bits: u8, be: bool, name: u32, info: u8, shndx: u16, value: u64, size: u64) -> Vec<u8> {
    let mut b = vec![0u8; if bits == 64 { 24 } else { 16 }];
    w32(&mut b, 0, name, be);
    if bits == 64 {
        b[4] = info;
        b[5] = 2;
        w16(&mut b, 6, shndx, be);
        w64(&mut b, 8, value, be);
        w64(&mut b, 16, size, be);
    } else {
        w32(&mut b, 4, u32::try_from(value).unwrap(), be);
        w32(&mut b, 8, u32::try_from(size).unwrap(), be);
        b[12] = info;
        b[13] = 2;
        w16(&mut b, 14, shndx, be);
    }
    b
}

/// The sections of a small image: `.text`, `.bss`, `.symtab` (linked to section 4) and `.strtab`, plus the
/// extended indexes of the symbol table.
fn small(bits: u8, be: bool) -> Vec<Sec> {
    let strtab = b"\0_text\0jiffies\0far\0".to_vec();
    let mut syms = sym(bits, be, 0, 0, 0, 0, 0);
    syms.extend(sym(bits, be, 1, 0x02, 1, 0x8100_0000, 0x10));
    syms.extend(sym(bits, be, 7, 0x11, SHN_ABS, 0x1234, 8));
    syms.extend(sym(bits, be, 15, 0x20, SHN_XINDEX, 5, 0));
    let mut shndx = vec![0u8; 16];
    w32(&mut shndx, 12, 70_000, be);
    let entsize = if bits == 64 { 24 } else { 16 };
    vec![
        Sec {
            flags: 6,
            addr: 0x8100_0000,
            ..sec(".text", 1, vec![0x90; 32])
        },
        Sec {
            flags: 3,
            size: Some(0x0040_0000),
            ..sec(".bss", SHT_NOBITS, Vec::new())
        },
        Sec {
            link: 4,
            info: 2,
            entsize,
            ..sec(".symtab", SHT_SYMTAB, syms)
        },
        sec(".strtab", SHT_STRTAB, strtab),
        Sec {
            link: 3,
            entsize: 4,
            ..sec(".symtab_shndx", SHT_SYMTAB_SHNDX, shndx)
        },
    ]
}

#[test]
fn vmlinux_sections() {
    for (bits, be) in [(64, false), (64, true), (32, false), (32, true)] {
        for extended in [false, true] {
            let tag = format!("{bits}-bit be={be} extended={extended}");
            let img = elf_with_sections(bits, be, &small(bits, be), extended);
            let t = Sections::parse(&img).unwrap();
            assert_eq!(t.count(), 7, "{tag}");
            assert_eq!(t.header().bits, bits);
            let names: Vec<&[u8]> = t.iter().map(|s| t.name(&s).unwrap()).collect();
            let want: [&[u8]; 7] = [
                b"",
                b".text",
                b".bss",
                b".symtab",
                b".strtab",
                b".symtab_shndx",
                b".shstrtab",
            ];
            assert_eq!(names, want, "{tag}");
            let (i, text) = t.find(b".text").unwrap();
            assert_eq!(
                (i, text.kind, text.flags, text.addr, text.size),
                (1, 1, 6, 0x8100_0000, 32),
                "{tag}"
            );
            assert_eq!(text.data(&img).unwrap(), &[0x90; 32]);
            let bss = t.find(b".bss").unwrap().1;
            assert_eq!((bss.size, bss.data(&img).unwrap().len()), (0x0040_0000, 0));
            assert_eq!(t.find(b".tex"), None, "a prefix is not a name");
            assert_eq!(t.find(b".text2"), None);
            assert_eq!(t.get(7), None);

            let syms = t.symbols().unwrap().unwrap();
            assert_eq!((syms.len(), syms.first_global()), (4, 2), "{tag}");
            let got: Vec<_> = syms
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    (
                        syms.name(&s).unwrap(),
                        s.value,
                        s.size,
                        s.binding(),
                        s.kind(),
                        s.visibility(),
                        syms.section_index(i).unwrap(),
                    )
                })
                .collect();
            assert_eq!(
                got,
                [
                    (&b""[..], 0, 0, 0, 0, 2, 0),
                    (b"_text", 0x8100_0000, 0x10, 0, 2, 2, 1),
                    (b"jiffies", 0x1234, 8, 1, 1, 2, u32::from(SHN_ABS)),
                    (b"far", 5, 0, 2, 0, 2, 70_000),
                ],
                "{tag}"
            );
            assert_eq!(syms.get(4), None);
            assert_eq!(syms.section_index(4), None);
        }
    }

    // A stripped image has sections and no symbol table.
    let img = elf_with_sections(64, false, &[sec(".text", 1, vec![1])], false);
    assert_eq!(Sections::parse(&img).unwrap().symbols(), Ok(None));
}

#[test]
fn vmlinux_sections_hostile() {
    let good = elf_with_sections(64, false, &small(64, false), false);
    let shoff = usize::try_from(u64::from_le_bytes(good[40..48].try_into().unwrap())).unwrap();
    let edit = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = good.clone();
        f(&mut b);
        b
    };
    let parse_err = |b: &[u8]| Sections::parse(b).err();
    let at = |i: usize, field: usize| shoff + i * 64 + field;

    assert_eq!(
        parse_err(&edit(&|b| w64(b, 40, 0, false))),
        Some(Error::Missing)
    );
    assert_eq!(
        parse_err(&edit(&|b| w64(b, 40, u64::MAX, false))),
        Some(Error::OutOfRange)
    );
    assert_eq!(
        parse_err(&edit(&|b| w16(b, 58, 63, false))),
        Some(Error::Malformed)
    );
    assert_eq!(
        parse_err(&edit(&|b| w16(b, 60, 8, false))),
        Some(Error::OutOfRange),
        "one more header than the file holds"
    );
    // Extended numbering: a zero count with nothing in section 0, and a count past the cap.
    assert_eq!(
        parse_err(&edit(&|b| w16(b, 60, 0, false))),
        Some(Error::Missing)
    );
    assert_eq!(
        parse_err(&edit(&|b| {
            w16(b, 60, 0, false);
            w64(b, at(0, 32), MAX_SECTIONS + 1, false);
        })),
        Some(Error::Limit)
    );
    assert_eq!(
        parse_err(&edit(&|b| {
            w16(b, 60, 0, false);
            w64(b, at(0, 32), MAX_SECTIONS, false);
        })),
        Some(Error::OutOfRange)
    );

    // Names: no table, a table that is not a string table, an offset outside and a missing terminator.
    let first_name = |b: &[u8]| {
        let t = Sections::parse(b).unwrap();
        let s: Section = t.get(1).unwrap();
        t.name(&s).map(<[u8]>::to_vec)
    };
    assert_eq!(
        first_name(&edit(&|b| w16(b, 62, 0, false))),
        Err(Error::Missing)
    );
    assert_eq!(
        first_name(&edit(&|b| w16(b, 62, 1, false))),
        Err(Error::Malformed)
    );
    assert_eq!(
        first_name(&edit(&|b| w16(b, 62, 200, false))),
        Err(Error::OutOfRange)
    );
    assert_eq!(
        first_name(&edit(&|b| w32(b, at(1, 0), 0x7fff_ffff, false))),
        Err(Error::OutOfRange)
    );
    let long_names = {
        let mut secs = small(64, false);
        secs.push(sec(".long", SHT_STRTAB, vec![b'a'; MAX_NAME + 2]));
        elf_with_sections(64, false, &secs, false)
    };
    let t = Sections::parse(&long_names).unwrap();
    let long = t.find(b".long").unwrap().1;
    let shoff2 =
        usize::try_from(u64::from_le_bytes(long_names[40..48].try_into().unwrap())).unwrap();
    let mut b = long_names.clone();
    // Make `.long` the section name table: the first name is then 65536+ bytes without a NUL.
    w16(&mut b, 62, 6, false);
    w32(&mut b, shoff2 + 64, 1, false);
    let t2 = Sections::parse(&b).unwrap();
    assert_eq!(t2.name(&t2.get(1).unwrap()), Err(Error::Limit));
    w64(&mut b, shoff2 + 6 * 64 + 32, 10, false);
    let t3 = Sections::parse(&b).unwrap();
    assert_eq!(t3.name(&t3.get(1).unwrap()), Err(Error::Malformed));
    assert_eq!(long.size, MAX_NAME as u64 + 2);

    // The symbol table.
    let symbols = |b: &[u8]| Sections::parse(b).unwrap().symbols().err();
    assert_eq!(
        symbols(&edit(&|b| w64(b, at(3, 56), 23, false))),
        Some(Error::Malformed)
    );
    assert_eq!(
        symbols(&edit(&|b| w64(b, at(3, 56), 0, false))),
        Some(Error::Malformed)
    );
    assert_eq!(
        symbols(&edit(&|b| w64(b, at(3, 32), 25, false))),
        Some(Error::Malformed),
        "not a whole number of entries"
    );
    assert_eq!(
        symbols(&edit(&|b| w64(b, at(3, 24), u64::MAX - 8, false))),
        Some(Error::OutOfRange)
    );
    assert_eq!(
        symbols(&edit(&|b| w32(b, at(3, 40), 1, false))),
        Some(Error::Malformed),
        "linked to a section that is not a string table"
    );
    assert_eq!(
        symbols(&edit(&|b| w32(b, at(3, 40), 99, false))),
        Some(Error::OutOfRange)
    );
    assert_eq!(
        symbols(&edit(&|b| w64(b, at(5, 32), u64::MAX, false))),
        Some(Error::OutOfRange)
    );
    let b = edit(&|b| w64(b, at(4, 32), 3, false));
    let syms = Sections::parse(&b).unwrap().symbols().unwrap().unwrap();
    assert_eq!(syms.name(&syms.get(2).unwrap()), Err(Error::OutOfRange));
    // An extended index section that is too short gives no index, not a wrong one.
    let b = edit(&|b| w64(b, at(5, 32), 12, false));
    let syms = Sections::parse(&b).unwrap().symbols().unwrap().unwrap();
    assert_eq!(syms.section_index(3), None);

    // Every truncation is an error or a table that stays inside what is there.
    for n in 0..good.len() {
        if let Ok(t) = Sections::parse(&good[..n]) {
            for s in t.iter() {
                let _ = (t.name(&s), s.data(&good[..n]));
            }
            if let Ok(Some(y)) = t.symbols() {
                for s in y.iter() {
                    let _ = y.name(&s);
                }
            }
        }
    }
}

#[test]
#[ignore = "vmlinux.sections real input: set VMLINUXKIT_REAL_VMLINUX to an inflated vmlinux"]
fn vmlinux_sections_real() {
    let path = std::env::var("VMLINUXKIT_REAL_VMLINUX").expect("set VMLINUXKIT_REAL_VMLINUX");
    let img = std::fs::read(path).unwrap();
    let t = Sections::parse(&img).unwrap();
    for s in t.iter() {
        let name = String::from_utf8_lossy(t.name(&s).unwrap()).into_owned();
        s.data(&img).unwrap();
        println!("{name} {} {:#x} {} {}", s.kind, s.addr, s.offset, s.size);
    }
    let text = t.find(b".text").expect(".text").1;
    let base = Vmlinux::parse(&img).unwrap().link_base().unwrap();
    assert_eq!(text.addr, base.vaddr);
    assert!(t.find(b"__ksymtab").is_some());
    match t.symbols().unwrap() {
        Some(y) => println!("symbols: {}", y.len()),
        None => println!("symbols: none (stripped)"),
    }
}

/// Up to 65535 `PT_NOTE` headers can point at one region, so a small file could ask for hundreds of millions of
/// notes: a range already read is not read again, and the number of notes and the length of a name are capped.
#[test]
fn vmlinux_notes_amplification() {
    let one = note(b"GNU\0", 3, &[1, 2, 3, 4], 4, false);
    // 1000 headers over the same region: the region is read once and the reader says it left segments out.
    let n = 1000usize;
    let at = 64 + n * 56;
    let phdrs: Vec<Phdr> = (0..n)
        .map(|_| note_seg(at as u64, one.len() as u64, 4))
        .collect();
    let mut img = elf64(0, &phdrs, 56, at + one.len());
    img[at..].copy_from_slice(&one);
    let mut notes = Vmlinux::parse(&img).unwrap().notes();
    assert_eq!(notes.by_ref().count(), 1);
    assert!(notes.truncated());
    // A segment that only overlaps an earlier one is left out too.
    let two: Vec<u8> = [one.clone(), one.clone()].concat();
    let mut img = elf64(
        0,
        &[
            note_seg(0x200, two.len() as u64, 4),
            note_seg(0x200 + one.len() as u64, one.len() as u64, 4),
        ],
        56,
        0x200 + two.len(),
    );
    img[0x200..].copy_from_slice(&two);
    let mut notes = Vmlinux::parse(&img).unwrap().notes();
    assert_eq!(notes.by_ref().count(), 2);
    assert!(notes.truncated());
    // Exactly the cap is complete; one more is not.
    for (count, truncated) in [(MAX_NOTES, false), (MAX_NOTES + 1, true)] {
        let img = with_notes(&one.repeat(count), 4);
        let mut notes = Vmlinux::parse(&img).unwrap().notes();
        assert_eq!(notes.by_ref().count(), MAX_NOTES, "{count}");
        assert_eq!(notes.truncated(), truncated, "{count}");
    }
    // The cap reached at the end of a segment: a later segment with bytes is left out, an empty one is not.
    let full = one.repeat(MAX_NOTES);
    let at = 64 + 2 * 56;
    for (later, truncated) in [(one.len(), true), (0, false)] {
        let phdrs = [
            note_seg(at as u64, full.len() as u64, 4),
            note_seg((at + full.len()) as u64, later as u64, 4),
        ];
        let mut img = elf64(0, &phdrs, 56, at + full.len() + one.len());
        img[at..at + full.len()].copy_from_slice(&full);
        img[at + full.len()..].copy_from_slice(&one);
        let mut notes = Vmlinux::parse(&img).unwrap().notes();
        assert_eq!(notes.by_ref().count(), MAX_NOTES, "{later}");
        assert_eq!(notes.truncated(), truncated, "{later}");
    }
    // A segment outside the image is an item too: many of them do not yield many errors.
    let phdrs: Vec<Phdr> = (0..MAX_NOTES + 5)
        .map(|_| note_seg(1 << 40, 8, 4))
        .collect();
    let img = elf64(0, &phdrs, 56, 64 + phdrs.len() * 56);
    let mut notes = Vmlinux::parse(&img).unwrap().notes();
    assert_eq!(notes.by_ref().count(), MAX_NOTES);
    assert!(notes.truncated());
    // More disjoint note segments than are remembered.
    let at = 64 + (MAX_NOTE_SEGMENTS + 1) * 56;
    let phdrs: Vec<Phdr> = (0..=MAX_NOTE_SEGMENTS)
        .map(|i| note_seg((at + i * one.len()) as u64, one.len() as u64, 4))
        .collect();
    let mut img = elf64(0, &phdrs, 56, at + (MAX_NOTE_SEGMENTS + 1) * one.len());
    img[at..].copy_from_slice(&one.repeat(MAX_NOTE_SEGMENTS + 1));
    let mut notes = Vmlinux::parse(&img).unwrap().notes();
    assert_eq!(notes.by_ref().count(), MAX_NOTE_SEGMENTS);
    assert!(notes.truncated());
    // An over-long name is one error, and the note after it is still read.
    let mut long = vec![b'x'; MAX_NOTE_NAME + 1];
    long.push(0);
    let mut fits = vec![b'x'; MAX_NOTE_NAME];
    fits.push(0);
    let blob = [note(&long, 1, &[], 4, false), note(&fits, 2, &[], 4, false)].concat();
    let img = with_notes(&blob, 4);
    let r = collect(&img);
    assert_eq!(r.len(), 2);
    assert_eq!(r[0].as_ref().err(), Some(&Error::Limit));
    assert_eq!(r[1].as_ref().unwrap().name.len(), MAX_NOTE_NAME);
}
