//! Tests for the `note.*` rows of `ROADMAP.md` (note sections and segments, E23). Images are hand-built from
//! `docs/sources.md` E23 with the byte layout written out here, independently of the crate: three 4-byte words
//! (`namesz`, `descsz`, `type`), then the name, zeros up to the next multiple of the unit, the descriptor and zeros up to
//! the next multiple again: the descriptor and the next note are aligned, counted from the start of the bytes (E23, A3).
//! None is from a real file.

#![allow(clippy::too_many_arguments, clippy::unnecessary_wraps)]

#[allow(dead_code)]
mod common;

use common::{DATA, Ph, Sh, Spec, all_specs};
use elfobjkit::Class::{Elf32, Elf64};
use elfobjkit::note::{NOTE_HEADER_LEN, NotePadding, Notes};
use elfobjkit::phdr::PT_NOTE;
use elfobjkit::shdr::{SHT_NOTE, SHT_PROGBITS};
use elfobjkit::{Elf, Error, Limits};

/// `x` rounded up to a multiple of `unit`.
fn up(x: usize, unit: usize) -> usize {
    x.div_ceil(unit) * unit
}

/// Appends one note in `spec`'s byte order, padding with zeros so that the descriptor and the end of the note are
/// multiples of `unit` from the start of `out`. `namesz` and `descsz` are written as given, so a test can lie about
/// them.
fn push_note_raw(
    spec: &Spec,
    out: &mut Vec<u8>,
    unit: usize,
    namesz: u32,
    descsz: u32,
    ty: u32,
    name: &[u8],
    desc: &[u8],
) {
    let at = out.len();
    out.resize(at + 12, 0);
    spec.put(out, at, u64::from(namesz), 4);
    spec.put(out, at + 4, u64::from(descsz), 4);
    spec.put(out, at + 8, u64::from(ty), 4);
    out.extend_from_slice(name);
    out.resize(up(out.len(), unit), 0);
    out.extend_from_slice(desc);
    out.resize(up(out.len(), unit), 0);
}

/// A well-formed note: `namesz` counts the NUL, `descsz` the descriptor.
fn push_note(spec: &Spec, out: &mut Vec<u8>, unit: usize, name: &[u8], desc: &[u8], ty: u32) {
    let mut n = name.to_vec();
    if !name.is_empty() {
        n.push(0);
    }
    push_note_raw(
        spec,
        out,
        unit,
        u32::try_from(n.len()).unwrap(),
        u32::try_from(desc.len()).unwrap(),
        ty,
        &n,
        desc,
    );
}

/// An image with a null section 0 and a note section at index 1 holding `content`, and a `PT_NOTE` segment over the same
/// bytes. The unit is the caller's business: the image does not say which one the content follows.
fn image(spec: &Spec, sh_type: u32, content: &[u8]) -> Vec<u8> {
    image_aligned(spec, sh_type, content, 4)
}

/// [`image`] with `sh_addralign` and `p_align` set to `align`.
fn image_aligned(spec: &Spec, sh_type: u32, content: &[u8], align: u64) -> Vec<u8> {
    let sh = Sh {
        sh_type,
        offset: DATA as u64,
        size: content.len() as u64,
        addralign: align,
        ..Sh::default()
    };
    let ph = Ph {
        p_type: PT_NOTE,
        offset: DATA as u64,
        filesz: content.len() as u64,
        align,
        ..Ph::default()
    };
    let mut img = spec.build(&[ph], &[Sh::default(), sh], DATA + content.len());
    img[DATA..DATA + content.len()].copy_from_slice(content);
    img
}

type Owned = (Vec<u8>, Vec<u8>, u32);

fn collect(notes: Notes<'_>) -> Vec<Result<Owned, Error>> {
    // Bounded, so a walk that stops advancing fails an assertion instead of exhausting memory.
    notes
        .take(5000)
        .map(|r| r.map(|n| (n.name.to_vec(), n.desc.to_vec(), n.note_type)))
        .collect()
}

fn section_walk(spec: &Spec, content: &[u8], pad: NotePadding) -> Vec<Result<Owned, Error>> {
    let img = image(spec, SHT_NOTE, content);
    let elf = Elf::parse(&img).unwrap();
    let sh = elf.section_headers().unwrap().get(1).unwrap();
    collect(elf.section_notes_with(&sh, pad).unwrap().unwrap())
}

fn segment_walk(spec: &Spec, content: &[u8], pad: NotePadding) -> Vec<Result<Owned, Error>> {
    let img = image(spec, SHT_NOTE, content);
    let elf = Elf::parse(&img).unwrap();
    let ph = elf.program_headers().unwrap().get(0).unwrap();
    collect(elf.segment_notes_with(&ph, pad).unwrap().unwrap())
}

/// The default walks (`section_notes`, `segment_notes`) of content declared to be aligned to `align`.
fn default_walks(spec: &Spec, content: &[u8], align: u64) -> [Vec<Result<Owned, Error>>; 2] {
    let img = image_aligned(spec, SHT_NOTE, content, align);
    let elf = Elf::parse(&img).unwrap();
    let sh = elf.section_headers().unwrap().get(1).unwrap();
    let ph = elf.program_headers().unwrap().get(0).unwrap();
    [
        collect(elf.section_notes(&sh).unwrap().unwrap()),
        collect(elf.segment_notes(&ph).unwrap().unwrap()),
    ]
}

fn ok(name: &[u8], desc: &[u8], ty: u32) -> Result<Owned, Error> {
    Ok((name.to_vec(), desc.to_vec(), ty))
}

#[test]
fn note_fields_name_and_desc() {
    for spec in all_specs() {
        let unit = if spec.is32() { 4 } else { 8 };
        let mut c = Vec::new();
        push_note(&spec, &mut c, unit, b"GNU", &[1, 2, 3, 4], 0x0102_0304);
        // Hand-written bytes of the first note (the descriptor is at 16 with unit 4 and 8 alike): words, name, desc.
        let words: [u8; 12] = if spec.data == 1 {
            [4, 0, 0, 0, 4, 0, 0, 0, 4, 3, 2, 1]
        } else {
            [0, 0, 0, 4, 0, 0, 0, 4, 1, 2, 3, 4]
        };
        assert_eq!(&c[..12], &words, "the builder writes namesz 4, descsz 4");
        assert_eq!(&c[12..16], b"GNU\0");
        let want = vec![ok(b"GNU", &[1, 2, 3, 4], 0x0102_0304)];
        assert_eq!(section_walk(&spec, &c, NotePadding::Gabi), want);
        assert_eq!(segment_walk(&spec, &c, NotePadding::Gabi), want);
        // Distinct sizes, so a swapped namesz/descsz or a wrong word offset shows.
        let mut c = Vec::new();
        push_note(&spec, &mut c, unit, b"ab", &[9; 6], 7);
        assert_eq!(
            section_walk(&spec, &c, NotePadding::Gabi),
            vec![ok(b"ab", &[9; 6], 7)]
        );
    }
}

#[test]
fn note_without_name_is_valid() {
    for spec in all_specs() {
        let unit = if spec.is32() { 4 } else { 8 };
        // namesz 0: no name bytes at all; the descriptor is at the first aligned offset after the header.
        let mut c = Vec::new();
        push_note_raw(&spec, &mut c, unit, 0, 4, 5, &[], &[0xde, 0xad, 0xbe, 0xef]);
        // namesz 1 holding only the NUL: a zero-length name (E23).
        push_note_raw(&spec, &mut c, unit, 1, 0, 6, &[0], &[]);
        let want = vec![ok(b"", &[0xde, 0xad, 0xbe, 0xef], 5), ok(b"", &[], 6)];
        assert_eq!(section_walk(&spec, &c, NotePadding::Gabi), want);
        // A name that does not end in NUL is handed out as it is.
        let mut c = Vec::new();
        push_note_raw(&spec, &mut c, unit, 3, 0, 1, b"abc", &[]);
        assert_eq!(
            section_walk(&spec, &c, NotePadding::Gabi),
            vec![ok(b"abc", &[], 1)]
        );
        // Only one trailing NUL is removed.
        let mut c = Vec::new();
        push_note_raw(&spec, &mut c, unit, 3, 0, 1, b"a\0\0", &[]);
        assert_eq!(
            section_walk(&spec, &c, NotePadding::Gabi),
            vec![ok(b"a\0", &[], 1)]
        );
    }
}

#[test]
fn descriptor_is_raw_bytes() {
    for spec in all_specs() {
        let unit = if spec.is32() { 4 } else { 8 };
        let desc: Vec<u8> = vec![0, 0xff, 0x80, 0, 1, 0x7f, 0, 0xaa, 0x55, 0];
        let mut c = Vec::new();
        push_note(&spec, &mut c, unit, b"x", &desc, 0xffff_ffff);
        // A descriptor of 10 bytes: the 2 or 6 bytes of padding are not part of it.
        assert_eq!(
            section_walk(&spec, &c, NotePadding::Gabi),
            vec![ok(b"x", &desc, 0xffff_ffff)]
        );
        // Not a multiple of the unit and ending in zero bytes: the zeros are the file's, not padding.
        let mut c = Vec::new();
        push_note(&spec, &mut c, unit, b"x", &[0, 0, 0], 1);
        assert_eq!(
            section_walk(&spec, &c, NotePadding::Gabi),
            vec![ok(b"x", &[0, 0, 0], 1)]
        );
    }
}

/// Two notes whose name and descriptor lengths are not multiples of 8: name 5 bytes with NUL, desc 3 bytes.
fn two_notes(spec: &Spec, unit: usize) -> Vec<u8> {
    let mut c = Vec::new();
    push_note(spec, &mut c, unit, b"abcd", &[1, 2, 3], 1);
    push_note(spec, &mut c, unit, b"efgh", &[4, 5, 6], 2);
    c
}

#[test]
fn padding_unit_4_reads_the_next_note() {
    for spec in all_specs() {
        let c = two_notes(&spec, 4);
        // 12 + 8 (name 5 -> 8) + 4 (desc 3 -> 4) = 24 per note.
        assert_eq!(c.len(), 48);
        let want = vec![ok(b"abcd", &[1, 2, 3], 1), ok(b"efgh", &[4, 5, 6], 2)];
        assert_eq!(section_walk(&spec, &c, NotePadding::Bytes4), want);
        assert_eq!(segment_walk(&spec, &c, NotePadding::Bytes4), want);
        // Read as 8-byte units the same bytes put the second note 8 bytes later than it is.
        let wrong = section_walk(&spec, &c, NotePadding::Bytes8);
        assert_ne!(wrong, want);
        // The gABI setting is 4 for ELF32.
        if spec.is32() {
            assert_eq!(section_walk(&spec, &c, NotePadding::Gabi), want);
        }
    }
}

#[test]
fn padding_unit_8_reads_the_next_note() {
    for spec in all_specs() {
        let c = two_notes(&spec, 8);
        // 12 + 5 -> 24 (descriptor), 24 + 3 -> 32 (next note); again 32 + 17 -> 56, 59 -> 64.
        assert_eq!(c.len(), 64);
        assert_eq!(&c[24..27], &[1, 2, 3]);
        let want = vec![ok(b"abcd", &[1, 2, 3], 1), ok(b"efgh", &[4, 5, 6], 2)];
        assert_eq!(section_walk(&spec, &c, NotePadding::Bytes8), want);
        assert_eq!(segment_walk(&spec, &c, NotePadding::Bytes8), want);
        let wrong = section_walk(&spec, &c, NotePadding::Bytes4);
        assert_ne!(wrong, want);
        // The gABI setting is 8 for ELF64.
        if !spec.is32() {
            assert_eq!(section_walk(&spec, &c, NotePadding::Gabi), want);
        }
    }
    // The unit table itself: the fixed units and the class ignore the declared alignment.
    for declared in [0, 1, 4, 8, 16] {
        assert_eq!(NotePadding::Gabi.unit(Elf32, declared), 4);
        assert_eq!(NotePadding::Gabi.unit(Elf64, declared), 8);
        assert_eq!(NotePadding::Bytes4.unit(Elf64, declared), 4);
        assert_eq!(NotePadding::Bytes8.unit(Elf32, declared), 8);
    }
    assert_eq!(NotePadding::default(), NotePadding::Declared);
    for class in [Elf32, Elf64] {
        assert_eq!(NotePadding::Declared.unit(class, 8), 8);
        for declared in [0, 1, 2, 4, 7, 9, 16, u64::MAX] {
            assert_eq!(NotePadding::Declared.unit(class, declared), 4, "{declared}");
        }
    }
}

#[test]
fn unit_8_gnu_descriptor_is_at_16() {
    for spec in all_specs() {
        // Written out byte by byte: two notes named "GNU", 4 descriptor bytes each, 4 bytes of padding after each.
        let mut c = Vec::new();
        for (ty, d) in [(5u8, 0x11u8), (6, 0x22)] {
            let words: [u8; 12] = if spec.data == 1 {
                [4, 0, 0, 0, 4, 0, 0, 0, ty, 0, 0, 0]
            } else {
                [0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, ty]
            };
            c.extend_from_slice(&words);
            c.extend_from_slice(b"GNU\0");
            c.extend_from_slice(&[d; 4]);
            c.extend_from_slice(&[0; 4]);
        }
        assert_eq!(c.len(), 48);
        let mut built = Vec::new();
        push_note(&spec, &mut built, 8, b"GNU", &[0x11; 4], 5);
        push_note(&spec, &mut built, 8, b"GNU", &[0x22; 4], 6);
        assert_eq!(built, c, "the builder agrees with the bytes written out");
        let want = vec![ok(b"GNU", &[0x11; 4], 5), ok(b"GNU", &[0x22; 4], 6)];
        for got in default_walks(&spec, &c, 8) {
            assert_eq!(got, want);
        }
        assert_eq!(section_walk(&spec, &c, NotePadding::Bytes8), want);
    }
}

#[test]
fn name_of_12_and_descriptor_of_130_aligned_to_8() {
    // namesz 12, descsz 0x82, alignment 8: the descriptor is at 24, ends at 154, and zeros fill up to 160.
    for spec in all_specs() {
        let desc: Vec<u8> = (1..=0x82).collect();
        let mut c = vec![0; 12];
        spec.put(&mut c, 0, 12, 4);
        spec.put(&mut c, 4, 0x82, 4);
        spec.put(&mut c, 8, 1, 4);
        c.extend_from_slice(b"owner-of-11\0");
        c.extend_from_slice(&desc);
        c.extend_from_slice(&[0; 6]);
        assert_eq!(c.len(), 160);
        let want = vec![ok(b"owner-of-11", &desc, 1)];
        for got in default_walks(&spec, &c, 8) {
            assert_eq!(got, want);
        }
        // Declared 4: the note is read, and the 4 zero bytes after offset 156 are not a note.
        for got in default_walks(&spec, &c, 4) {
            assert_eq!(got.len(), 2);
            assert_eq!(got[0], want[0]);
            assert_eq!(
                got[1],
                Err(Error::Truncated {
                    need: NOTE_HEADER_LEN,
                    have: 4
                })
            );
        }
    }
}

#[test]
fn default_padding_follows_the_declared_alignment() {
    for spec in all_specs() {
        for (align, unit) in [(0, 4), (1, 4), (4, 4), (8, 8), (16, 4)] {
            let c = two_notes(&spec, unit);
            let want = vec![ok(b"abcd", &[1, 2, 3], 1), ok(b"efgh", &[4, 5, 6], 2)];
            for got in default_walks(&spec, &c, align) {
                assert_eq!(got, want, "declared alignment {align}");
            }
        }
        // Raw bytes declare nothing: the default is 4 in both classes.
        let img = spec.build(&[], &[], DATA);
        let elf = Elf::parse(&img).unwrap();
        let c = two_notes(&spec, 4);
        assert_eq!(
            collect(elf.notes(&c, NotePadding::default())),
            vec![ok(b"abcd", &[1, 2, 3], 1), ok(b"efgh", &[4, 5, 6], 2)]
        );
    }
}

#[test]
fn only_note_sections_and_segments_have_notes() {
    let spec = Spec::elf64();
    let img = image(&spec, SHT_PROGBITS, &[0; 24]);
    let elf = Elf::parse(&img).unwrap();
    let sh = elf.section_headers().unwrap().get(1).unwrap();
    assert!(elf.section_notes(&sh).unwrap().is_none());
    let mut ph = elf.program_headers().unwrap().get(0).unwrap();
    assert!(elf.segment_notes(&ph).unwrap().is_some());
    ph.p_type = 1;
    assert!(elf.segment_notes(&ph).unwrap().is_none());
    // The default entry point agrees with the explicit declared-alignment one.
    ph.p_type = PT_NOTE;
    assert_eq!(
        collect(elf.segment_notes(&ph).unwrap().unwrap()),
        collect(
            elf.segment_notes_with(&ph, NotePadding::Declared)
                .unwrap()
                .unwrap()
        )
    );
    // A note segment past the buffer is refused when asked for.
    ph.filesz = 1 << 40;
    assert!(matches!(
        elf.segment_notes(&ph),
        Err(Error::OutOfBounds { .. })
    ));
}

#[test]
fn walk_ends_at_the_section_end() {
    for spec in all_specs() {
        let unit = if spec.is32() { 4 } else { 8 };
        // An empty section has no notes and no error.
        assert_eq!(section_walk(&spec, &[], NotePadding::Gabi).len(), 0);
        // Three notes, exactly consumed.
        let mut c = Vec::new();
        for i in 0..3u8 {
            push_note(&spec, &mut c, unit, b"n", &[i; 4], u32::from(i));
        }
        let got = section_walk(&spec, &c, NotePadding::Gabi);
        assert_eq!(got.len(), 3);
        assert_eq!(got[2], ok(b"n", &[2; 4], 2));
        // The last note's trailing padding may be missing: it is still read and the walk ends.
        let mut c = Vec::new();
        push_note(&spec, &mut c, unit, b"n", &[1, 2, 3], 9);
        c.truncate(c.len() - (unit - 3));
        assert_eq!(
            section_walk(&spec, &c, NotePadding::Gabi),
            vec![ok(b"n", &[1, 2, 3], 9)]
        );
        // Bytes left over that cannot hold a header: one error naming 12 bytes, then the walk is over.
        let mut c = Vec::new();
        push_note(&spec, &mut c, unit, b"n", &[1; 4], 1);
        c.extend_from_slice(&[0; 11]);
        let got = section_walk(&spec, &c, NotePadding::Gabi);
        assert_eq!(got.len(), 2);
        assert_eq!(
            got[1],
            Err(Error::Truncated {
                need: NOTE_HEADER_LEN,
                have: 11
            })
        );
        // Exactly 12 left is a note with nothing in it.
        c.push(0);
        let got = section_walk(&spec, &c, NotePadding::Gabi);
        assert_eq!(got, vec![ok(b"n", &[1; 4], 1), ok(b"", &[], 0)]);
    }
}

#[test]
fn overlong_name_or_desc_stops_the_walk() {
    for spec in all_specs() {
        let unit = if spec.is32() { 4 } else { 8 };
        let mut good = Vec::new();
        push_note(&spec, &mut good, unit, b"ok", &[1], 1);
        let first = ok(b"ok", &[1], 1);

        // A name one byte past the end.
        let mut c = good.clone();
        let at = c.len();
        push_note_raw(&spec, &mut c, unit, 9, 0, 2, &[b'a'; 8], &[]);
        c.truncate(at + 12 + 8);
        let got = section_walk(&spec, &c, NotePadding::Gabi);
        assert_eq!(got.len(), 2, "one note, then one error, then nothing");
        assert_eq!(got[0], first);
        let e = got[1].clone().unwrap_err();
        assert_eq!(
            e,
            Error::OutOfBounds {
                what: "note name",
                offset: (at + 12) as u64,
                len: 9,
                file_len: c.len() as u64,
            }
        );

        // A name that fits but a descriptor one byte past the end.
        let mut c = good.clone();
        let at = c.len();
        push_note_raw(&spec, &mut c, unit, 4, 5, 2, b"abc\0", &[7; 4]);
        c.truncate(at + 16 + 4);
        let got = section_walk(&spec, &c, NotePadding::Gabi);
        assert_eq!(got.len(), 2);
        // The note starts aligned, so 12 + 4 bytes of name put the descriptor at 16 for either unit.
        let want_off = at + 16;
        assert_eq!(
            got[1],
            Err(Error::OutOfBounds {
                what: "note descriptor",
                offset: want_off as u64,
                len: 5,
                file_len: c.len() as u64,
            })
        );

        // The boundary: a descriptor that ends exactly at the end is fine.
        let mut c = good.clone();
        push_note_raw(&spec, &mut c, unit, 4, 4, 2, b"abc\0", &[7; 4]);
        let got = section_walk(&spec, &c, NotePadding::Gabi);
        assert_eq!(got, vec![first.clone(), ok(b"abc", &[7; 4], 2)]);

        // Sizes of 0xffffffff for both: refused without a panic or a huge allocation, after the first note.
        for (n, d) in [(u32::MAX, 0), (0, u32::MAX), (u32::MAX, u32::MAX)] {
            let mut c = good.clone();
            push_note_raw(&spec, &mut c, unit, n, d, 3, &[], &[]);
            let got = section_walk(&spec, &c, NotePadding::Gabi);
            assert_eq!(got[0], first);
            assert!(matches!(got[1], Err(Error::OutOfBounds { .. })), "{n} {d}");
            assert_eq!(got.len(), 2);
        }
    }
}

/// Raw walk over arbitrary bytes, for degenerate inputs.
fn raw(spec: &Spec, bytes: &[u8], unit: u64, cap: u64) -> Vec<Result<Owned, Error>> {
    collect(Notes::new(
        bytes,
        if spec.data == 1 {
            elfobjkit::Data::Lsb
        } else {
            elfobjkit::Data::Msb
        },
        unit,
        cap,
    ))
}

#[test]
fn walk_always_makes_progress() {
    for spec in all_specs() {
        // All zeros: every note is the 12-byte empty note, so 10 notes in 120 bytes, then the end.
        let got = raw(&spec, &[0; 120], 4, u64::MAX);
        assert_eq!(got.len(), 10);
        assert!(got.iter().all(|r| *r == ok(b"", &[], 0)));
        // With the 8-byte unit an empty note takes 16 bytes: 7 notes, then the 8 bytes left over are an error.
        let got = raw(&spec, &[0; 120], 8, u64::MAX);
        assert_eq!(got.len(), 8);
        assert!(matches!(
            got[7],
            Err(Error::Truncated { need: 12, have: 8 })
        ));
        // 13 bytes: one empty note, then one short tail error.
        let got = raw(&spec, &[0; 13], 4, u64::MAX);
        assert_eq!(got.len(), 2);
        assert!(matches!(
            got[1],
            Err(Error::Truncated { need: 12, have: 1 })
        ));

        // The cap: 5 empty notes with a cap of 3 give 3 notes and TooMany, then nothing.
        let got = raw(&spec, &[0; 60], 4, 3);
        assert_eq!(got.len(), 4);
        assert_eq!(
            got[3],
            Err(Error::TooMany {
                what: "notes",
                count: 4,
                cap: 3
            })
        );
        // Exactly at the cap is fine; a cap of 0 refuses the first note.
        assert_eq!(raw(&spec, &[0; 36], 4, 3).len(), 3);
        assert!(matches!(
            raw(&spec, &[0; 12], 4, 0)[0],
            Err(Error::TooMany { .. })
        ));
        assert_eq!(raw(&spec, &[], 4, 0).len(), 0);

        // The reader's own cap comes from its Limits.
        let img = image(&spec, SHT_NOTE, &[0; 60]);
        let lim = Limits {
            max_notes: 2,
            ..Limits::default()
        };
        let elf = Elf::parse_with(&img, &lim).unwrap();
        let sh = elf.section_headers().unwrap().get(1).unwrap();
        let got = collect(elf.section_notes(&sh).unwrap().unwrap());
        assert_eq!(got.len(), 3);
        assert!(matches!(
            got[2],
            Err(Error::TooMany {
                count: 3,
                cap: 2,
                ..
            })
        ));

        // Pseudo-random bytes of every shape end, and never yield more notes than bytes / 12.
        let mut x: u32 = 0x1234_5678;
        for len in 0..200usize {
            let bytes: Vec<u8> = (0..len)
                .map(|_| {
                    x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    // Bias toward small values so many notes parse and some overrun.
                    if x >> 28 < 6 {
                        (x >> 16).to_le_bytes()[0] & 7
                    } else {
                        (x >> 16).to_le_bytes()[0]
                    }
                })
                .collect();
            for unit in [4, 8] {
                let n = raw(&spec, &bytes, unit, u64::MAX).len();
                assert!(n <= len / 12 + 1, "{n} notes from {len} bytes");
            }
        }
    }
}

#[test]
fn an_error_ends_the_walk_and_unit_zero_means_four() {
    let spec = Spec::elf64();
    let mut c = Vec::new();
    push_note(&spec, &mut c, 4, b"ok", &[1], 1);
    c.extend_from_slice(&[0xff; 12]);
    let mut it = Notes::new(&c, elfobjkit::Data::Lsb, 4, u64::MAX);
    assert!(it.next().unwrap().is_ok());
    assert!(it.next().unwrap().is_err());
    assert!(it.next().is_none());
    assert!(it.next().is_none());
    // A unit of 0 is not a divisor: it reads as the 4-byte unit.
    let mut c = Vec::new();
    push_note(&spec, &mut c, 4, b"abcd", &[1, 2, 3], 1);
    push_note(&spec, &mut c, 4, b"e", &[], 2);
    let zero: Vec<_> = Notes::new(&c, elfobjkit::Data::Lsb, 0, 9).collect();
    let four: Vec<_> = Notes::new(&c, elfobjkit::Data::Lsb, 4, 9).collect();
    assert_eq!(zero, four);
    assert_eq!(four.len(), 2);
}

/// A last note with a name and no descriptor may end right after the name, without its padding; a descriptor that is
/// announced and absent is still an error.
#[test]
fn unpadded_name_only_last_note_is_read() {
    for spec in all_specs() {
        let mut bytes = Vec::new();
        push_note_raw(&spec, &mut bytes, 1, 2, 0, 1, b"a\0", b"");
        assert_eq!(bytes.len(), 14);
        for unit in [4, 8] {
            assert_eq!(raw(&spec, &bytes, unit, 8), vec![ok(b"a", b"", 1)]);
        }
        let mut bytes = Vec::new();
        push_note_raw(&spec, &mut bytes, 1, 2, 1, 1, b"a\0", b"");
        assert!(raw(&spec, &bytes, 4, 8)[0].is_err());
    }
}
