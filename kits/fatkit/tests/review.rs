//! Regression tests for defects found in review. Facts are `docs/sources.md`.
#![allow(clippy::cast_possible_truncation)]

mod common;
use common::img::{Img, lfn_entries};
use common::{K, Sparse};
use fatkit::volume::Volume;
use fatkit::{ByteSource, Error};
use std::cell::Cell;

/// A flat copy of a built image, counting the reads made of it.
struct Counting {
    bytes: Vec<u8>,
    reads: Cell<u64>,
}

impl Counting {
    fn new(image: &Sparse) -> Self {
        let mut bytes = vec![0; usize::try_from(image.len).unwrap()];
        image.read_at(0, &mut bytes).unwrap();
        Self {
            bytes,
            reads: Cell::new(0),
        }
    }
}

impl ByteSource for Counting {
    fn len(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        self.reads.set(self.reads.get() + 1);
        self.bytes.as_slice().read_at(offset, buf)
    }
}

/// S34: the text gives no rule for cross-linked directories. A root whose 512 entries all name one
/// big directory of deleted entries yields nothing to the entry budget, yet cost 8 million reads of a
/// 2 MiB volume. The directory slots a walk reads are bounded by what the volume can hold.
#[test]
fn walk_of_cross_linked_directories_reads_no_more_than_the_volume_holds() {
    let mut img = Img::new(K::F16, 4100, 1);
    let clusters: Vec<u32> = (2..1002).collect();
    img.chain(&clusters);
    for &c in &clusters {
        img.put_cluster(c, &[0xE5; 512]);
    }
    let root: Vec<[u8; 32]> = (0..512)
        .map(|i| {
            let name: [u8; 11] = format!("D{i:07}   ").as_bytes().try_into().unwrap();
            img.short(&name, 0x10, 2, 0)
        })
        .collect();
    img.put_root(&root);
    let vol = Volume::open(Counting::new(&img.src)).unwrap();
    let got = vol.walk(&mut |_| Ok(()));
    assert!(matches!(got, Err(Error::Corrupt(_))), "{got:?}");
    // 4100 clusters of 16 slots and 512 root slots, plus the FAT reads of the chain.
    let reads = vol.source().reads.get();
    assert!(reads < 200_000, "{reads} reads");
}

/// S7: with mirroring disabled (`BPB_ExtFlags` bit 7) only the FAT named in bits 0 to 3 is current.
#[test]
fn active_fat_is_the_one_read_when_mirroring_is_off() {
    let mut img = Img::new(K::F32, 65_525, 1);
    img.chain(&[3, 4]);
    let file = img.short(b"DATA    BIN", 0x20, 3, 1024);
    img.put_root(&[file]);
    img.put_cluster(4, b"stale");
    img.put_cluster(5, b"current");
    // The second FAT says the file continues in cluster 5; the first still says 4.
    let second = img.fat_off + u64::from(img.f.fatsz32) * 512;
    img.src.patch(second + 3 * 4, &5u32.to_le_bytes());
    img.src.patch(second + 5 * 4, &0x0FFF_FFFFu32.to_le_bytes());
    img.src.patch(40, &0x0081u16.to_le_bytes());
    let (data_off, root_off) = (img.data_off, img.root_off);

    let vol = Volume::open(img.src).unwrap();
    assert_eq!(vol.info().active_fat, Some(1));
    assert_eq!(vol.geometry().fat_offset, second);
    // The regions after the FATs do not move.
    assert_eq!(vol.geometry().data_offset, data_off);
    assert_eq!(vol.geometry().root_dir_offset, root_off);
    let entry = vol.resolve("DATA.BIN").unwrap().unwrap();
    let mut buf = [0u8; 1024];
    assert_eq!(vol.read_file(&entry, 0, &mut buf).unwrap(), 1024);
    assert_eq!(&buf[512..519], b"current");
}

/// S24: a `LDIR_Type` of zero marks a part of a long name; other values are reserved for other kinds of
/// entry. S30: a non-zero value is not an error. So such an entry is skipped over, never read as name text.
#[test]
fn long_entry_with_a_nonzero_type_is_not_name_text() {
    let mut img = Img::new(K::F16, 5000, 1);
    let sn = *b"LONGNA~1TXT";
    let mut typed = lfn_entries("not a name.txt", &sn);
    typed[0][12] = 1;
    let mut root = typed.clone();
    root.push(img.short(&sn, 0x20, 0, 0));
    // One inside a set breaks it: the parts of a set are contiguous (S25).
    let mut set = lfn_entries("a name long enough for two entries", &sn);
    set.insert(1, typed[1]);
    root.extend(set);
    root.push(img.short(&sn, 0x20, 0, 0));
    img.put_root(&root);
    let vol = Volume::open(img.src).unwrap();
    let names: Vec<String> = vol
        .read_dir(vol.root())
        .unwrap()
        .map(|e| e.unwrap().name())
        .collect();
    assert_eq!(names, ["LONGNA~1.TXT", "LONGNA~1.TXT"]);
}

/// S5, S6: the volume id, label and type string are present only behind the extended boot signature 0x29.
#[test]
fn label_and_type_string_need_the_extended_boot_signature() {
    for (kind, count, signature_at) in [(K::F16, 5000, 38), (K::F32, 65_525, 66)] {
        let mut img = Img::new(kind, count, 1);
        img.src.patch(signature_at, &[0]);
        let vol = Volume::open(img.src).unwrap();
        assert_eq!(vol.info().volume_id, None);
        assert_eq!(vol.info().volume_label, [b' '; 11]);
        assert_eq!(vol.info().fs_type, [b' '; 8]);
    }
}

/// S21 and the `DIR_Name[0]` text: lower case is not allowed in `DIR_Name`. It is reported, not refused.
/// Which bytes above 0x7F are lower case depends on the code page, so only ASCII is judged.
#[test]
fn lower_case_short_name_bytes_are_reported_as_illegal() {
    let name = fatkit::name::ShortName::from_raw(b"ReadMe  TXT");
    assert!(name.has_illegal_bytes());
    assert_eq!(name.as_bytes(), b"ReadMe.TXT");
    assert!(!fatkit::name::ShortName::from_raw(b"R\x82         ").has_illegal_bytes());
}

/// S28: leading and trailing spaces and trailing periods of a long name are ignored. An exact match
/// still wins over one that needs them ignored.
#[test]
fn lookup_ignores_outer_spaces_and_trailing_periods() {
    let mut img = Img::new(K::F16, 5000, 1);
    let (sn, dotted) = (*b"LONGNA~1TXT", *b"DOTTED~1   ");
    let mut root = lfn_entries("Long Name.txt", &sn);
    root.push(img.short(&sn, 0x20, 0, 1));
    root.extend(lfn_entries("plain.", &dotted));
    root.push(img.short(&dotted, 0x20, 0, 2));
    root.push(img.short(b"PLAIN      ", 0x20, 0, 3));
    img.put_root(&root);
    let vol = Volume::open(img.src).unwrap();
    let size = |path: &str| vol.resolve(path).unwrap().map(|e| e.size());
    assert_eq!(size("long name.txt."), Some(1));
    assert_eq!(size("  Long Name.txt . "), Some(1));
    assert_eq!(size("LONGNA~1.TXT."), Some(1));
    assert_eq!(size("plain."), Some(2));
    assert_eq!(size("plain"), Some(3));
    assert_eq!(size("Long  Name.txt"), None);
    assert_eq!(size("..."), None);
    assert_eq!(size(" "), None);
}

/// S29: searches are case-insensitive, accented characters included. Which form a lower-case sigma takes
/// depends on its place in a word, so case must not be folded one whole string at a time.
#[test]
fn greek_sigma_is_matched_in_either_case() {
    let mut img = Img::new(K::F16, 5000, 1);
    let sn = *b"GREEK~1    ";
    let mut root = lfn_entries("ΟΔΟΣ", &sn);
    root.push(img.short(&sn, 0x20, 0, 1));
    img.put_root(&root);
    let vol = Volume::open(img.src).unwrap();
    for wanted in ["ΟΔΟΣ", "οδοσ", "οδος", "Οδος"] {
        assert!(vol.resolve(wanted).unwrap().is_some(), "{wanted}");
    }
}

/// S29: names are unique in a directory, but showing an OEM byte as `_` is not one-to-one. A lookup must
/// not take such a stand-in over an entry that really has that name.
#[test]
fn a_real_underscore_name_wins_over_an_unmapped_byte() {
    let mut img = Img::new(K::F16, 5000, 1);
    let oem = img.short(b"\x82       TXT", 0x20, 0, 1);
    let real = img.short(b"_       TXT", 0x20, 0, 2);
    img.put_root(&[oem, real]);
    let vol = Volume::open(img.src).unwrap();
    assert_eq!(vol.resolve("_.txt").unwrap().unwrap().size(), 2);
}

/// The stand-in still finds its entry when nothing else has the name, so a listed name can be opened.
#[test]
fn a_listed_stand_in_name_can_be_looked_up() {
    let mut img = Img::new(K::F16, 5000, 1);
    let oem = img.short(b"\x82       TXT", 0x20, 0, 1);
    img.put_root(&[oem]);
    let vol = Volume::open(img.src).unwrap();
    assert_eq!(vol.resolve("_.txt").unwrap().unwrap().size(), 1);
}

/// S15: the low byte of `FAT[0]` holds `BPB_Media`. Reported, never acted on.
#[test]
fn media_byte_in_fat0_is_compared_on_request() {
    for (kind, count) in [(K::F12, 200), (K::F16, 5000), (K::F32, 65_525)] {
        let img = Img::new(kind, count, 1);
        let fat = img.fat_off;
        let mut src = img.src;
        let media = Volume::open(&src).unwrap().info().media;
        assert!(Volume::open(&src).unwrap().fat_media_matches().unwrap());
        for flip in [0x01, 0x80] {
            src.patch(fat, &[media ^ flip]);
            assert!(!Volume::open(&src).unwrap().fat_media_matches().unwrap());
        }
    }
}

/// `read_file` walks the chain from its start on every call, so reading a file in pieces costs the square
/// of its length. A `FileReader` keeps its place.
#[test]
fn sequential_reads_through_a_reader_walk_the_chain_once() {
    let mut img = Img::new(K::F16, 5000, 1);
    let clusters: Vec<u32> = (2..402).collect();
    img.chain(&clusters);
    for &c in &clusters {
        img.put_cluster(c, &[c as u8; 512]);
    }
    let file = img.short(b"BIG     BIN", 0x20, 2, 400 * 512 - 7);
    img.put_root(&[file]);
    let vol = Volume::open(Counting::new(&img.src)).unwrap();
    let entry = vol.resolve("BIG.BIN").unwrap().unwrap();
    let before = vol.source().reads.get();
    let mut reader = vol.file_reader(&entry).unwrap();
    let mut all = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let n = reader.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        all.extend_from_slice(&buf[..n]);
    }
    // 400 data reads and one FAT read per link.
    assert!(vol.source().reads.get() - before <= 800);
    assert_eq!(all.len(), 400 * 512 - 7);
    assert_eq!(reader.position(), all.len() as u64);
    for (i, &b) in all.iter().enumerate() {
        assert_eq!(b, (i / 512 + 2) as u8, "byte {i}");
    }
    // Backwards, forwards, past the end, and pieces that straddle clusters.
    for offset in [
        0,
        100_000,
        511,
        512,
        1000,
        204_000,
        204_793,
        204_800,
        u64::MAX,
        3,
    ] {
        let mut a = [0u8; 1300];
        let mut b = [0u8; 1300];
        reader.seek(offset);
        let n = reader.read(&mut a).unwrap();
        assert_eq!(
            n,
            vol.read_file(&entry, offset, &mut b).unwrap(),
            "{offset}"
        );
        assert_eq!(a, b, "{offset}");
    }
}

/// A broken chain stays an error: a second read must not turn it into a clean end of file.
#[test]
fn a_reader_repeats_a_chain_error() {
    let mut img = Img::new(K::F16, 5000, 1);
    img.set_fat(2, 3); // cluster 3 is left free
    let file = img.short(b"BAD     BIN", 0x20, 2, 4 * 512);
    img.put_root(&[file]);
    let vol = Volume::open(img.src).unwrap();
    let entry = vol.resolve("BAD.BIN").unwrap().unwrap();
    let mut reader = vol.file_reader(&entry).unwrap();
    let mut buf = [0u8; 4 * 512];
    for _ in 0..3 {
        assert!(matches!(reader.read(&mut buf), Err(Error::Corrupt(_))));
        assert_eq!(reader.position(), 0);
    }
    // The same when the good clusters were read first, so that the reader already stands at the break.
    assert_eq!(reader.read(&mut buf[..2 * 512]).unwrap(), 2 * 512);
    for _ in 0..3 {
        assert!(matches!(reader.read(&mut buf), Err(Error::Corrupt(_))));
        assert_eq!(reader.position(), 2 * 512);
    }
}
