//! Tests added from a `cargo mutants` run over `src/kallsyms/search.rs`: the bounds of the markers, the names
//! and the token table, and the work budget. The first images are hand-built from the layout in
//! `docs/facts-kallsyms.md` (a count, the names records, the markers, an optional `seqs_of_names` region, the
//! token table and its index), with a token table in which every printable character stands for itself, so that
//! a record's length is exactly what the test says. No address table follows: a search that accepts the names
//! ends in `NoAddresses`, a search that does not ends in `NoNames` (or in `NoTokenTable` when the token table
//! is refused). The last ones use the emitter of `tests/common/kallsyms.rs`.
#![allow(dead_code, clippy::cast_possible_truncation)]

#[path = "common/kallsyms.rs"]
mod kemit;

use vmlinuxkit::{Kallsyms, KallsymsError, SeqsCheck};

/// What the image is made of.
struct Image {
    /// The token bytes of each names record.
    records: Vec<Vec<u8>>,
    /// Width of the count and the markers.
    width: usize,
    /// With `Some`, the space between the markers and the token table is the `seqs_of_names` of v6.2 and v6.3,
    /// and these words are written at its start.
    fake: Option<Vec<u32>>,
    /// Zero bytes between the markers and `seqs_of_names`, in the layout that has it.
    pad: usize,
    /// Pairs of characters at the start of the token table: the string of code 0 is the first pair, of code 2
    /// the second, and so on, every other code of them empty. Each pair and its two NULs make one little-endian
    /// word of the value `first + 256 * second`.
    head: Vec<(u8, u8)>,
    /// A string of the token table to put in place of the one a code has.
    tweak: Option<(usize, Vec<u8>)>,
    /// Zero bytes between the last record and the markers, where the test says how many.
    names_pad: Option<usize>,
    /// Zero bytes in front of the count.
    lead: usize,
    /// The length of the image is a multiple of this.
    round: usize,
}

/// A record of `len` token bytes: a letter, then more of them.
fn rec(len: usize) -> Vec<u8> {
    let mut v = vec![b'a'; len];
    v[0] = b't';
    v
}

/// The code of the token `"ta"`.
const TA: u8 = 0x80;

/// A record of two bytes in the file: the shortest there is, a length and the one token `"ta"`.
fn short() -> Vec<u8> {
    vec![TA]
}

fn align4(v: &mut Vec<u8>) {
    while v.len() % 4 != 0 {
        v.push(0);
    }
}

fn uint(v: &mut Vec<u8>, x: u64, width: usize) {
    v.extend_from_slice(&x.to_le_bytes()[..width]);
}

impl Image {
    fn new(records: Vec<Vec<u8>>, width: usize) -> Self {
        Image {
            records,
            width,
            fake: None,
            pad: 0,
            head: Vec::new(),
            tweak: None,
            names_pad: None,
            lead: 64,
            round: 512,
        }
    }

    fn build(&self) -> Vec<u8> {
        let mut d = vec![0u8; self.lead];
        uint(&mut d, self.records.len() as u64, self.width);
        let names = d.len();
        let mut markers = Vec::new();
        for (i, r) in self.records.iter().enumerate() {
            if i % 256 == 0 {
                markers.push((d.len() - names) as u64);
            }
            if r.len() < 0x80 {
                d.push(r.len() as u8);
            } else {
                d.push((r.len() & 0x7f) as u8 | 0x80);
                d.push((r.len() >> 7) as u8);
            }
            d.extend_from_slice(r);
        }
        match self.names_pad {
            Some(n) => d.resize(d.len() + n, 0),
            None => align4(&mut d),
        }
        assert_eq!(d.len() % 4, 0);
        for m in markers {
            uint(&mut d, m, self.width);
        }
        align4(&mut d);
        let seqs = (3 * self.records.len()).div_ceil(4) * 4;
        if let Some(fake) = &self.fake {
            let at = d.len();
            d.resize(at + self.pad + seqs, 0);
            for (i, w) in fake.iter().enumerate() {
                d[at + 4 * i..at + 4 * i + 4].copy_from_slice(&w.to_le_bytes());
            }
        }
        // The token table: the printable characters stand for themselves, code 0x80 is "ta", the rest are empty.
        let table = d.len();
        let mut start = Vec::new();
        for code in 0..256usize {
            start.push((d.len() - table) as u16);
            match &self.tweak {
                Some((c, s)) if *c == code => d.extend_from_slice(s),
                _ if code % 2 == 0 && code / 2 < self.head.len() => {
                    let (a, b) = self.head[code / 2];
                    d.extend_from_slice(&[a, b]);
                }
                _ if (0x21..0x7f).contains(&code) => d.push(code as u8),
                _ if code == usize::from(TA) => d.extend_from_slice(b"ta"),
                _ => {}
            }
            d.push(0);
        }
        align4(&mut d);
        for s in start {
            d.extend_from_slice(&s.to_le_bytes());
        }
        d.extend_from_slice(&[0; 16]);
        while d.len() % self.round != 0 {
            d.push(0);
        }
        d
    }

    /// What the search says of the names: `Ok(())` when it accepts them (then it has no address table to go on).
    fn found(&self) -> Result<(), KallsymsError> {
        let d = self.build();
        match Kallsyms::find(&d) {
            Err(KallsymsError::NoAddresses { symbols }) => {
                assert_eq!(symbols as usize, self.records.len());
                Ok(())
            }
            Err(e) => Err(e),
            Ok(_) => panic!("there is no address table"),
        }
    }
}

fn block(n: usize, r: &[u8]) -> Vec<Vec<u8>> {
    vec![r.to_vec(); n]
}

/// 300 records of nine bytes: two markers, the second 2 304.
fn two_markers() -> Vec<Vec<u8>> {
    let mut r = block(256, &rec(8));
    r.extend(block(44, &rec(8)));
    r
}

/// The control: the hand-built image is read, with markers of either width.
#[test]
fn search_hand_built_names_are_found() {
    for width in [4, 8] {
        Image::new(two_markers(), width).found().unwrap();
    }
}

/// A block of 256 records of the longest size, 514 bytes each, is the longest step between two markers.
#[test]
fn search_longest_block_is_a_step() {
    let mut r = block(256, &rec(512));
    r.extend(block(44, &rec(8)));
    Image::new(r, 4).found().unwrap();
}

/// The names of the longest size in both blocks begin as far in front of the markers as they can.
#[test]
fn search_names_of_the_longest_blocks_are_reached() {
    let mut r = block(256, &rec(512));
    r.extend(block(256, &rec(512)));
    Image::new(r, 4).found().unwrap();
}

/// A block of 256 records of the shortest size, two bytes each, is the shortest step between two markers.
#[test]
fn search_shortest_block_is_a_step() {
    let mut r = block(256, &short());
    r.extend(block(44, &rec(8)));
    Image::new(r, 4).found().unwrap();
}

/// Words after the markers that step by too little or too much are no more markers: eight of them, so that
/// trying two markers fewer than the run does not hide it.
fn after_the_markers(step: u32) {
    let last = 256 * 9;
    let mut img = Image::new(two_markers(), 4);
    img.fake = Some((1..=8).map(|i| last + i * step).collect());
    img.found().unwrap();
}

#[test]
fn search_words_after_the_markers_need_a_whole_block() {
    // The most a block of 256 records can have is 131 584 bytes, the least 512.
    after_the_markers(131_585);
    after_the_markers(200_000);
    after_the_markers(511);
    after_the_markers(400);
    after_the_markers(300);
}

/// The run of markers has at most one more words than the 256ths of half the bytes of the image, however many
/// words after it rise by a block: an image of 1 024 bytes has two, and the run three.
#[test]
fn search_run_of_markers_is_bounded_by_the_image() {
    let mut img = Image::new(block(16, &short()), 4);
    img.lead = 16;
    img.fake = Some((1..=10).map(|i| i * 600).collect());
    assert_eq!(img.build().len(), 1024);
    img.found().unwrap();
}

/// The words of the token table are not markers, though they rise like them: the run ends where the token
/// table starts.
#[test]
fn search_run_of_markers_stops_at_the_token_table() {
    let mut img = Image::new(two_markers(), 4);
    // Words of 8 448, 9 472, 10 496 and on, each 1 024 more than the one before.
    img.head = (0..8).map(|k| (b'a', 0x21 + 4 * k)).collect();
    img.found().unwrap();
}

/// The names of a table of the size a kernel has are reached from the markers in front of its token table,
/// however far back that is: 8 000 symbols have 24 000 bytes of `seqs_of_names` between them.
#[test]
fn search_markers_are_found_a_long_way_back() {
    let mut img = Image::new(block(8000, &short()), 4);
    img.fake = Some(Vec::new());
    img.found().unwrap();
}

/// `seqs_of_names` may follow the markers after up to 255 bytes of padding.
#[test]
fn search_seqs_after_padding_are_found() {
    for pad in [200, 252] {
        let mut img = Image::new(block(512, &short()), 4);
        img.fake = Some(Vec::new());
        img.pad = pad;
        img.found().unwrap();
    }
}

/// Token strings are printable characters and at most 512 of them.
#[test]
fn search_token_strings_are_checked_in_both_ways() {
    let mut img = Image::new(two_markers(), 4);
    img.found().unwrap();
    // A space is not a printable character of the kind a symbol has.
    img.tweak = Some((200, b"ab cd".to_vec()));
    assert_eq!(img.found().err(), Some(KallsymsError::NoTokenTable));
    // Nor is a byte above 127.
    img.tweak = Some((200, b"ab\xe9cd".to_vec()));
    assert_eq!(img.found().err(), Some(KallsymsError::NoTokenTable));
    // A string of 513 characters is too long, one of 512 is not.
    img.tweak = Some((200, vec![b'x'; 513]));
    assert_eq!(img.found().err(), Some(KallsymsError::NoTokenTable));
    img.tweak = Some((200, vec![b'x'; 512]));
    img.found().unwrap();
}

/// The work budget is 64 units for each byte of the image, past a floor of 2^24: it is not a byte plus a
/// constant. Each of the token indexes here (values 11 apart) has four thousand zeros in front of it, which the
/// table search accepts at first and refuses at the end: some 600 000 units for each index. Forty of them cost
/// 24 million, which the floor and the 64 units for each of 170 kilobytes cover (27 million) and the floor with
/// the bytes added once does not; sixty cost more than the bytes cover as well.
#[test]
fn search_budget_is_charged_for_each_byte_of_the_image() {
    let make = |n: usize| -> Vec<u8> {
        (0..n)
            .flat_map(|_| {
                let mut v = vec![0u8; 4000];
                v.extend((0..256u16).flat_map(|i| (11 * i).to_le_bytes()));
                v
            })
            .collect()
    };
    assert_eq!(
        Kallsyms::find(&make(40)).err(),
        Some(KallsymsError::NoTokenTable)
    );
    assert_eq!(Kallsyms::find(&make(60)).err(), Some(KallsymsError::Limit));
}

/// The count and the markers are as wide as the pointers can be: a 64-bit image may have eight bytes, a 32-bit
/// ELF image cannot, and has four.
#[test]
fn search_marker_width_follows_the_pointer_width() {
    let wide = kemit::Spec {
        count: 8,
        ..kemit::Spec::v7()
    };
    let b = kemit::build(&wide, &kemit::symbols_for(&wide));
    let k = Kallsyms::find(&b.image).unwrap();
    assert_eq!(k.evidence().count_bytes, 8);
    let narrow = kemit::Spec {
        pointer: 4,
        base: 0xc100_0000,
        ..kemit::Spec::v7()
    };
    let b = kemit::build(&narrow, &kemit::symbols_for(&narrow));
    let k = Kallsyms::find(&b.image).unwrap();
    assert_eq!(k.evidence().count_bytes, 4);
    assert_eq!(k.evidence().pointer_bytes, 4);
    // Eight-byte counts in a 32-bit ELF file are not read.
    let both = kemit::Spec { count: 8, ..narrow };
    let b = kemit::build(&both, &kemit::symbols_for(&both));
    assert_eq!(Kallsyms::find(&b.image).err(), Some(KallsymsError::NoNames));
}

/// Where the bytes between the markers and the token table are all zero they are still `seqs_of_names`, being
/// more than the padding allows, and they do not verify.
#[test]
fn search_zero_seqs_are_not_padding() {
    let spec = kemit::Spec {
        order: kemit::Order::AddressesFirst,
        encoding: kemit::Encoding::BaseRelative,
        align: 8,
        ..kemit::Spec::v7()
    };
    let b = kemit::build(&spec, &kemit::symbols_for(&spec));
    let k = Kallsyms::find(&b.image).unwrap();
    assert_eq!(k.evidence().seqs, SeqsCheck::Verified);
    let at = b.seqs.unwrap();
    let mut image = b.image.clone();
    image[at..at + 3 * b.syms.len()].fill(0);
    let k = Kallsyms::find(&image).unwrap();
    assert_eq!(k.evidence().seqs, SeqsCheck::Mismatch);
    assert_eq!(k.table_offsets().seqs_of_names, Some(at));
}

/// The count is the first word of the image.
#[test]
fn search_count_at_offset_zero() {
    let mut img = Image::new(two_markers(), 4);
    img.lead = 0;
    img.found().unwrap();
}

/// The names of the longest blocks, far enough into the image that the way back from the markers is not cut by
/// the start of the image.
#[test]
fn search_names_of_the_longest_blocks_far_from_the_start() {
    let mut r = block(256, &rec(512));
    r.extend(block(256, &rec(512)));
    let mut img = Image::new(r, 4);
    img.lead = 65_536;
    img.found().unwrap();
}

/// The names that start as far in front of the markers as any can: the last block of the longest size, and 255
/// bytes of padding after the names, which the search counts back to the count.
#[test]
fn search_names_at_the_edge_of_the_window() {
    // The first block is three bytes short of the longest, so that the count falls on a four-byte boundary.
    let mut r = block(255, &rec(512));
    r.push(rec(509));
    r.extend(block(256, &rec(512)));
    let mut img = Image::new(r, 4);
    img.names_pad = Some(255);
    img.found().unwrap();
}
