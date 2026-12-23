//! Tests for the `lzx.*` rows: header, window, block, state and E8.
//!
//! Where the vectors come from, and what each is evidence for:
//!
//! - The 1997 cabinet LZX chapter is not served by `primarysource`, so no test here is confirmed against it.
//!   What decides a rule is Windows `makecab.exe` output (`CompressionType=LZX`, `CompressionMemory=15..21`),
//!   which `expand.exe` accepted, and `openspecs:MS-PATCH` where wimkit cites it.
//! - `MULTI15`, `MULTI16`, `ALIGNED_SPAN`, `SMALLnn`, `FARnn` and `E8FRAMEnn` were made for this crate with
//!   `makecab` from synthetic data (pseudo-random words, zeros, LCG bytes) in a scratch directory. The payload of
//!   every `CFDATA` block is pasted; the original is kept as its length and FNV-1a 64 hash.
//! - `WK_*` are `makecab` payloads copied from `D:\code\wimkit\tests\lzx_vectors` (`README.txt` there says the
//!   content is synthetic); the original of each was hashed from the `.bin` file beside it. Nothing else was
//!   copied from `wimkit`.
//! - The hand-built streams (`Bw`) are written by a small encoder in this file and cover what `makecab` never
//!   writes: an uncompressed block over a `CFDATA` boundary, a pad byte that leads the next payload, tree lengths
//!   that are deltas from a previous payload's block, and the refusals.

#![allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::unreadable_literal,
    clippy::assert_is_empty
)]

use cabkit::lzx::{LzxDecoder, max_window, position_slots, window_bits_from_type_compress};
use cabkit::{Error, Limits};

/// One folder: the payload of each `CFDATA` block and what the whole output must be.
struct Vector {
    window: u8,
    len: usize,
    fnv: u64,
    payloads: &'static [&'static str],
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn fnv(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

impl Vector {
    /// The uncompressed size of block `i`: 32,768 for all but the last.
    fn size(&self, i: usize) -> usize {
        (self.len - 32768 * i).min(32768)
    }

    fn decode(&self) -> Result<Vec<u8>, Error> {
        let mut d = LzxDecoder::new(self.window, 1 << 21)?;
        self.decode_with(&mut d)
    }

    fn decode_with(&self, d: &mut LzxDecoder) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        for (i, p) in self.payloads.iter().enumerate() {
            d.decode_block(&unhex(p), self.size(i), &mut out)?;
        }
        Ok(out)
    }

    fn check(&self, name: &str) {
        let out = self.decode().unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(out.len(), self.len, "{name}: length");
        assert_eq!(fnv(&out), self.fnv, "{name}: hash");
    }
}

// ---- a small encoder for hand-built streams ----

/// Bits written most significant first into little-endian 16-bit words; raw bytes only on a word boundary.
#[derive(Default)]
struct Bw {
    out: Vec<u8>,
    cur: Vec<u8>,
}

impl Bw {
    fn bits(&mut self, value: u32, n: u32) -> &mut Self {
        for i in (0..n).rev() {
            self.cur.push(((value >> i) & 1) as u8);
            if self.cur.len() == 16 {
                self.flush();
            }
        }
        self
    }

    fn flush(&mut self) {
        let word = self.cur.iter().fold(0u16, |w, &b| (w << 1) | u16::from(b));
        self.out.extend_from_slice(&word.to_le_bytes());
        self.cur.clear();
    }

    /// Pad to a word boundary with zero bits: 1 to 16 of them, a whole word if already on one.
    fn align_for_bytes(&mut self) -> &mut Self {
        loop {
            self.cur.push(0);
            if self.cur.len() == 16 {
                self.flush();
                return self;
            }
        }
    }

    fn bytes(&mut self, data: &[u8]) -> &mut Self {
        assert!(self.cur.is_empty());
        self.out.extend_from_slice(data);
        self
    }

    fn code(&mut self, c: (u32, u32)) -> &mut Self {
        self.bits(c.0, c.1)
    }

    /// Pad to the next word and return the payload.
    fn finish(mut self) -> Vec<u8> {
        while !self.cur.is_empty() {
            self.cur.push(0);
            if self.cur.len() == 16 {
                self.flush();
            }
        }
        self.out
    }
}

/// Canonical codes `(code, length)` for path lengths: shorter codes first, symbol order within a length.
fn canon(lengths: &[u8]) -> Vec<(u32, u32)> {
    let mut codes = vec![(0, 0); lengths.len()];
    let mut next = 0u32;
    for len in 1..=16u8 {
        for (s, &l) in lengths.iter().enumerate() {
            if l == len {
                codes[s] = (next, u32::from(len));
                next += 1;
            }
        }
        next <<= 1;
    }
    codes
}

/// Write one pretree and the lengths `new` as deltas from `prev`. The pretree gives symbols 0 to 11 four bits and
/// 12 to 19 five, a complete code; every element is its own code, no runs.
fn write_lengths(bw: &mut Bw, prev: &[u8], new: &[u8]) {
    let pre: Vec<u8> = (0..20).map(|s| if s < 12 { 4 } else { 5 }).collect();
    for &l in &pre {
        bw.bits(u32::from(l), 4);
    }
    let codes = canon(&pre);
    for (&p, &n) in prev.iter().zip(new) {
        bw.code(codes[usize::from((p + 17 - n) % 17)]);
    }
}

/// The tree lengths of a 2^15 window, which a block carries over from the previous one.
#[derive(Clone)]
struct Lens {
    main: [u8; 256 + 240],
    length: [u8; 249],
}

impl Lens {
    fn zero() -> Self {
        Self {
            main: [0; 496],
            length: [0; 249],
        }
    }

    /// 'a' and the symbol of slot 0, length 2 (a repeated-offset match of two bytes), one bit each.
    fn a_and_match() -> Self {
        let mut l = Self::zero();
        l.main[usize::from(b'a')] = 1;
        l.main[256] = 1;
        l
    }
}

const MATCH2: usize = 256;

/// A verbatim block of `size` bytes whose symbols are `syms`, with trees `new` coded against `prev`.
fn verbatim(bw: &mut Bw, size: u32, prev: &Lens, new: &Lens, syms: &[usize]) {
    bw.bits(1, 3).bits(size, 24);
    write_lengths(bw, &prev.main[..256], &new.main[..256]);
    write_lengths(bw, &prev.main[256..], &new.main[256..]);
    write_lengths(bw, &prev.length, &new.length);
    let codes = canon(&new.main);
    for &s in syms {
        bw.code(codes[s]);
    }
}

/// The header of an uncompressed block (after the E8 bit): type 3, a 24-bit size, padding, three repeated offsets.
fn uncompressed_header(bw: &mut Bw, size: u32, repeat: [u32; 3]) {
    bw.bits(3, 3).bits(size, 24).align_for_bytes();
    for r in repeat {
        bw.bytes(&r.to_le_bytes());
    }
}

/// A repeatable pseudo-random byte string.
fn lcg_bytes(n: usize, seed: u32) -> Vec<u8> {
    let mut s = seed;
    (0..n)
        .map(|_| {
            s = s.wrapping_mul(1_103_515_245).wrapping_add(12345) & 0x7fff_ffff;
            (s >> 8) as u8
        })
        .collect()
}

/// A decoder over a 2^15 window and the output so far.
fn fresh() -> (LzxDecoder, Vec<u8>) {
    (LzxDecoder::new(15, 1 << 21).unwrap(), Vec::new())
}

/// What a repeated-offset match of `len` bytes at `offset` adds to `out`.
fn copy(out: &mut Vec<u8>, offset: usize, len: usize) {
    for _ in 0..len {
        out.push(out[out.len() - offset]);
    }
}

// ---- lzx.header ----

#[test]
fn type_compress_names_the_window() {
    for window in 15u16..=21 {
        assert_eq!(
            window_bits_from_type_compress((window << 8) | 3),
            Ok(window as u8)
        );
    }
}

#[test]
fn type_compress_refuses_other_methods_and_windows() {
    assert!(matches!(
        window_bits_from_type_compress(0x0000),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        window_bits_from_type_compress(0x0001),
        Err(Error::Unsupported(_))
    ));
    // Quantum is refused by name
    assert_eq!(
        window_bits_from_type_compress(0x1502),
        Err(Error::Unsupported("Quantum compression"))
    );
    // windows outside 15..=21
    for window in [0u16, 14, 22, 31] {
        assert!(
            matches!(
                window_bits_from_type_compress((window << 8) | 3),
                Err(Error::Unsupported(_))
            ),
            "window {window}"
        );
    }
    // stray bits
    for stray in [0x0010u16, 0x0020, 0x2000, 0x8000] {
        assert!(
            matches!(
                window_bits_from_type_compress(0x0F03 | stray),
                Err(Error::Malformed(_))
            ),
            "{stray:#x}"
        );
    }
}

// ---- lzx.window ----

#[test]
fn position_slot_counts() {
    let slots: Vec<_> = (15..=21).map(position_slots).collect();
    assert_eq!(
        slots,
        [30, 32, 34, 36, 38, 42, 50].map(Some).to_vec(),
        "slots for 2^15 to 2^21"
    );
    assert_eq!(position_slots(14), None);
    assert_eq!(position_slots(22), None);
    for window in 15..=21u8 {
        let d = LzxDecoder::new(window, 1 << 21).unwrap();
        assert_eq!(Some(d.slots()), position_slots(window));
        assert_eq!(d.window_bits(), window);
    }
}

#[test]
fn makecab_tree_size_matches_every_window() {
    // Each vector's trees are 256 + 8 * slots elements; a wrong slot count misreads the pretree runs.
    for (window, v) in [
        (15, &SMALL15),
        (16, &SMALL16),
        (17, &SMALL17),
        (18, &SMALL18),
        (19, &SMALL19),
        (20, &SMALL20),
        (21, &SMALL21),
    ] {
        assert_eq!(v.window, window);
        v.check(&format!("window {window}"));
    }
}

#[test]
fn a_stream_of_another_window_is_not_decoded() {
    // SMALL21's trees have 656 elements; a 2^15 decoder reads 496 and then the wrong thing.
    let mut d = LzxDecoder::new(15, 1 << 21).unwrap();
    let wrong = SMALL21.decode_with(&mut d);
    assert!(wrong.is_err() || wrong.is_ok_and(|o| fnv(&o) != SMALL21.fnv));
}

#[test]
fn matches_reach_the_last_position_slot() {
    FAR20.check("far 2^20");
    FAR21.check("far 2^21");
}

#[test]
fn window_is_refused_before_it_is_allocated() {
    assert_eq!(
        LzxDecoder::new(21, (1 << 21) - 1).err(),
        Some(Error::LimitExceeded("LZX window"))
    );
    assert!(LzxDecoder::new(21, 1 << 21).is_ok());
    assert!(LzxDecoder::new(15, 1 << 15).is_ok());
    assert_eq!(
        LzxDecoder::new(15, (1 << 15) - 1).err(),
        Some(Error::LimitExceeded("LZX window"))
    );
    assert!(matches!(
        LzxDecoder::new(14, usize::MAX),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        LzxDecoder::new(22, usize::MAX),
        Err(Error::Unsupported(_))
    ));
    // derived from Limits: the default allows every size, a small folder cap does not
    assert!(max_window(&Limits::default()) >= 1 << 21);
    let small = Limits {
        max_output: 1 << 16,
        ..Limits::default()
    };
    assert!(LzxDecoder::new(16, max_window(&small)).is_ok());
    assert!(LzxDecoder::new(17, max_window(&small)).is_err());
}

#[test]
fn a_match_may_reach_the_whole_window_and_no_further() {
    // The uncompressed header sets R0; a repeated-offset match then asks for that distance back.
    for (distance, ok) in [(32768u32, true), (32769, false)] {
        let (mut d, mut out) = fresh();
        let data = lcg_bytes(32768, 1);
        let mut first = Bw::default();
        first.bits(0, 1);
        uncompressed_header(&mut first, 32768 + 2, [distance, 1, 1]);
        first.bytes(&data);
        d.decode_block(&first.finish(), 32768, &mut out).unwrap();
        let mut second = Bw::default();
        // the rest of the uncompressed block is zero bytes: none; so end it and start a verbatim block
        // (the block above was 32,770 bytes: two bytes are left)
        second.bytes(&[7, 8]); // the last two bytes of the uncompressed block
        verbatim(
            &mut second,
            4,
            &Lens::zero(),
            &Lens::a_and_match(),
            &[usize::from(b'a'), MATCH2, usize::from(b'a')],
        );
        let r = d.decode_block(&second.finish(), 2 + 4, &mut out);
        assert_eq!(r.is_ok(), ok, "distance {distance}: {r:?}");
        if ok {
            let mut want = data.clone();
            want.extend_from_slice(&[7, 8, b'a']);
            copy(&mut want, 32768, 2);
            want.push(b'a');
            assert_eq!(out, want);
        } else {
            assert_eq!(out.len(), 32768, "a failed block adds nothing");
        }
    }
}

// ---- lzx.block ----

#[test]
fn makecab_verbatim_blocks() {
    for (name, v) in [("text", &WK_TEXT), ("zeros", &WK_ZEROS)] {
        v.check(name);
    }
}

#[test]
fn makecab_aligned_offset_blocks() {
    for (name, v) in [
        ("aligned", &WK_ALIGNED),
        ("near", &WK_NEAR),
        ("far", &WK_FAR),
    ] {
        v.check(name);
    }
}

#[test]
fn makecab_uncompressed_blocks() {
    // odd and even lengths; `tiny` and `one` also have the E8 header bit clear
    for (name, v) in [
        ("tiny", &WK_TINY),
        ("one", &WK_ONE),
        ("random", &WK_RANDOM),
        ("randeven", &WK_RANDEVEN),
        ("tail", &WK_TAIL),
    ] {
        v.check(name);
    }
}

#[test]
fn makecab_odd_uncompressed_block_then_aligned_block() {
    // the pad byte after an odd-length uncompressed block, then an aligned block in the same frame
    WK_ODD_THEN_ALIGNED.check("odd_then_aligned");
}

#[test]
fn length_deltas_are_previous_minus_code() {
    // Block 2 of a hand-built stream codes every length as delta 0: only `(previous - code) mod 17` leaves the
    // previous lengths unchanged, and a nonzero previous length makes `+` and `-` differ.
    let lens = Lens::a_and_match();
    let mut bw = Bw::default();
    bw.bits(0, 1);
    verbatim(&mut bw, 2, &Lens::zero(), &lens, &[97, 97]);
    let first = bw.finish();
    let (mut d, mut out) = fresh();
    d.decode_block(&first, 2, &mut out).unwrap();
    assert_eq!(out, b"aa");
    // code 16 means "previous + 1" under `+ code mod 17` and "previous - 16 = previous + 1" under minus: the
    // vectors above settle it; here the zero and one-step cases check the direction (prev 1, new 0 is code 1)
    let mut bw = Bw::default();
    verbatim(&mut bw, 3, &lens, &lens, &[97, 97, 97]);
    d.decode_block(&bw.finish(), 3, &mut out).unwrap();
    assert_eq!(out, b"aaaaa");
}

#[test]
fn block_type_size_and_tree_refusals() {
    let lens = Lens::a_and_match();
    let cases: Vec<(&str, Bw)> = vec![
        ("type 0", {
            let mut b = Bw::default();
            b.bits(0, 1).bits(0, 3).bits(5, 24);
            b
        }),
        ("type 4", {
            let mut b = Bw::default();
            b.bits(0, 1).bits(4, 3).bits(5, 24);
            b
        }),
        ("type 7", {
            let mut b = Bw::default();
            b.bits(0, 1).bits(7, 3).bits(5, 24);
            b
        }),
        ("size 0", {
            let mut b = Bw::default();
            b.bits(0, 1).bits(1, 3).bits(0, 24);
            b
        }),
        ("empty trees", {
            let mut b = Bw::default();
            b.bits(0, 1);
            verbatim(&mut b, 2, &Lens::zero(), &Lens::zero(), &[]);
            b
        }),
        ("incomplete tree", {
            let mut l = Lens::zero();
            l.main[97] = 2;
            l.main[98] = 2;
            l.main[99] = 2;
            let mut b = Bw::default();
            b.bits(0, 1);
            verbatim(&mut b, 2, &Lens::zero(), &l, &[]);
            b
        }),
        ("match before the start", {
            let mut b = Bw::default();
            b.bits(0, 1);
            verbatim(&mut b, 2, &Lens::zero(), &lens, &[MATCH2]);
            b
        }),
    ];
    for (name, bw) in cases {
        let (mut d, mut out) = fresh();
        let r = d.decode_block(&bw.finish(), 2, &mut out);
        assert!(matches!(r, Err(Error::Malformed(_))), "{name}: {r:?}");
        assert!(out.is_empty(), "{name}");
    }
}

#[test]
fn a_match_may_not_pass_the_end_of_its_frame() {
    // a block of 10 bytes in a frame of 3: 'a', 'a', then a 2-byte match from offset R0 = 1 reaches byte 4
    let mut bw = Bw::default();
    bw.bits(0, 1);
    verbatim(
        &mut bw,
        10,
        &Lens::zero(),
        &Lens::a_and_match(),
        &[97, 97, MATCH2],
    );
    let (mut d, mut out) = fresh();
    let r = d.decode_block(&bw.finish(), 3, &mut out);
    assert!(matches!(r, Err(Error::Malformed(_))), "{r:?}");
    assert!(out.is_empty());
}

#[test]
fn payload_length_and_frame_size_are_checked() {
    let mut bw = Bw::default();
    bw.bits(0, 1);
    verbatim(&mut bw, 2, &Lens::zero(), &Lens::a_and_match(), &[97, 97]);
    let payload = bw.finish();
    let (mut d, mut out) = fresh();
    d.decode_block(&payload, 2, &mut out).unwrap();
    // too long a frame, empty frame
    for len in [0usize, 32769] {
        let (mut d, mut out) = fresh();
        assert!(d.decode_block(&payload, len, &mut out).is_err(), "{len}");
    }
    // trailing word, and every truncation
    let mut long = payload.clone();
    long.extend_from_slice(&[0, 0]);
    let (mut d, mut out) = fresh();
    assert!(d.decode_block(&long, 2, &mut out).is_err());
    for cut in 0..payload.len() {
        let (mut d, mut out) = fresh();
        assert!(
            d.decode_block(&payload[..cut], 2, &mut out).is_err(),
            "cut to {cut}"
        );
    }
}

#[test]
fn damaged_payloads_never_panic() {
    for v in [&SMALL15, &WK_NEAR, &WK_CALLS, &WK_TAIL10, &WK_RANDOM] {
        let payload = unhex(v.payloads[0]);
        for at in 0..payload.len() {
            for bit in [0x01u8, 0x80] {
                let mut bad = payload.clone();
                bad[at] ^= bit;
                let mut d = LzxDecoder::new(v.window, 1 << 21).unwrap();
                let mut out = Vec::new();
                let _ = d.decode_block(&bad, v.len.min(32768), &mut out);
            }
        }
    }
}

// ---- lzx.e8 ----

#[test]
fn e8_translation_is_reversed_and_the_tail_is_left_alone() {
    // `calls`: negative, positive and out-of-range operands and adjacent E8 bytes. `tailN`: one E8 N bytes
    // before the end; makecab translates it 11 bytes before the end and leaves it 10, 7 and 6 before.
    for (name, v) in [
        ("calls", &WK_CALLS),
        ("tail6", &WK_TAIL6),
        ("tail7", &WK_TAIL7),
        ("tail10", &WK_TAIL10),
        ("tail11", &WK_TAIL11),
    ] {
        v.check(name);
    }
}

#[test]
fn e8_tail_rule_holds_at_the_end_of_a_frame_that_is_not_last() {
    // The same rule per 32,768-byte frame, with the call near the end of frame one.
    for (name, v) in [
        ("11", &E8FRAME11),
        ("10", &E8FRAME10),
        ("6", &E8FRAME6),
        ("4", &E8FRAME4),
    ] {
        v.check(name);
    }
}

#[test]
fn e8_positions_count_from_the_start_of_the_folder() {
    // MULTI15's calls in frames two and three are stored with the folder position added; reversing with a
    // frame-relative position would change them.
    MULTI15.check("multi15");
    MULTI16.check("multi16");
}

#[test]
fn the_e8_header_is_read_once_per_folder() {
    // Payload two of MULTI15 starts with block bits, not an E8 header: decoding it first reads a bogus header
    // and fails or differs, so a decoder that re-read the header in each payload would not decode MULTI15 at all.
    let mut d = LzxDecoder::new(15, 1 << 21).unwrap();
    let mut out = Vec::new();
    let r = d.decode_block(&unhex(MULTI15.payloads[1]), 32768, &mut out);
    assert!(r.is_err() || out.len() == 32768);
    MULTI15.check("multi15");
}

// ---- lzx.state ----

#[test]
fn a_verbatim_block_spans_cfdata_blocks() {
    // makecab wrote one verbatim block of 70,000 bytes over three CFDATA blocks
    MULTI15.check("multi15");
    MULTI16.check("multi16");
    assert_eq!(MULTI15.payloads.len(), 3);
}

#[test]
fn an_aligned_offset_block_spans_cfdata_blocks() {
    ALIGNED_SPAN.check("aligned span");
    assert_eq!(ALIGNED_SPAN.payloads.len(), 3);
}

#[test]
fn each_cfdata_block_yields_exactly_its_size() {
    let mut d = LzxDecoder::new(15, 1 << 21).unwrap();
    let mut out = vec![0xAAu8; 3];
    for (i, p) in MULTI15.payloads.iter().enumerate() {
        let before = out.len();
        d.decode_block(&unhex(p), MULTI15.size(i), &mut out)
            .unwrap();
        assert_eq!(out.len() - before, MULTI15.size(i));
    }
    assert_eq!(&out[..3], &[0xAA; 3], "earlier output is not touched");
    assert_eq!(fnv(&out[3..]), MULTI15.fnv);
}

#[test]
fn state_is_needed_across_cfdata_blocks() {
    // the second payload alone, on a fresh decoder, is not the second part of the folder
    let mut d = LzxDecoder::new(15, 1 << 21).unwrap();
    let mut out = Vec::new();
    let r = d.decode_block(&unhex(MULTI15.payloads[1]), 32768, &mut out);
    let whole = MULTI15.decode().unwrap();
    assert!(r.is_err() || out != whole[32768..65536]);
}

#[test]
fn reset_starts_a_new_folder() {
    let mut d = LzxDecoder::new(15, 1 << 21).unwrap();
    let first = MULTI15.decode_with(&mut d).unwrap();
    d.reset();
    // a different folder after the reset decodes as if the decoder were new
    let other = ALIGNED_SPAN.decode_with(&mut d).unwrap();
    assert_eq!(fnv(&first), MULTI15.fnv);
    assert_eq!(fnv(&other), ALIGNED_SPAN.fnv);
    d.reset();
    assert_eq!(fnv(&MULTI15.decode_with(&mut d).unwrap()), MULTI15.fnv);
}

#[test]
fn without_a_reset_the_next_folder_is_not_decoded() {
    let mut d = LzxDecoder::new(15, 1 << 21).unwrap();
    MULTI15.decode_with(&mut d).unwrap();
    // the E8 header is not read again, so the next folder's first bits are taken for a block header
    let r = ALIGNED_SPAN.decode_with(&mut d);
    assert!(r.is_err() || fnv(&r.unwrap()) != ALIGNED_SPAN.fnv);
}

#[test]
fn a_failed_decoder_refuses_more_until_reset() {
    let lens = Lens::a_and_match();
    let mut good1 = Bw::default();
    good1.bits(0, 1);
    verbatim(&mut good1, 2, &Lens::zero(), &lens, &[97, 97]);
    let good1 = good1.finish();
    let mut bad = Bw::default();
    bad.bits(0, 3).bits(5, 24); // block type 0
    let bad = bad.finish();
    let mut good2 = Bw::default();
    verbatim(&mut good2, 2, &lens, &lens, &[97, 97]);
    let good2 = good2.finish();

    let (mut d, mut out) = fresh();
    d.decode_block(&good1, 2, &mut out).unwrap();
    assert!(d.decode_block(&bad, 2, &mut out).is_err());
    assert_eq!(out, b"aa", "a failed block adds nothing");
    // the payload that follows would decode but for the failure
    assert!(d.decode_block(&good2, 2, &mut out).is_err());
    d.reset();
    out.clear();
    d.decode_block(&good1, 2, &mut out).unwrap();
    d.decode_block(&good2, 2, &mut out).unwrap();
    assert_eq!(out, b"aaaa");
}

#[test]
fn reset_forgets_the_window_and_the_repeated_offsets() {
    let lens = Lens::a_and_match();
    let mut first = Bw::default();
    first.bits(0, 1);
    verbatim(&mut first, 2, &Lens::zero(), &lens, &[97, 97]);
    let first = first.finish();
    // a match at the start of a folder has nothing to copy
    let mut early = Bw::default();
    early.bits(0, 1);
    verbatim(&mut early, 2, &Lens::zero(), &lens, &[MATCH2]);
    let early = early.finish();
    let (mut d, mut out) = fresh();
    d.decode_block(&first, 2, &mut out).unwrap();
    d.reset();
    assert!(d.decode_block(&early, 2, &mut out).is_err());
}

/// Window, repeated offsets and tree lengths carried from payload to payload, with an uncompressed block that
/// spans a CFDATA boundary: the stream no `makecab` vector here covers.
#[test]
fn an_uncompressed_block_spans_cfdata_blocks_and_state_follows() {
    let data = lcg_bytes(49151, 5); // the uncompressed block: 32,768 + 16,383 bytes
    let lens = Lens::a_and_match();
    let (mut d, mut out) = fresh();

    // payload 1: E8 off, uncompressed block of 49,151 bytes with R0 = 3, the first 32,768 bytes of it
    let mut p1 = Bw::default();
    p1.bits(0, 1);
    uncompressed_header(&mut p1, 49151, [3, 5, 7]);
    p1.bytes(&data[..32768]);
    d.decode_block(&p1.finish(), 32768, &mut out).unwrap();
    assert_eq!(out, data[..32768]);

    // payload 2: the other 16,383 bytes and their pad byte, then a verbatim block of 16,385 bytes: a match at the
    // offset R0 = 3 from the uncompressed header, then 'a's
    let mut p2 = Bw::default();
    p2.bytes(&data[32768..]);
    p2.bytes(&[0]);
    let mut syms = vec![MATCH2];
    syms.extend(std::iter::repeat_n(usize::from(b'a'), 16383));
    verbatim(&mut p2, 16385, &Lens::zero(), &lens, &syms);
    d.decode_block(&p2.finish(), 32768, &mut out).unwrap();

    // payload 3: a verbatim block whose trees are all-zero deltas from payload 2's, with a match at R0 again
    let mut p3 = Bw::default();
    verbatim(&mut p3, 4, &lens, &lens, &[97, MATCH2, 97]);
    d.decode_block(&p3.finish(), 4, &mut out).unwrap();

    let mut want = data.clone();
    copy(&mut want, 3, 2);
    want.extend(std::iter::repeat_n(b'a', 16383));
    want.push(b'a');
    copy(&mut want, 3, 2);
    want.push(b'a');
    assert_eq!(out.len(), want.len());
    assert!(out == want, "output differs");
}

#[test]
fn an_odd_uncompressed_block_pad_byte_may_lead_the_next_payload() {
    // unconfirmed: where the pad byte of an odd block that ends a payload sits. A continuous stream reads it
    // before the next block header whether or not a payload boundary lies before it; this decoder does the same.
    for pad_in_first in [true, false] {
        let data = lcg_bytes(32767, 9);
        let (mut d, mut out) = fresh();
        let mut p1 = Bw::default();
        p1.bits(0, 1);
        uncompressed_header(&mut p1, 32767, [1, 1, 1]);
        p1.bytes(&data);
        if pad_in_first {
            p1.bytes(&[0]);
        }
        d.decode_block(&p1.finish(), 32767, &mut out).unwrap();
        let mut p2 = Bw::default();
        verbatim(&mut p2, 2, &Lens::zero(), &Lens::a_and_match(), &[97, 97]);
        let mut p2 = p2.finish();
        if !pad_in_first {
            p2.insert(0, 0);
        }
        d.decode_block(&p2, 2, &mut out).unwrap();
        let mut want = data;
        want.extend_from_slice(b"aa");
        assert!(out == want, "pad in first payload: {pad_in_first}");
    }
}

// ---- the vectors ----

// ---- generated by makecab; see the section comment ----

/// window 2^15, synthetic words with E8 calls: one verbatim block of 70,000 bytes over three CFDATA blocks.
const MULTI15: Vector = Vector {
    window: 15,
    len: 70000,
    fnv: 0xea75b61815989d97,
    payloads: &[
        "5b80808d1110021700002432060600000f5074fe6d8448227851720ccd9449125ca487cc04c9800a0af8486abb062bbb5b74135d4a7520488810c8230fc5c202012b1002023e21801382918136c677d87180c1bf06833636c3ce0084cd011d914055c000ab3267f219c20d71fba8239808ea68ceb8893713b768b7681f94fa67514e524e93720ea176d2795183fa9eb4f5a4f514a827a8a7a8a7a9a7403a00008666888a00a09c80574af38bb3c77c31f9f95abbb2b6cbb23c2d2a979b28c4604002ff2ebf7f38c7c75dbe6bffdffb3edeb7bd7679d76fdd0ffeeec3f8aee6dde1ff7b6ff7debe79bbefef7db80377e1ce3b6f07fcde891f6fdc3a37f325e1f0bbd1c87bf2c3aeb6ab0dfc870f3e850bfaabff0affb22fa0b81ae23fe3bfdac76ee9699f1eafcb3a398ff56e6e74877cb8d83cb093a12e4de025b9c7f3d797fb87ed302fc9fc0b902df9046eb0d8f1993bd3e6ed27c74d121f37a42d6318aee59bd0fabcdc08fae8b9bcc84bc3d2c772826935ba2207975ca3b9f20b37f8e2743b979d65f08d5ce82fc1cf43453b5d98bae6a96c7126382ffc3a8309ad9c275f169f8fa393856645db181a4c8d671bd468e1de76c55557fb9a40a62eda7c3dd283cfe9d119c34c036aa3736beff3438b72333a16486edd4ad702ec6c97869fca57395c3b5f181cf0f6c469e313846cf4671bb7607d212030ede4b8cd20c9a6d28dede48deaf440f2be7a0dcad1ddff7783743094b51abcba256eb36dcccdd051e6ee37de0d35b1712bb71bfb8310547cec35d89bd2e4d8eeee40da1567dc24c0734d712b4111ca5280378ce5122d6c72e1d2f259391cc87dcc3f923518c6dcda5c8b044026b56e2c72bda2b510b605cda0d9134cac6343f8639ae33bf40bdf98b3ba5b6c06c6918cf0d601e83023b5df4523ba8bae7a334a16791ebfcf0266cc0e6d2a50573d84cb25004bf7323e55c26e333900b3b09c3a10d2a9bb998748983ff6dfe1e3e9e7e1d55c728320860e6b940f56e18957d2479e9c439a68f460e956ce96e2225cd0ded407c167e3fd6775ae3259f59262aa99d2cb3c9deb97093c82dd0cb6a1a65069c68f3ce655ff6a08d2fed73d79730cbe8f93ed9b663df698d1905b013047898e8d98962fe0d810e208efa5a93bfb6c0198914711d90e2742ffb95677a10d88d6ca554120eaf1ccd6b91061e3ad9940d312c1699eec63287a2b434b9102baedba62dd653283582a01e3b0b6f6f1786eff108672db37eab2c7a1e7d30ddff5473f48a59b04a5443a172008f33bda632f85880b62639d4ccf998892420d4904c43bad55b8643612c6d1e6e33d8c135a74f6004752051e450955ada1f3b2c3e8e432638ca308511293008876170b9186e5c8c1e90fb23d4db1499e110cb73f3af87f00e12fb068657984e13c000a01a889b7110acba4c98285540e219f0b184af2f84c85803d60b90f8e3c8695742a92c6fe4a4f92c26340bdfcfb26e24f840b5385b6e237f22c0a6cb00f017334425c927fd865c0a50515f072aec583936c46124071b9c0138770621d927b795f099f5742725c148459536497fef8d0bd3fae8d6cfae773ba824d98470de1ac74c5ff66266188ea24a176cbaef0b9741016408db2d3693ec1facddc915a351672c605426d4950710974090f0b573fa249f2cee81e2bd7934a2f1fed87cef4dccd22a556175e06e2a728960ad9986a609d432700750f96d45d8456264b65bc4ca9a2e175b0895070f5f3520b78906dbe502ca0e302459b9d9836164e32582851bd4c9fd84b894f35ee35ba0cde79ed551c766f7c6c6e41bda2f6234f7ea459033df5683bdd51b8994cfde46aeb0ee04d480ac09aa4e55c7c6c9e4e0b10ccf8bba9f8b5d5da1e823f1243830c56cf78529f8a83c80625568995ee4a59263bd2ab1270d844c3c6be10aa362a20c39c1bc50c842392b06aa02e28b5a83a9da0ca5a1a1c1240af7f2d27e6fa23c4b60be677ae6004916393bd385e896b22a7877be86a608fbb8ee7e90d604090287b2dd7702bb4533f4b50bb2aac1adf2d918c4e82ada68e43a445f4e6db8e6e8791b136beebf1e9d4f2c103939a8d25085143948a0b504651821cfa4def5fa50e7ed99305647faace8948e86dd19046929dad2751d83fe8f593a616721d13a6f838d17aecf001993444d5c2494040d8013bd33eab59a4363716cc1c9ee0c7c2673d2c6ddec7d226851105a947755c99916f431f0abd178ffee8d6d1665d4d9be67fa02d884772f2d44aaec6201d5145f690ea71dbae3eeef5d1dffba48bcb9cbc537f417ee4ffc770cebf270ba93ad9079a08857f84a1011f2b3f558c893d8531451faff6ef8570d5f4259ab179d311fc4a58cdea5ddef9515ba53b41688e674f3e0857e9171e9a0ee809cbf7eda205e4938205d40def7cd1e8600a4244171294e302ca899a22369347312b0e789b023128d47f3b012f76b7acde056a18388f07542beda6aa012bae1ec1d492b802d0856043c7822299e0c4f824ab6822c0e60403ffe3afbdd2c67f306163f323d8fa25410fc979af0f1f84b6130db81932b03d4e584f8d3c33eb33102a191909cc60577efdb62e3db9beda6349178387a11018c5cc4893a470f89a0d8f13f5be2e3d65951aa35d66210ec9abd71594399037890361c9602ee81780319c0de8a21479d15379dc12a30c242bbc8a27a655bf9c5b9026f51d52c0fe7b194fae3aa8db6f6a2705f675bfc4aa0240ae8ab328b401a48ab16ce50a78d909db852dbb5d3a472ca5f0a804fcb0e984d6368bc9438bb22f08935edf9b20a150686aaaab92da940a0a1384543e350d91f7ce9cc37da48b949825ef74aa3c45f24d3fb2655a9e02883280d02fc8bf8fbe83055f27ce20a78a2a07114b3be69de28d4d1ea22ad35dba675c4c2dc7471084611ca82d6c94627ea72a26ac40d104900b0cb3ee25ff4acbca1ca425ca35ab456aa1073cbce201e6892c6b23cf3e287057663e2989f9e880ba8a5742e58cfdea09e5ae0aa1231b3087fa88313a04952ae487570f92e51a839902c4d1428912649c540a11387df1eed766ec2aa35c04e7a71e2fb0cf0684a00ef9e8e03a59a9a8dd5efdbf84c11f76e3537abf1a09065097b1557264b3421a365a2c8be57acf782b3e5cbb326688ca7a03ef4dbd1edddca83e8a517f69d4b34f63cded1dc7f3580be85f2470351b23573cfd103df9ca7bac50635223e1de188a684bae0658a7d5490b2437bc33c1d7b836390338ce9c2a319c26b7c214a6f323c823d9c778bd48004d35e9b93aed35f06debfca7d54eba1430b8f98fd3ebf385651fefef0fa290b3a5e2a8e9662cf7f695c37e4eee30743ccf29e035e69564abeaddf0bed3174d338cb1dbab46201d443fdf5efd7e8ee37abcfe5bff8fa67c4b30033c789dd33de7d7dceec44034e9dc5f62ae000e70fc089fced2a2ae16591ceec70b027d6822f8313a0ac1e2f5b4bbda60f38081c1e9b054943e32b1f71a841da88edd044baf42a704bd94cbf96bfb7e52798ea558d647887fbf845281a0063b2dd00bc9351b30ab48334056ec7f5d317431219e97b21c0bb8058138721f80ee7492bfc80368fe1440ecd28642780c0b14c44c280c983c25f228869248e9f6900a5fd3d43ac38db809870f420ef07bc0c0be02341e92626842c5aa2f03aade1ee57edd72366ae9873d08690929fbe8734ed3a103b2a189c892503018a66d21d712645ec77f86c22f99c7ccb06815d0f91756e52adfa30320e60b0fbaaf6a573b0bda3774415dbc69f744ab44380b816127af31b7feb6f7013159ca339f62e24a5268f48cc807eaced3a095e8d4a470dff9603e763655acba7d79c5915f693aa6b6b8cbbd2960db2d34a0d897cf5aa20287a429f7379b49208e5a46ec763171fe493b45fb6a18eb95b74f13232bb6a6961603ec56629d17019dbeb34289deae2732fe9b7f7928a65df9fffe6f4d2b276d073c362199518f5dbe4a1715e03b422a887e9cc2b7058460792b57bda76315258194a2208f18c5ad0a0d397868aa34d474207304d02124ae1e0b49197dc8fddeed80422a7230b5d7e3e7f731e5d3e3fd7d490e5231971d7ebf5f526fab7b97d98e438c3ee9ba49d022b3d490ad08c4082c918fd1be140731241d9eb2f49f05d73ce1bb8e1cd44a2e866a1b3915026e89f39afd3f21d9f0b6e8ffdad44364d1fbe93859d75ee8e97884f73d9ce33c44b3bc37f3cefd829c7168c361e0f70000",
        "70432d5778dab826b122b218088e8d046812676ea1b7f4ea2fbd482c6a29e33273438a023c3c519069f9ea9ad2268a6004959d82792440126834d7885b5abf5e68edf102b23e27b18e8285792d71f6637ea2bdbddf5eda9476f28a5625bfe37e53cf021dceacd63b9e02cba0373d6017ff8bbd935984ab6680d27f8ff89e45e2ad726d7d04b3aca2abe9417cadc151437a932f42177fd801f0b6efed9a454862963c8e9378add371356b48c13629b625666782b4f5541bd74c78fd944c3221098ef6bbdc11a12e60d1f7d1fae0ebfbe7f96e5441aa10da423b8d94339c1eb1a4b75a9d83854fa19c3f90a091cf1011ac9575ac16f8f4692bb8b4e7c9cd04c504194588557dad591f9e4b6d07fcff2e8a55ea86e1e5ab87a7024d4bc3b243392ba9e65c9c5c98dd94019b732264ad9e0ed1745d7a755b0a404049aec38f48315b902b174ba8ce450c9cd61926db3c424cf0c2fe57193b9b7739aac30d82873ad96628b4f86f84d0d91783ddd5af3a9fda78bc9cc95ba68de41728815210578ed55826673232c08e36e13ac3c15df1269f49bfb19b716cc1ccbaeefe4f4ff5687d75431eac743d55e3a0988f31c44b57eb01f2f88837fc60be02120549929654668bb53ba8824ee41871196f5a7589b30fdd056edb6518936978305732834d6a7feab603dfca6e143ed9f13e5dbe83fdd1eca792130c155f7cd1e1bf0ced41d8fc91e1532576eec5db28136871f341d5c08fc4878f14b4462d59cebacc07aee200d76af46a60a6ac259163270721141ef7912fd3c08d6c69812b1d6594abb11e69958db59355354ca91c9303635f151f89f36b6ca12e0e85b05b7a67b98f5cdd457af4c85d62cfd494247805b438e7dacec93804cd866f0fa711a6f4f7551bde85e37bef1e68d94c82146edb1dbeb902b0cf416dee1394afda100a6090f52c6dd67e9a56d4fb33a9d67097680d65e541a51804804ea1401a8a8aac88a26b0734a2e14ce6fa2fa496be59248b43330ebdc5d35cd833d513c2b913dff6dc537a80442fd3c075c5494022bbb18eb796c99bb3c8e0a5585fcb175fb157fc7824deb9218f7be29f0d7b972f20e49cbe20791f2a83bd07838238d27ca0d2f6cae2dcb4099cd3a9aa6a4d6f2cd64397b3f01836be3d488923bfb7e7b062609cf6095dc57c4855978176fb3e2ed5257a81305a394bad35d14bee58b9a99752da1322c02f13c3a5405a61f5775e6aebdea7ee374ac6f6384ffd49071ea6ad2134c681b4783e7caae1d32ba72edc889c9224db427f4debcd0bfcbbb5c6ebdb4fbf19b0b428f19dcd77672934297aa5ed86eecd7ce7c86c5d65f38ba499b6928184d4e411b704e6fd0bac7a13c3b4ff5d5a7d62e1c2c7effea4578831bfab0a5c22755b60e8e586bad6a496de825a24392b830ab5aae09c0d948819e87f98572f5e7a19b368f9c4ec58e65d39796a656c6a7f6de70751ab211eadf22be5e39911f35098e498a64c6afbe82f8f69d5a1b29078161b02900d59b38ad68fc987797f06f9d673e45d467c40666500be551540ea560cdd11f038136979a64d96f752d2705f673e79de4b8ca14de023f0f8bd85c96b1f1f3ef89c06a3b0ce017c6fa1ac1cbfc20167be38c82edafa869504af1e7dfbf4d9c377a05bd6a054db7d2a4f43e6a1a7f3fb0accf5223aa1c6438ba0856ffb6f0534949e70344c5f91730c9b97ab7e35680bbb33d77d45b7e0d499c40ce14ebb4ef5cb9146a282e41db58ea3d32b6fcdaa49ab03a52898ec536f1d632e68202a608d8fc2e37ff20a5ee965966bfb73371dccc4a8250efebd9cbe0d0a4de7e2bbc96cfd01b9330c875a75c577336b83a04f2e06b94ac0e68a375148ab77a6e2605649509a698bafaa95ad65716c22b4f2cb15e4541facc4468f3a53b3952403ca4734ad14805954fb2daf6a6d82075a82943fa8ab53723bf78e21fe9103763198f02ea484513dd9c7173154770ca32500a9235cf5515edf5510d6a8dd70ddba181173951cf034ba2d0b841104baffc663d9374c743d4a6e2c2d7d14e1b5b275805a8b52bcdfa7f37cd2328abf4a4023ddb787e2597fae89d5d00cb24a2a7a783d3a991f69da7f45060321827fb37015c3089651260209c874533436f5b654266f7cd1e2410da2a6bd9dd4e34461443d9049d6fe863f5d7fd0c9ce5797ef962505370aadd5472174d84a045c4bfdd2bcff236c5eae2072b93bdbc2d16ac61a49c6bff2e595be09a692d939930f7bd34b1a6f412c61971bbafb0b4a39d55c50c229e099add843de76996e5a24a0f773416b0827a96d48d25ba7b42f184ff6388ce8ce75ecca59d3f8d833320de4dbe4e0b46a9b918c619a0d43d03c6b81ff95653bf4ad22ea63c0f3a0aa7f94aacf10f5677f0df6a99873b6a5c0dc6d35e3fb3461d51ed58bdbf3fb91ac1e883d580231e6f5c973a956cb9ae7f3f7cfe67c2a96cec25a4222af667f8ee55ad48611900b2af0d8477680d44a400d518788cd734dc2c0ecda11312b098b0ae5d7e7842c86abd5964ac7b234459a3096252bf295c80ba265d2b6fcfb316bdf1af6c3fad54ee334aa97aee21585a1fb47c3f1ed0a618dbcac6bf0cdaea35954ebcbbe6a83d24732ea87c4fffed9b530a4b157c85137d6b43986e4bee8a26fbca2164ac507ba415e53ad82588b3419c5d3f99b979ebf859ab7387120e3060bc3fc4877306301973220c427ab8c49131ab651beab8cffb1b6171f61ad76bed40257b1f06775bf327d76dbe4c2f057e73e751b9969d12a4f7b36dca1d45c9d74ad96364b05097f1fb443d6560b5e5512d17215251758034830c44bf1fbc3a4892b62905bd15dd8c1201edb874028be76e551fab4e9480c1569cf42e0a60c33cdd8768810dddef6b231d94d32ac52f5d1512acd81426287da24d2f57c06e42e5d8c01fe7e47fdd5d48f28ff6e418916147c2ad5c093abb1197e299a867ec8241c9b7741cb52cc2386440d174e0c2147f952bc7344eed4fcc56d576f5246d4e40208173f2c9058143fa9ca4074e627b348d2f64f14da8ae8b0bb7966c627b6eae2c70a6e2ba97425bd363d42fae7a6715e8d44acb3de26216f19767c790b61750686ecb60505e78ef58f9ef44ccf3c7888eefc5bf0a464182cbb5092f1451aa500d5e7730ba428ad854c1143aa8d11ea2a5b71c7216260971750cfa28ba74f6cb38050895fed6d1b31eef9756ab5e91ca3c12dca84bc5bd9bd0d067d9667bcab2daef2cdbbeb8564379681bafa9f6cdccc21e88a1ad0bfe2d2d5cb3923beca5dae4fe186951069b1b20df4055c591c5ecba0658ff0febf85ca11183cc1abb8c4a74433c1afc29a2fccbc650ce743aa86a8e8135451260aade8ab07b099224b09a15ac685bec440a24ef455bbdd6c106ca6f5bc1aaacca3fc9c38f5cc365509226c135aafa3a1675e1186fddf10ed764d676b0e47d04fdc0632383066cb66ff11bbbf49978e39a462be194eb637b62d97e61e4940b231900eae9478bb",
        "e9c7ff32a023e76aaddeb59104348650a395b5851c1d4c45dd306041e60dfa18c740ae14a5d05206753673261f49eba5ca5779ba560744546932db89eddbf5eaa0ee46afa79ca22a606ac11b83c6b31ef0b5ebfe3db2fee71342d9fcbf6d387a689dab13d7c68b1a001c71d20b70d4f626a8ec93f3b0a626a6dbb9f8115a952387aff87d719b7f7df7ecab2387fa75453d6bfaa8b36c49d699d27e6cc7af7afd8883d7b81fb4f00f0d42c446ffb0ca329412f4da6cdd75d512b48861c5ea714e7b1d012650d809188269e69fdc1701b0a333599e6314d2be1acf86fc759b6ab113954e6176057d161634ece966b4a3db7fe588564339c4d98f0dcf417068354bacd1c54e62f3bd1ac8642c52e2f7d5a8fc69038f2f3e42d548f9bbded3b6310d240f03785fc58d5a12259dae03ccddc5082ee9e11750d4ba9d2330dcf62359abbfd669b9c8d91ead384ccb8a2ed1988905fc9cecd3107f13b123bfd075d5e0ad61f8dad0",
    ],
};

/// window 2^16, the same data: the output passes the window size, so the ring wraps.
const MULTI16: Vector = Vector {
    window: 16,
    len: 70000,
    fnv: 0xea75b61815989d97,
    payloads: &[
        "5b80808d1110011700003402067700000f506bbf56464693e0cda64eb6d6b269b5d9476b8cf9175ab58198b6775bb675e6eed9adedd634b59241d2259bcd921531acbc18830d642cd2e2a99203afe84b948853ab004208008a8a80aa60001517e74bda0529e6155cce01b5e057c1823d9cd7bc0a2cc82cc805f461df053da87e422f287827fc35e11f50d884824d84ad15fc156c156c276c3fe1d309000052034434004504045146d16599865f93eed735ffb2ef2d64325388aa02e04d7edaa4dd4bfffe8e7f7bb79f8eb5699bf8b64da7cb77eb6e5da9d7faea1fddba77f5da3e5bafbf6dd90d3bcfb6b86ff5dd2d9bdbbeeaaf367e65e3aaaf3c59759bb66e96f9adfb439bd1665efd77e7cdbb17eeea0bf83f060b0f6d59e5d3ee22ed0fb6d7aa9d76a75f349c6af335dca70f606e42789bf6251dc7dae9cafa72edf58f37fa208b93f385066e6bd04c98e934768551fa61bf69317fb7b16d17766b78f3aac3971a51befa0e6fb246a03136de07ed8b2b7950f398952f0b8bf4f078394be9328586c2eaf61c5cff961496078bf45d06ddc554639c0eca8296730e2b7de7d1d4dcad6f62a2c26c68bba639dd16df17430b8ab55f4054aba20867e6adc1d61f7c764b86906dc814a7b6f0f6abe9189a900bd3a1035e2f37dcc63a38d3181a2a65e5757534387358eb89ab461708d0e8c23672815da1103029e4aecd8bc990b45dbb7443e47581a45fb541d1baabff2920d80cddad062e6c89ea6c2ad8f052c45e1ee30d64c171edb7a17d8d088dae41182a41f6de58ecd25c5809776beddab311e9e35c224e14f4a3680e60616c93688c46156a3087cde18bf7c1bfe2da8571ba76983c8da796442bc6bcaab5aeb68966189c82ebfb18540debe010c258c2b84bbadcabb699e32d46036b48ea760301d73021b58e459ece926ade2caf4140bbe4b006338a87fe14e663d0b9b6d2a3010158602a00dcb1d97277e93cee09d9e802e6fd11e51f72ec564367219fb88b78c09d66530be5353e158904a5657ac50fb1a39bb1c4e9b868bd41878b67c8fbc0aac601ce8a5dc550332397491aa51f7915d6831344c51b2438ccd28dcde68cbf1ce6deec1ef9b96b37ef92c1f06faf79916133fd1cb4682748f499e4e98b367c8ec63f2141782f4db1cbc09b30472822513b1e08e2e7c1ea3cb4ba084aae1e04acdec1a89e0ad934dd8a0c022911fdfedbfe738fa9afab111ba0b5ae46c92b4c60108e246f1cf96cfd2f737cac9de8e5bf37e2a4eddcf383c6fd9d87e162d120923317e701823dbf690f1c0e09ae098d4c321ace2a94e34f125ef0da34ea9708f3a21fa4ad74010d4368a4ab00d09229322353a5543ac3cb184629178cb18c206262260080ea2f16a30cbb916bd336649ea6d82467bcdbc03f67f6c6702e1750b1a83a22f03c004a019889b7110925ce5cc198aa4348e76285ce777c4da5c0de6dcb489b6f5ba51caa69a7bff4a733ac028271ffedc87932f6465e68139f90b766b8c17204b0513c2bcd5f42032443b12680e10a8bd9265d198d00b1f29c07e2d980390ef9c43f528f7910092b57857228cacc1c2cb94a7f4fa87b1fa33389aea03923c171ac5d311f2529f192994518853a6528ee92041a101c8c0581a37839c3278a7e19ee3cad42c406e324a10849087108f47e9ea45b73e62fbe2dee92722fa9f7efeb9e2824c2dd8058acb9d83240fc1ac51c8112530b58376484337aac22ec225235480de3034a660ec8c121c2e0e8e6817bed106bbe48164eb807d1e0f360c6a2e5c575c4cc8be9b33809e213e3dea34a805dd7c662c47b9363b0e5e23dba3f7a7ced77be54203d37bcab38fa2c51dc99f0fd4032170d604f850292265af9dbfe7394be820a332e6fbb9e885a8487e00fd4d03c46cf6341a071c413b25f896742c43d3ac3629ada526dc3219a33f68050b4d138d9686e2066241c2a49a302ba37d6a227742e2a9234372480d6ff3a9c3ce90f13539783ee4ba108118ff67a6cbc13d7444e1daea25ac42aef387da73480204146536139eeaa68833f924e7629ac16df2d518c0602a5428e4fa44cfaf8f6a30b6194d5e9fffc7a88b47c78705231387190d028892d61c84824e8a3ff72c51379f86d4f397065451623fe883b99238bda3b01938b6b2df117dfbe16fdcece0bb99a097cf8f6084c76a200307d50b17611e3260bb078ee58cd2035b8a167e27604731114d6acd2e27d212d2d7c2b003ca15bc9327d0e7d29b4dffbffa559479a31156b83ffd5dbbe672f8a5bf93ef8bcad41e0c5519afd59f5f375671f4dfbc79f5bc87219f5a6d814ec3fb9ffa0cd74f67b01ea8eef62e8087e84a2a18f735fa4c6c40e4283a2bfeb73f2752ecd94239aa879d311fc2a58c5ea4cd6f9445bcebb2074c6b3f7fe739ce78b1e9a0e6808a3f5ede6def964b038dd4ec23fbaf85b0e12e5308f49d84209700315ce7922b329411641c00665fdf7091c82d7bffa6530b3edfc5108e1ac1faa2eac087a02a0cb7183a005603ae39e9188dc9b1f138d1830658e26002c4d30cbfff9a70519d71f47501cf79df37238b743fe78a8d78c7318932c6e930c2d7f8fcebd316222230621248d23bf8c7be6539fc7a422d784f661c2c4dae224488a24ccf5930b70137ac07f7cf54496a36566198e58672111c9722e6f980327628b4358019827fa27d9c92b86ee45819d34d3c78118612048e1523c349dfce1df8132a0e99007f6ec657e3ae940397f2b3b23588449ac555d903c9266515403809414d9972bc60b62b01476eaf6d6b9b272bc9fa7ecc3ae1249192c8d0e9c199e20279d7f05403010e6c8ad0c48353301f93505bccbab604ea81481d5689c72991892f41ad28e22c9261f28b2a4478112194e680e32fbf83b7690e5c451e4d231042e42ac73de39dd047ad655787b44bfa59b74c6dc100d619a6884a81b952c062941fc40ea042c0951b370250ba5f2e55fd221250e4d12ac9a83a2de48011925e207e6c72c2423a67c7c6012c5d1414af01e010c25e48b138addd0a4ca5b281c8e111d74b00a638009ac54040d331e30cbc47321e189606799b9174748fd01bdbfddffb28c4065914b4bf9a5bf9ce847e16a5039f9b3e0ee9c7eb222ad7f5fdd8fb9746d276b5fc30429a8afd84c19cd2c3337588b793145abd36ee479ce2680218deb075e9b4a7a24b9cdfc13573ec995e13fa8e6f58ee3f69c84df2f20e8331b1f57b7f70e9ab9bef6a290c58d46c23d30d4d086ae3e5843d5450b226fb2ef84d2b836f9203e09734ec669622bc46169f946a36e792a49d3040016193ddce71e068e5b9f3f6deddc1bf42870fe6786ee2f7af29706ff2eca9c7d14074d0fb117f68643f64e85b07ddaed257437cf49f055139d16de423a0977f9d534e5e7202704468f1dfe378e5eb51cf5bf9c7148f64bef01646430a679ce1bb96ab9af68dcf738573ac107ccd5e0e0ce7f38e581fce14a38ab00dd4c41be0f46d23826af2757592c76271b320f3530e6ba8666df3f6ef4cd72b20392632122a04dee94bd97dd02a975a30ff49d09299ff521dedc27815409a8c22e0dd22c72a9064829f80c2c2bba7f9016e59b4ee64b59c0055db9c43df700e54e40ee9f77ce0d34038dcb3114a0145a9020028352bba2b5dcb92ea3674c8a0da5f333618d368946a48f90e7ad0c9f000ce12a26e31429262648acdd32ae2adb4bae971dcf3f6de9a2e49c3c016bfee3896ab2da0052680ab214ea82afc114742d3fa276f3c98efc8976ac9a884f02857f69d5a0eced383799090fba8fda4d8982eb9bba00ae5dbcfcedfcba1002250a618c09f2ff7a6f10db2518bc99c4e7a4a0519192a29333a18f5a3a2f65444851c213bef6f3ac147d53c5b15b793891b469cb9694b32edf0db6700a6650d1bb2329148122d22938c7c511175d92ebba504c907fd64efa7e2d8224e542d3e3c8848dbb9594badf1351380bd0603b299478bb0fe2fc2ffff24f48bbefae1d5649544ed60e7a2c2177318d4cbe4a1715587741f526ff4daa5f847360f92917bd8763132580cacc80468a62a90a0d19f0549a73b2742a730917740a7fcea762323ab13e0d6540011538be597f83d843849f7fc7e3273068c4247780fd1e49f89b3cba7c745c62bc091b9ef28a687917b7d16724fd67fbd3a6cd998348e89e6f69191d640c9fb15739c2952c1852b6b326d4ba72e705f873ce7f7f18ce864c0bf4aff5fcb5704a190b27fa9b0e9ae77efeb05193ff0efc0caf0d92599cf254acfd34e0f6",
        "b89876293bed5b135449590c0547817d4d99ce0b787b73ee4a23c4f294022e936e2a31604f461224527ebb26da32c84d48a925489ed224f2349c115574ac9eb6ed9f05445ae229ca123cc173c4d58d3513c5a9f4ade4abf70e5aaacac8afb7dfea73d00fcc2634df29e00ca6c3b070717f11f43989b0d50c4762f608eff6c08d405ffeb22bfa293996cec47735106a606f2fe249edf61d704e3bdece0631038915ad558e4b68fb2c075e276056521acccdb04473a7a934ae99ec7d284d3290c48ef53bd864a217b0e84ba3f641d6f6bf32bd44822221a485769a2803a6c6e0c79d82758e160d766f2f4a90b1c71017accaba554b9fdeed048734341999603151c644e2483f25c646e152da615e7f1d45499d6128f99ae148a1d28d61d4219c95560d2abab2c92c90dad68e4480b4683a45d33189d26d167040255ca71e89629400562f96536d1059c5908b6491106e1dd37cfb7e97192ac10d3857c39782283af85e8492c36d05a1595ffa78d22fbc5fc976269ce459a88c32164481a8219ab82ab714cad543637c83c3c54f7c325a9a13ccaf15c11c74cf6f8aa9c6aaecdd9007271d8fcd382466bf18ee92e47900f7fbc3e3bd305741139d248c65941963ad83ba045c91f893b94f74bb70b682174ca697305cd3a6202064ed1ba6ce066db3aed29c06f828c74b0559135e2e1ab2bfc909423ddffe68d6ff3af4986cfea470a39276e6c5b908132471f041d4b08fb4678f21b558ebd1e3645162d7d4c162b5754d9820710c708c86202b1d8a67f7de7c9bb89412d8d2514657da5239b6a46dca58554b54565cc9ed12a17847fc7ff3d441e2b090e42bad2b778febfae343ee5820582f0627096a8124c679a633320e4171d517c3a984e1fd6c93067661f88eaebff4e5381dc28dba43377461d5f2093db74148bf3e57958a118b2bb13c569bb49fc67af56e53aa03dc393a69512047748308e8590b9e4b46612dd74ce7259a3fd85458b385c9d228abc36a718c376dc03402765ef55b787bdb97cef0240c48f6b2043ca482169a7a39ec76db9d5f1d43f63f16352fc7cbf1307fc3eecfed5cdb7a3efcdadb68e4467e689941ffd91d5c90896a2554529a19144d2fcecd224de59c48356ece9ac33a6d4bcec263d976fa202747bf97e1a6624038eb5ad6110155484f530b4e708f107524bd2598263625b5287aaabba9088903d4ea442661cbd4703d800556041a6c457fe3302ebf51cb6d726e6119ede2d76d0fd1c27c4dd57c7a652c3a7bebe92124f25652431c25a2de5eedf19aed7adf4418d29779e9afebfd0a03b414f694f7901e432a67d737fc5648d9ed226022756472219c3c6f4bd5d4e280546c6b88ebb7b656afd03fedaf1f1ec88e38ad1d635553539e0245cffaccadc5acb46fb6a41ce6e5e09f54f06c3022ce2b5df05ab508417fd12b7ebb3139b03c7445e599b5c181a13104ddc80405f07bf6fa6a3297b111e54a718529ce94bb7ffdef4a76d2ce7b926265fdb9c5f4a28aac1f9247a77efae7a2ccf7ea59649059cc0177a81dc84f55e846f62ebdbee23d35a1c0b83666d982f281bcef7cf0454a1fa1f7d9756eaf36fb2355bfb2f0655fc7157b3964e5f8450ed8f313c135aac66ce809a0e74f173f7a40e1bbd09d6b48aa4c7e16a741c97f4ea3ef123fd74517645ff54ee07d6fd9ab0432949a70350caf38a68cc5fecd007e69a2a4029e778adf82a247c4ece10ebb2ef54351469282a01db28ea3c3255bcd8a492787a43030c8a6da3ac61c684e2b5a8d33bbdf7aefe4063809369ef0952e57d7dcf1c8f5b3763ae72aa48ef3fe5fbb725ef6ab800bfc2887494ac4c666ab0d803eb915e721389a106fa2105767ccc4c0aa38a1956916e3627b3fab3c7454e3f69ec75dbd224abf4a12c6185ba3b9264d7790624a0205894cbff1550993dcb36a4a10c282355f53fdb371ae98c052078d571531c9e6bea4a53953838e38808e6d017f5afbb3720e461de6ad234481a0a1920ef8981ccabac2a8024cff62b1fcfdad39bcd57a8a898d8f5f78255b05647d225ef73e14e4339211f935050af1709f43deacea6b783d6308c405e89e217f74e026d9e06fd0583640dd5f015cc930c0f2d70492b843174b63894dfe94d6eb3be8b43353cc78a74af5a6bd123145ae6db1f3824230420e15be977cb12c2db0a444ce7a063ce57dac706f738734fffece05bc8fbe3e8babef165fa35559c0b9e4b94a8aabdf2f4550102767d203dbd256c5a720d8b0858db9ba1e4b6d7533843585286f6e7acd9994d24e8b0894183b3d430f4ecf00a2e56662927c3f3f1caee85454fa0eeab7324ab088739e290d4eabc639e97a13d8a523f06d6aeb3f91ec64181781d65e93e252a627218efe88637573657f8f54422025c8b21221bcad9bea22517fffbdd6f9c49a0c0d831eb4c09cf92af8f4d5e9ea67fcc45d50e436ace72aa22dd9dfa8ca8ada6124e4811532642328403f544b2f44cdc4e2794e02e26bda626a019c4c789e5e26cce0ab96289e13a601a4258844e1e7747e44dea0a807bd5efb9b6dfde2f8bfe56b34fc92ebd1b797f3340a572c6df2fe03f6e6f0aa9e543db3a3f0541e175193d6a47d327395cfc5810a6a6608588999b55b54477c2f34b36d1b25917495408220aa2bbe750a89326153b727c5d8aa79b9797a98e973535e730da9c1d1e6cdd9c7d78340db74a120152ee984466954ef8adfb7a52d80f3c4082ee41eb972e5b9ad2ff9d5dce5ca0bdbaf987dd923df736195bc7b55d04dd1369c91d6dc1b98394adb526db2ed07c32163e1bc9fc255b15dcd3cd3db004881e5e3b36e4858cb579dd34cbaa8f74dd5b2c33628be76e1d1f9b4e1480c9a7334a09219633633061d4024b6a73d6c6ca4dffa9b7bc3f73a2e34144c3b0b53264f6b15487661b18df04f1d3dafb8feebe7af927369a1229e68eaee2c935e90e89af37e2004853cc9248e19f2f7ea819e90168bb45e2c85fb88b5f935f7f2b9ee9bb618a391ac00b2e2bf05d07b82bf166888fce60ea6c9362724daf9d5113315cb6093bc55dd23575ef164a995adb1cef3c8f7fdafe9bf350bc2dff259f752caf19d58d98ab57c5200a74550efdc1cfc338ffb912b9ed04146b31e7e4cdc4e96a67bb036688d3940a4a78d09122832c5ca08eae22d1587743c7119a205325d1e2a63c835009f076735cdc25fb0e06ab8f363d4644b38af82a62813726c43bd3c2d7ad25854625bdcd99775d7618a2f960375f53ff3b8b2c473b9f5c322ac98223c47106791d7f9cfb865c65dd7a7752ac4cc3993765c22876ff93fe99d63bc4fb3721eeea9193271c0a7c2b32d6fbc7ac6c1912f86e9a55b9235f7bf5358ec26648b6b88ccd9d1d6e93a4dc38168610508007e6e9266b45759bc14eec5b0a398353ae280d667fd7e161c2496aaf4b51816e6fd608bafe9a0b3e3f02b2553b45df998fa80c22b2fea1efea92794229e28ded54bbd3367732e3caada983ceb9df5ae5bb265",
        "e1bb7f32a023736f06e50eb5a3575d4455a5d9c28d864b45da6aa5cdd0b9d5df5de02af17ded8aa58b49f8c6d3abfbe9212e95c2789557871cb9cdfd6bfcb999bba305321bb2b5214963a31d0c5ab37e90b5d7fcf763c55f87ce96c9f79978a3b4ced6019bb936b8d78cc8bc7f002a6b6e82489f376434b537cd62c71eb440460efdf19be216fb1fc83c7de9a283b17a48d561af2bee557ec3277f2df9d6433c458dadc5f6a039be717c0b6ead9f58dc09dd6d425f62354b6d4c8a019e97ef2b596497915d0398f2564f2554d0fe8981b7ed33ab9c16e95ace5a97af16ab40eb28d5c2961658f0789e083c588c96731beffba0bf08e6357b5f03f1c60c7ab3e41a4c28c40a5fc8904cd622057ebf8d269f46edc7d2f08cfcb92e2f78e74e6ec997b500c15ac51a350bbdb72eb29e66bc5cafae8d31356ad8be11b8bb0926a3f35b8769b910ec754dfe4844d66b2b92a8bdd7820b2216e56f7e741e46691af8d8a96100b4",
    ],
};

/// window 2^15, one aligned-offset block of 70,000 bytes over three CFDATA blocks.
const ALIGNED_SPAN: Vector = Vector {
    window: 15,
    len: 70000,
    fnv: 0xd77c685be2a0dc6a,
    payloads: &[
        "5b80808d1120081761cc00800000144200000000b0324a84484849a22148ae7c852a2151882aa252292d29273271148a8cda42a549a9ca542a512851295c08d215a9204104a4000051dd919500c020d808874119f11906124a53522e82728232103c84742275fe1ef7a25b94b449499b0fa192f47dd280b10000991980922a0076ab63c5bab2b1ab2bc95b9a3f7f7c0e0e1c6300187e03d8016c00bf6a34d2c42469e8d3e227efa7fdfb811538f53ec65c61691e2b37c439ad477b1d9e9c2f4e970277e64f4e64f96dd1fdf0e9768a4ef1ea22ff6267e2e3b667eb422d6939edfdcede5ab1cec741a7a188a07ac0daf26b9c260f4e79a1228b378ccf64dbb9b28625628e3607e783153d48c1bd6736e36a15dd750c3ff43c6fcd8d73adb3b6431ce04f6c3e715fd28bfd1e7d07960553dbb3f6af78a8539ca79cfd881705b786514fa7a14d779283da44d865b7fb8c5108f5cb2855ad359f295a824d6a45bffedf7fddb56a2f52195caf842519e408b8255a4ba9995a99e5ed9682151d366bcef393b1bec71c713bc9af778ad04d7c1da9274f1f6cbbb0c85cc753b1deb7a76c98e159916cfa2df67b2b0d2ae6f5bff5dbe16cf4b1f859ca0e9e935bcf40f06aaff464ab3ff0cf38b067f7de2b56627ccebb02a127c6e8b7a3cf54fb787b4f0e8f6dfd7c95c0c4c776affdde6efe7bb3ff565eadc3bce31bcda1402115e2083372d6efd07eb223eef386c3f2472f405b6fab5d31276c91af3d2d624518a7dcdc27cbad8bfa633d52ac59b56d393f6616645ee574bd826be76691ee7fb9f6d0aef2121a68470696735d6a677e48e7fac5f7d43e33ff2a264a41f52d17c73d919885abda6c4022decf8730d6c7cd34bf4f430e9db6facb43cffd6d6fa33a3dfa37c4f492bd0f751a62171d6fafdf7d274b2630aa622a1a2f98f45905df63f5b777d338b2f0487ec2899f6ce8f56d554d920b142e9246792dfacd55593e55ebaab3acb662a76c84ea5dbe2f5deea6cf5726d076b22ddc4cbc288a6671abd959499b5fe29c36973f4f65d76869f3eda6c3c855e992e0f0e43e9524949e4baaa6b6db378dfb3dc427f3aa526ade1b1bd4a8764339759b092e15c4f86466e66c6d033417f3e54181afedcc226668a63eb70e544dda358ef2cd5cff82dd69c9f2ed9e8b6f078b26abc1a3d527fd0b78a95c5d774695729ade21f245c70b99827b6d59c1327955139bbaabfdd45b5e0e5e32375da7da84ecc05e1c7874b0f67efdb4020fa54dabe2cb7ddb7fa97ab125f90bc95fa9024f4a7a0deecc765cec7af51a0f9e6d3b70cfe9b0a8518ee9df31516e1c775e7e41ad63017e70709da1a2dd14bdccb051d5ec5d13d03a1cb952c2ba5573d2a28c8f2a2e7a1533dda69267da54edf50c916c293b68ff1e91bb527d694f35dd4537b7be7c7cd6f4d9966e29e4326b5f888166d7cbfcee998b2acd5153e5c765459bc936175377f258fdb6ec7491f8daa82a5fec3fa599717a4e7ad24d0e256f34b0375a2b57a5a926ad5cab92a54453d0bc38f46e3a56ac80375bcdc71772e4b9b14edeb0b5bae7af7a3b77cc393bd6aa38a3747b31172fa9d39d3e4ceedf96ffeccc291e1f7b895919b398e457774f4fd0abb2d93b26fddb81139def9dfc5c252890bc094d74c90ec8bd9995658e7dc9bf44da57a9eae4d598a896d3afdab13ae8e63b51f793316ff8bd3bb6d5afea2f4f43d7d7cc252cc3d6f9d09dd59799efb97fbdef0e7ebde0546ee4f35fdf7a6a5fe3f598b7769b57c3d267f6929799b885ea7a472e2b3b74a5557f4cb925c0559cd08a4cbeaf701ed3b72e0dd14e01a242816a8ec3b2c9bfc475bbd6a9f9299d375b22a74fbc56b6efc4864ebf48bde24897bb4fb464953353a215ba7f736eae3c75a7b9d0fcdf551bd3b1ea0bd953353b4e4ff202deb5888c84bad6abd4a4c1d1dfef8f5150f8b8741baaadfba98435f4479ccd839423eb9947b0b2d9f0ed9c987ae6c6dee9167763e78cf0e979705df61713d51f49e8683e68b130dedf45f0daecb1767e267e4aa69046d5fbe070fd86643184e688b3a1e86632785aefd2c919039c154723363e5d9c8e8ed3d69c5d4d31649f32c734345eb6d49726a0b57c5dab41abf91f3e6dcb09f81ff04e1fd78375a46ceb0fa4e2a8ecb297cac888cde919f7ab57b73a19253f4ffde4a7a6632e16991e72148ffed39557628377c76ce17efd2ee43e964c2b53dfc55ecaaf4fa16fc30ab7b2f0c9e80eaefcdc183f0efaa93f5cd1e98c313dead02ce9b8298b6e30e8f998e6ec2d438c8ce3e77464ef2f6bf8c51a2badab825b4d16caa6be104b9bbdf6777cc5daf9835d3f5bd5e777dd78a5cf52579b76080aa40ca805626f27869969e8bb2ebcbb3e06e9e562c1b54a40e7a9f75064e3e0b77fbc99ba2defd373a3dce6f4f9d45db69cd5160f09c43cdfd9555ffcdcffba1e2587ec2f79f600d4da385550055200f303688bd8d5322c0dd898a0195c148c30cea8caedb25c2449e94477e1c56fab48fda14d790f388d53089d84b3e1d400093822ccea2de21ae898a3166285c9beb58662c4ade290c00a41ee48ec38fe2bcae2a7d1f1679efebb956e8d741ec5f7501df1f14a61c793825b385059656a2d10be24e20ca03316159c88320485860e1175304230edc8716860b0b3ce0f9029c704ae0c7a09830532ef671e44742de65f0f799322ca425510f170f0f836cad3df3f22580a58230c122fbf619bf3a6622eee051d800d80618859f2f3898a36d41174c23c867bf92729b01f33e34ec8c313229d16631b87892c0f69a717c4378c97abd91c801095a4958a2eecb1d42a19b4169484688c9b8dca31412ec122c12e825463db2f65348242fd851d6fef2c2e95b9ead9b5a370ee8acf1186b18042c1f080533d629cf6e2072007cd4358dab83b3f9b528f99222131684534340e1c6eff0682a2d03ac12fa7c3cdc252a6817f488a7e2b2e51b1347691dc07c26eda307b6124125481f9f3a48aa4ab6fdd8bde7ee9d72d891769c7835fc483c361c3a285606d26e89c9027a876887121c0b0a600807131b8ed90acd125d807bf50da856a0c748acec297525af461cf226aa52b8430e54df11b5e211b63b3c32220c437c265900a3c99ed50b1fe635fe2214fdd108dcd137defdb543fc4414f3b0b10ab78546bd81c6c16d208705f69e0824163303179257d9147613b8807b1e07c74a4853f855f40e3440158119422df1388d18f70364007e3667d124c59aed1cfdfb524354218f113a0917833e0b6420e342dc3217b5cf10f6b61ec816fe6b0d92a9f0146bea81aa82e9761a415107fc65133c8e253c01d23b38fa8520b528fabf8bc0d53b1408841a602792b45b07e4d4b9d0851135c1d7fdb68f1a5a30e49187ea73fd6b977ef64fc33ef0eadc64705f96fd204de235fd00e397db8bb7417563e61daf8cc687a0f32b0a345ab9841e33964e267aed96eabce9a9b193607fd7735409a256cfe02d1145586c14fb2ad8d22293e4392d7dfc5283687fc62c5e06d898be1acf9f0b76a9eab628e1827b4244606e3e99113c1a1979cdc753fbeab466139d5cde7a7ceb5b8a91c7b21f5ab54a9fc9b5cbf1c41d4c04430280030dd919a61c17403658058a17e24ca819b4fa93cf1477e45b4d8a1bdf5823961cc2258a31548bc368cbb048cea1528772c940cd05dc19cf039aa4d1f156b859dafe2ed44322526f0e9a82a99fe7915c30cee0ffa81d508a0b02f601220f8b0815933b53de76c7559c17f6207cde2a9d1aa383dc8088d012f850a05f482fb8f89bd95f89460b591d2c6ebfcf863e7424304120342051fcf818770fae448f705165435580a101bd944e96282279a869655f03c3c17f0164d88d503c3c2d7609081d128153cb25c028445543db4d0bc0b66049b029001ace47bc34b3e879db2b0622da77dc72de01dd50cd4c0b943e5605802247db3e6fb664405eea3f47942c9cd196a89b74314d9108519db073134507d656fd323d24f2aedbd1efeca5edbde067c13221fca080a2a79235d606c57326a9fd06d38b9f0910b4ff9a5647e6aceafc6d1443a7e31721ff08972539e7d6cc59a052dfac34fcb6ab96d58ed22be186aa2ee08b50442c9e11f6ef19c58435aa4202f2ab37d2a0c4c48b935132671eaf2bbb4d4009c0c24951ab7bd12f64b491b07d2a9b7e60cd49bd787be18f1d090e24a012ca85cce2eabb07679bd0ba3f27cc7048d9c57e3218f09d819d99ddd2b2d6dc0b620026c1174345e6f334083d2be21b6926d8c130e73ebff31eed46984016ab267c0bcf1feb895d3026e1b9c18c600528d6e182b20f0e6b6921a38fda945609e2b21989f288a11c5d5207dc1ad76e38232a112ace841e4f24105561f2bc1497be77a9aedd358fca03ac807944dc861859eef27629328169ce7f0d1dae33e457a5cd763dfc306ffb50ab1440dac38ea886beca39076d079b6b7fcd6643e61b18317a2cb607948371f7f80fc6828d1cf2cb71d8838bedc4fa4c65a82bb36ac823c21e1bcc9a389e15a54f25cf42598123d3da85359c368d293611aa888f68aa920034dc7490682c4f82f76df0ce5a52116013a4a7a89469b201a520af674bed11ec74530a68004642dde047d8dd6b589db570c0ed51195f03f84ab34f22c9adbe502890a621679895fc27bd137ad744258c6b87e2c95105cbb644d928ecad23c313f3094568a47fad761859d58128808f3092c5a13879d4c2bd8d2280d81d6be28e589b2eebd1d6c06ee827f47658e5d60831d45ade3bd8b2590b7a00e946a849294fec75abb883b2b1cf196a19486a37821e8b7901609274c0ce88379c839a00654148311989efc6dfb22dc17ff3ca60ed45fce65466af828ed2ed743ba47bc8448cf63bff6891fd60ab6d1750ae22826b6f3ec89a71aa22f4c458d4484002581e0e3638de189b915344b48e68a0080",
        "f3fe05c12033d05a21d3102d74b6f03504670724410e9a1683b600b843636eb8c682c71639d93fc7379c0b5e00aec2d890a7b06b4c6ab1c275cab281ec2c0e2a06cd93868fb680f5040ca33ad03558fc3425be0d0308da4ac19c19bf82b90171471a5b043bc59e2954680e62bf981c18b4a251f13f5803800434d30577b84efcb994ef0c9d98b9d1045e100c01ae037712ec334c175f46be1da4510afbd74f2e49a0c66b45a1a4a9dce5fad31a7171ca6ea1048409580ac8028e7e4286bc39e277926e9f90d24df9c00027c10db4096601ba609f1183e18acc7c161ba9733fb38c205401a001d27aa99838e5ed9658b47d8db372e6bd2f4f3cc9c8189219c61aa408c414a1043a080a056a57d5c5420253aa4d625db4bfe1188556aefbe8cf6ca73d6a702a65477786402e0b7acde4590c4f619c0ae6360d2ce88b77594ea17204ea2005fa9abf735e72c033c35a806337757e7d8da3ba18eab1b970f6547f52ae15bed5b8bf60386e9bc5e13dd6afc6e7677ff90b8361be87f611778d2befd32dd3256f91e38c77a257252b581144a90dd80224044363afcc1acf7f50da5a6d7185a641a2d51ea21a2b0a487e03768dd1645e6248c5d4d0de831bdb32c2fb4e77d31c3d4c87dafaf2db4da01080214c9958d939f236dcaf3699c800c901a60739c0e44003b806225d026b13d64e20479a145632f5475bedda310ac2fd62d19242b83823111f896eaac1d9cc219a714f8bffda02fa85b5f208beeed6fa6ef7cff95bb2c1519b9abd18d742b8005310467d468c7b8cc1034194f67936f6fcdf8df1cc7eb0cc6d6028aa58097ca00c5269bc825115818226404ece59932e9fee4d11561c5dc45bee5d960f588627853e087e5a0dc1a3710fd2bbc61d1efa8827be656128676529903943bdbb71e0f14ffef67d1aa618c57497482b2c02f8753a4e2607ac5cfff9384688a8c042f2123b218f144f0450ad28500d30474b2c24d727503376043603e3e71c3844a8bb982756c684194737d37b316d4cdd899311730bfa5d67569cf70472597d559407cbc04add949b3c96c4270785159c83db6b8e243492184e108f004f480d26aad8582949b04585af7557547f0822d00bb8d3636c4a202306bffd269330ebb3b68056e061f96a7476893554f5e0c10267846457b1aee37dca88e542a747a2fcca55cb30e2e4e19835f0aeb1f2a860e1ea90ceb4abc45201a64c9ed74ab91943a16289f011846c8be9dd55c62ee3fea21b266eed942fd74c6bdc7d0ff6ce11eb263a29a2650703d083bf4f3cbe2ab809e1069143f1c16e63200241854924deef26ba366051b59fbfb023bdc7adc5668d83a8197016bf2c5018606d881a0c3a0637e07cfb39930c530368829ae5bd63b3185621d0c0bbb0556c3678432cf93e9b635909cc85d483ff221d4a0df97565a00c23baf94b78a75d9611c9391d8b074ab9d2e730c0008138efa44da2105b89fe95298e4381823351e77022f171036a978fbbe2a205f20e44defc7b751ead413dc564cec0af4963e8fe0160884d94859847ac3b03569336a82a3544b82b1a5e545af48f9e92e21b21a3404da8b1dc27e867514545cec9a1e9aa1e0f5dbdce2269ee2313eee0487b14ed82dbf16155d8e5dffd163db7e5435ac496dc6c8f0fbc0eb6019885f7e27691c72a8215dc9674dbefcc98753afddea05f4105b86ac9af4c13a3b7b3215131f1c79dc4e5078e20f37320fc45aaa10ea95042902aba44d5b2e2b8d4e23378fb480e182f1188f7ae3e0cd8bca4d45b5cf806a26c39df6d9467cac34411827552fd4d4c172881b9404bf033d60c5000e66db0932566395b926c0532981ed0e4ac4175a039c560c880ff8a2b46cd9dfdfabffa7133b5c6c6980fc93c9fac3edeb01685dda02cd1af730ad2135d8c2b3d2fd1b31529c4f6a336ada7b6b7ded2957e41ee1ea91433f7c0647b3002142b052c8346618da0a950f4e54089bd4969dbfe0ab1402ba6e25452d840860061311f82b96ec311a8a24183c4c2c83ff64795cb5a9d168ac0d91169b5e3e17eed95e729aa03ee1cd611623162353c27678bee1ecde73ef408f458a26d8e973f5ab62a2c7eba860c0ba4c50cc03850e27c889c5f7802fec60d6cbb483c3e206603ea07331e8e3e791173a68cf7bafcc304c11e5022e2ed45ffd046a825ca5f2b14cd1f09ac13266da66a3547ce1dc28e080053034536a23bb06cbc1d9045e33dfd879bb831bee044db15210a1a88bf84e08be6615ec2ab62d57b7f8f7897c826faaedca533efed9f935c6cd78c2e0a0b09780f2b03d30749c45e40c721a861267179d735832b25e7232ed07b62e11a42f906c7b32991d98754fc6b8c94659d3f50b02fa31636b73808ab488392a28cf4820e1472ab6b9a36e03618477bf4e17aa0a281b2716a213f620f9475952ff8b28b9179dfcca34f024c604b8167332e1d15941ebc3194c4165a68b199ca31097b2f122e71a843cae082870c81116f19d6387538ea19f6019fa1f786f126b5554d5a33cb30e5ef5a4966e25f5c96b14ff558a7d4c446f18e382e5197f50ce22f40890cc0c51068380f00e9a070bc2e955e1603ec9bbc4a7418e54699518c62f750882ba4a2f9a3d2dc149a3a334023b8106c2ef3d0d08cdb8772acd0f7403623173e19cf3b3724fadf95db2381b48f2d9c36b32b46034b528f33fdc946c044e161d0c19e213ae1f3afdd8d93407f6218e76e97dd3b978321a10dad9cc7b029c26720ba",
        "fcfd9081c19d220c316d90d5908150f24a9f812f284ab1c3ae2f91503412c569a2b5f4259306e56d6a6ca9a14d050808c593ca3adf3e4c5c8458be7ac5de026093f3fd45e5dacfd941a60fda105433e605ea6da9dbef6232f4e059d14e806c7ae881984e829bd01a5c23ab5db50fe903fd61329486f99bd80ecb1c9779afc427e347461a6e5d0c2fe7b36f6bc083636ddb01fc01ffba32f4280bfc04797c40f4395cafd49cb204121e20ec60c4fec065a8eff864cab123986a13891cc3651d21926ec233de964159bf162d2c219006cd82d4444d74fd3a3d29726dee0ef50b5a66e77a8bc191025f1421011e01035fbb8dfc5ce3f0ef",
    ],
};

/// window 2^15, 2,500 bytes of synthetic words: one CFDATA block, so a tree of the 2^15 window's size.
const SMALL15: Vector = Vector {
    window: 15,
    len: 2500,
    fnv: 0x3f9b6eca217794f4,
    payloads: &[
        "5b80808d0010419c00000000502300000f45ae60d625e2f2cb5d47ee95b7b2a5add4ff7f13ff86c1c62580f000001a0028221a00548568cace4b83324313834c0c0c8835916ec21db8336d22f514a927493d4eeaf5a45227246de8ff00080000080011cc0c006b23bec7f45211b1dfdfdfdf39c1b0fb47f8dfd983d1b724eae87fc174df8acbf1489364b10c6dee936a5e1fae3e3b69ae659f769d4d77159b22bbd46dd6ed30e73763c177db8ea967489bb6829356f4fc49a8f8d18409a3d4e7ca8e342c2ad469b889179c717621764ca4751f625a6cfe68b3a2dbd04a022259a05784a3adfc6e039404fbccbb1a3154e989fb4b394d937d7f689f3113db80ea21f5739482a52e9be7691e7a346baa1cd5d98f030d831b0bf3d9204846056342049c54f3c9001202d1b6c33e78bf157483702690c736b5cedf3e828f1b883c1d5cde45711737e82d8690145ded14ef752efca859e07d035da94a64b298c458414301689722268f300f4b8eba7ac887b53a3c1346040fe9b4ae6565516ec23d8013b4966470f7f15b3437a094fd28ec1f2b8654fea7a185229314dc613ffcd2b2b4e44a0e7cfd9e901f6ee719edff12598817cde873d4958c",
    ],
};

/// window 2^16, 2,500 bytes of synthetic words: one CFDATA block, so a tree of the 2^16 window's size.
const SMALL16: Vector = Vector {
    window: 16,
    len: 2500,
    fnv: 0x3f9b6eca217794f4,
    payloads: &[
        "5b80808d0010419c00000000502300000f45ae60d625e2f2cb5d47ee95b7b2a5add4ff7f13ff86c1c62580f000001a0028221a00548568cace4b83324313834c0c0c8835916ec21db8336d22f514a927493d4eeaf5a45227246dfeff000100000100821901206d84f7785eca2296fb3bfbfb27f8763f081f3bfb30fa96641dfd2f58eefb71991e49922c9661cd3d52adeb63d5c727cdb56cd3ceb3e9aea253e4977acd7a1da6fca62cf86e7b31f50cc9d3f670728a5e3fc9159f9a106134fa3cd9918645859a0d57f122332e2e848ec9b4ce438c8bed1f4d56d41b7a4960244bf44a7014959f6da092c09f995763866a3d317f29a769b22f0f6d33e662fb507da41e8e32b07465533ccd43ef66cd95833a5b71a061f063a13e7b0469a8004cc880736a9e19804220da56d827ef77820e10ae0472d8c6d6f9dba7f0f10351a763cb9b288ee2a6bde51012a2cb9d82bdae85ff35cbbc0fa00b55694c3693982b082800ed72c404114661e951f70fd9b05687e7c248e0619d96b52c2cca4db807d082b6926ceede7e0be62694921f05fda3c590ca7f349450e492a23b6c879f5af6965cc981af5f1392c3cd3ce3fdff22abf142191d8eba927100a0",
    ],
};

/// window 2^17, 2,500 bytes of synthetic words: one CFDATA block, so a tree of the 2^17 window's size.
const SMALL17: Vector = Vector {
    window: 17,
    len: 2500,
    fnv: 0x3f9b6eca217794f4,
    payloads: &[
        "5b80808d0010419c00000000502300000f45ae60d625e2f2cb5d47ee95b7b2a5add4ff7f13ff86c1c62580f000001a0028221a00548568cace4b83324313834c0c0c8835916ec21db8336d22f514a927493d4eeaf5a45227246dffff000100000100821901206d84f7785eca2296fb3bfbfb27f8763f081f3bfb30fa96641dfd2f58eefb71991e49922c9661cd3d52adeb63d5c727cdb56cd3ceb3e9aea253e4977acd7a1da6fca62cf86e7b31f50cc9d3f670728a5e3fc9159f9a106134fa3cd9918645859a0d57f122332e2e848ec9b4ce438c8bed1f4d56d41b7a4960244bf44a7014959f6da092c09f995763866a3d317f29a769b22f0f6d33e662fb507da41e8e32b07465533ccd43ef66cd95833a5b71a061f063a13e7b0469a8004cc880736a9e19804220da56d827ef77820e10ae0472d8c6d6f9dba7f0f10351a763cb9b288ee2a6bde51012a2cb9d82bdae85ff35cbbc0fa00b55694c3693982b082800ed72c404114661e951f70fd9b05687e7c248e0619d96b52c2cca4db807d082b6926ceede7e0be62694921f05fda3c590ca7f349450e492a23b6c879f5af6965cc981af5f1392c3cd3ce3fdff22abf142191d8eba927100a0",
    ],
};

/// window 2^18, 2,500 bytes of synthetic words: one CFDATA block, so a tree of the 2^18 window's size.
const SMALL18: Vector = Vector {
    window: 18,
    len: 2500,
    fnv: 0x3f9b6eca217794f4,
    payloads: &[
        "5b80808d0010419c00000000502300000f45ae60d625e2f2cb5d47ee95b7b2a5add4ff7f13ff86c1c62580f000001a0028221a00548568cace4b83324313834c0c0c8835916ec21db8336d22f514a927493d4eeaf5a45227246dffff80f000000000c18c001036c27bbc2fe5114bfd1dfdfd13fcbb9f840f9d7d18fd4b328e7e17acf7fdb84c8fa44916cb30e61ea9d6f531eae393e65ab669e7d9f457d129724bbd66bd0ed37ed3167cb73d987a86e4697b38b9452f9f648acf4d88301a7d9eec48c3a2424d86ab7891199717c2c7645a672146c5f68fa62bea0d3d24b092a57a25380aca4f36d049e0cf4cabb143b59e18bf94d3b4d997873619f3b1fda83e520f4719583ab2299ee6a177b3e6ca419dad385030f8b1d09fbd823454002664c039354f0c4021906d2bec13f73b4187085702396c63eb7ced53f8f88128d3b1e5cd14c77153de720889d1654e415ed7c2ff9ae5de87d005aa34269b494c15841480763962820823b0f4a8fb87ec58abc37361a4f0304e4b5a9616e5265c03e841db4936776fbf0573134a498f02fed162c8e5bf1a4a287249511d36c3cf2dfb4b2ee440d7af09c9e1e69ef1fe7f91d578218c8e47ddc9380050",
    ],
};

/// window 2^19, 2,500 bytes of synthetic words: one CFDATA block, so a tree of the 2^19 window's size.
const SMALL19: Vector = Vector {
    window: 19,
    len: 2500,
    fnv: 0x3f9b6eca217794f4,
    payloads: &[
        "5b80808d0010419c00000000502300000f45ae60d625e2f2cb5d47ee95b7b2a5add4ff7f13ff86c1c62580f000001a0028221a00548568cace4b83324313834c0c0c8835916ec21db8336d22f514a927493d4eeaf5a45227246dffffa2fb00000000330240040803f1da94ef2cbd7744f7f7f0f77e4e3eecf611f477c960fa2db03af75f32dd92e2593cc3247b2c5a9bc7a48fd79aabd94e9d6bd3a74567c85df5a6f52e4c9b4d3bf0f9f658eadd9263ed19e4a6bde092153e7f212a683479c223f58bb2350dae0a451a5ce20867935d9d1d1869db879a16a83ff4acc0369692954828e83fe1402b81db3325c63ed5ae620c527ad3fe5f4eda64cc1ff667fac43da06548e91ca6609acbde799a8707cdb62a4075e0e342c3f6c6d27c01089051e7983c0100d54032ad844fb4efb01dde5c05e4208d09f3b14fade3b7a2e0c706374f1c974d51cbc5247a972105455d3bff7b960b1f6a1778d2406caa319910260056e55009da8c88d223eec3b2a3ad1ecf61910ec3842dc1593a946b7059a09b6d0fd904bd2516dc4dfc25cd0a28473f21fbff8a2895c86945a1d8243f77ec0fb9b4032dbf92245f9b27c687ff7956fb85443ae27533e31c4025",
    ],
};

/// window 2^20, 2,500 bytes of synthetic words: one CFDATA block, so a tree of the 2^20 window's size.
const SMALL20: Vector = Vector {
    window: 20,
    len: 2500,
    fnv: 0x3f9b6eca217794f4,
    payloads: &[
        "5b80808d0010419c00000000502300000f45ae60d625e2f2cb5d47ee95b7b2a5add4ff7f13ff86c1c62580f000001a0028221a00548568cace4b83324313834c0c0c8835916ec21db8336d22f514a927493d4eeaf5a45227246dfffff4ff004000004600886061005e1bf23da5978e88fefefefecf0987dd3ec2fece198cbf255647fe0ba6fb525c8b4798248f656b739854f1fa73f5db49732dfab4e86cb9abde14dea569b369873ebf1e0bbddb724c3d43dcb4179cb2a2e74f44c58d264f18a43e5176a66155a148c34bbce18cb20bb36323adfb10d362f5479e15d886521212c905bd271c68e5701ba624d867dad58ca14a4fda5fcb699becf943fe8c9fd807540ca99da3142c73d93b4ff3d0a05956e5a8ce7c1c6818de589acf0041322a1c1327e0a09a4806951089b61df6c3fbaba01c8431813eb6a975fcf6147cd840e6e9e3f2298ab9b8446f3284a0e86ba77faf72e143cd02ef1ae84d552693c224c00a1c0a41bb11317a847d5876d4d54339acd2e1983025784ba7722d2e8b7413ed019ba0b72482bb89dfa4b901a5e84764ff5f31a5f2390d28149ba4e70efde19796a0255772e4ebf384f8703fcf6aff90c847bc6e469ca3a864",
    ],
};

/// window 2^21, 2,500 bytes of synthetic words: one CFDATA block, so a tree of the 2^21 window's size.
const SMALL21: Vector = Vector {
    window: 21,
    len: 2500,
    fnv: 0x3f9b6eca217794f4,
    payloads: &[
        "5b80808d0010419c00000000502300000f45ae60d625e2f2cb5d47ee95b7b2a5add4ff7f13ff86c1c62580f000001a0028221a00548568cace4b83324313834c0c0c8835916ec21db8336d22f514a927493d4eeaf5a45227246dffffffffaeff00200000230044303000af8df91ed24b47c47f7f7f7fe704c3ee1fe17f670c46df92aba3ff05d37d292ec5234c92c732b5b94caa787db9faeda4b9967dda7436dc556f8aef52b459b4c39fdf8f05de6d39a69e216eda0b4e59d1f327a2e24613278c529f283bd3b0aa50a4e1255e70c6d985d93191d67d8869b1faa3cf8a6c4329098964825e138eb4f2b80d5312ec33ed6ac650a527ed2fe5344df6fca17fc64f6c03aa86d4ce510a96b96c9da779e8d0acab7254673e0e340c6f2ccd67802019158e09137050cd24034a0844db0efbe1fd55d00ec298401fdbd43a7efb0a3e6c20f374717914c55cdca2b719425074b553bfd7b9f0a16681f70d74a62a93c9611260050e05a05d88983dc23e2c3beaea211cd6e9f04c18123ca5d3b9969745ba09f6004dd05b92c1ddc46fd2dc8052f4a3b27faf1852f99c86148a4d527387fef04bcbd0922b39f2f579427cb89f67b5ff4864235e37a3ce515432",
    ],
};

/// window 2^20: random 2,000 bytes, zeros, the same bytes again; the second copy matches 1,045,576 bytes back (position slot 41, the last).
const FAR20: Vector = Vector {
    window: 20,
    len: 1047576,
    fnv: 0x21e8e3caea05e685,
    payloads: &[
        "5b80808dff2080c1049000006500462100000000f53f5aa46175d609ac85542aa21d4e70ec704f3a1f2d452191e0ac05453a10048b56760e4e8b879dcb6147b44e3b1c1e80100d00000000005401e5432b78053eb982dff7b07e00800000000022228519fcfd5fc7988cccd87cb69e3515d1c595a4e9a6a0a8f4452ef2db60f239387c7a5a4dead7aef0d8dde7cca126c337746e9f1f8f42e39276f6ed924eb6770480c1e1a92625157fa5aacdf4b46e4f1d095f869051a37228ed3a3a0d6cfd729c997c870a0f869621aef61e5f7923cfc87bcce937fe3e9f138e7f649a322a2d5e521771c9cc9d54775c0c337ff2833fd9efad0f464d9bc8e93cfe2db8aa7627edb89f71d44dd73484ff8dd6ec666689f60d1af34afc5872b3e93ce77ea405f5f4d536272f2df9a190ed70683bdc78c606af1abae366629974cffc39d172f318b3a67e5f6abde86ceccfdc4d0c853289158a826fa7f16cbfd689c3bd3e567b0eacdd42d96cba65eb13afdf64ed7064dff0ad4f7023f5b47da77e68ce56f6e5e9d499f296a92143a334f96a5390ad6a6b7bfa3c7f65f47a5b57770becbb136d8c7c3b7d72117fbe2f3cf3358bf67dad2e73e6762177e983f442d1736c94fed4579f30f75f3cf33603d1293990b7f081fd6264de8494576637b1dada14bd5cbb43dbbae5e7dda67e8d2fd464fe4e8f89994add5db4612dddd29cb795f2eb1326af1970f767d2497d87a5c89d43d3b1ee99b9ff779d74ab5a63fa7833c44b3bbfe0ca2f6e2e537f2c1d7ba266f372b5319dac2b2af019d9c039d0a879f21167dad192d84dfb768f186a0f4f32dbe43de97f7ff0bf71e0791c6f2af5564b17c793e8e5bb11b53917e3c55e714213abcddce93eccf856f97c3d7ddb8b5b6de0fc2c752abb3ee9b934dc8bb57b6d9281e7d9dfb576d7a54ad32cb8dcabd99e4fcf47c33d96fc7d4e9dd28872df913c72fc5dc73c88fa4fb973653e15af541d2fb0d9f5d1991a53cdee49f1d6fb552ad60b165fa15dcbda7b97d9b5b9fdfd96bf2b85bf5bfb6aee9e899be6b6f34f1c7f535611b18aabaf8870514a768eb691136decbc37467d1b6f84d472ae6762c8f7c4cbf0fbf299befa4b98a60c6f7bbc3dbe548ab856cdc91fe93563c7956c9d9a91d6cadff1690dd95a6d5b85d183de7f215575619f5d5d8ef59f74f20d0af18351963c379d9e31dfd46e725fe912fe857ea95eb99ef99d4e1b07c3b5cd4a3c334ee8b1dff177b661b150ecbb162699b967aef872450d6b0b9daa70d2ac7696c69b12b2357fdcde896d1f9a7aa85ec9b4a6a7c35fffee2e7ab39de521fed71d549bedf69d3062ebbddbddfaf93021e818c5da6ddba934ab6c7e138f7ef313e9e9887dc4ad09b7f5981e35fd8ae56ab22ed0453e397e7deb734fc2fc2de65c2a32fed3ec60be50ef991fb76117eaded1e61b964fceada5f3f81ddd06c6fadbb376879fe83f79b4507c4efdaf6fb965aada5c5c73ad45b7d79655761a98c8c8d6fc4a9a98fdf59818ecf58f0d07a3a736ff0dda36be4337e1d738f6eb3fd5dfd4c87cec3fd99d9b8cd3e7ea5de6ec0a13ba233d8652f198b6e04f3dc745ba43e0f2bb607f30756cf0f757c3aae03d73f79d9627efa35526effa17b3ca39f1daeb59972cdfa2a57c2f63eafa6735f889fb675bd4b777e263e7779cff89d69d7cc4c5b0783e99c3af947ffefd6cfb1be3b130f971dfd64a62874edb8273ebaedfb51f2125823ef4df172afcbd6235a94eb79c5efc03bf3817c6aede4453ab85abd7d2a107e6d37467d74df7037fc47d783e3d02756ccb4496fa6c28d50e8efa3fd0c85fffb94ffa38af6149db870bcb9785885fbbe923e55f5df271fa693df65ac392ef13b3cd7c7a2f9ce6cdfdef685cbc4eb246a5a37ec3ca74378573d3bef7be7ec1d655ecf2a47f513f6c99a9d4a91b31751be4cbf2edbdb2e2ef51bf63a497a5cdbd937efbedfc9bb3c79c1d6ce9dc7ff7d2f33dadd1be34aa1ea0f7d6a5ddadbc7902165695f2b114edce2f6d26d3e97fea0d891654f19adab6a968ff39269ed4d5acfe5edd36443767f1853dfb46dd457fec457d49bc94475dbeb765c77fb8ea3e8d4b8b7afce2aebf4bebeead71744dba5277d9cd5ba93273369f2f3e3ca573c5da74dc997f77bb01d3aa79228cf753358d01dde5d7acadaec74ff5ac5b737f8d68dbe5d57caac5cc771f957be8997426e4dccdaff15726ed6f7d4626bf8f73ad30f639742c0c67d7f07cfb57d815a76bbfc5e9cf54eb958c953367f19e35ac2e7dbfb859766f3e9e6e7ed12afe0f28520f98c96f3b03b648cb423674466a874ef9a7717bf3fff747316fcc15e9bfb6694aca77d61fbf718f4707d5ceb9382e4dad83ca89ebf148ba6fa8f1aec0aebcf92a7a16d7d5b573c29aba96cddfceae2fe36e287f2a38823f959d589cbf3a8fcf9b2da6f65bd9ce6eb7af8993b783f673b8b53c8ccb1ee5eb70ec0d562d84af23c6a3aed5dd9d16c7a2f9f49cf97179187eef50ade8e55e7b5c2bd736837ddfc7bd701ecc5f634407f0c03d6163dfef995c42db76ab0f3c6df3a1f531059d3a024cc1b68c2ed0baf23eeb3aee5d99bcf9297c7fcd72bbcccb183cbc1bd3f3ec6c5c7ed549235fbfd072d29997446cf9ead3eafdbd93160365caee26f308176c8a155c6daec063b1fdf959ae4def92891bfae578be663cb7eae2ac675e99d28e3d01c39c73f1d0dd39d2247695f08973d5ea1d470db679affa8f36c3f943edf2e2afb80bde8bfc4197794ffdf94f76a4cdeb8fcac8ae529a130b25d0b1a4fb902c7bf69a3fc912ac48fd541f6ef79abe3abdcbde30162e71cbc93a3b51cb342e167dab78d95c366a18a3b574afe7e69c2a5f7a428253ef70c1bb33469f559fa4736649f0adf9badfeee02943d0a1ef9af09dcc379357eb71fc7c9fcbc2957465fd113778dc557e99cf89a572dab9e36fda07dbd989e7f77a36cbac2c79cca5d330afcb4f067c7360ee11a66b5c7b2ecafb665bb9348b65eeeab1ef2c9e674dabe1b0f63d579e8f97d9fbd654ff1f24de9770d07babc51c9d1be0bf6d5d5d934b4e21d3887bdae8f6fbf52d4fae5a2f37fa4c75fba4d747858d53c33da3b512e6ae15dffd3d56bbfc2f6897b1ea8dbb83dfbde4fb7428d59d6bc3b7b68dd47aed983617b061cde91832effb0527f96c3f699604f583c6a3f8ed5b94ff24296dc7f3937c57bf7869eadb8a7e7fdf74355e9d33641f3cbbce9edcdbc7b7e64d1fbdfae7c6dbff3b5c5f5fa8c3c7bb29e13816dffd17a25525f8a07f63766a810afcbdb7633fb2d77e389bec989abd0fb400fd00000000000000000000000000000000000000000000000000000000a0030000",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000ff01fafe00270006",
    ],
};

/// window 2^21: as FAR20; the match is 2,094,152 bytes back (position slot 49, the last).
const FAR21: Vector = Vector {
    window: 21,
    len: 2096152,
    fnv: 0x453e064b3f45e685,
    payloads: &[
        "5b80808dff2180c1049000006500402100600000ed3f1661589d3a49b5d04a85da9104270ee74fd21f2d452191e0d642221d0882452b3b87a745c34ee5b023daa79d680f004235000000000041052b0e59e12cf0e7157ddffaf720ac00000000080086887f61317fe3d736262d33119fb264e4c53ab13839b5491322748bbcfced3752f6729b5aaa2d3dd3fd1bb5e399a6534dd877b6e6f371d14efcc6b6b35b41c8ef1faa5f2938975967c37da84b13039dd44d63c128623a9496143dafbe4c665a6ffc360ede9dc685fde47f8b86c5f1dc9373b50e53f282b95fe6e663da789f7c3f7fb0d1a7db0d53ffbc2113dfc9967ceb1fce75e585fa525f12228f5713baa7674ad42d5dfc5bc72511fa7d39f5b5694a965081d5bb2cbf97c45d2ec0b67c681dfd439dfec3244b3c68360b26cefd3a88aef8aa382e95797d1ef3323c4e7c9c17ae97a379973aaf1febbd27a5726250f0f07491d5cd3e92f8d167708fb7cf62c67feddafc3a369f797b3df5748c1696e823e4f4b6ad9c6ea7ebc7135bd8cafe368d2f57c63166e34d7426476b12ad53a7ec477ff78bc5adf0f45b77baae36cb48c73053fbd6f3d7f2bfbf5eca68d5c7e531a7ed38527c1e3b3f1b37cb44a9cf5fb5ff6af2c27c6e66d076653092d87b6f9f27931b23ea92b6cd7f56263535d178cf77eed75989a3d8e1b3749eafcf6156a5f8b61f4d613fa4333a6d599cc27cfd6974dbaf396746e55e74f13b71567c5b5addff5429fea96e9f05639776b866ddfbe2adc263ed90ece23e745a46b13aa490fd45fcbe091b23ff042fb284e195d2b2bdf5ae8ebd1b8dd7f8949af6531feeddf77b37fc4e12d29746bc65529931fc49c276766bd6c410f13adcf3b44d2dfeb82e33833d3559d6dd37631bbbfe264d996dad16ba15ddd55ade5bf6e3bd19f55f93da7aa84b1a0f7f662fc9f267795f98c38eb8cc2dd352f1be5b7f2f85b97f985651e7f92b8be351b9f8be187ab5a58b4ed35a2a6e1f88b35eae10319cf0e6dae74ed5db7d4c97adecef94fc151ff966eca87afb0e3e93cfcc3e517c1e7956ac2ea2b72a60eb356c044d1737d8d5b8ee5c9a2bc60da371f053aed4ebda6df87bb94c2f1d353c577ab4375d9e1faa5554a75ee113749af1231a5646bd46e764ee98746ebca9aaac41e7c2efff502afaf0b77e2dc57ace099902fdf8bb14fab73da11bca75f4dabcb7b66c7d5f5fa9f72d4f9ea187c540b06c299e5b9e0d97f5d8bd6e26fc1ebe773bc18219fc836f943569bf3b683c2d8feab38174e5d450a5b9dd8a4efcbbb0c43bf1ce52eb7ea67779b503e7fd16fa6f9c598f50f956375f3e86d7f6c137efe74f86e762bfaae34dd7ce9cafa14dab9ab93f0ca4cdf5a4f662ccb25716d2d1abf98b95b67c19c3e33f75799f9905abb63bb3706c3f9b5dc0fce1d7f3fc66cf3242babd4dd46b637cd73f87f155f9665bdbabfdebf47fe6670e65cff7f17ae2af3cc552b37038d42f59b1834beb5a2bbcfa981a0cd98ebef94e98952b756fb80bf5a411ffa2aa36b2053b3ad43d75e0df77ddeb49d46c54a91c974fd097e98d2667da3cb6d4371b502598882171dd35351f3dbbf1b7e1dfd03a64bfef7dc2f02157332a852d21efa29366eeca35afd738195ac9193114bb9a9f7ad97da4ddb7125dc1af33fcbf9dd75ad8ec3d38f7c934e7dea151a75d9116fca543dfef7f65be7f37d54bc5fceb5d4ed5ab949360a19a36dfac85ebc9ebcfc83761da9ce7751179945666a99f6da90fc4bdebcdb751c52b7362b86d21dada73b44c87eadeb7f8feef6fa40bcea6b1607d5aad084e8715a1c6be587f17eae7eba6f644fff3452363f16df0f8f7d0d44b2385bdfc7f4b0f4ee2a7e8add76b762f986b64d2fe21275fe973c3e1227534b516fdf31353a57ea9877bf3b93675df55a9568f29fb8c7d22b51c9d46d786ed5a1fff8f63ed9215ff7dca171b5ee8d5763fcaedb3326fbcbe677eae9f73ffcc3bcbf3b34478527b1a76ce5893f5b5d026ea975245c8c1d0b23b7fd794a4cf7fd33a124d78db1db167d1cf9ff3ca35d1cfacfe2e7d462c315bf083fd7a2ead3f7375ebfe644eba9f26ddd8f2e20f7c6f9bc32746bcbe70d74fa26f76d5d8790eada3afeb632d546959975f19199dcf39e23d5aea34b93fdc7ee9542e57db65520962bf17b91d4ba5e3f0517d6abe2c59d759f619758f3a2b27dc457c5e2c53caec99977cf15fb5c606d365e3f0bba8c7ca5d33420bc19136cdae1773ed5aabb8883bfce6ccb192c746b8d20eff5367e9dfb74b7b75eb6ee06366e6ec223fb11ae57e877cf66630d6a879987a6646c750c89fb46227fe433e68ceede01b7eca6b96af54af8af8ba1bbc5a586a2ec2a5e8c8bdb33e3c894bd05ac4c5577d5d6dc9ffcfe038d68e550b96d197ebd416f677c9b8c1fc8e61a1bd2866da6f4ae95d3e7f9e0cd863e49a5badae0a52d20be5e66bab6c58315d58d57fd7c82b60d8ba377a4153aa8a7b5c5e5beb15383f63e7d131ce3352e5c89d75cff6fb8d88ef968c03e0bd38fbae1c16b27f8743df7e7b27af86dc6cb7bff5ce4e4277e3e4f92afcd9767d1b959f6a7cddbb5ae226953ef95a1b7cc5f9b573ca6ffb4bfbb7efac69cffeea195c57cdcd1dd1be37f26479e654e9f53d53fedc5f87dd07e492edcb54b1c8b8444bc1d6fb7ff322bb920d2d3bd6c80fbcf4bfb0de6ea9b3dde0b2e70db9b67670fd509cf9b00cad91ceb974aa775e7902ddb99ffdd97b37fc2f75e071e22c39ef47fe094b462761cc9cafe6e421c8d0247569a5d9160ec5d583fde636d29b1893250dc9a361aa559f3ec9039c79e5de78befe8e5fff9cb5e8e36a7d7f555313ebbdbafbf4fd5245d4cbf2b835b3252ebb277523e0a8b937b7ad499bb8a7a451f6f27dc8f3649169e7ee776238714e2dc342f4989eebdf085fbeb862bff85d597fac2712708fe8e45bae441e2f7ffb4770600efbe2e453c9ee980a7dbf4c3b09efb936a5aed702ce175fb1c3ff668dbc61aaf449ff2b6b4ff677f0f77ff5ab7ec0d7355c5bde534eee5530fdbed0733fbf3bebacb4b25e4e7bf3b47334cdffd88d3c2be6689d57ee76f74c8963a5dce7b254dd3352071f3a4c09f38dab789d1d22a6fb79eb75f9ffd02de354bbb6ef8e78c776e811ea0b177b576915e8f4f9f154fe5bbf99d071e3be970236f2d3fd513ce9ebef8e4570da6b7dfb0c2b6747f373fc4baf766369da7abe73cf712fdd9c72e4efdbb5ce9ed95b4896263defb7f2e6c3db7f7a5b57ffa5bfc8baa86009d6c70d1f9a531f77a0bfa3666a7f02fcbaf7635f52cb7e37956b987afd1fa400fa000000000000000000000000000000000000000000000000000000004007",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000000001000040",
        "00000000000000000000000000000000000000000000000000000000ff01fafe00270006",
    ],
};

// ---- single-block vectors copied from wimkit/tests/lzx_vectors (makecab output of synthetic data, window 2^15) ----

/// wimkit `text`.
const WK_TEXT: Vector = Vector {
    window: 15,
    len: 3000,
    fnv: 0xaf08e28a25eb2e62,
    payloads: &[
        "5b80808d001082bb00000300303200000e44045237ed3f415ba3a39aa163899cff7f58ff0020000068a6008cc108b1ce133838b9f694787a225a445d4b2eee128b322493ed9503f70a72e0b768f25df45de167e129dc4fbc53b89938f8ff00040000060068660608750a1afb8cb10168ef6fefef0ee181dc47febb2c855bdcd7e3e0bd7a2fb7b9daf5c23ff7d6737eef7a1c8bc5c0aeeee37addf5f38fdd6361ad79df7ea55fbdaf276ed07099681f519deb05e13f7bad9347a06a5dadcf844c17d05baeea997700b7821d92f1cacf5fe4c200c9354b0d4bc795db1e9feb0964cf790d0207ee79b2e8d5032fc1d3dc1f7b99015ab9f5508a5665d74b6dc65457515d0c0d74c13ecb2a325c33b6f2addcfb86d240311beac12aa31fcb9ac01fa90bd6d3a5a6609e221c64c9379419640dff8f9010db51b50b29219450b663fb1892fd37d6e8fa03c6a6607103e9661602289ebac867176a068db6d84eaca36dfdb1f6a8259280026010b3396073deeb0e57c35a326a64c9b02a7c5133b114fabe3e2e776121030c3fc62b6febb31cef6c5cbd1ad16e292066f8e514c154f5e55cd4de42c2bd36d7d719cabb0b6de7c66729844d811e4db7452aef4511e7d68e4cf888aefec88364a58839d48d0abd50d29089c49d19598f8894a416b02913e5138c2dbe05592ed3a4f154bbd67c7d245ce4a1f46a4edbcb0709c16a8037d9382b352b5e0d492a661251535ea01c1abea8f74486ccb04d30d7c6abf30d168324996f1e02296765e2e229da5dccf645e63c034b6378f88f576c9abd1e166a044eaa4fa1f9572322ea4ad0d94c52ecb94fe9b50ccf70e0abde04071ace4a3ca2c10427570204baadefcdb074c3b05a8eaf88b78cc08b",
    ],
};

/// wimkit `zeros`.
const WK_ZEROS: Vector = Vector {
    window: 15,
    len: 32768,
    fnv: 0x8f6955bf94ec2325,
    payloads: &[
        "5b80808d0810020000000000000002000d01dff7e87d008000000000000043cc9f95f77d88c70000000000000c001fc4dd7f7c9f3f6bffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff80ff",
    ],
};

/// wimkit `aligned`.
const WK_ALIGNED: Vector = Vector {
    window: 15,
    len: 12000,
    fnv: 0x2b96193007cf1e22,
    payloads: &[
        "5b80808d022000ee200800030200302200000000310d64ac8eba94a6cbd32abb2f491a08a1c5c4de73687b0ac21b35596cfb2ca3ca032576f8d643f0e1ba9b52d3562aa973c803104378ee463fd090514957454e2a5cf46716123b58009204006377403425004c048948ca13322e8f442a92c445484d8ed489fc88b9fd1dbe13e844d189a213d4265249452aa948c3170008000000000000c40c5b399f95f77dbdc8b32ff4c2de766597e0bf6def58b21f3f655bdfd43eeff66e07ffe267997b062d617fb59073cedffbd18df1e7fe2c5fa6cdb97a5c3bd72f2da0b17bca4fcc0b3f9b7375d78fba2723cd7b7d75cf07d8b72ef2effecea9db7bce5ddb9acb61b4e6c77c7d8dfbbfd61c7f9ff39c1bb9cfbff3ab273f9177c2c1f2f5bfbed1d517766df65e5d968b3bea9f6ec3b236e67df817c6f3166d65b8f90fbcf523ef66de7fcc1772dbd7ddb4ec04ba79dd179efd432f2fa12e4ebebf4734f65896bf1bc74333ef4c19b3f7bcc63debdf6edaedb865a7dfb4037ded171d8a9f4f05cda21f7aaa7f6eeaae2cd67e6fa7b5f896762dba534ea7636ed5822eb42f0cbc5d9fefeff8f07d1db7fdfe67382e1dd93dd7bdfe535ff712e0dab9f41efed35ea216a0ff31ea1e34e326ee657f59e6f4da745e1beb977b6b021f5bfbd86ddc78bb9ef82137f4dd5aa745fcf5161fc5f3cc82ddf99b5779feef7cca1bf8e3471fa98f76f837fdef877dad1f9e777de7e6d9f31e9d49eb307a3aebdf7f7efc4987c590eed87e6f97579e7316b27f6da79f64dfccfb774b8367e6acff792b0bc09b6d77f6fee766d0bddadc12825807071fae2f7fe7772e54780223bb772f6d818fc36ff2b33f74bb4f77ecebdb11b190003861811d2006f7935e7b0b4fac2ddbd93539ed395fbf73d33bdb302112e87008f54c5a78c38fbafdec2bc4328050a30be6e27c354f4e0f0b6ae45fbe5f27c9aef3db9e7ee7bffc59c60dda10c8087602d01b7e97ed2fffe3ff2e76893820e30e5488452280032e989d3b339f35fcd6f7b167a0506fd0a2128999418495e13614f0ed57761f9eaa7537d8b56acef9ee932d7db1f5dc591c30080a4d153e665726ed9bf834a138a10eb0a165d4f5621cbbd3eee1c1b6dbbf396dbffab5affd2113108436c0048422248e4190c29531b89270d39b759b4b81a8b0000aec9b46c70a9950531e4610a0421baceecbbb3dd78ff2c861b7208afa18282310847d6c09062cab4ca7ce493f6d3b47c2ba6fcb8a0da78600722aa6020fd8421622999ba38136001c02038754540c610b40d6082008083a01d180c08a4d84509ebf1e8163140a2ac186c2689f35386904822760284450a15c4241833b06ca8e8cc640028053857c0d3745892521945710943121174c050f0ca529202100038937553603178fbdb35ef890deca0ac4112b61c826726cc306542aca849d108a50802905a6d80c187720c80aa864baa1336ca08ef6a1a0fc52114020e898447b841d351916028cf000f9ac0c12ccb15d0855cd3c96d9a00b40660d30c12e91051546456230682ab02163a903341e1498d133c26193c9e06dd8a20813a221842c00684888aa627d9c0822b2a4127148f2554d1114c91cae1106b1291bf3e38d1202e6a881e25c012904b2a21fce061c62a00c155b3a200f3b6b1a23183201290c03c61d88d11026422e53a452b2c8c3561c001f55073643040e91c1378a3c468d22a450467c8140073a11c06c4e0e7671e51905b141a86246fe518610834395a0b93c60415287c13593036163e2ac61002a55222225ac7803909b148622ac04406464f12c568610851b234709e20602440d80e50c194a6e366645054eeae5867e5c7234438e529477482b0f12984b8aa9312ccc351a0a57889021690c4f0a204c150e26068c0740ca306c9c06ce60a5c8c004a3c458dddbb85388d2a23e488c8ada8bc0ec30b0824ef4a4661c764c80388f0298284123a100fe3836c0090784f270ec1036a8c1129a8033a226a8820390911a6ca10240e4c764b9231a43814931814af9412a8795a06250c809a8c54d712344c82573d715069225282309e4c00a3fb1880c991344603dac807a3033018ab93863afa88c1d8c547001da8099ff1165801dea0e5883931aba62247e3252f2e1a89c4d8870252663861fdc8f9822a7f285ff9a140c15a6a64348f25052642486048a58101892044fb040e67c57761858a04619a8419c5310520f24041416e81f6cf4748693248f368e416cc23b759384958c0fdd52ae2086b27375bbd0340878536aa8840b31a54e6c200c355307c930c844e94128143898105cc74daa32529c025f8589a1401124b21a024182381a1113271881813170c63689214ba310c0f152f3078814cf15c8f0339cec41f0c112c822a6a82d568b4c0f0ea480414a005359713d040c8201e96c43436304e72538033f481d8161d35c541913e4b800303875fa100a25806fc08c46d41c603008c7903220e1349047f363b5305270956151484638d2ce069ba9ac07ac9c21b13215930c872a654461cb6c14e4917056a12a95d1d9106e042504934d0f2b40196004111112949c9c9d6c1c101c0ac595d58a461101802f9d71b926100b23010127c237d2cc84b088310080382bb0a61003912a156284289518c85ee400530148e4a404845356943175e5443dc4a6091a62309800aefc617d3032b1e160fd45724395eb64c05462711180b610c08c87480ca84a149090582c1c453892e291646086a8ca64716354a9100728a3e0943c2456049b09819d73475323a0712b1173d20c298e520420ee10487091f640cd62803ea05033273710498380c232dae25d666489c9878d4c60044143c08858c6213294248a049252138412bf82a16a8f95c689d0a026173cc50652e4a3b1293a5061846fa7029262a830d41c1ad85306471fc5810932cc3027e4c22b4545c26208032468340e2783ab41522e9fd3158d4a9fa03406a89e1691e079310904115d86cc0c553b6e23a49d46302a219df1c90302eabf8896018d46413a74509106e80c9d4a1b9c7a8cce819aee8d95b2e9097d0a6804acfacc885099749831a5409d54e4c80e076630f02a8f341501c11c8c01ff34922b810b8ec60ed2624e45819cdee9ec6551d97a61d15067c41021c44f4e651e168190544720ad20c33a78502128c8c86381b3a8f74c23b2caa15363bc11054e04088386eab89c42139d5046a6062811539007304634cad49432ed6768134c1950549c473136f8261203aa3a565c011da540cc",
    ],
};

/// wimkit `near`.
const WK_NEAR: Vector = Vector {
    window: 15,
    len: 4000,
    fnv: 0xe76ec32fb9ed5633,
    payloads: &[
        "5b80808d002002fa000800040600263100000000f05a10dc9ba131c32db6bb7e9ab5ed9c8eb4d35759e633bc7126d21bae1830d8ddad43fb41e82bdba5293a3936bce690e2dc1d6eae89a4929750d8687adbc03a00404c010100004cc010fcb6b42d3221ad5324eedfdfe4df00080000000000000800ff7ff0ffb4ac9ee851fe19fc670f7833f19facdcf83d9caa762cda7f4fec4a492dec883adb4b93feb29bc592f7dd5f12e4ff2cff3d3b771df3fbc01d695d9f4075d2e5e5316997e6b968fc64c69d5af4d8f2afe2a9574d83687854c7b636ade97670045b67d7144556017d9e64d82f9b376cdb4510695e8e53cb7005b358ffe8cad2c3b427b11e88d929668f043a3ab73c75bfe0c80660ff5a878494da1d1ddc75766c829c8feb10195ab6228c96a56d59a1d640193aab6e15fcd1e5424585914d9479c8d816c61914c5ef5298421a241e85a48ea5babd4e7ed307191a6677e2a341aa0bdadffd50f4318002355e7c794247423ab3d8bfc61a04166e3f797df050c3711d5a8298e39a6ecefb3beb8f945447719dddf9551ce1a7313929a78561a21ba75417aa41f7e0a38f599ebcfe03babfb56390141e5367d0704649f50ace8bb3310b21ff49a680f0315e297c113ed323792c59f43df9a873170b9d51759c81a5514fcb2b2ce6eda0691243a03bc4af34922b07739b10eb7658361b2638e5ae62a03ec7ec7622dd8579148ece27d8f5cffb4bcea2d36971c3280e1a6b7cde87f4c258bbb9dfc0450223152c4661c920dbe15b2b99df904a5b69de0a64adb1cc8740493ac0b6f8a556d15dd378360c4de7143bd75793691912970205583788fcd4e84136c8608060d3825f82dfb2a88361f04e35d13dbc7e03101917c77b08778dd03f9ae6d135366784bc4a965947d60a25e826e9bc6ca949402ecbe95f36e199e30b092d9d55f508709d5c770f6a719c6001699f27cb3c49a7ae3129c7faddb64c1778368bb44a94d1267c0712a1d8e67fd1194e5d790db6a02bfd41cb293c06a493bb6d92a7e820ba47b21ad6f3785d40431b8f91c4f8ae79ca873e6c3cec52a35dda4b1bdc1444300944dd3ad79f382e0f45b56cd9786ab51dd6480dae5673a9368c1ed5280d175a6cee20adce62381ce24d58b994177055961867a45c5e877a83cc47bb4d85b0748758a0bcb50b361da0cb5a78ae47a876c284d5101985e4aa13304681ad0cb6e0c9d69ab5da1d9eb0e3c80d944a9c7aa562b12f62bde978ab34e2084995ae86e80d876f112cf12221d22ea73ea91807a5b96c65bd13efd4d525ed78b1003ee171761b7dc7522284d56e35f0648dd1590ee520e45996ad2c08dda3e5260a24bd7b1ab08ec3173bd46ae49d5594481bf6d6a0da91302697e04f7e40a98733d9629ea451189cdc74aaf81ccb70189d6ed71ecb577a3a48ac64188ba350d958add1c23b2f47ea04b4966e313ba866a2c6871d8f540e3461c3d80fbd313d9787e15b3652e24c6dc2ee782fc998eeda535d8e5262eafa9601401937de54ded3602a25f19f8ba1bdb4c8f5618605ad1a868b55133927cdec98b8e33881f01a3e9cbfd2fca60cbbf3780c81530a91afa37e91e15c65aef10064",
    ],
};

/// wimkit `far`.
const WK_FAR: Vector = Vector {
    window: 15,
    len: 32768,
    fnv: 0x69beccbad70117e9,
    payloads: &[
        "5b80808d082000000040008200002302004000004b496025365860ac0d428a01a220e7c4486a2e6fc636d6a2823a4495090445ca44885094320a0138ad881a058228aedab4a0b51d52ad422298a857d91853b515a0e565542a7200400000006006004004d291fb35afe16cdf00c400000000000062065906dff7ad7f0bb96d9caeecd8df536cca61f84d8b4fc669b7bd6d914f63b6b4872f26cdd21f381ae81761757a2c79d7b97399e7bd02addedfe4363253853fca38636bf1b83b964cfad5d036f592582914bdf6a5be6e33d40afdde29c72e71cbf2d707d7d739ca5b95e5096c248f7dd9d7d172e0b8af1e77a99b9b51d4dea52c9642ce266d534d7dd236be1ba9ebbfd56bfd694c9788f90a83f745bf9e35c9cfe6dee8e6b7c7c350e32191167b1b60e87eef0c743ee93fb0ee28aeef587dfdfca72a162b98f8f83fa7762313bf56f688dfb1af4d76ef6e0f8ea5f97be74aa6332bee6bb9a753ee469581abb26fbf921fc7a7a517933d4e2d44d67f1963e657d4b8133997b5c3ddf0aace824737d6fcc5c52c9877ace9cbd07ca6dce72fd1b45e1d25088556573ae3fe9a24c949929224244949929224244949929224244949929224244949929224244949929224244949929224244949927f24d4fe003a",
    ],
};

/// wimkit `tiny`.
const WK_TINY: Vector = Vector {
    window: 15,
    len: 3,
    fnv: 0xe71fa2190541574b,
    payloads: &["0030300001000000010000000100000061626300"],
};

/// wimkit `one`.
const WK_ONE: Vector = Vector {
    window: 15,
    len: 1,
    fnv: 0xaf64174c860250cd,
    payloads: &["003010000100000001000000010000005a00"],
};

/// wimkit `random`.
const WK_RANDOM: Vector = Vector {
    window: 15,
    len: 1001,
    fnv: 0x65a7d30fa27a3755,
    payloads: &[
        "5b80808d0030903ed3000000700000003c000000121d66b9db4f62620d4bdd460107f9fed10d6b69a2d39f6cb4d9a86a2a85ee829abe968b544aafd073e8228ca52d5824ba1fa927ee938806f6476f93cbbe8b3b3adf2702284cda43a6837125b9b79adce66c55a57fd51b7fb0edcbaa495758e149f634572e4c7b72ff94e049159e58dfad6d881d2f91ef913c45d3e97a49ed2d1f7ed3c03e432914d491883092d829e368995ac5d6c09df3f2c7a086388be1d814ec1d7631287de37ff580120660a7a16e68e2d74a59bd5c28ea4abb5916cd9881ba2ab0ddf30f955735e1274b2c68d2175339896555e7863826e8beb7e14926bc6012a81c9d77e4b4cbc3a73834042cbbd17715feabb22778f494c829e4ec3a1f55ec95c51d4c86ef2f3dcaa6711468b35bb3b1ed53b7f842cb631288184f8c0111d0afb06c27345ed869c76bda303e556806960a468eb1ee2470d2aa740ad4ba0dd82db5819fa75b3e5dd86167f066fb7088fc2d7cce0bd276d14169f1b5caa3c01a49ad554d953dda31335e11eb98fcec511b2fec10bc483a9f979c86e72612a3af3a6fdfc9b75c24fe123cd0ba8bb054782be78eec7da6e7f20c1b2c39a0612dae37d218abc51192dcabd29af5f9701e16642d5bf90646f5e1d8beda42efe7d73179b0f68a77b29fe338f96a349992c542fed94ad00f7fdd85335e899ccdfc184e39e174ff8599c02aef87360e2370bf1631c3530950aa17f654d130ddf1f9681dad3b88a1a61d6fca0956f61b4e6184a734c4703b801d194b75f1c79d123440b70e982a0a949624dbbf3da2f5d4bd8c1041b296ff59325e9dcd954776ea07173494cf53d0065c5674471433326bdc50678f67bfed92405b049395a7fe2fc966ac77b8fa8bb4c77daedab3a16bcc1748c555bae29de29f8a9701cae0cd9ad2a436ef2b17d5553012a1b0f3e337b0c5eb42cd84f8a603a7636f4d0ae97de47a4aeb3400a344a3ee8c6501abf130cd3db1f52d9bf8a1abb05da4b12fbba4c31acfe37e1096705459641105b2c4ecdcda13f7afd9db259413f04e63104ddaf008ac350531e7f322c911bef3e2530395f18860891598cc742795849c8597b9239e58fb013d8e63c3970c830513970eb0db8948f427282c0444c35f956692d714334b4aaa0b8459f019cc79721b87a5e5f18dc628e782ddfdc2f3f6848c35cd7b1ffe3d3774c06c61a9c9b872d41c60ec8a0cf35e2d9e7915f99c62a2ce793210bbe8eae24e3b35ce9e7c583c144dd67dfe7fe6ccd27596054237bb270355a08b5d826ae173ec4cf0505c700ab512a050a55eb8abadfecc85f33b194b05c2aca45f43d46ebacb497d17e219128f64561dd72081329532b54d66209346acb7f11218a342bffbd1c32e4c856b8d783a909bed3d599b6508e715f25f4250ce2c058fe01bc90e0ef553ba4500",
    ],
};

/// wimkit `randeven`.
const WK_RANDEVEN: Vector = Vector {
    window: 15,
    len: 600,
    fnv: 0x2adfff1d23416d72,
    payloads: &[
        "5b80808d003080250100000001000000010000002ba85dd360c037d9f5bc3d12830002d016287eedbb9f79cece00b31a002fd43a2a361691d5e1b478851a1200ca02a96704d3b856f978ace018e94c3b8a48a43cfebdb7943112e4cd400d1402ad91a961337326624a1d9ec478e5de4c5e2b5a3d7e35d896cdcade0efc90dcd086261af67a0060c7060667b1c7ec0205d24f0c758295104d0081bb7493980222ad37135eb171fd3f85aa1edfdcf5501d402dd31be2d5f87322b09337dc201eaf783fadd2b0bf96802082dc858ff8604eff3cc66976ee28be8bce7d8faf1dc73141b4008850e1c2432d04b9ddb8eec94f68f5fe9517d737e7935492b4e589965e5f0e23b967cf1a4106abcc1d30ce24d7d1cf93d99c88bea792b9eade545c23f02ac6309ccf82363002ed2e7ecd9108a094429c6bddfa55b4e1759c45d68c069dfa533c6b5ff1aec97a42f739692e0e6007c73284b22594c7d701c1214214d61f272d625def1519c4c4233e84db9dced084d56d5cf3001298ccd571a970ea2c2c0acdb8aa58e510d93a071d98fcd7e0a863e5652c798368df1868c41738069f7dfaab578970592bc03266a9ada2d4dba1fa6e312a1aa72d541432d1a27360c8ca4f3e5634116a013106b9fdfba68b5871a2e9ea8fb063faaf16abb181f8f13fcb61fecfe112102be40e782fbae1f4efd1b4cda89312b067a7784d7bee9eb19c388864d8ca4b424190a01958222a0838798792826e18850cf6918d481f409776c91de7892595f8daef16178f6b59beca2173b191589bda8053b9e5304db39b663676fffc2cc62b8fb8c6e8eecd470e3d81d1a1ed8872a85c7548cd4bb1d0b60337ed264715b8d2f8a20a048b80",
    ],
};

/// wimkit `tail`.
const WK_TAIL: Vector = Vector {
    window: 15,
    len: 64,
    fnv: 0xa882c5f456af448d,
    payloads: &[
        "5b80808d003000041800000006000000010000006162636465666768616263646566676861626364656667686162636465666768616263e88700000061e88d00000067e89300000065e89900000063e864000000",
    ],
};

/// wimkit `odd_then_aligned`.
const WK_ODD_THEN_ALIGNED: Vector = Vector {
    window: 15,
    len: 17501,
    fnv: 0x7b6d57d29ff1ecf3,
    payloads: &[
        "5b80808d013070554f0100006600000047010000fff4e332653b77a6b4b8ccdfdba17163ba08035d90d57ef428854769c3a4f5f3c40be35a1eda76557e342fa437bd70edf1d40e5812919ae9e87d6fa09b147b52d5fbce462e01e48f59d8b22c109073e0c1d72fd2f5f210e5857a64d57bd77116c97efc6dacea984bde5bafec7e515234c0c7c0445430b8df97337f807c25af37394ac647b1cc6a81a4777d5e993ae5df875e182545836ad0b85f1617b6360eacbc19834d55de322a44e375fa788105dbad5290eee223feaf7eb883154042656deba18af6af5ac93d5656ed3733608820cb5c7e1640484d7481f41def34818b735e9b35bbd87605b372893f8de40d48a579343c157a2a2e185bcd3c20a72b5ab5adbfdc13e86bc0832f35c175a1c21d624e922164a6017992a2f9391db478aa2c6fc5d577f671d1a52610cd6683b5dd50e32f857bdc0406dbef316a60719f51cf3d657a5e1bc11112efd3bad9a21f6167d0c0c0d1366dadead92d2961f7da2997af5722416f9156c22137e1451538829dad002adeca7346b8f9a6cd965e60097b5c5325970a1a7aac55f29823f53817ed11a61c1bb14daa3ce752ae7abd68c873dd11dbd8039453c823bd39ea5957f84c956aedff0235b06e3bea24822d2c4178ca499c7d7337bb0f22501b125bcdfdb4d004f502d76130478c268829c5e24981bab2c1fd713b8978eb63961411d2ff1d5b2b8c9d460a02bf73be31e49fc3ba874606a0d117d796fb16ad0268939ed47ece990a486769ffcd8869772dd1086a8106fc93707a45b8913be8b884fb6856cfc105c87a53b4fd6962e1b27c73e73368924bf253b5bcc932f1cb0fe35f6a5c09cb261cab2224d68b9add3a489f99ec3381ac13f1de73a0d5d10e5efad7dbbe2385b56054ecf1612dc81567096b566eda6cd84fc20ea41572726800437df25516876bebecc853764483409238f0568f56ea85ff3f5d8600026d934a3667e9f7d968fe16eccf82eeca6418124c45d1299f946c7ae0e2503a7c5a45954aaef67e65c12737cb19b69fb703533fbe83ff13ab0246181bb63b99d9d1383af76952c1b12a9ea801be276302f7aa7105c2182575ccc9316bf180f710692290b6b13698b53b1cc007d50d11a3d9d6009a1a5337f289ae1e45ab552b19bbbceffe9ed8db6a8b57d755769f8193418d45f4a2ea211cd2ad3523fbf30ded5fbfaf48487163c8b3084561bb178bc9c788978b7314bceb3f7ed07dfa927684ece1280bc63907c54ae662a6baac083d027f4ed8a408df5667d946cabf6a3cd5fbdbb3c031689f5ce9ab87998c95cee88b2bc2524f006255e375ef8263b339d82465a6dea0360382280e0bb4480cb7c2f9424b7289321de14b0c241efea54486fe375bdd2ddb0b319fc7456f08479ac2e57c42af6dd8e8f136553b16a87835d622092936ee8f8f61e58d9041e17f50e0e793fd8211289c7e3d088ee07864e5c028936961fb8a6809931a41a2eeedaf15973ed6628e5b0f7ff8dc74f787a12a3da78d71d46e046d214125b20b45c791588c3524c7fca91bedff8b45d0ec66de4538ae9b0a5d3476a2866539f4ff46cca25f30402a734b97bfe9cb59e5c1edd8cf73b03e78e0545b83fb9330d334a23aeaa8e680030a775cee4f5509ae1c6cf0d3f04ab298119af4bd3868ee23fb13b329fe113ec8d9664071c8e2aba2151dfe4a46334fe206401a47d49acc596dd10d56fa67d1f4fa501d40ed289939c636db2b0e256dcdd87ca41a68e220efa214226934a291fc836dca5456e02aec45f15d6fe0d665d19e886a2d8cf8445db114c85b4378d65b8df41fa49bc2b732ab845e0d53ff8e67719a4478d7958e1ab409d923c1a3f8862f1ff429538696840f28b5fe0059400669eb0af4e26f589ec02a2cba43d950f7822521da17e421598a163a387e9ad3279eb39598453ffa62f0b19a1764d334269e3d7faf7f94af293484c6b6677b9f41272abb5d98bdcadd5ad5f933ba49fe899ba1e5a1224e986d24ab2f6e51b4fdcd1d88563a72a0228817cd2305def3069b90882ba899ca349d74c34f58d4fd444298053d286ca258da3ed3ef866789a2d1962929bb7cc0db303a04fd6d8a0ecb18afd9481e1d7ac64ce81d35adefc32ba6c5bdb7d262e7e69e8ea511a4099fedc87b3c50151fe0c4552de4cd720c59fa8f347daee6e5f9ab6089e063f6ea68ffca13662c04078ba86d25618fce56036606fc9fe4ee9aad84ed43eccc5ac4215a94918fb3e37035cb0de7ca54b86679c783355c33e21cbac8bdd40123c8308257a10beebfabf09486ac8c58f329d472757df6ec72bb01dad04953564039c6424d669abd2853206230c32c43441838a8c96c58877a71e2c3f209d925fba41e1b945d5533c4d4985521c9dec31f7d2ad219c9736521fb562e88747ea42c02cfc384fe55876c25ef26b137bb105c5141a7bf0b5ebe4151f7d4e902590dab4a72f476c0b2f2f93fbf8d3984db62d48c15e112ab33cab16c5a6b6d2c839651759e64c01b83ad42199d43102955f15e2540366a2007c149431aac6c691479f57aedcdbc88e2ee1fab24fe8d9d42f5d214585f20e3f5dbe1cfcd4f3f3223ec6f52f5e5c17ee4ee69eeea770a58baa50852f6158a6b134f51070c0c3cfeca2897f44e652776a4e5f6d98866dfd3d53bd8d6b10e02307a5772e46f9bbd461e654558910546e7380ca06595836285aaed1a992203dfab422a1b5d8db419813adb5277577e774ab9993e89aa85ede752f5a792e1ac795382ff246aff0fa82734c29548358611163fc5a83e5f26d670e48956b986c129a1531065045d63c3b12552e6c4c6d66cc3e1c7b67b4c1d779979e3ff07a8fa450ccc93b6223e6ac09624c31de2a026e0cab8d94039082228d929397a74e00f270d07c1f0bd3cdbf94f4b4d129b5b2dc5a3dc321f6f2cec3fa80cc4a0f6c5b8261b1ad3eaccec6dc553b0279ee691a574c4640a2a155035157f39bd4788f1ad9aae1dff7b48e9da7c1b6b8b97bbd84543a8699939240bb303d5c95a491ffaa5db3f2a7e7e28c9d8761e96b0d713c9c58cc403162493f6206023d4d47db5785a41465788c86425210cd447cd35e5fbdca69249bbc45ba93284e07163bb4205832539bd5532f5946b94b6961c8a2a0844e98a54beef73bba2c785b93fdcbd37d7de93731d95d3b06f683b9dd3acd985b3ae233c597fd3c5288289c4a0b61ea70fc4c99218c8f40ee5dfdc722c75eb0de34bd519c24b745f7d0c64a9be235eece42f55327ea353498552102d5dbc57368a1a1902322b4e2057bc8f81d0fa759f0c78af6b86fee5f7071750e89f59169961726610e1f758a16fec82641013595840f54e546ab1a4b1238813b92a241fce21ab355a08888a7a7df4b46ab54605ae3900aa066195880f91fbd2b936f56a6c801efdf9ddb4dd43392a9daaf66c6e3badf03c98a28188a809ca04fffca5f00c37213705995548935ae8b63d0d5b8e94551d7c23674d9c15434d21a4b20ba846fe0e5a967442c4039a84763a30ed5d54e9dfe0bfe6d1bdeef7daa2c090ff8bb18d3cdec3a654482ab05855ba99f9d211218fe38459e5e3caddcbfe6bd05990e69c033ca56761cca254bcccd57e58e564b583fa89f6620443ac76aebca9f1b07de3bbec54ee4349003d0653a318e08fe55d159fe7f61f1bee1e3529cc53a0e20e1abd64e775d1b7df258f613ba06bc72bd09c4ab692f41d66e95fe8b3063c1e30f85f1f7733e30dd5c2b06eb64ccf86cfc871720d00b90441c74d6288f99f5d7c37fb921c5f51437bcec0f32c55e6c369fcea8f067946c8186e550f6466a097898ee837ed33f35269ff1767b4f388779023611ab63573608297d1685f8318c2f0b47f8603e5a231360e0d43675e8b99ddf72d8a386c19c419fb18e5908addd9496316f676af34d87cb3fbfe5dcec921e82ea658a2560fed725082fc10b1c9d12c5107ff5ec78340d0a73810ad7b1808488224fb0d2a2dd2284f6728f731b3a43037a81ad2666661cda01bf2709c524596a9ffec90224b6cd1b01fde5c43734aeece53beebc5b6320957fe1bbe6b4ed16a5c90a2447542b2062b0398581de1bafecc6064c01a49ab1d843904ae1fe5a35c532e95415ae89c5f786ace03f8d5ecf7ea25836a9ef9c5a0df22255aefedb40347313e9f0b1723734facf7750c28d972e0fb9401899d772b2013f4d71540fbf8eef11475bfa63fdb68218bc591b07807663b0e9d130dba56fe62eb40c7b570d201c690dcad6de72f7a21030cbf47c24d343c6955742185b9336982ab3f240c2a380929ec0e4413063f05d761cec5aedd02561e42e4b2d0eb767f3031b365c7984b1058bc1b04bcfa6e247ddef600354f88e2a57c9a9694857efd6dea5c5098b4f13594650a84d9a0bed66f986ed14e3a7e36741ad0a7c91f0539b2ed73be7715e4cf55ff149c6393e97325aa7011f1389cac0635bdbc6550c18d77532e865d54db3614a171245169a553162a339717de999bd0e599ad63b16c503234c68041098ec3496459f49bbbaccfbb31ee3bb8c72f5b4c419b53b8dabcda5ea773841bcbb4cd6a6004e43a20b43d8bd7dbd5ca891444f263fd845f626a8370c56d6ae43307abf2acaacd253276f7fe33303e48bd02ae3960f51a4de22fa4e2a6ec0b94d93db7566283865586aa548d5e264d27fbaff29953bcec7cf2c1932c61283e22550f491097c7e7c1b709acaf70f6d961dad5678b528bd2e429d9aac50f58db863e36b79866aec8625b4958dd81d6bceef32a65867698a47c202f4025c8b6bab92c685b65e570022f0b23af8ea8ffcec5dd674403d61c3b3c6f7baec5a379b3b2b95e8bef2d446b215f4f083afea9e5de32445c798c4f6e1dae754a1cb9d89e6a7bd0a1af5664dd2fee84bd5a9a0cdb3288790661ae69141674d56ea3220d54d80b77f41d77062f51517c2666956086b978bf983254a208205a5270d1f64eacf40109ddafa964398020ee99d507ddc06999cc6c6497321f32f7a6aa1f4cd57eb7f43fb2e003b4d4b3f3926f1f08bb603c8458d9708f513244e58873043dd8a2187dd0cd259f2fd6e3611f01bdaf323f2ad11d38ce54371a4fbaaf24f8e190f110337685f8930e1907024fa626157a332a17d2dff4fd1bae4b0ed513744f354196b0e832d1f787741870d8b6d251ca1635ef2f285da337c62e7ab09aefa0006ca38ade2c27e5d3bf0d41748a3a7d5cbf41f1ec6a7e5ec23af396fa10e2eb27492e590fcc72732ad2de0ed978d6af670649b5c0fdd146f3e28ffa69cdc44ae3b030b735682bbac486846ec0da1dff22c343d26539ce720497fc3eb6290ed36c7aa03a065ac9d1d9b1f7fbe2078787c7cf27e19176ecfb2b3032f99a7d379ffa7d767a3cf9c5d1a12d2e4bf5578d5d8c00ed79fe0da3f8a18528c3cb1fb8c5c493ab118d9d96d254d121f6b222a69aaa308f3462556c829f6ed7360269085e04933795b39fb5eb2a75c895d1c04b55593602a876a6beb15bc335e8f7b29f82f155109f645599365af21dc00a8af3a7d2ea406df358129d0e5c3d726253f648c3b130c65919bac91e1e150f15d716a84b25401d8fc3df5df012e56bfba284c9b1808fa34a4291bcacd3aa19aaff2d6ffdbdfb4e03409e0a39bc256c7af9c21df59924ceef2895283ee8d477815ab016208c69980726c6bb2132f50d96ae275cc5d3e8df00233f250a3589c1524016b3ec69809553cdcf8ae04c4ee6091b2b9d5b08d26d358c06cb4a93c48fd40ad75e992c3bdb9f8d328daee3288e8a9747f9ed10da1146ba633134d87a78c10f6c305eae8f03a3be67dcc3cd7a9ed07bf387b4c1f963eb05cd7001dea614cfa74c4175c576a416b8e49157e43cae951da661e8f526fadcc5bca0ea7c3dfdb82af0a9154be857b2d424c2a1ff67558fd7d89dc2835a6fd152a9d8258a39c932f0cf7f7517dcb42e699c87dbf6f22c7800025378428c5a81040c31ebe09211f75261dccf014a5241cfc6fa3ba2d6cb06f09b9d430db452a6345bc374573f6cbda61fd85ae12bcba55e1a31fbd90ac9f2ff1c915bb9ccf0f63911a6f8c538743d46808a4d9076b5106f0f45517587bff586fc47f820c9cc2b6ba3f1af0476bf2f89fd0be1e424a83c581d4d774d4445c5dbb3d95118a57dfb228bbdd0ebf0e54cc70d734fb72c3ddf73bd62a33939f21b58ba5da07b579c1fb6412195529f7f4a5929d9cde0860cb317669c0e125f5faf5489ec1c20d8c150803c3635127a25e295c85794372bad6e9c9113f0aeae243927979dfde01f8344d7f414e801796fccd56302dc9513b7c95bb5de81e71cd9712a5c897a91257cb413e2d3e5f995f4c07071f5ddd034c37caa4b16f994a4150fb351c8cd0de142588c7e8a66d1c64d75be6a46cfc289693fe3cad2908d3b71ca1ced722c2b4b6de89a3e52a1610312a518c70eea420740ca5daa2c7eaadb845cbca89ed1c35c961c969d43cf8244db07d4ff646628a9e2d570643afbc37ce87cebfb65f2ad0c55acd61074290a823f524c8b627b4c64e4187470143fb11533e1025edec8c1514250b411fee5d3b4d640d7e21e618732e14bc244d4824b9efd455748238bd826f4c08718f93cb4d33a87cd7db04fb00b6f25b05b90fb6910e05e44314a73c98004b3a89c7c6685d601e187d3327f9fe62760982a61e4e36272e620926bb96c5a0ae36d15a09b1eb5c4045b5cba272cbba0b3d12b5e74918d4b9343e2a09399a99d0730fc7d1358691aaaa39160812f8373d5b3d6a0e24c88051e059aff3a286756d647c82a0609e99d89b6ea3ec38035388097a23f67eb4c3640bf31a0e5f28ccd0a0cf2c0ac0b2ee35aecdd6a27f8ca876ad307523c46d076afc71f9dcece0e9959d7f1573d352f84d59de5fce36e39f74dc17ef297350c5f2477dd0c2c94e8537cfe3e07f15fe519b221770e30ba7a21dfb87e37b190f9875726e206371c10932cdb50e70062473aa9d10db647b4869dd9108039c3308f87002ca7a2263e7ef11fc49f10a1144e7f72041f0d5e345502f322fb0f03ebc4f6d7e2a4f933d22a040e13a4990e4ff17fc512242aae13dee9e54468d2aa9b926d949e4f2395b10d65b120d69c7dea28d35a5394266f2819ea67d03e9af017f184efba223883b21fabc041ae2f28bdec13e91fe819d94bff9c311df57e0d38d8d39f8d954f36ad5770f3cfa36a45a134d729cf981b23548798fb83069738d440f15e6f1f81e77aad4902232e670d6cf9b6d4ba1a43871ba9767d5ae9fdabc52077e3b938e5ccf21ad1a594c63cb9f83248a138e8aa3c795ece6ffb14c79de170fde5c159951eeb959e937ae3017f1cd82747a17a687a459e3789bd020e4602291a1ee1faa6153f1749862dfed098b0e2e97f4d47947856604a82f728eadd00426744709133eac5976a35068fbf3c8c49270294c84770869c9e140300729cb1b47c10c69952d3550e98575b0ce7a389037886cf749998ad4bccf63902bfb9ef76f03b3b871c09c8736ca686f05f057d0b76c455c3a12aa1646cdfefa5e96e90815c7b28d5a9c3f4be7ed8deb0409a4257b7757e2e785c3ce016897f6107f16ecc5889e3fb113bb3e866a7bbc6a29aafdfd34fa22c366855b661aa3faf337b604f7b1dc6706ba8dce8bbc976aa9c3d9d9c630b1a36f284c4dee6fb890682453f035eef28accf4247b716f765d348bae285ff613cc3c5e961513d34b5df0f85e1df99b761285740cc000540c0e0c01400626c0068080080a00099dde696b75cdd3272cbb9db2d9773bbcb2df6b7d96468044d923efa7d1af806409af0d44f366103b1114d222191c2b308e9897727de9d782e3c1c8439217002874393c3e4c037f0e0c480801a00b29a83aa2380f7827e5fb2176bf8e0ab2999d784ecc9d9642cd24d74e0cbe08b7e936fc117a11aa556d882b90a9802d7f0b7e645730a3905938027ec4bd8a1fd00000000000000000f01ffff1ffeab9b7ffdfcd5c97fadf607fff6e53f7f7fedf4377668b33fbd5758fc4ebfdba75ffef33f77feed7b95fd22ffd9df9afe294a4f61eaeeebfdee4b857d7b296fdd53f1aff850bb3d559558cdff3ff6dde07e4fabccda42892b66d7175e60d0ef8b4258f2bffa1e5ec5c0788d646d1cc031c7eccfa73f886b434cfdd85e07857ff9d2644b35f2a9fa14b19ea95395ec564dd0151658af45f389d283a98fc5f2a7dee42dcd5718609552b13c48173260a01a0e9b754aea29f211fac17f3b0880ff21fd0bd81fbab400b98fea3e4ab3affb5548bd8de38e0526a9165abefa70c1d2e52d5e60f2619e54484c8b825eac6069a2b3391a8e3c74f3810cd088536b7dfffb9706965b5b9729e3b9f50a6a7db17500ab81621d5a24c516d7c35e65bee613902430446105aae1828c8369cc73130de79c3a5ff104247ac4a912cba1a1a540ff2aa5879e1e385aff55333db4be9a50862c13b59a89141017955d2f7a03a022d8d28c5aa5e8280366ad2168028e093da75aa0011a43884da0a3111a8c992447532ae4accabe72ae8f45585a64e88bd500ddc2b417a249610fe80af4fd025980e18ece1140713612cd88e8d1e38c13245a1dd1907febd275fcbf2e3e2d7ab9c1feaf57eaf7cab4c7e2d65f9cac6ab4cbdc7d914e20752f80f283eb4258cba92e25134694196ed0e570e91ca6c7993e1d0542884e7938c78f1da590e5d82aa763a70f301989e8ca45ac0b22dc429e51d8bb6027017685301653bf94e56310e669324da42787870e3e8e00997ac4f311e57b2ecde96b480365697280aaac58daa5c10198e96c221591de5d662cd2fcea11cc69488b592e258981864c368f9e1c1e3a880f4b3ffb7b7b71194a768a0172cad9d203df8f46eba8725aacace63d0bf692a0735c25a4f4e6ecd901921dc34a5438c1d23072ca985353cea61d387a4cfd70010149acca104f530d2c703ec63439984f570d34e9329689a445c55632cdbc9ac52f981eae44689e0b0960cc8132b6a2c87980be3d10f9310c501d42703e33356ac05013096a75950032bc72ea516a0e413de132a26ea8bd24598641ba52c0987d791142d190c3c69d889ea3f894d68090293b85c158f8da762900b367ede680f5a3f65181b183154956e56817b42e12f0963cbf6bc054089c2ca6bc1912110de4b0def150d61f1380483962b60fed1401e5cfdbdb81a3f7533590b7d5035f8b52defe38207014b5ae72bd0b4eb297af56028a195ba090b78c034306b25dce114e6a2bd8a0e74ffddc1782c4c5147235ab0106cec3af574f063860aeb91ad5002c13b31a54aa628be2e4abe9afc760a5421858a5a68b8130d090386c2b1d9fd27b101043e284d99ad600de1a4cb94dd5e86cc01ad095d65800e791b6255b6ccd1af065c2e0f221d68a15613d8a299929508d91cd4ec3a887d287bf20ffc525907b42bfff385f520d9aa52c0514f82085bd7a802e59026899bad560595d2490a5420a9990d28416a75c4a13f34e19d3689c673b9d344b4f0983a27cf5e07e0a29b943079a777080320eee3e6a40e6993b11f016585a65d2160b2ebca5f14bd87f1804bd421ac2285e32cfd590da0886539d9d893c04f111e33461bfa6962e60be941ef97a6b40d583578d101616596c8b395c5f770138a76f18602b6590af700d355646cade8a60be1d073d8a7a70d60feeab7902a50933366ce08c0d36b0403357953a63c60622302ab1abc91d5b1b18b7002f53be4c4e30ec30406796a0860b3211a971cf4da19c341d7df01f04c9af03ee1560ef4e972e2c77e80ef3ee2a81aca8b86a2cb022c5be5578eee80e5e9dd017ee6080f34f45452c93e227ba208dba6f8e537accfa740d089f621442e9d96c6001e59db36403497c560e338a3656837122645bb6bb857214a4af1860bb422a2562e43629c84607d98a1dbe32fd202f8f00e129f46d4a0165ceb5d7064fc390d251e56b5b063a35d06566a4a8cfdab401863636d1388969c24b542e264018c6c9cda739a67638c16307f1f9eca0be5009368548fa7d1b0e383d6ab7b1039e306fb20db11a7e143daab6b1760b1129db5f03cd116ca3585c4e1930a4e66c488938a4d8f9382e6009219aaf40d9145383f147e2204fac05d32b00e7459656a996e97471e9d5c6975804e5694500bd8ac10043c60d490387e2a120beaffdb847500971fbf74e972e967b7294a84cca2adead782fb2778a00b6d0772ec0b3bd20f93204ec9cc262aa72c169304d9437257138d221473c41d07ffbee896402942897eff1bfbbd4a0f9f277df0103cc3bbe05e1a388683dfbb639e4b774f9bb990028822ad13c1608bda6c1c6683690e490d4e1a5e7823ed8033384dc1406c87ce66a0ec13d5db8adcfb9011b8c7083156ebd15e0cc801be4f5fbabdc85991b940005b20af766569434f1dc3ac2341ec8fc733f7ff109089c50c15380d0976a2083011ecbe0d4032a49b1b8cde0c003e45803f05357452f8027c22059714e4b23179a01a20146b769388fd93e260f82fcddc06ff4097234b99bdd000dc66ad0efa6064240ee571062999155776b063e38ef57094b774dba7bd05408982cc6b9332535416c3a87d34a9d3e782620c222de140dc670ee8637def0a0e9ac4cbe8230f6646fd500ecad25a0175c8977be3a80916598162a2e9f0c1835a4b23189b88fd97d200a3a110b0a61f36fbf811b8c35e47c53e3bb4c7c7ab0abc9d842bfb9039da37f490230121e4568fe5b05867c0c9835a694bf1c0121dfa7c79e8fd68090299a8fe0590a2a009952990d29155644fd3a951568823140a741054c5050bdacb3b007569cb17c48573260941a07da3a0df298e8273f68f17ba0fe02159c5200191ce08003ab1aa4eacce0b6008f221e80c1b71c8c25057fe1b280c047452808b8c19052e60d9ac091c7e90fa780caa8b842e81f9ed28ee4f0c3031e8cf81c101eb77a9c875802338a859657b9393c7840c079f12dd6808a196991f3f22786868cdd8ae0146376f1c1c400106a8ba73c18d059532565f14a802ba7ba781e50e22100caa1f5286e5de67841185f1206e22bc52931d19429060d38e60f1d0f5090d1520cf1a1016694c33507081f2fe11fa54f0fb50049f812c20b2db865ef7a4e09185f100691ac97ce25e1cf08080943da3d9c0424a6a72a3f8801904216a738400abe5c5cf8b4c0b912e21eabc5af0794f510a6112d5b57c38b780bc429829513b034805e3260d294c326a793f148995fac01844478aa20fa9324f0c7f15302e45165c75b068c78ac7ac8cbd4e06214bb3e9e0290036668d8422517d31a0c21658da3038779a5f1298f070228e3431f270742581ea9129c8ac078d14a7a4819c7f2787200b9d8d4fe639c718c24892a9cb194e8a5380620fac138981be9e44fd33e2657207ff203ff158cb94a55a0a912a596f85c721599c0055da58a2aaa20f4b94a8914aa17989030135491550bc0e8012bcd93e606943873eaf9c17e50e5ffe87f11055308e193e4d200e7c5945741bc90a099b04ac872c9b504ce9ccb009d821cf855e4a3c51333794ca0305ce41953221c672fe4e420a813620e8448798a0132e9e4794083319dc96502a35817f247d4cce4c8032d13b99a29e4d3ebf38b223029c38b530b50629acd78d20472634a9cf3747cc40cb034549426e3f22901737979a01c4b507efe4ac05c283d5acfc516ddc27b419fcbca03870b52ca40ad312fd3899a32d93c9c1c3c3be378a8f36226864aa770349b370f034d3ccc55c2315f936498cdab044931c8e6fb07e5e8355d5f78609fc24a424517d3c13452c62b1aa773b2039c9e433ffc41993f40f54392798ab4fe9f07073a309f380f90f36fd5093905616891995bcf73009ce1d5287ef9fc15608554bc8808c668c83a37da73954e11ea00f121c414a067f4f400470f80d613f4f0d1e6d5f4a4470f044428cb1aad7ab6bbe0bc3af35b03cc55095a4ce852981868c8d1ad1e4e397578ef",
    ],
};

/// wimkit `calls`.
const WK_CALLS: Vector = Vector {
    window: 15,
    len: 2000,
    fnv: 0xc135ca768736c85a,
    payloads: &[
        "5b80808d0020067d6ddc00410000350260655000f70efbbdbeef39e72f5c6f2b9402c15137a2290af0060b2f06476e9452140a450abc9230252c95a4904432840985246932b1221a3fc4501145a920cc00006600c0680a003ac1ba7dbdc6555fa5bbfce4d94aed3c46e0145877c405590a97bc3ba709b785388577888889f83a7f53c0ff0020000003003434200071dad7f840a17e24fbfd85f4079f50c62f82796825864827717328824118ddb1bfc8805096289d037945207764340e15fbb2557c26ddff8575c6d0d9f31119599691aafdb60be031cb0cb1725878c302cfde5dd31b5287a875d4d3a46309f09bc9a5c0979df330840dd2105d35f2327260ca95d2c3a0a621017b1aba822191d1ad3f1e9b87fe306fe8842d680ed9fd87af5c31b6679af9e0ece0d87da1beb4d774c24735ea814f64f2eaa339525fc54cc74522c22b0caa141401fecb6ecd76713d4832da8e57d7a2fc18c3eb134bc888b2ab8ead796767f98ef6cad11fe38eae2dbdc9b3cefad8c3c7767d824c39a5370816069b5531fcd772bd7172268b403bfaf371dd8c61a2ff5c591b67682e417731c87f191de596c596f295ad813e38f94a684e1a672634e0a218bb34762f26a1db3e99a1aa3dda0a95c0c6b49f139c8fd9832147e473dfad53fd4cb7bcbe7c071d3483d68eeae99dbb222200549d23727ae7e86730f47a5715517f3fe5233b7f2d6b5391e36c0167efb162954f92692d4a77ac1ef1eddb37d6ec8d77bc3f6a302bfba5377fddc4f90a18e28d9e89f3b559bd61ec6a620d9a3a8f8f275cbd068b6ae15c803acaa5e4b891abb0e7659135775a1f9bcf7c2f5a356af9068adcfa464d214beb70c8e55e53119a76643cd6d42732a2f50b7ff33cefbde93e718787240f239aa629b7cfa9c038200a",
    ],
};

/// wimkit `tail6`.
const WK_TAIL6: Vector = Vector {
    window: 15,
    len: 200,
    fnv: 0xa3d3ec171cad011d,
    payloads: &[
        "5b80808d0010830c00000000000000140442bfbc0e1fafe3f4df58c8008000000000000c430c999defb354be004000000000000021667d9facf0faff81265fbcdbb50090",
    ],
};

/// wimkit `tail7`.
const WK_TAIL7: Vector = Vector {
    window: 15,
    len: 200,
    fnv: 0x0aa491ce26e0a922,
    payloads: &[
        "5b80808d0010830c00000000000000140442bfbc0e1f7ee1a6ffc44200000000000000861e826676dfe7a87c00800000000000004380f77db7c1a2c01b68fdcdc9ce0000",
    ],
};

/// wimkit `tail10`.
const WK_TAIL10: Vector = Vector {
    window: 15,
    len: 200,
    fnv: 0xabd29969fe28ed39,
    payloads: &[
        "5b80808d0010830c00000000000000140442bfbc0e1f7ee1a6ffc44200000000000000401144918f7f98ffff407000000000000066009f21ff7d7cd69e399a01d8bebea90080",
    ],
};

/// wimkit `tail11`.
const WK_TAIL11: Vector = Vector {
    window: 15,
    len: 200,
    fnv: 0xed796ae29283c82a,
    payloads: &[
        "5b80808d0010830c00000000000000140542fefb3bb8f78bd373622100000000000000200822c8c73fceffff20b40000000000003300cf10ffbe3edbac240cf06cd7dfb40040",
    ],
};

// ---- E8 at the end of a frame that is not the last (makecab, 32,868 zero bytes and one call) ----

/// window 2^15: 32,868 zero bytes with one E8 call (operand 0x100) 11 bytes before the end of the first frame.
const E8FRAME11: Vector = Vector {
    window: 15,
    len: 32868,
    fnv: 0x54c0d2ba4d364cfa,
    payloads: &[
        "5b80808d0810420600000000000000320632f8fdbf867b7ca89b00400000000000082186fc8a3157ef7324be0040000000000600208876fab3fba1ef0074000000000000000000000000000000000000000000000000000000000000dd0120cf",
        "00e8",
    ],
};

/// window 2^15: 32,868 zero bytes with one E8 call (operand 0x100) 10 bytes before the end of the first frame.
const E8FRAME10: Vector = Vector {
    window: 15,
    len: 32868,
    fnv: 0x5d29c39ca6a11c9c,
    payloads: &[
        "5b80808d0810420600000000000030300f017d9fc5f751b000000000000002208618f12b7d5cbecfb1f90000000000001a008320dbe9cff27dbe00d00000000000000000000000000000000000000000000000000000000000006c0f00fe",
        "00e8",
    ],
};

/// window 2^15: 32,868 zero bytes with one E8 call (operand 0x100) 6 bytes before the end of the first frame.
const E8FRAME6: Vector = Vector {
    window: 15,
    len: 32868,
    fnv: 0x153f0671a6eaf4ec,
    payloads: &[
        "5b80808d0810420600000000000030030f017d9fc5f751b0000000000000010087983e2beffb108f00000000000098013e08809defb37897000000000000000000000000000000000000000000000000000000000000070050ed",
        "0040",
    ],
};

/// window 2^15: 32,868 zero bytes with one E8 call (operand 0x100) 4 bytes before the end of the first frame.
const E8FRAME4: Vector = Vector {
    window: 15,
    len: 32868,
    fnv: 0x31a74aaa141b2124,
    payloads: &[
        "5b80808d0810420600000000000030030f017d9fc5f751b0000000000000010087983e2beffb108f00000000000098013e08829defb37893000000000000000000000000000000000000000000000000000000000000070000ed",
        "0040",
    ],
};
