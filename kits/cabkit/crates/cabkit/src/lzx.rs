//! Stateful cabinet LZX: one decoder per folder, fed one `CFDATA` payload at a time.
//!
//! A cabinet folder is one LZX stream cut into `CFDATA` frames of at most 32,768 uncompressed bytes. Everything that
//! makes up the decoder survives from one frame to the next: the window, the three repeated offsets, the previous
//! tree lengths (a length is coded as a difference from the previous block's), the E8 header and a block that is
//! longer than the frame it starts in. Each payload starts on a 16-bit word and is padded to one.
//!
//! # Sources, and what they are worth
//!
//! The 1997 "Microsoft LZX Data Compression Format" chapter of the cabinet page is not served by `primarysource`, so
//! nothing here is confirmed against it. The evidence is the sibling reader `D:\code\wimkit\src\lzx.rs`, whose
//! header lists where Windows `makecab.exe` output contradicts the chapter, and the `makecab` vectors in
//! `tests/lzx.rs`. Every rule below is `unconfirmed (from memory)` of the chapter unless a test names a vector:
//!
//! - an aligned-offset block starts with the aligned tree, before the main tree, and has a length tree;
//! - a length delta is `(previous - code) mod 17`;
//! - an odd-length uncompressed block is followed by one pad byte;
//! - a match is at most 257 bytes; an aligned-offset match uses the aligned tree from 3 footer bits up;
//! - the E8 reversal leaves the last 10 bytes of a frame alone (the chapter says 6; `openspecs:MS-PATCH` 2.2.2, which
//!   is served and was read, says 10 for LZX DELTA, and the `makecab` vectors agree for cabinets), is applied per
//!   frame with the position counted from the start of the folder, and stops after the 32,768th frame (read in
//!   MS-PATCH; no vector reaches it);
//! - the position-slot counts 30, 32, 34, 36, 38, 42, 50 for windows of 2^15 to 2^21: a window of 2^20 or 2^21 is
//!   measured by the `makecab` vectors `window_20` and `window_21`, the table is not in `primarysource`.
//!
//! Nothing is allocated except the window (once, in [`LzxDecoder::new`]) and the caller's output vector.

// Every cast below narrows a value already bounded by the format: a symbol index is below 700, a code length is at
// most 16, and a literal symbol is below 256. The E8 arithmetic converts between signed and unsigned 32-bit values.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

use crate::error::Error;
use crate::limits::Limits;

/// The most output one `CFDATA` block yields.
pub const FRAME: usize = 32768;
/// Smallest and largest window, as exponents of two.
const MIN_WINDOW_BITS: u8 = 15;
const MAX_WINDOW_BITS: u8 = 21;
/// Position slots of the window sizes 2^15 to 2^21.
const SLOT_COUNTS: [usize; 7] = [30, 32, 34, 36, 38, 42, 50];
/// The most position slots any window has.
const MAX_SLOTS: usize = 50;
/// Main tree elements: 256 literals and eight length headers per position slot.
const MAIN_MAX: usize = 256 + 8 * MAX_SLOTS;
/// Length tree elements.
const LENGTHS: usize = 249;
/// Aligned offset tree elements.
const ALIGNED: usize = 8;
/// Pretree elements.
const PRETREE: usize = 20;
/// Longest code length of any tree.
const MAX_BITS: usize = 16;
/// E8 translation is applied to this many frames at most.
const E8_FRAMES: u64 = 32768;
/// The E8 reversal leaves this many trailing bytes of a frame alone.
const E8_TAIL: usize = 10;

const VERBATIM: u32 = 1;
const ALIGNED_OFFSET: u32 = 2;
const UNCOMPRESSED: u32 = 3;

/// The `typeCompress` low nibble of an LZX folder.
const TCOMP_LZX: u16 = 0x0003;
/// The `typeCompress` low nibble of a Quantum folder.
const TCOMP_QUANTUM: u16 = 0x0002;

/// The LZX window size exponent a `CFFOLDER` `typeCompress` value names, `(window << 8) | 3`.
///
/// Anything but a window of 15 to 21 with a clear remainder is refused, and Quantum by name. The value layout is the
/// one `cabread` records from the `FCIAddFile` page, which `primarysource` does not serve: `unconfirmed (from memory)`.
///
/// # Errors
///
/// [`Error::Unsupported`] for Quantum, for a method that is not LZX and for a window outside 15 to 21;
/// [`Error::Malformed`] for stray bits in the value.
pub fn window_bits_from_type_compress(type_compress: u16) -> Result<u8, Error> {
    if type_compress & 0x000F == TCOMP_QUANTUM {
        return Err(Error::Unsupported("Quantum compression"));
    }
    if type_compress & 0x000F != TCOMP_LZX {
        return Err(Error::Unsupported("typeCompress is not LZX"));
    }
    if type_compress & 0x00F0 != 0 || type_compress & 0xE000 != 0 {
        return Err(Error::Malformed("LZX typeCompress has unknown bits set"));
    }
    let window = ((type_compress >> 8) & 0x1F) as u8;
    if !(MIN_WINDOW_BITS..=MAX_WINDOW_BITS).contains(&window) {
        return Err(Error::Unsupported("LZX window is outside 2^15 to 2^21"));
    }
    Ok(window)
}

/// The largest window a decoder may allocate under `limits`: the folder output cap. A window larger than everything
/// the folder may produce is refused before it is allocated.
#[must_use]
pub fn max_window(limits: &Limits) -> usize {
    limits.max_output
}

/// The number of position slots for a window of 2^`window_bits`, or `None` outside 15 to 21.
#[must_use]
pub fn position_slots(window_bits: u8) -> Option<usize> {
    if (MIN_WINDOW_BITS..=MAX_WINDOW_BITS).contains(&window_bits) {
        SLOT_COUNTS
            .get(usize::from(window_bits - MIN_WINDOW_BITS))
            .copied()
    } else {
        None
    }
}

/// Footer bits of a position slot: none below slot 4, then pairs of slots, capped at 17.
const fn footer_bits(slot: usize) -> u32 {
    if slot < 4 {
        0
    } else if slot < 36 {
        slot as u32 / 2 - 1
    } else {
        17
    }
}

/// Base formatted offset of every position slot: the running sum of `1 << footer`.
const fn base_table() -> [u32; MAX_SLOTS] {
    let mut table = [0u32; MAX_SLOTS];
    let mut slot = 1;
    while slot < MAX_SLOTS {
        table[slot] = table[slot - 1] + (1 << footer_bits(slot - 1));
        slot += 1;
    }
    table
}

const BASE: [u32; MAX_SLOTS] = base_table();

/// The bitstream of one payload: 16-bit little-endian words, each read from its most significant bit.
struct Bits<'a> {
    input: &'a [u8],
    /// Bits consumed.
    pos: usize,
}

impl Bits<'_> {
    /// The word at index `i`, or zero past the end (only peeked at; consuming it is an error).
    fn word(&self, i: usize) -> u32 {
        match self.input.get(2 * i..2 * i + 2) {
            Some(b) => u32::from(u16::from_le_bytes([b[0], b[1]])),
            None => 0,
        }
    }

    /// The next `n` bits (at most 16), not consumed.
    fn peek(&self, n: u32) -> u32 {
        let i = self.pos / 16;
        let both = (self.word(i) << 16) | self.word(i + 1);
        let top = both << (self.pos % 16);
        top.checked_shr(32 - n).unwrap_or(0)
    }

    fn consume(&mut self, n: u32) -> Result<(), Error> {
        self.pos += n as usize;
        // A trailing odd byte is not a word: bits are only ever taken from whole words.
        if self.pos > self.input.len() / 2 * 16 {
            return Err(Error::Malformed("LZX payload ends early"));
        }
        Ok(())
    }

    fn read(&mut self, n: u32) -> Result<u32, Error> {
        let value = self.peek(n);
        self.consume(n)?;
        Ok(value)
    }

    /// Leave the bitstream for the byte stream: 1 to 16 padding bits to a word boundary, a whole word if already on
    /// one.
    fn align_to_bytes(&mut self) -> Result<(), Error> {
        self.consume(16 - (self.pos % 16) as u32)
    }

    /// `n` bytes of the byte stream. Only valid on a byte position.
    fn bytes(&mut self, n: usize) -> Result<&[u8], Error> {
        let at = self.pos / 8;
        let end = at
            .checked_add(n)
            .ok_or(Error::Malformed("LZX payload ends early"))?;
        let taken = self
            .input
            .get(at..end)
            .ok_or(Error::Malformed("LZX payload ends early"))?;
        self.pos += 8 * n;
        Ok(taken)
    }
}

/// Canonical Huffman decoding data for a tree of at most `N` elements.
struct Tree<const N: usize> {
    /// Symbols sorted by code length (low to high), then by value.
    sorted: [u16; N],
    /// Number of symbols of each length.
    count: [u16; MAX_BITS + 1],
}

impl<const N: usize> Tree<N> {
    /// Build from the path lengths, each at most 16. All zero is an empty tree; otherwise the codes must be complete.
    fn build(lengths: &[u8]) -> Result<Self, Error> {
        if lengths.len() > N {
            return Err(Error::Malformed("LZX tree is too large"));
        }
        let mut count = [0u16; MAX_BITS + 1];
        for &len in lengths {
            let slot = count
                .get_mut(usize::from(len))
                .ok_or(Error::Malformed("LZX code length above 16"))?;
            *slot += 1;
        }
        count[0] = 0;
        let mut filled: u32 = 0;
        for (len, &n) in count.iter().enumerate().skip(1) {
            filled += u32::from(n) << (MAX_BITS - len);
        }
        if filled != 0 && filled != 1 << MAX_BITS {
            return Err(Error::Malformed("LZX tree is neither complete nor empty"));
        }
        let mut next = [0u16; MAX_BITS + 1];
        for len in 1..MAX_BITS {
            next[len + 1] = next[len] + count[len];
        }
        let mut sorted = [0u16; N];
        for (symbol, &len) in lengths.iter().enumerate() {
            let len = usize::from(len);
            if len != 0 {
                sorted[usize::from(next[len])] = symbol as u16;
                next[len] += 1;
            }
        }
        Ok(Self { sorted, count })
    }

    /// Decode one symbol: canonical codes, shorter ones numerically first.
    fn decode(&self, bits: &mut Bits<'_>) -> Result<usize, Error> {
        let next = bits.peek(16);
        let mut first: u32 = 0;
        let mut start: u32 = 0;
        for len in 1..=MAX_BITS {
            let count = u32::from(self.count[len]);
            let rel = (next >> (MAX_BITS - len)).wrapping_sub(first);
            if rel < count {
                bits.consume(len as u32)?;
                return Ok(usize::from(self.sorted[(start + rel) as usize]));
            }
            first = (first + count) << 1;
            start += count;
        }
        // Only an empty tree gets here: a complete code matches by length 16.
        Err(Error::Malformed("LZX symbol decoded from an empty tree"))
    }
}

/// Read one pretree and apply it to `lengths`, the previous block's lengths for the same elements.
fn read_lengths(bits: &mut Bits<'_>, lengths: &mut [u8]) -> Result<(), Error> {
    let mut pre = [0u8; PRETREE];
    for len in &mut pre {
        *len = bits.read(4)? as u8;
    }
    let pre = Tree::<PRETREE>::build(&pre)?;
    // `(previous - code) mod 17`: the chapter prints a plus; the makecab vectors need the minus.
    let delta = |previous: u8, code: usize| ((usize::from(previous) + 17 - code) % 17) as u8;
    let mut i = 0;
    while i < lengths.len() {
        let code = pre.decode(bits)?;
        let (run, value) = match code {
            17 => (4 + bits.read(4)? as usize, 0),
            18 => (20 + bits.read(5)? as usize, 0),
            19 => {
                let run = 4 + bits.read(1)? as usize;
                let code = pre.decode(bits)?;
                if code > 16 {
                    return Err(Error::Malformed("LZX repeated length is not a delta"));
                }
                (run, delta(lengths[i], code))
            }
            _ => (1, delta(lengths[i], code)),
        };
        lengths
            .get_mut(i..i + run)
            .ok_or(Error::Malformed(
                "LZX length run passes the end of its tree",
            ))?
            .fill(value);
        i += run;
    }
    Ok(())
}

/// The kind of the block being decoded.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Verbatim,
    Aligned,
    Uncompressed,
}

/// A block in progress: it may span several `CFDATA` payloads.
struct Block {
    kind: Kind,
    /// Uncompressed bytes of the block still to be produced.
    remaining: usize,
    /// Whether the block's byte count is odd (an uncompressed block then has a pad byte).
    odd: bool,
    main: Tree<MAIN_MAX>,
    length: Tree<LENGTHS>,
    aligned: Option<Tree<ALIGNED>>,
}

/// The E8 header: read once, at the start of the folder.
#[derive(Clone, Copy, PartialEq, Eq)]
enum E8 {
    /// The header bit has not been read.
    Unread,
    /// The bit was clear: no translation.
    Off,
    /// The bit was set; the translation file size follows.
    On(i32),
}

/// A stateful LZX decoder for one cabinet folder.
pub struct LzxDecoder {
    window_bits: u8,
    slots: usize,
    window: Vec<u8>,
    /// Next write position in the window ring.
    wpos: usize,
    /// Bytes of window holding output so far, at most the window size.
    filled: usize,
    /// Bytes produced since the last reset: the position E8 translation counts from.
    total: u64,
    /// Frames decoded since the last reset.
    frames: u64,
    repeat: [u32; 3],
    main_lengths: [u8; MAIN_MAX],
    length_lengths: [u8; LENGTHS],
    block: Option<Block>,
    e8: E8,
    /// An odd uncompressed block ended at the end of a payload: its pad byte leads the next one.
    pad_pending: bool,
    /// A previous call failed; the state is not trustworthy until [`reset`](Self::reset).
    failed: bool,
}

impl LzxDecoder {
    /// A decoder for a window of 2^`window_bits` bytes.
    ///
    /// `max_window` caps the window in bytes (see [`max_window`]); the window is allocated here, once, and only
    /// after the cap allows it.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a window outside 15 to 21; [`Error::LimitExceeded`] when the window is larger
    /// than `max_window`.
    pub fn new(window_bits: u8, max_window: usize) -> Result<Self, Error> {
        let slots = position_slots(window_bits)
            .ok_or(Error::Unsupported("LZX window is outside 2^15 to 2^21"))?;
        let size = 1usize << window_bits;
        if size > max_window {
            return Err(Error::LimitExceeded("LZX window"));
        }
        Ok(Self {
            window_bits,
            slots,
            window: vec![0; size],
            wpos: 0,
            filled: 0,
            total: 0,
            frames: 0,
            repeat: [1; 3],
            main_lengths: [0; MAIN_MAX],
            length_lengths: [0; LENGTHS],
            block: None,
            e8: E8::Unread,
            pad_pending: false,
            failed: false,
        })
    }

    /// The window size exponent.
    #[must_use]
    pub fn window_bits(&self) -> u8 {
        self.window_bits
    }

    /// The number of position slots of this window.
    #[must_use]
    pub fn slots(&self) -> usize {
        self.slots
    }

    /// Forget everything but the window's allocation: for the start of the next folder.
    pub fn reset(&mut self) {
        self.window.fill(0);
        self.wpos = 0;
        self.filled = 0;
        self.total = 0;
        self.frames = 0;
        self.repeat = [1; 3];
        self.main_lengths = [0; MAIN_MAX];
        self.length_lengths = [0; LENGTHS];
        self.block = None;
        self.e8 = E8::Unread;
        self.pad_pending = false;
        self.failed = false;
    }

    /// Decode one `CFDATA` payload, appending exactly `uncompressed_len` bytes (`cbUncomp`, 1 to 32,768) to `out`.
    ///
    /// The payload must be used up to its final word. On an error nothing is left in `out` from this call and the
    /// decoder refuses further payloads until [`reset`](Self::reset).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for a size outside 1 to 32,768, a payload that ends early or has bytes left, an
    /// unknown block type, a bad block size, tree or tree run, a match offset beyond the output or the window, a
    /// match past the end of its frame or block, or a decoder already failed.
    pub fn decode_block(
        &mut self,
        payload: &[u8],
        uncompressed_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        if self.failed {
            return Err(Error::Malformed(
                "LZX decoder failed earlier and was not reset",
            ));
        }
        if uncompressed_len == 0 || uncompressed_len > FRAME {
            return Err(Error::Malformed("LZX block size is outside 1 to 32768"));
        }
        let start = out.len();
        let result = self.frame(payload, uncompressed_len, out);
        if result.is_err() {
            out.truncate(start);
            self.failed = true;
        }
        result
    }

    fn frame(
        &mut self,
        payload: &[u8],
        uncompressed_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let start = out.len();
        // The pad byte of an odd uncompressed block that ended the last payload leads this one; the words of the
        // stream start after it.
        let payload = if self.pad_pending {
            self.pad_pending = false;
            payload
                .get(1..)
                .ok_or(Error::Malformed("LZX payload ends early"))?
        } else {
            payload
        };
        let mut bits = Bits {
            input: payload,
            pos: 0,
        };
        if self.e8 == E8::Unread {
            self.e8 = if bits.read(1)? == 1 {
                let high = bits.read(16)?;
                E8::On(((high << 16) | bits.read(16)?) as i32)
            } else {
                E8::Off
            };
        }
        let mut produced = 0;
        // Whether the stream stands on a byte (inside an uncompressed block) rather than on a bit.
        let mut on_bytes = false;
        while produced < uncompressed_len {
            if self.block.is_none() {
                self.block = Some(self.read_block_header(&mut bits)?);
            }
            let Some(mut block) = self.block.take() else {
                return Err(Error::Malformed("LZX block missing"));
            };
            let take = block.remaining.min(uncompressed_len - produced);
            if block.kind == Kind::Uncompressed {
                on_bytes = true;
                let data = bits.bytes(take)?;
                for &b in data {
                    self.put(b);
                    out.push(b);
                }
            } else {
                on_bytes = false;
                self.tokens(&mut bits, &block, take, out)?;
            }
            produced += take;
            block.remaining -= take;
            if block.remaining == 0 {
                if block.kind == Kind::Uncompressed && block.odd {
                    // The pad byte: in this payload when there is one, else it leads the next.
                    if bits.pos / 8 < payload.len() {
                        bits.bytes(1)?;
                    } else {
                        self.pad_pending = true;
                    }
                }
            } else {
                self.block = Some(block);
            }
        }
        // The payload ends on a word; a byte position or bit position is rounded up to it.
        let used = if on_bytes {
            (bits.pos / 8).div_ceil(2) * 2
        } else {
            bits.pos.div_ceil(16) * 2
        };
        let used = if on_bytes && used == payload.len() + 1 {
            payload.len()
        } else {
            used
        };
        if used != payload.len() {
            return Err(Error::Malformed("LZX payload has bytes after its frame"));
        }
        if let E8::On(file_size) = self.e8
            && self.frames < E8_FRAMES
        {
            reverse_e8(&mut out[start..], file_size, self.total as i32);
        }
        self.frames += 1;
        self.total += uncompressed_len as u64;
        Ok(())
    }

    fn put(&mut self, byte: u8) {
        self.window[self.wpos] = byte;
        self.wpos += 1;
        if self.wpos == self.window.len() {
            self.wpos = 0;
        }
        self.filled = (self.filled + 1).min(self.window.len());
    }

    /// Read a block header and its trees; trees carry their lengths over from the previous block.
    fn read_block_header(&mut self, bits: &mut Bits<'_>) -> Result<Block, Error> {
        let kind = match bits.read(3)? {
            VERBATIM => Kind::Verbatim,
            ALIGNED_OFFSET => Kind::Aligned,
            UNCOMPRESSED => Kind::Uncompressed,
            _ => return Err(Error::Malformed("LZX block type is not 1, 2 or 3")),
        };
        let mut size = 0usize;
        for _ in 0..3 {
            size = (size << 8) | bits.read(8)? as usize;
        }
        if size == 0 {
            return Err(Error::Malformed("LZX block is empty"));
        }
        let mut block = Block {
            kind,
            remaining: size,
            odd: size % 2 == 1,
            main: Tree::build(&[])?,
            length: Tree::build(&[])?,
            aligned: None,
        };
        if kind == Kind::Uncompressed {
            bits.align_to_bytes()?;
            for r in &mut self.repeat {
                let b = bits.bytes(4)?;
                *r = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            }
            return Ok(block);
        }
        if kind == Kind::Aligned {
            let mut lengths = [0u8; ALIGNED];
            for len in &mut lengths {
                *len = bits.read(3)? as u8;
            }
            block.aligned = Some(Tree::build(&lengths)?);
        }
        let main_len = 256 + 8 * self.slots;
        read_lengths(bits, &mut self.main_lengths[..256])?;
        read_lengths(bits, &mut self.main_lengths[256..main_len])?;
        read_lengths(bits, &mut self.length_lengths)?;
        block.main = Tree::build(&self.main_lengths[..main_len])?;
        block.length = Tree::build(&self.length_lengths)?;
        Ok(block)
    }

    /// Decode `count` output bytes of a verbatim or aligned block into the window and `out`.
    fn tokens(
        &mut self,
        bits: &mut Bits<'_>,
        block: &Block,
        count: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let mut done = 0;
        while done < count {
            let symbol = block.main.decode(bits)?;
            if symbol < 256 {
                self.put(symbol as u8);
                out.push(symbol as u8);
                done += 1;
                continue;
            }
            let symbol = symbol - 256;
            let mut length = (symbol & 7) + 2;
            if length == 9 {
                length += block.length.decode(bits)?;
            }
            let slot = symbol >> 3;
            let [r0, r1, r2] = self.repeat;
            let (offset, repeat) = match slot {
                0 => (r0, [r0, r1, r2]),
                1 => (r1, [r1, r0, r2]),
                2 => (r2, [r2, r1, r0]),
                _ => {
                    let footer = footer_bits(slot);
                    let extra = match &block.aligned {
                        Some(tree) if footer >= 3 => {
                            let high = bits.read(footer - 3)? << 3;
                            high + tree.decode(bits)? as u32
                        }
                        _ => bits.read(footer)?,
                    };
                    let offset = (BASE[slot] + extra).wrapping_sub(2);
                    (offset, [offset, r0, r1])
                }
            };
            self.repeat = repeat;
            let offset = offset as usize;
            if offset == 0 || offset > self.filled {
                return Err(Error::Malformed(
                    "LZX match offset is outside the output or window",
                ));
            }
            if length > count - done {
                return Err(Error::Malformed(
                    "LZX match passes the end of its block or frame",
                ));
            }
            let size = self.window.len();
            let mut from = (self.wpos + size - offset) % size;
            for _ in 0..length {
                let byte = self.window[from];
                from += 1;
                if from == size {
                    from = 0;
                }
                self.put(byte);
                out.push(byte);
            }
            done += length;
        }
        Ok(())
    }
}

/// Reverse the E8 call translation of one frame. An absolute target stored after an `E8` byte becomes the
/// displacement again; `base` is the frame's position in the folder and the last [`E8_TAIL`] bytes are never touched.
/// The loop is `openspecs:MS-PATCH` section 2.2.2 (read 2026-12-20): a frame of 10 bytes or fewer is left alone, a
/// call is skipped over by five bytes whether or not it is translated, and the translation stops at the 32,768th
/// frame. That page describes LZX DELTA; for a cabinet the `makecab` vectors agree with it.
fn reverse_e8(frame: &mut [u8], file_size: i32, base: i32) {
    let mut i = 0;
    while i + E8_TAIL < frame.len() {
        if frame[i] != 0xE8 {
            i += 1;
            continue;
        }
        let here = base.wrapping_add(i as i32);
        let field = &mut frame[i + 1..i + 5];
        let value = i32::from_le_bytes([field[0], field[1], field[2], field[3]]);
        if value >= here.wrapping_neg() && value < file_size {
            let displacement = if value >= 0 {
                value.wrapping_sub(here)
            } else {
                value.wrapping_add(file_size)
            };
            field.copy_from_slice(&displacement.to_le_bytes());
        }
        i += 5;
    }
}
