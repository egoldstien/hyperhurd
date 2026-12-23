//! RFC 1951 inflate in safe Rust: stored, fixed-Huffman and dynamic blocks.
//!
//! The decoder works on a caller-owned buffer that already holds the history, so a distance may reach back
//! into bytes that came before this call (RFC 1951 section 3.2.3: a distance may cross block boundaries).
//! Code sets that are incomplete or over-subscribed are refused, except the single one-bit distance code that
//! RFC 1951 section 3.2.7 allows and an all-zero distance alphabet (a block of literals only).

use crate::Error;

const MAX_BITS: usize = 15;
const MAX_LIT: usize = 288;
const MAX_DIST: usize = 32;

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
/// Order in which the code-length code lengths are stored (RFC 1951 section 3.2.7).
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u32,
    cnt: u32,
}

impl Bits<'_> {
    /// Read `n` (at most 16) bits, least-significant bit first.
    fn take(&mut self, n: u32) -> Result<u32, Error> {
        while self.cnt < n {
            let b = *self
                .data
                .get(self.pos)
                .ok_or(Error::Malformed("deflate stream truncated"))?;
            self.pos += 1;
            self.buf |= u32::from(b) << self.cnt;
            self.cnt += 8;
        }
        let v = self.buf & ((1u32 << n) - 1);
        self.buf >>= n;
        self.cnt -= n;
        Ok(v)
    }

    /// Drop the bits left in the current byte.
    fn align(&mut self) {
        self.buf = 0;
        self.cnt = 0;
    }
}

/// A canonical Huffman decoder built from code lengths.
struct Huffman {
    count: [u16; MAX_BITS + 1],
    symbol: [u16; MAX_LIT],
}

impl Huffman {
    /// Build from `lengths`. `lenient` allows an incomplete set only when it has at most one code and that
    /// code is one bit long (the distance alphabet of RFC 1951 section 3.2.7).
    fn new(lengths: &[u8], lenient: bool) -> Result<Self, Error> {
        let mut h = Self {
            count: [0; MAX_BITS + 1],
            symbol: [0; MAX_LIT],
        };
        for &l in lengths {
            *h.count
                .get_mut(usize::from(l))
                .ok_or(Error::Malformed("code length out of range"))? += 1;
        }
        let used = lengths.len() - usize::from(h.count[0]);
        let mut left: i32 = 1;
        for &c in &h.count[1..] {
            left <<= 1;
            left -= i32::from(c);
            if left < 0 {
                return Err(Error::Malformed("over-subscribed Huffman code"));
            }
        }
        if left > 0 {
            let single = used == 1 && h.count[1] == 1;
            if !(lenient && (used == 0 || single)) {
                return Err(Error::Malformed("incomplete Huffman code"));
            }
        }
        let mut offs = [0u16; MAX_BITS + 2];
        for len in 1..=MAX_BITS {
            offs[len + 1] = offs[len] + h.count[len];
        }
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                let o = &mut offs[usize::from(l)];
                if let Some(slot) = h.symbol.get_mut(usize::from(*o)) {
                    *slot = u16::try_from(sym).map_err(|_| Error::Malformed("too many symbols"))?;
                }
                *o += 1;
            }
        }
        Ok(h)
    }

    fn decode(&self, bits: &mut Bits<'_>) -> Result<usize, Error> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..=MAX_BITS {
            code |= i32::try_from(bits.take(1)?).unwrap_or(0);
            let count = i32::from(self.count[len]);
            if code - count < first {
                let i = usize::try_from(index + (code - first))
                    .map_err(|_| Error::Malformed("bad Huffman code"))?;
                return self
                    .symbol
                    .get(i)
                    .map(|&s| usize::from(s))
                    .ok_or(Error::Malformed("bad Huffman code"));
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(Error::Malformed("invalid Huffman code"))
    }
}

/// Inflate the deflate stream in `input`, appending to `work`.
///
/// `work` on entry holds the history (any bytes a distance may reach). The output is what is appended;
/// it may not grow `work` by more than `max_out` bytes. Returns the number of input bytes consumed, which
/// ends at the byte holding the final block's last bit; bytes after it are not looked at.
///
/// # Errors
///
/// [`Error::Malformed`] for a truncated stream, a reserved block type, bad stored `LEN`/`NLEN`, an
/// incomplete or over-subscribed code set, an invalid symbol or a distance past the start of `work`;
/// [`Error::LimitExceeded`] when the output would pass `max_out`.
pub fn inflate(input: &[u8], work: &mut Vec<u8>, max_out: usize) -> Result<usize, Error> {
    let start = work.len();
    let mut bits = Bits {
        data: input,
        pos: 0,
        buf: 0,
        cnt: 0,
    };
    loop {
        let last = bits.take(1)? == 1;
        match bits.take(2)? {
            0 => stored(&mut bits, work, start, max_out)?,
            1 => {
                let mut l = [8u8; 288];
                l[144..256].fill(9);
                l[256..280].fill(7);
                let lit = Huffman::new(&l, false)?;
                let dist = Huffman::new(&[5u8; 32], false)?;
                codes(&mut bits, work, start, max_out, &lit, &dist)?;
            }
            2 => {
                let (lit, dist) = dynamic(&mut bits)?;
                codes(&mut bits, work, start, max_out, &lit, &dist)?;
            }
            _ => return Err(Error::Malformed("reserved deflate block type")),
        }
        if last {
            return Ok(bits.pos);
        }
    }
}

fn stored(
    bits: &mut Bits<'_>,
    work: &mut Vec<u8>,
    start: usize,
    max_out: usize,
) -> Result<(), Error> {
    bits.align();
    let len = bits.take(16)?;
    let nlen = bits.take(16)?;
    if len != !nlen & 0xFFFF {
        return Err(Error::Malformed("stored block LEN/NLEN mismatch"));
    }
    let len = len as usize;
    if work.len() - start + len > max_out {
        return Err(Error::LimitExceeded("inflate output"));
    }
    let end = bits
        .pos
        .checked_add(len)
        .ok_or(Error::Malformed("deflate stream truncated"))?;
    let chunk = bits
        .data
        .get(bits.pos..end)
        .ok_or(Error::Malformed("deflate stream truncated"))?;
    work.extend_from_slice(chunk);
    bits.pos = end;
    Ok(())
}

fn dynamic(bits: &mut Bits<'_>) -> Result<(Huffman, Huffman), Error> {
    let nlen = bits.take(5)? as usize + 257;
    let ndist = bits.take(5)? as usize + 1;
    let ncode = bits.take(4)? as usize + 4;
    if nlen > 286 {
        return Err(Error::Malformed("too many literal/length codes"));
    }
    let mut cl = [0u8; 19];
    for &i in &CL_ORDER[..ncode] {
        cl[i] = u8::try_from(bits.take(3)?).unwrap_or(0);
    }
    let clh = Huffman::new(&cl, false)?;
    let mut lengths = [0u8; MAX_LIT + MAX_DIST];
    let total = nlen + ndist;
    let mut i = 0;
    while i < total {
        let sym = clh.decode(bits)?;
        let (value, rep) = match sym {
            0..=15 => (u8::try_from(sym).unwrap_or(0), 1),
            16 => {
                let prev = i.checked_sub(1).and_then(|p| lengths.get(p)).copied();
                (
                    prev.ok_or(Error::Malformed("repeat with no previous length"))?,
                    3 + bits.take(2)? as usize,
                )
            }
            17 => (0, 3 + bits.take(3)? as usize),
            _ => (0, 11 + bits.take(7)? as usize),
        };
        if i + rep > total {
            return Err(Error::Malformed("code length repeat overruns"));
        }
        lengths[i..i + rep].fill(value);
        i += rep;
    }
    if lengths[256] == 0 {
        return Err(Error::Malformed("no end-of-block code"));
    }
    let lit = Huffman::new(&lengths[..nlen], false)?;
    let dist = Huffman::new(&lengths[nlen..total], true)?;
    Ok((lit, dist))
}

fn codes(
    bits: &mut Bits<'_>,
    work: &mut Vec<u8>,
    start: usize,
    max_out: usize,
    lit: &Huffman,
    dist: &Huffman,
) -> Result<(), Error> {
    loop {
        let sym = lit.decode(bits)?;
        if sym < 256 {
            if work.len() - start >= max_out {
                return Err(Error::LimitExceeded("inflate output"));
            }
            work.push(u8::try_from(sym).unwrap_or(0));
            continue;
        }
        if sym == 256 {
            return Ok(());
        }
        {
            let li = sym - 257;
            let (&base, &extra) = LEN_BASE
                .get(li)
                .zip(LEN_EXTRA.get(li))
                .ok_or(Error::Malformed("invalid length code"))?;
            let len = usize::from(base) + bits.take(u32::from(extra))? as usize;
            let di = dist.decode(bits)?;
            let (&dbase, &dextra) = DIST_BASE
                .get(di)
                .zip(DIST_EXTRA.get(di))
                .ok_or(Error::Malformed("invalid distance code"))?;
            let d = usize::from(dbase) + bits.take(u32::from(dextra))? as usize;
            if d > work.len() {
                return Err(Error::Malformed("distance past the start of the history"));
            }
            if work.len() - start + len > max_out {
                return Err(Error::LimitExceeded("inflate output"));
            }
            // Overlapping copies are defined byte by byte (RFC 1951 section 3.2.3).
            let from = work.len() - d;
            for k in 0..len {
                let b = work[from + k];
                work.push(b);
            }
        }
    }
}
