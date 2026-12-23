//! The RFC 4518 string preparation for the `caseIgnoreMatch` family: the six steps of RFC 4518 section 2 applied to
//! an attribute value or a non-substring assertion value, with the case folding of RFC 3454 B.2.
//!
//! 1. **Transcode** (2.1): the input is a `&str`, already Unicode. `PrintableString` is its ASCII subset. Transcoding
//!    a `TeletexString` is "a local matter" there and is not built; the caller does not pass one.
//! 2. **Map** (2.2): the code points of paragraphs 1, 3 and the ZERO WIDTH SPACE of paragraph 4 map to nothing, TAB,
//!    LF, VT, FF, CR and NEL map to SPACE, the separators of paragraph 4 map to SPACE, and every other code point is
//!    case folded by RFC 3454 B.2 (paragraph 5). Erratum 860 of RFC 4518 (verified) reads the variation selector range
//!    `FF00-FE0F` as `FE00-FE0F`; so does this module.
//! 3. **Normalize** (2.3): Unicode Form KC. The data is that of Unicode 3.2.0 (`unidata`), the repertoire of RFC 4518
//!    (paragraph 4 of section 2).
//! 4. **Prohibit** (2.4): the unassigned code points of RFC 3454 Table A.1, Table C.8, C.3, C.4, C.5 and U+FFFD. Any
//!    one in the normalized string fails the step; RFC 4518 section 2 says a failure makes the assertion Undefined.
//! 5. **Check bidi** (2.5): "Bidirectional characters are ignored": nothing to do.
//! 6. **Insignificant space handling** (2.6.1) for attribute values and non-substring assertion values. A space is a
//!    SPACE not followed by a combining mark (the marks are RFC 4518 Appendix A).
//!
//! A string with no non-space character prepares to exactly two SPACEs; every other string starts and ends with
//! exactly one SPACE and has every inner run of spaces replaced by exactly two.

use super::unidata as data;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

/// The Unicode release the normalization and the stringprep tables follow (RFC 4518 section 2, paragraph 4).
pub const UNICODE_VERSION: &str = data::UNICODE_VERSION;

/// Why a string could not be prepared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrepError {
    /// A code point of the normalized string is prohibited (RFC 4518 2.4): the match is Undefined (RFC 4518 section 2).
    Prohibited,
}

/// RFC 4518 2.2 paragraphs 1, 3 and 4 (U+200B): mapped to nothing. Listed in the order of the RFC.
const MAP_TO_NOTHING: [(u32, u32); 23] = [
    (0x00AD, 0x00AD),
    (0x1806, 0x1806),
    (0x034F, 0x034F),
    (0x180B, 0x180D),
    (0xFE00, 0xFE0F),
    (0xFFFC, 0xFFFC),
    (0x0000, 0x0008),
    (0x000E, 0x001F),
    (0x007F, 0x0084),
    (0x0086, 0x009F),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x180E, 0x180E),
    (0x200C, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2063),
    (0x206A, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
    (0x200B, 0x200B),
];

/// RFC 4518 2.2 paragraph 2 (TAB, LF, VT, FF, CR, NEL) and paragraph 4 (the separators): mapped to SPACE.
const MAP_TO_SPACE: [(u32, u32); 10] = [
    (0x0009, 0x000D),
    (0x0085, 0x0085),
    (0x0020, 0x0020),
    (0x00A0, 0x00A0),
    (0x1680, 0x1680),
    (0x2000, 0x200A),
    (0x2028, 0x2029),
    (0x202F, 0x202F),
    (0x205F, 0x205F),
    (0x3000, 0x3000),
];

fn in_pairs(table: &[(u32, u32)], c: u32) -> bool {
    table.iter().any(|&(lo, hi)| lo <= c && c <= hi)
}

fn in_sorted_ranges(table: &[(u32, u32)], c: u32) -> bool {
    table
        .binary_search_by(|&(lo, hi)| {
            if hi < c {
                Ordering::Less
            } else if lo > c {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        })
        .is_ok()
}

fn is_prohibited(c: u32) -> bool {
    c == 0xFFFD
        || in_sorted_ranges(&data::UNASSIGNED, c)
        || in_sorted_ranges(&data::DISPLAY_OR_DEPRECATED, c)
        || in_sorted_ranges(&data::PRIVATE_USE, c)
        || in_sorted_ranges(&data::NON_CHARACTER, c)
        || in_sorted_ranges(&data::SURROGATES, c)
}

fn is_combining_mark(c: u32) -> bool {
    in_sorted_ranges(&data::COMBINING_MARKS, c)
}

fn ccc(c: u32) -> u8 {
    if c < 0x300 {
        return 0;
    }
    data::CCC
        .binary_search_by(|&(lo, hi, _)| {
            if hi < c {
                Ordering::Less
            } else if lo > c {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        })
        .map_or(0, |i| data::CCC[i].2)
}

const SBASE: u32 = 0xAC00;
const LBASE: u32 = 0x1100;
const VBASE: u32 = 0x1161;
const TBASE: u32 = 0x11A7;
const LCOUNT: u32 = 19;
const VCOUNT: u32 = 21;
const TCOUNT: u32 = 28;
const NCOUNT: u32 = VCOUNT * TCOUNT;
const SCOUNT: u32 = LCOUNT * NCOUNT;

/// Append the full compatibility decomposition of `c` (Hangul syllables algorithmically).
fn decompose(c: u32, out: &mut Vec<u32>) {
    if (SBASE..SBASE + SCOUNT).contains(&c) {
        let s = c - SBASE;
        out.push(LBASE + s / NCOUNT);
        out.push(VBASE + (s % NCOUNT) / TCOUNT);
        if s % TCOUNT != 0 {
            out.push(TBASE + s % TCOUNT);
        }
        return;
    }
    if c >= 0xA0 {
        if let Ok(i) = data::DECOMP.binary_search_by_key(&c, |e| e.0) {
            let (_, off, len) = data::DECOMP[i];
            let (off, len) = (usize::from(off), usize::from(len));
            out.extend_from_slice(&data::DECOMP_POOL[off..off + len]);
            return;
        }
    }
    out.push(c);
}

/// The primary composite of the pair, if any (Hangul syllables algorithmically).
fn compose_pair(first: u32, second: u32) -> Option<u32> {
    if (LBASE..LBASE + LCOUNT).contains(&first) && (VBASE..VBASE + VCOUNT).contains(&second) {
        return Some(SBASE + ((first - LBASE) * VCOUNT + (second - VBASE)) * TCOUNT);
    }
    if (SBASE..SBASE + SCOUNT).contains(&first)
        && (first - SBASE) % TCOUNT == 0
        && (TBASE + 1..TBASE + TCOUNT).contains(&second)
    {
        return Some(first + (second - TBASE));
    }
    data::COMPOSE
        .binary_search_by(|&(a, b, _)| (a, b).cmp(&(first, second)))
        .ok()
        .map(|i| data::COMPOSE[i].2)
}

/// Unicode Form KC (compatibility composed) of `text`, with the Unicode 3.2.0 data of this crate.
#[must_use]
pub fn nfkc(text: &str) -> String {
    let code_points: Vec<u32> = text.chars().map(u32::from).collect();
    from_code_points(&nfkc_code_points(&code_points))
}

fn nfkc_code_points(input: &[u32]) -> Vec<u32> {
    let mut d: Vec<u32> = Vec::with_capacity(input.len());
    for &c in input {
        decompose(c, &mut d);
    }
    // Canonical ordering: a stable sort of every maximal run of non-starters by combining class.
    let mut i = 0;
    while i < d.len() {
        if ccc(d[i]) == 0 {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < d.len() && ccc(d[j]) != 0 {
            j += 1;
        }
        d[i..j].sort_by_key(|&c| ccc(c));
        i = j;
    }
    // Canonical composition.
    let mut out: Vec<u32> = Vec::with_capacity(d.len());
    let mut starter: Option<usize> = None;
    let mut last_class = 0u8;
    for c in d {
        let class = ccc(c);
        if let Some(s) = starter {
            let adjacent = out.len() - 1 == s;
            let blocked = !adjacent && last_class >= class;
            if !blocked {
                if let Some(p) = compose_pair(out[s], c) {
                    out[s] = p;
                    continue;
                }
            }
        }
        if class == 0 {
            starter = Some(out.len());
        }
        last_class = class;
        out.push(c);
    }
    out
}

fn from_code_points(cps: &[u32]) -> String {
    cps.iter()
        .map(|&c| char::from_u32(c).unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// Step 2 of RFC 4518: map a string to the code points of the mapped string.
fn map(text: &str) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::with_capacity(text.len());
    for ch in text.chars() {
        let c = u32::from(ch);
        if in_pairs(&MAP_TO_NOTHING, c) {
            continue;
        }
        if in_pairs(&MAP_TO_SPACE, c) {
            out.push(0x20);
            continue;
        }
        match data::CASE_FOLD.binary_search_by_key(&c, |e| e.0) {
            Ok(i) => {
                let (_, off, len) = data::CASE_FOLD[i];
                let (off, len) = (usize::from(off), usize::from(len));
                out.extend_from_slice(&data::CASE_FOLD_POOL[off..off + len]);
            }
            Err(_) => out.push(c),
        }
    }
    out
}

/// RFC 4518 section 2: prepare `text` for `caseIgnoreMatch` as an attribute value or a non-substring assertion value.
///
/// # Errors
/// [`PrepError::Prohibited`] when the normalized string holds a prohibited code point (RFC 4518 2.4).
pub fn prepare(text: &str) -> Result<String, PrepError> {
    // 1. Transcode: `text` is Unicode. 2. Map. 3. Normalize.
    let normalized = nfkc_code_points(&map(text));
    // 4. Prohibit. 5. Check bidi: ignored (RFC 4518 2.5).
    if normalized.iter().any(|&c| is_prohibited(c)) {
        return Err(PrepError::Prohibited);
    }
    // 6. Insignificant space handling (2.6.1). A space is a SPACE followed by no combining mark.
    let is_space = |i: usize| {
        normalized[i] == 0x20 && !normalized.get(i + 1).is_some_and(|&n| is_combining_mark(n))
    };
    let mut out: Vec<u32> = Vec::with_capacity(normalized.len() + 2);
    if (0..normalized.len()).all(is_space) {
        return Ok(String::from("  "));
    }
    out.push(0x20);
    let mut run = 0usize;
    for (i, &c) in normalized.iter().enumerate() {
        if is_space(i) {
            run += 1;
            continue;
        }
        if run > 0 && out.len() > 1 {
            out.extend_from_slice(&[0x20, 0x20]);
        }
        run = 0;
        out.push(c);
    }
    out.push(0x20);
    Ok(from_code_points(&out))
}

#[cfg(test)]
mod tests;
