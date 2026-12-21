//! Constant-time lookup in an S-box, for the ciphers that are specified with tables and are not bitsliced.
//!
//! A table indexed by a secret octet is the textbook cache-timing leak (`docs/notes/constant-time.md`). Here every
//! lookup reads **every** entry of the table, in a fixed order, and keeps the one whose position equals the index by
//! masking: the addresses touched, the branches taken and the loop counts depend on the table's public length only. It is
//! a cost of 256 entries per lookup instead of one, which is why these ciphers are not fast. Whether the compiler keeps
//! the shape cannot be guaranteed from safe Rust (the same caveat as `des.rs`); `black_box` on the accumulated result
//! stops the obvious rewrite into an indexed load.

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::too_many_lines,
    reason = "the specifications' own names (L, R, K, S, x0..x15, a_1, a_0) and 8-, 16-, 32- and 64-bit word splits of the algorithms"
)]

use core::hint::black_box;

/// All ones when `a == b`, else zero, without a branch.
#[inline]
const fn eq_mask8(a: u32, b: u32) -> u32 {
    // `(a ^ b)` is 0 to 255; subtracting 1 borrows into the high bits only when it is zero.
    0u32.wrapping_sub(((a ^ b).wrapping_sub(1) >> 8) & 1)
}

/// `table[x]` by a scan of all 256 entries.
#[inline]
pub(crate) fn lookup8(table: &[u8; 256], x: u8) -> u8 {
    let mut out = 0u32;
    for (i, &t) in table.iter().enumerate() {
        out |= u32::from(t) & eq_mask8(i as u32, u32::from(x));
    }
    black_box(out as u8)
}

/// `table[x]` for a 32-bit table, by a scan of all 256 entries.
#[inline]
pub(crate) fn lookup32(table: &[u32; 256], x: u8) -> u32 {
    let mut out = 0u32;
    for (i, &t) in table.iter().enumerate() {
        out |= t & eq_mask8(i as u32, u32::from(x));
    }
    black_box(out)
}

/// `table[x]` for a table of `N` octets with `N <= 256`, `x < N` (the 16-entry boxes of the 4-bit S-boxes).
#[inline]
pub(crate) fn lookup_small<const N: usize>(table: &[u8; N], x: u8) -> u8 {
    let mut out = 0u32;
    for (i, &t) in table.iter().enumerate() {
        out |= u32::from(t) & eq_mask8(i as u32, u32::from(x));
    }
    black_box(out as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookups_equal_indexing_for_every_index() {
        let mut t8 = [0u8; 256];
        let mut t32 = [0u32; 256];
        for i in 0..256usize {
            t8[i] = (i as u8).wrapping_mul(37).wrapping_add(11);
            t32[i] = (i as u32).wrapping_mul(0x9e37_79b9) ^ 0xdead_beef;
        }
        let small = [9u8, 8, 7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10];
        for x in 0..=255u8 {
            assert_eq!(lookup8(&t8, x), t8[usize::from(x)]);
            assert_eq!(lookup32(&t32, x), t32[usize::from(x)]);
        }
        for x in 0..16u8 {
            assert_eq!(lookup_small(&small, x), small[usize::from(x)]);
        }
    }
}
