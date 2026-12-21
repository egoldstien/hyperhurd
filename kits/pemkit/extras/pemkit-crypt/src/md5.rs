//! MD5 (RFC 1321), written from the RFC text for one purpose: OpenSSL's `EVP_BytesToKey` derivation of the legacy
//! encrypted PEM format (`docs/notes/decryption.md`). MD5 is broken for collision resistance and is used here only
//! because the format demands it; nothing new should be built on it.
//!
//! Sources, read through `primarysource` (`docs/sources.md`): RFC 1321 section 3.1 (padding), 3.2 (length, low-order
//! word first), 3.3 (the initial buffer), 3.4 (the four auxiliary functions, the per-step shifts and message word
//! orders, with the errata 551 and 585 that only fix the comment `t` to `i`), 3.5 (output, low-order byte of A first),
//! the constants `T[1..64]` from the reference implementation of Appendix A (`MD5Transform`), and the test suite at
//! the end of Appendix A.

/// `T[i]` for `i = 1..=64`: the constants of the `MD5Transform` listing of RFC 1321 Appendix A, in step order.
const T: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// The shift of each round, per position in the group of four steps (RFC 1321 section 3.4, `S11` to `S44`).
const S: [[u32; 4]; 4] = [
    [7, 12, 17, 22],
    [5, 9, 14, 20],
    [4, 11, 16, 23],
    [6, 10, 15, 21],
];

/// Run the 64 steps of RFC 1321 section 3.4 over one 16-word block.
// The names are those of RFC 1321 (A to D, F, X, T).
#[allow(clippy::many_single_char_names)]
fn block(state: &mut [u32; 4], chunk: &[u8]) {
    let mut x = [0u32; 16];
    for (word, bytes) in x.iter_mut().zip(chunk.chunks_exact(4)) {
        *word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    }
    let [mut a, mut b, mut c, mut d] = *state;
    for i in 0..64usize {
        let round = i / 16;
        let (f, k) = match round {
            0 => ((b & c) | (!b & d), i),
            1 => ((b & d) | (c & !d), (5 * i + 1) % 16),
            2 => (b ^ c ^ d, (3 * i + 5) % 16),
            _ => (c ^ (b | !d), (7 * i) % 16),
        };
        let sum = a.wrapping_add(f).wrapping_add(x[k]).wrapping_add(T[i]);
        let next_b = b.wrapping_add(sum.rotate_left(S[round][i % 4]));
        a = d;
        d = c;
        c = b;
        b = next_b;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}

/// The MD5 digest of `data` (RFC 1321 sections 3.1 to 3.5).
#[must_use]
pub fn md5(data: &[u8]) -> [u8; 16] {
    // Section 3.3: the initial buffer, low-order bytes first.
    let mut state = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let mut chunks = data.chunks_exact(64);
    for chunk in &mut chunks {
        block(&mut state, chunk);
    }
    // Sections 3.1 and 3.2: a 1 bit, zeros up to 56 octets mod 64, the 64-bit bit length low-order word first.
    let tail = chunks.remainder();
    let mut last = [0u8; 128];
    last[..tail.len()].copy_from_slice(tail);
    last[tail.len()] = 0x80;
    let padded = if tail.len() < 56 { 64 } else { 128 };
    let bits = (data.len() as u64).wrapping_mul(8);
    last[padded - 8..padded].copy_from_slice(&bits.to_le_bytes());
    for chunk in last[..padded].chunks_exact(64) {
        block(&mut state, chunk);
    }
    // Section 3.5: low-order byte of A first, high-order byte of D last.
    let mut out = [0u8; 16];
    for (dst, word) in out.chunks_exact_mut(4).zip(state) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    out
}
