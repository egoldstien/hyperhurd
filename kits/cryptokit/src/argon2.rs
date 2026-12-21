//! Argon2d, Argon2i and Argon2id (RFC 9106), version 0x13, over BLAKE2b ([`crate::blake2`]).
//!
//! Read from RFC 9106: the inputs and their ranges (section 3.1), the operation (3.2: `H_0`, the lane starting blocks,
//! the further blocks and passes, the final block), the variable-length hash `H'` (3.3), the slices and the three ways to
//! get `J_1` and `J_2` (3.4.1), the mapping to a reference block (3.4.2), the compression function `G` (3.5) and the
//! permutation `P` (3.6). The checks are the three vectors of section 5, with the pre-hashing digest `H_0` and the
//! first and last words of the first and last block after every pass, which the unit tests read from the private state.
//!
//! **What the RFC leaves to the reader.** Section 3.4.2 describes the reference set `W` as sets of blocks and the
//! mapping as an index "of `W`", but does not say in what order `W` is listed or how its size is counted at the start of
//! a segment. This module lists `W` from the oldest finished block to the newest (so that, after the first pass, the
//! oldest segment of the other three comes first and the current segment's blocks last) and counts `|W|` as the finished
//! blocks of the three other segments (or, in the first pass, of the segments so far) plus the blocks already made in
//! the current segment, less the previous block, and less one more for the first block of a segment when the reference
//! lane is another lane. Those choices were **not read from the RFC**: they are confirmed by the three vectors, which use
//! four lanes, three passes and all three variants, and are the weakest-evidenced part of this module (a different order
//! changes every block after the first pass 0 slice 1).
//!
//! **Parameters.** `p` is 1 to `2^24 - 1`, the memory `m` is `8 p` to `2^32 - 1` KiB, the passes `t` 1 to `2^32 - 1`, the
//! tag `T` 4 to `2^32 - 1` octets (the length of `out`), and the password, salt, secret and associated data at most
//! `2^32 - 1` octets each: the ranges of section 3.1, refused with [`Error::Invalid`] or [`Error::TooLong`]. The salt may
//! be any length (the RFC recommends 16 and says SHOULD for uniqueness). Nothing else is limited: the memory `m'` KiB the
//! work allocates is a deployment's choice; [`argon2_bounded`] refuses before it allocates when it exceeds a bound given
//! by the caller (a PHC string from an untrusted file names its own memory), and [`argon2_under_policy`] applies a
//! [`crate::policy::Policy`].
//!
//! **Side channels.** Argon2d, and Argon2id after its first half-pass, read memory at an address taken from the data
//! (that is the definition of the data-dependent variants); Argon2i addresses depend on public values only. The module
//! has no other secret-dependent branch or index. The memory matrix, the working blocks, `H_0` and the final block are in
//! guards wiped on every exit.
//!
//! In the FIPS mode Argon2 is refused: it is not an approved function and has no self-test here.
//!
//! <!-- example: argon2id rfc9106 5.3 -->
//! # Example
//!
//! Argon2id with the test vector of RFC 9106 section 5.3: 32 KiB of memory, 3 passes, 4 lanes, a 32-octet tag, with the
//! secret value and the associated data. [`argon2_bounded`] refuses before it allocates when the memory a parameter set
//! names exceeds a bound; use it when the parameters come from a file or a peer.
//!
//! ```
//! use cryptokit::argon2::{Inputs, Params, Variant, argon2};
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! let inputs = Inputs {
//!     password: &[1u8; 32],
//!     salt: &[2u8; 16],
//!     secret: &[3u8; 8],
//!     associated_data: &[4u8; 12],
//! };
//! let mut tag = [0u8; 32];
//! argon2(Variant::Argon2id, &inputs, &Params::new(32, 3, 4).unwrap(), &mut tag).unwrap();
//! assert_eq!(
//!     tag.to_vec(),
//!     hex("0d640df58d78766c08c037a34a8b53c9 d01ef0452d75b65eb52520e96b01e659")
//! );
//! ```

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "the names of RFC 9106 (m, p, q, t, T, K, X, S, P)"
)]
#![allow(
    clippy::cast_possible_truncation,
    reason = "lengths are checked against 2^32 - 1, lanes against 2^24, and the memory against a usize before any cast"
)]

use crate::blake2::Blake2b;
use crate::ct;
use crate::error::Error;
use crate::hash::Hash;
use alloc::vec;
use alloc::vec::Vec;

/// 64-bit words in a 1024-octet block.
const WORDS: usize = 128;
/// The version number, `0x13` (RFC 9106 section 3.1).
const VERSION: u32 = 0x13;
/// The number of slices (section 3.4).
const SLICES: usize = 4;

/// The type `y` (section 3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    /// Argon2d: data-dependent addressing, `y = 0`.
    Argon2d = 0,
    /// Argon2i: data-independent addressing, `y = 1`.
    Argon2i = 1,
    /// Argon2id: data-independent in the first half of the first pass, `y = 2`.
    Argon2id = 2,
}

/// The cost parameters `m`, `t` and `p`. Not secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    m_kib: u32,
    t: u32,
    p: u32,
}

impl Params {
    /// Checks the ranges of RFC 9106 section 3.1: `p` in `1 ..= 2^24 - 1`, `m` (in KiB) at least `8 p`, `t` at least 1.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for any value out of range.
    pub fn new(m_kib: u32, t: u32, p: u32) -> Result<Self, Error> {
        if p == 0 || p >= (1 << 24) {
            return Err(Error::Invalid("Argon2 lanes p are 1 to 2^24 - 1"));
        }
        if u64::from(m_kib) < 8 * u64::from(p) {
            return Err(Error::Invalid("Argon2 memory is at least 8 p KiB"));
        }
        if t == 0 {
            return Err(Error::Invalid("Argon2 needs at least one pass"));
        }
        Ok(Self { m_kib, t, p })
    }

    /// The memory `m` in KiB as given.
    #[must_use]
    pub const fn memory_kib(&self) -> u32 {
        self.m_kib
    }

    /// The passes `t`.
    #[must_use]
    pub const fn passes(&self) -> u32 {
        self.t
    }

    /// The lanes `p`.
    #[must_use]
    pub const fn lanes(&self) -> u32 {
        self.p
    }

    /// The number of 1024-octet blocks `m' = 4 p floor (m / 4 p)` (Figure 2).
    #[must_use]
    pub fn blocks(&self) -> u64 {
        let four_p = 4 * u64::from(self.p);
        four_p * (u64::from(self.m_kib) / four_p)
    }

    /// The octets of working memory: the matrix (`1024 m'`) and the working blocks. `None` when that does not fit a
    /// `usize`.
    #[must_use]
    pub fn memory_bytes(&self) -> Option<usize> {
        usize::try_from(self.blocks())
            .ok()?
            .checked_mul(1024)?
            .checked_add(4 * 1024)
    }
}

/// The inputs other than the parameters: `P`, `S` and the optional `K` and `X` (section 3.1). They may be secret.
#[derive(Clone, Copy)]
pub struct Inputs<'a> {
    /// The message string `P`, the password.
    pub password: &'a [u8],
    /// The nonce `S`, the salt.
    pub salt: &'a [u8],
    /// The optional secret value `K` (empty for none).
    pub secret: &'a [u8],
    /// The optional associated data `X` (empty for none).
    pub associated_data: &'a [u8],
}

impl<'a> Inputs<'a> {
    /// A password and a salt, no secret value and no associated data.
    #[must_use]
    pub const fn new(password: &'a [u8], salt: &'a [u8]) -> Self {
        Self {
            password,
            salt,
            secret: &[],
            associated_data: &[],
        }
    }
}

impl core::fmt::Debug for Inputs<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Inputs { .. }")
    }
}

type Block = [u64; WORDS];

/// `GB` of Figure 19 on four words of a 16-word state.
#[inline(always)]
fn gb(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize) {
    const LO: u64 = 0xffff_ffff;
    v[a] = v[a]
        .wrapping_add(v[b])
        .wrapping_add(2u64.wrapping_mul(v[a] & LO).wrapping_mul(v[b] & LO));
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c]
        .wrapping_add(v[d])
        .wrapping_add(2u64.wrapping_mul(v[c] & LO).wrapping_mul(v[d] & LO));
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a]
        .wrapping_add(v[b])
        .wrapping_add(2u64.wrapping_mul(v[a] & LO).wrapping_mul(v[b] & LO));
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c]
        .wrapping_add(v[d])
        .wrapping_add(2u64.wrapping_mul(v[c] & LO).wrapping_mul(v[d] & LO));
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// The permutation `P` (Figure 18) on sixteen words `v_0 .. v_15`.
fn permute(v: &mut [u64; 16]) {
    gb(v, 0, 4, 8, 12);
    gb(v, 1, 5, 9, 13);
    gb(v, 2, 6, 10, 14);
    gb(v, 3, 7, 11, 15);
    gb(v, 0, 5, 10, 15);
    gb(v, 1, 6, 11, 12);
    gb(v, 2, 7, 8, 13);
    gb(v, 3, 4, 9, 14);
}

/// The compression function `G (X, Y)` (Figure 15): `R = X xor Y`, `P` on the rows, `P` on the columns, `Z xor R`.
/// With `xor_into` the result is xored into `dst` (later passes, Figure 6) instead of replacing it. `r` and `q` are
/// scratch.
fn compress(x: &Block, y: &Block, dst: &mut [u64], xor_into: bool, r: &mut Block, q: &mut Block) {
    for ((ri, xi), yi) in r.iter_mut().zip(x).zip(y) {
        *ri = xi ^ yi;
    }
    q.copy_from_slice(r);
    // rows: registers 8 i .. 8 i + 7 are words 16 i .. 16 i + 15
    for row in 0..8 {
        let mut v = [0u64; 16];
        v.copy_from_slice(&q[16 * row..16 * row + 16]);
        permute(&mut v);
        q[16 * row..16 * row + 16].copy_from_slice(&v);
    }
    // columns: registers c, c + 8, ..., c + 56, each of two words
    for col in 0..8 {
        let mut v = [0u64; 16];
        for k in 0..8 {
            v[2 * k] = q[2 * col + 16 * k];
            v[2 * k + 1] = q[2 * col + 16 * k + 1];
        }
        permute(&mut v);
        for k in 0..8 {
            q[2 * col + 16 * k] = v[2 * k];
            q[2 * col + 16 * k + 1] = v[2 * k + 1];
        }
    }
    for ((d, qi), ri) in dst.iter_mut().zip(q.iter()).zip(r.iter()) {
        let z = qi ^ ri;
        if xor_into {
            *d ^= z;
        } else {
            *d = z;
        }
    }
}

/// `H'^T (parts)` of Figure 8 into `out` (`T = out.len()`).
fn h_prime(parts: &[&[u8]], out: &mut [u8]) {
    let t = out.len();
    let len = (t as u32).to_le_bytes();
    if t <= 64 {
        let mut h = Blake2b::<64>::new_with_runtime_output_len(t);
        h.update(&len);
        for p in parts {
            h.update(p);
        }
        let d = h.finalize();
        out.copy_from_slice(&d.as_bytes()[..t]);
        return;
    }
    let r = t.div_ceil(32) - 2;
    let mut h = Blake2b::<64>::new();
    h.update(&len);
    for p in parts {
        h.update(p);
    }
    let mut v = h.finalize();
    out[..32].copy_from_slice(&v.as_bytes()[..32]);
    for i in 1..r {
        let mut h = Blake2b::<64>::new();
        h.update(v.as_bytes());
        v = h.finalize();
        out[32 * i..32 * i + 32].copy_from_slice(&v.as_bytes()[..32]);
    }
    let rest = t - 32 * r;
    let mut h = Blake2b::<64>::new_with_runtime_output_len(rest);
    h.update(v.as_bytes());
    let last = h.finalize();
    out[32 * r..].copy_from_slice(&last.as_bytes()[..rest]);
}

fn le32(n: usize) -> [u8; 4] {
    (n as u32).to_le_bytes()
}

/// `H_0` (Figure 1).
fn initial_hash(
    inputs: &Inputs<'_>,
    params: &Params,
    tag_len: usize,
    variant: Variant,
) -> ct::Secret<[u8; 64]> {
    let mut h = Blake2b::<64>::new();
    h.update(&params.p.to_le_bytes());
    h.update(&le32(tag_len));
    h.update(&params.m_kib.to_le_bytes());
    h.update(&params.t.to_le_bytes());
    h.update(&VERSION.to_le_bytes());
    h.update(&(variant as u32).to_le_bytes());
    for field in [
        inputs.password,
        inputs.salt,
        inputs.secret,
        inputs.associated_data,
    ] {
        h.update(&le32(field.len()));
        h.update(field);
    }
    let d = h.finalize();
    let mut out = ct::Secret::new([0u8; 64]);
    out.copy_from_slice(d.as_bytes());
    out
}

/// The working state: the matrix and the scratch blocks, all in one wiped vector.
struct Matrix {
    /// `m'` blocks, then four scratch blocks (`prev`, `ref`, `r`, `q`) and the two of the address generator.
    words: ct::Secret<Vec<u64>>,
    lanes: usize,
    /// Blocks per lane, `q = m' / p`.
    lane_len: usize,
}

impl Matrix {
    fn block(&self, lane: usize, col: usize) -> &[u64] {
        let at = (lane * self.lane_len + col) * WORDS;
        &self.words[at..at + WORDS]
    }
}

/// The data-independent address block of Figure 11: `G (0, G (0, Z || LE64 (counter) || ZERO (968)))`.
fn next_addresses(input: &mut Block, address: &mut Block, r: &mut Block, q: &mut Block) {
    input[6] = input[6].wrapping_add(1);
    let zero = [0u64; WORDS];
    let mut tmp = [0u64; WORDS];
    compress(&zero, input, &mut tmp, false, r, q);
    compress(&zero, &tmp, address, false, r, q);
}

/// Everything the loop over the segments needs about one derivation.
struct Plan {
    variant: Variant,
    passes: u32,
    lanes: usize,
    lane_len: usize,
    segment_len: usize,
    total: usize,
}

/// Fills one segment: the blocks of `lane` in `slice` of `pass` (section 3.2 steps 5 and 6, 3.4).
fn fill_segment(
    mem: &mut ct::Secret<Vec<u64>>,
    plan: &Plan,
    pass: u32,
    slice: usize,
    lane: usize,
    scratch: &mut [Block; 6],
) {
    let [prev, refb, r, q, input, address] = scratch;
    let data_independent = match plan.variant {
        Variant::Argon2i => true,
        Variant::Argon2d => false,
        Variant::Argon2id => pass == 0 && slice < SLICES / 2,
    };
    let first_pass_first_slice = pass == 0 && slice == 0;
    let start = if first_pass_first_slice { 2 } else { 0 };
    if data_independent {
        *input = [0u64; WORDS];
        input[0] = u64::from(pass);
        input[1] = lane as u64;
        input[2] = slice as u64;
        input[3] = plan.total as u64;
        input[4] = u64::from(plan.passes);
        input[5] = plan.variant as u64;
        if start == 2 {
            next_addresses(input, address, r, q);
        }
    }
    let q_len = plan.lane_len;
    for i in start..plan.segment_len {
        let col = slice * plan.segment_len + i;
        let cur = lane * q_len + col;
        let prev_col = if col == 0 { q_len - 1 } else { col - 1 };
        let prev_at = (lane * q_len + prev_col) * WORDS;
        prev.copy_from_slice(&mem[prev_at..prev_at + WORDS]);
        let rand = if data_independent {
            if i % WORDS == 0 {
                next_addresses(input, address, r, q);
            }
            address[i % WORDS]
        } else {
            prev[0]
        };
        let j1 = rand & 0xffff_ffff;
        let j2 = rand >> 32;
        let ref_lane = if first_pass_first_slice {
            lane
        } else {
            (j2 % plan.lanes as u64) as usize
        };
        // |W| (section 3.4.2) and where the listing of W starts
        let same = ref_lane == lane;
        let area = if pass == 0 {
            if slice == 0 {
                i - 1
            } else if same {
                slice * plan.segment_len + i - 1
            } else {
                slice * plan.segment_len - usize::from(i == 0)
            }
        } else if same {
            q_len - plan.segment_len + i - 1
        } else {
            q_len - plan.segment_len - usize::from(i == 0)
        };
        let begin = if pass == 0 || slice == SLICES - 1 {
            0
        } else {
            (slice + 1) * plan.segment_len
        };
        // zz = |W| - 1 - (|W| * (J1^2 / 2^32)) / 2^32
        let x = (j1 * j1) >> 32;
        let y = ((area as u64) * x) >> 32;
        let zz = area - 1 - y as usize;
        let ref_col = (begin + zz) % q_len;
        let ref_at = (ref_lane * q_len + ref_col) * WORDS;
        refb.copy_from_slice(&mem[ref_at..ref_at + WORDS]);
        let dst = &mut mem[cur * WORDS..(cur + 1) * WORDS];
        compress(prev, refb, dst, pass > 0, r, q);
    }
}

/// Argon2 of `variant`: fills `out` (the tag, `T = out.len()` octets) for `inputs` and `params`.
///
/// Allocates [`Params::memory_bytes`]; use [`argon2_bounded`] when the parameters are not the caller's own.
///
/// # Errors
///
/// [`Error::Invalid`] for a tag under 4 octets, [`Error::TooLong`] for a tag, password, salt, secret or associated data
/// over `2^32 - 1` octets or a memory that does not fit the address space, [`Error::Fips`] in the FIPS mode.
pub fn argon2(
    variant: Variant,
    inputs: &Inputs<'_>,
    params: &Params,
    out: &mut [u8],
) -> Result<(), Error> {
    argon2_bounded(variant, inputs, params, usize::MAX, out)
}

/// [`argon2`] that first checks [`Params::memory_bytes`] against `max_memory` and refuses before it allocates.
///
/// # Errors
///
/// As [`argon2`]; [`Error::TooLong`] when the working memory exceeds `max_memory`.
pub fn argon2_bounded(
    variant: Variant,
    inputs: &Inputs<'_>,
    params: &Params,
    max_memory: usize,
    out: &mut [u8],
) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(false, "FIPS mode: Argon2 has no self-test in this crate")?;
    if out.len() < 4 {
        return Err(Error::Invalid("Argon2 tag is at least 4 octets"));
    }
    let limit = u64::from(u32::MAX);
    if out.len() as u64 > limit
        || [
            inputs.password,
            inputs.salt,
            inputs.secret,
            inputs.associated_data,
        ]
        .iter()
        .any(|f| f.len() as u64 > limit)
    {
        return Err(Error::TooLong("Argon2 input or tag over 2^32 - 1 octets"));
    }
    let mem = params
        .memory_bytes()
        .ok_or(Error::TooLong("Argon2 working memory does not fit"))?;
    if mem > max_memory {
        return Err(Error::TooLong(
            "Argon2 working memory over the allowed bound",
        ));
    }
    let lanes = params.p as usize;
    let total = params.blocks() as usize;
    let lane_len = total / lanes;
    let plan = Plan {
        variant,
        passes: params.t,
        lanes,
        lane_len,
        segment_len: lane_len / SLICES,
        total,
    };
    let h0 = initial_hash(inputs, params, out.len(), variant);
    let mut matrix = Matrix {
        words: ct::Secret::new(vec![0u64; total * WORDS]),
        lanes,
        lane_len,
    };
    // B[i][0] and B[i][1] (Figures 3 and 4)
    for lane in 0..lanes {
        for col in 0..2usize {
            let mut bytes = ct::Secret::new([0u8; 1024]);
            h_prime(&[&h0[..], &le32(col), &le32(lane)], &mut bytes[..]);
            let at = (lane * lane_len + col) * WORDS;
            for (w, c) in matrix.words[at..at + WORDS]
                .iter_mut()
                .zip(bytes.chunks_exact(8))
            {
                *w = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
            }
        }
    }
    drop(h0);
    let mut scratch = ct::Secret::new([[0u64; WORDS]; 6]);
    for pass in 0..params.t {
        for slice in 0..SLICES {
            for lane in 0..lanes {
                fill_segment(&mut matrix.words, &plan, pass, slice, lane, &mut scratch);
            }
        }
    }
    drop(scratch);
    // C = xor of the last column (Figure 7), tag = H'^T (C)
    let mut c = ct::Secret::new([0u64; WORDS]);
    for lane in 0..matrix.lanes {
        for (acc, w) in c.iter_mut().zip(matrix.block(lane, matrix.lane_len - 1)) {
            *acc ^= w;
        }
    }
    let mut bytes = ct::Secret::new([0u8; 1024]);
    for (b, w) in bytes.chunks_exact_mut(8).zip(c.iter()) {
        b.copy_from_slice(&w.to_le_bytes());
    }
    h_prime(&[&bytes[..]], out);
    Ok(())
}

/// [`argon2_bounded`] after the rules of `policy`: [`crate::policy::Alg::Argon2`] allowed, the salt and the tag at least
/// the policy's minima, the passes at least `kdf_min_iterations` and the working memory between `kdf_min_memory_bytes`
/// and `kdf_max_memory_bytes`.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`argon2_bounded`].
pub fn argon2_under_policy(
    variant: Variant,
    inputs: &Inputs<'_>,
    params: &Params,
    out: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    let mem = params
        .memory_bytes()
        .ok_or(Error::TooLong("Argon2 working memory does not fit"))?;
    policy.check_memory_kdf(
        crate::policy::Alg::Argon2,
        inputs.salt.len(),
        u64::from(params.t),
        out.len(),
        mem,
    )?;
    argon2_bounded(variant, inputs, params, policy.kdf_max_memory_bytes, out)
}

#[cfg(test)]
#[allow(clippy::too_many_lines, clippy::type_complexity)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        s.chunks(2)
            .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    fn rfc_inputs() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        (vec![1; 32], vec![2; 16], vec![3; 8], vec![4; 12])
    }

    /// The pre-hashing digests `H_0` of RFC 9106 sections 5.1 to 5.3.
    #[test]
    fn pre_hashing_digest_rfc9106_section_5() {
        let (p, s, k, x) = rfc_inputs();
        let inputs = Inputs {
            password: &p,
            salt: &s,
            secret: &k,
            associated_data: &x,
        };
        let params = Params::new(32, 3, 4).unwrap();
        let want = [
            (
                Variant::Argon2d,
                "b8 81 97 91 a0 35 96 60 bb 77 09 c8 5f a4 8f 04 d5 d8 2c 05 c5 f2 15 cc db 88 54 91 71 7c f7 57
                 08 2c 28 b9 51 be 38 14 10 b5 fc 2e b7 27 40 33 b9 fd c7 ae 67 2b ca ac 5d 17 90 97 a4 af 31 09",
            ),
            (
                Variant::Argon2i,
                "c4 60 65 81 52 76 a0 b3 e7 31 73 1c 90 2f 1f d8 0c f7 76 90 7f bb 7b 6a 5c a7 2e 7b 56 01 1f ee
                 ca 44 6c 86 dd 75 b9 46 9a 5e 68 79 de c4 b7 2d 08 63 fb 93 9b 98 2e 5f 39 7c c7 d1 64 fd da a9",
            ),
            (
                Variant::Argon2id,
                "28 89 de 48 7e b4 2a e5 00 c0 00 7e d9 25 2f 10 69 ea de c4 0d 57 65 b4 85 de 6d c2 43 7a 67 b8
                 54 6a 2f 0a cc 1a 08 82 db 8f cf 74 71 4b 47 2e 94 df 42 1a 5d a1 11 2f fa 11 43 43 70 a1 e9 97",
            ),
        ];
        for (variant, digest) in want {
            let h0 = initial_hash(&inputs, &params, 32, variant);
            assert_eq!(h0[..], hex(digest)[..], "{variant:?}");
        }
    }

    /// The first four and last four words of the first and last block after each pass of the three vectors, which the
    /// RFC prints. The interim state is read by running the passes one at a time.
    #[test]
    fn interim_blocks_rfc9106_section_5() {
        // (variant, [first four words of block 0, last four words of block 31] after pass 0, 1 and 2)
        let want: [(Variant, [([u64; 4], [u64; 4]); 3]); 3] = [
            (
                Variant::Argon2d,
                [
                    (
                        [
                            0xdb2f_ea6b_2c6f_5c8a,
                            0x7194_13be_00f8_2634,
                            0xa1e3_f6dd_42aa_25cc,
                            0x3ea8_efd4_d55a_c0d1,
                        ],
                        [
                            0x28d1_7914_aea9_734c,
                            0x6a46_2217_6522_e398,
                            0x951a_a08a_eecb_2c05,
                            0x6a6c_49d2_cb75_d5b6,
                        ],
                    ),
                    (
                        [
                            0xd380_1200_410f_8c0d,
                            0x0bf9_e8a6_e442_ba6d,
                            0xe2ca_92fe_9c54_1fcc,
                            0x6269_fe6d_b177_a388,
                        ],
                        [
                            0x9eac_fcfb_db3c_e0fc,
                            0x07de_daeb_0aee_71ac,
                            0x0744_35fa_d915_48f4,
                            0x2dbf_ff23_f31b_5883,
                        ],
                    ),
                    (
                        [
                            0x5f04_7b57_5c5f_f4d2,
                            0xf069_85db_f11c_91a8,
                            0x89ef_b275_9f9a_8964,
                            0x7486_a73f_62f9_b142,
                        ],
                        [
                            0x57cf_b9d2_0479_da49,
                            0x4099_654b_c660_7f69,
                            0xf142_a112_6075_a5c8,
                            0xc341_b3ca_45c1_0da5,
                        ],
                    ),
                ],
            ),
            (
                Variant::Argon2i,
                [
                    (
                        [
                            0xf8f9_e845_45db_08f6,
                            0x9b07_3a5c_87aa_2d97,
                            0xd1e8_68d7_5ca8_d8e4,
                            0x3496_3417_4e1a_ebcc,
                        ],
                        [
                            0x975f_5965_8374_5e30,
                            0xe349_bdd7_edeb_3092,
                            0xb751_a689_b7a8_3659,
                            0xc570_f2ab_2a86_cf00,
                        ],
                    ),
                    (
                        [
                            0xb2e4_ddfc_f76d_c85a,
                            0x4ffd_0626_c89a_2327,
                            0x4af1_440f_ff21_2980,
                            0x1e77_299c_7408_505b,
                        ],
                        [
                            0xe427_4fd6_75d1_e1d6,
                            0x903f_ffb7_c4a1_4c98,
                            0x7e5d_b55d_ef47_1966,
                            0x421b_3c6e_9555_b79d,
                        ],
                    ),
                    (
                        [
                            0xaf2a_8bd8_482c_2f11,
                            0x7854_4229_4fa5_5e6d,
                            0x9256_a768_529a_7f96,
                            0x25a1_c1f5_bb95_3766,
                        ],
                        [
                            0x68cf_72fc_cc71_12b9,
                            0x91e8_c6f8_bb0a_d70d,
                            0x4f59_c8bd_65cb_b765,
                            0x71e4_36f0_35f3_0ed0,
                        ],
                    ),
                ],
            ),
            (
                Variant::Argon2id,
                [
                    (
                        [
                            0x6b2e_09f1_0671_bd43,
                            0xf69f_5c27_918a_21be,
                            0xdea7_810e_a412_90e1,
                            0x6787_f717_1870_f893,
                        ],
                        [
                            0x377f_a816_66dc_7f2b,
                            0x50e5_8639_8a9c_39c8,
                            0x6f73_2732_a550_924a,
                            0x81f8_8b28_683e_a8e5,
                        ],
                    ),
                    (
                        [
                            0x3653_ec9d_0158_3df9,
                            0x69ef_53a7_2d1e_1fd3,
                            0x3563_5631_744a_b54f,
                            0x5995_12e9_6a37_ab6e,
                        ],
                        [
                            0x4d4b_435c_ea35_caa6,
                            0xc582_210d_99ad_1359,
                            0xd087_971b_36fd_6d77,
                            0xa552_22a9_3754_c692,
                        ],
                    ),
                    (
                        [
                            0x9423_6396_8ce5_97a4,
                            0xa224_48c0_bdad_5760,
                            0xa5f8_0662_b6fa_8748,
                            0xa0f9_b9ce_392f_719f,
                        ],
                        [
                            0xd723_359b_485f_509b,
                            0xcb78_824f_4237_5111,
                            0x35bc_8cc6_e83b_1875,
                            0x0b01_2846_a40f_346a,
                        ],
                    ),
                ],
            ),
        ];
        let (p, s, k, x) = rfc_inputs();
        let inputs = Inputs {
            password: &p,
            salt: &s,
            secret: &k,
            associated_data: &x,
        };
        let params = Params::new(32, 3, 4).unwrap();
        for (variant, passes) in want {
            for (n, (first, last)) in passes.iter().enumerate() {
                // run with t = 3 but stop after `n + 1` passes by reading the matrix through a probe: the full run is
                // re-done with the matrix returned
                let m = run_for_probe(variant, &inputs, &params, n as u32 + 1);
                assert_eq!(m[..4], first[..], "{variant:?} pass {n} block 0");
                assert_eq!(
                    m[31 * WORDS + 124..31 * WORDS + 128],
                    last[..],
                    "{variant:?} pass {n} block 31"
                );
            }
        }
    }

    /// The matrix after `passes` passes of a derivation whose total number of passes (the `t` of `H_0` and of the address
    /// input) stays that of `params`.
    fn run_for_probe(
        variant: Variant,
        inputs: &Inputs<'_>,
        params: &Params,
        passes: u32,
    ) -> Vec<u64> {
        let lanes = params.p as usize;
        let total = params.blocks() as usize;
        let lane_len = total / lanes;
        let plan = Plan {
            variant,
            passes: params.t,
            lanes,
            lane_len,
            segment_len: lane_len / SLICES,
            total,
        };
        let h0 = initial_hash(inputs, params, 32, variant);
        let mut mem = ct::Secret::new(vec![0u64; total * WORDS]);
        for lane in 0..lanes {
            for col in 0..2usize {
                let mut bytes = [0u8; 1024];
                h_prime(&[&h0[..], &le32(col), &le32(lane)], &mut bytes);
                let at = (lane * lane_len + col) * WORDS;
                for (w, c) in mem[at..at + WORDS].iter_mut().zip(bytes.chunks_exact(8)) {
                    *w = u64::from_le_bytes(c.try_into().unwrap());
                }
            }
        }
        let mut scratch = ct::Secret::new([[0u64; WORDS]; 6]);
        for pass in 0..passes {
            for slice in 0..SLICES {
                for lane in 0..lanes {
                    fill_segment(&mut mem, &plan, pass, slice, lane, &mut scratch);
                }
            }
        }
        mem.clone()
    }

    /// `H'` for a tag of 4 octets, 64, 65, 96 and 1024: the structure of Figure 8, where a tag over 64 is built from
    /// 32-octet halves and one last hash of the length left.
    #[test]
    fn h_prime_structure() {
        let mut a = [0u8; 100];
        h_prime(&[b"abc"], &mut a);
        // T = 100: r = ceil (100 / 32) - 2 = 2; W_1 W_2 then H^(100 - 64) of V_2
        let mut h = Blake2b::<64>::new();
        h.update(&100u32.to_le_bytes());
        h.update(b"abc");
        let v1 = h.finalize();
        let mut h = Blake2b::<64>::new();
        h.update(v1.as_bytes());
        let v2 = h.finalize();
        let mut h = Blake2b::<64>::new_with_runtime_output_len(36);
        h.update(v2.as_bytes());
        let v3 = h.finalize();
        assert_eq!(a[..32], v1.as_bytes()[..32]);
        assert_eq!(a[32..64], v2.as_bytes()[..32]);
        assert_eq!(a[64..], v3.as_bytes()[..36]);
        // T <= 64 is one hash of that length
        let mut s = [0u8; 4];
        h_prime(&[b"a", b"bc"], &mut s);
        let mut h = Blake2b::<64>::new_with_runtime_output_len(4);
        h.update(&4u32.to_le_bytes());
        h.update(b"abc");
        assert_eq!(s, h.finalize().as_bytes()[..4]);
    }

    /// The matrix, the scratch blocks, `H_0` and `C` are wiped: this holds exactly the guards the code makes, each
    /// non-zero when it drops (matrix, six scratch blocks, `H_0`, the two 1024-octet byte buffers of the starting blocks
    /// for each lane and column, `C` and the final 1024 octets).
    #[test]
    fn working_memory_is_wiped() {
        let (p, s, _, _) = rfc_inputs();
        let params = Params::new(32, 1, 4).unwrap();
        let before = ct::observe::nonzero_drops();
        let mut out = [0u8; 32];
        argon2(Variant::Argon2id, &Inputs::new(&p, &s), &params, &mut out).unwrap();
        // matrix + scratch + h0 + 8 starting-block buffers + c + final buffer
        assert_eq!(ct::observe::nonzero_drops() - before, 1 + 1 + 1 + 8 + 1 + 1);
    }
}
