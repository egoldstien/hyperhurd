//! The RIPEMD family: RIPEMD-160 and RIPEMD-128 (ISO/IEC 10118-3) and their double-width extensions RIPEMD-320 and RIPEMD-256.
//!
//! RIPEMD-160 is the hash of `Bitcoin` and `Ethereum`-style address derivation (`RIPEMD160(SHA256(pubkey))`), of `OpenPGP` v3
//! and v4 (RFC 9580 lists it as one no implementation may sign with), of HMAC-RIPEMD-160-96 for `IPsec` (RFC 2857) and of
//! the 1990s `S/MIME` and `CAdES` profiles (RFC 5126 names RIPEMD-128 and -160). RIPEMD-128 is the 128-bit sibling. RIPEMD-256
//! and RIPEMD-320 only widen the output (two lines with the same step functions, their registers swapped between rounds):
//! they have the security of RIPEMD-128 and RIPEMD-160. The feature is `ripemd`: **legacy**, in `full`, never in `default`
//! (AGENTS.md invariant 9: the 128-bit one is collision-broken, the others are what protocols that exist still name). A
//! deployment's refusal is `HashId::Ripemd160` (and `Ripemd128`, `Ripemd256`, `Ripemd320`) of [`crate::policy`], and the
//! `fips-mode` feature refuses them.
//!
//! **Evidence, per width.** ISO/IEC 10118-3 and the RIPEMD papers are not served. What is:
//! RFC 2286 (the HMAC-RIPEMD160 and HMAC-RIPEMD128 test cases, whose key and data lengths take the compression function
//! through one and two blocks and the long-key path) and RFC 2857, checked in `tests/ripemd.rs`: **published vectors for
//! RIPEMD-160 and RIPEMD-128 through HMAC**. RIPEMD-160 is also held to OpenSSL 3.5 and Python `hashlib` (an **oracle**,
//! `tests/data/ripemd_oracle.tsv`, 0 to 300 octets). **RIPEMD-256 and RIPEMD-320 have no served source and no oracle** (OpenSSL,
//! `hashlib` and `cryptography` do not have them): they are checked against the digests of the empty string and `"abc"`
//! **as recalled** from the algorithm designers' page, which a wrong implementation would not match by chance (256 and 320
//! bits each), and by structure (the two lines share every step with RIPEMD-128 and RIPEMD-160, whose digests are verified). That
//! is weaker evidence than a published vector and is marked so in `ROADMAP.md` and `docs/vectors.md`.
//!
//! The compression functions have no secret-dependent branch or table index. The hashers are wiped when dropped and by
//! [`Hash::finalize_reset`].

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    reason = "the names of the algorithm: the registers a to e, the line tables r, s, K"
)]

use crate::ct;
use crate::hash::{Digest, Hash};
use crate::policy::{HashId, HashIdentity};

/// Message word selection of the left line (80 steps; the first 64 are the RIPEMD-128 ones).
const R: [usize; 80] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5,
    2, 14, 11, 8, 3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4,
    13, 3, 7, 15, 14, 5, 6, 2, 4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];
/// Message word selection of the right line.
const RP: [usize; 80] = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12,
    4, 9, 1, 2, 15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5,
    12, 2, 13, 9, 7, 10, 14, 12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];
/// Rotation amounts of the left line.
const S: [u32; 80] = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15,
    9, 11, 7, 13, 12, 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14,
    15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, 9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];
/// Rotation amounts of the right line.
const SP: [u32; 80] = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12,
    7, 6, 15, 13, 11, 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14,
    6, 14, 6, 9, 12, 9, 12, 5, 15, 8, 8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];
/// Round constants of the left line, per round of 16 steps.
const K: [u32; 5] = [0, 0x5a82_7999, 0x6ed9_eba1, 0x8f1b_bcdc, 0xa953_fd4e];
/// Round constants of the right line (RIPEMD-128 uses the first four, the last of which is 0 there, as the fifth is for 160).
const KP160: [u32; 5] = [0x50a2_8be6, 0x5c4d_d124, 0x6d70_3ef3, 0x7a6d_76e9, 0];
const KP128: [u32; 4] = [0x50a2_8be6, 0x5c4d_d124, 0x6d70_3ef3, 0];

/// The five bit functions `f0 .. f4`.
#[inline]
fn f(i: usize, x: u32, y: u32, z: u32) -> u32 {
    match i {
        0 => x ^ y ^ z,
        1 => (x & y) | (!x & z),
        2 => (x | !y) ^ z,
        3 => (x & z) | (y & !z),
        _ => x ^ (y | !z),
    }
}

fn words(block: &[u8]) -> [u32; 16] {
    let mut x = [0u32; 16];
    for (w, c) in x.iter_mut().zip(block.chunks_exact(4)) {
        *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    x
}

/// One round (16 steps) of a five-register line.
fn round5(v: &mut [u32; 5], x: &[u32; 16], rnd: usize, right: bool) {
    let (sel, rot) = if right { (&RP, &SP) } else { (&R, &S) };
    let (fi, k) = if right {
        (4 - rnd, KP160[rnd])
    } else {
        (rnd, K[rnd])
    };
    for j in rnd * 16..rnd * 16 + 16 {
        let [a, b, c, d, e] = *v;
        let t = a
            .wrapping_add(f(fi, b, c, d))
            .wrapping_add(x[sel[j]])
            .wrapping_add(k)
            .rotate_left(rot[j])
            .wrapping_add(e);
        *v = [e, t, b, c.rotate_left(10), d];
    }
}

/// One round (16 steps) of a four-register line.
fn round4(v: &mut [u32; 4], x: &[u32; 16], rnd: usize, right: bool) {
    let (sel, rot) = if right { (&RP, &SP) } else { (&R, &S) };
    let (fi, k) = if right {
        (3 - rnd, KP128[rnd])
    } else {
        (rnd, K[rnd])
    };
    for j in rnd * 16..rnd * 16 + 16 {
        let [a, b, c, d] = *v;
        let t = a
            .wrapping_add(f(fi, b, c, d))
            .wrapping_add(x[sel[j]])
            .wrapping_add(k)
            .rotate_left(rot[j]);
        *v = [d, t, b, c];
    }
}

fn compress160(h: &mut [u32; 5], blocks: &[u8]) {
    for block in blocks.chunks_exact(64) {
        let x = ct::Secret::new(words(block));
        let mut l = *h;
        let mut r = *h;
        for rnd in 0..5 {
            round5(&mut l, &x, rnd, false);
            round5(&mut r, &x, rnd, true);
        }
        let t = h[1].wrapping_add(l[2]).wrapping_add(r[3]);
        h[1] = h[2].wrapping_add(l[3]).wrapping_add(r[4]);
        h[2] = h[3].wrapping_add(l[4]).wrapping_add(r[0]);
        h[3] = h[4].wrapping_add(l[0]).wrapping_add(r[1]);
        h[4] = h[0].wrapping_add(l[1]).wrapping_add(r[2]);
        h[0] = t;
    }
}

fn compress128(h: &mut [u32; 4], blocks: &[u8]) {
    for block in blocks.chunks_exact(64) {
        let x = ct::Secret::new(words(block));
        let mut l = *h;
        let mut r = *h;
        for rnd in 0..4 {
            round4(&mut l, &x, rnd, false);
            round4(&mut r, &x, rnd, true);
        }
        let t = h[1].wrapping_add(l[2]).wrapping_add(r[3]);
        h[1] = h[2].wrapping_add(l[3]).wrapping_add(r[0]);
        h[2] = h[3].wrapping_add(l[0]).wrapping_add(r[1]);
        h[3] = h[0].wrapping_add(l[1]).wrapping_add(r[2]);
        h[0] = t;
    }
}

fn compress320(h: &mut [u32; 10], blocks: &[u8]) {
    for block in blocks.chunks_exact(64) {
        let x = ct::Secret::new(words(block));
        let mut l = [h[0], h[1], h[2], h[3], h[4]];
        let mut r = [h[5], h[6], h[7], h[8], h[9]];
        // After round i the register named here is exchanged between the lines: B, D, A, C, E.
        for (rnd, swap) in [1usize, 3, 0, 2, 4].into_iter().enumerate() {
            round5(&mut l, &x, rnd, false);
            round5(&mut r, &x, rnd, true);
            core::mem::swap(&mut l[swap], &mut r[swap]);
        }
        for (hv, v) in h.iter_mut().zip(l.iter().chain(r.iter())) {
            *hv = hv.wrapping_add(*v);
        }
    }
}

fn compress256(h: &mut [u32; 8], blocks: &[u8]) {
    for block in blocks.chunks_exact(64) {
        let x = ct::Secret::new(words(block));
        let mut l = [h[0], h[1], h[2], h[3]];
        let mut r = [h[4], h[5], h[6], h[7]];
        // After round i the register named here is exchanged between the lines: A, B, C, D.
        for rnd in 0..4 {
            round4(&mut l, &x, rnd, false);
            round4(&mut r, &x, rnd, true);
            core::mem::swap(&mut l[rnd], &mut r[rnd]);
        }
        for (hv, v) in h.iter_mut().zip(l.iter().chain(r.iter())) {
            *hv = hv.wrapping_add(*v);
        }
    }
}

/// The block buffer of the little-endian length family (as MD4's).
#[derive(Clone)]
struct LeBuf {
    buf: [u8; 64],
    used: usize,
    total: u64,
}

impl LeBuf {
    const fn new() -> Self {
        Self {
            buf: [0; 64],
            used: 0,
            total: 0,
        }
    }

    fn update(&mut self, mut data: &[u8], mut compress: impl FnMut(&[u8])) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.used > 0 {
            let take = (64 - self.used).min(data.len());
            self.buf[self.used..self.used + take].copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
            if self.used == 64 {
                compress(&self.buf);
                self.used = 0;
            }
        }
        let whole = data.len() - data.len() % 64;
        if whole > 0 {
            compress(&data[..whole]);
            data = &data[whole..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.used = data.len();
        }
    }

    fn finish(&mut self, mut compress: impl FnMut(&[u8])) {
        let bits = self.total.wrapping_mul(8).to_le_bytes();
        self.buf[self.used] = 0x80;
        self.used += 1;
        if self.used > 56 {
            self.buf[self.used..].fill(0);
            compress(&self.buf);
            self.used = 0;
        }
        self.buf[self.used..56].fill(0);
        self.buf[56..].copy_from_slice(&bits);
        compress(&self.buf);
        ct::zeroize(&mut self.buf);
        self.used = 0;
        self.total = 0;
    }

    #[cfg(test)]
    fn is_fresh(&self) -> bool {
        self.used == 0 && self.total == 0 && self.buf.iter().all(|&b| b == 0)
    }
}

impl Drop for LeBuf {
    fn drop(&mut self) {
        ct::zeroize(&mut self.buf);
    }
}

macro_rules! ripemd {
    ($(#[$m:meta])* $name:ident, $words:expr, $out:expr, $iv:expr, $compress:ident, $id:ident, $fn:ident, $label:expr) => {
        $(#[$m])*
        #[derive(Clone)]
        pub struct $name {
            state: [u32; $words],
            block: LeBuf,
        }

        impl $name {
            fn finish(&mut self) -> Digest {
                let state = &mut self.state;
                self.block.finish(|b| $compress(state, b));
                let mut out = [0u8; $out];
                for (o, w) in out.chunks_exact_mut(4).zip(self.state) {
                    o.copy_from_slice(&w.to_le_bytes());
                }
                let d = Digest::from_bytes(&out);
                ct::zeroize(&mut out);
                ct::zeroize_u32(&mut self.state);
                self.state = $iv;
                d
            }
        }

        impl Hash for $name {
            const BLOCK_LEN: usize = 64;
            const OUTPUT_LEN: usize = $out;
            const IDENTITY: HashIdentity = HashIdentity::Is(HashId::$id);

            fn new() -> Self {
                Self {
                    state: $iv,
                    block: LeBuf::new(),
                }
            }

            fn update(&mut self, data: &[u8]) {
                let state = &mut self.state;
                self.block.update(data, |b| $compress(state, b));
            }

            fn finalize(mut self) -> Digest {
                #[cfg(feature = "fips-mode")]
                crate::fips::forbid(concat!("FIPS mode: ", $label, " is not an approved hash"));
                self.finish()
            }

            fn finalize_reset(&mut self) -> Digest {
                #[cfg(feature = "fips-mode")]
                crate::fips::forbid(concat!("FIPS mode: ", $label, " is not an approved hash"));
                self.finish()
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                ct::zeroize_u32(&mut self.state);
            }
        }

        #[doc = concat!($label, " of `data`.")]
        #[must_use]
        pub fn $fn(data: &[u8]) -> [u8; $out] {
            let d = $name::digest(data);
            let mut out = [0u8; $out];
            out.copy_from_slice(d.as_bytes());
            out
        }
    };
}

const IV128: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
const IV160: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];
const IV256: [u32; 8] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0x7654_3210,
    0xfedc_ba98,
    0x89ab_cdef,
    0x0123_4567,
];
const IV320: [u32; 10] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
    0x7654_3210,
    0xfedc_ba98,
    0x89ab_cdef,
    0x0123_4567,
    0x3c2d_1e0f,
];

ripemd!(
    /// A streaming RIPEMD-160 state.
    Ripemd160,
    5,
    20,
    IV160,
    compress160,
    Ripemd160,
    ripemd160,
    "RIPEMD-160"
);
ripemd!(
    /// A streaming RIPEMD-128 state.
    Ripemd128,
    4,
    16,
    IV128,
    compress128,
    Ripemd128,
    ripemd128,
    "RIPEMD-128"
);
ripemd!(
    /// A streaming RIPEMD-256 state.
    Ripemd256,
    8,
    32,
    IV256,
    compress256,
    Ripemd256,
    ripemd256,
    "RIPEMD-256"
);
ripemd!(
    /// A streaming RIPEMD-320 state.
    Ripemd320,
    10,
    40,
    IV320,
    compress320,
    Ripemd320,
    ripemd320,
    "RIPEMD-320"
);

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> alloc::vec::Vec<u8> {
        let d: alloc::vec::Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
        d.chunks(2)
            .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    /// The digests of the empty string and "abc" for the four widths. RIPEMD-160 and -128 are also held to RFC 2286 and to
    /// the oracle in `tests/ripemd.rs`; the -256 and -320 ones are **as recalled** (no served source, no oracle).
    #[test]
    fn empty_and_abc() {
        assert_eq!(
            ripemd160(b"").to_vec(),
            hex("9c1185a5c5e9fc54612808977ee8f548b2258d31")
        );
        assert_eq!(
            ripemd160(b"abc").to_vec(),
            hex("8eb208f7e05d987a9b044a8e98c6b087f15a0bfc")
        );
        assert_eq!(
            ripemd128(b"").to_vec(),
            hex("cdf26213a150dc3ecb610f18f6b38b46")
        );
        assert_eq!(
            ripemd128(b"abc").to_vec(),
            hex("c14a12199c66e4ba84636b0f69144c77")
        );
        assert_eq!(
            ripemd256(b"").to_vec(),
            hex("02ba4c4e5f8ecd1877fc52d64d30e37a2d9774fb1e5d026380ae0168e3c5522d")
        );
        assert_eq!(
            ripemd256(b"abc").to_vec(),
            hex("afbd6e228b9d8cbbcef5ca2d03e6dba10ac0bc7dcbe4680e1e42d2e975459b65")
        );
        assert_eq!(
            ripemd320(b"").to_vec(),
            hex("22d65d5661536cdc75c1fdf5c6de7b41b9f27325ebc61e8557177d705a0ec880151c3a32a00899b8")
        );
        assert_eq!(
            ripemd320(b"abc").to_vec(),
            hex("de4c01b3054f8930a79d09ae738e92301e5a17085beffdc1b8d116713e74f82fa942d64cdbc4682d")
        );
    }

    #[test]
    fn finalize_reset_wipes_the_hasher_in_place() {
        for len in [0usize, 1, 55, 56, 57, 63, 64, 65, 119, 120, 128, 200] {
            let data: alloc::vec::Vec<u8> = (0..len).map(|i| i.to_le_bytes()[0] ^ 0x3c).collect();
            let mut h = Ripemd160::new();
            h.update(&data);
            let want = h.clone().finalize();
            assert_eq!(h.finalize_reset(), want, "{len}");
            assert!(h.state == IV160 && h.block.is_fresh(), "{len}: state");
            let mut h = Ripemd320::new();
            h.update(&data);
            let want = h.clone().finalize();
            assert_eq!(h.finalize_reset(), want, "{len}");
            assert!(h.state == IV320 && h.block.is_fresh(), "{len}: state 320");
            assert_eq!(h.finalize_reset(), Ripemd320::digest(b""), "{len}: reuse");
        }
    }
}
