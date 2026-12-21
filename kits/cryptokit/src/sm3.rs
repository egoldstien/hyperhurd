//! SM3, the Chinese national hash (GB/T 32905-2016, GM/T 0004-2012, ISO/IEC 10118-3:2018), 256-bit output over 512-bit blocks.
//!
//! SM3 is the hash of the SM2 signature and of the `ShangMi` TLS 1.3 suites (RFC 8998 section 3.5: `TLS_SM4_GCM_SM3`,
//! `TLS_SM4_CCM_SM3`, and `sm2sig_sm3`), of the SM3 DS records of DNSSEC (RFC 9563 section 2, digest type 6) and of the
//! SM2 key exchange and encryption. A deployment's refusal is `Alg::Sm3` of [`crate::policy`] and `HashId::Sm3`; the
//! `fips-mode` feature refuses it.
//!
//! **Evidence.** None of the standards is among the served documents (`gm_*` serves unrelated documents; RFC 8998 and RFC 9563
//! name SM3 but do not define it and carry no SM3 vector). The compression function, its constants and its initial value
//! are written from the published algorithm and held to an **oracle**: OpenSSL 3.5's `SM3` and Python's `hashlib("sm3")`
//! (`tests/data/sm3_oracle.tsv`, made by `tests/data/new_algos_oracle.py`, 0 to 300 octets, and a 1 000 000 octet message), and to the
//! two example digests of the standard (`"abc"` and 64 octets of `"abcd"` repeated) **as recalled** in the unit tests, which
//! agree with the oracle. They are cited neither to a served source nor to the standard.
//!
//! The compression function has no secret-dependent branch and no table; the hasher is wiped when dropped and by
//! [`Hash::finalize_reset`].

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    reason = "the names of the standard: A to H, W, TT1, SS1"
)]

use crate::ct;
use crate::hash::{self, Digest, Hash};
use crate::policy::{HashId, HashIdentity};

const IV: [u32; 8] = [
    0x7380_166f,
    0x4914_b2b9,
    0x1724_42d7,
    0xda8a_0600,
    0xa96f_30bc,
    0x1631_38aa,
    0xe38d_ee4d,
    0xb0fb_0e4e,
];

#[inline]
fn p0(x: u32) -> u32 {
    x ^ x.rotate_left(9) ^ x.rotate_left(17)
}

#[inline]
fn p1(x: u32) -> u32 {
    x ^ x.rotate_left(15) ^ x.rotate_left(23)
}

fn compress(state: &mut [u32; 8], blocks: &[u8]) {
    for block in blocks.chunks_exact(64) {
        let mut w = ct::Secret::new([0u32; 68]);
        let mut w1 = ct::Secret::new([0u32; 64]);
        for (x, c) in w.iter_mut().zip(block.chunks_exact(4)) {
            *x = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for j in 16..68 {
            w[j] = p1(w[j - 16] ^ w[j - 9] ^ w[j - 3].rotate_left(15))
                ^ w[j - 13].rotate_left(7)
                ^ w[j - 6];
        }
        for j in 0..64 {
            w1[j] = w[j] ^ w[j + 4];
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for j in 0..64usize {
            let t: u32 = if j < 16 { 0x79cc_4519 } else { 0x7a87_9d8a };
            let a12 = a.rotate_left(12);
            let ss1 = a12
                .wrapping_add(e)
                .wrapping_add(t.rotate_left((j % 32) as u32))
                .rotate_left(7);
            let ss2 = ss1 ^ a12;
            let (ff, gg) = if j < 16 {
                (a ^ b ^ c, e ^ f ^ g)
            } else {
                ((a & b) | (a & c) | (b & c), (e & f) | (!e & g))
            };
            let tt1 = ff.wrapping_add(d).wrapping_add(ss2).wrapping_add(w1[j]);
            let tt2 = gg.wrapping_add(h).wrapping_add(ss1).wrapping_add(w[j]);
            d = c;
            c = b.rotate_left(9);
            b = a;
            a = tt1;
            h = g;
            g = f.rotate_left(19);
            f = e;
            e = p0(tt2);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s ^= v;
        }
    }
}

/// A streaming SM3 state.
#[derive(Clone)]
pub struct Sm3 {
    state: [u32; 8],
    block: hash::Block<64>,
}

impl Sm3 {
    fn finish(&mut self) -> Digest {
        let state = &mut self.state;
        self.block.finish(8, |b| compress(state, b));
        let mut out = [0u8; 32];
        for (o, w) in out.chunks_exact_mut(4).zip(self.state) {
            o.copy_from_slice(&w.to_be_bytes());
        }
        let d = Digest::from_bytes(&out);
        ct::zeroize(&mut out);
        ct::zeroize_u32(&mut self.state);
        self.state = IV;
        d
    }
}

impl Hash for Sm3 {
    const BLOCK_LEN: usize = 64;
    const OUTPUT_LEN: usize = 32;
    const IDENTITY: HashIdentity = HashIdentity::Is(HashId::Sm3);

    fn new() -> Self {
        Self {
            state: IV,
            block: hash::Block::new(),
        }
    }

    fn update(&mut self, data: &[u8]) {
        let state = &mut self.state;
        self.block.update(data, |b| compress(state, b));
    }

    fn finalize(mut self) -> Digest {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid("FIPS mode: SM3 is not an approved hash");
        self.finish()
    }

    fn finalize_reset(&mut self) -> Digest {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid("FIPS mode: SM3 is not an approved hash");
        self.finish()
    }
}

impl Drop for Sm3 {
    fn drop(&mut self) {
        ct::zeroize_u32(&mut self.state);
    }
}

/// SM3 of `data`.
#[must_use]
pub fn sm3(data: &[u8]) -> [u8; 32] {
    let d = Sm3::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> alloc::vec::Vec<u8> {
        let d: alloc::vec::Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
        d.chunks(2)
            .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    /// The two examples of the standard (GB/T 32905-2016 annex A) **as recalled**; they agree with the oracle.
    #[test]
    fn recalled_examples() {
        assert_eq!(
            sm3(b"abc").to_vec(),
            hex("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0")
        );
        let m: alloc::vec::Vec<u8> = b"abcd".iter().copied().cycle().take(64).collect();
        assert_eq!(
            sm3(&m).to_vec(),
            hex("debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732")
        );
    }

    #[test]
    fn finalize_reset_wipes_the_hasher_in_place() {
        for len in [0usize, 1, 55, 56, 57, 63, 64, 65, 119, 120, 128, 200] {
            let data: alloc::vec::Vec<u8> = (0..len).map(|i| i.to_le_bytes()[0] ^ 0x3c).collect();
            let mut h = Sm3::new();
            h.update(&data);
            let want = h.clone().finalize();
            assert_eq!(h.finalize_reset(), want, "{len}");
            assert!(h.state == IV && h.block.is_fresh(), "{len}: state");
            assert_eq!(h.finalize_reset(), Sm3::digest(b""), "{len}: reuse");
        }
    }

    #[test]
    fn update_in_pieces_equals_one_update() {
        let data: alloc::vec::Vec<u8> = (0..300u32).map(|i| (i * 31) as u8).collect();
        let want = Sm3::digest(&data);
        for cut in [1usize, 7, 63, 64, 65, 200] {
            let mut h = Sm3::new();
            h.update(&data[..cut]);
            h.update(&data[cut..]);
            assert_eq!(h.finalize(), want);
        }
    }
}
