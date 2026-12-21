//! Whirlpool (ISO/IEC 10118-3, the 2003 version of the NESSIE submission), a 512-bit hash: the Miyaguchi-Preneel
//! construction over a 512-bit block cipher `W` of ten rounds on an 8 by 8 byte matrix.
//!
//! Whirlpool is the hash of `VeraCrypt` and `TrueCrypt` (`PBKDF2-HMAC-Whirlpool`, the key-derivation hash of their volume
//! headers), of some PGP and `OpenPGP` implementations, and an ISO/IEC 10118-3 name that CAdES-era profiles list. The feature
//! is `whirlpool`: **legacy**, in `full`, never in `default`. A deployment's refusal is `HashId::Whirlpool` of
//! [`crate::policy`]; the `fips-mode` feature refuses it.
//!
//! **Evidence.** The standard and the specification of the designers are not served, and no RFC defines Whirlpool, so the
//! algorithm (the S-box from the mini-boxes `E`, `E^-1` and `R`, the circulant matrix `cir(1, 1, 4, 1, 8, 5, 2, 9)` over
//! GF(2^8) with `x^8 + x^4 + x^3 + x^2 + 1`, the round constants, the padding with a 256-bit length) is written from the
//! published description and held to an **oracle**: OpenSSL 3.5 (legacy provider) `whirlpool` over 0 to 300 octets and a 1 000 000
//! octet message (`tests/data/whirlpool_oracle.tsv`, made by `tests/data/new_algos_oracle.py`; `hashlib` does not carry
//! Whirlpool), and the digests of the empty string and of `"abc"` **as recalled** from the designers' test vectors in the
//! unit tests. No published vector is cited.
//!
//! # Constant time
//!
//! The S-box is never a 256-entry table here: it is evaluated from the three 16-entry mini-boxes, each lookup scanning its 16
//! entries by mask (`crate::sbox::lookup_small`), so no address depends on the data (`docs/notes/constant-time.md`). The
//! matrix product is shifts and XORs. The chaining value and the round keys are wiped when the hasher drops.

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    reason = "the names of the specification: the state a, the key k, the rows and columns i, j"
)]

use crate::ct;
use crate::hash::{Digest, Hash};
use crate::policy::{HashId, HashIdentity};
use crate::sbox::lookup_small;

const E: [u8; 16] = [
    0x1, 0xb, 0x9, 0xc, 0xd, 0x6, 0xf, 0x3, 0xe, 0x8, 0x7, 0x4, 0xa, 0x2, 0x5, 0x0,
];
const EINV: [u8; 16] = {
    let mut t = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        t[E[i] as usize] = i as u8;
        i += 1;
    }
    t
};
const R: [u8; 16] = [
    0x7, 0xc, 0xb, 0xd, 0xe, 0x4, 0x9, 0xf, 0x6, 0x3, 0x8, 0xa, 0x2, 0x5, 0x1, 0x0,
];

/// The S-box of one octet, from the mini-boxes, without a secret-indexed table.
fn sbox(x: u8) -> u8 {
    let hi = lookup_small(&E, x >> 4);
    let lo = lookup_small(&EINV, x & 15);
    let r = lookup_small(&R, hi ^ lo);
    let hi = lookup_small(&E, hi ^ r);
    let lo = lookup_small(&EINV, lo ^ r);
    (hi << 4) | lo
}

#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ (0x1d & (x >> 7).wrapping_neg())
}

/// The first row of the circulant matrix.
const C: [u8; 8] = [1, 1, 4, 1, 8, 5, 2, 9];

/// `gamma`, `pi`, `theta` and then `sigma[key]`: one round on a matrix held row-major.
fn rho(a: &mut [u8; 64], key: &[u8; 64]) {
    // gamma and pi: b[i][j] = S(a[(i - j) mod 8][j])
    let mut b = ct::Secret::new([0u8; 64]);
    for i in 0..8 {
        for j in 0..8 {
            b[8 * i + j] = sbox(a[8 * ((i + 8 - j) % 8) + j]);
        }
    }
    // theta: row-wise product with the circulant matrix: out[i][j] = XOR_k b[i][k] * C[(j - k) mod 8]
    for i in 0..8 {
        let mut out = [0u8; 8];
        for k in 0..8 {
            let m1 = b[8 * i + k];
            let m2 = xtime(m1);
            let m4 = xtime(m2);
            let m8 = xtime(m4);
            let mul = [0, m1, m2, 0, m4, m4 ^ m1, 0, 0, m8, m8 ^ m1];
            for (j, o) in out.iter_mut().enumerate() {
                *o ^= mul[usize::from(C[(j + 8 - k) % 8])];
            }
        }
        for j in 0..8 {
            a[8 * i + j] = out[j] ^ key[8 * i + j];
        }
        ct::zeroize(&mut out);
    }
}

fn compress(h: &mut [u8; 64], blocks: &[u8]) {
    for m in blocks.chunks_exact(64) {
        let mut k = ct::Secret::new(*h);
        let mut s = ct::Secret::new([0u8; 64]);
        for i in 0..64 {
            s[i] = m[i] ^ k[i];
        }
        for round in 0..10usize {
            // the round constant: the first row is S[8 round + j], the rest zero
            let mut rc = ct::Secret::new([0u8; 64]);
            for j in 0..8 {
                rc[j] = sbox((8 * round + j) as u8);
            }
            rho(&mut k, &rc);
            rho(&mut s, &k);
        }
        for i in 0..64 {
            h[i] ^= s[i] ^ m[i];
        }
    }
}

/// The block buffer: 512-bit blocks and a 256-bit big-endian length.
#[derive(Clone)]
struct Buf {
    block: [u8; 64],
    used: usize,
    total: u128,
}

impl Buf {
    const fn new() -> Self {
        Self {
            block: [0; 64],
            used: 0,
            total: 0,
        }
    }

    fn update(&mut self, mut data: &[u8], mut compress: impl FnMut(&[u8])) {
        self.total = self.total.wrapping_add(data.len() as u128);
        if self.used > 0 {
            let take = (64 - self.used).min(data.len());
            self.block[self.used..self.used + take].copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
            if self.used == 64 {
                compress(&self.block);
                self.used = 0;
            }
        }
        let whole = data.len() - data.len() % 64;
        if whole > 0 {
            compress(&data[..whole]);
            data = &data[whole..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.used = data.len();
        }
    }

    fn finish(&mut self, mut compress: impl FnMut(&[u8])) {
        let bits = (self.total << 3).to_be_bytes();
        self.block[self.used] = 0x80;
        self.used += 1;
        if self.used > 32 {
            self.block[self.used..].fill(0);
            compress(&self.block);
            self.used = 0;
        }
        self.block[self.used..48].fill(0);
        self.block[48..].copy_from_slice(&bits);
        compress(&self.block);
        ct::zeroize(&mut self.block);
        self.used = 0;
        self.total = 0;
    }

    #[cfg(test)]
    fn is_fresh(&self) -> bool {
        self.used == 0 && self.total == 0 && self.block.iter().all(|&b| b == 0)
    }
}

impl Drop for Buf {
    fn drop(&mut self) {
        ct::zeroize(&mut self.block);
    }
}

/// A streaming Whirlpool state.
#[derive(Clone)]
pub struct Whirlpool {
    state: [u8; 64],
    block: Buf,
}

impl Whirlpool {
    fn finish(&mut self) -> Digest {
        let state = &mut self.state;
        self.block.finish(|b| compress(state, b));
        let d = Digest::from_bytes(&self.state);
        ct::zeroize(&mut self.state);
        d
    }
}

impl Hash for Whirlpool {
    const BLOCK_LEN: usize = 64;
    const OUTPUT_LEN: usize = 64;
    const IDENTITY: HashIdentity = HashIdentity::Is(HashId::Whirlpool);

    fn new() -> Self {
        Self {
            state: [0; 64],
            block: Buf::new(),
        }
    }

    fn update(&mut self, data: &[u8]) {
        let state = &mut self.state;
        self.block.update(data, |b| compress(state, b));
    }

    fn finalize(mut self) -> Digest {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid("FIPS mode: Whirlpool is not an approved hash");
        self.finish()
    }

    fn finalize_reset(&mut self) -> Digest {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid("FIPS mode: Whirlpool is not an approved hash");
        self.finish()
    }
}

impl Drop for Whirlpool {
    fn drop(&mut self) {
        ct::zeroize(&mut self.state);
    }
}

/// Whirlpool of `data`.
#[must_use]
pub fn whirlpool(data: &[u8]) -> [u8; 64] {
    let d = Whirlpool::digest(data);
    let mut out = [0u8; 64];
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

    /// The designers' digests of the empty string and of "abc", **as recalled**; they agree with the oracle.
    #[test]
    fn recalled_examples() {
        assert_eq!(
            whirlpool(b"").to_vec(),
            hex(
                "19fa61d75522a4669b44e39c1d2e1726c530232130d407f89afee0964997f7a7\
                 3e83be698b288febcf88e3e03c4f0757ea8964e59b63d93708b138cc42a66eb3"
            )
        );
        assert_eq!(
            whirlpool(b"abc").to_vec(),
            hex(
                "4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c\
                 7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5"
            )
        );
    }

    /// The mini-box S-box is the 256-entry table of the standard: a permutation with the published first octets.
    #[test]
    fn the_sbox_is_a_permutation_with_the_known_start() {
        let mut seen = [false; 256];
        for x in 0..=255u8 {
            seen[usize::from(sbox(x))] = true;
        }
        assert!(seen.iter().all(|&s| s));
        assert_eq!(
            [sbox(0), sbox(1), sbox(2), sbox(3)],
            [0x18, 0x23, 0xc6, 0xe8]
        );
    }

    #[test]
    fn finalize_reset_wipes_the_hasher_in_place() {
        for len in [0usize, 1, 31, 32, 33, 63, 64, 65, 200] {
            let data: alloc::vec::Vec<u8> = (0..len).map(|i| i.to_le_bytes()[0] ^ 0x3c).collect();
            let mut h = Whirlpool::new();
            h.update(&data);
            let want = h.clone().finalize();
            assert_eq!(h.finalize_reset(), want, "{len}");
            assert!(h.state == [0u8; 64] && h.block.is_fresh(), "{len}: state");
            assert_eq!(h.finalize_reset(), Whirlpool::digest(b""), "{len}: reuse");
        }
    }
}
