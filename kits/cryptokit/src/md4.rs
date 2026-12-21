//! MD4 (RFC 1320), for NTLM, MS-CHAP, Kerberos RC4-HMAC and the other protocols that still name it.
//!
//! MD4 is broken for collision resistance and preimage-hardness is not what protocols ask of it here: it is the
//! password hash of NTLM (`MS-NLMP`) and the like, an interoperability obligation. The feature is `md4`, in `full` and
//! never in `default` (AGENTS.md invariant 9), and the FIPS mode refuses it.
//!
//! Read from RFC 1320 section 3 (the padding, the little-endian length, the buffer `A B C D`, the three auxiliary
//! functions and the 48 steps with their word order and shifts, the constants `5A827999` and `6ED9EBA1`) and checked
//! against its test suite (appendix A.5). The reference implementation of the appendix was not copied. Erratum 3131
//! (the note on the constants says "square root of 2" where the value is the square root of 2 divided by 4) is
//! editorial and changes no value.
//!
//! Like MD5 it keeps its own block buffer, because the length is appended low-order octet first. The compression
//! function has no branch or table index on the data. A hasher is wiped when dropped and by [`Hash::finalize_reset`].

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]

use crate::ct;
use crate::hash::{Digest, Hash};
use crate::policy::{HashId, HashIdentity};

/// Initial values `A B C D` of RFC 1320 section 3.3 (the octets `01 23 45 67`, `89 ab cd ef`, ... read low-order first).
const IV: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

/// Round 2 and round 3 constants (section 3.4).
const K2: u32 = 0x5a82_7999;
const K3: u32 = 0x6ed9_eba1;

/// Word order of rounds 2 and 3 (section 3.4, the `k` of each `[ABCD k s]`).
const ORDER2: [usize; 16] = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
const ORDER3: [usize; 16] = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];

/// Shifts of each round, by position in the group of four (`s` of the table: 3 7 11 19, 3 5 9 13, 3 9 11 15).
const SHIFT1: [u32; 4] = [3, 7, 11, 19];
const SHIFT2: [u32; 4] = [3, 5, 9, 13];
const SHIFT3: [u32; 4] = [3, 9, 11, 15];

/// A streaming MD4 state.
#[derive(Clone)]
pub struct Md4 {
    state: [u32; 4],
    buf: [u8; 64],
    used: usize,
    total: u64,
}

#[allow(
    clippy::many_single_char_names,
    reason = "RFC 1320 names the registers a to d and the block x"
)]
fn compress(state: &mut [u32; 4], blocks: &[u8]) {
    for block in blocks.chunks_exact(64) {
        let mut x = [0u32; 16];
        for (w, c) in x.iter_mut().zip(block.chunks_exact(4)) {
            *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        let mut v = *state;
        // `[ABCD k s]` is a = (a + F(b,c,d) + X[k]) <<< s, and the next operation is on the registers rotated
        // (D A B C, then C D A B, then B C D A): with the registers in `v`, the one updated is `v[(4 - i % 4) % 4]`.
        for i in 0..16 {
            let (a, b, c, d) = regs(i);
            let f = (v[b] & v[c]) | (!v[b] & v[d]);
            v[a] = v[a]
                .wrapping_add(f)
                .wrapping_add(x[i])
                .rotate_left(SHIFT1[i % 4]);
        }
        for i in 0..16 {
            let (a, b, c, d) = regs(i);
            let g = (v[b] & v[c]) | (v[b] & v[d]) | (v[c] & v[d]);
            v[a] = v[a]
                .wrapping_add(g)
                .wrapping_add(x[ORDER2[i]])
                .wrapping_add(K2)
                .rotate_left(SHIFT2[i % 4]);
        }
        for i in 0..16 {
            let (a, b, c, d) = regs(i);
            let h = v[b] ^ v[c] ^ v[d];
            v[a] = v[a]
                .wrapping_add(h)
                .wrapping_add(x[ORDER3[i]])
                .wrapping_add(K3)
                .rotate_left(SHIFT3[i % 4]);
        }
        for (s, r) in state.iter_mut().zip(v) {
            *s = s.wrapping_add(r);
        }
        ct::zeroize_u32(&mut x);
        ct::zeroize_u32(&mut v);
    }
}

/// The registers `(a, b, c, d)` of operation `i` as indices into `[A, B, C, D]`: `ABCD`, `DABC`, `CDAB`, `BCDA`.
const fn regs(i: usize) -> (usize, usize, usize, usize) {
    let a = (4 - i % 4) % 4;
    (a, (a + 1) % 4, (a + 2) % 4, (a + 3) % 4)
}

impl Md4 {
    /// Pad (RFC 1320 sections 3.1 and 3.2), compress and write the digest, leaving the state wiped and fresh.
    fn finish(&mut self) -> Digest {
        let bits = self.total.wrapping_mul(8).to_le_bytes();
        self.buf[self.used] = 0x80;
        self.used += 1;
        if self.used > 56 {
            self.buf[self.used..].fill(0);
            compress(&mut self.state, &self.buf);
            self.used = 0;
        }
        self.buf[self.used..56].fill(0);
        self.buf[56..].copy_from_slice(&bits);
        compress(&mut self.state, &self.buf);
        let mut out = [0u8; 16];
        for (o, w) in out.chunks_exact_mut(4).zip(self.state) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        let d = Digest::from_bytes(&out);
        ct::zeroize(&mut out);
        self.reset();
        d
    }

    /// Wipe the state and the buffer and put the initial value back.
    fn reset(&mut self) {
        ct::zeroize_u32(&mut self.state);
        ct::zeroize(&mut self.buf);
        self.state = IV;
        self.used = 0;
        self.total = 0;
    }
}

impl Hash for Md4 {
    const BLOCK_LEN: usize = 64;
    const OUTPUT_LEN: usize = 16;
    const IDENTITY: HashIdentity = HashIdentity::Is(HashId::Md4);

    fn new() -> Self {
        Self {
            state: IV,
            buf: [0; 64],
            used: 0,
            total: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.used > 0 {
            let take = (64 - self.used).min(data.len());
            self.buf[self.used..self.used + take].copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
            if self.used == 64 {
                compress(&mut self.state, &self.buf);
                self.used = 0;
            }
        }
        let whole = data.len() - data.len() % 64;
        if whole > 0 {
            compress(&mut self.state, &data[..whole]);
            data = &data[whole..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.used = data.len();
        }
    }

    fn finalize(mut self) -> Digest {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid("FIPS mode: MD4 is not an approved hash");
        self.finish()
    }

    fn finalize_reset(&mut self) -> Digest {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid("FIPS mode: MD4 is not an approved hash");
        self.finish()
    }
}

impl Drop for Md4 {
    fn drop(&mut self) {
        ct::zeroize_u32(&mut self.state);
        ct::zeroize(&mut self.buf);
    }
}

/// MD4 of `data`.
#[must_use]
pub fn md4(data: &[u8]) -> [u8; 16] {
    let d = Md4::digest(data);
    let mut out = [0u8; 16];
    out.copy_from_slice(d.as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The state a fresh hasher has and a finished one is put back to.
    fn is_fresh(h: &Md4) -> bool {
        h.state == IV && h.used == 0 && h.total == 0 && h.buf.iter().all(|&b| b == 0)
    }

    /// `finalize_reset` gives what `finalize` gives at lengths around the padding boundary and leaves a fresh state.
    #[test]
    fn finalize_reset_wipes_the_hasher_in_place() {
        for len in [0usize, 1, 55, 56, 57, 63, 64, 65, 119, 120, 128, 200] {
            let data: alloc::vec::Vec<u8> = (0..len).map(|i| i.to_le_bytes()[0] ^ 0x3c).collect();
            let mut h = Md4::new();
            h.update(&data);
            let want = h.clone().finalize();
            assert_eq!(h.finalize_reset(), want, "{len}");
            assert!(is_fresh(&h), "{len}: state");
            assert_eq!(h.finalize_reset(), Md4::digest(b""), "{len}: reuse");
        }
    }

    /// The register rotation of the 16 operations of a round is `ABCD DABC CDAB BCDA`.
    #[test]
    fn the_register_rotation_is_the_rfc_s() {
        // A=0 B=1 C=2 D=3
        let want = [(0, 1, 2, 3), (3, 0, 1, 2), (2, 3, 0, 1), (1, 2, 3, 0)];
        for i in 0..16 {
            assert_eq!(regs(i), want[i % 4], "{i}");
        }
    }
}
