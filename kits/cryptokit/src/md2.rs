//! MD2 (RFC 1319), for PKCS #5 v1.5 (`PBKDF1`, `pbeWithMD2AndDES-CBC`), `md2WithRSAEncryption` and old PEM.
//!
//! MD2 is broken and is here because certificates and encrypted keys of the 1990s name it. The feature is `md2`, in
//! `full` and never in `default` (AGENTS.md invariant 9), and the FIPS mode refuses it.
//!
//! Read from RFC 1319 section 3 (padding with `i` octets of value `i`, the 16-octet checksum, the 48-octet buffer, the
//! 18 rounds) and the table of the appendix (`PI_SUBST`, the "random" permutation from the digits of pi), with the test
//! suite of appendix A.5 as the check. **Erratum 555 (verified) applies**: the checksum is
//! `C[j] = C[j] xor S[c xor L]`, not `C[j] = S[c xor L]` as the text of section 3.2 prints it. The reference
//! implementation of the appendix agrees with the erratum and the vectors only pass with it.
//!
//! # Secrets
//!
//! **No constant-time claim.** MD2 is a table-driven algorithm: the checksum and every round index `S` by a value
//! derived from the message. A cache-timing observer of a process that hashes a secret with MD2 can learn about it.
//! PKCS #5 v1.5 passwords are exactly that, so use this module for interoperability with old data only. State is
//! overwritten on drop and by [`Hash::finalize_reset`].

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]

use crate::ct;
use crate::hash::{Digest, Hash};
use crate::policy::{HashId, HashIdentity};

/// `PI_SUBST` of RFC 1319 appendix A.2, the permutation `S`.
const S: [u8; 256] = [
    41, 46, 67, 201, 162, 216, 124, 1, 61, 54, 84, 161, 236, 240, 6, 19, 98, 167, 5, 243, 192, 199,
    115, 140, 152, 147, 43, 217, 188, 76, 130, 202, 30, 155, 87, 60, 253, 212, 224, 22, 103, 66,
    111, 24, 138, 23, 229, 18, 190, 78, 196, 214, 218, 158, 222, 73, 160, 251, 245, 142, 187, 47,
    238, 122, 169, 104, 121, 145, 21, 178, 7, 63, 148, 194, 16, 137, 11, 34, 95, 33, 128, 127, 93,
    154, 90, 144, 50, 39, 53, 62, 204, 231, 191, 247, 151, 3, 255, 25, 48, 179, 72, 165, 181, 209,
    215, 94, 146, 42, 172, 86, 170, 198, 79, 184, 56, 210, 150, 164, 125, 182, 118, 252, 107, 226,
    156, 116, 4, 241, 69, 157, 112, 89, 100, 113, 135, 32, 134, 91, 207, 101, 230, 45, 168, 2, 27,
    96, 37, 173, 174, 176, 185, 246, 28, 70, 97, 105, 52, 64, 126, 15, 85, 71, 163, 35, 221, 81,
    175, 58, 195, 92, 249, 206, 186, 197, 234, 38, 44, 83, 13, 110, 133, 40, 132, 9, 211, 223, 205,
    244, 65, 129, 77, 82, 106, 220, 55, 200, 108, 193, 171, 250, 36, 225, 123, 8, 12, 189, 177, 74,
    120, 136, 149, 139, 227, 99, 232, 109, 233, 203, 213, 254, 59, 0, 29, 57, 242, 239, 183, 14,
    102, 88, 208, 228, 166, 119, 114, 248, 235, 117, 75, 10, 49, 68, 80, 180, 143, 237, 31, 26,
    219, 153, 141, 51, 159, 17, 131, 20,
];

/// A streaming MD2 state.
#[derive(Clone)]
pub struct Md2 {
    /// The 48-octet buffer `X`.
    x: [u8; 48],
    /// The running checksum `C`.
    c: [u8; 16],
    /// The octet `L` carried through the checksum.
    l: u8,
    buf: [u8; 16],
    used: usize,
}

impl Md2 {
    /// One 16-octet block through the 18 rounds of section 3.4.
    fn compress(&mut self, m: &[u8; 16]) {
        for j in 0..16 {
            self.x[16 + j] = m[j];
            self.x[32 + j] = m[j] ^ self.x[j];
        }
        let mut t = 0u8;
        for round in 0..18u8 {
            for xk in &mut self.x {
                *xk ^= S[usize::from(t)];
                t = *xk;
            }
            t = t.wrapping_add(round);
        }
    }

    /// The checksum step of section 3.2 for one block, with erratum 555.
    fn checksum(&mut self, m: &[u8; 16]) {
        for j in 0..16 {
            self.c[j] ^= S[usize::from(m[j] ^ self.l)];
            self.l = self.c[j];
        }
    }

    fn block(&mut self, m: &[u8; 16]) {
        self.checksum(m);
        self.compress(m);
    }

    fn finish(&mut self) -> Digest {
        // section 3.1: i octets of value i, i = 16 - used, always at least one
        let pad = 16 - self.used;
        let mut last = self.buf;
        for b in &mut last[self.used..] {
            *b = u8::try_from(pad).unwrap_or(16);
        }
        self.block(&last);
        ct::zeroize(&mut last);
        // section 3.2: the checksum is appended, and goes through step 4 without being checksummed itself
        let mut sum = self.c;
        self.compress(&sum);
        ct::zeroize(&mut sum);
        let d = Digest::from_bytes(&self.x[..16]);
        self.reset();
        d
    }

    fn reset(&mut self) {
        ct::zeroize(&mut self.x);
        ct::zeroize(&mut self.c);
        ct::zeroize(&mut self.buf);
        self.l = 0;
        self.used = 0;
    }
}

impl Hash for Md2 {
    const BLOCK_LEN: usize = 16;
    const OUTPUT_LEN: usize = 16;
    const IDENTITY: HashIdentity = HashIdentity::Is(HashId::Md2);

    fn new() -> Self {
        Self {
            x: [0; 48],
            c: [0; 16],
            l: 0,
            buf: [0; 16],
            used: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let take = (16 - self.used).min(data.len());
            self.buf[self.used..self.used + take].copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
            if self.used == 16 {
                let m = self.buf;
                self.block(&m);
                self.used = 0;
            }
        }
    }

    fn finalize(mut self) -> Digest {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid("FIPS mode: MD2 is not an approved hash");
        self.finish()
    }

    fn finalize_reset(&mut self) -> Digest {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid("FIPS mode: MD2 is not an approved hash");
        self.finish()
    }
}

impl Drop for Md2 {
    fn drop(&mut self) {
        ct::zeroize(&mut self.x);
        ct::zeroize(&mut self.c);
        ct::zeroize(&mut self.buf);
        self.l = 0;
    }
}

/// MD2 of `data`.
#[must_use]
pub fn md2(data: &[u8]) -> [u8; 16] {
    let d = Md2::digest(data);
    let mut out = [0u8; 16];
    out.copy_from_slice(d.as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `S` is a permutation of 0 to 255, which a mistyped table would not be.
    #[test]
    fn the_table_is_a_permutation() {
        let mut seen = [false; 256];
        for &s in &S {
            assert!(!seen[usize::from(s)], "{s} twice");
            seen[usize::from(s)] = true;
        }
        assert!(seen.iter().all(|&b| b));
    }

    #[test]
    fn finalize_reset_wipes_the_hasher_in_place() {
        for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 100] {
            let data: alloc::vec::Vec<u8> = (0..len).map(|i| i.to_le_bytes()[0] ^ 0x71).collect();
            let mut h = Md2::new();
            h.update(&data);
            let want = h.clone().finalize();
            assert_eq!(h.finalize_reset(), want, "{len}");
            assert!(
                h.x == [0; 48] && h.c == [0; 16] && h.buf == [0; 16] && h.l == 0 && h.used == 0,
                "{len}: state"
            );
            assert_eq!(h.finalize_reset(), Md2::digest(b""), "{len}: reuse");
        }
    }
}
