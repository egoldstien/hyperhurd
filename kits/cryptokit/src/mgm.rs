//! Multilinear Galois Mode (RFC 9058): an AEAD on a 64-bit or a 128-bit block cipher, as the GOST suites of TLS 1.3 and
//! IPsec use it with Magma and Kuznyechik.
//!
//! [`Mgm`] is generic over [`BlockCipher`] and takes any cipher whose blocks are 8 or 16 octets (the two sizes RFC 9058
//! defines the field for), so it runs over `crate::kuznyechik::Kuznyechik`, `crate::magma::Magma` and also over AES, which
//! RFC 9058 allows ("available for use with any block cipher"). The nonce (the `ICN` of the RFC) is one block with its first
//! bit clear (`ICN` is `n - 1` bits); the tag is any length from 4 octets (`S >= 32` bits) to one block. Messages are
//! bounded by `|A| + |C| < 2^(n/2)` bits, and a message with neither data nor associated data is refused (RFC 9058
//! section 6: the tag would not depend on the nonce).
//!
//! # Constant time
//!
//! The multiplication in `GF(2^n)` is a fixed-count shift-and-conditional-XOR loop with masks (no table, no branch on the
//! operands); `H_i` is a cipher output and so secret. The tag is compared in constant time and the plaintext is released
//! only after it verifies.
//!
//! # FIPS mode
//!
//! MGM is not an approved mode: in the `fips-mode` feature both directions are refused, whatever the cipher.

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::too_many_lines,
    reason = "the specifications' own names (L, R, K, S, x0..x15, a_1, a_0) and 8-, 16-, 32- and 64-bit word splits of the algorithms"
)]

use crate::{
    blockcipher::{BlockCipher, xor_into},
    ct,
    error::Error,
};

/// `a * b` in `GF(2^n)` for `n` = 64 (`w^64 + w^4 + w^3 + w + 1`) or 128 (`w^128 + w^7 + w^2 + w + 1`), operands held
/// in the low `n` bits (RFC 9058 section 3).
fn gmul(mut a: u128, b: u128, n: u32) -> u128 {
    let red: u128 = if n == 64 { 0x1b } else { 0x87 };
    let mask: u128 = if n == 64 {
        u128::from(u64::MAX)
    } else {
        u128::MAX
    };
    let mut acc = 0u128;
    for i in 0..n {
        acc ^= a & 0u128.wrapping_sub((b >> i) & 1);
        let carry = (a >> (n - 1)) & 1;
        a = ((a << 1) & mask) ^ (red & 0u128.wrapping_sub(carry));
    }
    core::hint::black_box(a);
    acc
}

fn load(b: &[u8]) -> u128 {
    b.iter().fold(0u128, |v, &x| (v << 8) | u128::from(x))
}

fn store(v: u128, out: &mut [u8]) {
    let n = out.len();
    for (i, o) in out.iter_mut().enumerate() {
        *o = (v >> (8 * (n - 1 - i))) as u8;
    }
}

/// MGM over a keyed `cipher`.
pub struct Mgm<C: BlockCipher> {
    block: C,
}

impl<C: BlockCipher> core::fmt::Debug for Mgm<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Mgm{ key: <redacted> }")
    }
}

#[cfg(feature = "fips-mode")]
const NOT_APPROVED: &str = "FIPS mode: MGM is not an approved mode of operation";

impl<C: BlockCipher> Mgm<C> {
    /// The block length in octets (8 or 16).
    const N: usize = C::BLOCK_LEN;

    /// MGM over `cipher`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless the block of the cipher is 8 or 16 octets; [`Error::Fips`] in the FIPS mode.
    pub fn new(cipher: C) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        if Self::N != 8 && Self::N != 16 {
            return Err(Error::Invalid("MGM block size"));
        }
        Ok(Self { block: cipher })
    }

    /// [`Mgm::new`] after the rules of `policy`: MGM must be allowed (`Alg::Mgm`).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Mgm::new`].
    pub fn new_under_policy(cipher: C, policy: &crate::policy::Policy) -> Result<Self, Error> {
        policy.check_alg(crate::policy::Alg::Mgm)?;
        Self::new(cipher)
    }

    fn check(nonce: &[u8], aad: &[u8], data: &[u8], tag_len: usize) -> Result<(), Error> {
        let n = Self::N;
        if nonce.len() != n || nonce[0] & 0x80 != 0 {
            return Err(Error::Invalid(
                "MGM nonce must be one block with its first bit clear",
            ));
        }
        if !(4..=n).contains(&tag_len) {
            return Err(Error::Invalid("MGM tag must be 4 octets to one block"));
        }
        if aad.is_empty() && data.is_empty() {
            return Err(Error::Invalid("MGM needs associated data or a message"));
        }
        if too_long(n, aad.len() as u128 + data.len() as u128) {
            return Err(Error::TooLong("MGM message"));
        }
        Ok(())
    }

    /// `E_K(block)` for the block in `src`, as a number.
    fn enc(&self, src: u128) -> u128 {
        let mut b = C::Block::default();
        store(src, b.as_mut());
        self.block.encrypt_block(&mut b);
        let v = load(b.as_ref());
        ct::zeroize(b.as_mut());
        v
    }

    /// `incr_r` (`left` false) or `incr_l` of a block held as a number: the right or left half plus one, mod `2^(n/2)`.
    fn incr(x: u128, left: bool) -> u128 {
        let half = 4 * Self::N as u32;
        let mask = (1u128 << half) - 1;
        if left {
            let l = ((x >> half) + 1) & mask;
            (l << half) | (x & mask)
        } else {
            (x & !mask) | ((x + 1) & mask)
        }
    }

    /// The tag over the associated data and the ciphertext `c`, full block long.
    fn tag_block(&self, nonce: &[u8], aad: &[u8], c: &[u8]) -> u128 {
        let n = Self::N;
        let bits = 8 * n as u32;
        let mut z = self.enc(load(nonce) | (1u128 << (bits - 1)));
        let mut sum = 0u128;
        for part in [aad, c] {
            for chunk in part.chunks(n) {
                let mut padded = [0u8; 16];
                padded[..chunk.len()].copy_from_slice(chunk);
                let blk = load(&padded[..n]);
                let h = self.enc(z);
                sum ^= gmul(h, blk, bits);
                z = Self::incr(z, true);
                ct::zeroize(&mut padded);
            }
        }
        let h = self.enc(z);
        let lens = ((aad.len() as u128 * 8) << (bits / 2)) | (c.len() as u128 * 8);
        sum ^= gmul(h, lens, bits);
        let t = self.enc(sum);
        z = 0;
        sum = 0;
        core::hint::black_box((&z, &sum));
        t
    }

    /// Counter-mode encryption of `data` with `E_K(Y_i)`, `Y_1 = E_K(0 || ICN)`.
    fn crypt(&self, nonce: &[u8], data: &mut [u8]) {
        let n = Self::N;
        let mut y = self.enc(load(nonce));
        for chunk in data.chunks_mut(n) {
            let mut ks = [0u8; 16];
            store(self.enc(y), &mut ks[..n]);
            xor_into(chunk, &ks[..chunk.len()]);
            ct::zeroize(&mut ks);
            y = Self::incr(y, false);
        }
        y = 0;
        core::hint::black_box(&y);
    }

    /// Encrypts `data` in place and writes the tag, `tag.len()` octets (4 to one block), to `tag` (RFC 9058 section 4.1).
    /// `nonce` is one block with its first bit clear and must not repeat under one key.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong nonce or tag length or an empty message with empty associated data,
    /// [`Error::TooLong`] when `|A| + |C|` reaches `2^(n/2)` bits, [`Error::Fips`] in the FIPS mode or when the cipher is
    /// refused there. On error `data` is unchanged.
    pub fn seal_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        self.block.mode_gate(false)?;
        Self::check(nonce, aad, data, tag.len())?;
        self.crypt(nonce, data);
        let mut t = [0u8; 16];
        store(self.tag_block(nonce, aad, data), &mut t[..Self::N]);
        tag.copy_from_slice(&t[..tag.len()]);
        ct::zeroize(&mut t);
        Ok(())
    }

    /// Verifies `tag` over `aad` and the ciphertext `data` and only then decrypts `data` in place (RFC 9058 section 4.2).
    ///
    /// # Errors
    ///
    /// As [`Mgm::seal_detached`], and [`Error::Invalid`] for a tag that does not verify, with `data` unchanged.
    pub fn open_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        self.block.mode_gate(true)?;
        Self::check(nonce, aad, data, tag.len())?;
        let mut t = ct::Secret::new([0u8; 16]);
        store(self.tag_block(nonce, aad, data), &mut t[..Self::N]);
        if !ct::eq(&t[..tag.len()], tag) {
            return Err(Error::Invalid("authentication failed"));
        }
        self.crypt(nonce, data);
        Ok(())
    }
}

/// RFC 9058 bounds the associated data and the message together: `|A| + |P|` must be below `2^(n/2)` bits for a block of
/// `n` bits, which is `2^(4 * octets)` bits for a block of `octets` octets. A length in octets is `total_octets`.
fn too_long(block_octets: usize, total_octets: u128) -> bool {
    total_octets * 8 >= 1u128 << (4 * block_octets)
}

#[cfg(test)]
mod tests {
    use super::too_long;

    #[test]
    fn the_length_bound_is_two_to_the_half_block_in_bits() {
        // 64-bit block: 2^32 bits, 2^29 octets
        assert!(!too_long(8, (1 << 29) - 1));
        assert!(too_long(8, 1 << 29));
        assert!(!too_long(8, 1));
        // 128-bit block: 2^64 bits, 2^61 octets
        assert!(!too_long(16, (1 << 61) - 1));
        assert!(too_long(16, 1 << 61));
        assert!(!too_long(16, 1 << 29));
    }
}
