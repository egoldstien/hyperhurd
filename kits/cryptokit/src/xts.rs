//! XTS (the XEX Tweakable Block Cipher with Ciphertext Stealing of IEEE Std 1619), over any 128-bit [`BlockCipher`];
//! AES-XTS is the one NIST approves (SP 800-38E) and the one disk encryption (`dm-crypt`, `BitLocker`, APFS, `FileVault`, `VeraCrypt`)
//! and the XTS suites of ZIP and SSH-agent formats use.
//!
//! A [`Xts`] holds two ciphers: `K1` encrypts the data and `K2` encrypts the 128-bit tweak (the data unit's number as a
//! little-endian integer, [`tweak_from_sector`]) into the first of a series of masks `T_j = T_0 * alpha^j` in GF(2^128)
//! (`x^128 + x^7 + x^2 + x + 1`, the bytes of a mask read little-endian). A block is `C = E_K1(P ^ T_j) ^ T_j`. A data unit
//! of `16 * m + b` octets with `0 < b < 16` is finished by ciphertext stealing; the last two output blocks are in the order
//! of IEEE 1619 (the full block `C_{m-1}` before the partial `C_m`; the swapped storage order of SP 800-38E section 5 is
//! [`to_swapped_order`]). A data unit is 16 octets or more.
//!
//! **A primitive accepts, a policy refuses.** The two keys may be equal, and a data unit may be as long as the tweak
//! sequence allows (the mask repeats after `2^128 - 1` blocks, which no buffer reaches): IEEE 1619 section 5.1 *recommends*
//! no more than `2^20` blocks (SP 800-38E section 4 *requires* it), and the standard's key check (the two halves must differ,
//! IEEE 1619-2007 does not require it, 1619-2018 and FIPS 140-3 IG C.I do) is a [`crate::policy::Policy`] item
//! (`xts_distinct_key_halves`, `xts_max_data_unit_blocks`, applied by [`Xts::aes_under_policy`] and
//! [`Xts::check_data_unit_under_policy`]) and not a refusal here. The module is **not** FIPS validated.
//!
//! **Evidence.** SP 800-38E (served) describes the mode and the ordering convention but not the algorithm, and IEEE 1619
//! is not among the served documents, so the algorithm is written from its published description and held to **oracle
//! data**: `tests/data/xts_oracle.tsv` (OpenSSL 3.5 `AES-128-XTS` and `AES-256-XTS`, made by
//! `tests/data/new_algos_oracle.py`) over data unit lengths 16 to 80 octets (every partial length) and 1024, and to the
//! vectors of IEEE 1619-2007 annex B **as recalled** in the unit tests (marked there; the first, all-zero one).
//!
//! # Constant time
//!
//! The cipher is [`BlockCipher`] (bitsliced AES here); the mask doubling is a shift and a masked XOR of `0x87`, no branch on
//! the mask. The data-unit length is public.

use crate::blockcipher::{Batch, BlockCipher};
use crate::ct;
use crate::error::Error;

/// The block length of XTS: 128 bits.
pub const BLOCK_LEN: usize = 16;

/// Blocks processed per call of the cipher.
const BATCH: usize = 8;

/// The tweak of data unit number `sector`: the number as a 128-bit little-endian integer (IEEE 1619 section 5.1).
#[must_use]
pub const fn tweak_from_sector(sector: u128) -> [u8; 16] {
    sector.to_le_bytes()
}

/// Multiplies a mask by `alpha` in GF(2^128) (a left shift of the little-endian 128-bit integer, `0x87` back in on carry).
#[inline]
fn double(t: &mut [u8; 16]) {
    let v = u128::from_le_bytes(*t);
    let carry = (v >> 127) as u8;
    let r = (v << 1) ^ u128::from(0x87 & carry.wrapping_neg());
    *t = r.to_le_bytes();
}

/// Puts the last two blocks of a ciphertext data unit of `16 * m + b` octets, `0 < b < 16`, in the alternative storage order
/// of SP 800-38E section 5 in place: the partial block `C_m` first, then the full block `C_{m-1}`. [`from_swapped_order`]
/// undoes it. The order of IEEE 1619 (what [`Xts::encrypt_data_unit`] writes) is `C_{m-1}` then `C_m`.
///
/// # Errors
///
/// [`Error::Invalid`] when the length is under 17 octets or a multiple of 16 (nothing is stolen then).
pub fn to_swapped_order(buf: &mut [u8]) -> Result<(), Error> {
    let b = buf.len() % BLOCK_LEN;
    if b == 0 || buf.len() < BLOCK_LEN + 1 {
        return Err(Error::Invalid("XTS: no partial block to swap"));
    }
    let start = buf.len() - b - BLOCK_LEN;
    buf[start..].rotate_left(BLOCK_LEN);
    Ok(())
}

/// Undoes [`to_swapped_order`]: from `C_m` then `C_{m-1}` back to the order [`Xts::decrypt_data_unit`] reads.
///
/// # Errors
///
/// As [`to_swapped_order`].
pub fn from_swapped_order(buf: &mut [u8]) -> Result<(), Error> {
    let b = buf.len() % BLOCK_LEN;
    if b == 0 || buf.len() < BLOCK_LEN + 1 {
        return Err(Error::Invalid("XTS: no partial block to swap"));
    }
    let start = buf.len() - b - BLOCK_LEN;
    buf[start..].rotate_left(b);
    Ok(())
}

/// XTS over a pair of keyed 128-bit block ciphers.
pub struct Xts<C: BlockCipher> {
    data: C,
    tweak: C,
    halves_equal: bool,
}

impl<C: BlockCipher> core::fmt::Debug for Xts<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Xts{ keys: <redacted> }")
    }
}

impl<C: BlockCipher> Xts<C> {
    /// XTS from the data cipher `K1` and the tweak cipher `K2`. `keys_equal` says whether the two keys were the same
    /// octets (the caller that built them knows; [`Xts::aes`] computes it).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless the ciphers have 128-bit blocks.
    pub fn from_ciphers(data: C, tweak: C, keys_equal: bool) -> Result<Self, Error> {
        if C::BLOCK_LEN != BLOCK_LEN {
            return Err(Error::Invalid("XTS needs a 128-bit block cipher"));
        }
        Ok(Self {
            data,
            tweak,
            halves_equal: keys_equal,
        })
    }

    /// Whether the two keys were equal when this was built (IEEE 1619-2018 section 5.1 and FIPS 140-3 IG C.I refuse that;
    /// this module does not, [`Xts::aes_under_policy`] does when the policy says so).
    #[must_use]
    pub fn keys_equal(&self) -> bool {
        self.halves_equal
    }

    /// The masks `T_first .. T_first + n` for the tweak value `t` (already `T_first`), advancing `t`.
    #[inline]
    fn masks(t: &mut [u8; 16], out: &mut [[u8; 16]]) {
        for m in out {
            *m = *t;
            double(t);
        }
    }

    /// The whole blocks of `buf` (a multiple of 16 octets), starting at mask `t`, which is advanced.
    fn blocks(&self, t: &mut [u8; 16], buf: &mut [u8], decrypt: bool) {
        let mut batch = Batch::<C, BATCH>::zero();
        for run in buf.chunks_mut(BLOCK_LEN * BATCH) {
            let n = run.len() / BLOCK_LEN;
            let mut ms = [[0u8; 16]; BATCH];
            Self::masks(t, &mut ms[..n]);
            for ((blk, src), m) in batch
                .blocks
                .iter_mut()
                .zip(run.chunks_exact(BLOCK_LEN))
                .zip(&ms)
            {
                let b = blk.as_mut();
                b.copy_from_slice(src);
                for (x, k) in b.iter_mut().zip(m) {
                    *x ^= k;
                }
            }
            if decrypt {
                self.data.decrypt_blocks(&mut batch.blocks[..n]);
            } else {
                self.data.encrypt_blocks(&mut batch.blocks[..n]);
            }
            for ((blk, dst), m) in batch
                .blocks
                .iter()
                .zip(run.chunks_exact_mut(BLOCK_LEN))
                .zip(&ms)
            {
                for ((d, x), k) in dst.iter_mut().zip(blk.as_ref()).zip(m) {
                    *d = x ^ k;
                }
            }
            for m in &mut ms {
                ct::zeroize(m);
            }
        }
    }

    /// One block at mask `t` (which is not advanced).
    fn one(&self, t: &[u8; 16], block: &mut [u8; 16], decrypt: bool) {
        let mut b = Batch::<C, 1>::zero();
        for ((x, s), m) in b.blocks[0].as_mut().iter_mut().zip(&*block).zip(t) {
            *x = s ^ m;
        }
        if decrypt {
            self.data.decrypt_blocks(&mut b.blocks);
        } else {
            self.data.encrypt_blocks(&mut b.blocks);
        }
        for ((d, x), m) in block.iter_mut().zip(b.blocks[0].as_ref()).zip(t) {
            *d = x ^ m;
        }
    }

    fn run(&self, tweak: &[u8; 16], buf: &mut [u8], decrypt: bool) -> Result<(), Error> {
        self.data.mode_gate(decrypt)?;
        self.tweak.mode_gate(false)?;
        if buf.len() < BLOCK_LEN {
            return Err(Error::Invalid("XTS data unit under 16 octets"));
        }
        let mut t = ct::Secret::new(*tweak);
        {
            let mut tb = Batch::<C, 1>::zero();
            tb.blocks[0].as_mut().copy_from_slice(tweak);
            self.tweak.encrypt_blocks(&mut tb.blocks);
            t.copy_from_slice(tb.blocks[0].as_ref());
        }
        let b = buf.len() % BLOCK_LEN;
        if b == 0 {
            self.blocks(&mut t, buf, decrypt);
            return Ok(());
        }
        // Blocks 0 .. m-2 as usual; the last full block and the partial block are stolen from one another.
        let split = buf.len() - b - BLOCK_LEN;
        let (head, tail) = buf.split_at_mut(split);
        self.blocks(&mut t, head, decrypt);
        let t_prev = ct::Secret::new(*t); // T_{m-1}
        let mut t_last = ct::Secret::new(*t);
        double(&mut t_last); // T_m
        let (full, part) = tail.split_at_mut(BLOCK_LEN);
        let mut x = ct::Secret::new([0u8; 16]);
        let mut cc = ct::Secret::new([0u8; 16]);
        if decrypt {
            // PP = D(C_{m-1}) at T_m; P_m = PP[..b]; CC = C_m || PP[b..]; P_{m-1} = D(CC) at T_{m-1}
            x.copy_from_slice(full);
            self.one(&t_last, &mut x, true);
            cc[..b].copy_from_slice(part);
            cc[b..].copy_from_slice(&x[b..]);
            part.copy_from_slice(&x[..b]);
            self.one(&t_prev, &mut cc, true);
            full.copy_from_slice(&*cc);
        } else {
            // CC = E(P_{m-1}) at T_{m-1}; C_m = CC[..b]; C_{m-1} = E(P_m || CC[b..]) at T_m
            cc.copy_from_slice(full);
            self.one(&t_prev, &mut cc, false);
            x[..b].copy_from_slice(part);
            x[b..].copy_from_slice(&cc[b..]);
            part.copy_from_slice(&cc[..b]);
            self.one(&t_last, &mut x, false);
            full.copy_from_slice(&*x);
        }
        Ok(())
    }

    /// Encrypts the data unit `buf` (16 octets or more) in place under the 16-octet `tweak` ([`tweak_from_sector`]).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a data unit under 16 octets; [`Error::Fips`] when the cipher refuses in the FIPS mode.
    pub fn encrypt_data_unit(&self, tweak: &[u8; 16], buf: &mut [u8]) -> Result<(), Error> {
        self.run(tweak, buf, false)
    }

    /// Decrypts the data unit `buf` in place; see [`Xts::encrypt_data_unit`].
    ///
    /// # Errors
    ///
    /// As [`Xts::encrypt_data_unit`].
    pub fn decrypt_data_unit(&self, tweak: &[u8; 16], buf: &mut [u8]) -> Result<(), Error> {
        self.run(tweak, buf, true)
    }

    /// The rules of `policy` for a data unit of `len` octets: `xts_max_data_unit_blocks` (SP 800-38E section 4: `2^20` blocks).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a data unit longer than the policy allows.
    pub fn check_data_unit_under_policy(
        len: usize,
        policy: &crate::policy::Policy,
    ) -> Result<(), Error> {
        policy.check_xts_data_unit(len)
    }

    /// [`Xts::encrypt_data_unit`] after the policy's data-unit limit.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Xts::encrypt_data_unit`].
    pub fn encrypt_data_unit_under_policy(
        &self,
        tweak: &[u8; 16],
        buf: &mut [u8],
        policy: &crate::policy::Policy,
    ) -> Result<(), Error> {
        Self::check_data_unit_under_policy(buf.len(), policy)?;
        self.encrypt_data_unit(tweak, buf)
    }

    /// [`Xts::decrypt_data_unit`] after the policy's data-unit limit.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Xts::decrypt_data_unit`].
    pub fn decrypt_data_unit_under_policy(
        &self,
        tweak: &[u8; 16],
        buf: &mut [u8],
        policy: &crate::policy::Policy,
    ) -> Result<(), Error> {
        Self::check_data_unit_under_policy(buf.len(), policy)?;
        self.decrypt_data_unit(tweak, buf)
    }
}

impl Xts<crate::aes::Aes> {
    /// AES-XTS from the concatenation `K1 || K2` of two AES keys of the same size: 32 octets (XTS-AES-128), 48 (XTS-AES-192, no
    /// standard names it, some systems offer it) or 64 (XTS-AES-256).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for any other length.
    pub fn aes(key: &[u8]) -> Result<Self, Error> {
        if !matches!(key.len(), 32 | 48 | 64) {
            return Err(Error::Invalid("XTS-AES key length"));
        }
        let (k1, k2) = key.split_at(key.len() / 2);
        let equal = ct::eq(k1, k2);
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            !equal,
            "FIPS mode: XTS-AES needs two different keys (SP 800-38E, IG C.I)",
        )?;
        Self::from_ciphers(crate::aes::Aes::new(k1)?, crate::aes::Aes::new(k2)?, equal)
    }

    /// [`Xts::aes`] after the rules of `policy`: AES-XTS allowed (`Alg::AesXts`), each key at least `aes_min_key_len`, and the
    /// two keys different when the policy has `xts_distinct_key_halves`.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Xts::aes`].
    pub fn aes_under_policy(key: &[u8], policy: &crate::policy::Policy) -> Result<Self, Error> {
        policy.check_alg(crate::policy::Alg::AesXts)?;
        policy.check_aes_key(key.len() / 2)?;
        let x = Self::aes(key)?;
        policy.check_xts_keys(x.halves_equal)?;
        Ok(x)
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation, clippy::nonminimal_bool)]
mod tests {
    use super::*;
    use crate::aes::Aes;

    fn hex(s: &str) -> alloc::vec::Vec<u8> {
        let d: alloc::vec::Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
        d.chunks(2)
            .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn doubling_is_alpha_multiplication() {
        let mut t = [0u8; 16];
        t[0] = 1;
        double(&mut t);
        assert_eq!(t[0], 2);
        t = [0u8; 16];
        t[15] = 0x80;
        double(&mut t);
        assert_eq!(t[0], 0x87);
        assert_eq!(t[15], 0);
    }

    /// IEEE 1619-2007 annex B vector 1 (all-zero keys, tweak and data) **as recalled**; it also agrees with the oracle.
    #[test]
    fn recalled_vector_one() {
        let x = Xts::<Aes>::aes(&[0u8; 32]).unwrap();
        let mut b = [0u8; 32];
        x.encrypt_data_unit(&[0u8; 16], &mut b).unwrap();
        assert_eq!(
            b.to_vec(),
            hex("917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e")
        );
        x.decrypt_data_unit(&[0u8; 16], &mut b).unwrap();
        assert_eq!(b, [0u8; 32]);
    }

    #[test]
    fn every_length_round_trips_and_the_swap_is_undone() {
        let x = Xts::<Aes>::aes(&[3u8; 64]).unwrap();
        let tw = tweak_from_sector(0xdead_beef);
        for len in 16..=100usize {
            let pt: alloc::vec::Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
            let mut b = pt.clone();
            x.encrypt_data_unit(&tw, &mut b).unwrap();
            assert_ne!(b, pt);
            let mut s = b.clone();
            if len % 16 != 0 {
                to_swapped_order(&mut s).unwrap();
                assert_ne!(s, b);
                from_swapped_order(&mut s).unwrap();
            }
            assert_eq!(s, b);
            x.decrypt_data_unit(&tw, &mut b).unwrap();
            assert_eq!(b, pt);
        }
        assert!(x.encrypt_data_unit(&tw, &mut [0u8; 15]).is_err());
    }

    #[test]
    fn keys_and_equality() {
        assert!(Xts::<Aes>::aes(&[1u8; 32]).unwrap().keys_equal());
        assert!(!Xts::<Aes>::aes(&[0u8; 31]).is_ok());
        let mut k = [1u8; 32];
        k[31] = 2;
        assert!(!Xts::<Aes>::aes(&k).unwrap().keys_equal());
    }
}
