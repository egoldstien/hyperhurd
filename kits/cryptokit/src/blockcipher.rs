//! The block cipher interface the modes of this crate are written against.
//!
//! A [`BlockCipher`] is a keyed permutation on blocks of 8 or 16 octets: `aes::Aes` (16), and with the `des`
//! feature `des::Des` and `des::TripleDes` (8). A mode (`cbc`, `ctr`, `cmac`, `ccm`, `cts`, `kw`) is
//! generic over it and so is shared by every cipher that implements the trait, including one outside this crate. The
//! trait has no notion of a key: a cipher is built from its key by its own constructor, owns its key schedule, and wipes
//! it when dropped (the contract below).
//!
//! # The contract of an implementation
//!
//! * [`BlockCipher::BLOCK_LEN`] is 8 or 16, and [`BlockCipher::Block`] is `[u8; BLOCK_LEN]`. The modes read the
//!   constant to pick the field constant of CMAC (SP 800-38B section 5.3 gives it for those two sizes only).
//! * `encrypt_blocks` and `decrypt_blocks` are the batch entry points; a cipher that computes several blocks at once
//!   (AES here, eight at a time; DES, sixty-four) does it there, and a mode calls them with as many blocks as it has.
//! * The key schedule is secret: it is held on the heap, not copied when the cipher is moved, and overwritten when the
//!   cipher is dropped. `Debug` prints no key material.
//! * No memory address and no branch depends on a key or a block octet.

use crate::ct;
use crate::error::Error;

/// A block cipher with a key already set. See the module documentation for what an implementation promises.
pub trait BlockCipher {
    /// The block length in octets: 8 or 16.
    const BLOCK_LEN: usize;

    /// One block, `[u8; BLOCK_LEN]`.
    type Block: Copy + Default + AsRef<[u8]> + AsMut<[u8]>;

    /// Encrypts every block of `blocks` in place.
    fn encrypt_blocks(&self, blocks: &mut [Self::Block]);

    /// Decrypts every block of `blocks` in place.
    fn decrypt_blocks(&self, blocks: &mut [Self::Block]);

    /// Encrypts one block in place.
    fn encrypt_block(&self, block: &mut Self::Block) {
        self.encrypt_blocks(core::slice::from_mut(block));
    }

    /// Decrypts one block in place.
    fn decrypt_block(&self, block: &mut Self::Block) {
        self.decrypt_blocks(core::slice::from_mut(block));
    }

    /// The check a mode makes before it uses the cipher in the direction given, for the opt-in `fips-mode`: `Ok` unless
    /// that mode refuses the cipher (or its self-test is in the error state). The default accepts everything, which
    /// is right outside that mode.
    ///
    /// # Errors
    ///
    /// [`Error::Fips`] when the mode refuses the cipher.
    fn mode_gate(&self, decrypt: bool) -> Result<(), Error> {
        let _ = decrypt;
        Ok(())
    }
}

/// A borrowed cipher is a cipher, so that a mode can hold `&Aes` and the caller keeps the key.
impl<T: BlockCipher> BlockCipher for &T {
    const BLOCK_LEN: usize = T::BLOCK_LEN;
    type Block = T::Block;

    fn encrypt_blocks(&self, blocks: &mut [Self::Block]) {
        (**self).encrypt_blocks(blocks);
    }

    fn decrypt_blocks(&self, blocks: &mut [Self::Block]) {
        (**self).decrypt_blocks(blocks);
    }

    fn mode_gate(&self, decrypt: bool) -> Result<(), Error> {
        (**self).mode_gate(decrypt)
    }
}

/// `dst ^= src` over the common length (public lengths only).
#[inline]
pub(crate) fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
}

/// One block of a cipher in a wiping guard ([`crate::ct::Secret`]): the working storage of the modes.
pub(crate) struct Buf<C: BlockCipher> {
    pub(crate) block: C::Block,
}

impl<C: BlockCipher> Buf<C> {
    pub(crate) fn zero() -> ct::Secret<Self> {
        ct::Secret::new(Self {
            block: C::Block::default(),
        })
    }
}

impl<C: BlockCipher> ct::Wipe for Buf<C> {
    fn wipe(&mut self) {
        ct::zeroize(self.block.as_mut());
    }
    #[cfg(test)]
    fn is_zero(&self) -> bool {
        self.block.as_ref().iter().all(|&b| b == 0)
    }
}

/// `N` blocks of a cipher in a wiping guard.
pub(crate) struct Batch<C: BlockCipher, const N: usize> {
    pub(crate) blocks: [C::Block; N],
}

impl<C: BlockCipher, const N: usize> Batch<C, N> {
    pub(crate) fn zero() -> ct::Secret<Self> {
        ct::Secret::new(Self {
            blocks: [C::Block::default(); N],
        })
    }
}

impl<C: BlockCipher, const N: usize> ct::Wipe for Batch<C, N> {
    fn wipe(&mut self) {
        for b in &mut self.blocks {
            ct::zeroize(b.as_mut());
        }
    }
    #[cfg(test)]
    fn is_zero(&self) -> bool {
        self.blocks
            .iter()
            .all(|b| b.as_ref().iter().all(|&x| x == 0))
    }
}
