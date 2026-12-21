//! Electronic codebook mode (NIST SP 800-38A section 6.1), for any [`BlockCipher`]: every block is enciphered on its own.
//!
//! ECB hides nothing about a message that repeats a block, and it does not authenticate. It is here because protocols
//! and file formats that predate better modes use it (the raw single-block operations of key wrapping and of the
//! SP 800-38A example vectors), not because it is a good way to encrypt a message: a caller that has a choice uses an
//! AEAD (`gcm`, `ccm`, `ocb`). No padding is done: the buffer is a whole number of blocks.
//!
//! The cipher is the only code that touches the key; the data is processed a batch at a time through
//! [`BlockCipher::encrypt_blocks`], and the batch (which holds plaintext or ciphertext) is wiped.

use crate::blockcipher::BlockCipher;
use crate::ct;
use crate::error::Error;

/// Blocks per batch, so that a cipher with parallel lanes has something to fill them with.
const BATCH: usize = 32;

fn run<C: BlockCipher>(cipher: &C, buf: &mut [u8], decrypt: bool) -> Result<(), Error> {
    cipher.mode_gate(decrypt)?;
    if buf.len() % C::BLOCK_LEN != 0 {
        return Err(Error::Invalid(
            "ECB length not a multiple of the block size",
        ));
    }
    let mut blocks = [C::Block::default(); BATCH];
    for run in buf.chunks_mut(C::BLOCK_LEN * BATCH) {
        let n = run.len() / C::BLOCK_LEN;
        for (b, src) in blocks.iter_mut().zip(run.chunks_exact(C::BLOCK_LEN)) {
            b.as_mut().copy_from_slice(src);
        }
        if decrypt {
            cipher.decrypt_blocks(&mut blocks[..n]);
        } else {
            cipher.encrypt_blocks(&mut blocks[..n]);
        }
        for (b, dst) in blocks.iter().zip(run.chunks_exact_mut(C::BLOCK_LEN)) {
            dst.copy_from_slice(b.as_ref());
        }
    }
    for b in &mut blocks {
        ct::zeroize(b.as_mut());
    }
    Ok(())
}

/// ECB-encrypts `buf` in place.
///
/// # Errors
///
/// [`Error::Invalid`] unless the length of `buf` is a multiple of the block length of `cipher`; [`Error::Fips`] when
/// the cipher refuses.
pub fn encrypt_in_place<C: BlockCipher>(cipher: &C, buf: &mut [u8]) -> Result<(), Error> {
    run(cipher, buf, false)
}

/// ECB-decrypts `buf` in place.
///
/// # Errors
///
/// As [`encrypt_in_place`].
pub fn decrypt_in_place<C: BlockCipher>(cipher: &C, buf: &mut [u8]) -> Result<(), Error> {
    run(cipher, buf, true)
}

fn check_policy(aes: &crate::aes::Aes, policy: &crate::policy::Policy) -> Result<(), Error> {
    policy.check_alg(crate::policy::Alg::AesEcb)?;
    policy.check_aes_key(aes.key_len())
}

/// [`encrypt_in_place`] over AES after the rules of `policy`: AES-ECB allowed and the key at least `aes_min_key_len`.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`encrypt_in_place`].
pub fn encrypt_in_place_under_policy(
    aes: &crate::aes::Aes,
    buf: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    check_policy(aes, policy)?;
    encrypt_in_place(aes, buf)
}

/// [`decrypt_in_place`] over AES after the rules of `policy`; see [`encrypt_in_place_under_policy`].
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`decrypt_in_place`].
pub fn decrypt_in_place_under_policy(
    aes: &crate::aes::Aes,
    buf: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    check_policy(aes, policy)?;
    decrypt_in_place(aes, buf)
}
