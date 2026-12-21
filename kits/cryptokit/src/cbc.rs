//! Cipher block chaining over caller buffers (NIST SP 800-38A section 6.2), for any [`BlockCipher`]: AES (16-octet
//! blocks) and, with the `des` feature, DES and Triple DES (8-octet blocks).
//!
//! The functions do no padding: the buffer length must be a whole number of blocks. The protocol chooses the IV, pads
//! and authenticates. Padding and MAC checks over CBC are where timing oracles live; prefer an AEAD (`gcm`, `chacha`).

use crate::{blockcipher::BlockCipher, blockcipher::xor_into, ct, error::Error};

/// The CBC block length of AES, which is what every caller before the trait had. A cipher of another block size says
/// so in [`BlockCipher::BLOCK_LEN`].
pub const BLOCK_LEN: usize = 16;

/// Blocks decrypted per batch (a multiple of the lanes of the bitsliced ciphers).
const BATCH: usize = 32;

/// CBC-encrypts `buf` in place under `cipher` with `iv`.
///
/// # Errors
///
/// [`Error::Invalid`] unless the length of `buf` is a multiple of the block length of `cipher`.
pub fn encrypt_in_place<C: BlockCipher>(
    cipher: &C,
    iv: &C::Block,
    buf: &mut [u8],
) -> Result<(), Error> {
    cipher.mode_gate(false)?;
    if buf.len() % C::BLOCK_LEN != 0 {
        return Err(Error::Invalid(
            "CBC length not a multiple of the block size",
        ));
    }
    let mut prev = *iv;
    for chunk in buf.chunks_exact_mut(C::BLOCK_LEN) {
        let mut block = C::Block::default();
        block.as_mut().copy_from_slice(chunk);
        xor_into(block.as_mut(), prev.as_ref());
        cipher.encrypt_block(&mut block);
        chunk.copy_from_slice(block.as_ref());
        prev = block;
    }
    ct::zeroize(prev.as_mut());
    Ok(())
}

/// CBC-decrypts `buf` in place under `cipher` with `iv`.
///
/// # Errors
///
/// [`Error::Invalid`] unless the length of `buf` is a multiple of the block length of `cipher`.
pub fn decrypt_in_place<C: BlockCipher>(
    cipher: &C,
    iv: &C::Block,
    buf: &mut [u8],
) -> Result<(), Error> {
    cipher.mode_gate(true)?;
    if buf.len() % C::BLOCK_LEN != 0 {
        return Err(Error::Invalid(
            "CBC length not a multiple of the block size",
        ));
    }
    // Decryption has no chaining dependency between blocks, so decrypt a batch at once through the batch entry
    // point and chain afterwards. The stack batch holds plaintext and is wiped.
    let mut prev = *iv;
    let mut cipher_blocks = [C::Block::default(); BATCH];
    let mut plain = [C::Block::default(); BATCH];
    for run in buf.chunks_mut(C::BLOCK_LEN * BATCH) {
        let n = run.len() / C::BLOCK_LEN;
        for ((c, p), src) in cipher_blocks
            .iter_mut()
            .zip(plain.iter_mut())
            .zip(run.chunks_exact(C::BLOCK_LEN))
        {
            c.as_mut().copy_from_slice(src);
            p.as_mut().copy_from_slice(src);
        }
        cipher.decrypt_blocks(&mut plain[..n]);
        for ((p, c), dst) in plain[..n]
            .iter_mut()
            .zip(&cipher_blocks[..n])
            .zip(run.chunks_exact_mut(C::BLOCK_LEN))
        {
            xor_into(p.as_mut(), prev.as_ref());
            dst.copy_from_slice(p.as_ref());
            prev = *c;
        }
    }
    for p in &mut plain {
        ct::zeroize(p.as_mut());
    }
    Ok(())
}
