//! Output feedback mode (NIST SP 800-38A section 6.4), for any [`BlockCipher`]: the keystream is the iterated cipher
//! applied to the IV (`O(j) = CIPH(O(j-1))`, `O(0) = IV`), and encryption and decryption are the same exclusive-or.
//!
//! The keystream does not depend on the message, so the IV must never repeat under one key (SP 800-38A appendix C):
//! two messages under one IV and key reveal the exclusive-or of the plaintexts. The last block may be partial. The
//! cipher is only run forwards. The keystream (it is plaintext-equivalent for a known plaintext) is held in a wiping
//! guard and the mode has no branch on data.

use crate::blockcipher::{BlockCipher, Buf};
use crate::error::Error;

/// XORs the OFB keystream of `iv` into `buf` in place: encrypts a plaintext or decrypts a ciphertext.
///
/// # Errors
///
/// [`Error::Fips`] when the cipher refuses (the FIPS mode).
pub fn apply_in_place<C: BlockCipher>(
    cipher: &C,
    iv: &C::Block,
    buf: &mut [u8],
) -> Result<(), Error> {
    cipher.mode_gate(false)?;
    let mut state = Buf::<C>::zero();
    state.block = *iv;
    for chunk in buf.chunks_mut(C::BLOCK_LEN) {
        cipher.encrypt_block(&mut state.block);
        for (d, k) in chunk.iter_mut().zip(state.block.as_ref()) {
            *d ^= k;
        }
    }
    Ok(())
}

/// [`apply_in_place`] over AES after the rules of `policy`: AES-OFB allowed and the key at least `aes_min_key_len`.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`apply_in_place`].
pub fn apply_in_place_under_policy(
    aes: &crate::aes::Aes,
    iv: &[u8; 16],
    buf: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_alg(crate::policy::Alg::AesOfb)?;
    policy.check_aes_key(aes.key_len())?;
    apply_in_place(aes, iv, buf)
}
