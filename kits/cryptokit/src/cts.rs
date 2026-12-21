//! CBC with ciphertext stealing: the three variants CBC-CS1, CBC-CS2 and CBC-CS3 of the addendum to NIST SP 800-38A, over
//! any [`BlockCipher`]. CBC-CS3 is the one Kerberos 5 uses with AES (RFC 3962 section 5: "ciphertext stealing is always
//! used for the last two blocks", the output being plain CBC with the last two ciphertext blocks swapped when the length is
//! a multiple of the block size), and so RFC 8009's AES-SHA2 types.
//!
//! The input is any whole number of octets, at least one block; the output has the same length (no padding, no expansion).
//! The three variants differ only in the order of the last two blocks of the output (`C*` is the first `d` octets of
//! `C_{n-1}`, `d` the length of the last block of the input, 1 to the block length):
//!
//! | variant | output |
//! |---|---|
//! | CBC-CS1 | `C_1 .. C_{n-2} C*_{n-1} C_n` |
//! | CBC-CS2 | CS1 when `d` is the block length, else `C_1 .. C_{n-2} C_n C*_{n-1}` |
//! | CBC-CS3 | always `C_1 .. C_{n-2} C_n C*_{n-1}` |
//!
//! # One block, and the initial vector
//!
//! A message of exactly one block is CBC with the IV (the addendum, whose algorithms need no special case). RFC 3962
//! section 5 says one block "is simply encrypted with AES (also known as ECB mode)", which is the same when the IV is
//! zero, as it is for the first message of a Kerberos exchange and in every test vector of that RFC, and differs for any
//! other IV. This module follows the addendum and takes the IV as given. A message shorter than a block is not valid
//! here: RFC 3962 pads it, "the values of the padding bits are unspecified" and "protocols MUST NOT rely on the result
//! being deterministic", so the caller pads (with zeros, say) and keeps the length.
//!
//! RFC 3962 section 5 also defines the IV a Kerberos exchange carries on: [`cs3_next_iv`].
//!
//! # Side channels
//!
//! The same as `cbc`: chaining is XOR and the cipher; the only branches are on the public length. The recovered block
//! `D(C_n)` is held in a wiping guard.

use crate::blockcipher::{BlockCipher, Buf, xor_into};
use crate::cbc;
use crate::error::Error;

/// Which order of the last two blocks of the output (the addendum to SP 800-38A, sections 2 to 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Variant {
    /// `C_1 .. C_{n-2} C*_{n-1} C_n`: the stolen part first.
    Cs1,
    /// CS1 for a message that is a whole number of blocks, else the last two swapped.
    Cs2,
    /// The last two always swapped; RFC 3962 (Kerberos).
    Cs3,
}

impl Variant {
    /// Whether the output carries `C_n` before the stolen part of `C_{n-1}`, for a last block of `d` octets.
    const fn swapped(self, d: usize, block_len: usize) -> bool {
        match self {
            Self::Cs1 => false,
            Self::Cs2 => d < block_len,
            Self::Cs3 => true,
        }
    }
}

/// `(n, d)` of the addendum for a length: the number of blocks and the length of the last (1 to the block length), or an
/// error for a length under one block.
fn shape(len: usize, block_len: usize) -> Result<(usize, usize), Error> {
    if len < block_len {
        return Err(Error::Invalid("CBC-CS input shorter than a block"));
    }
    let n = len.div_ceil(block_len);
    Ok((n, len - (n - 1) * block_len))
}

/// Encrypts `buf` in place under `cipher` with `iv` (the addendum's `CBC-CSx-Encrypt`).
///
/// # Errors
///
/// [`Error::Invalid`] when `buf` is shorter than one block.
pub fn encrypt_in_place<C: BlockCipher>(
    cipher: &C,
    iv: &C::Block,
    variant: Variant,
    buf: &mut [u8],
) -> Result<(), Error> {
    let b = C::BLOCK_LEN;
    let (n, d) = shape(buf.len(), b)?;
    if n == 1 {
        return cbc::encrypt_in_place(cipher, iv, buf);
    }
    // C_1 .. C_{n-1} by plain CBC; the last block is padded with zeros and chained on C_{n-1}
    let (head, last) = buf.split_at_mut((n - 1) * b);
    cbc::encrypt_in_place(cipher, iv, head)?;
    let mut cn = Buf::<C>::zero();
    cn.block.as_mut()[..d].copy_from_slice(last);
    let mut prev = Buf::<C>::zero();
    prev.block.as_mut().copy_from_slice(&head[(n - 2) * b..]);
    xor_into(cn.block.as_mut(), prev.block.as_ref());
    cipher.encrypt_block(&mut cn.block);
    // the last b + d octets of the output: C_{n-1} (b) then C_n (b) become C*_{n-1} (d) and C_n (b), in the order wanted
    let tail = &mut buf[(n - 2) * b..];
    if variant.swapped(d, b) {
        tail[..b].copy_from_slice(cn.block.as_ref());
        tail[b..].copy_from_slice(&prev.block.as_ref()[..d]);
    } else {
        tail[..d].copy_from_slice(&prev.block.as_ref()[..d]);
        tail[d..].copy_from_slice(cn.block.as_ref());
    }
    Ok(())
}

/// Decrypts `buf` in place under `cipher` with `iv` (the addendum's `CBC-CSx-Decrypt`).
///
/// # Errors
///
/// [`Error::Invalid`] when `buf` is shorter than one block.
pub fn decrypt_in_place<C: BlockCipher>(
    cipher: &C,
    iv: &C::Block,
    variant: Variant,
    buf: &mut [u8],
) -> Result<(), Error> {
    let b = C::BLOCK_LEN;
    let (n, d) = shape(buf.len(), b)?;
    if n == 1 {
        return cbc::decrypt_in_place(cipher, iv, buf);
    }
    // undo the order of the last two blocks: C*_{n-1} (d octets) and C_n (b octets)
    let tail_at = (n - 2) * b;
    let mut cn = Buf::<C>::zero();
    let mut star = Buf::<C>::zero();
    {
        let tail = &buf[tail_at..];
        if variant.swapped(d, b) {
            cn.block.as_mut().copy_from_slice(&tail[..b]);
            star.block.as_mut()[..d].copy_from_slice(&tail[b..]);
        } else {
            star.block.as_mut()[..d].copy_from_slice(&tail[..d]);
            cn.block.as_mut().copy_from_slice(&tail[d..]);
        }
    }
    // Z = D(C_n); C_{n-1} = C*_{n-1} || the last b - d octets of Z; P*_n = C*_{n-1} xor the first d octets of Z
    let mut z = Buf::<C>::zero();
    z.block = cn.block;
    cipher.decrypt_block(&mut z.block);
    let mut prev = Buf::<C>::zero();
    prev.block = star.block;
    prev.block.as_mut()[d..].copy_from_slice(&z.block.as_ref()[d..]);
    buf[tail_at..tail_at + b].copy_from_slice(prev.block.as_ref());
    cbc::decrypt_in_place(cipher, iv, &mut buf[..(n - 1) * b])?;
    let last = &mut buf[(n - 1) * b..];
    last.copy_from_slice(&star.block.as_ref()[..d]);
    xor_into(last, z.block.as_ref());
    Ok(())
}

/// The initial vector that RFC 3962 section 5 says a Kerberos exchange carries to the next message: "the next-to-last
/// block of the encryption output" (and, when decrypting, of the supplied ciphertext), or the one block if there is only
/// one. `output` is a CBC-CS3 encryption or ciphertext of at least one block.
///
/// # Errors
///
/// [`Error::Invalid`] when `output` is shorter than one block.
pub fn cs3_next_iv<C: BlockCipher>(output: &[u8]) -> Result<C::Block, Error> {
    let b = C::BLOCK_LEN;
    let (n, _) = shape(output.len(), b)?;
    let at = if n == 1 { 0 } else { (n - 2) * b };
    let mut iv = C::Block::default();
    iv.as_mut().copy_from_slice(&output[at..at + b]);
    Ok(iv)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes::Aes;

    /// Encryption keeps the padded last block and the previous ciphertext block in guards, decryption the recovered
    /// blocks too; none is non-zero when it drops.
    #[test]
    fn the_blocks_held_between_steps_are_wiped() {
        let aes = Aes::new(&[1; 16]).unwrap();
        let mut buf = [5u8; 21];
        let before = crate::ct::observe::nonzero_drops();
        encrypt_in_place(&aes, &[0; 16], Variant::Cs3, &mut buf).unwrap();
        assert_eq!(
            crate::ct::observe::nonzero_drops() - before,
            2,
            "the last block and C_(n-1)"
        );
        let before = crate::ct::observe::nonzero_drops();
        decrypt_in_place(&aes, &[0; 16], Variant::Cs3, &mut buf).unwrap();
        assert_eq!(
            crate::ct::observe::nonzero_drops() - before,
            4,
            "C_n, the stolen part, D(C_n) and C_(n-1)"
        );
    }
}
