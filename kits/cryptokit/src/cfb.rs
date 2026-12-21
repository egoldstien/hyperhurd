//! Cipher feedback mode (NIST SP 800-38A section 6.3), for any [`BlockCipher`], with the segment sizes the standard's
//! examples use (appendix F.3): 1 bit, 8 bits and a whole block (`s = b`, so CFB128 over AES).
//!
//! In CFB the cipher is only ever run forwards, for both directions: each segment of the message is exclusive-ored with
//! the leading `s` bits of the encrypted previous input block, and the ciphertext segment is shifted into the input
//! block (`I(j+1) = LSB(b-s)(I(j)) | C(j)`). The IV of the first block is the caller's.
//!
//! * [`Segment::Block`] is CFB-b (CFB128 over AES, CFB64 over DES). The last segment may be shorter than a block: the
//!   message is then a whole number of octets, and nothing follows it.
//! * [`Segment::Octet`] is CFB8: any number of octets, one block operation each.
//! * [`Segment::Bit`] is CFB1: [`encrypt_bits_in_place`] and [`decrypt_bits_in_place`] take a number of bits, first bit
//!   the most significant of the first octet; [`encrypt_in_place`] with [`Segment::Bit`] processes every bit of the
//!   buffer. One block operation per bit.
//!
//! # Side channels
//!
//! The input block (ciphertext-derived, but it begins as the IV and is kept secret as a matter of course) and the output
//! block (the keystream) live in wiping guards. The data bits are only ever exclusive-ored and shifted: no branch and
//! no index depends on them. The only branches are on lengths.

use crate::blockcipher::{BlockCipher, Buf};
use crate::error::Error;

/// The size of a feedback segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Segment {
    /// `s = 1`: CFB1.
    Bit,
    /// `s = 8`: CFB8.
    Octet,
    /// `s = b`, the block size of the cipher: CFB128 over AES.
    Block,
}

/// Shifts the block left by `bits` (1 to 8) and puts the low `bits` of `fill` at the right end.
#[allow(
    clippy::cast_possible_truncation,
    reason = "the shifted value is masked to an octet"
)]
fn shift_in(block: &mut [u8], bits: u32, fill: u8) {
    let n = block.len();
    for i in 0..n - 1 {
        block[i] = ((u16::from(block[i]) << bits) | (u16::from(block[i + 1]) >> (8 - bits))) as u8;
    }
    let mask = (1u16 << bits) - 1;
    block[n - 1] = (u16::from(block[n - 1]) << bits) as u8 | (u16::from(fill) & mask) as u8;
}

fn run<C: BlockCipher>(
    cipher: &C,
    iv: &C::Block,
    buf: &mut [u8],
    nbits: usize,
    segment: Segment,
    decrypt: bool,
) -> Result<(), Error> {
    // CFB runs the forward cipher in both directions
    cipher.mode_gate(false)?;
    let mut input = Buf::<C>::zero();
    input.block = *iv;
    let mut out = Buf::<C>::zero();
    match segment {
        Segment::Block => {
            for chunk in buf.chunks_mut(C::BLOCK_LEN) {
                out.block = input.block;
                cipher.encrypt_block(&mut out.block);
                let n = chunk.len();
                if decrypt {
                    // the ciphertext is the next input block (a short last chunk ends the message)
                    input.block.as_mut()[..n].copy_from_slice(chunk);
                }
                for (d, k) in chunk.iter_mut().zip(out.block.as_ref()) {
                    *d ^= k;
                }
                if !decrypt {
                    input.block.as_mut()[..n].copy_from_slice(chunk);
                }
            }
        }
        Segment::Octet => {
            for d in buf.iter_mut() {
                out.block = input.block;
                cipher.encrypt_block(&mut out.block);
                let fed = if decrypt {
                    *d
                } else {
                    *d ^ out.block.as_ref()[0]
                };
                *d ^= out.block.as_ref()[0];
                shift_in(input.block.as_mut(), 8, fed);
            }
        }
        Segment::Bit => {
            for i in 0..nbits {
                out.block = input.block;
                cipher.encrypt_block(&mut out.block);
                let shift = 7 - (i % 8);
                let ks = out.block.as_ref()[0] >> 7;
                let data_bit = (buf[i / 8] >> shift) & 1;
                let result = data_bit ^ ks;
                let fed = if decrypt { data_bit } else { result };
                buf[i / 8] = (buf[i / 8] & !(1u8 << shift)) | (result << shift);
                shift_in(input.block.as_mut(), 1, fed);
            }
        }
    }
    Ok(())
}

/// The number of bits of a buffer of `len` octets, for [`Segment::Bit`]: refused when `8 * len` does not fit a `usize`
/// (a buffer of 512 MiB on a 32-bit target), where the product would wrap and fewer bits than the buffer holds would be
/// processed with a success reported.
fn bit_len(len: usize) -> Result<usize, Error> {
    len.checked_mul(8).ok_or(Error::TooLong(
        "CFB1 buffer holds more bits than a usize counts",
    ))
}

/// CFB-encrypts `buf` in place with `segment`-sized feedback; [`Segment::Bit`] takes every bit of `buf`.
///
/// # Errors
///
/// [`Error::Fips`] when the cipher refuses (the FIPS mode); [`Error::TooLong`] for [`Segment::Bit`] over a buffer whose
/// bit count does not fit a `usize`.
pub fn encrypt_in_place<C: BlockCipher>(
    cipher: &C,
    iv: &C::Block,
    buf: &mut [u8],
    segment: Segment,
) -> Result<(), Error> {
    let nbits = if segment == Segment::Bit {
        bit_len(buf.len())?
    } else {
        0
    };
    run(cipher, iv, buf, nbits, segment, false)
}

/// CFB-decrypts `buf` in place; see [`encrypt_in_place`].
///
/// # Errors
///
/// As [`encrypt_in_place`].
pub fn decrypt_in_place<C: BlockCipher>(
    cipher: &C,
    iv: &C::Block,
    buf: &mut [u8],
    segment: Segment,
) -> Result<(), Error> {
    let nbits = if segment == Segment::Bit {
        bit_len(buf.len())?
    } else {
        0
    };
    run(cipher, iv, buf, nbits, segment, true)
}

/// CFB1-encrypts the first `nbits` bits of `buf` in place; the rest of the last octet is left as it is.
///
/// # Errors
///
/// [`Error::Invalid`] when `buf` has fewer than `nbits` bits.
pub fn encrypt_bits_in_place<C: BlockCipher>(
    cipher: &C,
    iv: &C::Block,
    buf: &mut [u8],
    nbits: usize,
) -> Result<(), Error> {
    if nbits > buf.len().saturating_mul(8) {
        return Err(Error::Invalid("CFB1 bit count exceeds the buffer"));
    }
    run(cipher, iv, buf, nbits, Segment::Bit, false)
}

/// CFB1-decrypts the first `nbits` bits of `buf` in place; see [`encrypt_bits_in_place`].
///
/// # Errors
///
/// As [`encrypt_bits_in_place`].
pub fn decrypt_bits_in_place<C: BlockCipher>(
    cipher: &C,
    iv: &C::Block,
    buf: &mut [u8],
    nbits: usize,
) -> Result<(), Error> {
    if nbits > buf.len().saturating_mul(8) {
        return Err(Error::Invalid("CFB1 bit count exceeds the buffer"));
    }
    run(cipher, iv, buf, nbits, Segment::Bit, true)
}

fn check_policy(aes: &crate::aes::Aes, policy: &crate::policy::Policy) -> Result<(), Error> {
    policy.check_alg(crate::policy::Alg::AesCfb)?;
    policy.check_aes_key(aes.key_len())
}

/// [`encrypt_in_place`] over AES after the rules of `policy`: AES-CFB allowed and the key at least `aes_min_key_len`.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`encrypt_in_place`].
pub fn encrypt_in_place_under_policy(
    aes: &crate::aes::Aes,
    iv: &[u8; 16],
    buf: &mut [u8],
    segment: Segment,
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    check_policy(aes, policy)?;
    encrypt_in_place(aes, iv, buf, segment)
}

/// [`decrypt_in_place`] over AES after the rules of `policy`; see [`encrypt_in_place_under_policy`].
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`decrypt_in_place`].
pub fn decrypt_in_place_under_policy(
    aes: &crate::aes::Aes,
    iv: &[u8; 16],
    buf: &mut [u8],
    segment: Segment,
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    check_policy(aes, policy)?;
    decrypt_in_place(aes, iv, buf, segment)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bit count of a buffer is `8 * len`: a length whose product does not fit a `usize` (a 512 MiB buffer on a
    /// 32-bit target) is refused instead of wrapping, which would have encrypted fewer bits than the buffer holds and
    /// reported success.
    #[test]
    fn the_bit_count_of_a_huge_buffer_does_not_wrap() {
        assert_eq!(bit_len(5).unwrap(), 40);
        assert_eq!(bit_len(0).unwrap(), 0);
        assert!(matches!(bit_len(usize::MAX / 4), Err(Error::TooLong(_))));
        assert!(matches!(
            bit_len(usize::MAX / 8 + 1),
            Err(Error::TooLong(_))
        ));
        assert_eq!(bit_len(usize::MAX / 8).unwrap(), usize::MAX - 7);
    }
}
