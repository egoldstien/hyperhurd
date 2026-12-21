//! Counter mode (NIST SP 800-38A section 6.5), for any [`BlockCipher`]: the keystream is the cipher applied to a
//! sequence of counter blocks, and encryption and decryption are the same XOR.
//!
//! The counter block is the caller's: a protocol builds it (the nonce, IV and block counter of RFC 3686 section 4 for
//! ESP, [`rfc3686_counter_block`]; the whole 128-bit block incremented as a big-endian integer for the `aes128-ctr`,
//! `aes192-ctr`, `aes256-ctr` of SSH, RFC 4344 section 4; the 32-bit `inc32` of GCM). `counter_bits` is `m` of SP 800-38A
//! appendix B.1: the number of low-order bits of the counter block that the standard incrementing function advances,
//! `x` becoming `x + 1 mod 2^m`; the other bits are never touched.
//!
//! # Counter reuse is refused
//!
//! Counter mode is only safe while no counter block repeats under one key (SP 800-38A section 6.5 and appendix B.1: the
//! blocks of a message are distinct provided `n <= 2^m`). A call or stream that would need more than `2^m` blocks
//! fails with [`Error::TooLong`] before it touches the buffer, instead of wrapping and repeating keystream. Across
//! messages the caller's nonce does that job, and nothing here can see it.
//!
//! # Side channels
//!
//! The mode XORs and increments a public counter; the cipher is the only code that touches the key. The keystream is
//! secret (it is plaintext-equivalent for a known plaintext) and is held in a wiping guard, and so is the last partial
//! keystream block a [`Ctr`] keeps between calls.

use crate::blockcipher::{BlockCipher, xor_into};
use crate::ct;
use crate::error::Error;

/// Counter blocks encrypted per batch, so that a cipher with parallel lanes has something to fill them with.
const BATCH: usize = 32;

/// The standard incrementing function of SP 800-38A appendix B.1 on the low `bits` bits of `block` (a big-endian
/// integer at the end of the block). `bits` is a public parameter and the counter is public, but the code is branch free
/// in the counter's value anyway.
#[allow(
    clippy::cast_possible_truncation,
    reason = "`width` is 1 to 8, so the mask and the masked sum fit an octet"
)]
fn increment(block: &mut [u8], bits: u32) {
    let mut carry = 1u16;
    let mut remaining = bits;
    for byte in block.iter_mut().rev() {
        if remaining == 0 {
            break;
        }
        let width = remaining.min(8);
        let mask = (0xffu16 >> (8 - width)) as u8;
        let sum = u16::from(*byte & mask) + carry;
        // the bits of this byte that are in the counter become the low bits of the sum, the rest stay
        *byte = (*byte & !mask) | (sum as u8 & mask);
        carry = (sum >> width) & 1;
        remaining -= width;
    }
}

/// How many blocks a counter of `bits` bits can number: `2^bits`, saturated at `u64::MAX` (no stream reaches that).
fn capacity(bits: u32) -> u64 {
    if bits >= 64 { u64::MAX } else { 1u64 << bits }
}

/// The 16-octet counter block of RFC 3686 section 4: the 32-bit nonce, the 64-bit IV and the 32-bit block counter,
/// which "begins with the value of one". Use it with `counter_bits` 32 over AES.
#[must_use]
pub fn rfc3686_counter_block(nonce: &[u8; 4], iv: &[u8; 8]) -> [u8; 16] {
    let mut block = [0u8; 16];
    block[..4].copy_from_slice(nonce);
    block[4..12].copy_from_slice(iv);
    block[15] = 1;
    block
}

/// A counter-mode keystream over `cipher`, usable over several calls: the bytes of consecutive calls continue one stream.
pub struct Ctr<'a, C: BlockCipher> {
    cipher: &'a C,
    /// The next counter block to encrypt.
    counter: C::Block,
    counter_bits: u32,
    /// Counter blocks still unused before `2^counter_bits` of them have been taken.
    blocks_left: u64,
    /// The unused tail of the last keystream block.
    keystream: ct::Secret<crate::blockcipher::Buf<C>>,
    /// How many octets of `keystream` are already used; `C::BLOCK_LEN` when none is left.
    used: usize,
}

impl<C: BlockCipher> core::fmt::Debug for Ctr<'_, C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ctr{ keystream: <redacted> }")
    }
}

impl<'a, C: BlockCipher> Ctr<'a, C> {
    /// Starts a stream at `counter_block`, advancing the low `counter_bits` bits of it from block to block.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `counter_bits` is from 1 to the number of bits in a block.
    pub fn new(cipher: &'a C, counter_block: &C::Block, counter_bits: u32) -> Result<Self, Error> {
        let block_bits = u32::try_from(8 * C::BLOCK_LEN).unwrap_or(u32::MAX);
        if counter_bits == 0 || counter_bits > block_bits {
            return Err(Error::Invalid("CTR counter width"));
        }
        Ok(Self {
            cipher,
            counter: *counter_block,
            counter_bits,
            blocks_left: capacity(counter_bits),
            keystream: crate::blockcipher::Buf::<C>::zero(),
            used: C::BLOCK_LEN,
        })
    }

    /// XORs the next `buf.len()` octets of the stream into `buf`: encrypts a plaintext or decrypts a ciphertext.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when the stream cannot supply that many octets before its counter would wrap (`2^counter_bits`
    /// blocks in all). `buf` is then unchanged and the stream is left where it was.
    pub fn apply(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        self.cipher.mode_gate(false)?;
        let left_over = C::BLOCK_LEN - self.used;
        let fresh = buf.len().saturating_sub(left_over);
        let blocks = u64::try_from(fresh.div_ceil(C::BLOCK_LEN)).unwrap_or(u64::MAX);
        if blocks > self.blocks_left {
            return Err(Error::TooLong("CTR counter would wrap"));
        }
        self.blocks_left -= blocks;
        let mut buf = buf;
        // the tail of the previous keystream block
        let take = left_over.min(buf.len());
        let (head, rest) = core::mem::take(&mut buf).split_at_mut(take);
        xor_into(
            head,
            &self.keystream.block.as_ref()[self.used..self.used + take],
        );
        self.used += take;
        buf = rest;
        let mut batch = crate::blockcipher::Batch::<C, BATCH>::zero();
        while !buf.is_empty() {
            let n = buf.len().div_ceil(C::BLOCK_LEN).min(BATCH);
            for block in &mut batch.blocks[..n] {
                *block = self.counter;
                increment(self.counter.as_mut(), self.counter_bits);
            }
            self.cipher.encrypt_blocks(&mut batch.blocks[..n]);
            let whole = (buf.len() / C::BLOCK_LEN).min(n);
            let (now, later) = core::mem::take(&mut buf).split_at_mut(whole * C::BLOCK_LEN);
            for (chunk, ks) in now
                .chunks_exact_mut(C::BLOCK_LEN)
                .zip(&batch.blocks[..whole])
            {
                xor_into(chunk, ks.as_ref());
            }
            buf = later;
            if !buf.is_empty() && whole < n {
                // a partial last block: use its head now and keep the tail
                let partial = buf.len();
                xor_into(buf, &batch.blocks[whole].as_ref()[..partial]);
                self.keystream.block = batch.blocks[whole];
                self.used = partial;
                buf = &mut [];
            }
        }
        Ok(())
    }
}

/// Applies counter mode to `buf` in place, from `counter_block` on (SP 800-38A section 6.5): one call for a whole message.
///
/// # Errors
///
/// [`Error::Invalid`] for a counter width that is not from 1 to the block size in bits; [`Error::TooLong`] when `buf` has
/// more than `2^counter_bits` blocks.
pub fn apply_in_place<C: BlockCipher>(
    cipher: &C,
    counter_block: &C::Block,
    counter_bits: u32,
    buf: &mut [u8],
) -> Result<(), Error> {
    Ctr::new(cipher, counter_block, counter_bits)?.apply(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes::Aes;

    /// The batch of keystream blocks is a wiping guard that holds a non-zero keystream when it drops; so is the tail of
    /// a partial block kept between calls, which is a second one only when the call ended inside a block.
    #[test]
    fn the_keystream_guards_are_wiped() {
        let aes = Aes::new(&[1; 16]).unwrap();
        let before = ct::observe::nonzero_drops();
        let mut whole = [0u8; 32];
        ctr_stream(&aes).apply(&mut whole).unwrap();
        assert_eq!(ct::observe::nonzero_drops() - before, 1, "the batch");
        let before = ct::observe::nonzero_drops();
        let mut partial = [0u8; 21];
        ctr_stream(&aes).apply(&mut partial).unwrap();
        assert_eq!(
            ct::observe::nonzero_drops() - before,
            2,
            "the batch and the tail of the last block"
        );
    }

    fn ctr_stream(aes: &Aes) -> Ctr<'_, Aes> {
        Ctr::new(aes, &[2; 16], 128).unwrap()
    }

    #[test]
    fn increment_wraps_within_its_width_and_leaves_the_rest() {
        let mut b = [0xaa, 0xff, 0xff, 0xff];
        increment(&mut b, 12);
        assert_eq!(
            b,
            [0xaa, 0xff, 0xf0, 0x00],
            "the twelve low bits wrap to zero, the other twenty bits stay"
        );
        let mut b = [0x01, 0x23, 0x45, 0x67];
        increment(&mut b, 32);
        assert_eq!(b, [0x01, 0x23, 0x45, 0x68]);
        let mut b = [0xff; 4];
        increment(&mut b, 32);
        assert_eq!(b, [0; 4]);
        let mut b = [0b1010_0111];
        increment(&mut b, 3);
        assert_eq!(b, [0b1010_0000]);
    }
}
