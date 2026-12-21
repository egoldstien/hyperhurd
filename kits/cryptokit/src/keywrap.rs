//! AES key wrap (KW, RFC 3394, NIST SP 800-38F section 6.2) and key wrap with padding (KWP, RFC 5649, SP 800-38F
//! section 6.3), over any block cipher with 16-octet blocks.
//!
//! KW wraps a key of 2 or more 64-bit blocks (16 octets and up, a multiple of 8) into 8 octets more; KWP wraps any
//! length from 1 to `2^32 - 1` octets (RFC 5649 section 4.1 and its verified erratum 6943: the length field of the AIV
//! cannot say `2^32`) into the next multiple of 8 octets plus 8. [`wrap_with_iv`] and [`unwrap_with_iv`] take another
//! 64-bit initial value, as RFC 3394 section 2.2.3.2 allows ("alternative initial values").
//!
//! SP 800-38F section 5.2 and 6 give the same wrapping function `W` for both, which is the index-based form of RFC 3394
//! section 2.2.1 (`j` from 0 to 5, `i` from 1 to `n`), so one routine does all of it. Triple DES key wrap (SP 800-38F
//! section 7, TKW) is not built.
//!
//! # Failure
//!
//! An unwrap returns the key or one error ([`Error::Invalid`]), whatever failed: the integrity value, the padding, the
//! length field. The checks are evaluated together without branching on the unwrapped octets, and nothing of a rejected
//! key leaves the function: the working buffer is a wiping guard and only a verified key is copied to the result.
//!
//! <!-- example: keywrap rfc3394 4.1 -->
//! # Example
//!
//! Wrapping and unwrapping 128 bits of key data under a 128-bit key encryption key (RFC 3394 section 4.1).
//!
//! ```
//! use cryptokit::aes::Aes;
//! use cryptokit::keywrap::{unwrap, wrap};
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! let kek = Aes::new(&hex("000102030405060708090a0b0c0d0e0f")).unwrap();
//! let key_data = hex("00112233445566778899aabbccddeeff");
//! let wrapped = wrap(&kek, &key_data).unwrap();
//! assert_eq!(wrapped, hex("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"));
//! assert_eq!(unwrap(&kek, &wrapped).unwrap(), key_data);
//!
//! // The integrity register of RFC 3394 catches any change.
//! let mut bad = wrapped.clone();
//! bad[3] ^= 1;
//! assert!(unwrap(&kek, &bad).is_err());
//! ```

use alloc::vec::Vec;

use crate::blockcipher::BlockCipher;
use crate::ct;
use crate::error::Error;

/// The default initial value `A6A6A6A6A6A6A6A6` (RFC 3394 section 2.2.3.1, SP 800-38F section 6.2).
pub const DEFAULT_IV: [u8; 8] = [0xa6; 8];

/// The constant half of the alternative initial value of KWP, `A65959A6` (RFC 5649 section 3, SP 800-38F section 6.3).
const KWP_ICV: [u8; 4] = [0xa6, 0x59, 0x59, 0xa6];

/// The longest KWP plaintext, `2^32 - 1` octets.
pub const KWP_MAX_LEN: u64 = (1 << 32) - 1;

const SEMI: usize = 8;

/// The wrapping function `W` of SP 800-38F section 6.1 in index form, over `a` and `r` (`n` registers of 8 octets,
/// `n >= 2` for KW, `n >= 1` is handled by the caller as one block cipher call).
#[allow(
    clippy::many_single_char_names,
    reason = "the registers `A`, `R`, `B` and the counter `t` of RFC 3394 section 2.2.1"
)]
fn wrap_registers<C: BlockCipher<Block = [u8; 16]>>(cipher: &C, a: &mut [u8; 8], r: &mut [u8]) {
    let n = r.len() / SEMI;
    let mut b = [0u8; 16];
    for j in 0..6u64 {
        for (i, reg) in r.chunks_exact_mut(SEMI).enumerate() {
            b[..8].copy_from_slice(a);
            b[8..].copy_from_slice(reg);
            cipher.encrypt_block(&mut b);
            let t = (n as u64) * j + i as u64 + 1;
            for (x, (y, z)) in a.iter_mut().zip(b[..8].iter().zip(t.to_be_bytes())) {
                *x = y ^ z;
            }
            reg.copy_from_slice(&b[8..]);
        }
    }
    ct::zeroize(&mut b);
}

/// The inverse `W^-1` of SP 800-38F section 6.1, in place.
#[allow(
    clippy::many_single_char_names,
    reason = "the registers `A`, `R`, `B` and the counter `t` of RFC 3394 section 2.2.2"
)]
fn unwrap_registers<C: BlockCipher<Block = [u8; 16]>>(cipher: &C, a: &mut [u8; 8], r: &mut [u8]) {
    let n = r.len() / SEMI;
    let mut b = [0u8; 16];
    for j in (0..6u64).rev() {
        for (i, reg) in r.chunks_exact_mut(SEMI).enumerate().rev() {
            let t = (n as u64) * j + i as u64 + 1;
            for (x, (y, z)) in b[..8].iter_mut().zip(a.iter().zip(t.to_be_bytes())) {
                *x = y ^ z;
            }
            b[8..].copy_from_slice(reg);
            cipher.decrypt_block(&mut b);
            a.copy_from_slice(&b[..8]);
            reg.copy_from_slice(&b[8..]);
        }
    }
    ct::zeroize(&mut b);
}

/// Wraps `plaintext` (a multiple of 8 octets, at least 16) with the default initial value: KW-AE of SP 800-38F.
///
/// # Errors
///
/// [`Error::Invalid`] for a length that is not a multiple of 8 or is under 16; [`Error::Fips`] in the FIPS mode when the
/// self-test fails.
pub fn wrap<C: BlockCipher<Block = [u8; 16]>>(
    cipher: &C,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    wrap_with_iv(cipher, &DEFAULT_IV, plaintext)
}

/// [`wrap`] with another 64-bit initial value (RFC 3394 section 2.2.3.2).
///
/// # Errors
///
/// As [`wrap`].
pub fn wrap_with_iv<C: BlockCipher<Block = [u8; 16]>>(
    cipher: &C,
    iv: &[u8; 8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::require(crate::fips::needs::KW_WRAP)?;
    wrap_unchecked(cipher, *iv, plaintext)
}

/// [`wrap_with_iv`] without the gate of the FIPS mode, for that mode's own self-test.
pub(crate) fn wrap_unchecked<C: BlockCipher<Block = [u8; 16]>>(
    cipher: &C,
    iv: [u8; 8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    cipher.mode_gate(false)?;
    if plaintext.len() % SEMI != 0 || plaintext.len() < 2 * SEMI {
        return Err(Error::Invalid("key wrap length"));
    }
    let mut out = alloc::vec![0u8; plaintext.len() + SEMI];
    let mut a = iv;
    out[SEMI..].copy_from_slice(plaintext);
    wrap_registers(cipher, &mut a, &mut out[SEMI..]);
    out[..SEMI].copy_from_slice(&a);
    Ok(out)
}

/// Unwraps `ciphertext` (a multiple of 8 octets, at least 24) and checks the default initial value: KW-AD of SP 800-38F.
///
/// # Errors
///
/// [`Error::Invalid`] for a length that is not a multiple of 8 or is under 24, and for a ciphertext whose integrity value
/// is not the expected one (the same error); [`Error::Fips`] in the FIPS mode when the self-test fails.
pub fn unwrap<C: BlockCipher<Block = [u8; 16]>>(
    cipher: &C,
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    unwrap_with_iv(cipher, &DEFAULT_IV, ciphertext)
}

/// [`unwrap`] with another 64-bit initial value.
///
/// # Errors
///
/// As [`unwrap`].
pub fn unwrap_with_iv<C: BlockCipher<Block = [u8; 16]>>(
    cipher: &C,
    iv: &[u8; 8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::require(crate::fips::needs::KW_UNWRAP)?;
    unwrap_unchecked(cipher, *iv, ciphertext)
}

/// [`unwrap_with_iv`] without the gate of the FIPS mode, for that mode's own self-test.
pub(crate) fn unwrap_unchecked<C: BlockCipher<Block = [u8; 16]>>(
    cipher: &C,
    iv: [u8; 8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    cipher.mode_gate(true)?;
    if ciphertext.len() % SEMI != 0 || ciphertext.len() < 3 * SEMI {
        return Err(Error::Invalid("key wrap length"));
    }
    let mut work = ct::Secret::new(ciphertext.to_vec());
    let mut a = [0u8; 8];
    a.copy_from_slice(&work[..SEMI]);
    unwrap_registers(cipher, &mut a, &mut work[SEMI..]);
    let ok = ct::eq(&a, &iv);
    ct::zeroize(&mut a);
    if !ok {
        return Err(Error::Invalid("key unwrap failed"));
    }
    Ok(work[SEMI..].to_vec())
}

/// Wraps `plaintext`, 1 to `2^32 - 1` octets, with padding: KWP-AE of SP 800-38F, RFC 5649 section 4.1.
///
/// # Errors
///
/// [`Error::Invalid`] for an empty plaintext, [`Error::TooLong`] over `2^32 - 1` octets, [`Error::Fips`] in the FIPS mode
/// when the self-test fails.
pub fn wrap_with_padding<C: BlockCipher<Block = [u8; 16]>>(
    cipher: &C,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::require(crate::fips::needs::KW_WRAP)?;
    wrap_with_padding_unchecked(cipher, plaintext)
}

/// [`wrap_with_padding`] without the gate of the FIPS mode, for that mode's own self-test.
pub(crate) fn wrap_with_padding_unchecked<C: BlockCipher<Block = [u8; 16]>>(
    cipher: &C,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    cipher.mode_gate(false)?;
    if plaintext.is_empty() {
        return Err(Error::Invalid("key wrap length"));
    }
    let mli =
        u32::try_from(plaintext.len()).map_err(|_| Error::TooLong("key wrap with padding"))?;
    let n = plaintext.len().div_ceil(SEMI);
    let mut a = [0u8; 8];
    a[..4].copy_from_slice(&KWP_ICV);
    a[4..].copy_from_slice(&mli.to_be_bytes());
    let mut out = alloc::vec![0u8; (n + 1) * SEMI];
    out[SEMI..SEMI + plaintext.len()].copy_from_slice(plaintext);
    if n == 1 {
        // C[0] | C[1] = ENC(K, A | P[1])
        let mut block = [0u8; 16];
        block[..8].copy_from_slice(&a);
        block[8..].copy_from_slice(&out[SEMI..]);
        cipher.encrypt_block(&mut block);
        out.copy_from_slice(&block);
        ct::zeroize(&mut block);
    } else {
        wrap_registers(cipher, &mut a, &mut out[SEMI..]);
        out[..SEMI].copy_from_slice(&a);
    }
    Ok(out)
}

/// Unwraps with padding (KWP-AD of SP 800-38F, RFC 5649 section 4.2): `ciphertext` is a multiple of 8 octets, at least 16.
///
/// # Errors
///
/// [`Error::Invalid`] for a bad length and for a ciphertext whose integrity value, length field or padding is wrong (the
/// same error); [`Error::Fips`] in the FIPS mode when the self-test fails.
pub fn unwrap_with_padding<C: BlockCipher<Block = [u8; 16]>>(
    cipher: &C,
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::require(crate::fips::needs::KW_UNWRAP)?;
    unwrap_with_padding_unchecked(cipher, ciphertext)
}

/// 1 when `a < b`, else 0, for values under `2^63`, without a branch.
const fn lt(a: u64, b: u64) -> u64 {
    a.wrapping_sub(b) >> 63
}

/// [`unwrap_with_padding`] without the gate of the FIPS mode, for that mode's own self-test.
pub(crate) fn unwrap_with_padding_unchecked<C: BlockCipher<Block = [u8; 16]>>(
    cipher: &C,
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    cipher.mode_gate(true)?;
    if ciphertext.len() % SEMI != 0 || ciphertext.len() < 2 * SEMI {
        return Err(Error::Invalid("key wrap length"));
    }
    let n = ciphertext.len() / SEMI - 1;
    let mut work = ct::Secret::new(ciphertext.to_vec());
    let mut a = [0u8; 8];
    if n == 1 {
        let mut block = [0u8; 16];
        block.copy_from_slice(&work);
        cipher.decrypt_block(&mut block);
        a.copy_from_slice(&block[..8]);
        work[SEMI..].copy_from_slice(&block[8..]);
        ct::zeroize(&mut block);
    } else {
        a.copy_from_slice(&work[..SEMI]);
        unwrap_registers(cipher, &mut a, &mut work[SEMI..]);
    }
    // the three checks of RFC 5649 section 3, together
    let icv_ok = u64::from(ct::eq(&a[..4], &KWP_ICV));
    let mli = u64::from(u32::from_be_bytes([a[4], a[5], a[6], a[7]]));
    let top = (SEMI * n) as u64;
    // 8(n-1) < MLI <= 8n
    let range_ok = lt(top - SEMI as u64, mli) & (1 ^ lt(top, mli));
    let pad = top.wrapping_sub(mli);
    let mut padding_bad = 0u8;
    for (i, byte) in work[SEMI..].iter().rev().take(SEMI).enumerate() {
        // the last `pad` octets (at most 7 when the range holds) must be zero
        let in_padding = lt(i as u64, pad);
        padding_bad |= byte & u8::try_from(in_padding.wrapping_neg() & 0xff).unwrap_or(0);
    }
    ct::zeroize(&mut a);
    let ok = icv_ok & range_ok & u64::from(ct::is_zero_u8(padding_bad));
    if ok != 1 {
        return Err(Error::Invalid("key unwrap failed"));
    }
    Ok(work[SEMI..SEMI + usize::try_from(mli).unwrap_or(0)].to_vec())
}

/// [`wrap`] after the rules of `policy`: AES key wrap allowed and the KEK at least `aes_min_key_len`.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`wrap`].
pub fn wrap_under_policy(
    kek: &crate::aes::Aes,
    plaintext: &[u8],
    policy: &crate::policy::Policy,
) -> Result<Vec<u8>, Error> {
    check_policy(kek, policy)?;
    wrap(kek, plaintext)
}

/// [`unwrap`] after the rules of `policy`; see [`wrap_under_policy`].
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`unwrap`].
pub fn unwrap_under_policy(
    kek: &crate::aes::Aes,
    ciphertext: &[u8],
    policy: &crate::policy::Policy,
) -> Result<Vec<u8>, Error> {
    check_policy(kek, policy)?;
    unwrap(kek, ciphertext)
}

/// [`wrap_with_padding`] after the rules of `policy`; see [`wrap_under_policy`].
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`wrap_with_padding`].
pub fn wrap_with_padding_under_policy(
    kek: &crate::aes::Aes,
    plaintext: &[u8],
    policy: &crate::policy::Policy,
) -> Result<Vec<u8>, Error> {
    check_policy(kek, policy)?;
    wrap_with_padding(kek, plaintext)
}

/// [`unwrap_with_padding`] after the rules of `policy`; see [`wrap_under_policy`].
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`unwrap_with_padding`].
pub fn unwrap_with_padding_under_policy(
    kek: &crate::aes::Aes,
    ciphertext: &[u8],
    policy: &crate::policy::Policy,
) -> Result<Vec<u8>, Error> {
    check_policy(kek, policy)?;
    unwrap_with_padding(kek, ciphertext)
}

fn check_policy(kek: &crate::aes::Aes, policy: &crate::policy::Policy) -> Result<(), Error> {
    policy.check_alg(crate::policy::Alg::AesKeyWrap)?;
    policy.check_aes_key(kek.key_len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes::Aes;

    /// An unwrap works in a wiping guard that holds the key it recovers: dropped non-zero whether the unwrap succeeds or
    /// not, and a failed one returns nothing of it.
    #[test]
    fn the_unwrapped_key_is_wiped_whatever_the_outcome() {
        let aes = Aes::new(&[1; 16]).unwrap();
        let wrapped = wrap(&aes, &[9; 16]).unwrap();
        let before = ct::observe::nonzero_drops();
        assert_eq!(unwrap(&aes, &wrapped).unwrap(), [9; 16]);
        assert_eq!(ct::observe::nonzero_drops() - before, 1);
        let mut bad = wrapped.clone();
        bad[0] ^= 1;
        assert!(unwrap(&aes, &bad).is_err());
        assert_eq!(ct::observe::nonzero_drops() - before, 2, "also on failure");
        let padded = wrap_with_padding(&aes, &[8; 11]).unwrap();
        let before = ct::observe::nonzero_drops();
        assert_eq!(unwrap_with_padding(&aes, &padded).unwrap(), [8; 11]);
        assert_eq!(ct::observe::nonzero_drops() - before, 1);
    }

    #[test]
    fn lt_is_a_branch_free_comparison() {
        for (a, b) in [
            (0u64, 1u64),
            (1, 0),
            (5, 5),
            (7, 8),
            (1 << 33, 1 << 32),
            (0, 1 << 32),
        ] {
            assert_eq!(lt(a, b), u64::from(a < b), "{a} < {b}");
        }
    }
}
