//! XAES-256-GCM, the extended-nonce AEAD of the C2SP specification "The XAES-256-GCM extended-nonce AEAD" (pinned
//! commit 09f3e51): a 256-bit key, a 192-bit nonce, and AES-256-GCM underneath with a key derived from the key and the
//! first 96 bits of the nonce, and the last 96 bits of the nonce as the GCM nonce.
//!
//! The derivation is the counter-mode KDF of SP 800-108 over AES-CMAC with the label `X`, the nonce half as context and a
//! 16-bit counter, written out in the specification's section "Detailed key derivation algorithm" as two AES
//! invocations on blocks XORed with the CMAC subkey `K1`; that written-out form is what is implemented (the CMAC
//! subkey of SP 800-38B section 6.1 is computed once per key).
//!
//! The tag is GCM's: 16 octets by default, and any of [`crate::gcm::TAG_LENS`] when the caller gives a shorter buffer
//! (the specification fixes AES-256-GCM and does not say it forbids a shorter tag; a floor is a policy). The nonce must
//! not repeat under one key; 192 random bits make that safe for a very large number of messages (the point of the
//! construction). The per-message AES-256 key is derived, used and wiped; it is never stored.
//!
//! # Side channels
//!
//! As [`crate::gcm`] and [`crate::aes`]: the AES is bitsliced and the doubling of `L` is a masked XOR (no branch on its top
//! bit). The key, `K1` and the derived key are held in wiping guards.

#![allow(
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    reason = "names follow the specification; the narrowing casts take a low half or a length that is below the type on purpose"
)]

use crate::aead::Aead;
use crate::aes::Aes;
use crate::ct;
use crate::error::Error;
use crate::gcm::Aes256Gcm;

/// The key length, in octets.
pub const KEY_LEN: usize = 32;
/// The nonce length, in octets.
pub const NONCE_LEN: usize = 24;
/// The default tag length, in octets.
pub const TAG_LEN: usize = 16;

/// An XAES-256-GCM key.
pub struct Xaes256Gcm {
    aes: Aes,
    /// The CMAC subkey `K1`: `L << 1`, with `0x87` XORed in when the top bit of `L` was set (steps 1 and 2).
    k1: ct::Secret<[u8; 16]>,
}

impl core::fmt::Debug for Xaes256Gcm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Xaes256Gcm{ key: <redacted> }")
    }
}

impl Xaes256Gcm {
    /// Builds the key from 32 octets.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 32 octets; [`Error::Fips`] in the FIPS mode, which does not approve the
    /// construction (it is not in a NIST publication and has no self-test here).
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: XAES-256-GCM is not in a NIST publication (no self-test)",
        )?;
        if key.len() != KEY_LEN {
            return Err(Error::Invalid("XAES-256-GCM key must be 32 octets"));
        }
        let aes = Aes::new(key)?;
        let mut l = ct::Secret::new([0u8; 16]);
        aes.encrypt_block(&mut l);
        let msb = l[0] >> 7;
        let mut carry = 0u8;
        for b in l.iter_mut().rev() {
            let next = *b >> 7;
            *b = (*b << 1) | carry;
            carry = next;
        }
        l[15] ^= 0x87 & 0u8.wrapping_sub(msb);
        Ok(Self { aes, k1: l })
    }

    /// [`Xaes256Gcm::new`] after the rules of `policy`: AES-GCM allowed (this is AES-256-GCM underneath) and the key
    /// at least `aes_min_key_len`.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Xaes256Gcm::new`].
    pub fn new_under_policy(key: &[u8], policy: &crate::policy::Policy) -> Result<Self, Error> {
        policy.check_alg(crate::policy::Alg::AesGcm)?;
        policy.check_aes_key(KEY_LEN)?;
        Self::new(key)
    }

    /// Steps 3 to 6: the AES-256-GCM key `Kx` and the nonce `Nx` for `nonce`.
    fn derive(&self, nonce: &[u8]) -> Result<(Aes256Gcm, [u8; 12]), Error> {
        if nonce.len() != NONCE_LEN {
            return Err(Error::Invalid("XAES-256-GCM nonce must be 24 octets"));
        }
        let mut kx = ct::Secret::new([0u8; 32]);
        for (i, half) in kx.chunks_exact_mut(16).enumerate() {
            // M_i = 0x00 || counter || 'X' || 0x00 || N[:12]
            let mut m = ct::Secret::new([0u8; 16]);
            m[1] = i as u8 + 1;
            m[2] = b'X';
            m[4..].copy_from_slice(&nonce[..12]);
            for (b, k) in m.iter_mut().zip(self.k1.iter()) {
                *b ^= k;
            }
            self.aes.encrypt_block(&mut m);
            half.copy_from_slice(&*m);
        }
        let gcm = Aes256Gcm::new(&*kx)?;
        let mut nx = [0u8; 12];
        nx.copy_from_slice(&nonce[12..]);
        Ok((gcm, nx))
    }
}

impl Aead for Xaes256Gcm {
    fn key_len(&self) -> usize {
        KEY_LEN
    }
    fn nonce_len(&self) -> usize {
        NONCE_LEN
    }
    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn seal_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, "FIPS mode: XAES-256-GCM is not approved")?;
        let (gcm, nx) = self.derive(nonce)?;
        gcm.seal_unchecked(&nx, aad, data, tag)
    }

    fn open_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, "FIPS mode: XAES-256-GCM is not approved")?;
        let (gcm, nx) = self.derive(nonce)?;
        gcm.open_unchecked(&nx, aad, data, tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wipe: `derive` makes two message blocks and the derived key, each a guard that holds a non-zero value when it
    /// drops (the count is taken before the returned cipher, which wipes itself, is dropped).
    #[test]
    fn the_derived_key_is_wiped_after_each_call() {
        let x = Xaes256Gcm::new(&[1u8; 32]).unwrap();
        let before = ct::observe::nonzero_drops();
        let derived = x.derive(&[2u8; 24]).unwrap();
        assert_eq!(ct::observe::nonzero_drops() - before, 3);
        drop(derived);
    }
}
