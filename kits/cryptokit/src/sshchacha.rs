//! The `chacha20-poly1305@openssh.com` construction of SSH: two `ChaCha20` keys, an encrypted packet length, a Poly1305
//! tag over the encrypted length and the encrypted payload, and the 64-bit packet sequence number as the nonce.
//!
//! **What was read.** The specification is OpenSSH's `PROTOCOL.chacha20poly1305` (and the Internet-Draft that restates
//! it, `draft-josefsson-ssh-chacha20-poly1305-openssh`, later `draft-ietf-sshm-chacha20-poly1305`); **neither is served** by
//! `primarysource` (`draft_search` and `man_search` on 2026-12-19 find no SSH draft; `docs/notes/protocol-coverage.md`).
//! The layout below is the author's knowledge of it. The evidence has two parts of different strength:
//!
//! * **OpenSSH's own output.** `ssh-keygen -Z chacha20-poly1305@openssh.com` encrypts a private key with this cipher
//!   (key from `bcrypt_pbkdf`, sequence number 0, no encrypted length, a 16-octet tag): `tests/ssh_ciphers.rs` decrypts such
//!   a key file with `aad_len = 0`, which checks the main key (the first 32 octets), block counter 1 for the payload, the
//!   Poly1305 key from block 0 and the tag over the ciphertext with no padding.
//! * **Composition.** For the packet form (`aad_len = 4`, the header key, the sequence number as nonce) there is no OpenSSH
//!   output here: no `sshd` is installed and no served capture exists. `tests/data/ssh_ciphers.tsv` holds 200 packets made
//!   by `tests/data/ssh_ciphers_oracle.py` from Python `cryptography`'s `ChaCha20` (DJB nonce layout: counter, then the
//!   sequence number) and `Poly1305`, which proves `chacha20_xor` and the nonce layout against an independent ChaCha20
//!   but is the **same recollection** of the construction, not a second source for it. That the header key is the second
//!   half of the 64 octets and that the length takes block 0 of it is therefore **unverified against OpenSSH**. The first
//!   thing to do with a captured OpenSSH session is to add its first packet to `tests/ssh_ciphers.rs`.
//!
//! # The construction
//!
//! The 64 octets of key material are `K_main || K_header`, each 32 octets: the first half keys the instance that makes the
//! Poly1305 key and encrypts the payload, the second half the instance that encrypts only the 4-octet packet length. The
//! `ChaCha20` nonce of both is the packet sequence number as 8 octets, big-endian (in the IETF layout of [`crate::chacha`],
//! four zero octets and then those eight, the high block-counter word being zero). The block counter is 0 for the length
//! (the header key) and for the Poly1305 key (the first 32 octets of block 0 of the main key) and 1 for the payload.
//! The Poly1305 input is the encrypted length followed by the encrypted payload, with no padding and no length trailer
//! (RFC 8439's padding is not used). The tag is 16 octets after the ciphertext, and it is checked, in constant time,
//! before anything is decrypted.
//!
//! # Interface
//!
//! The type is stateless apart from the keys: the caller passes the sequence number (a 32-bit counter in SSH that wraps;
//! pass it as `u64`). A buffer is `aad_len` octets that the header key encrypts, then the payload that the main key
//! does: `aad_len` is 4 for an SSH packet (`packet_length` through the padding) and 0 for an `openssh-key-v1` private key
//! (sequence number 0, nothing encrypted separately). [`SshChaCha20Poly1305::decrypt_length`] reads the length before the
//! rest has arrived, [`SshChaCha20Poly1305::seal`] and [`SshChaCha20Poly1305::open`] do the whole buffer.
//!
//! # FIPS mode
//!
//! `ChaCha20` and Poly1305 are not approved (see [`crate::chacha`]): every function here returns [`Error::Fips`] or
//! panics through the primitives it calls.

#![allow(
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    reason = "algorithm and standard names (ChaCha20, OpenSSH, bcrypt_pbkdf) are prose, and the specifications' own names (x, a, b, c, d, l, r) and word splits"
)]

use crate::chacha::{Poly1305, chacha20_xor, poly1305_key_gen};
use crate::{ct, error::Error};

/// Key material in octets: two 256-bit keys.
pub const KEY_LEN: usize = 64;
/// The tag length in octets.
pub const TAG_LEN: usize = 16;
/// The length of the packet-length field in octets.
pub const LENGTH_LEN: usize = 4;

/// The two `ChaCha20` keys of `chacha20-poly1305@openssh.com`, wiped on drop.
pub struct SshChaCha20Poly1305 {
    main: ct::Secret<[u8; 32]>,
    header: ct::Secret<[u8; 32]>,
}

impl core::fmt::Debug for SshChaCha20Poly1305 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SshChaCha20Poly1305{ key: <redacted> }")
    }
}

#[cfg(feature = "fips-mode")]
const NOT_APPROVED: &str = "FIPS mode: ChaCha20 and Poly1305 are not approved";

/// The 12-octet nonce of the IETF layout for a sequence number.
fn nonce(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&seq.to_be_bytes());
    n
}

impl SshChaCha20Poly1305 {
    /// Takes the 64 octets of key material: `K_main || K_header`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 64 octets; [`Error::Fips`] in the FIPS mode.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        if key.len() != KEY_LEN {
            return Err(Error::Invalid("chacha20-poly1305@openssh.com key length"));
        }
        let mut main = ct::Secret::new([0u8; 32]);
        main.copy_from_slice(&key[..32]);
        let mut header = ct::Secret::new([0u8; 32]);
        header.copy_from_slice(&key[32..]);
        Ok(Self { main, header })
    }

    /// [`SshChaCha20Poly1305::new`] after the rules of `policy`: the algorithm must be allowed
    /// (`Alg::SshChaCha20Poly1305`).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`SshChaCha20Poly1305::new`].
    pub fn new_under_policy(key: &[u8], policy: &crate::policy::Policy) -> Result<Self, Error> {
        policy.check_alg(crate::policy::Alg::SshChaCha20Poly1305)?;
        Self::new(key)
    }

    /// Decrypts the four octets of an encrypted packet length (the header key, block 0): what a reader needs to know how
    /// many more octets to wait for. The length is **not authenticated** until [`SshChaCha20Poly1305::open`] checks the tag.
    ///
    /// # Errors
    ///
    /// [`Error::Fips`] in the FIPS mode.
    pub fn decrypt_length(
        &self,
        seq: u64,
        encrypted: &[u8; LENGTH_LEN],
    ) -> Result<[u8; LENGTH_LEN], Error> {
        let mut l = *encrypted;
        chacha20_xor(&self.header, 0, &nonce(seq), &mut l)?;
        Ok(l)
    }

    /// Encrypts `buf` in place and returns the tag: the first `aad_len` octets (4 for an SSH packet, 0 for a key file) with
    /// the header key, the rest with the main key, and the tag over the whole ciphertext.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if `aad_len` is more than `buf.len()`; [`Error::TooLong`] if the payload needs a block counter
    /// beyond `2^32 - 1`; [`Error::Fips`] in the FIPS mode. On an error `buf` is unchanged.
    pub fn seal(&self, seq: u64, aad_len: usize, buf: &mut [u8]) -> Result<[u8; TAG_LEN], Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        if aad_len > buf.len() {
            return Err(Error::Invalid("SSH packet shorter than its length field"));
        }
        let n = nonce(seq);
        let (head, payload) = buf.split_at_mut(aad_len);
        chacha20_xor(&self.main, 1, &n, payload)?;
        if let Err(e) = chacha20_xor(&self.header, 0, &n, head) {
            // the header key's counter cannot wrap for a short head; undo the payload to keep the contract
            chacha20_xor(&self.main, 1, &n, payload)?;
            return Err(e);
        }
        Ok(self.tag(&n, buf))
    }

    /// Checks the tag over `buf` (the ciphertext as received) and, only if it is right, decrypts it in place, the first
    /// `aad_len` octets included.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if `aad_len` is more than `buf.len()` or the tag is wrong (`buf` is then unchanged);
    /// [`Error::TooLong`] as for [`SshChaCha20Poly1305::seal`]; [`Error::Fips`] in the FIPS mode.
    pub fn open(
        &self,
        seq: u64,
        aad_len: usize,
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        if aad_len > buf.len() {
            return Err(Error::Invalid("SSH packet shorter than its length field"));
        }
        let n = nonce(seq);
        let expected = self.tag(&n, buf);
        if !ct::eq(&expected, tag) {
            return Err(Error::Invalid("authentication failed"));
        }
        let (head, payload) = buf.split_at_mut(aad_len);
        chacha20_xor(&self.main, 1, &n, payload)?;
        chacha20_xor(&self.header, 0, &n, head)
    }

    /// Poly1305 over the encrypted packet, keyed from block 0 of the main key.
    fn tag(&self, n: &[u8; 12], ciphertext: &[u8]) -> [u8; TAG_LEN] {
        let mut pk = ct::Secret::new(poly1305_key_gen(&self.main, n));
        let mut mac = Poly1305::new(&pk);
        ct::zeroize(&mut *pk);
        mac.update(ciphertext);
        mac.finalize()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Dropping the cipher wipes its key schedule: 2 guard(s) holding a non-zero schedule are dropped.
    #[test]
    fn the_key_schedule_is_wiped_on_drop() {
        let c = SshChaCha20Poly1305::new(&[0x42; 64]).unwrap();
        let before = ct::observe::nonzero_drops();
        drop(c);
        assert_eq!(ct::observe::nonzero_drops() - before, 2);
    }
}
