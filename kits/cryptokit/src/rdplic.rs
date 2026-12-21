//! The key schedule and the MAC of the RDP licensing protocol (MS-RDPELE section 5.1): the licensing encryption key and
//! the MAC salt key from the client random, the server random and the premaster secret (5.1.2), the RC4 of the licensing
//! data (5.1.3, 5.1.4) and the licensing MAC (5.1.5).
//!
//! **Legacy, and refused in the FIPS mode of this crate.** The schedule is MD5 and SHA-1 and the data is RC4;
//! [`crate::policy::Alg::RdpLicensing`] lets a [`crate::policy::Policy`] refuse it ([`check_policy`]) and the functions
//! are refused (`Error::Fips`, or a panic where they cannot return an error) in the FIPS mode.
//!
//! **What 5.1.2 says that differs from the key schedule of Standard RDP Security ([`crate::rdpsec`], 5.3.5.1).** The
//! second pass (the session key blob) hashes `ServerRandom + ClientRandom`, the first pass and the final hash
//! `ClientRandom + ServerRandom`; and the labels of the second pass are `A`, `BB`, `CCC` (the first pass's labels), not
//! the `X`, `YY`, `ZZZ` of 5.3.5.1. The MAC salt key is the first 128 bits of the blob, the licensing encryption key
//! `MD5 (Second128Bits (blob) + ClientRandom + ServerRandom)`. [`crate::rdpsec::session_keys`] cannot produce these.
//!
//! **RC4 is not in this crate.** [`apply_rc4`] takes the caller's RC4 through [`StreamCipher`] and a constructor: each
//! licensing blob is encrypted with a fresh RC4 state from the key (the text writes `RC4 (LicensingEncryptionKey,
//! LicensingData)` for each call).
//!
//! **Evidence.** The 4.x examples of MS-RDPELE print the randoms and the decrypted premaster secret of a session
//! (4.1, 4.2) and, in 4.4, an encrypted platform challenge with its decrypted form and its `MACData`; those printed
//! values are not reproduced by any combination of label set, random order and premaster byte order that was tried (the
//! examples do not seem to come from one session), so they are not used as vectors. The values in `tests/rdplic.rs` are
//! oracle data: an independent Python implementation (hashlib) of the text of 5.1.2 and 5.1.5 over the printed randoms
//! and premaster secret, labelled as computed there.

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (MD5, SHA-1, MS-RDPELE) are prose, not code"
)]

use crate::ct;
use crate::error::Error;
use crate::hash::Hash;
use crate::md5::Md5;
use crate::policy::{Alg, Policy};
use crate::rdpsec::Key;
use crate::sha1::Sha1;
use alloc::vec::Vec;

pub use crate::streamcipher::StreamCipher;

const PAD1: [u8; 40] = [0x36; 40];
const PAD2: [u8; 48] = [0x5c; 48];

/// The keys of the licensing exchange (5.1.2), the same for the client and the server.
pub struct LicensingKeys {
    /// `MAC-salt-key`: the first 128 bits of the session key blob, 16 octets.
    pub mac_salt_key: Key,
    /// `LicensingEncryptionKey`: the 128-bit RC4 key of the licensing data, 16 octets.
    pub encryption_key: Key,
}

impl core::fmt::Debug for LicensingKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LicensingKeys { .. }")
    }
}

/// Whether the caller's policy allows the RDP licensing key schedule.
///
/// # Errors
///
/// [`Error::Policy`] when [`Alg::RdpLicensing`] is not allowed.
pub fn check_policy(policy: &Policy) -> Result<(), Error> {
    policy.check_alg(Alg::RdpLicensing)
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "without the `fips-mode` feature there is nothing to refuse"
)]
fn gate() -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: RDP licensing uses RC4, MD5 and SHA-1, which have no self-test here",
    )?;
    Ok(())
}

fn md5_of(parts: &[&[u8]]) -> [u8; 16] {
    let mut h = Md5::new();
    for p in parts {
        h.update(p);
    }
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(d.as_bytes());
    out
}

/// `SaltedHash (S, I) = MD5 (S + SHA-1 (I + S + first + second))`; the two randoms in the order the pass names.
fn salted_hash(s: &[u8], i: &[u8], first: &[u8; 32], second: &[u8; 32]) -> ct::Secret<[u8; 16]> {
    let mut h = Sha1::new();
    h.update(i);
    h.update(s);
    h.update(first);
    h.update(second);
    let sha = h.finalize();
    ct::Secret::new(md5_of(&[s, sha.as_bytes()]))
}

/// The three-label pass of 5.1.2: `H ('A') + H ('BB') + H ('CCC')` with `H (I) = SaltedHash (secret, I)`.
fn three_labels(secret: &[u8], first: &[u8; 32], second: &[u8; 32]) -> ct::Secret<[u8; 48]> {
    let mut out = ct::Secret::new([0u8; 48]);
    for (n, label) in [&b"A"[..], b"BB", b"CCC"].into_iter().enumerate() {
        out[16 * n..16 * (n + 1)].copy_from_slice(&*salted_hash(secret, label, first, second));
    }
    out
}

/// The licensing keys of MS-RDPELE 5.1.2 from the randoms and the 48-octet premaster secret (the client's random
/// number, which the client encrypts with the server's public key and the server decrypts, 5.1.1).
///
/// ```text
/// MasterSecret    = PreMasterHash ('A') + PreMasterHash ('BB') + PreMasterHash ('CCC')   (ClientRandom, ServerRandom)
/// SessionKeyBlob  = MasterHash ('A') + MasterHash ('BB') + MasterHash ('CCC')            (ServerRandom, ClientRandom)
/// MAC-salt-key    = First128Bits (SessionKeyBlob)
/// LicensingEncryptionKey = MD5 (Second128Bits (SessionKeyBlob) + ClientRandom + ServerRandom)
/// ```
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode.
pub fn licensing_keys(
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    premaster_secret: &[u8; 48],
) -> Result<LicensingKeys, Error> {
    gate()?;
    let master = three_labels(premaster_secret, client_random, server_random);
    // the second pass swaps the randoms
    let blob = three_labels(&*master, server_random, client_random);
    let encryption = ct::Secret::new(md5_of(&[&blob[16..32], client_random, server_random]));
    Ok(LicensingKeys {
        mac_salt_key: Key::new(&blob[..16]),
        encryption_key: Key::new(&*encryption),
    })
}

/// The licensing MAC of 5.1.5, 16 octets: `MD5 (MAC-salt-key + pad2 + SHA-1 (MAC-salt-key + pad1 + data-length +
/// data-content))`, `pad1` the octet `0x36` forty times, `pad2` `0x5C` forty-eight times, the length a little-endian
/// 32-bit integer. `data` is the plaintext of the fields the PDU's `MACData` covers (2.2.2.3 to 2.2.2.6), before
/// encryption on the sender and after decryption on the receiver (3.1.5.1).
///
/// # Panics
///
/// In the FIPS mode, and for data of 4 GiB or more.
#[must_use]
pub fn mac(mac_salt_key: &Key, data: &[u8]) -> [u8; 16] {
    #[cfg(feature = "fips-mode")]
    crate::fips::forbid("FIPS mode: RDP licensing uses MD5 and SHA-1");
    let len = u32::try_from(data.len())
        .expect("data under 4 GiB")
        .to_le_bytes();
    let mut h = Sha1::new();
    h.update(mac_salt_key.as_bytes());
    h.update(&PAD1);
    h.update(&len);
    h.update(data);
    let sha = h.finalize();
    md5_of(&[mac_salt_key.as_bytes(), &PAD2, sha.as_bytes()])
}

/// Whether `received` is the MAC of `data` under `mac_salt_key` (3.1.5.1), compared in constant time.
///
/// # Panics
///
/// In the FIPS mode, and for data of 4 GiB or more.
#[must_use]
pub fn verify_mac(mac_salt_key: &Key, data: &[u8], received: &[u8]) -> bool {
    ct::eq(&mac(mac_salt_key, data), received)
}

/// RC4 of licensing data (5.1.3 encryption and 5.1.4 decryption are the same operation): `data` is replaced by
/// `RC4 (LicensingEncryptionKey, data)` with a **fresh** RC4 state from `new_cipher`. Each blob of a PDU is its own
/// call.
///
/// # Errors
///
/// [`Error::Invalid`] for a key that is not the 16 octets of the licensing encryption key; [`Error::Fips`] in the FIPS
/// mode.
pub fn apply_rc4<C: StreamCipher>(
    encryption_key: &Key,
    new_cipher: impl Fn(&[u8]) -> C,
    data: &mut [u8],
) -> Result<(), Error> {
    gate()?;
    if encryption_key.len() != 16 {
        return Err(Error::Invalid("licensing encryption key is 16 octets"));
    }
    new_cipher(encryption_key.as_bytes()).apply_keystream(data);
    Ok(())
}

/// [`apply_rc4`] on a copy: the encrypted or decrypted octets of `data`.
///
/// # Errors
///
/// As [`apply_rc4`].
pub fn crypt_rc4<C: StreamCipher>(
    encryption_key: &Key,
    new_cipher: impl Fn(&[u8]) -> C,
    data: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut out = data.to_vec();
    apply_rc4(encryption_key, new_cipher, &mut out)?;
    Ok(out)
}
