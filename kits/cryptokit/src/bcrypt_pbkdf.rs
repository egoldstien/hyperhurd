//! `bcrypt_pbkdf`, the password-based key derivation of OpenBSD and OpenSSH (the key derivation of the `openssh-key-v1`
//! private-key format), **legacy-adjacent**: in `full` only, because it is built on [`crate::blowfish`].
//!
//! `bcrypt_pbkdf(password, salt, rounds, out)` derives `out.len()` octets (1 to 1024) from SHA-512 of the password and
//! of the salt and a counter, and the bcrypt hash of those two digests: the bcrypt hash is Blowfish with the salted
//! expansion of the two SHA-512 outputs, 64 further expansions with each in turn, and 64 ECB encryptions of the
//! 32-octet string `OxychromaticBlowfishSwatDynamite`. The hash outputs of `rounds` chained iterations are XORed, and the
//! octets of each 32-octet block are interleaved across the output with a stride of `ceil(out.len() / 32)` (so that a
//! short output uses every block of the counter).
//!
//! **What was read.** No served source defines it: the algorithm is the `bcrypt_pbkdf.c` of OpenBSD, which is source code
//! and not a document, and OpenSSH's `PROTOCOL.key` that uses it is not served either. Nothing here was copied from an
//! implementation: the construction above is from the author's knowledge of it, and it is held to **oracle data**:
//! the `bcrypt.kdf` function of the Python `bcrypt` 5.0.0 package (which is `bcrypt_pbkdf` of OpenBSD, the one OpenSSH
//! links) over 120 parameter sets, in `tests/data/ssh_ciphers.tsv` (made by `tests/data/ssh_ciphers_oracle.py`), plus a
//! real encrypted OpenSSH private key made by `ssh-keygen` (its `bcrypt` KDF, the cipher `aes256-ctr` and the
//! check integers of `openssh-key-v1`, `tests/ssh_ciphers.rs`). It is not a published vector of any document.
//!
//! The domain is the one OpenBSD defines: a non-empty password and salt, at least one round, a salt of at most 2^20 octets
//! and an output of 1 to 1024 octets; anything else is [`Error::Invalid`]. [`bcrypt_pbkdf_under_policy`] adds a deployment's
//! floors (`Alg::BcryptPbkdf`, the salt, the iteration count and the output length of [`crate::policy::Policy`]).
//!
//! # Constant time: **not**
//!
//! It is Blowfish: its state is indexed by data derived from the password ([`crate::blowfish`], "Constant time: not"),
//! as bcrypt's definition requires. The time depends on `rounds` and the lengths, and the memory access pattern on the
//! password. Intermediate digests and the Blowfish state are wiped on drop.
//!
//! # FIPS mode
//!
//! Not approved: in the `fips-mode` feature the function returns [`Error::Fips`].

#![allow(
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    reason = "algorithm and standard names (ChaCha20, OpenSSH, bcrypt_pbkdf) are prose, and the specifications' own names (x, a, b, c, d, l, r) and word splits"
)]

use crate::blowfish::Blowfish;
use crate::ct;
use crate::error::Error;
use crate::hash::Hash;
use crate::sha2::Sha512;

/// The longest output, in octets (32 hash octets for each of at most 32 stride positions).
pub const MAX_OUTPUT_LEN: usize = 1024;
/// The longest salt, in octets (`1 << 20`).
pub const MAX_SALT_LEN: usize = 1 << 20;

const HASH_LEN: usize = 32;
const MAGIC: &[u8; HASH_LEN] = b"OxychromaticBlowfishSwatDynamite";

#[cfg(feature = "fips-mode")]
const NOT_APPROVED: &str =
    "FIPS mode: bcrypt_pbkdf is not an approved algorithm (SP 800-132, SP 800-131A Rev. 2)";

/// The bcrypt hash of two SHA-512 digests: 32 octets.
fn bcrypt_hash(sha2pass: &[u8; 64], sha2salt: &[u8; 64]) -> ct::Secret<[u8; HASH_LEN]> {
    let mut state = Blowfish::salted(sha2salt, sha2pass);
    for _ in 0..64 {
        state.expand0(sha2salt);
        state.expand0(sha2pass);
    }
    let mut cdata = ct::Secret::new([0u32; 8]);
    for (w, c) in cdata.iter_mut().zip(MAGIC.chunks_exact(4)) {
        *w = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
    }
    for _ in 0..64 {
        for pair in cdata.chunks_exact_mut(2) {
            let (l, r) = state.encrypt_words(pair[0], pair[1]);
            pair[0] = l;
            pair[1] = r;
        }
    }
    // the words go out least significant octet first
    let mut out = ct::Secret::new([0u8; HASH_LEN]);
    for (o, w) in out.chunks_exact_mut(4).zip(cdata.iter()) {
        o.copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn sha512_into(parts: &[&[u8]]) -> ct::Secret<[u8; 64]> {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    let d = h.finalize();
    let mut out = ct::Secret::new([0u8; 64]);
    out.copy_from_slice(d.as_bytes());
    out
}

/// Derives `out.len()` octets from `password` and `salt` with `rounds` chained rounds.
///
/// # Errors
///
/// [`Error::Invalid`] for an empty password or salt, a salt over [`MAX_SALT_LEN`], zero `rounds`, or an `out` that is empty
/// or over [`MAX_OUTPUT_LEN`]; [`Error::Fips`] in the FIPS mode.
pub fn bcrypt_pbkdf(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    out: &mut [u8],
) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(false, NOT_APPROVED)?;
    if password.is_empty() {
        return Err(Error::Invalid("bcrypt_pbkdf password is empty"));
    }
    if salt.is_empty() || salt.len() > MAX_SALT_LEN {
        return Err(Error::Invalid("bcrypt_pbkdf salt length"));
    }
    if rounds == 0 {
        return Err(Error::Invalid("bcrypt_pbkdf rounds"));
    }
    if out.is_empty() || out.len() > MAX_OUTPUT_LEN {
        return Err(Error::Invalid("bcrypt_pbkdf output length"));
    }
    let sha2pass = sha512_into(&[password]);
    let total = out.len();
    let stride = total.div_ceil(HASH_LEN);
    let mut amt = total.div_ceil(stride);
    let mut remaining = total;
    let mut count = 1u32;
    while remaining > 0 {
        let sha2salt = sha512_into(&[salt, &count.to_be_bytes()]);
        let mut tmp = bcrypt_hash(&sha2pass, &sha2salt);
        let mut block = ct::Secret::new(*tmp);
        for _ in 1..rounds {
            let sha2salt = sha512_into(&[&tmp[..]]);
            tmp = bcrypt_hash(&sha2pass, &sha2salt);
            for (b, t) in block.iter_mut().zip(tmp.iter()) {
                *b ^= t;
            }
        }
        amt = amt.min(remaining);
        let mut written = 0;
        for (i, &b) in block.iter().enumerate().take(amt) {
            let dest = i * stride + (count as usize - 1);
            if dest >= total {
                break;
            }
            out[dest] = b;
            written += 1;
        }
        remaining -= written;
        count += 1;
    }
    Ok(())
}

/// [`bcrypt_pbkdf`] after the rules of `policy`: `Alg::BcryptPbkdf` allowed, the salt, `rounds` (compared with the
/// policy's iteration count) and the output length within the policy's bounds.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`bcrypt_pbkdf`].
pub fn bcrypt_pbkdf_under_policy(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    out: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_kdf(
        crate::policy::Alg::BcryptPbkdf,
        salt.len(),
        u64::from(rounds),
        out.len(),
    )?;
    bcrypt_pbkdf(password, salt, rounds, out)
}
