//! PBKDF2 (RFC 8018 section 5.2) over tlskit's HMAC.
//!
//! Sources, read through `primarysource` (`docs/sources.md`): RFC 8018 section 5.2 (the function `F`, `INT(i)` as
//! four octets most significant first, the bound `dkLen <= (2^32 - 1) * hLen`), Appendix B.1.1 and B.1.2 (HMAC with
//! SHA-1 and the SHA-2 family as the PRF, the OIDs `digestAlgorithm 7` to `13`) and Appendix A.2 (`PBKDF2-params`).
//! Vectors: RFC 6070 section 2 (HMAC-SHA-1) and RFC 7914 section 11 (HMAC-SHA-256).

use crate::error::CryptError;
use crate::secret::{DerivedKey, Password, Wiped};
use tlskit::hash::Hash;
use tlskit::hmac::Hmac;
use tlskit::sha1::Sha1;
use tlskit::sha2::{Sha224, Sha256, Sha384, Sha512};

/// The most octets one call derives (policy: every cipher here needs at most 32, and the bound stops a caller from
/// asking for gigabytes). RFC 8018 section 5.2 allows far more.
pub const MAX_DK_LEN: usize = 1 << 16;

/// The pseudorandom function of PBKDF2: HMAC with one hash (RFC 8018 Appendix B.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Prf {
    /// `id-hmacWithSHA1`, the default of `PBKDF2-params` (Appendix A.2).
    HmacSha1,
    /// `id-hmacWithSHA224`.
    HmacSha224,
    /// `id-hmacWithSHA256`.
    HmacSha256,
    /// `id-hmacWithSHA384`.
    HmacSha384,
    /// `id-hmacWithSHA512`.
    HmacSha512,
}

impl Prf {
    /// `hLen`, the output length in octets.
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            Self::HmacSha1 => 20,
            Self::HmacSha224 => 28,
            Self::HmacSha256 => 32,
            Self::HmacSha384 => 48,
            Self::HmacSha512 => 64,
        }
    }
}

/// `PBKDF2 (P, S, c, dkLen)` of RFC 8018 section 5.2.
///
/// The cost is `iterations` times `ceil(dk_len / hLen)` HMAC computations; the caller bounds `iterations` (the
/// PBES2 reader does, through [`crate::Options::max_iterations`]).
///
/// # Errors
///
/// [`CryptError::Malformed`] for zero iterations, a zero `dk_len` or a `dk_len` above [`MAX_DK_LEN`].
pub fn pbkdf2(
    prf: Prf,
    password: &Password,
    salt: &[u8],
    iterations: u32,
    dk_len: usize,
) -> Result<DerivedKey, CryptError> {
    if iterations == 0 {
        return Err(CryptError::Malformed("PBKDF2 iteration count is zero"));
    }
    if dk_len == 0 || dk_len > MAX_DK_LEN {
        return Err(CryptError::Malformed("PBKDF2 derived key length"));
    }
    let key = password.expose();
    let out = match prf {
        Prf::HmacSha1 => derive::<Sha1>(key, salt, iterations, dk_len),
        Prf::HmacSha224 => derive::<Sha224>(key, salt, iterations, dk_len),
        Prf::HmacSha256 => derive::<Sha256>(key, salt, iterations, dk_len),
        Prf::HmacSha384 => derive::<Sha384>(key, salt, iterations, dk_len),
        Prf::HmacSha512 => derive::<Sha512>(key, salt, iterations, dk_len),
    };
    Ok(DerivedKey::new(out))
}

fn derive<H: Hash>(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    // The password keys the HMAC once; every U_j clones the keyed state (RFC 8018 section 5.2 step 3).
    let keyed = Hmac::<H>::new(password);
    let mut dk = Wiped(Vec::with_capacity(dk_len + H::OUTPUT_LEN));
    let mut index: u32 = 0;
    while dk.0.len() < dk_len {
        index += 1;
        // U_1 = PRF (P, S || INT (i))
        let mut mac = keyed.clone();
        mac.update(salt);
        mac.update(&index.to_be_bytes());
        let mut u = mac.finalize();
        let mut t = Wiped(u.as_bytes().to_vec());
        // U_j = PRF (P, U_{j-1}), T_i = U_1 xor ... xor U_c
        for _ in 1..iterations {
            let mut mac = keyed.clone();
            mac.update(u.as_bytes());
            u = mac.finalize();
            for (a, b) in t.0.iter_mut().zip(u.as_bytes()) {
                *a ^= b;
            }
        }
        dk.0.extend_from_slice(&t.0);
    }
    dk.0.truncate(dk_len);
    core::mem::take(&mut dk.0)
}
