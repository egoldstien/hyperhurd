//! CA constraints. RFC 5280 6.1.4 (k) to (n), 4.2.1.9 and 4.2.1.3.

use crate::reader::{CertView, LookupError};
use crate::result::Reason;
use x509kit::extvals::KeyUsageBit;
use x509kit::{Decoded, Version, oids};

/// 6.1.4 (k): for a version 3 certificate, `basicConstraints` is present with `cA` TRUE. A version 1 or 2
/// certificate is rejected unless the caller vouches for it. Returns the `pathLenConstraint`, if any.
///
/// # Errors
/// [`Reason::NotCa`] or an extension reading reason.
pub fn intermediate_must_assert_ca(
    cert: &CertView<'_>,
    accept_v1_v2: bool,
) -> Result<Option<u64>, Reason> {
    let found = cert.decoded(oids::BASIC_CONSTRAINTS).map_err(extension)?;
    if matches!(cert.version(), Version::V1 | Version::V2) {
        return if accept_v1_v2 {
            Ok(None)
        } else {
            Err(Reason::NotCa)
        };
    }
    match found {
        Some((_, Decoded::BasicConstraints(bc))) if bc.ca => Ok(bc.path_len_constraint),
        _ => Err(Reason::NotCa),
    }
}

/// 6.1.4 (l) and (m): a certificate that was not self-issued needs `max_path_length` above zero, which is then
/// decremented; a `pathLenConstraint` below the remaining value replaces it.
///
/// # Errors
/// [`Reason::PathLengthExceeded`].
pub fn path_length_step(
    max_path_length: &mut usize,
    self_issued: bool,
    constraint: Option<u64>,
) -> Result<(), Reason> {
    if !self_issued {
        if *max_path_length == 0 {
            return Err(Reason::PathLengthExceeded);
        }
        *max_path_length -= 1;
    }
    if let Some(c) = constraint {
        if usize::try_from(c).is_ok_and(|c| c < *max_path_length) {
            *max_path_length = usize::try_from(c).unwrap_or(0);
        }
    }
    Ok(())
}

/// 6.1.4 (n): when a `keyUsage` extension is present, `keyCertSign` is asserted.
///
/// # Errors
/// [`Reason::KeyCertSignMissing`] or an extension reading reason.
pub fn key_cert_sign_when_key_usage_present(cert: &CertView<'_>) -> Result<(), Reason> {
    match cert.decoded(oids::KEY_USAGE).map_err(extension)? {
        Some((_, Decoded::KeyUsage(ku))) if !ku.has(KeyUsageBit::KeyCertSign) => {
            Err(Reason::KeyCertSignMissing)
        }
        _ => Ok(()),
    }
}

pub(crate) const fn extension(e: LookupError) -> Reason {
    match e {
        LookupError::Unparsed => Reason::UnparsedExtension,
        LookupError::Undecodable => Reason::UndecodableExtension,
    }
}
