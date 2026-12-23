//! Issuer chaining. RFC 5280 6.1.3 (a) (4), 6.1.4 (c), 6.1.2 (j).

use crate::names::{self, NameError, NameOptions};
use x509kit::Name;

/// The certificate issuer name is the `working_issuer_name`, by the RFC 5280 7.1 match.
///
/// # Errors
/// [`NameError`] when the comparison is outside the supported subset (see [`crate::names`]).
pub fn issuer_is_working_name(issuer: Name<'_>, working: Name<'_>) -> Result<bool, NameError> {
    issuer_is_working_name_with(issuer, working, NameOptions::new())
}

/// [`issuer_is_working_name`] under the local choices `options` (what a `TeletexString` means).
///
/// # Errors
/// [`NameError`] as for [`issuer_is_working_name`].
pub fn issuer_is_working_name_with(
    issuer: Name<'_>,
    working: Name<'_>,
    options: NameOptions,
) -> Result<bool, NameError> {
    names::dn_matches_with(issuer, working, options)
}
