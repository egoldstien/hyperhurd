//! The validity period against the caller's time. RFC 5280 6.1.3 (a) (2), 4.1.2.5.

use x509kit::Validity;

/// The reason a certificate is outside its period.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outside {
    /// The time is before `notBefore`.
    NotYetValid,
    /// The time is after `notAfter`.
    Expired,
}

/// The period runs from `notBefore` through `notAfter`, inclusive (RFC 5280 4.1.2.5 paragraph 3). The value
/// 99991231235959Z is an ordinary `notAfter`.
///
/// # Errors
/// [`Outside`] when `time` is not within the period.
pub fn check(validity: &Validity<'_>, time: i64) -> Result<(), Outside> {
    if time < validity.not_before.unix {
        Err(Outside::NotYetValid)
    } else if time > validity.not_after.unix {
        Err(Outside::Expired)
    } else {
        Ok(())
    }
}
