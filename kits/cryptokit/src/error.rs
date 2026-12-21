//! The error type.
//!
//! `Error` payloads are `&'static str` and never carry input data, so a key or a plaintext octet cannot reach a log
//! through an error.

use core::fmt;

/// Why an operation failed. Payloads are fixed strings that name the rule, never the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input ended before a complete item; more octets may complete it.
    Truncated,
    /// The input is complete but breaks a rule of the specification.
    Invalid(&'static str),
    /// The input is well formed but asks for something this crate does not implement.
    Unsupported(&'static str),
    /// A length or count exceeds the limit the specification or this crate sets.
    TooLong(&'static str),
    /// The FIPS mode refused: the module is in the error state, or the operation is not approved. Only the `fips-mode`
    /// feature, after `fips::enable`, returns it.
    Fips(&'static str),
    /// A [`crate::policy::Policy`] chosen by the caller refuses the operation. The input is well formed and the crate can
    /// do it; the caller's profile says it may not.
    Policy(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated input"),
            Self::Invalid(why) => write!(f, "invalid: {why}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::TooLong(what) => write!(f, "too long: {what}"),
            Self::Fips(why) => f.write_str(why),
            Self::Policy(why) => write!(f, "refused by policy: {why}"),
        }
    }
}

impl core::error::Error for Error {}

/// The result type of this crate.
pub type Result<T> = core::result::Result<T, Error>;
