//! The operating-system source as a [`tlskit::tls::Random`], and the per-connection inputs of each engine built from it.

use tlskit::Result;
use tlskit::tls::{FailClosedRandom, Random, RandomError, RandomFailure};
use tlskit::tls13::{ClientInputs, NamedGroup};
use tlskit::tls13_server::ServerInputs;

use crate::os;

/// The operating-system CSPRNG. Stateless: every value is a fresh system call.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsRandom;

impl Random for OsRandom {
    fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), RandomError> {
        os::fill_random(out)
    }
}

/// A boxed [`OsRandom`], for `tlskit::tls::Client::new`.
#[must_use]
pub fn boxed() -> Box<dyn Random + Send> {
    Box::new(OsRandom)
}

/// The adapter the TLS 1.2 and DTLS engines take (their own trait cannot fail) over [`OsRandom`], and the handle
/// that tells whether the system call ever failed. The caller must check [`RandomFailure::has_failed`] after each
/// call into the engine, as `tlskit::tls::FailClosedRandom` documents.
#[must_use]
pub fn fail_closed() -> (FailClosedRandom, RandomFailure) {
    FailClosedRandom::new(boxed())
}

/// The inputs of a TLS 1.3 client connection, one secret per group in `key_share_groups`.
///
/// # Errors
///
/// As [`ClientInputs::from_random`]: the system call failed or a group is not implemented.
pub fn client_inputs(
    key_share_groups: &[NamedGroup],
    compatibility_mode: bool,
) -> Result<ClientInputs> {
    ClientInputs::from_random(&mut OsRandom, key_share_groups, compatibility_mode)
}

/// The inputs of a TLS 1.3 server connection, one secret per group in `groups`.
///
/// # Errors
///
/// As [`ServerInputs::from_random`].
pub fn server_inputs(groups: &[NamedGroup]) -> Result<ServerInputs> {
    ServerInputs::from_random(&mut OsRandom, groups)
}
