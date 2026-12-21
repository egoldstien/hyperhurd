//! Operating-system entropy, a monotonic clock and blocking socket drivers for the sans-I/O `tlskit` engines.
//!
//! The core crate moves no octets, reads no clock and draws no randomness; this crate supplies those three things
//! with `std` and nothing else (no third-party dependency).
//!
//! * [`os`] is the operating-system CSPRNG and the only `unsafe` in the workspace; [`random`] wraps it as a
//!   [`tlskit::tls::Random`] and builds the per-connection inputs of every engine.
//! * [`store`] is a session store behind a `Mutex`, for the facade's `SharedSessionStore`.
//! * [`clock`] is the monotonic millisecond clock the DTLS timers and ticket ages use.
//! * [`engine`] is the small interface the drivers need, implemented here for the engine types.
//! * [`tcp`] drives a stream engine over a `TcpStream`; [`udp`] drives a datagram engine over a `UdpSocket`.
//!
//! See `docs/notes/tlskit-io.md` for the decisions and the sources read.

pub mod clock;
pub mod engine;
pub mod os;
pub mod random;
pub mod store;
pub mod tcp;
pub mod udp;

/// Compiles the code blocks of `README.md` under `cargo test --doc`; not part of the library.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
#[allow(dead_code)]
struct ReadmeDoctests;

use std::fmt;

/// Why a driver call failed.
#[derive(Debug)]
pub enum DriveError {
    /// The socket failed.
    Io(std::io::Error),
    /// The engine refused the input or the call (a fatal alert, if one was due, was written first).
    Tls(tlskit::Error),
    /// The time allowed for the call ran out.
    Timeout,
    /// The peer sent a fatal alert.
    AlertReceived(tlskit::Alert),
    /// The peer closed the transport without `close_notify`: the data may have been cut short.
    Truncated,
    /// The peer ended the connection with `close_notify`.
    Closed,
    /// The Authenticator answered `Defer`: resolve it on the engine and call again.
    AuthenticationNeeded,
}

impl fmt::Display for DriveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "socket error: {e}"),
            Self::Tls(e) => write!(f, "TLS error: {e:?}"),
            Self::Timeout => f.write_str("timed out"),
            Self::AlertReceived(a) => write!(f, "the peer sent a fatal alert: {a:?}"),
            Self::Truncated => f.write_str("the transport ended without close_notify"),
            Self::Closed => f.write_str("the peer closed the connection"),
            Self::AuthenticationNeeded => f.write_str("authentication verdict deferred"),
        }
    }
}

impl std::error::Error for DriveError {}

impl From<std::io::Error> for DriveError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<tlskit::Error> for DriveError {
    fn from(e: tlskit::Error) -> Self {
        Self::Tls(e)
    }
}

/// What one event means for a handshake that is waiting: `Some` ends the wait.
fn handshake_step(e: &tlskit::tls::Event) -> Option<std::result::Result<(), DriveError>> {
    use tlskit::tls::Event;
    match e {
        Event::HandshakeComplete => Some(Ok(())),
        Event::AlertReceived(a) => Some(Err(DriveError::AlertReceived(*a))),
        Event::TruncatedClose => Some(Err(DriveError::Truncated)),
        Event::PeerClosed => Some(Err(DriveError::Closed)),
        Event::AuthenticationNeeded => Some(Err(DriveError::AuthenticationNeeded)),
        Event::ApplicationData(_)
        | Event::AlertSent(_)
        | Event::LegacyProtocol(_)
        | Event::CertificateStatus { .. } => None,
    }
}

/// What one event means for a caller waiting for application data: `Some(Ok(Some(d)))` is data, `Some(Ok(None))` a
/// clean end, `Some(Err(..))` a failure, `None` keeps waiting.
fn recv_step(e: tlskit::tls::Event) -> Option<std::result::Result<Option<Vec<u8>>, DriveError>> {
    use tlskit::tls::Event;
    match e {
        Event::ApplicationData(d) => Some(Ok(Some(d))),
        Event::PeerClosed => Some(Ok(None)),
        Event::AlertReceived(a) => Some(Err(DriveError::AlertReceived(a))),
        Event::TruncatedClose => Some(Err(DriveError::Truncated)),
        Event::AuthenticationNeeded => Some(Err(DriveError::AuthenticationNeeded)),
        Event::HandshakeComplete
        | Event::AlertSent(_)
        | Event::LegacyProtocol(_)
        | Event::CertificateStatus { .. } => None,
    }
}
