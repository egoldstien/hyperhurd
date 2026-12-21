//! The key-log file in the NSS format: one line `LABEL <client_random hex> <secret hex>` per secret.
//!
//! Source: `draft-ietf-tls-keylogfile-02` (read, `docs/notes/cli.md`): three space-separated fields, the label, the
//! 32-octet `ClientHello.random` as 64 hex characters, the secret in hex. TLS 1.3 labels: `CLIENT_HANDSHAKE_TRAFFIC_SECRET`,
//! `SERVER_HANDSHAKE_TRAFFIC_SECRET`, `CLIENT_TRAFFIC_SECRET_0`, `SERVER_TRAFFIC_SECRET_0`, `EXPORTER_SECRET`; TLS 1.2:
//! `CLIENT_RANDOM` with the 48-octet main secret. This is the only place the CLI writes a secret, and only to the
//! file the user named with `--keylog`.

use std::io::Write;
use std::path::Path;

use crate::names::hex;

/// The TLS 1.3 secrets a key log wants, as the engine reports them.
#[derive(Clone, Copy, Debug, Default)]
pub struct Tls13Secrets<'a> {
    /// `client_handshake_traffic_secret`.
    pub client_handshake: Option<&'a [u8]>,
    /// `server_handshake_traffic_secret`.
    pub server_handshake: Option<&'a [u8]>,
    /// `client_application_traffic_secret_0`.
    pub client_application: Option<&'a [u8]>,
    /// `server_application_traffic_secret_0`.
    pub server_application: Option<&'a [u8]>,
    /// `exporter_secret`.
    pub exporter: Option<&'a [u8]>,
}

fn line(label: &str, random: &[u8; 32], secret: &[u8]) -> String {
    format!("{label} {} {}", hex(random), hex(secret))
}

/// The lines of a TLS 1.3 connection (those whose secret is known), in a fixed order.
#[must_use]
pub fn tls13_lines(random: &[u8; 32], s: &Tls13Secrets<'_>) -> Vec<String> {
    [
        ("CLIENT_HANDSHAKE_TRAFFIC_SECRET", s.client_handshake),
        ("SERVER_HANDSHAKE_TRAFFIC_SECRET", s.server_handshake),
        ("CLIENT_TRAFFIC_SECRET_0", s.client_application),
        ("SERVER_TRAFFIC_SECRET_0", s.server_application),
        ("EXPORTER_SECRET", s.exporter),
    ]
    .into_iter()
    .filter_map(|(l, v)| v.map(|v| line(l, random, v)))
    .collect()
}

/// The line of a TLS 1.2 connection.
#[must_use]
pub fn tls12_line(random: &[u8; 32], main_secret: &[u8]) -> String {
    line("CLIENT_RANDOM", random, main_secret)
}

/// Appends `lines` to the file at `path` (created if absent; mode 0600 where the platform has modes).
///
/// # Errors
///
/// The file cannot be opened or written.
pub fn append(path: &Path, lines: &[String]) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    let mut text = lines.join("\n");
    text.push('\n');
    f.write_all(text.as_bytes())?;
    f.flush()
}

/// The `ClientHello.random` of the first flight a client queued: the first record must be a handshake record holding
/// a `client_hello` (record header 5, handshake header 4, `legacy_version` 2, then the random).
#[must_use]
pub fn client_random_of_first_flight(flight: &[u8]) -> Option<[u8; 32]> {
    if flight.len() < 5 + 4 + 2 + 32 || flight[0] != 22 || flight[5] != 1 {
        return None;
    }
    flight[11..43].try_into().ok()
}
