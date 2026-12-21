//! The `--session-file` format: a small first-party text file holding one resumable session.
//!
//! ```text
//! tlskit-session 1
//! version 1.3
//! server example.test
//! suite 0x1301
//! hash sha256
//! identity <hex>
//! psk <hex>
//! lifetime 7200
//! age_add 305419896
//! received_unix_ms 1700000000000
//! ```
//!
//! A TLS 1.2 session has `version 1.2`, `server`, `suite`, `session_id`, `main_secret`, `ems`, `created_unix_ms` and
//! an optional `ticket`. The file holds secrets (the PSK or the main secret): it is written with mode 0600 where the
//! platform has modes, and `Debug` of a stored session redacts them. A TLS 1.3 ticket is single use, so the CLI
//! replaces the file with the ticket of the connection it just made (or removes it).

use std::fmt;
use std::path::Path;

use crate::names::{hex, unhex};

/// The largest session file read.
pub const MAX_FILE: u64 = 64 * 1024;

/// A stored session.
#[derive(Clone, PartialEq, Eq)]
pub enum Stored {
    /// A TLS 1.3 ticket with its PSK.
    Tls13 {
        /// The server name the ticket was issued for.
        server: String,
        /// The cipher suite code point.
        suite: u16,
        /// `true` for a SHA-384 suite, `false` for SHA-256.
        sha384: bool,
        /// The ticket (PSK identity).
        identity: Vec<u8>,
        /// The PSK.
        psk: Vec<u8>,
        /// The usable lifetime in seconds.
        lifetime_secs: u32,
        /// `ticket_age_add`.
        age_add: u32,
        /// When the ticket was received, Unix milliseconds.
        received_unix_ms: u64,
    },
    /// A TLS 1.2 session.
    Tls12 {
        /// The server name.
        server: String,
        /// The cipher suite code point.
        suite: u16,
        /// The session id (0 to 32 octets).
        session_id: Vec<u8>,
        /// The 48-octet main secret.
        main_secret: Vec<u8>,
        /// Whether the session used the extended main secret.
        ems: bool,
        /// When the session was created, Unix milliseconds.
        created_unix_ms: u64,
        /// The session ticket, if the server issued one.
        ticket: Option<Vec<u8>>,
    },
}

impl fmt::Debug for Stored {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls13 { server, suite, .. } => {
                write!(
                    f,
                    "Stored::Tls13({server}, 0x{suite:04x}, secrets redacted)"
                )
            }
            Self::Tls12 { server, suite, .. } => {
                write!(
                    f,
                    "Stored::Tls12({server}, 0x{suite:04x}, secrets redacted)"
                )
            }
        }
    }
}

impl Stored {
    /// The server name the session belongs to.
    #[must_use]
    pub fn server(&self) -> &str {
        match self {
            Self::Tls13 { server, .. } | Self::Tls12 { server, .. } => server,
        }
    }

    /// The text of the file.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut s = String::from("tlskit-session 1\n");
        match self {
            Self::Tls13 {
                server,
                suite,
                sha384,
                identity,
                psk,
                lifetime_secs,
                age_add,
                received_unix_ms,
            } => {
                s.push_str("version 1.3\n");
                s.push_str(&format!("server {server}\n"));
                s.push_str(&format!("suite 0x{suite:04x}\n"));
                s.push_str(&format!(
                    "hash {}\n",
                    if *sha384 { "sha384" } else { "sha256" }
                ));
                s.push_str(&format!("identity {}\n", hex(identity)));
                s.push_str(&format!("psk {}\n", hex(psk)));
                s.push_str(&format!("lifetime {lifetime_secs}\n"));
                s.push_str(&format!("age_add {age_add}\n"));
                s.push_str(&format!("received_unix_ms {received_unix_ms}\n"));
            }
            Self::Tls12 {
                server,
                suite,
                session_id,
                main_secret,
                ems,
                created_unix_ms,
                ticket,
            } => {
                s.push_str("version 1.2\n");
                s.push_str(&format!("server {server}\n"));
                s.push_str(&format!("suite 0x{suite:04x}\n"));
                s.push_str(&format!("session_id {}\n", hex(session_id)));
                s.push_str(&format!("main_secret {}\n", hex(main_secret)));
                s.push_str(&format!("ems {}\n", u8::from(*ems)));
                s.push_str(&format!("created_unix_ms {created_unix_ms}\n"));
                if let Some(t) = ticket {
                    s.push_str(&format!("ticket {}\n", hex(t)));
                }
            }
        }
        s
    }

    /// Parses the text of a session file. Strict: the header, every key at most once, no unknown key, every value
    /// well formed, every required key present.
    ///
    /// # Errors
    ///
    /// A message naming the first problem.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        if lines.next() != Some("tlskit-session 1") {
            return Err("not a tlskit session file (first line must be `tlskit-session 1`)".into());
        }
        let mut kv: Vec<(&str, &str)> = Vec::new();
        for l in lines {
            if l.is_empty() {
                continue;
            }
            let (k, v) = l
                .split_once(' ')
                .ok_or_else(|| format!("malformed line `{l}`"))?;
            if kv.iter().any(|(k2, _)| *k2 == k) {
                return Err(format!("`{k}` given twice"));
            }
            kv.push((k, v));
        }
        let get = |k: &str| kv.iter().find(|(k2, _)| *k2 == k).map(|(_, v)| *v);
        let need = |k: &str| get(k).ok_or_else(|| format!("missing `{k}`"));
        let num = |k: &str| -> Result<u64, String> {
            need(k)?
                .parse::<u64>()
                .map_err(|_| format!("`{k}` is not a number"))
        };
        let bytes = |k: &str| -> Result<Vec<u8>, String> {
            unhex(need(k)?).ok_or_else(|| format!("`{k}` is not hex"))
        };
        let suite = {
            let v = need("suite")?;
            v.strip_prefix("0x")
                .and_then(|h| u16::from_str_radix(h, 16).ok())
                .ok_or("`suite` is not 0xNNNN")?
        };
        let server = need("server")?.to_owned();
        let allowed: &[&str];
        let out = match need("version")? {
            "1.3" => {
                allowed = &[
                    "version",
                    "server",
                    "suite",
                    "hash",
                    "identity",
                    "psk",
                    "lifetime",
                    "age_add",
                    "received_unix_ms",
                ];
                let sha384 = match need("hash")? {
                    "sha256" => false,
                    "sha384" => true,
                    _ => return Err("`hash` must be sha256 or sha384".into()),
                };
                let psk = bytes("psk")?;
                if psk.len() != if sha384 { 48 } else { 32 } {
                    return Err("`psk` length does not match `hash`".into());
                }
                let identity = bytes("identity")?;
                if identity.is_empty() || identity.len() > 0xffff {
                    return Err("`identity` must be 1 to 65535 octets".into());
                }
                Self::Tls13 {
                    server,
                    suite,
                    sha384,
                    identity,
                    psk,
                    lifetime_secs: u32::try_from(num("lifetime")?)
                        .map_err(|_| "`lifetime` too large")?,
                    age_add: u32::try_from(num("age_add")?).map_err(|_| "`age_add` too large")?,
                    received_unix_ms: num("received_unix_ms")?,
                }
            }
            "1.2" => {
                allowed = &[
                    "version",
                    "server",
                    "suite",
                    "session_id",
                    "main_secret",
                    "ems",
                    "created_unix_ms",
                    "ticket",
                ];
                let session_id = bytes("session_id")?;
                if session_id.len() > 32 {
                    return Err("`session_id` is longer than 32 octets".into());
                }
                let main_secret = bytes("main_secret")?;
                if main_secret.len() != 48 {
                    return Err("`main_secret` must be 48 octets".into());
                }
                let ems = match need("ems")? {
                    "1" => true,
                    "0" => false,
                    _ => return Err("`ems` must be 0 or 1".into()),
                };
                let ticket = match get("ticket") {
                    Some(t) => {
                        let t = unhex(t).ok_or("`ticket` is not hex")?;
                        if t.is_empty() || t.len() > 0xffff {
                            return Err("`ticket` must be 1 to 65535 octets".into());
                        }
                        Some(t)
                    }
                    None => None,
                };
                Self::Tls12 {
                    server,
                    suite,
                    session_id,
                    main_secret,
                    ems,
                    created_unix_ms: num("created_unix_ms")?,
                    ticket,
                }
            }
            _ => return Err("`version` must be 1.2 or 1.3".into()),
        };
        if let Some((k, _)) = kv.iter().find(|(k, _)| !allowed.contains(k)) {
            return Err(format!("unknown key `{k}`"));
        }
        Ok(out)
    }
}

/// Reads the session file; `Ok(None)` when the file does not exist.
///
/// # Errors
///
/// The file cannot be read, is larger than [`MAX_FILE`], or does not parse.
pub fn read(path: &Path) -> Result<Option<Stored>, String> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    if meta.len() > MAX_FILE {
        return Err(format!("{}: larger than {MAX_FILE} octets", path.display()));
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Stored::parse(&text)
        .map(Some)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Writes the session file (replacing it), mode 0600 where the platform has modes.
///
/// # Errors
///
/// The file cannot be written.
pub fn write(path: &Path, s: &Stored) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(s.to_text().as_bytes())?;
    f.flush()
}
