//! Streams, bounded reading, and the one place output is written (the secret-output rules live here).

use pemkit::zeroize::zeroize_vec;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};

/// Exit code 0: success.
pub const EXIT_OK: u8 = 0;
/// Exit code 1: the input was read and refused (malformed, unsupported, wrong password, not encrypted, a failed check).
pub const EXIT_REJECTED: u8 = 1;
/// Exit code 2: a usage error, an I/O error, a refused destination (a terminal, an existing file) or an internal error.
pub const EXIT_USAGE: u8 = 2;

/// The streams a run reads and writes. `stdout_is_terminal` is told by the caller (the binary asks the operating
/// system), so a test can exercise the terminal rules.
pub struct Io<'a> {
    /// Standard input.
    pub stdin: &'a mut dyn Read,
    /// Standard output.
    pub stdout: &'a mut dyn Write,
    /// Standard error.
    pub stderr: &'a mut dyn Write,
    /// Whether `stdout` is an interactive terminal.
    pub stdout_is_terminal: bool,
}

impl Io<'_> {
    pub(crate) fn out_text(&mut self, text: &str) -> Result<(), CliError> {
        self.stdout
            .write_all(text.as_bytes())
            .map_err(|_| CliError::usage("cannot write to standard output"))
    }

    pub(crate) fn err_line(&mut self, text: &str) -> std::io::Result<()> {
        writeln!(self.stderr, "pemkit: {text}")
    }
}

/// A failure with its exit code. The message never carries input octets.
#[derive(Debug)]
pub(crate) struct CliError {
    pub code: u8,
    pub msg: String,
}

impl CliError {
    /// The input was read and refused (exit 1).
    pub(crate) fn rejected(msg: impl Into<String>) -> Self {
        Self {
            code: EXIT_REJECTED,
            msg: msg.into(),
        }
    }

    /// A usage, I/O or destination error (exit 2).
    pub(crate) fn usage(msg: impl Into<String>) -> Self {
        Self {
            code: EXIT_USAGE,
            msg: msg.into(),
        }
    }
}

/// Text from an untrusted source made safe to print: printable ASCII only, at most 64 characters.
pub(crate) fn printable(s: &str) -> String {
    let mut out: String = s
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect();
    if s.chars().count() > 64 {
        out.push_str("...");
    }
    out
}

/// A byte buffer wiped when dropped (best effort: growth while reading can leave earlier copies behind).
pub(crate) struct Buf(pub Vec<u8>);

impl Drop for Buf {
    fn drop(&mut self) {
        zeroize_vec(&mut self.0);
    }
}

/// Read at most `max` octets from `r`; one more octet than that is an error, so an endless stream is bounded.
pub(crate) fn read_capped(r: &mut dyn Read, max: u64, hint: u64) -> Result<Buf, CliError> {
    let cap = usize::try_from(hint.min(max).saturating_add(1)).unwrap_or(0);
    let mut buf = Buf(Vec::with_capacity(cap.min(1 << 20)));
    let mut limited = r.take(max.saturating_add(1));
    limited
        .read_to_end(&mut buf.0)
        .map_err(|e| CliError::usage(format!("cannot read the input: {}", e.kind())))?;
    if buf.0.len() as u64 > max {
        return Err(CliError::rejected(format!(
            "the input is larger than {max} octets (see --max-input)"
        )));
    }
    Ok(buf)
}

/// The input named by `file` (`None` and `-` are standard input), capped at `max` octets.
pub(crate) fn read_input(io: &mut Io<'_>, file: Option<&str>, max: u64) -> Result<Buf, CliError> {
    match file {
        None | Some("-") => read_capped(io.stdin, max, 0),
        Some(path) => {
            let mut f = File::open(path).map_err(|e| {
                CliError::usage(format!("cannot open {}: {}", printable(path), e.kind()))
            })?;
            let hint = f.metadata().map_or(0, |m| m.len());
            read_capped(&mut f, max, hint)
        }
    }
}

/// Create `path` for writing, refusing to overwrite; owner-only (mode 0600) where the platform has modes.
fn create_private(path: &str) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

/// Write `bytes` (wiped by the caller's owner afterwards) to the destination.
///
/// `output` is `None` (standard output), `Some("-")` (standard output, asked for) or a file. `secret` output (key
/// material) needs an explicit destination and is never written to a terminal; `binary` output is not written to a
/// terminal either. A file is created with `create_new` (an existing file is refused) and, on Unix, mode 0600; on
/// other platforms it gets the directory's default permissions (`docs/cli.md`). A partly written file is removed.
pub(crate) fn write_output(
    io: &mut Io<'_>,
    output: Option<&str>,
    secret: bool,
    binary: bool,
    bytes: &[u8],
) -> Result<(), CliError> {
    match output {
        None | Some("-") => {
            if secret && output.is_none() {
                return Err(CliError::usage(
                    "key material is written only where --output says (a FILE, or - for a redirected standard output)",
                ));
            }
            if (secret || binary) && io.stdout_is_terminal {
                return Err(CliError::usage(
                    "refusing to write key material or binary data to a terminal; use --output FILE",
                ));
            }
            io.stdout
                .write_all(bytes)
                .map_err(|_| CliError::usage("cannot write to standard output"))
        }
        Some(path) => {
            let mut f = create_private(path).map_err(|e| {
                CliError::usage(format!("cannot create {}: {}", printable(path), e.kind()))
            })?;
            let done = f.write_all(bytes).and_then(|()| f.flush());
            drop(f);
            if done.is_err() {
                let _ = std::fs::remove_file(path);
                return Err(CliError::usage(format!("cannot write {}", printable(path))));
            }
            Ok(())
        }
    }
}
