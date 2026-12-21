//! Where the CLI writes: human text on stderr, data on stdout, and in `--json` mode one JSON object per line on stdout.
//! Writes never panic (a closed pipe is ignored).

use std::io::Write;

use crate::json::Json;

/// Output settings of one run.
#[derive(Clone, Copy, Debug, Default)]
pub struct Out {
    /// `--json`: events and the final report as JSON lines on stdout; the human report is not printed.
    pub json: bool,
    /// `--quiet`: no human report (warnings and errors are still printed).
    pub quiet: bool,
}

impl Out {
    /// A line of the human report (stderr), unless `--json` or `--quiet`.
    pub fn info(&self, line: &str) {
        if !self.json && !self.quiet {
            let _ = writeln!(std::io::stderr(), "{line}");
        }
    }

    /// A line on stderr whatever `--quiet` and `--json` say (the fingerprints `--insecure` always shows).
    pub fn always(&self, line: &str) {
        let _ = writeln!(std::io::stderr(), "{line}");
    }

    /// A loud warning: always on stderr, and an event in `--json` mode.
    pub fn warn(&self, message: &str) {
        let _ = writeln!(std::io::stderr(), "WARNING: {message}");
        self.event(&Json::obj(vec![
            ("event", Json::str("warning")),
            ("message", Json::str(message)),
        ]));
    }

    /// An error message on stderr (in `--json` mode it is in the final report instead).
    pub fn error(&self, message: &str) {
        if !self.json {
            let _ = writeln!(std::io::stderr(), "tlskit: {message}");
        }
    }

    /// One JSON line on stdout, in `--json` mode only.
    pub fn event(&self, j: &Json) {
        if self.json {
            let mut o = std::io::stdout().lock();
            let _ = writeln!(o, "{}", j.encode());
            let _ = o.flush();
        }
    }

    /// Raw data on stdout (not in `--json` mode, where only its size is reported).
    pub fn data(&self, bytes: &[u8]) {
        if !self.json {
            let mut o = std::io::stdout().lock();
            let _ = o.write_all(bytes);
            let _ = o.flush();
        }
    }
}

/// Exit codes of the tool (`docs/notes/cli.md`).
pub mod exit {
    /// Success.
    pub const OK: i32 = 0;
    /// Handshake or peer failure (a fatal alert, a protocol error).
    pub const FAILURE: i32 = 1;
    /// Usage error.
    pub const USAGE: i32 = 2;
    /// The server was not trusted.
    pub const TRUST: i32 = 3;
    /// I/O error or timeout.
    pub const IO: i32 = 4;
    /// The peer closed the transport without `close_notify`.
    pub const TRUNCATED: i32 = 5;
}
