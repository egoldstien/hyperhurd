//! # pemkit-cli
//!
//! The library behind the `pemkit` command line (`docs/cli.md` in the repository). `main.rs` only wires the process's
//! standard streams to [`run`]; everything is here so that the tests can call it in process and sweep hostile inputs
//! under `catch_unwind`.
//!
//! Subcommands: `inspect`, `convert`, `decrypt`, `fingerprint` and `check`. Exit codes: [`EXIT_OK`] (0) success,
//! [`EXIT_REJECTED`] (1) the input was read and refused (malformed, wrong password, not encrypted, check failed),
//! [`EXIT_USAGE`] (2) a usage error, an I/O error, a refused destination or an internal error.
//!
//! Rules this package keeps: a password is never read from the command line; no message, error or panic text carries
//! input octets, a password or key material; key material is written only to a file named by `--output` (created
//! owner-only where the operating system allows it) or to a stdout that is not a terminal and was asked for with
//! `--output -`; input is capped (`--max-input`, default 16 MiB).

mod args;
mod check;
mod convert;
mod decrypt;
mod describe;
mod fingerprint;
mod input;
mod inspect;
mod io;

pub use io::{EXIT_OK, EXIT_REJECTED, EXIT_USAGE, Io};

use args::Command;
use io::CliError;
use std::ffi::OsString;

/// Run the command line `args` (without the program name) over the streams in `io`; the result is the exit code.
///
/// A failure is written to `io.stderr` as `pemkit: <message>`; the message is built from fixed text, the typed
/// errors of the libraries (which carry no input octets) and sanitised labels, never from file contents.
pub fn run(args: &[OsString], io: &mut Io<'_>) -> u8 {
    match dispatch(args, io) {
        Ok(()) => EXIT_OK,
        Err(e) => {
            let _ = io.err_line(&e.msg);
            e.code
        }
    }
}

fn dispatch(args: &[OsString], io: &mut Io<'_>) -> Result<(), CliError> {
    match args::parse(args)? {
        Command::Help => io.out_text(args::USAGE),
        Command::Version => io.out_text(&format!("pemkit {}\n", env!("CARGO_PKG_VERSION"))),
        Command::Inspect(c) => inspect::run(io, &c),
        Command::Check(c) => check::run(io, &c),
        Command::Fingerprint(c) => fingerprint::run(io, &c),
        Command::Convert(o) => convert::run(io, &o),
        Command::Decrypt(o) => decrypt::run(io, &o),
    }
}
