//! The command line of `x509kit`: `dump`, `lint`, `crl` and `names`, over PEM or DER input.
//!
//! The binary is a thin shell around [`run`], which takes its arguments, input and output streams as values so a
//! test can drive it without a process. Everything it prints is display only: it reads public data, decides no
//! trust and refuses an input holding a private key without decoding it (`docs/cli.md`).
//!
//! Exit status: 0 success; 1 a MUST finding (`lint`) or an input that was refused or unreadable; 2 a usage error;
//! 70 an internal error caught at the top of the binary.

use std::io::{Read, Write};

use pemkit::Label;

pub mod args;
pub mod crlcmd;
pub mod dump;
pub mod exts;
pub mod input;
pub mod lintcmd;
pub mod namescmd;
pub mod out;
pub mod render;

use args::{Command, Opts, Parsed};
use out::Out;

/// Exit status of a run that succeeded.
pub const EXIT_OK: i32 = 0;
/// Exit status of a MUST finding, or of an input that was refused or unreadable.
pub const EXIT_FAILED: i32 = 1;
/// Exit status of a usage error.
pub const EXIT_USAGE: i32 = 2;
/// Exit status of a caught internal error.
pub const EXIT_INTERNAL: i32 = 70;

fn say(stream: &mut dyn Write, text: &str) -> bool {
    stream.write_all(text.as_bytes()).is_ok()
}

/// Run the command line `args` (without the program name) and return the exit status.
pub fn run(
    args: &[String],
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let opts = match args::parse(args) {
        Ok(Parsed::Help) => {
            return if say(stdout, args::USAGE) {
                EXIT_OK
            } else {
                EXIT_FAILED
            };
        }
        Ok(Parsed::Version) => {
            let text = format!("x509kit {}\n", env!("CARGO_PKG_VERSION"));
            return if say(stdout, &text) {
                EXIT_OK
            } else {
                EXIT_FAILED
            };
        }
        Ok(Parsed::Run(opts)) => *opts,
        Err(e) => {
            let _ = say(stderr, &format!("x509kit: {}\ntry `x509kit --help`\n", e.0));
            return EXIT_USAGE;
        }
    };
    let raw = match input::read_source(opts.file.as_deref(), stdin) {
        Ok(raw) => raw,
        Err(e) => {
            let _ = say(stderr, &format!("x509kit: {e}\n"));
            return EXIT_FAILED;
        }
    };
    let (want, what) = match opts.command {
        Command::Crl => (Label::X509Crl, "X509 CRL block"),
        _ => (Label::Certificate, "CERTIFICATE block"),
    };
    let objects = match input::objects(&raw, opts.format, want, what) {
        Ok(o) => o,
        Err(e) => {
            let _ = say(stderr, &format!("x509kit: {e}\n"));
            return EXIT_FAILED;
        }
    };
    for note in &objects.notes {
        let _ = say(stderr, &format!("x509kit: {note}\n"));
    }
    let (text, status) = match opts.command {
        Command::Dump | Command::Names => display(&opts, &objects.items, stderr),
        Command::Lint => lint(&opts, &objects.items, stderr),
        Command::Crl => crl(&opts, &objects.items, stderr),
    };
    if say(stdout, &text) {
        status
    } else {
        EXIT_FAILED
    }
}

fn refused(stderr: &mut dyn Write, index: usize, e: &x509kit::Error) {
    let _ = say(stderr, &format!("x509kit: object {index}: {e}\n"));
}

fn display(opts: &Opts, items: &[Vec<u8>], stderr: &mut dyn Write) -> (String, i32) {
    let mut out = Out::new();
    let mut status = EXIT_OK;
    for (i, der) in items.iter().enumerate() {
        let index = i + 1;
        match x509kit::read_with(der, &opts.policy) {
            Ok(cert) => {
                if index > 1 {
                    out.line(0, "");
                }
                out.line(0, &format!("Certificate {index} of {}:", items.len()));
                if opts.command == Command::Dump {
                    dump::certificate(&mut out, &cert, &opts.policy, opts.teletex);
                } else {
                    namescmd::names(&mut out, &cert, &opts.policy, opts.teletex);
                }
            }
            Err(e) => {
                refused(stderr, index, &e);
                status = EXIT_FAILED;
            }
        }
    }
    (out.finish(), status)
}

fn lint(opts: &Opts, items: &[Vec<u8>], stderr: &mut dyn Write) -> (String, i32) {
    let mut status = EXIT_OK;
    let mut texts = Vec::new();
    for (i, der) in items.iter().enumerate() {
        let index = i + 1;
        match x509kit::read_with(der, &opts.policy) {
            Ok(cert) => {
                let report = lintcmd::report(&cert, &opts.policy, &opts.waive);
                if report.musts() > 0 {
                    status = EXIT_FAILED;
                }
                texts.push(if opts.json {
                    lintcmd::json(index, &report)
                } else {
                    lintcmd::text(index, items.len(), &report)
                });
            }
            Err(e) => {
                refused(stderr, index, &e);
                status = EXIT_FAILED;
            }
        }
    }
    let text = if opts.json {
        format!("[{}]\n", texts.join(","))
    } else {
        texts.concat()
    };
    (text, status)
}

fn crl(opts: &Opts, items: &[Vec<u8>], stderr: &mut dyn Write) -> (String, i32) {
    let mut out = Out::new();
    let mut status = EXIT_OK;
    for (i, der) in items.iter().enumerate() {
        let index = i + 1;
        match x509kit::crl::read_crl_with(der, &opts.policy) {
            Ok(list) => {
                if index > 1 {
                    out.line(0, "");
                }
                out.line(
                    0,
                    &format!("Certificate Revocation List {index} of {}:", items.len()),
                );
                crlcmd::crl(&mut out, &list, &opts.policy, opts.teletex);
            }
            Err(e) => {
                refused(stderr, index, &e);
                status = EXIT_FAILED;
            }
        }
    }
    (out.finish(), status)
}
