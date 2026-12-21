//! The `tlskit` command line as a library, so its parser, encoders and file formats are testable. The binary
//! (`src/main.rs`) only calls [`run`]. `docs/notes/cli.md` has the design; `docs/usage.md` the examples.

// A command-line front end: long commands, small integers cast for display, and `Out` passed around by reference are
// deliberate; the pedantic lints below are about library API style and add noise here.
#![allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::trivially_copy_pass_by_ref,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::missing_errors_doc,
    clippy::needless_pass_by_value,
    clippy::struct_excessive_bools,
    clippy::too_many_arguments,
    clippy::format_push_string,
    clippy::assigning_clones,
    clippy::match_same_arms
)]

pub mod args;
pub mod certs;
pub mod common;
pub mod connect;
pub mod dtls_cmd;
pub mod hello;
pub mod inspect;
pub mod json;
pub mod keylog;
pub mod listen;
pub mod names;
pub mod out;
pub mod probe;
pub mod session;
pub mod trust;

use args::{Parsed, Spec, help_text, parse};
use out::exit;

const TOP_HELP: &str = "tlskit: a TLS and DTLS command line built on the first-party tlskit library.

Usage: tlskit <command> [flags]

Commands:
  connect HOST:PORT      TLS client: handshake report on stderr, data on stdin/stdout
  listen PORT            TLS test-peer server (lab use only; `serve` is the same command)
  dtls connect HOST:PORT DTLS 1.2 client over UDP
  dtls listen PORT       DTLS 1.2 test-peer server (lab use only)
  probe HOST:PORT        which versions, suites, groups and signature schemes a server accepts
  inspect FILE|-         decode a captured TLS or DTLS byte stream
  cert FILE              show a certificate (display only) and its fingerprints

Every command takes long flags only (`--flag value` or `--flag=value`) and `--help`; `tlskit help <command>` prints the same.
Exit codes: 0 ok, 1 handshake or peer failure, 2 usage, 3 trust failure, 4 I/O or timeout, 5 closed without close_notify.
Trust: no trust store exists yet; pin a server with --pin, or use --insecure in a lab.
";

fn usage(msg: &str) -> i32 {
    eprintln!("tlskit: {msg}\n(see `tlskit --help`)");
    exit::USAGE
}

/// Worked examples shown after the flags of `help <command>` and `<command> --help`.
fn examples(name: &str) -> &'static [&'static str] {
    match name {
        "connect" => &[
            "tlskit connect example.org:443 --pin spki-sha256:<hex>",
            "tlskit connect 10.0.0.5:4433 --insecure --send 'GET / HTTP/1.0\\r\\n\\r\\n'",
            "tlskit connect lab:4433 --pin sha256:<hex> --json",
            "tlskit connect lab:4433 --pin sha256:<hex> --cert client.pem --key client.key",
        ],
        "listen" => &[
            "tlskit listen 4433 --cert chain.pem --key key.pem --reply hello",
            "tlskit serve 4433 --cert chain.pem --key key.pem --once --json",
        ],
        "probe" => &[
            "tlskit probe lab:4433",
            "tlskit probe lab:4433 --json --concurrency 4",
        ],
        "inspect" => &[
            "tlskit inspect capture.hex",
            "tlskit inspect datagrams.bin --dtls",
        ],
        "cert" => &["tlskit cert chain.pem", "tlskit cert server.der --json"],
        "dtls connect" => &["tlskit dtls connect lab:4444 --insecure --mtu 600 --send ping"],
        "dtls listen" => &["tlskit dtls listen 4444 --cert chain.pem --key key.pem --mtu 600"],
        _ => &[],
    }
}

/// The exit codes of one command, as shown by its help (`docs/cli.md` has the same table).
fn exit_codes(name: &str) -> &'static str {
    match name {
        "connect" | "dtls connect" => {
            "0 ok, 1 handshake or peer failure, 2 usage, 3 trust failure, 4 I/O error or timeout, 5 the peer ended the transport without close_notify."
        }
        "listen" | "dtls listen" => {
            "0 served (with --once: the connection succeeded), 1 the connection failed (with --once), 2 usage, 4 cannot bind or I/O error."
        }
        "probe" => {
            "0 some handshake succeeded, 1 none did, 2 usage, 4 the server cannot be reached."
        }
        "inspect" => {
            "0 ok, 1 the input could not be decoded, 2 usage, 4 the input could not be read."
        }
        _ => "0 ok, 1 the input is not a certificate, 2 usage, 4 the input could not be read.",
    }
}

/// The text of `<command> --help`: the usage and the flags, then the exit codes and the examples.
fn full_help(spec: &Spec) -> String {
    let mut s = help_text(spec);
    s.push_str("\nExit codes: ");
    s.push_str(exit_codes(spec.name));
    s.push('\n');
    let ex = examples(spec.name);
    if !ex.is_empty() {
        s.push_str("\nExamples:\n");
        for l in ex {
            s.push_str("  ");
            s.push_str(l);
            s.push('\n');
        }
    }
    s
}

/// `tlskit help [command]`.
fn help_for(words: &[String]) -> i32 {
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let spec = match words.as_slice() {
        [] | ["dtls"] => {
            print!("{TOP_HELP}");
            return exit::OK;
        }
        ["connect"] => connect::spec(),
        ["listen" | "serve"] => listen::spec(),
        ["probe"] => probe::spec(),
        ["inspect"] => inspect::spec(),
        ["cert"] => inspect::cert_spec(),
        ["dtls", "connect"] => dtls_cmd::connect_spec(),
        ["dtls", "listen"] => dtls_cmd::listen_spec(),
        other => return usage(&format!("`help {}` is not a command", other.join(" "))),
    };
    print!("{}", full_help(&spec));
    exit::OK
}

fn with_spec(spec: &Spec, rest: &[String], f: impl FnOnce(&args::Args) -> i32) -> i32 {
    match parse(spec, rest) {
        Ok(Parsed::Help) => {
            print!("{}", full_help(spec));
            exit::OK
        }
        Ok(Parsed::Args(a)) => f(&a),
        Err(e) => {
            eprintln!("tlskit {}: {e}", spec.name);
            // `--json` runs still get a machine-readable line for a usage error.
            if rest.iter().any(|a| a == "--json") {
                println!(
                    "{}",
                    json::Json::obj(vec![
                        ("event", json::Json::str("result")),
                        ("outcome", json::Json::str("usage")),
                        ("exit_code", json::Json::UInt(2)),
                        ("error", json::Json::str(e.0)),
                    ])
                    .encode()
                );
            }
            exit::USAGE
        }
    }
}

/// Runs the tool on `argv` (without the program name) and returns the exit code.
#[must_use]
pub fn run(argv: &[String]) -> i32 {
    let Some(cmd) = argv.first() else {
        return usage("no command given");
    };
    let rest = &argv[1..];
    match cmd.as_str() {
        "help" => help_for(rest),
        "--help" | "-h" => {
            print!("{TOP_HELP}");
            exit::OK
        }
        "--version" | "version" => {
            println!("tlskit {}", env!("CARGO_PKG_VERSION"));
            exit::OK
        }
        "connect" => with_spec(&connect::spec(), rest, connect::run),
        "listen" | "serve" => with_spec(&listen::spec(), rest, listen::run),
        "probe" => with_spec(&probe::spec(), rest, probe::run),
        "inspect" => with_spec(&inspect::spec(), rest, inspect::run),
        "cert" => with_spec(&inspect::cert_spec(), rest, inspect::run_cert),
        "dtls" => match rest.first().map(String::as_str) {
            Some("connect") => {
                with_spec(&dtls_cmd::connect_spec(), &rest[1..], dtls_cmd::run_connect)
            }
            Some("listen") => with_spec(&dtls_cmd::listen_spec(), &rest[1..], dtls_cmd::run_listen),
            Some("--help") => {
                print!("{TOP_HELP}");
                exit::OK
            }
            Some(o) => usage(&format!(
                "`dtls {o}` is not a command (dtls connect, dtls listen)"
            )),
            None => usage("`dtls` needs `connect` or `listen`"),
        },
        other => usage(&format!("unknown command `{other}`")),
    }
}
