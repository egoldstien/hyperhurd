//! The `berkit` command line, as a library so the tests can run it on hostile input without a process.
//!
//! Subcommands: `dump`, `der-check`, `oid`, `hex`, `unhex`. Exit codes: 0 success, 1 invalid input (an
//! encoding that breaks a rule, a limit reached, an unreadable file), 2 usage error. Results go to the output
//! stream, diagnostics to the error stream.

mod args;
mod dump;
mod input;
mod names;
mod oidcmd;
mod tree;

use args::{Parsed, Spec, parse};
use berkit::tlv::Limits;
use berkit::{Error, Mode};
use std::io::{Read, Write};
use tree::Stop;

/// Success.
pub const EXIT_OK: i32 = 0;
/// The input is invalid, over a limit, or unreadable.
pub const EXIT_INVALID: i32 = 1;
/// The command line is wrong.
pub const EXIT_USAGE: i32 = 2;

const DEFAULT_MAX_INPUT: u64 = 16 * 1024 * 1024;
const DEFAULT_MAX_DEPTH: u64 = 64;
const DEFAULT_MAX_ELEMENTS: u64 = 100_000;
const DEFAULT_MAX_OUTPUT: u64 = 1024 * 1024;

const USAGE: &str = "\
usage: berkit <command> [options] [FILE|-]

commands:
  dump [--mode ber|der] [--max-depth N] [--max-elements N] [--max-output N]
       [--offsets] [--hex | --pem] [--max-input N] [FILE|-]
        print the tree of tags, lengths and values
  der-check [--max-depth N] [--max-elements N] [--hex | --pem] [--max-input N] [FILE|-]
        say whether the input is one valid DER value
  oid [--tlv] <dotted|name>      encode an OBJECT IDENTIFIER (contents octets in hex)
  oid --decode <hex>             decode contents octets to dotted decimal
  hex [--max-input N] [FILE|-]   print the input as hex
  unhex [--max-input N] [FILE|-] write the octets of hex text
  help                           this text

FILE - or no FILE is standard input. Input over 16 MiB is refused unless --max-input says otherwise.
exit codes: 0 ok, 1 invalid input or limit reached, 2 usage error";

enum Fail {
    Usage(String),
    Invalid(String),
}

impl From<String> for Fail {
    fn from(s: String) -> Self {
        Fail::Invalid(s)
    }
}

/// Run the command line `args` (without the program name). Returns the exit code.
pub fn run(
    args: &[String],
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let Some((cmd, rest)) = args.split_first() else {
        let _ = writeln!(stderr, "berkit: no command\n{USAGE}");
        return EXIT_USAGE;
    };
    let result = match cmd.as_str() {
        "help" | "--help" | "-h" => {
            let _ = writeln!(stdout, "{USAGE}");
            return EXIT_OK;
        }
        "--version" | "version" => {
            let _ = writeln!(stdout, "berkit {}", env!("CARGO_PKG_VERSION"));
            return EXIT_OK;
        }
        "dump" => cmd_dump(rest, stdin, stdout, stderr),
        "der-check" => cmd_der_check(rest, stdin, stdout, stderr),
        "oid" => oidcmd::run(rest, stdout),
        "hex" => cmd_hex(rest, stdin, stdout),
        "unhex" => cmd_unhex(rest, stdin, stdout),
        other => Err(Fail::Usage(format!("unknown command {other:?}"))),
    };
    match result {
        Ok(code) => code,
        Err(Fail::Usage(m)) => {
            let _ = writeln!(stderr, "berkit: {m}\ntry 'berkit help'");
            EXIT_USAGE
        }
        Err(Fail::Invalid(m)) => {
            let _ = writeln!(stderr, "berkit: {m}");
            EXIT_INVALID
        }
    }
}

const INPUT_OPTS: &[Spec] = &[("hex", false), ("pem", false), ("max-input", true)];

fn spec(extra: &[Spec]) -> Vec<Spec> {
    let mut v = INPUT_OPTS.to_vec();
    v.extend_from_slice(extra);
    v
}

fn parse_cmd(args: &[String], extra: &[Spec]) -> Result<Parsed, Fail> {
    let mut all = spec(extra);
    all.push(("help", false));
    parse(args, &all).map_err(Fail::Usage)
}

fn load(p: &Parsed, stdin: &mut dyn Read) -> Result<Vec<u8>, Fail> {
    if p.operands.len() > 1 {
        return Err(Fail::Usage("at most one FILE".to_string()));
    }
    if p.flag("hex") && p.flag("pem") {
        return Err(Fail::Usage(
            "--hex and --pem exclude each other".to_string(),
        ));
    }
    let enc = if p.flag("hex") {
        input::Encoding::Hex
    } else if p.flag("pem") {
        input::Encoding::Pem
    } else {
        input::Encoding::Binary
    };
    let max = p
        .number("max-input", DEFAULT_MAX_INPUT)
        .map_err(Fail::Usage)?;
    let raw = input::read_bounded(p.operands.first().map(String::as_str), stdin, max)?;
    Ok(input::decode(raw, enc)?)
}

fn limits(p: &Parsed) -> Result<Limits, Fail> {
    let depth = p
        .number("max-depth", DEFAULT_MAX_DEPTH)
        .map_err(Fail::Usage)?;
    if depth == 0 {
        return Err(Fail::Usage("--max-depth must be at least 1".to_string()));
    }
    Ok(Limits {
        max_depth: usize::try_from(depth).unwrap_or(usize::MAX),
        ..Limits::DEFAULT
    })
}

fn size(p: &Parsed, name: &str, default: u64) -> Result<usize, Fail> {
    let n = p.number(name, default).map_err(Fail::Usage)?;
    Ok(usize::try_from(n).unwrap_or(usize::MAX))
}

fn report_error(stderr: &mut dyn Write, what: &str, e: &Error, input_len: usize) {
    let offset = e.offset.min(input_len);
    let _ = writeln!(
        stderr,
        "berkit: invalid {what}: {} at octet {offset} ({})",
        e.class.name(),
        names::clause(e.class)
    );
}

fn cmd_dump(
    args: &[String],
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<i32, Fail> {
    let p = parse_cmd(
        args,
        &[
            ("mode", true),
            ("max-depth", true),
            ("max-elements", true),
            ("max-output", true),
            ("offsets", false),
        ],
    )?;
    if p.flag("help") {
        let _ = writeln!(stdout, "{USAGE}");
        return Ok(EXIT_OK);
    }
    let mode = match p.value("mode") {
        None | Some("ber") => Mode::Ber,
        Some("der") => Mode::Der,
        Some(m) => return Err(Fail::Usage(format!("--mode is ber or der, not {m:?}"))),
    };
    let opts = dump::Opts {
        mode,
        limits: limits(&p)?,
        max_elements: size(&p, "max-elements", DEFAULT_MAX_ELEMENTS)?,
        max_output: size(&p, "max-output", DEFAULT_MAX_OUTPUT)?,
        offsets: p.flag("offsets"),
    };
    let data = load(&p, stdin)?;
    let report = dump::dump(&data, &opts, stdout);
    let what = if mode.is_der() { "DER" } else { "BER" };
    let mut code = EXIT_OK;
    match report.stop {
        None => {}
        Some(Stop::Invalid(e)) => {
            report_error(stderr, what, &e, data.len());
            code = EXIT_INVALID;
        }
        Some(Stop::Limit(m)) => {
            let _ = writeln!(stderr, "berkit: stopped: {m}");
            code = EXIT_INVALID;
        }
        Some(Stop::Io(e)) => {
            let _ = writeln!(stderr, "berkit: cannot write output: {e}");
            code = EXIT_INVALID;
        }
    }
    if report.bad_nodes > 0 {
        let _ = writeln!(
            stderr,
            "berkit: {} element(s) break a {what} rule (marked !!)",
            report.bad_nodes
        );
        code = EXIT_INVALID;
    }
    Ok(code)
}

fn cmd_der_check(
    args: &[String],
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<i32, Fail> {
    let p = parse_cmd(args, &[("max-depth", true), ("max-elements", true)])?;
    if p.flag("help") {
        let _ = writeln!(stdout, "{USAGE}");
        return Ok(EXIT_OK);
    }
    let lim = limits(&p)?;
    let max_elements = size(&p, "max-elements", DEFAULT_MAX_ELEMENTS)?;
    let data = load(&p, stdin)?;
    let mut count = 0usize;
    let mut visit = |t: &berkit::tlv::Tlv<'_>, _depth: usize, base: usize| -> Result<(), Stop> {
        if count >= max_elements {
            return Err(Stop::Limit(format!(
                "element limit of {max_elements} reached (--max-elements)"
            )));
        }
        count += 1;
        match tree::node_problem(t, Mode::Der) {
            Some(e) => Err(Stop::Invalid(tree::shift(e, base))),
            None => Ok(()),
        }
    };
    let visit: &mut tree::Visit<'_, '_> = &mut visit;
    match tree::walk(&data, Mode::Der, &lim, false, visit) {
        Ok(()) => {
            let _ = writeln!(
                stdout,
                "ok: valid DER, {count} element(s); not checked: SET and SET OF order, DEFAULT values, \
                 and the contents of OCTET STRING and BIT STRING (they need a schema)"
            );
            Ok(EXIT_OK)
        }
        Err(Stop::Invalid(e)) => {
            report_error(stderr, "DER", &e, data.len());
            Ok(EXIT_INVALID)
        }
        Err(Stop::Limit(m)) => {
            let _ = writeln!(stderr, "berkit: stopped: {m}");
            Ok(EXIT_INVALID)
        }
        Err(Stop::Io(e)) => Err(Fail::Invalid(format!("write error: {e}"))),
    }
}

fn cmd_hex(args: &[String], stdin: &mut dyn Read, stdout: &mut dyn Write) -> Result<i32, Fail> {
    let p = parse(args, &[("max-input", true)]).map_err(Fail::Usage)?;
    if p.operands.len() > 1 {
        return Err(Fail::Usage("at most one FILE".to_string()));
    }
    let max = p
        .number("max-input", DEFAULT_MAX_INPUT)
        .map_err(Fail::Usage)?;
    let raw = input::read_bounded(p.operands.first().map(String::as_str), stdin, max)?;
    writeln!(stdout, "{}", input::hex(&raw))
        .map_err(|e| Fail::Invalid(format!("write error: {e}")))?;
    Ok(EXIT_OK)
}

fn cmd_unhex(args: &[String], stdin: &mut dyn Read, stdout: &mut dyn Write) -> Result<i32, Fail> {
    let p = parse(args, &[("max-input", true)]).map_err(Fail::Usage)?;
    if p.operands.len() > 1 {
        return Err(Fail::Usage("at most one FILE".to_string()));
    }
    let max = p
        .number("max-input", DEFAULT_MAX_INPUT)
        .map_err(Fail::Usage)?;
    let raw = input::read_bounded(p.operands.first().map(String::as_str), stdin, max)?;
    let bytes = input::unhex(&raw)?;
    stdout
        .write_all(&bytes)
        .map_err(|e| Fail::Invalid(format!("write error: {e}")))?;
    Ok(EXIT_OK)
}
