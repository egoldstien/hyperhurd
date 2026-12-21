//! Hand-rolled argument parsing. No option takes a password value: see [`split`].

use crate::io::{CliError, printable};
use std::ffi::OsString;

pub(crate) const DEFAULT_MAX_INPUT: u64 = 16 * 1024 * 1024;
const HARD_MAX_INPUT: u64 = 1 << 30;

pub(crate) const USAGE: &str = "\
usage: pemkit <command> [options] [FILE|-]

commands:
  inspect      list every PEM block: label, size, and for keys the algorithm and curve or modulus size
  convert      --to der|pem|pkcs8 [--label LABEL] [--index N] [--output DEST]
  decrypt      (--password-env VAR | --password-file FILE | --password-stdin) --output DEST
               [--max-iterations N]: decrypt an encrypted private key to a PKCS #8 PEM
  fingerprint  SHA-256 of the DER SubjectPublicKeyInfo of every key block
  check        validate the structure; the exit code is the answer
  help, --help, --version

FILE is read as PEM or DER; no FILE or - is standard input. Every command takes --max-input BYTES (default 16777216).
--output DEST is a file (created owner-only, never overwritten) or - for a redirected standard output.
Passwords are never accepted on the command line.

exit codes: 0 success; 1 the input was refused (malformed, wrong password, check failed); 2 usage or I/O error,
a refused destination, or an internal error
";

/// The options common to every command.
#[derive(Debug)]
pub(crate) struct Common {
    pub file: Option<String>,
    pub max_input: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum To {
    Der,
    Pem,
    Pkcs8,
}

#[derive(Debug)]
pub(crate) struct ConvertOpts {
    pub common: Common,
    pub to: To,
    pub label: Option<String>,
    pub index: Option<usize>,
    pub output: Option<String>,
}

/// Where the password comes from: never the command line.
#[derive(Debug)]
pub(crate) enum PwSource {
    Env(String),
    File(String),
    Stdin,
}

#[derive(Debug)]
pub(crate) struct DecryptOpts {
    pub common: Common,
    pub source: PwSource,
    pub output: String,
    pub max_iterations: Option<u32>,
}

#[derive(Debug)]
pub(crate) enum Command {
    Help,
    Version,
    Inspect(Common),
    Check(Common),
    Fingerprint(Common),
    Convert(ConvertOpts),
    Decrypt(DecryptOpts),
}

struct Split {
    values: Vec<(String, String)>,
    flags: Vec<String>,
    positional: Vec<String>,
}

impl Split {
    fn value(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }
}

const PASSWORD_REFUSAL: &str = "passwords are never accepted on the command line; use --password-env VAR, --password-file FILE or --password-stdin";

/// Split `args` into options and positionals. `valued` options take a value (`--name VALUE` or `--name=VALUE`),
/// `flags` take none. **Any other option whose name starts with `--pass` (or is `-p`) is refused with a fixed message
/// that does not echo the argument**, so a password typed by mistake is not copied into an error. Other unknown
/// options are echoed up to the first `=`.
// The short names are the loop state of a small scanner.
#[allow(clippy::many_single_char_names)]
fn split(args: &[String], valued: &[&str], flags: &[&str]) -> Result<Split, CliError> {
    let mut s = Split {
        values: Vec::new(),
        flags: Vec::new(),
        positional: Vec::new(),
    };
    let mut i = 0;
    let mut only_positional = false;
    while i < args.len() {
        let a = &args[i];
        i += 1;
        if only_positional || a == "-" || !a.starts_with('-') {
            s.positional.push(a.clone());
            continue;
        }
        if a == "--" {
            only_positional = true;
            continue;
        }
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (a.as_str(), None),
        };
        if valued.contains(&name) {
            let v = if let Some(v) = inline {
                v.to_owned()
            } else if let Some(v) = args.get(i) {
                i += 1;
                v.clone()
            } else {
                return Err(CliError::usage(format!("option {name} needs a value")));
            };
            if s.value(name).is_some() {
                return Err(CliError::usage(format!("option {name} is given twice")));
            }
            s.values.push((name.to_owned(), v));
        } else if flags.contains(&name) {
            if inline.is_some() {
                return Err(CliError::usage(format!("option {name} takes no value")));
            }
            s.flags.push(name.to_owned());
        } else if name.starts_with("--pass") || name == "-p" {
            return Err(CliError::usage(PASSWORD_REFUSAL));
        } else {
            return Err(CliError::usage(format!(
                "unknown option {}",
                printable(name)
            )));
        }
    }
    Ok(s)
}

fn common(s: &Split) -> Result<Common, CliError> {
    let max_input = match s.value("--max-input") {
        None => DEFAULT_MAX_INPUT,
        Some(v) => match v.parse::<u64>() {
            Ok(n) if (1..=HARD_MAX_INPUT).contains(&n) && v.bytes().all(|b| b.is_ascii_digit()) => {
                n
            }
            _ => {
                return Err(CliError::usage(format!(
                    "--max-input needs a number of octets from 1 to {HARD_MAX_INPUT}"
                )));
            }
        },
    };
    let file = match s.positional.as_slice() {
        [] => None,
        [f] => Some(f.clone()),
        _ => return Err(CliError::usage("at most one FILE is accepted")),
    };
    Ok(Common { file, max_input })
}

fn parse_convert(rest: &[String]) -> Result<Command, CliError> {
    let s = split(
        rest,
        &["--max-input", "--to", "--label", "--index", "--output"],
        &["--help", "-h"],
    )?;
    if s.flag("--help") || s.flag("-h") {
        return Ok(Command::Help);
    }
    let to = match s.value("--to") {
        Some("der") => To::Der,
        Some("pem") => To::Pem,
        Some("pkcs8") => To::Pkcs8,
        Some(_) => return Err(CliError::usage("--to is der, pem or pkcs8")),
        None => return Err(CliError::usage("convert needs --to der|pem|pkcs8")),
    };
    let index = match s.value("--index") {
        None => None,
        Some(v) => match v.parse::<usize>() {
            Ok(n) if n >= 1 => Some(n),
            _ => return Err(CliError::usage("--index is a block number from 1")),
        },
    };
    Ok(Command::Convert(ConvertOpts {
        common: common(&s)?,
        to,
        label: s.value("--label").map(str::to_owned),
        index,
        output: s.value("--output").map(str::to_owned),
    }))
}

fn parse_decrypt(rest: &[String]) -> Result<Command, CliError> {
    let s = split(
        rest,
        &[
            "--max-input",
            "--password-env",
            "--password-file",
            "--max-iterations",
            "--output",
        ],
        &["--password-stdin", "--help", "-h"],
    )?;
    if s.flag("--help") || s.flag("-h") {
        return Ok(Command::Help);
    }
    let mut sources = Vec::new();
    if let Some(v) = s.value("--password-env") {
        sources.push(PwSource::Env(v.to_owned()));
    }
    if let Some(v) = s.value("--password-file") {
        sources.push(PwSource::File(v.to_owned()));
    }
    if s.flag("--password-stdin") {
        sources.push(PwSource::Stdin);
    }
    let source = match sources.len() {
        1 => sources.remove(0),
        0 => {
            return Err(CliError::usage(
                "decrypt needs exactly one of --password-env VAR, --password-file FILE, --password-stdin",
            ));
        }
        _ => {
            return Err(CliError::usage(
                "give only one of --password-env, --password-file and --password-stdin",
            ));
        }
    };
    let output = s.value("--output").map(str::to_owned).ok_or_else(|| {
        CliError::usage("decrypt writes key material, so it needs --output FILE (or - for a redirected standard output)")
    })?;
    let max_iterations = match s.value("--max-iterations") {
        None => None,
        Some(v) => Some(
            v.parse::<u32>()
                .ok()
                .filter(|&n| n >= 1)
                .ok_or_else(|| CliError::usage("--max-iterations is a number from 1"))?,
        ),
    };
    let common = common(&s)?;
    if matches!(source, PwSource::Stdin) && matches!(common.file.as_deref(), None | Some("-")) {
        return Err(CliError::usage(
            "--password-stdin reads standard input, so the key must come from a FILE",
        ));
    }
    Ok(Command::Decrypt(DecryptOpts {
        common,
        source,
        output,
        max_iterations,
    }))
}

pub(crate) fn parse(args: &[OsString]) -> Result<Command, CliError> {
    let args: Vec<String> = args
        .iter()
        .map(|a| {
            a.to_str()
                .map(str::to_owned)
                .ok_or_else(|| CliError::usage("an argument is not valid UTF-8"))
        })
        .collect::<Result<_, _>>()?;
    let Some((cmd, rest)) = args.split_first() else {
        return Err(CliError::usage(format!("a command is required\n{USAGE}")));
    };
    let simple = |rest: &[String]| -> Result<Option<Common>, CliError> {
        let s = split(rest, &["--max-input"], &["--help", "-h"])?;
        if s.flag("--help") || s.flag("-h") {
            return Ok(None);
        }
        common(&s).map(Some)
    };
    match cmd.as_str() {
        "help" | "--help" | "-h" => Ok(Command::Help),
        "--version" | "-V" | "version" => Ok(Command::Version),
        "inspect" => Ok(simple(rest)?.map_or(Command::Help, Command::Inspect)),
        "check" => Ok(simple(rest)?.map_or(Command::Help, Command::Check)),
        "fingerprint" => Ok(simple(rest)?.map_or(Command::Help, Command::Fingerprint)),
        "convert" => parse_convert(rest),
        "decrypt" => parse_decrypt(rest),
        _ => Err(CliError::usage(format!(
            "unknown command {}\n{USAGE}",
            printable(cmd)
        ))),
    }
}
