//! Hand-rolled argument parsing: `x509kit <command> [options] [FILE|-]`.

use x509kit::Policy;
use x509kit::display::TeletexDisplay;
use x509kit::profile::Finding;

/// The subcommands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// Display a certificate.
    Dump,
    /// Run the profile lint.
    Lint,
    /// Display a CRL.
    Crl,
    /// List the subject, the issuer and the subject alternative names.
    Names,
}

/// How the input is encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// PEM when the text has a `-----BEGIN ` boundary, DER otherwise.
    Auto,
    /// PEM text, one or more blocks.
    Pem,
    /// One DER object.
    Der,
}

/// What the command line asked for.
#[derive(Clone, Debug)]
pub enum Parsed {
    /// Print the usage text and exit 0.
    Help,
    /// Print the version and exit 0.
    Version,
    /// Run a command.
    Run(Box<Opts>),
}

/// The options of one command.
#[derive(Clone, Debug)]
pub struct Opts {
    /// The subcommand.
    pub command: Command,
    /// The input encoding.
    pub format: Format,
    /// The reader policy.
    pub policy: Policy,
    /// How `TeletexString` values print.
    pub teletex: TeletexDisplay,
    /// `lint --json`.
    pub json: bool,
    /// `lint --waive`: finding identifiers whose findings do not count.
    pub waive: Vec<String>,
    /// The input file; `None` and `-` read standard input.
    pub file: Option<String>,
}

/// A usage error: the message goes to standard error and the exit status is 2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageError(pub String);

fn usage(message: impl Into<String>) -> UsageError {
    UsageError(message.into())
}

/// The usage text.
pub const USAGE: &str = "\
usage: x509kit <command> [options] [FILE|-]

commands:
  dump   [--pem|--der] [--policy strict|lenient] [--teletex hex|latin1] [FILE|-]
         display a certificate: version, serial, algorithms, names, validity, key, every extension
  lint   [--json] [--waive ID,...] [--pem|--der] [--policy strict|lenient] [FILE|-]
         run the RFC 5280 profile lint; exit 1 when a MUST finding remains
  crl    [--pem|--der] [--policy strict|lenient] [--teletex hex|latin1] [FILE|-]
         display a CRL: issuer, update times, number, extensions, revoked entries (bounded)
  names  [--pem|--der] [--policy strict|lenient] [--teletex hex|latin1] [FILE|-]
         the subject, the issuer and the subject alternative names

FILE is a PEM or DER file of at most 16 MiB; `-` or no FILE reads standard input. PEM input may hold several blocks
(at most 64 are read). Input holding a PRIVATE KEY block is refused without being read.
The default policy is strict DER; `--policy lenient` accepts the three deviations real encoders make.

exit status: 0 success; 1 a MUST finding (lint), or the input was refused or could not be read; 2 usage error;
70 internal error (a bug; please report).
";

const COMMANDS: &[(&str, Command)] = &[
    ("dump", Command::Dump),
    ("lint", Command::Lint),
    ("crl", Command::Crl),
    ("names", Command::Names),
];

fn allowed(command: Command, option: &str) -> bool {
    match option {
        "--pem" | "--der" | "--policy" => true,
        "--teletex" => command != Command::Lint,
        "--json" | "--waive" => command == Command::Lint,
        _ => false,
    }
}

/// Split `--name=value` into the name and the value.
fn split_option(arg: &str) -> (&str, Option<&str>) {
    match arg.split_once('=') {
        Some((name, value)) if name.starts_with("--") => (name, Some(value)),
        _ => (arg, None),
    }
}

/// Parse the arguments after the program name.
// One arm per option, in one place, reads better than a table of closures.
///
/// # Errors
///
/// A [`UsageError`] naming the unknown command or option, the missing or invalid value, or the second file.
#[allow(clippy::too_many_lines)]
pub fn parse(args: &[String]) -> Result<Parsed, UsageError> {
    let Some(first) = args.first() else {
        return Err(usage("no command given"));
    };
    match first.as_str() {
        "-h" | "--help" | "help" => return Ok(Parsed::Help),
        "-V" | "--version" => return Ok(Parsed::Version),
        _ => {}
    }
    let Some(&(_, command)) = COMMANDS.iter().find(|(name, _)| name == first) else {
        return Err(usage(format!(
            "unknown command `{}`",
            crate::out::clip(first, 40)
        )));
    };
    let mut opts = Opts {
        command,
        format: Format::Auto,
        policy: Policy::STRICT,
        teletex: TeletexDisplay::Hex,
        json: false,
        waive: Vec::new(),
        file: None,
    };
    let mut rest = args[1..].iter();
    let mut only_files = false;
    let mut format_set = false;
    while let Some(arg) = rest.next() {
        if only_files || arg == "-" || !arg.starts_with('-') {
            if opts.file.is_some() {
                return Err(usage("more than one input file"));
            }
            opts.file = Some(arg.clone());
            continue;
        }
        if arg == "--" {
            only_files = true;
            continue;
        }
        if arg == "-h" || arg == "--help" {
            return Ok(Parsed::Help);
        }
        let (name, inline) = split_option(arg);
        if !allowed(command, name) {
            return Err(usage(format!(
                "unknown option `{}` for this command",
                crate::out::clip(name, 40)
            )));
        }
        let mut value = |what: &str| -> Result<String, UsageError> {
            match inline {
                Some(v) => Ok(v.to_owned()),
                None => rest
                    .next()
                    .cloned()
                    .ok_or_else(|| usage(format!("`{name}` needs {what}"))),
            }
        };
        match name {
            "--pem" | "--der" => {
                if inline.is_some() {
                    return Err(usage(format!("`{name}` takes no value")));
                }
                if format_set {
                    return Err(usage("give at most one of --pem and --der"));
                }
                format_set = true;
                opts.format = if name == "--pem" {
                    Format::Pem
                } else {
                    Format::Der
                };
            }
            "--json" => {
                if inline.is_some() {
                    return Err(usage("`--json` takes no value"));
                }
                opts.json = true;
            }
            "--policy" => {
                opts.policy = match value("strict or lenient")?.as_str() {
                    "strict" => Policy::STRICT,
                    "lenient" => Policy::LENIENT,
                    other => {
                        return Err(usage(format!(
                            "unknown policy `{}` (strict or lenient)",
                            crate::out::clip(other, 40)
                        )));
                    }
                };
            }
            "--teletex" => {
                opts.teletex = match value("hex or latin1")?.as_str() {
                    "hex" => TeletexDisplay::Hex,
                    "latin1" => TeletexDisplay::Latin1,
                    other => {
                        return Err(usage(format!(
                            "unknown teletex mode `{}` (hex or latin1)",
                            crate::out::clip(other, 40)
                        )));
                    }
                };
            }
            _ => {
                // "--waive"
                for id in value("a comma separated list of finding identifiers")?.split(',') {
                    let id = id.trim();
                    if id.is_empty() {
                        continue;
                    }
                    if !Finding::ALL.iter().any(|f| f.id() == id) {
                        return Err(usage(format!(
                            "unknown finding `{}` (see `x509kit lint` output for the identifiers)",
                            crate::out::clip(id, 60)
                        )));
                    }
                    opts.waive.push(id.to_owned());
                }
            }
        }
    }
    Ok(Parsed::Run(Box::new(opts)))
}
