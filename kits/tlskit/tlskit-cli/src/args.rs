//! A small strict argument parser: subcommands, long flags only, `--flag value` and `--flag=value`, `--help` per
//! subcommand. An unknown flag, a missing or extra value, a repeated flag and a short flag are all errors (exit code
//! 2). No third-party crate and no interactive prompt.

use std::fmt::Write as _;

/// One long flag of a subcommand.
#[derive(Clone, Copy, Debug)]
pub struct Flag {
    /// The name without the leading `--`.
    pub name: &'static str,
    /// The placeholder of its value (`Some("NAME")`), or `None` for a switch.
    pub value: Option<&'static str>,
    /// One line of help.
    pub help: &'static str,
}

/// What a subcommand accepts.
#[derive(Clone, Debug)]
pub struct Spec {
    /// The subcommand name (`connect`, `dtls connect`, ...), for messages.
    pub name: &'static str,
    /// One line describing it.
    pub summary: &'static str,
    /// The positional arguments by placeholder name, all required.
    pub positionals: &'static [&'static str],
    /// The flags.
    pub flags: Vec<Flag>,
}

/// A command line that cannot be used (the process exits with code 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageError(pub String);

impl std::fmt::Display for UsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UsageError {}

/// The result of a successful parse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Parsed {
    /// `--help` was given: print [`help_text`] and exit 0.
    Help,
    /// The arguments.
    Args(Args),
}

/// Parsed arguments.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Args {
    /// The positional arguments in order (`-` alone is a positional).
    pub positionals: Vec<String>,
    values: Vec<(&'static str, String)>,
    switches: Vec<&'static str>,
}

impl Args {
    /// The value of a flag that takes one.
    #[must_use]
    pub fn value(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Whether a switch was given.
    #[must_use]
    pub fn flag(&self, name: &str) -> bool {
        self.switches.contains(&name)
    }

    /// A flag's value parsed as an unsigned integer.
    ///
    /// # Errors
    ///
    /// The value is not a decimal number.
    pub fn number(&self, name: &str) -> Result<Option<u64>, UsageError> {
        self.value(name)
            .map(|v| {
                v.parse::<u64>().map_err(|_| {
                    UsageError(format!(
                        "--{name}: `{v}` is not a non-negative whole number"
                    ))
                })
            })
            .transpose()
    }
}

/// Parses `argv` (without the program and subcommand names) against `spec`.
///
/// # Errors
///
/// [`UsageError`] for an unknown flag, a short flag, a missing value, a value given to a switch, a repeated flag, or
/// the wrong number of positional arguments.
pub fn parse(spec: &Spec, argv: &[String]) -> Result<Parsed, UsageError> {
    let mut out = Args::default();
    let mut i = 0;
    let mut only_positionals = false;
    while i < argv.len() {
        let a = &argv[i];
        i += 1;
        if only_positionals || a == "-" || !a.starts_with('-') {
            out.positionals.push(a.clone());
            continue;
        }
        if a == "--" {
            only_positionals = true;
            continue;
        }
        let Some(long) = a.strip_prefix("--") else {
            return Err(UsageError(format!(
                "`{a}`: short flags are not supported, use the long form (see `tlskit {} --help`)",
                spec.name
            )));
        };
        let (name, inline) = match long.split_once('=') {
            Some((n, v)) => (n, Some(v.to_owned())),
            None => (long, None),
        };
        if name == "help" && inline.is_none() {
            return Ok(Parsed::Help);
        }
        let Some(flag) = spec.flags.iter().find(|f| f.name == name) else {
            return Err(UsageError(format!(
                "unknown flag `--{name}` for `tlskit {}` (see `tlskit {} --help`)",
                spec.name, spec.name
            )));
        };
        if out.switches.contains(&flag.name) || out.values.iter().any(|(n, _)| *n == flag.name) {
            return Err(UsageError(format!("--{name} given more than once")));
        }
        if flag.value.is_some() {
            let v = match inline {
                Some(v) => v,
                None => match argv.get(i) {
                    Some(next) if !next.starts_with("--") => {
                        i += 1;
                        next.clone()
                    }
                    _ => return Err(UsageError(format!("--{name} needs a value"))),
                },
            };
            out.values.push((flag.name, v));
        } else {
            if inline.is_some() {
                return Err(UsageError(format!("--{name} takes no value")));
            }
            out.switches.push(flag.name);
        }
    }
    if out.positionals.len() != spec.positionals.len() {
        let want: Vec<String> = spec.positionals.iter().map(|p| format!("<{p}>")).collect();
        return Err(UsageError(format!(
            "`tlskit {}` takes {} positional argument(s) ({}), got {}",
            spec.name,
            spec.positionals.len(),
            want.join(" "),
            out.positionals.len()
        )));
    }
    Ok(Parsed::Args(out))
}

/// The `--help` text of a subcommand.
#[must_use]
pub fn help_text(spec: &Spec) -> String {
    let mut s = String::new();
    let _ = write!(s, "tlskit {}", spec.name);
    for p in spec.positionals {
        let _ = write!(s, " <{p}>");
    }
    if !spec.flags.is_empty() {
        s.push_str(" [flags]");
    }
    let _ = write!(s, "\n\n{}\n", spec.summary);
    if !spec.flags.is_empty() {
        s.push_str("\nFlags (long form only; `--flag value` or `--flag=value`):\n");
        for f in &spec.flags {
            let left = match f.value {
                Some(v) => format!("--{} {v}", f.name),
                None => format!("--{}", f.name),
            };
            let _ = writeln!(s, "  {left:<26} {}", f.help);
        }
    }
    s.push_str("  --help                     show this text\n");
    s
}
