//! Hand-rolled argument parsing: `--name value`, `--name=value`, flags, `--` and a lone `-`.

/// One option a command accepts: its name without the dashes and whether it takes a value.
pub type Spec = (&'static str, bool);

/// The parsed command line of one subcommand.
#[derive(Debug, Default)]
pub struct Parsed {
    opts: Vec<(String, Option<String>)>,
    /// The operands, in order. A lone `-` is an operand.
    pub operands: Vec<String>,
}

impl Parsed {
    /// True if the flag was given.
    pub fn flag(&self, name: &str) -> bool {
        self.opts.iter().any(|(n, _)| n == name)
    }

    /// The last value given for `name`.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.opts
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .and_then(|(_, v)| v.as_deref())
    }

    /// A decimal number option, or `default` when absent.
    pub fn number(&self, name: &str, default: u64) -> Result<u64, String> {
        match self.value(name) {
            None => Ok(default),
            Some(v) => {
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("--{name} needs a decimal number, not {v:?}"));
                }
                v.parse::<u64>()
                    .map_err(|_| format!("--{name}: {v} is too large"))
            }
        }
    }
}

/// Parse `args` against `spec`. The error text is a usage error (exit 2).
pub fn parse(args: &[String], spec: &[Spec]) -> Result<Parsed, String> {
    let mut parsed = Parsed::default();
    let mut i = 0;
    let mut only_operands = false;
    while i < args.len() {
        let a = &args[i];
        i += 1;
        if only_operands || a == "-" || !a.starts_with('-') {
            parsed.operands.push(a.clone());
            continue;
        }
        if a == "--" {
            only_operands = true;
            continue;
        }
        let body = a
            .strip_prefix("--")
            .ok_or_else(|| format!("unknown option {a}"))?;
        let (name, inline) = match body.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (body, None),
        };
        let Some(&(_, takes)) = spec.iter().find(|(n, _)| *n == name) else {
            return Err(format!("unknown option --{name}"));
        };
        if takes {
            let value = if let Some(v) = inline {
                v
            } else {
                let v = args
                    .get(i)
                    .ok_or_else(|| format!("--{name} needs a value"))?
                    .clone();
                i += 1;
                v
            };
            parsed.opts.push((name.to_string(), Some(value)));
        } else {
            if inline.is_some() {
                return Err(format!("--{name} takes no value"));
            }
            parsed.opts.push((name.to_string(), None));
        }
    }
    Ok(parsed)
}
