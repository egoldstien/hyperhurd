//! `diskkit-cli inspect [--format table|json] [--block-size 512|4096] [--max-array-bytes N] [--max-links N] <path>`
//!
//! Parses arguments, calls [`diskkit_cli::inspect`] over a read-only [`diskkit_cli::FileSource`] and maps the outcome
//! to an exit code. Everything on stdout is the report; diagnostics go to stderr only. See `docs/cli.md`.
//!
//! Exit codes: 0 read; 1 usage or I/O error (nothing on stdout); 2 not a recognised partition table (report still
//! printed); 3 a table was detected but refused, a cap was hit or a read failed (report printed, reason in `notes`).

use std::io::Write as _;
use std::process::ExitCode;

use diskkit_cli::{FileSource, Options, inspect};

const USAGE: &str = "usage: diskkit-cli inspect [--format table|json] [--block-size 512|4096] [--max-array-bytes N] [--max-links N] <path>";

struct Args {
    options: Options,
    json: bool,
    path: String,
}

fn number<T: std::str::FromStr>(it: &mut std::slice::Iter<'_, String>) -> Result<T, String> {
    it.next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| "option needs a decimal number".to_owned())
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut it = args.iter();
    if it.next().map(String::as_str) != Some("inspect") {
        return Err(USAGE.to_owned());
    }
    let mut options = Options::default();
    let mut json = false;
    let (mut seen_array, mut seen_links, mut seen_format, mut seen_block) =
        (false, false, false, false);
    let mut path: Option<String> = None;
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--max-array-bytes" => {
                if std::mem::replace(&mut seen_array, true) {
                    return Err("repeated option".to_owned());
                }
                options.gpt_caps.max_array_bytes = number(&mut it)?;
            }
            "--max-links" => {
                if std::mem::replace(&mut seen_links, true) {
                    return Err("repeated option".to_owned());
                }
                options.caps.max_links = number(&mut it)?;
            }
            "--block-size" => {
                if std::mem::replace(&mut seen_block, true) {
                    return Err("repeated option".to_owned());
                }
                options.mbr_block_size = match it.next().map(String::as_str) {
                    Some("512") => 512,
                    Some("4096") => 4096,
                    _ => return Err("--block-size takes 512 or 4096".to_owned()),
                };
            }
            "--format" => {
                if std::mem::replace(&mut seen_format, true) {
                    return Err("repeated option".to_owned());
                }
                json = match it.next().map(String::as_str) {
                    Some("json") => true,
                    Some("table") => false,
                    _ => return Err("--format takes table or json".to_owned()),
                };
            }
            "--" => {
                let rest: Vec<&String> = it.by_ref().collect();
                if path.is_some() || rest.len() != 1 {
                    return Err("exactly one path expected".to_owned());
                }
                path = Some(rest[0].clone());
            }
            other if other.starts_with("--") => return Err("unknown option".to_owned()),
            other => {
                if path.is_some() {
                    return Err("exactly one path expected".to_owned());
                }
                path = Some(other.to_owned());
            }
        }
    }
    let path = path.ok_or_else(|| USAGE.to_owned())?;
    Ok(Args {
        options,
        json,
        path,
    })
}

fn diagnostic(message: &str) {
    let _ = writeln!(std::io::stderr(), "diskkit-cli: {message}");
}

fn main() -> ExitCode {
    let Ok(args) = std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect::<Result<Vec<String>, _>>()
    else {
        diagnostic("an argument is not valid Unicode");
        return ExitCode::from(1);
    };
    let args = match parse_args(&args) {
        Ok(a) => a,
        Err(m) => {
            diagnostic(&m);
            return ExitCode::from(1);
        }
    };
    let source = match FileSource::open(&args.path) {
        Ok(s) => s,
        Err(e) => {
            // The kind of the OS error, never the path.
            diagnostic(&format!("cannot open the file: {}", e.kind()));
            return ExitCode::from(1);
        }
    };
    let report = inspect(&source, &args.options);
    let text = if args.json {
        let mut s = report.render_json();
        s.push('\n');
        s
    } else {
        report.render_table()
    };
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
    ExitCode::from(report.outcome.exit_code())
}
