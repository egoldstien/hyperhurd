//! `diskkit-vhdx inspect [--format table|json] [--max-array-bytes N] [--max-links N] <file.vhdx>`
//!
//! Opens one VHDX file read-only by positioned reads, presents its virtual disk as a [`diskkit::ByteSource`] and runs
//! `diskkit-cli`'s inspection and rendering over it. A differencing VHDX (one with a parent) is refused: its virtual
//! disk is not the bytes of one file and no parent is ever opened or guessed.
//!
//! Exit codes are those of `diskkit-cli`: 0 read; 1 usage or I/O error; 2 not a recognised partition table (report
//! printed); 3 refused (a table was refused or a cap hit, or the VHDX itself was refused: invalid, a parent chain,
//! unreadable). On 1 and on a VHDX-level 3 nothing is written to stdout; the reason is one line on stderr.

use std::io::Write as _;
use std::process::ExitCode;

use diskkit::source::{self, ByteSource};
use diskkit_cli::{FileSource, Options, inspect};
use vhdkit::disk::{Image, OpenOptions};

const USAGE: &str = "usage: diskkit-vhdx inspect [--format table|json] [--max-array-bytes N] [--max-links N] <file.vhdx>";

/// The file as a `vhdkit` source: `diskkit-cli`'s read-only `FileSource`, errors mapped.
struct VhdxFile(FileSource);

impl vhdkit::ByteSource for VhdxFile {
    fn len(&self) -> u64 {
        ByteSource::len(&self.0)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), vhdkit::Error> {
        self.0.read_at(offset, buf).map_err(|e| match e {
            source::Error::OutOfRange { .. } => vhdkit::Error::Truncated,
            source::Error::Source => vhdkit::Error::Source,
        })
    }
}

/// The virtual disk of an opened image as a `diskkit` source. Length is the virtual size; reads go through the image.
struct VirtualDisk(Image<VhdxFile>);

impl ByteSource for VirtualDisk {
    fn len(&self) -> u64 {
        self.0.virtual_size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), source::Error> {
        let out = source::Error::OutOfRange {
            offset,
            len: buf.len() as u64,
        };
        let end = offset.checked_add(buf.len() as u64).ok_or(out)?;
        if end > self.0.virtual_size() {
            return Err(out);
        }
        self.0.read_at(offset, buf).map_err(|e| match e {
            vhdkit::Error::Truncated => out,
            _ => source::Error::Source,
        })
    }
}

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
    let (mut seen_array, mut seen_links, mut seen_format) = (false, false, false);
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
    let _ = writeln!(std::io::stderr(), "diskkit-vhdx: {message}");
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
    let file = match FileSource::open(&args.path) {
        Ok(f) => f,
        Err(e) => {
            diagnostic(&format!("cannot open the file: {}", e.kind()));
            return ExitCode::from(1);
        }
    };
    let image = match Image::open(VhdxFile(file), &OpenOptions::new()) {
        Ok(i) => i,
        Err(e) => {
            diagnostic(&format!("not a usable VHDX: {e}"));
            return ExitCode::from(3);
        }
    };
    if image.has_parent() {
        diagnostic(
            "differencing VHDX (it has a parent) is refused: no parent chain is opened or guessed",
        );
        return ExitCode::from(3);
    }
    let report = inspect(&VirtualDisk(image), &args.options);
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
