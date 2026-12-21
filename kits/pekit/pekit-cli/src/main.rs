//! `pekit`: inspect a PE file and compare its Authenticode digest, for one file or a directory, read-only.
//!
//! The library is sans-I/O; this binary does the I/O (it reads the whole file, up to [`MAX_FILE`] bytes) and supplies
//! the hash functions (`sha256.rs`, `sha512.rs`, `sha1.rs`, no dependency). It extracts and hashes; it never verifies a
//! signature.

#![allow(
    clippy::many_single_char_names,
    clippy::too_many_lines,
    clippy::format_push_string,
    clippy::struct_field_names,
    clippy::useless_format,
    clippy::format_collect
)]

mod ber;
mod inspect;
mod json;
mod md5;
mod sha1;
mod sha256;
mod sha512;
mod survey;
mod verify;

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use pekit::digest::Trailing;
use pekit::{Image, Limits};

/// The largest file this tool reads into memory.
const MAX_FILE: u64 = 512 << 20;

const USAGE: &str = "pekit - inspect a PE file and compare its Authenticode digest (read-only)

usage:
  pekit inspect [--json] <file>
  pekit digest  [--json] [--trailing hash|skip] <file>
  pekit survey  [--json] <dir>
  pekit --help | --version

inspect  headers, machine, subsystem, sections, data directories and the certificate table.
digest   computes the Authenticode image digest (SHA-256, or MD5, SHA-1, SHA-384 or SHA-512 when the signature names it)
         and compares it with the digest recorded in each PKCS #7 entry and in the signatures nested in it (at most 8, two
         levels). A nested mismatch is a mismatch; a nested signature that cannot be read does not change a primary match.
         It does NOT verify the signature, the signer or the chain.
         Exit codes: 0 every entry matches, 3 mismatch, 4 not comparable as a whole, 1 error, 2 usage.
survey   the same comparison for every MZ file directly in <dir> (no recursion, links not followed), with totals.
         Signatures are NOT verified. Exit codes: 0 no mismatch, 3 any mismatch, 1 directory unreadable, 2 usage.
--json   machine-readable output. --trailing chooses how bytes after the last section are treated (default hash).
";

fn read_file(path: impl AsRef<std::path::Path>) -> Result<Vec<u8>, String> {
    let path = path.as_ref();
    let f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let len = f
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if len > MAX_FILE {
        return Err(format!(
            "{}: {len} bytes is over the {MAX_FILE}-byte limit",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    f.take(MAX_FILE + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if buf.len() as u64 > MAX_FILE {
        return Err(format!(
            "{}: over the {MAX_FILE}-byte limit",
            path.display()
        ));
    }
    Ok(buf)
}

struct Args {
    cmd: String,
    json: bool,
    trailing: Trailing,
    file: PathBuf,
}

fn parse_args(a: &[OsString]) -> Result<Args, String> {
    let cmd = a
        .first()
        .ok_or("missing command")?
        .to_string_lossy()
        .into_owned();
    if cmd != "inspect" && cmd != "digest" && cmd != "survey" {
        return Err(format!("unknown command {cmd:?}"));
    }
    let (mut json, mut trailing, mut file) = (false, Trailing::Hash, None);
    let mut it = a[1..].iter();
    let mut options = true;
    while let Some(x) = it.next() {
        // A name that is not Unicode is never an option.
        match x.to_str().filter(|_| options) {
            Some("--") => options = false,
            Some("--json") => json = true,
            Some("--trailing") if cmd == "digest" => {
                trailing = match it.next().and_then(|v| v.to_str()) {
                    Some("hash") => Trailing::Hash,
                    Some("skip") => Trailing::Skip,
                    _ => return Err("--trailing takes hash or skip".into()),
                };
            }
            Some(s) if s.starts_with("--") => return Err(format!("unknown option {s}")),
            _ => {
                if file.replace(PathBuf::from(x)).is_some() {
                    return Err("more than one file".into());
                }
            }
        }
    }
    Ok(Args {
        cmd,
        json,
        trailing,
        file: file.ok_or("missing file")?,
    })
}

fn run(args: &Args) -> Result<(String, u8), String> {
    if args.cmd == "survey" {
        return survey::run(&args.file, args.json);
    }
    let buf = read_file(&args.file)?;
    let img = Image::parse(&buf, &Limits::default())
        .map_err(|e| format!("{}: not a readable PE image ({e:?})", args.file.display()))?;
    if args.cmd == "inspect" {
        let out = if args.json {
            inspect::json(&img, buf.len()).render()
        } else {
            inspect::text(&img, buf.len())
        };
        return Ok((out, 0));
    }
    let r =
        verify::run(&img, args.trailing).map_err(|e| format!("{}: {e}", args.file.display()))?;
    let out = if args.json {
        verify::json(&r).render()
    } else {
        verify::text(&r)
    };
    Ok((out, r.exit_code()))
}

/// Write to stdout without panicking: a reader that goes away (`pekit ... | head`) is not an error.
fn emit(out: &str, code: u8) -> ExitCode {
    let mut stdout = std::io::stdout().lock();
    match stdout
        .write_all(out.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => ExitCode::from(code),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::from(code),
        Err(e) => {
            eprintln!("pekit: cannot write the output: {e}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let a: Vec<OsString> = std::env::args_os().skip(1).collect();
    match a.first().and_then(|x| x.to_str()) {
        Some("--help" | "-h" | "help") => return emit(USAGE, 0),
        Some("--version") => {
            return emit(&format!("pekit {}\n", env!("CARGO_PKG_VERSION")), 0);
        }
        _ => {}
    }
    let args = match parse_args(&a) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("pekit: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(&args) {
        Ok((out, code)) => emit(&out, code),
        Err(e) => {
            eprintln!("pekit: {e}");
            ExitCode::from(1)
        }
    }
}
