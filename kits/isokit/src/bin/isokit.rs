//! `isokit`: read an ISO 9660 image. Read-only; arguments are parsed by hand; nothing is written but standard output.
//!
//! ```text
//! isokit info <image>            volume identifiers, sizes and the descriptor list
//! isokit ls   <image> [path]     the entries of a directory (default: the root)
//! isokit cat  <image> <path>     the bytes of one file on standard output
//! isokit sysarea <image>         the 16 system-area sectors (32 768 bytes) on standard output
//! isokit boot <image>            the boot records of the descriptor set
//! isokit pt   <image>            the path table records, and where they disagree with the tree
//! ```
//!
//! Exit status: 0 success, 1 the image or path is bad or unreadable, 2 usage.

use std::fs::File;
use std::io::{self, Write};
use std::process::ExitCode;

use isokit::{ByteSource, DirRecord, Error, Iso, PathTableOccurrence};

/// A file as a [`ByteSource`]: positioned reads, no seeking state.
struct FileSource {
    file: File,
    len: u64,
}

impl ByteSource for FileSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, mut offset: u64, mut buf: &mut [u8]) -> Result<(), Error> {
        if offset
            .checked_add(buf.len() as u64)
            .is_none_or(|e| e > self.len)
        {
            return Err(Error::Truncated);
        }
        while !buf.is_empty() {
            #[cfg(unix)]
            let n = std::os::unix::fs::FileExt::read_at(&self.file, buf, offset);
            #[cfg(windows)]
            let n = std::os::windows::fs::FileExt::seek_read(&self.file, buf, offset);
            match n {
                Ok(0) => return Err(Error::Truncated),
                Ok(n) => {
                    buf = &mut buf[n..];
                    offset += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(Error::Source),
            }
        }
        Ok(())
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim_end().to_string()
}

/// Names and link targets come from the image: control characters must not reach a terminal.
fn shown(bytes: &[u8]) -> String {
    text(bytes)
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn open(path: &str) -> Result<Iso<FileSource>, String> {
    let file = File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let len = file.metadata().map_err(|e| format!("{path}: {e}"))?.len();
    Iso::open(FileSource { file, len }).map_err(|e| format!("{path}: {e}"))
}

/// `sysarea`, `boot` and `pt`: the structures that are not files.
fn structures(cmd: &str, image: &str, out: &mut impl Write) -> Result<(), String> {
    let w = |e: io::Error| e.to_string();
    match cmd {
        "sysarea" => {
            let area = open(image)?.system_area().map_err(|e| e.to_string())?;
            out.write_all(&area).map_err(w)
        }
        "boot" => {
            for b in open(image)?.boot_records().map_err(|e| e.to_string())? {
                writeln!(
                    out,
                    "sector {} version {} system {:?} id {:?} use {} bytes",
                    b.sector,
                    b.version,
                    shown(&b.boot_system_id),
                    shown(&b.boot_id),
                    b.system_use.len()
                )
                .map_err(w)?;
            }
            Ok(())
        }
        _ => {
            let iso = open(image)?;
            for which in [PathTableOccurrence::L, PathTableOccurrence::M] {
                let table = iso.path_table(which).map_err(|e| e.to_string())?;
                for (i, r) in table.unwrap_or_default().iter().enumerate() {
                    writeln!(
                        out,
                        "{which:?} {:>5} extent {:>8} parent {:>5} {}",
                        i + 1,
                        r.extent,
                        r.parent,
                        shown(&r.identifier)
                    )
                    .map_err(w)?;
                }
            }
            for m in iso.check_path_tables().map_err(|e| e.to_string())? {
                writeln!(out, "mismatch: {m:?}").map_err(w)?;
            }
            Ok(())
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let out = &mut io::stdout().lock();
    let w = |e: io::Error| e.to_string();
    match args {
        [cmd, image] if cmd == "info" => {
            let iso = open(image)?;
            let p = iso.primary();
            writeln!(out, "system id:        {}", text(&p.system_id)).map_err(w)?;
            writeln!(out, "volume id:        {}", text(&p.volume_id)).map_err(w)?;
            writeln!(out, "logical block:    {} bytes", p.logical_block_size).map_err(w)?;
            writeln!(out, "volume space:     {} blocks", p.volume_space_size).map_err(w)?;
            match iso.susp().map_err(|e| e.to_string())? {
                Some(s) => writeln!(out, "system use:       SUSP, skip {}", s.skip).map_err(w)?,
                None => writeln!(out, "system use:       none").map_err(w)?,
            }
            for d in iso.descriptors() {
                writeln!(
                    out,
                    "descriptor:       sector {} {:?} version {}",
                    d.sector, d.kind, d.version
                )
                .map_err(w)?;
            }
            Ok(())
        }
        [cmd, image, rest @ ..] if cmd == "ls" && rest.len() <= 1 => {
            let iso = open(image)?;
            let dir = iso
                .lookup(rest.first().map_or("/", String::as_str))
                .map_err(|e| e.to_string())?;
            let susp = iso.susp().map_err(|e| e.to_string())?;
            let entries: Vec<(Option<Vec<u8>>, DirRecord)> = match susp {
                Some(s) => iso
                    .rock_ridge_dir(s, &dir)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .map(|e| (e.name, e.record))
                    .collect(),
                None => iso
                    .read_dir(&dir)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .filter(|r| !r.is_self() && !r.is_parent())
                    .map(|r| (None, r))
                    .collect(),
            };
            for (posix, r) in entries {
                let link = match susp {
                    Some(s) => iso.symlink(s, &r).map_err(|e| e.to_string())?,
                    None => None,
                };
                let name = shown(posix.as_deref().unwrap_or(&r.identifier));
                if let Some(to) = link {
                    writeln!(out, "l {:>10} {name} -> {}", r.size(), shown(&to))
                } else {
                    let kind = if r.is_directory() { 'd' } else { '-' };
                    writeln!(out, "{kind} {:>10} {name}", r.size())
                }
                .map_err(w)?;
            }
            Ok(())
        }
        [cmd, image, path] if cmd == "cat" => {
            let iso = open(image)?;
            let file = iso.lookup(path).map_err(|e| format!("{path}: {e}"))?;
            let mut buf = vec![0u8; 64 * 1024];
            let mut at = 0u64;
            loop {
                let n = iso
                    .read_file_at(&file, at, &mut buf)
                    .map_err(|e| format!("{path}: {e}"))?;
                if n == 0 {
                    return Ok(());
                }
                out.write_all(&buf[..n]).map_err(w)?;
                at += n as u64;
            }
        }
        [cmd, image] if matches!(cmd.as_str(), "sysarea" | "boot" | "pt") => {
            structures(cmd, image, out)
        }
        _ => Err(String::new()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(m) if m.is_empty() => {
            eprintln!(
                "usage: isokit info|sysarea|boot|pt <image> | ls <image> [path] | cat <image> <path>"
            );
            ExitCode::from(2)
        }
        Err(m) => {
            eprintln!("isokit: {m}");
            ExitCode::from(1)
        }
    }
}
