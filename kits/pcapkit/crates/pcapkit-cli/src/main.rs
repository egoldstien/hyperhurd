//! `pcapkit`: inspect, list and convert pcap and pcapng capture files.

mod args;
mod report;

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use args::Command;

/// The largest input file read, 1 GiB. The whole file is held in memory.
const MAX_INPUT_LEN: u64 = 1 << 30;

const USAGE: &str = "\
Usage:
  pcapkit info <file>
  pcapkit list <file> [--udp-port N]... [--tcp-port N]...
  pcapkit convert [--force] <in> <out>
  pcapkit --help
  pcapkit --version

info     summarise a capture file
list     print one line per packet; with ports, only UDP or TCP packets to or from them
convert  write a pcap file as pcapng, or a pcapng file as pcap; --force replaces <out>

Exit status: 0 success, 1 the file could not be read, converted or written, 2 bad usage.
";

/// Why the program stops with a failure.
#[derive(Debug)]
enum Failure {
    /// The command line is wrong.
    Usage(String),
    /// The work failed.
    Run(String),
    /// Standard output could not be written.
    Output(io::Error),
}

impl Failure {
    /// Names the file a failure to read belongs to, so that a script over many files can tell which one.
    fn in_file(self, path: &Path) -> Self {
        match self {
            Self::Run(message) => Self::Run(format!("{}: {message}", path.display())),
            other => other,
        }
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self::Output(error)
    }
}

fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let mut out = io::BufWriter::new(io::stdout().lock());
    let result = run(&arguments, &mut out).and_then(|()| Ok(out.flush()?));
    // Flush what was listed before an error, so that the message comes after it.
    let _ = out.flush();
    let (message, status) = match result {
        Ok(()) => return ExitCode::SUCCESS,
        // The reader of a pipe has had enough, as with `| head`.
        Err(Failure::Output(error)) if error.kind() == io::ErrorKind::BrokenPipe => {
            return ExitCode::SUCCESS;
        }
        Err(Failure::Output(error)) => (format!("cannot write output: {error}"), 1),
        Err(Failure::Run(message)) => (message, 1),
        Err(Failure::Usage(message)) => (format!("{message}\n\n{USAGE}"), 2),
    };
    // There is nowhere left to report a failure to write this.
    let _ = writeln!(io::stderr(), "pcapkit: {message}");
    ExitCode::from(status)
}

fn run(arguments: &[OsString], out: &mut impl Write) -> Result<(), Failure> {
    match args::parse(arguments).map_err(Failure::Usage)? {
        Command::Help => out.write_all(USAGE.as_bytes())?,
        Command::Version => writeln!(out, "pcapkit {}", env!("CARGO_PKG_VERSION"))?,
        Command::Info(file) => report::info(&load(&file)?, out).map_err(|e| e.in_file(&file))?,
        Command::List(file, ports) => {
            report::list(&load(&file)?, &ports, out).map_err(|e| e.in_file(&file))?;
        }
        Command::Convert {
            input,
            output,
            force,
        } => convert(&input, &output, force, out)?,
    }
    Ok(())
}

/// Reads a whole file of at most [`MAX_INPUT_LEN`] octets.
fn load(path: &Path) -> Result<Vec<u8>, Failure> {
    let failed = |error: io::Error| Failure::Run(format!("{}: {error}", path.display()));
    let file = File::open(path).map_err(failed)?;
    // The length is a hint only: `read_capped` still stops at the cap whatever the file system says.
    let length = file.metadata().map_or(0, |m| m.len());
    match read_capped(file, MAX_INPUT_LEN, length).map_err(failed)? {
        Some(bytes) => Ok(bytes),
        None => Err(Failure::Run(format!(
            "{}: larger than {MAX_INPUT_LEN} bytes",
            path.display()
        ))),
    }
}

/// All of `source`, or `None` when it holds more than `limit` octets. The size a file system reports is not trusted:
/// `length` only sizes the first reservation.
fn read_capped(source: impl Read, limit: u64, length: u64) -> io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    // Failing to reserve is not an error: the read then grows the vector as it did before.
    let _ = bytes.try_reserve_exact(initial_capacity(length, limit));
    source
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    Ok((bytes.len() as u64 <= limit).then_some(bytes))
}

/// How much to reserve before reading a file `len` octets long. The read goes one octet past `limit` to notice a
/// larger file, so room for that octet is included and the vector never grows while a file at the limit is read.
fn initial_capacity(len: u64, limit: u64) -> usize {
    // The `usize` is only too small on a target that could not hold the file anyway.
    usize::try_from(len.min(limit).saturating_add(1)).unwrap_or(0)
}

fn convert(input: &Path, output: &Path, force: bool, out: &mut impl Write) -> Result<(), Failure> {
    if same_file(input, output) {
        return Err(Failure::Run(format!(
            "{}: input and output are the same file",
            output.display()
        )));
    }
    // Said here, in words, because the operating systems word this failure differently or not at all.
    if output.is_dir() {
        return Err(Failure::Run(format!(
            "{}: is a directory",
            output.display()
        )));
    }
    let bytes = load(input)?;
    // The whole result is made before the output is touched, so a bad input leaves no file behind.
    let converted = pcapkit::flow::convert(&bytes)
        .map_err(|error| Failure::Run(format!("{}: {error}", input.display())))?;
    write_output(output, force, |file| file.write_all(&converted.bytes)).map_err(|error| {
        if !force && error.kind() == io::ErrorKind::AlreadyExists {
            Failure::Run(format!(
                "{}: already exists (use --force to replace it)",
                output.display()
            ))
        } else {
            Failure::Run(format!("{}: {error}", output.display()))
        }
    })?;
    writeln!(
        out,
        "wrote {} packets as {} to {}",
        converted.packets,
        converted.format,
        output.display()
    )?;
    report::losses(converted.losses, out)?;
    Ok(())
}

/// Creates `path`, or replaces it when `force` is set, with what `write` puts into the file. When `write` fails,
/// a new output is removed and an old one keeps its contents.
fn write_output(
    path: &Path,
    force: bool,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let mut create = OpenOptions::new();
    create.write(true).create_new(true);
    if !force {
        return write_new(path, &create, write);
    }
    // Replace what a symbolic link points at, not the link.
    let target = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    // Opening it first also keeps a file that may not be written from being replaced.
    let old = match OpenOptions::new().write(true).open(&target) {
        Ok(mut file) => match file.metadata() {
            Ok(old) if old.is_file() => Some(old),
            // A device or a pipe cannot be replaced by renaming over it.
            _ => return write(&mut file),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    // Written beside the target and renamed over it, so that the target is never truncated. A leftover of an
    // earlier run with the same process id is not overwritten or trusted: the next name is tried.
    let mut attempt = 0u32;
    let (mut file, temporary) = loop {
        let mut name = target.clone().into_os_string();
        name.push(format!(".{}.{attempt}.tmp", std::process::id()));
        let temporary = PathBuf::from(name);
        match create.open(&temporary) {
            Ok(file) => break (file, temporary),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && attempt < 100 => {
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    };
    let written = match &old {
        Some(old) => file.set_permissions(old.permissions()),
        None => Ok(()),
    }
    .and_then(|()| write(&mut file));
    drop(file);
    if let Err(error) = written {
        // The write error is the one to report.
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    fs::rename(&temporary, &target).inspect_err(|_| {
        // The rename error is the one to report.
        let _ = fs::remove_file(&temporary);
    })
}

/// Creates a file that must not exist yet and removes it again if `write` fails.
fn write_new(
    path: &Path,
    create: &OpenOptions,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let mut file = create.open(path)?;
    let written = write(&mut file);
    drop(file);
    written.inspect_err(|_| {
        // The write error is the one to report.
        let _ = fs::remove_file(path);
    })
}

/// Whether both paths lead to one existing file. Two hard links are two files here; replacing one of them leaves
/// the other as it was.
fn same_file(a: &Path, b: &Path) -> bool {
    matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(a), Ok(b)) if a == b)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};

    use super::{initial_capacity, read_capped, write_output};

    #[test]
    fn the_reservation_follows_the_file_length_up_to_the_cap() {
        assert_eq!(initial_capacity(0, 100), 1);
        assert_eq!(initial_capacity(40, 100), 41);
        assert_eq!(initial_capacity(100, 100), 101);
        // A file larger than the cap, or a length that does not fit, reserves no more than the cap needs.
        assert_eq!(initial_capacity(5_000, 100), 101);
        assert_eq!(initial_capacity(u64::MAX, 100), 101);
    }

    #[test]
    fn a_read_at_the_cap_does_not_grow_the_vector() {
        let data = vec![7u8; 1000];
        let bytes = read_capped(&data[..], 1000, 1000).unwrap().unwrap();
        assert_eq!(bytes, data);
        assert_eq!(bytes.capacity(), 1001, "the buffer grew while reading");
    }

    #[test]
    fn a_stale_temporary_does_not_make_force_fail() {
        let directory = std::env::temp_dir().join(format!("pcapkit-stale-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let output = directory.join("out");
        std::fs::write(&output, b"old").unwrap();
        let stale = directory.join(format!("out.{}.tmp", std::process::id()));
        std::fs::write(&stale, b"leftover").unwrap();
        write_output(&output, true, |file| file.write_all(b"new")).unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"new");
        assert_eq!(std::fs::read(&stale).unwrap(), b"leftover");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_failed_write_leaves_the_output_as_it_was() {
        let directory = std::env::temp_dir().join(format!("pcapkit-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let output = directory.join("out");
        let fail = |file: &mut std::fs::File| {
            file.write_all(b"half")?;
            Err(io::Error::other("disk full"))
        };
        assert!(write_output(&output, false, fail).is_err());
        assert!(!output.exists(), "a partial output was left");
        std::fs::write(&output, b"precious").unwrap();
        assert!(write_output(&output, true, fail).is_err());
        assert_eq!(std::fs::read(&output).unwrap(), b"precious");
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn input_above_the_cap_is_refused() {
        assert_eq!(
            read_capped(&b"abc"[..], 3, 3).unwrap().as_deref(),
            Some(&b"abc"[..])
        );
        assert_eq!(read_capped(&b"abcd"[..], 3, 4).unwrap(), None);
        // An endless source stops at the cap.
        assert_eq!(read_capped(std::io::repeat(0), 1000, 0).unwrap(), None);
    }
}
