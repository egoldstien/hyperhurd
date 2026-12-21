//! `vmlinuxkit [--json|--text] [--recover] FILE...`: prints what each file is and, when asked, the symbol and
//! export tables recovered from it. Read-only: it never writes, extracts, decompresses, boots or executes anything.

mod args;
mod extra;
mod json;
mod recover;
mod text;

use args::{Command, Format};
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;

/// Files larger than this are refused instead of read whole; it bounds the memory the command uses.
const MAX_BYTES: u64 = 256 << 20;

const USAGE: &str = "usage: vmlinuxkit [--json|--text] [--recover] [--symbols] [--exports] FILE...\n\
prints what each Linux kernel image is (default: one JSON object per line)\n\
  --json  machine-readable output (default)\n\
  --text  human-readable output\n\
  --recover  also search for kallsyms, the export tables, the uts name and the embedded config;\n\
             a summary, each table with its method (header or heuristic) and the checks passed\n\
  --symbols  with --recover (implied), list every kallsyms symbol\n\
  --exports  with --recover (implied), list every exported symbol\n\
  -h, --help, -V, --version\n\
exit status: 0 all identified, 1 some file unknown, 2 error";

fn read_capped(path: &Path) -> io::Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    if file.metadata()?.is_dir() {
        return Err(io::Error::other("is a directory"));
    }
    let mut data = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_BYTES {
        return Err(io::Error::other("file is larger than 256 MiB"));
    }
    Ok(data)
}

/// Writes one file's report, and the recovery report after it when asked for.
fn print(
    out: &mut impl Write,
    format: Format,
    recover: Option<recover::Lists>,
    shown: &str,
    report: &vmlinuxkit::Report<'_>,
    data: &[u8],
) -> io::Result<()> {
    let found = recover.map(|lists| (recover::Recovery::gather(report, data), lists));
    match format {
        Format::Json => {
            let mut line = json::render_full(shown, report, data);
            if let Some((r, lists)) = &found {
                line.pop(); // the closing brace, written again after the recovery member
                out.write_all(line.as_bytes())?;
                recover::json(out, r, *lists)?;
                line = "}".to_string();
            }
            writeln!(out, "{line}")?;
        }
        Format::Text => {
            out.write_all(text::render_full(shown, report, data).as_bytes())?;
            if let Some((r, lists)) = &found {
                recover::text(out, r, *lists)?;
            }
        }
    }
    out.flush()
}

fn main() -> ExitCode {
    let (format, recover, files) = match args::parse(std::env::args_os().skip(1)) {
        Ok(Command::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Command::Version) => {
            println!("vmlinuxkit {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Ok(Command::Identify {
            format,
            recover,
            files,
        }) => (format, recover, files),
        Err(msg) => {
            eprintln!("vmlinuxkit: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let mut unknown = false;
    let mut failed = false;
    let mut out = io::BufWriter::new(io::stdout().lock());
    for path in &files {
        let shown = path.to_string_lossy();
        match read_capped(Path::new(path)) {
            Ok(data) => {
                let report = vmlinuxkit::identify(&data);
                unknown |= report.kind == vmlinuxkit::Kind::Unknown;
                if print(&mut out, format, recover, &shown, &report, &data).is_err() {
                    return ExitCode::from(2);
                }
            }
            Err(e) => {
                eprintln!("vmlinuxkit: {}: {e}", text::escape(&shown));
                failed = true;
            }
        }
    }
    if failed {
        ExitCode::from(2)
    } else if unknown {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
