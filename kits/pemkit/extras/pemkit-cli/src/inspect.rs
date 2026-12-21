//! `inspect`: one line per block, no key material.

use crate::args::Common;
use crate::describe::{describe, sniff_der};
use crate::input::{Entry, Parsed, kind, parse, shown};
use crate::io::{CliError, Io, read_input};
use pemkit::pem::Mode;

pub(crate) fn run(io: &mut Io<'_>, c: &Common) -> Result<(), CliError> {
    let buf = read_input(io, c.file.as_deref(), c.max_input)?;
    let mut text = String::new();
    match parse(buf, Mode::Lenient)? {
        Parsed::Pem(entries) => {
            for (i, e) in entries.iter().enumerate() {
                let n = i + 1;
                let label = shown(e.label());
                let line = match e {
                    Entry::Plain { label: l, data } => {
                        let base = format!("{n}: {label} ({} octets)", data.0.len());
                        match describe(kind(l), &data.0) {
                            Some(d) => format!("{base} - {d}"),
                            None => base,
                        }
                    }
                    Entry::LegacyEncrypted { octets, .. } => format!(
                        "{n}: {label} ({octets} octets) - legacy encrypted PEM (Proc-Type, DEK-Info), not decrypted"
                    ),
                    Entry::LegacyBad { why, .. } => format!("{n}: {label} - unreadable: {why}"),
                };
                text.push_str(&line);
                text.push('\n');
            }
        }
        Parsed::Der(buf) => {
            let d = sniff_der(&buf.0).and_then(|l| describe(l, &buf.0));
            text = format!(
                "1: (DER, {} octets){}\n",
                buf.0.len(),
                d.map_or_else(
                    || " - not a recognised key structure".to_owned(),
                    |d| format!(" - {d}")
                )
            );
        }
    }
    io.out_text(&text)
}
