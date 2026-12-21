//! Reading an input as PEM entries or one DER structure, including the legacy encrypted PEM that the pemkit core
//! refuses (its `Proc-Type` headers) so that `inspect`, `check` and `fingerprint` can still name those blocks.

use crate::io::{Buf, CliError, printable};
use pemkit::pem::{self, Mode};
use pemkit::{Label, PemError, base64};

/// One block of a PEM text.
pub(crate) enum Entry {
    /// An ordinary block: its label and decoded octets.
    Plain { label: String, data: Buf },
    /// A legacy `Proc-Type: 4,ENCRYPTED` block: its label and the length of the encrypted octets.
    LegacyEncrypted { label: String, octets: usize },
    /// A block with headers that is not a well-formed legacy encrypted block.
    LegacyBad { label: String, why: &'static str },
}

impl Entry {
    pub(crate) fn label(&self) -> &str {
        match self {
            Self::Plain { label, .. }
            | Self::LegacyEncrypted { label, .. }
            | Self::LegacyBad { label, .. } => label,
        }
    }
}

/// What the input holds.
pub(crate) enum Parsed {
    /// PEM text, one entry per block.
    Pem(Vec<Entry>),
    /// Anything without a `-----BEGIN ` line is taken as DER.
    Der(Buf),
}

fn looks_like_pem(data: &[u8]) -> bool {
    data.windows(11).any(|w| w == b"-----BEGIN ")
}

pub(crate) fn parse(buf: Buf, mode: Mode) -> Result<Parsed, CliError> {
    if buf.0.is_empty() {
        return Err(CliError::rejected("the input is empty"));
    }
    if !looks_like_pem(&buf.0) {
        return Ok(Parsed::Der(buf));
    }
    let text = std::str::from_utf8(&buf.0)
        .map_err(|_| CliError::rejected("the input holds PEM boundaries but is not text"))?;
    match pem::parse_all_with(text, mode) {
        Ok(blocks) => Ok(Parsed::Pem(
            blocks
                .into_iter()
                .map(|mut b| Entry::Plain {
                    label: std::mem::take(&mut b.label),
                    data: Buf(std::mem::take(&mut b.data)),
                })
                .collect(),
        )),
        Err(PemError::EncapsulatedHeader) => legacy_scan(text).map(Parsed::Pem),
        Err(e) => Err(CliError::rejected(format!("PEM: {e}"))),
    }
}

/// Every block of a text that has encapsulated headers: blocks without headers decode as usual, a block with
/// `Proc-Type: 4,ENCRYPTED` and `DEK-Info` is reported by its size, anything else with headers is bad.
fn legacy_scan(text: &str) -> Result<Vec<Entry>, CliError> {
    let mut out = Vec::new();
    let mut open: Option<(String, Vec<&str>)> = None;
    for raw in text.lines() {
        let line = raw.trim_end();
        match &mut open {
            None => {
                if let Some(label) = line
                    .strip_prefix("-----BEGIN ")
                    .and_then(|r| r.strip_suffix("-----"))
                {
                    if out.len() >= pem::MAX_BLOCKS {
                        return Err(CliError::rejected("too many PEM blocks"));
                    }
                    open = Some((label.to_owned(), Vec::new()));
                }
            }
            Some((label, lines)) => {
                if line == format!("-----END {label}-----") {
                    out.push(legacy_entry(label, lines));
                    open = None;
                } else if line.starts_with("-----") {
                    return Err(CliError::rejected("PEM: a block is not closed"));
                } else {
                    lines.push(line);
                }
            }
        }
    }
    if open.is_some() {
        return Err(CliError::rejected("PEM: a block is not closed"));
    }
    Ok(out)
}

fn legacy_entry(label: &str, lines: &[&str]) -> Entry {
    let label = label.to_owned();
    let (headers, body): (Vec<&str>, Vec<&str>) = lines
        .iter()
        .copied()
        .filter(|l| !l.is_empty())
        .partition(|l| l.contains(':'));
    let b64: String = body.concat();
    let Ok(data) = base64::decode(b64.as_bytes()) else {
        return Entry::LegacyBad {
            label,
            why: "the base64 text is not valid",
        };
    };
    let data = Buf(data);
    if headers.is_empty() {
        return Entry::Plain { label, data };
    }
    let proc_ok = headers.iter().any(|h| h.trim() == "Proc-Type: 4,ENCRYPTED");
    let dek_ok = headers.iter().any(|h| h.starts_with("DEK-Info:"));
    if proc_ok && dek_ok && headers.len() == 2 && !data.0.is_empty() && data.0.len() % 16 == 0 {
        Entry::LegacyEncrypted {
            label,
            octets: data.0.len(),
        }
    } else {
        Entry::LegacyBad {
            label,
            why: "encapsulated headers other than a well-formed Proc-Type and DEK-Info",
        }
    }
}

/// A label made printable for messages.
pub(crate) fn shown(label: &str) -> String {
    printable(label)
}

/// The label of an entry as the key loaders classify it.
pub(crate) fn kind(label: &str) -> Label {
    Label::of(label)
}
