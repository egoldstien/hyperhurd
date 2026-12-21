//! Reading the input: a file or standard input, bounded, PEM or DER, never a private key.

use std::fmt;
use std::io::Read;

use pemkit::Label;
use pemkit::pem::{Mode, parse_all_with};

use crate::args::Format;

/// The most octets read from one input.
pub const MAX_INPUT: usize = 16 << 20;
/// The most PEM blocks of the wanted kind that are processed.
pub const MAX_OBJECTS: usize = 64;

/// Why an input was not used. No variant carries input octets.
#[derive(Debug, PartialEq, Eq)]
pub enum InputError {
    /// The file could not be opened or read (the operating system's message).
    Io(String),
    /// More than [`MAX_INPUT`] octets.
    TooLarge,
    /// PEM was asked for and the input is not UTF-8 text.
    NotText,
    /// A block whose label names a private key. Its content was not decoded.
    PrivateKey,
    /// The PEM text is malformed (pemkit's description).
    Pem(String),
    /// No block of the wanted kind.
    NoBlock(&'static str),
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "cannot read the input: {e}"),
            Self::TooLarge => write!(f, "the input is larger than {MAX_INPUT} octets"),
            Self::NotText => f.write_str("--pem was given but the input is not text"),
            Self::PrivateKey => f.write_str(
                "refusing the input: it contains a PRIVATE KEY block (this tool reads public data only; the block was not decoded)",
            ),
            Self::Pem(e) => write!(f, "malformed PEM: {e}"),
            Self::NoBlock(what) => write!(f, "the input holds no {what}"),
        }
    }
}

/// Read at most [`MAX_INPUT`] octets from the file or from `stdin` (`None` or `-`).
///
/// # Errors
///
/// [`InputError::Io`] or [`InputError::TooLarge`].
pub fn read_source(file: Option<&str>, stdin: &mut dyn Read) -> Result<Vec<u8>, InputError> {
    let limit = (MAX_INPUT + 1) as u64;
    let mut buf = Vec::new();
    let read = match file {
        None | Some("-") => stdin.take(limit).read_to_end(&mut buf),
        Some(path) => std::fs::File::open(path).and_then(|f| f.take(limit).read_to_end(&mut buf)),
    };
    read.map_err(|e| InputError::Io(e.kind().to_string()))?;
    if buf.len() > MAX_INPUT {
        return Err(InputError::TooLarge);
    }
    Ok(buf)
}

/// The objects of one input and what was passed over.
#[derive(Debug, Default)]
pub struct Objects {
    /// The DER octets of each object, in input order.
    pub items: Vec<Vec<u8>>,
    /// One note per block that was skipped, for standard error.
    pub notes: Vec<String>,
}

fn names_a_private_key(text: &str) -> bool {
    text.lines().any(|l| {
        let l = l.trim_start();
        l.starts_with("-----BEGIN ") && l.contains("PRIVATE KEY")
    })
}

fn has_boundary(raw: &[u8]) -> bool {
    raw.windows(11).any(|w| w == b"-----BEGIN ")
}

/// Split `raw` into DER objects. `want` is the block kind taken from PEM and `what` its name for messages.
///
/// # Errors
///
/// See [`InputError`].
pub fn objects(
    raw: &[u8],
    format: Format,
    want: Label,
    what: &'static str,
) -> Result<Objects, InputError> {
    let pem = match format {
        Format::Pem => true,
        Format::Der => false,
        Format::Auto => has_boundary(raw),
    };
    if !pem {
        return Ok(Objects {
            items: vec![raw.to_vec()],
            notes: Vec::new(),
        });
    }
    let text = std::str::from_utf8(raw).map_err(|_| InputError::NotText)?;
    if names_a_private_key(text) {
        return Err(InputError::PrivateKey);
    }
    let blocks = parse_all_with(text, Mode::Lenient).map_err(|e| InputError::Pem(e.to_string()))?;
    let mut out = Objects::default();
    let mut beyond = 0usize;
    for mut block in blocks {
        if block.kind() != want {
            let label = crate::out::clip(&block.label, 40);
            out.notes.push(format!("skipped a `{label}` block"));
        } else if out.items.len() < MAX_OBJECTS {
            out.items.push(std::mem::take(&mut block.data));
        } else {
            beyond += 1;
        }
    }
    if beyond > 0 {
        out.notes.push(format!(
            "{beyond} further {what} blocks were not read (limit {MAX_OBJECTS})"
        ));
    }
    if out.items.is_empty() {
        return Err(InputError::NoBlock(what));
    }
    Ok(out)
}
