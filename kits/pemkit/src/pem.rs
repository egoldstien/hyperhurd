//! PEM text (RFC 7468) to octets and back, many blocks per text.
//!
//! The parser is the strict reading of RFC 7468 Figure 1 and Figure 3 plus the tolerances the RFC lists: any of
//! CRLF, CR or LF ends a line (§2¶6, §3 `eol`), blanks at the end of a line are ignored (§2¶7), text before the
//! first boundary is ignored (§2¶1), and other line widths than 64 are accepted (§2¶8 "MAY"). What it refuses:
//! header lines (`Proc-Type:`), blank lines or inner whitespace in the base64 text, a mismatched END label
//! (§2¶2 lets a parser ignore it), non-canonical base64, and, in [`Mode::Strict`], anything but blank lines
//! between blocks or after the last one. [`Mode::Lenient`] ignores such text (the explanatory text RFC 7468
//! §5.2 says tools emit around certificates). The decoded octets are wiped when a [`Block`] is dropped,
//! because the same type carries private keys.

use crate::base64;
use crate::error::PemError;
use crate::label::Label;
use crate::zeroize::{zeroize, zeroize_vec};
use alloc::string::String;
use alloc::vec::Vec;

/// Largest text accepted, in bytes. RFC 7468 Appendix B¶10 calls 16 KiB "large" for one of these structures; a
/// bundle of many certificates is bigger, so the bound is 16 MiB (a policy).
pub const MAX_INPUT: usize = 1 << 24;

/// Most blocks one text may hold (a policy).
pub const MAX_BLOCKS: usize = 4096;

/// Longest base64 line accepted (a policy).
const MAX_LINE: usize = 1024;

/// What to do with text outside the encapsulation boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Mode {
    /// Text before the first block is ignored (RFC 7468 §2¶1); between and after blocks only blank lines.
    #[default]
    Strict,
    /// Any text outside the boundaries is ignored (RFC 7468 §5.2: tools emit explanatory text after the END
    /// line too). A malformed `-----BEGIN` line and everything inside a block is still checked.
    Lenient,
}

/// One decoded block: the label of its boundary lines and the octets between them.
///
/// `Debug` shows the label and the length only; the octets are wiped on drop (best effort, see
/// [`crate::zeroize`]). Because of that `Drop`, move the octets out with [`core::mem::take`].
#[derive(Clone, PartialEq, Eq)]
pub struct Block {
    /// The text after `-----BEGIN `, before the closing five hyphens (for example `CERTIFICATE`).
    pub label: String,
    /// The decoded octets (DER if the producer followed RFC 7468, BER permitted by the RFC).
    pub data: Vec<u8>,
}

impl Block {
    /// The label classified by [`Label::of`].
    #[must_use]
    pub fn kind(&self) -> Label {
        Label::of(&self.label)
    }
}

impl core::fmt::Debug for Block {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Block {{ label: {:?}, data: <{} octets> }}",
            self.label,
            self.data.len()
        )
    }
}

impl Drop for Block {
    fn drop(&mut self) {
        zeroize_vec(&mut self.data);
    }
}

/// Lines split on CRLF, CR or LF (RFC 7468 §2¶6); a final line without a terminator counts. Lazy, so a text
/// made only of line ends costs no memory.
struct Lines<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> Iterator for Lines<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        let b = self.text.as_bytes();
        if self.pos >= b.len() {
            return None;
        }
        let start = self.pos;
        let mut i = start;
        while i < b.len() && b[i] != b'\n' && b[i] != b'\r' {
            i += 1;
        }
        let line = &self.text[start..i];
        if i < b.len() {
            if b[i] == b'\r' && b.get(i + 1) == Some(&b'\n') {
                i += 1;
            }
            i += 1;
        }
        self.pos = i;
        Some(line)
    }
}

fn trim_blanks(s: &str) -> &str {
    s.trim_end_matches([' ', '\t'])
}

fn is_blank(s: &str) -> bool {
    s.chars().all(|c| matches!(c, ' ' | '\t' | '\x0b' | '\x0c'))
}

/// The `label` production of RFC 7468 §3¶8, ¶9: printable ASCII except hyphen-minus, with single hyphens or
/// spaces between characters, none at either end, and empty allowed.
fn label_ok(label: &str) -> bool {
    let b = label.as_bytes();
    let labelchar = |c: u8| (0x21..=0x7e).contains(&c) && c != b'-';
    let mut prev_sep = true; // a separator at the start is not allowed
    for &c in b {
        if labelchar(c) {
            prev_sep = false;
        } else if (c == b'-' || c == b' ') && !prev_sep {
            prev_sep = true;
        } else {
            return false;
        }
    }
    b.is_empty() || !prev_sep
}

/// The label of a `-----BEGIN label-----` line, `Ok(None)` if the line is not a BEGIN line at all.
fn begin_label(line: &str) -> Result<Option<&str>, PemError> {
    let Some(rest) = line.strip_prefix("-----BEGIN ") else {
        return Ok(None);
    };
    let label = rest.strip_suffix("-----").ok_or(PemError::BadBegin)?;
    if label_ok(label) {
        Ok(Some(label))
    } else {
        Err(PemError::BadLabel)
    }
}

fn end_label(line: &str) -> Option<&str> {
    line.strip_prefix("-----END ")?.strip_suffix("-----")
}

/// Decode every block of `text` in [`Mode::Strict`].
///
/// # Errors
///
/// A [`PemError`]: no block at all, a malformed boundary, a missing END, anything but blank lines after the
/// first block that is not part of a block, a header line, a bad base64 line or non-canonical base64.
pub fn parse_all(text: &str) -> Result<Vec<Block>, PemError> {
    parse_all_with(text, Mode::Strict)
}

/// Decode every block of `text` in the given [`Mode`].
///
/// # Errors
///
/// As [`parse_all`]; [`PemError::Garbage`] only in [`Mode::Strict`].
pub fn parse_all_with(text: &str, mode: Mode) -> Result<Vec<Block>, PemError> {
    if text.len() > MAX_INPUT {
        return Err(PemError::TooLarge);
    }
    let mut blocks: Vec<Block> = Vec::new();
    let mut it = Lines { text, pos: 0 };
    while let Some(raw) = it.next() {
        let line = trim_blanks(raw);
        let Some(label) = begin_label(line)? else {
            // Outside a block: text before the first block is allowed, blank lines always.
            if mode == Mode::Lenient || blocks.is_empty() || is_blank(raw) {
                continue;
            }
            return Err(PemError::Garbage);
        };
        if blocks.len() >= MAX_BLOCKS {
            return Err(PemError::TooLarge);
        }
        let mut b64: Vec<u8> = Vec::new();
        let body = read_body(&mut it, label, &mut b64);
        let decoded = body.and_then(|()| base64::decode(&b64));
        zeroize_vec(&mut b64);
        blocks.push(Block {
            label: String::from(label),
            data: decoded?,
        });
    }
    if blocks.is_empty() {
        return Err(PemError::NoBlock);
    }
    Ok(blocks)
}

/// Read the lines of one block after its BEGIN line into `b64`.
fn read_body(it: &mut Lines<'_>, label: &str, b64: &mut Vec<u8>) -> Result<(), PemError> {
    let mut last_len = 0usize;
    for body in it.by_ref() {
        let body = trim_blanks(body);
        if let Some(end) = end_label(body) {
            if end != label {
                return Err(PemError::LabelMismatch);
            }
            if b64.is_empty() {
                return Err(PemError::EmptyBody);
            }
            return Ok(());
        }
        if body.contains(':') {
            return Err(PemError::EncapsulatedHeader);
        }
        if body.is_empty() {
            // `*eolWSP` between the BEGIN line and the base64 text only.
            if b64.is_empty() {
                continue;
            }
            return Err(PemError::BadLine);
        }
        // A line that is shorter than the one before it must be the last one, and every non-final line is a
        // whole number of four-character groups so that no padding sits mid-stream.
        if last_len % 4 != 0 || body.len() > MAX_LINE {
            return Err(PemError::BadLine);
        }
        if body
            .bytes()
            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')))
        {
            return Err(PemError::BadBase64);
        }
        last_len = body.len();
        b64.extend_from_slice(body.as_bytes());
    }
    Err(PemError::MissingEnd)
}

/// Decode the only block of `text`, and refuse input that holds more than one.
///
/// # Errors
///
/// As [`parse_all`]; [`PemError::Garbage`] if a second block follows.
pub fn parse_one(text: &str) -> Result<Block, PemError> {
    let mut all = parse_all(text)?;
    if all.len() != 1 {
        return Err(PemError::Garbage);
    }
    Ok(all.remove(0))
}

/// Encode one block as RFC 7468 Figure 3 asks: 64 characters per line, LF line ends, a final newline.
///
/// # Errors
///
/// [`PemError::BadLabel`] if `label` is not a valid label (RFC 7468 §3¶9).
pub fn encode(label: &str, data: &[u8]) -> Result<String, PemError> {
    if !label_ok(label) {
        return Err(PemError::BadLabel);
    }
    let mut b64 = base64::encode(data);
    let mut out = String::with_capacity(b64.len() + b64.len() / 64 + label.len() * 2 + 40);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        // The base64 alphabet is ASCII, so each chunk is valid UTF-8.
        out.push_str(core::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    // Wipe the working copy of the encoding (the bytes of a `String` are reachable through `into_bytes`).
    let mut bytes = core::mem::take(&mut b64).into_bytes();
    zeroize(&mut bytes);
    Ok(out)
}

/// Encode one block under a known [`Label`].
///
/// # Errors
///
/// [`PemError::BadLabel`] for [`Label::Other`], which has no text.
pub fn encode_labeled(label: Label, data: &[u8]) -> Result<String, PemError> {
    encode(label.as_str().ok_or(PemError::BadLabel)?, data)
}
