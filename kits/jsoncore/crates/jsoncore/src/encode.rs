//! The encoder.
//!
//! Writing is iterative: an explicit stack, no more than `max_depth` frames deep, replaces recursion, so a hand-built
//! deep `Value` returns `Limit(Depth)` and never overflows the call stack.
//!
//! Known limit: dropping a very deep `Value` is still recursive (the compiler-generated `Drop`). Making it iterative
//! needs a `Drop` impl on `Value`, which forbids moving out of its variants for every other module, so it is not done
//! here; `ROADMAP.md` carries the note on row `encode_limits`.

use crate::{EncodeOptions, Error, ErrorKind, LimitKind, Number, Value};

/// Where the encoder is in one open container.
enum Items<'a> {
    Array(std::slice::Iter<'a, Value>),
    Object(std::vec::IntoIter<&'a (String, Value)>),
}

struct Frame<'a> {
    items: Items<'a>,
    first: bool,
}

fn fail(kind: ErrorKind) -> Error {
    Error {
        kind,
        offset: 0,
        line: 0,
        column: 0,
    }
}

/// Encodes a value to UTF-8 JSON bytes (RFC 8259).
///
/// Output is deterministic. Strings escape `"`, `\`, U+0000 to U+001F (as `\b \f \n \r \t` or lowercase `\u00xx`),
/// U+2028 and U+2029; `/` and every other character are written raw. Integers print exactly; an `F64` prints as the
/// shortest decimal that parses back to the same bits and always carries `.` or an exponent.
///
/// # Errors
/// `NonFinite` for a NaN or infinite `F64`; `Limit(Depth)` when containers nest deeper than
/// `EncodeOptions::max_depth`.
pub fn encode(value: &Value, options: &EncodeOptions) -> Result<Vec<u8>, Error> {
    let mut out: Vec<u8> = Vec::new();
    let mut stack: Vec<Frame<'_>> = Vec::new();
    let mut pending: Option<&Value> = Some(value);
    loop {
        if let Some(v) = pending.take() {
            match v {
                Value::Null => out.extend_from_slice(b"null"),
                Value::Bool(true) => out.extend_from_slice(b"true"),
                Value::Bool(false) => out.extend_from_slice(b"false"),
                Value::Number(n) => write_number(&mut out, *n)?,
                Value::String(s) => write_string(&mut out, s),
                Value::Array(a) => {
                    enter(&stack, options)?;
                    out.push(b'[');
                    stack.push(Frame {
                        items: Items::Array(a.iter()),
                        first: true,
                    });
                }
                Value::Object(m) => {
                    enter(&stack, options)?;
                    out.push(b'{');
                    let mut members: Vec<&(String, Value)> = m.iter().collect();
                    if options.sort_keys {
                        // `str` orders by bytes, which for UTF-8 is code point order; the sort is stable.
                        members.sort_by(|a, b| a.0.cmp(&b.0));
                    }
                    stack.push(Frame {
                        items: Items::Object(members.into_iter()),
                        first: true,
                    });
                }
            }
            continue;
        }
        let depth = stack.len();
        let Some(frame) = stack.last_mut() else {
            break;
        };
        let was_first = frame.first;
        let (next, closer) = match &mut frame.items {
            Items::Array(it) => (it.next().map(|v| (None, v)), b']'),
            Items::Object(it) => (it.next().map(|(k, v)| (Some(k.as_str()), v)), b'}'),
        };
        if let Some((key, v)) = next {
            frame.first = false;
            if !was_first {
                out.push(b',');
            }
            newline(&mut out, options, depth);
            if let Some(k) = key {
                write_string(&mut out, k);
                out.push(b':');
                if options.indent.is_some() {
                    out.push(b' ');
                }
            }
            pending = Some(v);
        } else {
            stack.pop();
            if !was_first {
                newline(&mut out, options, stack.len());
            }
            out.push(closer);
        }
    }
    Ok(out)
}

/// Checks that one more container may be opened.
fn enter(stack: &[Frame<'_>], options: &EncodeOptions) -> Result<(), Error> {
    if stack.len() >= options.max_depth {
        Err(fail(ErrorKind::Limit(LimitKind::Depth)))
    } else {
        Ok(())
    }
}

/// In pretty mode, a line break and `depth` levels of indent.
fn newline(out: &mut Vec<u8>, options: &EncodeOptions, depth: usize) {
    if let Some(width) = options.indent {
        out.push(b'\n');
        out.resize(out.len().saturating_add(width.saturating_mul(depth)), b' ');
    }
}

fn write_number(out: &mut Vec<u8>, n: Number) -> Result<(), Error> {
    match n {
        Number::I64(i) => out.extend_from_slice(i.to_string().as_bytes()),
        Number::U64(u) => out.extend_from_slice(u.to_string().as_bytes()),
        Number::F64(f) => {
            if !f.is_finite() {
                return Err(fail(ErrorKind::NonFinite));
            }
            let magnitude = f.abs();
            // `{}` and `{:e}` both give the shortest digits that round-trip; `{}` never uses an exponent, so very
            // large and very small magnitudes use `{:e}` to stay short.
            let mut text = if magnitude != 0.0 && !(1e-5..1e16).contains(&magnitude) {
                format!("{f:e}")
            } else {
                format!("{f}")
            };
            if !text.contains(['.', 'e']) {
                text.push_str(".0");
            }
            out.extend_from_slice(text.as_bytes());
        }
    }
    Ok(())
}

fn hex_digit(v: u32) -> u8 {
    char::from_digit(v & 0xf, 16)
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(b'0')
}

fn write_string(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{2028}' => out.extend_from_slice(b"\\u2028"),
            '\u{2029}' => out.extend_from_slice(b"\\u2029"),
            c if u32::from(c) < 0x20 => {
                let v = u32::from(c);
                out.extend_from_slice(b"\\u00");
                out.push(hex_digit(v >> 4));
                out.push(hex_digit(v));
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}
