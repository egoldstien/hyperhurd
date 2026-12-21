//! The parser: strict RFC 8259, bounded by [`crate::Limits`].
//!
//! Recursion depth is bounded by `Limits::max_depth`, checked on entry to each container. Every limit is checked before
//! the allocation it guards.

use std::collections::HashMap;

use crate::{BigIntegers, DuplicateKeys, Error, ErrorKind, LimitKind, Number, Options, Value};

/// Members compared linearly before an index is built.
const LINEAR_MEMBERS: usize = 8;

/// Parses one JSON text (RFC 8259 `JSON-text`) from UTF-8 bytes under `options`.
///
/// # Errors
/// Any grammar violation, invalid UTF-8, a byte order mark, a number out of range, a rejected duplicate name or an
/// exceeded limit; the error carries the byte offset and the 1-based line and column.
pub fn parse(input: &[u8], options: &Options) -> Result<Value, Error> {
    let mut p = Parser {
        input,
        pos: 0,
        options,
        nodes: 0,
    };
    if input.len() > options.limits.max_input_bytes {
        return Err(p.err(ErrorKind::Limit(LimitKind::Input), 0));
    }
    if input.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(p.err(ErrorKind::ByteOrderMark, 0));
    }
    p.skip_ws();
    let value = p.value(0)?;
    p.skip_ws();
    if p.pos < input.len() {
        return Err(p.err(ErrorKind::TrailingContent, p.pos));
    }
    Ok(value)
}

struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
    options: &'a Options,
    nodes: usize,
}

impl Parser<'_> {
    /// Builds an error at `offset`, computing line and column from the input prefix.
    fn err(&self, kind: ErrorKind, offset: usize) -> Error {
        let offset = offset.min(self.input.len());
        let prefix = self.input.get(..offset).unwrap_or_default();
        #[allow(clippy::naive_bytecount)] // no dependencies, and this runs once, on the error path
        let line = prefix
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            .saturating_add(1);
        let column = match prefix.iter().rposition(|&b| b == b'\n') {
            Some(i) => offset.saturating_sub(i),
            None => offset.saturating_add(1),
        };
        Error {
            kind,
            offset,
            line,
            column,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn bump(&mut self) {
        self.pos = self.pos.saturating_add(1);
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.bump();
        }
    }

    /// The error for the byte at the current position: end of input, or a byte the grammar does not allow.
    fn unexpected(&self) -> Error {
        match self.peek() {
            None => self.err(ErrorKind::UnexpectedEnd, self.pos),
            Some(_) => self.err(ErrorKind::UnexpectedByte, self.pos),
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > self.options.limits.max_nodes {
            return Err(self.err(ErrorKind::Limit(LimitKind::Nodes), self.pos));
        }
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.string().map(Value::String),
            Some(b't') => self.literal(b"true", Value::Bool(true)),
            Some(b'f') => self.literal(b"false", Value::Bool(false)),
            Some(b'n') => self.literal(b"null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number().map(Value::Number),
            _ => Err(self.unexpected()),
        }
    }

    fn literal(&mut self, word: &[u8], value: Value) -> Result<Value, Error> {
        for &expected in word {
            if self.peek() != Some(expected) {
                return Err(self.unexpected());
            }
            self.bump();
        }
        Ok(value)
    }

    /// Checks depth on entry to a container and returns the depth of its children.
    fn enter(&self, depth: usize) -> Result<usize, Error> {
        if depth >= self.options.limits.max_depth {
            return Err(self.err(ErrorKind::Limit(LimitKind::Depth), self.pos));
        }
        Ok(depth.saturating_add(1))
    }

    fn array(&mut self, depth: usize) -> Result<Value, Error> {
        let child_depth = self.enter(depth)?;
        self.bump();
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(Value::Array(items));
        }
        loop {
            if items.len() >= self.options.limits.max_array_len {
                return Err(self.err(ErrorKind::Limit(LimitKind::ArrayLen), self.pos));
            }
            items.push(self.value(child_depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.bump();
                    self.skip_ws();
                }
                Some(b']') => {
                    self.bump();
                    return Ok(Value::Array(items));
                }
                _ => return Err(self.unexpected()),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, Error> {
        let child_depth = self.enter(depth)?;
        self.bump();
        self.skip_ws();
        let mut members: Vec<(String, Value)> = Vec::new();
        let mut index: Option<HashMap<String, usize>> = None;
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(Value::Object(members));
        }
        loop {
            if self.peek() != Some(b'"') {
                return Err(self.unexpected());
            }
            let key_offset = self.pos;
            let key = self.string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.unexpected());
            }
            self.bump();
            self.skip_ws();
            let existing = find_member(&members, &mut index, &key);
            if existing.is_some() && self.options.duplicate_keys == DuplicateKeys::Reject {
                return Err(self.err(ErrorKind::DuplicateKey, key_offset));
            }
            let value = self.value(child_depth)?;
            if let Some(i) = existing {
                if self.options.duplicate_keys == DuplicateKeys::LastWins {
                    if let Some(slot) = members.get_mut(i) {
                        slot.1 = value;
                    }
                }
            } else {
                if members.len() >= self.options.limits.max_object_len {
                    return Err(self.err(ErrorKind::Limit(LimitKind::ObjectLen), key_offset));
                }
                if let Some(map) = index.as_mut() {
                    map.insert(key.clone(), members.len());
                }
                members.push((key, value));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.bump();
                    self.skip_ws();
                }
                Some(b'}') => {
                    self.bump();
                    return Ok(Value::Object(members));
                }
                _ => return Err(self.unexpected()),
            }
        }
    }

    /// Appends `text` to `out` if the string limit allows it; `at` is the offset reported on failure.
    fn push_str(&self, out: &mut String, text: &str, at: usize) -> Result<(), Error> {
        match out.len().checked_add(text.len()) {
            Some(total) if total <= self.options.limits.max_string_bytes => {
                out.push_str(text);
                Ok(())
            }
            _ => Err(self.err(ErrorKind::Limit(LimitKind::String), at)),
        }
    }

    fn string(&mut self) -> Result<String, Error> {
        self.bump();
        let max = self.options.limits.max_string_bytes;
        let mut out = String::new();
        loop {
            let run_start = self.pos;
            let budget = max.saturating_sub(out.len());
            while let Some(b) = self.peek() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                if self.pos.saturating_sub(run_start) >= budget {
                    return Err(self.err(ErrorKind::Limit(LimitKind::String), run_start));
                }
                self.bump();
            }
            let run = self.input.get(run_start..self.pos).unwrap_or_default();
            if !run.is_empty() {
                match std::str::from_utf8(run) {
                    Ok(text) => self.push_str(&mut out, text, run_start)?,
                    Err(e) => {
                        let at = run_start.saturating_add(e.valid_up_to());
                        return Err(self.err(ErrorKind::InvalidUtf8, at));
                    }
                }
            }
            match self.peek() {
                None => return Err(self.err(ErrorKind::UnexpectedEnd, self.pos)),
                Some(b'"') => {
                    self.bump();
                    return Ok(out);
                }
                Some(b'\\') => self.escape(&mut out)?,
                Some(_) => return Err(self.err(ErrorKind::ControlCharacter, self.pos)),
            }
        }
    }

    /// Decodes one escape; `self.pos` is at the backslash.
    fn escape(&mut self, out: &mut String) -> Result<(), Error> {
        let start = self.pos;
        self.bump();
        let c = match self.peek() {
            None => return Err(self.err(ErrorKind::UnexpectedEnd, self.pos)),
            Some(b'"') => '"',
            Some(b'\\') => '\\',
            Some(b'/') => '/',
            Some(b'b') => '\u{8}',
            Some(b'f') => '\u{c}',
            Some(b'n') => '\n',
            Some(b'r') => '\r',
            Some(b't') => '\t',
            Some(b'u') => {
                self.bump();
                let unit = self.hex4()?;
                return self.unicode_escape(out, start, unit);
            }
            Some(_) => return Err(self.err(ErrorKind::BadEscape, self.pos)),
        };
        self.bump();
        let mut buf = [0u8; 4];
        self.push_str(out, c.encode_utf8(&mut buf), start)
    }

    /// Completes a `\uXXXX` escape whose first unit is `unit`; `start` is the offset of its backslash.
    fn unicode_escape(&mut self, out: &mut String, start: usize, unit: u32) -> Result<(), Error> {
        let decoded = match unit {
            0xD800..=0xDBFF => {
                let second = self.pos;
                if self.input.get(second..second.saturating_add(2)) != Some(b"\\u") {
                    return Err(self.err(ErrorKind::BadSurrogate, start));
                }
                self.bump();
                self.bump();
                let low = self.hex4()?;
                if !(0xDC00..=0xDFFF).contains(&low) {
                    return Err(self.err(ErrorKind::BadSurrogate, second));
                }
                let pair = [unit, low].map(|u| u16::try_from(u).unwrap_or(0xFFFF));
                char::decode_utf16(pair).next().and_then(Result::ok)
            }
            0xDC00..=0xDFFF => return Err(self.err(ErrorKind::BadSurrogate, start)),
            other => char::from_u32(other),
        };
        match decoded {
            Some(c) => {
                let mut buf = [0u8; 4];
                self.push_str(out, c.encode_utf8(&mut buf), start)
            }
            None => Err(self.err(ErrorKind::BadEscape, start)),
        }
    }

    /// Reads exactly four hex digits (either case).
    fn hex4(&mut self) -> Result<u32, Error> {
        let mut v: u32 = 0;
        for _ in 0..4 {
            let Some(b) = self.peek() else {
                return Err(self.err(ErrorKind::UnexpectedEnd, self.pos));
            };
            let Some(d) = char::from(b).to_digit(16) else {
                return Err(self.err(ErrorKind::BadEscape, self.pos));
            };
            v = (v << 4) | d;
            self.bump();
        }
        Ok(v)
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.bump();
        }
        self.pos.saturating_sub(start)
    }

    fn number(&mut self) -> Result<Number, Error> {
        let start = self.pos;
        let negative = self.peek() == Some(b'-');
        if negative {
            self.bump();
        }
        match self.peek() {
            Some(b'0') => {
                self.bump();
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err(ErrorKind::BadNumber, self.pos));
                }
            }
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(self.err(ErrorKind::BadNumber, self.pos)),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.bump();
            if self.digits() == 0 {
                return Err(self.err(ErrorKind::BadNumber, self.pos));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.bump();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.bump();
            }
            if self.digits() == 0 {
                return Err(self.err(ErrorKind::BadNumber, self.pos));
            }
        }
        let bytes = self.input.get(start..self.pos).unwrap_or_default();
        if bytes.len() > self.options.limits.max_number_len {
            return Err(self.err(ErrorKind::Limit(LimitKind::NumberLen), start));
        }
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Err(self.err(ErrorKind::BadNumber, start));
        };
        if is_float {
            return self.float(text, start);
        }
        if text == "-0" {
            return Ok(Number::F64(-0.0));
        }
        if let Ok(n) = text.parse::<i64>() {
            return Ok(Number::I64(n));
        }
        if !negative {
            if let Ok(n) = text.parse::<u64>() {
                return Ok(Number::U64(n));
            }
        }
        match self.options.big_integers {
            BigIntegers::Reject => Err(self.err(ErrorKind::IntegerRange, start)),
            BigIntegers::LossyF64 => self.float(text, start),
        }
    }

    fn float(&self, text: &str, start: usize) -> Result<Number, Error> {
        match text.parse::<f64>() {
            Ok(f) if f.is_finite() => Ok(Number::F64(f)),
            Ok(_) => Err(self.err(ErrorKind::FloatRange, start)),
            Err(_) => Err(self.err(ErrorKind::BadNumber, start)),
        }
    }
}

/// Index of the member named `key`, comparing linearly while the object is small and through a map afterwards.
fn find_member(
    members: &[(String, Value)],
    index: &mut Option<HashMap<String, usize>>,
    key: &str,
) -> Option<usize> {
    if index.is_none() {
        if members.len() <= LINEAR_MEMBERS {
            return members.iter().position(|(k, _)| k == key);
        }
        let map = members
            .iter()
            .enumerate()
            .map(|(i, (k, _))| (k.clone(), i))
            .collect();
        *index = Some(map);
    }
    index.as_ref().and_then(|m| m.get(key).copied())
}
