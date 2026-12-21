//! Reading the input: bounded, and optionally as hex text or one PEM block.

use std::io::Read;

/// How the input octets are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// The octets themselves.
    Binary,
    /// Hexadecimal digits, with ASCII white space between them allowed.
    Hex,
    /// The first PEM block (RFC 7468 textual encoding), base64 inside.
    Pem,
}

/// Read at most `max` octets from `path` (`None` or `-` is stdin). Memory is bounded by `max`.
pub fn read_bounded(path: Option<&str>, stdin: &mut dyn Read, max: u64) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    match path {
        None | Some("-") => {
            stdin
                .take(max.saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(|e| format!("cannot read standard input: {e}"))?;
        }
        Some(p) => {
            let f = std::fs::File::open(p).map_err(|e| format!("cannot open {p}: {e}"))?;
            f.take(max.saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(|e| format!("cannot read {p}: {e}"))?;
        }
    }
    if buf.len() as u64 > max {
        return Err(format!(
            "input is larger than {max} octets (raise the limit with --max-input)"
        ));
    }
    Ok(buf)
}

/// Decode `raw` as `enc` says.
pub fn decode(raw: Vec<u8>, enc: Encoding) -> Result<Vec<u8>, String> {
    match enc {
        Encoding::Binary => Ok(raw),
        Encoding::Hex => unhex(&raw),
        Encoding::Pem => pem(&raw),
    }
}

fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Hex text to octets; ASCII white space is ignored.
pub fn unhex(text: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(text.len() / 2);
    let mut high: Option<u8> = None;
    for (i, &b) in text.iter().enumerate() {
        if b.is_ascii_whitespace() {
            continue;
        }
        let Some(n) = nibble(b) else {
            return Err(format!("hex input: not a hex digit at text offset {i}"));
        };
        match high.take() {
            None => high = Some(n),
            Some(h) => out.push((h << 4) | n),
        }
    }
    if high.is_some() {
        return Err("hex input: odd number of digits".to_string());
    }
    Ok(out)
}

/// Lower-case hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn b64_value(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Standard base64 with required padding; ASCII white space is ignored.
pub fn base64(text: &str) -> Result<Vec<u8>, String> {
    let sym: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if sym.len() % 4 != 0 {
        return Err("PEM: base64 length is not a multiple of four".to_string());
    }
    let mut out = Vec::with_capacity(sym.len() / 4 * 3);
    let groups = sym.len() / 4;
    for (g, chunk) in sym.chunks(4).enumerate() {
        let last = g + 1 == groups;
        let pad = chunk.iter().rev().take_while(|&&b| b == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return Err("PEM: misplaced base64 padding".to_string());
        }
        let mut acc: u32 = 0;
        for &b in &chunk[..4 - pad] {
            let v = b64_value(b).ok_or_else(|| "PEM: not a base64 character".to_string())?;
            acc = (acc << 6) | u32::from(v);
        }
        acc <<= 6 * u32::from(u8::try_from(pad).unwrap_or(0));
        let bytes = acc.to_be_bytes();
        out.extend_from_slice(&bytes[1..4 - pad]);
    }
    Ok(out)
}

/// The octets of the first PEM block of `raw`.
pub fn pem(raw: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "PEM: input is not text".to_string())?;
    let mut lines = text.lines();
    let label = loop {
        let Some(line) = lines.next() else {
            return Err("PEM: no BEGIN line found".to_string());
        };
        let line = line.trim_end();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            if let Some(label) = rest.strip_suffix("-----") {
                break label.to_string();
            }
        }
    };
    let mut body = String::new();
    let end = format!("-----END {label}-----");
    for line in lines {
        let line = line.trim_end();
        if line == end {
            return base64(&body);
        }
        if line.contains(':') || line.starts_with("-----") {
            return Err("PEM: headers and nested boundaries are not supported".to_string());
        }
        body.push_str(line);
        if body.len() > raw.len() {
            break;
        }
    }
    Err(format!("PEM: no matching END line for {label}"))
}
