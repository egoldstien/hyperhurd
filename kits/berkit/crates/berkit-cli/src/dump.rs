//! `dump`: an indented tree of tags, lengths and decoded values.

use crate::input::hex;
use crate::names::{clause, oid_name, universal_name};
use crate::tree::{Stop, Visit, node_problem, walk};
use berkit::length::Length;
use berkit::tag::Class;
use berkit::tlv::{Limits, Tlv};
use berkit::{Mode, bitstring, boolean, integer, oid, real};
use std::fmt::Write as _;
use std::io::Write;

/// How a dump runs.
pub struct Opts {
    /// BER or DER.
    pub mode: Mode,
    /// Nesting limit.
    pub limits: Limits,
    /// Elements printed before the dump stops.
    pub max_elements: usize,
    /// Octets of output before the dump stops.
    pub max_output: usize,
    /// Print the offset of each element.
    pub offsets: bool,
}

/// What a dump found.
pub struct Report {
    /// Elements whose form or contents broke a rule of the mode.
    pub bad_nodes: usize,
    /// Why the dump ended early, if it did.
    pub stop: Option<Stop>,
}

const MAX_HEX_OCTETS: usize = 32;
const MAX_TEXT_CHARS: usize = 64;
const MAX_ARCS: usize = 128;

fn hex_trunc(b: &[u8]) -> String {
    if b.len() <= MAX_HEX_OCTETS {
        hex(b)
    } else {
        format!("{}...", hex(&b[..MAX_HEX_OCTETS]))
    }
}

/// A quoted string: ASCII printable as is, everything else escaped, so no octet of the input can steer a terminal.
fn quote(chars: impl Iterator<Item = char>) -> String {
    let mut s = String::from("\"");
    for (n, c) in chars.enumerate() {
        if n == MAX_TEXT_CHARS {
            s.push_str("...");
            break;
        }
        match c {
            '"' | '\\' => {
                s.push('\\');
                s.push(c);
            }
            ' '..='~' => s.push(c),
            _ => {
                let _ = write!(s, "\\u{{{:x}}}", u32::from(c));
            }
        }
    }
    s.push('"');
    s
}

fn text_of(number: u64, content: &[u8]) -> String {
    match number {
        12 => match std::str::from_utf8(content) {
            Ok(s) => quote(s.chars()),
            Err(_) => format!("0x{}", hex_trunc(content)),
        },
        30 if content.len() % 2 == 0 => quote(
            char::decode_utf16(
                content
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]])),
            )
            .map(|r| r.unwrap_or('\u{fffd}')),
        ),
        28 if content.len() % 4 == 0 => quote(content.chunks_exact(4).map(|c| {
            char::from_u32(u32::from_be_bytes([c[0], c[1], c[2], c[3]])).unwrap_or('\u{fffd}')
        })),
        _ => quote(content.iter().map(|&b| {
            if b.is_ascii() {
                char::from(b)
            } else {
                '\u{fffd}'
            }
        })),
    }
}

fn integer_text(content: &[u8], mode: Mode) -> String {
    match integer::decode(content, mode) {
        Ok(i) => match i.to_i128() {
            Some(v) => v.to_string(),
            None => format!(
                "{} {} octets 0x{}",
                if i.is_negative() {
                    "negative"
                } else {
                    "positive"
                },
                i.as_bytes().len(),
                hex_trunc(i.as_bytes())
            ),
        },
        Err(_) => format!("0x{}", hex_trunc(content)),
    }
}

fn oid_text(content: &[u8], mode: Mode) -> String {
    let Ok(o) = oid::ObjectIdentifier::decode(content, mode) else {
        return format!("0x{}", hex_trunc(content));
    };
    let mut s = String::new();
    for (n, arc) in o.arcs().enumerate() {
        if n == MAX_ARCS {
            s.push_str("....");
            break;
        }
        if n > 0 {
            s.push('.');
        }
        match arc.to_u128() {
            Some(v) => {
                let _ = write!(s, "{v}");
            }
            None => {
                let _ = write!(s, "<big:{}>", hex_trunc(arc.octets()));
            }
        }
    }
    match oid_name(&s) {
        Some(name) => format!("{s} ({name})"),
        None => s,
    }
}

/// The decoded value of a primitive element, or `None` when there is nothing to show.
fn value(t: &Tlv<'_>, mode: Mode) -> Option<String> {
    let c = t.content();
    let tag = t.tag();
    if tag.class != Class::Universal {
        return Some(format!("0x{}", hex_trunc(c)));
    }
    Some(match tag.number {
        1 => match boolean::decode(c, mode) {
            Ok(true) => "TRUE".to_string(),
            Ok(false) => "FALSE".to_string(),
            Err(_) => format!("0x{}", hex_trunc(c)),
        },
        2 | 10 => integer_text(c, mode),
        3 => match bitstring::BitString::decode(c, mode, false) {
            Ok(b) => format!(
                "{} bits, {} unused, 0x{}",
                b.bit_len(),
                b.unused_bits(),
                hex_trunc(b.data())
            ),
            Err(_) => format!("0x{}", hex_trunc(c)),
        },
        5 => return None,
        6 => oid_text(c, mode),
        9 => match real::decode(c, mode) {
            Ok(r) => match r.kind() {
                real::Kind::Zero => "0".to_string(),
                real::Kind::PlusInfinity => "+INF".to_string(),
                real::Kind::MinusInfinity => "-INF".to_string(),
                real::Kind::NotANumber => "NaN".to_string(),
                real::Kind::MinusZero => "-0".to_string(),
                real::Kind::Binary { .. } => format!("binary 0x{}", hex_trunc(c)),
                real::Kind::Decimal { .. } => format!("decimal 0x{}", hex_trunc(c)),
            },
            Err(_) => format!("0x{}", hex_trunc(c)),
        },
        7 | 12 | 18..=22 | 25..=28 | 30 | 23 | 24 => text_of(tag.number, c),
        _ => format!("0x{}", hex_trunc(c)),
    })
}

fn name_of(t: &Tlv<'_>) -> String {
    let tag = t.tag();
    match tag.class {
        Class::Universal => universal_name(tag.number)
            .map_or_else(|| format!("UNIVERSAL {}", tag.number), str::to_string),
        Class::Application => format!("[APPLICATION {}]", tag.number),
        Class::ContextSpecific => format!("[{}]", tag.number),
        Class::Private => format!("[PRIVATE {}]", tag.number),
    }
}

/// Dump `input` to `out`. Stops at the first structural fault, at a limit, or when writing fails; what was
/// printed before that stays printed.
pub fn dump(input: &[u8], o: &Opts, out: &mut dyn Write) -> Report {
    let mut elements = 0usize;
    let mut bad_nodes = 0usize;
    let mut written = 0usize;
    let mut visit = |t: &Tlv<'_>, depth: usize, base: usize| -> Result<(), Stop> {
        if elements >= o.max_elements {
            return Err(Stop::Limit(format!(
                "element limit of {} reached (--max-elements)",
                o.max_elements
            )));
        }
        let mut line = String::new();
        if o.offsets {
            let _ = write!(line, "{:>8}  ", base + t.offset());
        }
        for _ in 0..depth {
            line.push_str("  ");
        }
        let form = if t.is_constructed() { "cons" } else { "prim" };
        let len = match t.length() {
            Length::Definite(n) => n.to_string(),
            Length::Indefinite => "indef".to_string(),
        };
        let _ = write!(
            line,
            "{} {form} hl={} l={len}",
            name_of(t),
            t.header().len()
        );
        if !t.is_constructed() {
            if let Some(v) = value(t, o.mode) {
                let _ = write!(line, " : {v}");
            }
        }
        if let Some(e) = node_problem(t, o.mode) {
            bad_nodes += 1;
            let _ = write!(
                line,
                "  !! {} at {} ({})",
                e.class.name(),
                base + e.offset,
                clause(e.class)
            );
        }
        line.push('\n');
        if written + line.len() > o.max_output {
            return Err(Stop::Limit(format!(
                "output limit of {} octets reached (--max-output)",
                o.max_output
            )));
        }
        out.write_all(line.as_bytes()).map_err(Stop::Io)?;
        written += line.len();
        elements += 1;
        Ok(())
    };
    let visit: &mut Visit<'_, '_> = &mut visit;
    let stop = walk(input, o.mode, &o.limits, true, visit).err();
    Report { bad_nodes, stop }
}
