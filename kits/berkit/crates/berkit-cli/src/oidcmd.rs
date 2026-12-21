//! `oid`: dotted decimal or name to contents octets, and back.

use crate::names::{oid_by_name, oid_name};
use crate::{EXIT_OK, Fail, args, input};
use berkit::Mode;
use berkit::oid::{ObjectIdentifier, encode_object_identifier_u128};
use berkit::tag::{Class, Tag};
use berkit::tlv::write_tlv;
use std::fmt::Write as _;
use std::io::Write;

const MAX_ARCS: usize = 128;
/// Octets one arc of up to 128 bits can need (ceil(128 / 7)).
const MAX_ARC_OCTETS: usize = 19;

fn parse_dotted(text: &str) -> Result<Vec<u128>, String> {
    let mut arcs = Vec::new();
    for part in text.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("{text:?} is not dotted decimal"));
        }
        if part.len() > 1 && part.starts_with('0') {
            return Err(format!("arc {part:?} has a leading zero"));
        }
        arcs.push(
            part.parse::<u128>()
                .map_err(|_| format!("arc {part} does not fit 128 bits"))?,
        );
        if arcs.len() > MAX_ARCS {
            return Err(format!("more than {MAX_ARCS} arcs"));
        }
    }
    Ok(arcs)
}

fn encode(subject: &str, tlv: bool, out: &mut dyn Write) -> Result<(), Fail> {
    let dotted = if subject.contains('.') || subject.bytes().all(|b| b.is_ascii_digit()) {
        subject
    } else {
        oid_by_name(subject)
            .ok_or_else(|| Fail::Invalid(format!("unknown OID name {subject:?}")))?
    };
    let arcs = parse_dotted(dotted)?;
    let mut buf = vec![0u8; arcs.len() * MAX_ARC_OCTETS + 2];
    let n = encode_object_identifier_u128(&arcs, &mut buf)
        .map_err(|e| Fail::Invalid(format!("cannot encode {dotted}: {e}")))?;
    let content = &buf[..n];
    let text = if tlv {
        let mut t = vec![0u8; n + 8];
        let m = write_tlv(&Tag::new(Class::Universal, false, 6), content, &mut t)
            .map_err(|e| Fail::Invalid(format!("cannot write the TLV: {e}")))?;
        input::hex(&t[..m])
    } else {
        input::hex(content)
    };
    writeln!(out, "{text}").map_err(|e| Fail::Invalid(format!("write error: {e}")))
}

fn decode(hex_text: &str, out: &mut dyn Write) -> Result<(), Fail> {
    let bytes = input::unhex(hex_text.as_bytes())?;
    let o = ObjectIdentifier::decode(&bytes, Mode::Der)
        .map_err(|e| Fail::Invalid(format!("not OBJECT IDENTIFIER contents: {e}")))?;
    let mut dotted = String::new();
    for (i, arc) in o.arcs().enumerate() {
        if i > 0 {
            dotted.push('.');
        }
        match arc.to_u128() {
            Some(v) => dotted.push_str(&v.to_string()),
            None => {
                let _ = write!(dotted, "<big:{}>", input::hex(arc.octets()));
            }
        }
    }
    let line = match oid_name(&dotted) {
        Some(n) => format!("{dotted} ({n})"),
        None => dotted,
    };
    writeln!(out, "{line}").map_err(|e| Fail::Invalid(format!("write error: {e}")))
}

/// Run `berkit oid`.
pub fn run(argv: &[String], out: &mut dyn Write) -> Result<i32, Fail> {
    let p = args::parse(argv, &[("tlv", false), ("decode", false)]).map_err(Fail::Usage)?;
    let [subject] = p.operands.as_slice() else {
        return Err(Fail::Usage(
            "oid takes exactly one <dotted|name|hex>".to_string(),
        ));
    };
    if p.flag("decode") {
        if p.flag("tlv") {
            return Err(Fail::Usage("--tlv is for encoding".to_string()));
        }
        decode(subject, out)?;
    } else {
        encode(subject, p.flag("tlv"), out)?;
    }
    Ok(EXIT_OK)
}
