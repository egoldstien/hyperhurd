//! Text for the values shared by the commands. Everything returned is display only.

use std::fmt::Write;

use berkit::oid::ObjectIdentifier;
use x509kit::display::{Iso, Oid, Rfc4514, TeletexDisplay};
use x509kit::oids;
use x509kit::{AlgorithmIdentifier, GeneralName, Name, Time, Version};

use crate::out::{colon_hex, show_value};

/// `1.2.840.113549.1.1.1`, bounded.
#[must_use]
pub fn oid(o: ObjectIdentifier<'_>) -> String {
    show_value(&Oid(o))
}

/// `name (dotted)` when the table knows the identifier, the dotted form otherwise.
#[must_use]
pub fn oid_named(o: ObjectIdentifier<'_>) -> String {
    match oids::name(&o) {
        Some(name) => format!("{name} ({})", oid(o)),
        None => oid(o),
    }
}

/// An algorithm identifier with its name and a note when it has parameters other than NULL.
#[must_use]
pub fn algorithm(a: &AlgorithmIdentifier<'_>) -> String {
    let mut s = oid_named(a.oid);
    match a.parameters {
        None | Some([5, 0]) => {}
        Some(p) => {
            let _ = write!(s, ", parameters: {} octets", p.len());
        }
    }
    s
}

/// A name as RFC 4514 text.
#[must_use]
pub fn name(n: Name<'_>, teletex: TeletexDisplay) -> String {
    if n.is_empty() {
        return String::from("(empty)");
    }
    show_value(&Rfc4514(n).with_teletex(teletex))
}

/// A time as ISO 8601.
#[must_use]
pub fn time(t: Time<'_>) -> String {
    show_value(&Iso(t))
}

/// The version as `3 (0x2)`: the version number and the encoded integer.
#[must_use]
pub fn version(v: Version) -> String {
    match v {
        Version::V1 => String::from("1 (0x0)"),
        Version::V2 => String::from("2 (0x1)"),
        Version::V3 => String::from("3 (0x2)"),
        Version::Other(n) => format!("unknown (0x{n:x})"),
    }
}

/// A serial number or other big-endian integer's contents: decimal and hexadecimal when it is a small
/// non-negative number, colon separated octets otherwise.
#[must_use]
pub fn integer(content: &[u8]) -> String {
    if content.is_empty() {
        return String::from("(empty)");
    }
    if content.len() <= 8 && content[0] & 0x80 == 0 {
        let v = content.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b));
        return format!("{v} (0x{v:x})");
    }
    let negative = content[0] & 0x80 != 0;
    let hex = colon_hex(content);
    if negative {
        format!("{hex} (negative)")
    } else {
        hex
    }
}

fn ip(octets: &[u8]) -> String {
    let group = |chunk: &[u8]| match chunk.len() {
        4 => format!("{}.{}.{}.{}", chunk[0], chunk[1], chunk[2], chunk[3]),
        16 => (0..8)
            .map(|i| format!("{:x}", u16::from_be_bytes([chunk[2 * i], chunk[2 * i + 1]])))
            .collect::<Vec<_>>()
            .join(":"),
        _ => colon_hex(chunk),
    };
    match octets.len() {
        4 | 16 => group(octets),
        8 | 32 => {
            let (a, m) = octets.split_at(octets.len() / 2);
            format!("{}/{}", group(a), group(m))
        }
        _ => colon_hex(octets),
    }
}

/// One general name, `DNS:example.com` style.
#[must_use]
pub fn general_name(gn: &GeneralName<'_>, teletex: TeletexDisplay) -> String {
    match gn {
        GeneralName::OtherName { type_id, value } => {
            format!("othername:{} ({} octets)", oid_named(*type_id), value.len())
        }
        GeneralName::Rfc822Name(s) => {
            format!("email:{}", crate::out::clip(s, crate::out::MAX_VALUE))
        }
        GeneralName::DnsName(s) => format!("DNS:{}", crate::out::clip(s, crate::out::MAX_VALUE)),
        GeneralName::X400Address(b) => format!("X400Name:({} octets)", b.len()),
        GeneralName::DirectoryName(n) => format!("DirName:{}", name(*n, teletex)),
        GeneralName::EdiPartyName(b) => format!("EdiPartyName:({} octets)", b.len()),
        GeneralName::Uri(s) => format!("URI:{}", crate::out::clip(s, crate::out::MAX_VALUE)),
        GeneralName::IpAddress(b) => format!("IP:{}", ip(b)),
        GeneralName::RegisteredId(o) => format!("RID:{}", oid_named(*o)),
        _ => String::from("(a name form this tool does not know)"),
    }
}

/// A signature value as its length in bits and the first 16 octets, `:...` after a longer one.
#[must_use]
pub fn signature(bit_len: usize, data: &[u8]) -> String {
    let more = if data.len() > 16 { ":..." } else { "" };
    format!(
        "{bit_len} bits, {}{more}",
        colon_hex(&data[..data.len().min(16)])
    )
}
