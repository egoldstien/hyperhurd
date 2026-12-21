//! A small DER writer for building certificates and extension values the tests need to break on purpose.
//! Only the test crates use it; it is not the library's encoder (the library has none).
#![allow(
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::explicit_iter_loop,
    clippy::items_after_statements,
    clippy::needless_pass_by_value,
    clippy::redundant_clone,
    clippy::too_many_lines,
    clippy::cast_sign_loss,
    clippy::similar_names,
    clippy::many_single_char_names
)]
#![allow(dead_code)]

use x509kit::oids;

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 128 {
        out.push(n as u8);
    } else if n < 256 {
        out.extend([0x81, n as u8]);
    } else if n < 65536 {
        out.extend([0x82, (n >> 8) as u8, n as u8]);
    } else {
        out.extend([0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(content);
    out
}

pub fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.iter().flat_map(|p| p.iter().copied()).collect()
}

pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &cat(parts))
}

pub fn set(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x31, &cat(parts))
}

pub fn ctx(n: u8, constructed: bool, content: &[u8]) -> Vec<u8> {
    tlv(0x80 | n | if constructed { 0x20 } else { 0 }, content)
}

pub fn oid(arcs: &[u64]) -> Vec<u8> {
    tlv(0x06, &oid_contents(arcs))
}

pub fn oid_contents(arcs: &[u64]) -> Vec<u8> {
    let mut out = Vec::new();
    let first = arcs[0] * 40 + arcs[1];
    for (i, &a) in std::iter::once(&first).chain(arcs[2..].iter()).enumerate() {
        let _ = i;
        let mut groups = vec![(a & 0x7f) as u8];
        let mut v = a >> 7;
        while v > 0 {
            groups.push((v & 0x7f) as u8 | 0x80);
            v >>= 7;
        }
        groups.reverse();
        out.extend(groups);
    }
    out
}

pub fn int(v: i64) -> Vec<u8> {
    let mut b = v.to_be_bytes().to_vec();
    while b.len() > 1 && ((b[0] == 0 && b[1] & 0x80 == 0) || (b[0] == 0xff && b[1] & 0x80 != 0)) {
        b.remove(0);
    }
    tlv(0x02, &b)
}

pub fn boolean(v: bool) -> Vec<u8> {
    tlv(0x01, &[if v { 0xff } else { 0 }])
}

pub fn null() -> Vec<u8> {
    vec![5, 0]
}

pub fn octets(b: &[u8]) -> Vec<u8> {
    tlv(0x04, b)
}

pub fn bits(unused: u8, data: &[u8]) -> Vec<u8> {
    let mut c = vec![unused];
    c.extend_from_slice(data);
    tlv(0x03, &c)
}

pub fn utf8(s: &str) -> Vec<u8> {
    tlv(0x0c, s.as_bytes())
}

pub fn printable(s: &str) -> Vec<u8> {
    tlv(0x13, s.as_bytes())
}

pub fn ia5(s: &str) -> Vec<u8> {
    tlv(0x16, s.as_bytes())
}

pub fn utc(s: &str) -> Vec<u8> {
    tlv(0x17, s.as_bytes())
}

pub fn gen_time(s: &str) -> Vec<u8> {
    tlv(0x18, s.as_bytes())
}

pub fn alg(arcs: &[u64], params: Option<&[u8]>) -> Vec<u8> {
    match params {
        Some(p) => seq(&[&oid(arcs), p]),
        None => seq(&[&oid(arcs)]),
    }
}

pub fn atv(arcs: &[u64], value: &[u8]) -> Vec<u8> {
    seq(&[&oid(arcs), value])
}

/// A relative distinguished name with its attributes in DER (ascending) order.
pub fn rdn(attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut a = attrs.to_vec();
    a.sort();
    let refs: Vec<&[u8]> = a.iter().map(Vec::as_slice).collect();
    set(&refs)
}

/// A relative distinguished name with its attributes exactly as given.
pub fn rdn_raw(attrs: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = attrs.iter().map(Vec::as_slice).collect();
    set(&refs)
}

pub fn name(rdns: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = rdns.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

pub fn cn(s: &str) -> Vec<u8> {
    rdn(&[atv(oids::AT_COMMON_NAME, &utf8(s))])
}

pub fn extension(arcs: &[u64], critical: bool, value: &[u8]) -> Vec<u8> {
    if critical {
        seq(&[&oid(arcs), &boolean(true), &octets(value)])
    } else {
        seq(&[&oid(arcs), &octets(value)])
    }
}

pub const ECDSA_SHA256: &[u64] = oids::ECDSA_WITH_SHA256;

pub struct Cert {
    pub version: Option<Vec<u8>>,
    pub serial: Vec<u8>,
    pub sig: Vec<u8>,
    pub outer_sig: Option<Vec<u8>>,
    pub issuer: Vec<u8>,
    pub validity: Vec<u8>,
    pub subject: Vec<u8>,
    pub spki: Vec<u8>,
    pub tail: Vec<Vec<u8>>,
}

impl Default for Cert {
    fn default() -> Self {
        Self {
            version: Some(ctx(0, true, &int(2))),
            serial: int(1),
            sig: alg(ECDSA_SHA256, None),
            outer_sig: None,
            issuer: name(&[cn("Issuer")]),
            validity: seq(&[&utc("260101000000Z"), &utc("360101000000Z")]),
            subject: name(&[cn("Subject")]),
            spki: seq(&[&alg(oids::ID_ED25519, None), &bits(0, &[7u8; 32])]),
            tail: Vec::new(),
        }
    }
}

impl Cert {
    pub fn extensions(mut self, exts: &[Vec<u8>]) -> Self {
        let refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
        self.tail.push(ctx(3, true, &seq(&refs)));
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let mut parts: Vec<&[u8]> = Vec::new();
        if let Some(v) = &self.version {
            parts.push(v);
        }
        parts.extend([
            self.serial.as_slice(),
            &self.sig,
            &self.issuer,
            &self.validity,
            &self.subject,
            &self.spki,
        ]);
        for t in &self.tail {
            parts.push(t);
        }
        let tbs = seq(&parts);
        let outer = self.outer_sig.clone().unwrap_or_else(|| self.sig.clone());
        seq(&[&tbs, &outer, &bits(0, &[0xAB; 8])])
    }
}

pub fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

pub fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// Keep a buffer for the life of the test process so a decoded view can borrow it from a helper.
pub fn l(v: Vec<u8>) -> &'static [u8] {
    Box::leak(v.into_boxed_slice())
}
