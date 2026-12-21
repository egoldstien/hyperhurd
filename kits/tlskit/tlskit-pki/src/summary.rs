//! A certificate summary for display. **DISPLAY ONLY, NEVER A TRUST DECISION.**
//!
//! Nothing here checks a signature, a chain, a name against a host, a date against a clock, a key usage or
//! a revocation status. The text is meant for a person reading a terminal. A certificate for which every
//! line looks right can still be forged; use a path validator (a later `tlskit-x509` crate) for trust.
//!
//! Every field comes from `x509kit`'s typed accessors (RFC 5280 §4.1, §4.2.1.6, §4.2.1.9) and its `display`
//! renderers, which escape every control character (C0, DEL and C1); this module only collects them. The two extensions shown are
//! `subjectAltName` (`dNSName` and `iPAddress`; other name forms are only counted) and `basicConstraints`. A
//! malformed extension is not an error: it is skipped and named in [`Summary::warnings`].

use crate::error::Result;
use crate::spki;
use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use x509kit::display::{Escaped, Hex, Iso, Oid, Rfc4514};
use x509kit::{Decoded, Extension, GeneralName, Policy, oids};

/// One name from `subjectAltName` that this crate shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SanEntry {
    /// A `dNSName` in RFC 4514 escaped form (x509kit `Escaped`): every control character, C1 included, is written
    /// as `\XX` per UTF-8 octet so it cannot move a terminal cursor.
    Dns(String),
    /// An `iPAddress` (4 or 16 octets).
    Ip(IpAddr),
}

/// The `basicConstraints` extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasicConstraints {
    /// `cA`.
    pub ca: bool,
    /// `pathLenConstraint`, if present.
    pub path_len: Option<u64>,
    /// The extension was marked critical.
    pub critical: bool,
}

/// The display summary of one certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// 1, 2 or 3; `None` for a version outside those (which the strict reader refuses, so never today).
    pub version: Option<u8>,
    /// The serial number's contents octets as upper-case hex (as encoded, so a leading `00` pad shows).
    pub serial_hex: String,
    /// The subject as RFC 4514 text (empty for an empty name).
    pub subject: String,
    /// The issuer as RFC 4514 text.
    pub issuer: String,
    /// `notBefore` as `YYYY-MM-DDTHH:MM:SSZ`.
    pub not_before: String,
    /// `notBefore` as Unix seconds.
    pub not_before_unix: i64,
    /// `notAfter` as `YYYY-MM-DDTHH:MM:SSZ`.
    pub not_after: String,
    /// `notAfter` as Unix seconds.
    pub not_after_unix: i64,
    /// The dotted OID of the outer `signatureAlgorithm`.
    pub signature_algorithm: String,
    /// `RSA 2048 bits`, `EC P-256`, or `unsupported (<oid>)`.
    pub public_key: String,
    /// SHA-256 of the whole certificate.
    pub fingerprint_sha256: [u8; 32],
    /// SHA-256 of the `subjectPublicKeyInfo`.
    pub spki_sha256: [u8; 32],
    /// `dNSName` and `iPAddress` entries of `subjectAltName`, in order.
    pub san: Vec<SanEntry>,
    /// Entries of other types in `subjectAltName` (counted, not shown).
    pub san_other: usize,
    /// `basicConstraints`, if the extension is present and well formed.
    pub basic_constraints: Option<BasicConstraints>,
    /// What was skipped or looked wrong.
    pub warnings: Vec<&'static str>,
}

fn read_san(names: x509kit::GeneralNames<'_>, out: &mut Summary) {
    for n in &names {
        match n {
            GeneralName::DnsName(s) => out.san.push(SanEntry::Dns(Escaped(s).to_string())),
            GeneralName::IpAddress(&[a, b, c, d]) => {
                out.san
                    .push(SanEntry::Ip(IpAddr::V4(Ipv4Addr::new(a, b, c, d))));
            }
            GeneralName::IpAddress(v) if v.len() == 16 => {
                let mut o = [0u8; 16];
                o.copy_from_slice(v);
                out.san.push(SanEntry::Ip(IpAddr::V6(Ipv6Addr::from(o))));
            }
            _ => out.san_other += 1,
        }
    }
}

/// Summarise a DER certificate.
///
/// # Errors
///
/// [`crate::Error::Certificate`] if x509kit refuses the certificate. Problems in extensions are warnings.
pub fn summarize(cert_der: &[u8]) -> Result<Summary> {
    let cert = x509kit::read(cert_der)?;
    let tbs = &cert.tbs;
    let public_key = match spki::public_key(&tbs.spki) {
        Ok(k) => k.describe(),
        Err(_) => format!("unsupported ({})", Oid(tbs.spki.algorithm.oid)),
    };
    let mut s = Summary {
        version: tbs.version.number(),
        serial_hex: Hex(tbs.serial_number).to_string(),
        subject: Rfc4514(tbs.subject).to_string(),
        issuer: Rfc4514(tbs.issuer).to_string(),
        not_before: Iso(tbs.validity.not_before).to_string(),
        not_before_unix: tbs.validity.not_before.unix,
        not_after: Iso(tbs.validity.not_after).to_string(),
        not_after_unix: tbs.validity.not_after.unix,
        signature_algorithm: Oid(cert.signature_algorithm.oid).to_string(),
        public_key,
        fingerprint_sha256: spki::fingerprint_sha256(cert_der),
        spki_sha256: spki::fingerprint_sha256(tbs.spki.encoding),
        san: Vec::new(),
        san_other: 0,
        basic_constraints: None,
        warnings: Vec::new(),
    };
    for ext in &tbs.extensions {
        let Extension::Parsed(p) = ext else {
            s.warnings
                .push("an extension is not well formed DER and was skipped");
            continue;
        };
        if oids::is(&p.oid, oids::SUBJECT_ALT_NAME) {
            match p.decode(&Policy::STRICT) {
                Ok(Decoded::SubjectAltName(names)) => read_san(names, &mut s),
                _ => s.warnings.push("subjectAltName is malformed"),
            }
        } else if oids::is(&p.oid, oids::BASIC_CONSTRAINTS) {
            match p.decode(&Policy::STRICT) {
                Ok(Decoded::BasicConstraints(b)) => {
                    s.basic_constraints = Some(BasicConstraints {
                        ca: b.ca,
                        path_len: b.path_len_constraint,
                        critical: p.critical,
                    });
                }
                _ => s.warnings.push("basicConstraints is malformed"),
            }
        }
    }
    Ok(s)
}

impl fmt::Display for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "(display only, not a trust decision)")?;
        match self.version {
            Some(v) => writeln!(f, "version:     {v}")?,
            None => writeln!(f, "version:     unknown")?,
        }
        writeln!(f, "serial:      {}", self.serial_hex)?;
        writeln!(f, "subject:     {}", self.subject)?;
        writeln!(f, "issuer:      {}", self.issuer)?;
        writeln!(f, "not before:  {}", self.not_before)?;
        writeln!(f, "not after:   {}", self.not_after)?;
        writeln!(f, "signature:   {}", self.signature_algorithm)?;
        writeln!(f, "public key:  {}", self.public_key)?;
        writeln!(
            f,
            "sha256:      {}",
            spki::colon_hex(&self.fingerprint_sha256)
        )?;
        writeln!(f, "spki sha256: {}", spki::colon_hex(&self.spki_sha256))?;
        for e in &self.san {
            match e {
                SanEntry::Dns(d) => writeln!(f, "san dns:     {d}")?,
                SanEntry::Ip(i) => writeln!(f, "san ip:      {i}")?,
            }
        }
        if self.san_other > 0 {
            writeln!(f, "san other:   {} entries not shown", self.san_other)?;
        }
        match self.basic_constraints {
            Some(b) => writeln!(
                f,
                "basic constraints: CA={}{}{}",
                if b.ca { "TRUE" } else { "FALSE" },
                b.path_len
                    .map_or_else(String::new, |p| format!(", pathlen {p}")),
                if b.critical { " (critical)" } else { "" }
            )?,
            None => writeln!(f, "basic constraints: absent")?,
        }
        for w in &self.warnings {
            writeln!(f, "warning:     {w}")?;
        }
        Ok(())
    }
}
