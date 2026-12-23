//! Service identity: matching reference identifiers against the presented identifiers of a certificate's
//! `subjectAltName`. RFC 9525 section 6 (which obsoletes RFC 6125) and RFC 5280 4.2.1.6; `docs/notes/hostname.md`.
//!
//! The module is independent of path validation (`ROADMAP.md` D8): [`verify`] reads one leaf, [`verify_names`] a
//! decoded `GeneralNames`. The caller builds the reference identifiers (6.1.1) and passes them as [`Reference`]s;
//! nothing here derives one from a presented identifier, and nothing here looks at the subject name (RFC 9525 2,
//! paragraphs 9 and 10: the Common Name and other RDNs MUST NOT identify a service), so a certificate without a
//! `subjectAltName` never matches.
//!
//! Choices the text leaves room for, all of them towards refusing (fail closed):
//!
//! - A reference identifier that is not exactly a preferred-name-syntax name (letters, digits, hyphens, labels of 1 to
//!   63 octets, at most 253 octets, no trailing period, a last label that is not all digits) is refused with
//!   [`Error::InvalidReference`] for the whole call, never skipped. A U-label, or any octet at or above 0x80, is
//!   refused in a [`Reference::Dns`]: it holds A-labels (RFC 9525 2 paragraph 2). A caller who holds the name in Unicode
//!   gives a [`Reference::DnsU`], which this module converts to A-labels by IDNA2008 first (RFC 9525 6.3 paragraph 3;
//!   `ROADMAP.md` D9; `docs/notes/idna.md`). Every `xn--` label of a reference or of a presented identifier must be a
//!   valid A-label (`names::idna::is_a_label`: it decodes, its U-label is valid, and it encodes back to the same
//!   label): a fake one is an invalid reference, or an invalid presented identifier, ignored.
//! - A presented identifier that does not meet the same syntax is invalid and ignored (6.3 paragraph 6), as is a
//!   presented wildcard that is not exactly `*` as the whole left-most label with at least one more label after it
//!   (the bare `*` is refused here; the text only requires "complete left-most label").
//! - An IP-ID is only ever compared octet for octet with an `iPAddress` entry of the same length (6.2, 6.4).
//! - A URI-ID's host must be a name: a bracketed literal or an address in dotted decimal is not a `reg-name` for this
//!   purpose (RFC 9525 7.2, 7.4 paragraph 2), is refused as a reference and ignored as a presented identifier.

use core::fmt;

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

use x509kit::{Decoded, GeneralName, GeneralNames, oids};

use crate::name_constraints::ip_addresses_equal;
use crate::names::{idna, uri};
use crate::reader::CertView;

/// `id-on-dnsSRV` of RFC 4985 section 2, `{ id-on 7 }` with `id-on` `{ id-pkix 8 }` (RFC 4985 A.1) and `id-pkix`
/// 1.3.6.1.5.5.7 (RFC 5280 4.2.2 paragraph 3).
const ID_ON_DNS_SRV: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 8, 7];

/// The longest textual domain name (255 octets on the wire; 253 as text without the trailing period).
const MAX_NAME: usize = 253;

/// The longest label (RFC 1034 2.3.4: 63 octets).
const MAX_LABEL: usize = 63;

/// A reference identifier the client built (RFC 9525 6.1.1). Every text must be ASCII.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reference<'a> {
    /// A DNS-ID: a fully qualified domain name, as A-labels, without a trailing period. Used directly as the DNS
    /// domain name (6.2); there is no application service type. Every label that starts with `xn--` must be a valid
    /// A-label (`names::idna::is_a_label`); a name with a U-label or any other non-ASCII octet is refused (use
    /// [`Reference::DnsU`] to have it converted).
    Dns(&'a str),
    /// A DNS-ID given as a domain name that may hold U-labels, converted to A-labels before it is checked or compared
    /// (RFC 9525 6.3 paragraph 3) by IDNA2008 ([`idna::domain_to_ascii`]: no mapping, strict validity, Unicode
    /// [`idna::UNICODE_VERSION`]). A name that does not convert is [`Error::InvalidReference`]. An all-ASCII name is
    /// the same as [`Reference::Dns`]. The caller who wants the converted text uses [`idna::domain_to_ascii`] itself.
    DnsU(&'a str),
    /// An IP-ID: the 4 octets of an IPv4 address or the 16 of an IPv6 address.
    Ip(&'a [u8]),
    /// An SRV-ID in its text form `_Service.Name` (RFC 9525 6.2, RFC 4985 2): the service with its underscore, then
    /// the domain.
    Srv(&'a str),
    /// A URI-ID: a URI with a scheme and a host that is a `reg-name`; the scheme is the service type and the host
    /// the domain (6.2). Any other part is ignored. The text is ASCII (a URI); a host with percent-encoded octets is
    /// normalized first as RFC 5280 7.4 asks (unreserved octets decoded, percent-encoded UTF-8 converted to A-labels by
    /// IDNA2008, `names::uri::normalize_host`).
    Uri(&'a str),
    /// A URI-ID given as an IRI (RFC 3987): mapped to a URI first by `names::uri::iri_to_uri` (NFC, then every non-ASCII
    /// character percent-encoded as UTF-8, the host not converted before that: RFC 5280 7.4 paragraphs 2 to 5), then
    /// treated as [`Reference::Uri`]. An IRI that does not map is [`Error::InvalidReference`].
    UriU(&'a str),
}

/// How the match is performed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// Whether a presented identifier with a wildcard is considered (RFC 9525 6.3 paragraph 4: only "if the technology
    /// specification supports wildcards in presented identifiers"). There is no default: the caller decides.
    pub wildcards: bool,
}

/// Why the identity check did not succeed. No variant carries input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The list of reference identifiers is empty: nothing could ever match.
    NoReferenceIdentifiers,
    /// The reference identifier at this index of the list is not acceptable (see the module documentation).
    InvalidReference(usize),
    /// The certificate has no `subjectAltName` extension, so it presents no identifier (the subject is never used).
    NoSubjectAltName,
    /// The `subjectAltName` extension could not be read, or the certificate holds an extension that could not be
    /// parsed so that its absence is not established.
    UnreadableSubjectAltName,
    /// No presented identifier matches any reference identifier (RFC 9525 6.6: a bad certificate).
    Mismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoReferenceIdentifiers => f.write_str("no reference identifier"),
            Self::InvalidReference(_) => f.write_str("invalid reference identifier"),
            Self::NoSubjectAltName => f.write_str("certificate has no subjectAltName"),
            Self::UnreadableSubjectAltName => f.write_str("subjectAltName is unreadable"),
            Self::Mismatch => f.write_str("no presented identifier matches"),
        }
    }
}

impl core::error::Error for Error {}

/// The reference identifier that matched (RFC 9525 6.6 paragraph 1: it becomes the validated identity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Matched<'r> {
    /// Its index in the list the caller passed.
    pub index: usize,
    /// The reference identifier itself.
    pub reference: Reference<'r>,
}

/// Match the references against the `subjectAltName` of `cert`. The references are tried in the caller's order and
/// the first that has a match is returned.
///
/// # Errors
/// [`Error::NoReferenceIdentifiers`], [`Error::InvalidReference`] (before any matching), [`Error::NoSubjectAltName`],
/// [`Error::UnreadableSubjectAltName`] and [`Error::Mismatch`].
pub fn verify<'r>(
    cert: &CertView<'_>,
    references: &[Reference<'r>],
    options: Options,
) -> Result<Matched<'r>, Error> {
    let converted = check_references(references)?;
    match cert.decoded(oids::SUBJECT_ALT_NAME) {
        Ok(Some((_, Decoded::SubjectAltName(names)))) => {
            match_names(&names, references, &converted, options)
        }
        Ok(None) => Err(Error::NoSubjectAltName),
        Ok(Some(_)) | Err(_) => Err(Error::UnreadableSubjectAltName),
    }
}

/// Match the references against decoded `GeneralNames` (the presented identifiers of one certificate).
///
/// # Errors
/// [`Error::NoReferenceIdentifiers`], [`Error::InvalidReference`] and [`Error::Mismatch`].
pub fn verify_names<'r>(
    names: &GeneralNames<'_>,
    references: &[Reference<'r>],
    options: Options,
) -> Result<Matched<'r>, Error> {
    let converted = check_references(references)?;
    match_names(names, references, &converted, options)
}

/// Check every reference and convert those given in Unicode: element `i` of the result is the A-label text of
/// `references[i]` when that is a [`Reference::DnsU`], and `None` otherwise.
fn check_references(references: &[Reference<'_>]) -> Result<Vec<Option<String>>, Error> {
    if references.is_empty() {
        return Err(Error::NoReferenceIdentifiers);
    }
    let mut converted = Vec::with_capacity(references.len());
    for (i, r) in references.iter().enumerate() {
        if let Reference::DnsU(text) = r {
            let ascii = idna::domain_to_ascii(text).map_err(|_| Error::InvalidReference(i))?;
            if !dns_name_ok(&ascii, false) {
                return Err(Error::InvalidReference(i));
            }
            converted.push(Some(ascii));
        } else if let Reference::UriU(text) = r {
            let mapped = uri::iri_to_uri(text).map_err(|_| Error::InvalidReference(i))?;
            if uri_parts(&mapped, false).is_none() {
                return Err(Error::InvalidReference(i));
            }
            converted.push(Some(mapped));
        } else if reference_ok(r) {
            converted.push(None);
        } else {
            return Err(Error::InvalidReference(i));
        }
    }
    Ok(converted)
}

fn match_names<'r>(
    names: &GeneralNames<'_>,
    references: &[Reference<'r>],
    converted: &[Option<String>],
    options: Options,
) -> Result<Matched<'r>, Error> {
    for (index, reference) in references.iter().enumerate() {
        // A reference given in Unicode is compared as the A-label name it converted to.
        let effective = match (converted.get(index), reference) {
            (Some(Some(ascii)), Reference::UriU(_)) => Reference::Uri(ascii),
            (Some(Some(ascii)), _) => Reference::Dns(ascii),
            _ => *reference,
        };
        for presented in names {
            if presented_matches(&effective, &presented, options) {
                return Ok(Matched {
                    index,
                    reference: *reference,
                });
            }
        }
    }
    Err(Error::Mismatch)
}

fn reference_ok(r: &Reference<'_>) -> bool {
    match *r {
        Reference::Dns(name) => dns_name_ok(name, false),
        // Converted by `check_references`, which is the only caller path that reaches here with one.
        Reference::DnsU(_) | Reference::UriU(_) => false,
        Reference::Ip(octets) => matches!(octets.len(), 4 | 16),
        Reference::Srv(text) => srv_parts(text, false).is_some(),
        Reference::Uri(text) => uri_parts(text, false).is_some(),
    }
}

fn presented_matches(
    reference: &Reference<'_>,
    presented: &GeneralName<'_>,
    options: Options,
) -> bool {
    match (reference, presented) {
        (Reference::Dns(r), GeneralName::DnsName(p)) => dns_matches(r, p, options.wildcards),
        (Reference::Ip(r), GeneralName::IpAddress(p)) => ip_addresses_equal(r, p),
        (Reference::Srv(r), GeneralName::OtherName { type_id, value }) => {
            oids::is(type_id, ID_ON_DNS_SRV)
                && srv_name(value).is_some_and(|p| srv_matches(r, p, options.wildcards))
        }
        (Reference::Uri(r), GeneralName::Uri(p)) => uri_matches(r, p, options.wildcards),
        _ => false,
    }
}

/// RFC 9525 6.3: does the presented DNS name match the reference DNS name? Every invalid input gives `false`.
///
/// The labels are compared in order, as case-insensitive ASCII. With `wildcards`, a presented name whose first label
/// is exactly `*` (and which has at least one label after it) matches a reference with exactly one label in its
/// place: `*.example.com` matches `www.example.com` and not `example.com` or `a.b.example.com`. A presented name
/// with a `*` anywhere else is invalid and ignored.
#[must_use]
pub fn dns_matches(reference: &str, presented: &str, wildcards: bool) -> bool {
    if !dns_name_ok(reference, false) || !dns_name_ok(presented, wildcards) {
        return false;
    }
    match presented.strip_prefix("*.") {
        // One label of the reference stands for the wildcard: compare what follows the first label of each.
        Some(rest) => reference
            .split_once('.')
            .is_some_and(|(_, tail)| tail.eq_ignore_ascii_case(rest)),
        None => reference.eq_ignore_ascii_case(presented),
    }
}

/// A DNS name in preferred name syntax (RFC 5280 4.2.1.6 paragraph 6, RFC 1034 3.5 as modified by RFC 1123 2.1),
/// as A-labels only. With `star` its left-most label may be exactly `*`, followed by at least one more label.
fn dns_name_ok(name: &str, star: bool) -> bool {
    if name.is_empty() || name.len() > MAX_NAME || !name.is_ascii() {
        return false;
    }
    let mut count = 0usize;
    let mut last = "";
    for (i, label) in name.split('.').enumerate() {
        count += 1;
        last = label;
        let wildcard = star && i == 0 && label == "*";
        if !wildcard && !label_ok(label) {
            return false;
        }
    }
    // A name made only of a wildcard has no domain to be a wildcard in.
    if star && count == 1 && name == "*" {
        return false;
    }
    // A last label of digits only looks like an address (RFC 9525 7.4 paragraph 2): never a DNS name here.
    !last.bytes().all(|b| b.is_ascii_digit())
}

fn label_ok(label: &str) -> bool {
    let b = label.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_LABEL
        && b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
        // An `xn--` label is an A-label or it is no label: decoded, valid as a U-label, and encoding back to itself.
        && (!idna::has_ace_prefix(label) || idna::is_a_label(label))
}

/// Split `_Service.Name` into the service (without the underscore) and the domain. With `star` the domain may be a
/// wildcard name (a presented identifier under a technology that allows wildcards).
fn srv_parts(text: &str, star: bool) -> Option<(&str, &str)> {
    let (service, domain) = text.split_once('.')?;
    let service = service.strip_prefix('_')?;
    (label_ok(service) && dns_name_ok(domain, star)).then_some((service, domain))
}

fn srv_matches(reference: &str, presented: &str, wildcards: bool) -> bool {
    let (Some((rs, rd)), Some((ps, pd))) =
        (srv_parts(reference, false), srv_parts(presented, wildcards))
    else {
        return false;
    };
    rs.eq_ignore_ascii_case(ps) && dns_matches(rd, pd, wildcards)
}

/// The text of an RFC 4985 `SRVName`: `value` is the one `IA5String` element (tag 0x16) inside the `[0] EXPLICIT`
/// wrapper of the `otherName`, definite length in the shortest form, nothing after it, ASCII content.
fn srv_name(value: &[u8]) -> Option<&str> {
    let (&tag, rest) = value.split_first()?;
    if tag != 0x16 {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, body) = match first {
        0..=0x7f => (usize::from(first), rest),
        // Long forms only where the short form could not say it (DER, X.690 10.1).
        0x81 => {
            let (&n, body) = rest.split_first()?;
            (
                if n >= 0x80 {
                    usize::from(n)
                } else {
                    return None;
                },
                body,
            )
        }
        0x82 => {
            let (n, body) = rest.split_first_chunk::<2>()?;
            let n = usize::from(u16::from_be_bytes(*n));
            (if n >= 0x100 { n } else { return None }, body)
        }
        _ => return None,
    };
    if body.len() != len {
        return None;
    }
    let text = core::str::from_utf8(body).ok()?;
    text.is_ascii().then_some(text)
}

/// The scheme and the host of a URI-ID (RFC 9525 6.2 paragraph 3, 7.2 paragraph 1; RFC 3986 3, 3.1, 3.2). The URI
/// must have a scheme and an authority; the host is what follows the single optional `@` and precedes the optional
/// port, and must be a name (with `star`, possibly a wildcard name). A bracketed literal, an unusable port, a
/// second `@` or any non-ASCII octet gives `None`. A host with percent-encodings is normalized as RFC 5280 7.4 asks
/// (`uri::normalize_host`: unreserved octets decoded, percent-encoded UTF-8 converted to A-labels by IDNA2008) and
/// gives `None` when it does not normalize.
fn uri_parts(uri: &str, star: bool) -> Option<(&str, Cow<'_, str>)> {
    if !uri.is_ascii() {
        return None;
    }
    let (scheme, rest) = uri.split_once(':')?;
    let mut sb = scheme.bytes();
    if !sb.next().is_some_and(|b| b.is_ascii_alphabetic())
        || !sb.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let after = rest.strip_prefix("//")?;
    let end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let authority = &after[..end];
    let mut at = authority.split('@');
    let ((Some(hostport), None, _) | (Some(_), Some(hostport), None)) =
        (at.next(), at.next(), at.next())
    else {
        return None;
    };
    let (host, port) = match hostport.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (hostport, None),
    };
    if port.is_some_and(|p| !p.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }
    let host = if host.contains('%') {
        Cow::Owned(uri::normalize_host(host).ok()?)
    } else {
        Cow::Borrowed(host)
    };
    dns_name_ok(&host, star).then_some((scheme, host))
}

fn uri_matches(reference: &str, presented: &str, wildcards: bool) -> bool {
    let (Some((rs, rh)), Some((ps, ph))) =
        (uri_parts(reference, false), uri_parts(presented, wildcards))
    else {
        return false;
    };
    rs.eq_ignore_ascii_case(ps) && dns_matches(&rh, &ph, wildcards)
}

#[cfg(test)]
mod tests {
    use super::srv_name;

    fn ia5(content: &[u8]) -> alloc::vec::Vec<u8> {
        let mut v = alloc::vec![0x16];
        if content.len() < 0x80 {
            v.push(u8::try_from(content.len()).unwrap());
        } else {
            v.extend_from_slice(&[0x81, u8::try_from(content.len()).unwrap()]);
        }
        v.extend_from_slice(content);
        v
    }

    #[test]
    fn srv_name_reads_exactly_one_ia5_string() {
        assert_eq!(
            srv_name(&ia5(b"_imaps.isp.example")),
            Some("_imaps.isp.example")
        );
        // A long-form length where DER requires it.
        let long = [b'a'; 200];
        assert_eq!(srv_name(&ia5(&long)).map(str::len), Some(200));
        let mut two = alloc::vec![0x16, 0x82, 0x01, 0x00];
        two.extend_from_slice(&[b'a'; 256]);
        assert_eq!(srv_name(&two).map(str::len), Some(256));
        // Not an IA5String, empty, truncated, or with octets after the element.
        assert_eq!(srv_name(&[]), None);
        assert_eq!(srv_name(&[0x16]), None);
        assert_eq!(srv_name(&[0x0c, 0x01, b'a']), None);
        assert_eq!(srv_name(&[0x16, 0x05, b'a']), None);
        assert_eq!(srv_name(&[0x16, 0x01, b'a', b'b']), None);
        let mut trailing = ia5(b"_imaps.isp.example");
        trailing[1] -= 1;
        assert_eq!(srv_name(&trailing), None);
        // A long form that DER would write short, and lengths this reader does not take.
        let mut v = alloc::vec![0x16, 0x81, 18];
        v.extend_from_slice(b"_imaps.isp.example");
        assert_eq!(srv_name(&v), None);
        let mut v = alloc::vec![0x16, 0x82, 0x00, 0x80];
        v.extend_from_slice(&[b'a'; 0x80]);
        assert_eq!(srv_name(&v), None);
        assert_eq!(srv_name(&[0x16, 0x83, 0, 0, 1, b'a']), None);
        assert_eq!(srv_name(&[0x16, 0x80]), None);
        assert_eq!(srv_name(&[0x16, 0xff]), None);
        // Content that is not ASCII.
        assert_eq!(srv_name(&ia5("_a.exämple".as_bytes())), None);
        assert_eq!(srv_name(&ia5(&[0xff, 0xfe])), None);
    }
}
