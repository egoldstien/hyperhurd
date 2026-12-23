//! Name constraints. RFC 5280 4.2.1.10, 6.1.1 (h), (i), 6.1.2 (b), (c), 6.1.3 (b), (c) and 6.1.4 (g), with the
//! updates of RFC 9549 2.2 (no particular-mailbox constraint) and 2.3 (dNSName comparison).
//!
//! The state is one pair of sets, permitted and excluded, per name type ([`NameConstraintState`]). A permitted set
//! that is absent means the type is unconstrained; a permitted set that is present and empty means no name of the
//! type is acceptable (6.1.1 (h)). Step (g) intersects the permitted sets and takes the union of the excluded sets;
//! steps (b) and (c) test the subject DN, the `subjectAltName` names and, without a `subjectAltName`, the subject's
//! `emailAddress` attributes.
//!
//! The subtrees of every supported type are *nested or disjoint*: a subtree is a suffix of labels (DNS, host and
//! domain forms), a prefix of RDNs (DN) or an address prefix (IP). Each set is a union of subtrees, so the
//! intersection of two sets is the subtrees of either set that lie inside a subtree of the other.
//!
//! **Choices the RFC leaves open (project choices, all fail closed):**
//! - A dNSName constraint with a leading period, and an rfc822Name or URI constraint that names a particular mailbox
//!   (RFC 9549 2.2 removed it), are [`MatchError::Unsupported`]; an empty rfc822Name or URI constraint likewise.
//! - An empty dNSName constraint holds every DNS name (zero labels added on the left to the empty name, 4.2.1.10
//!   paragraph 8).
//! - A name with an empty label (a trailing period included) is malformed, never normalised: normalising would let
//!   `bad.example.` slip past an exclusion of `bad.example`.
//! - An `iPAddress` mask that is not a run of ones then zeros is malformed.
//! - A nonzero `minimum`, a `maximum`, or a constraint on `otherName`, `x400Address`, `ediPartyName` or
//!   `registeredID` is not processed, and a later name of that form is refused, whether or not the extension is
//!   critical (the RFC requires this only for a critical extension).
//! - A constraint of a supported type whose syntax is outside the definitions here is refused when the extension is
//!   processed (6.1.4 (g)), not when a name of that type appears.

use alloc::vec::Vec;
use core::cell::Cell;
use x509kit::extvals::{GeneralSubtree, GeneralSubtrees, NameConstraints};
use x509kit::{Decoded, GeneralName, Name, Policy, oids};

use crate::names::{self, NameError, NameOptions};
use crate::reader::{CertView, LookupError};
use crate::result::Reason;

/// The most subtrees of one type that the state or one extension may hold. Matching costs the number of names times
/// the number of subtrees, and intersecting two sets costs their product, so this bounds both.
pub const MAX_SUBTREES: usize = 512;

/// The default budget of name-matching work for one path: one unit for every name tested against one subtree and one
/// for every pair of subtrees compared while a constraint is folded in. A certificate with 10 000 names tested against
/// a state of [`MAX_SUBTREES`] subtrees costs 5 million, so this admits a large real path and refuses a hostile one
/// within a few tens of milliseconds. `Inputs::name_work_limit` replaces it.
pub const DEFAULT_WORK_LIMIT: u64 = 20_000_000;

/// Why a name or a constraint could not be matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MatchError {
    /// The name or constraint is not well formed (an empty label, a missing host, a mask that is not a prefix).
    Malformed,
    /// The form is outside what this crate defines (see the module documentation).
    Unsupported,
    /// A URI that has no authority, or whose host is an IP address or is not a fully qualified domain name, so a URI
    /// constraint cannot be applied to it (RFC 5280 4.2.1.10 paragraph 6: the certificate is rejected).
    NotConstrainable,
}

fn reason_of(e: MatchError) -> Reason {
    match e {
        MatchError::Unsupported => Reason::NameConstraintUnsupported,
        MatchError::Malformed | MatchError::NotConstrainable => Reason::NameMalformed,
    }
}

fn name_reason(e: NameError) -> Reason {
    match e {
        NameError::Unsupported => Reason::NameConstraintUnsupported,
        NameError::Malformed | NameError::Prohibited => Reason::NameMalformed,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Text matching
// ---------------------------------------------------------------------------------------------------------------

const fn label_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// The longest label (RFC 1035 2.3.4 and 3.1: the length octet holds six bits, so 63 octets).
const MAX_LABEL: usize = 63;
/// The longest domain name in text form without a trailing period: RFC 1035 3.1 limits the label octets, their length
/// octets and the terminating zero octet to 255, which leaves 253 for the text (one length octet per label stands in
/// for the periods but the first).
const MAX_NAME: usize = 253;

/// Non-empty, at most [`MAX_NAME`] octets, every label non-empty and at most [`MAX_LABEL`] octets, every byte a
/// letter, digit, hyphen or underscore (and `*` when allowed), and every label that starts with `xn--` a valid A-label
/// (IDNA2008, `names::idna::is_a_label`: it decodes, is a valid U-label and encodes back to the same label; RFC 5891
/// 5.3, RFC 9549 2.3). A fake A-label is malformed here, never compared as ASCII.
fn labels_valid(s: &str, allow_star: bool) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= MAX_LABEL
                && l.bytes()
                    .all(|b| label_byte(b) || (allow_star && b == b'*'))
                && (!names::idna::has_ace_prefix(l) || names::idna::is_a_label(l))
        })
}

fn ends_with_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// RFC 5280 4.2.1.10 paragraph 8 with RFC 9549 2.3: `name` is within `constraint` when it can be made by adding zero
/// or more labels on the left of the constraint, compared label by label and case-insensitively. An empty
/// constraint holds every name.
///
/// # Errors
/// [`MatchError::Malformed`] for a name or constraint with an empty label or a byte outside letters, digits, hyphen
/// and underscore (a name may carry `*`); [`MatchError::Unsupported`] for a constraint with a leading period.
pub fn dns_within(name: &str, constraint: &str) -> Result<bool, MatchError> {
    if !labels_valid(name, true) {
        return Err(MatchError::Malformed);
    }
    dns_constraint_ok(constraint)?;
    Ok(dns_suffix(name, constraint))
}

fn dns_constraint_ok(constraint: &str) -> Result<(), MatchError> {
    if constraint.is_empty() {
        Ok(())
    } else if constraint.starts_with('.') {
        Err(MatchError::Unsupported)
    } else if labels_valid(constraint, false) {
        Ok(())
    } else {
        Err(MatchError::Malformed)
    }
}

/// `name` ends with the labels of `constraint`; both are valid.
fn dns_suffix(name: &str, constraint: &str) -> bool {
    constraint.is_empty()
        || (ends_with_ci(name, constraint)
            && (name.len() == constraint.len()
                || name.as_bytes()[name.len() - constraint.len() - 1] == b'.'))
}

/// RFC 9549 2.3: two DNS names are equal when they are a case-insensitive exact match on the entire name.
#[must_use]
pub fn dns_names_equal(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// The host of a mailbox `local@host`: everything after the last `@` (a quoted local part may contain one).
///
/// This is the lenient reading kept for `SmtpUTF8Mailbox` (RFC 9598), whose local part is not ASCII: it checks the host
/// and that the local part is not empty, not the local part's grammar.
fn mailbox_host_lenient(mailbox: &str) -> Result<&str, MatchError> {
    let at = mailbox.rfind('@').ok_or(MatchError::Malformed)?;
    let (local, host) = (&mailbox[..at], &mailbox[at + 1..]);
    let literal = host.starts_with('[') && host.ends_with(']') && host.len() > 2;
    if local.is_empty() || !(literal || labels_valid(host, false)) {
        return Err(MatchError::Malformed);
    }
    Ok(host)
}

/// `atext` of RFC 5322 3.2.3: ALPHA, DIGIT and the printable characters that are not specials.
const fn atext(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'/'
                | b'='
                | b'?'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
                | b'~'
        )
}

/// `Local-part = Dot-string / Quoted-string` of RFC 5321 4.1.2, from the start of `mailbox`; returns the octets it
/// takes. A Dot-string is atoms of `atext` separated by single periods, so it cannot hold an `@`; a Quoted-string is
/// `DQUOTE *( qtextSMTP / quoted-pairSMTP ) DQUOTE` over printable ASCII and space, and may.
fn smtp_local_part(mailbox: &str) -> Result<usize, MatchError> {
    let b = mailbox.as_bytes();
    if b.first() == Some(&b'"') {
        let mut i = 1;
        while let Some(&c) = b.get(i) {
            match c {
                b'"' => return Ok(i + 1),
                b'\\' => match b.get(i + 1) {
                    Some(32..=126) => i += 2,
                    _ => return Err(MatchError::Malformed),
                },
                32..=33 | 35..=91 | 93..=126 => i += 1,
                _ => return Err(MatchError::Malformed),
            }
        }
        return Err(MatchError::Malformed);
    }
    let end = b.iter().position(|&c| c == b'@').unwrap_or(b.len());
    let local = &b[..end];
    let dot_string = !local.is_empty()
        && local
            .split(|&c| c == b'.')
            .all(|atom| !atom.is_empty() && atom.iter().all(|&c| atext(c)));
    if dot_string {
        Ok(end)
    } else {
        Err(MatchError::Malformed)
    }
}

/// `Domain` of RFC 5321 4.1.2: sub-domains of letters, digits and hyphens, each starting and ending with a letter or
/// digit (so no underscore), separated by periods.
fn smtp_domain(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= MAX_NAME
        && host.split('.').all(|l| {
            let b = l.as_bytes();
            !b.is_empty()
                && b.len() <= MAX_LABEL
                && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
                && b[0] != b'-'
                && b[b.len() - 1] != b'-'
                // RFC 9549 2.5: the host part of an address holds A-labels, and an `xn--` label must be a valid one.
                && (!names::idna::has_ace_prefix(l) || names::idna::is_a_label(l))
        })
}

/// `address-literal` of RFC 5321 4.1.2 and 4.1.3, brackets included: `IPv4-address-literal` (four `Snum` of one to three
/// digits, value at most 255), `"IPv6:" IPv6-addr`, or `Standardized-tag ":" 1*dcontent`.
fn smtp_address_literal(host: &str) -> bool {
    let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) else {
        return false;
    };
    if let Some(v6) = inner.strip_prefix("IPv6:") {
        return v6.parse::<core::net::Ipv6Addr>().is_ok();
    }
    match inner.split_once(':') {
        None => {
            let parts: Vec<&str> = inner.split('.').collect();
            parts.len() == 4
                && parts.iter().all(|p| {
                    (1..=3).contains(&p.len())
                        && p.bytes().all(|c| c.is_ascii_digit())
                        && p.parse::<u16>().is_ok_and(|n| n <= 255)
                })
        }
        Some((tag, content)) => {
            let ldh = !tag.is_empty()
                && tag.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                && !tag.ends_with('-');
            ldh && !content.is_empty() && content.bytes().all(|c| matches!(c, 33..=90 | 94..=126))
        }
    }
}

/// The host of a mailbox `local@host`, after checking that the whole is a `Mailbox` of RFC 5321 4.1.2, the form RFC 5280
/// 4.2.1.6 gives an `rfc822Name`: `Local-part "@" ( Domain / address-literal )`, with a Dot-string or a Quoted-string
/// as local part (a quoted one may contain `@`, an unquoted one cannot).
///
/// # Errors
/// [`MatchError::Malformed`] for anything else: no `@`, a second `@` outside a quoted local part, a local part that is
/// empty, has an empty atom or a character outside `atext`, an unterminated or non-ASCII quoted string, a host that
/// is not a `Domain` (an underscore included) or a well-formed address literal, and any octet after the host.
pub fn rfc822_host(mailbox: &str) -> Result<&str, MatchError> {
    let end = smtp_local_part(mailbox)?;
    let host = mailbox[end..]
        .strip_prefix('@')
        .ok_or(MatchError::Malformed)?;
    if smtp_domain(host) || smtp_address_literal(host) {
        Ok(host)
    } else {
        Err(MatchError::Malformed)
    }
}

/// RFC 5280 7.5 as replaced by RFC 9549 2.5: two mailboxes match when the local parts are an exact match and the
/// hosts match as case-insensitive ASCII.
///
/// # Errors
/// [`MatchError::Malformed`] as for [`rfc822_host`].
pub fn rfc822_names_equal(a: &str, b: &str) -> Result<bool, MatchError> {
    let (ha, hb) = (rfc822_host(a)?, rfc822_host(b)?);
    // `rfc822_host` took the part after the last `@`, so the local part is what precedes it.
    let (la, lb) = (&a[..a.len() - ha.len() - 1], &b[..b.len() - hb.len() - 1]);
    Ok(la == lb && ha.eq_ignore_ascii_case(hb))
}

/// RFC 5280 4.2.1.10 paragraph 7 as updated by RFC 9549 2.2: a host constraint (`example.com`) holds every mailbox at
/// that host, a constraint with a leading period (`.example.com`) every mailbox in the domain but none at the bare
/// host.
///
/// # Errors
/// [`MatchError::Malformed`] for a bad mailbox or constraint; [`MatchError::Unsupported`] for an empty constraint or
/// one naming a particular mailbox.
pub fn rfc822_within(mailbox: &str, constraint: &str) -> Result<bool, MatchError> {
    host_within(rfc822_host(mailbox)?, constraint)
}

/// A host constraint: `example.com` (the host) or `.example.com` (the subdomains).
fn host_constraint_ok(constraint: &str) -> Result<(), MatchError> {
    if constraint.is_empty() || constraint.contains('@') {
        return Err(MatchError::Unsupported);
    }
    let body = constraint.strip_prefix('.').unwrap_or(constraint);
    if labels_valid(body, false) {
        Ok(())
    } else {
        Err(MatchError::Malformed)
    }
}

/// `host` is within the valid host constraint `constraint`.
fn host_in(host: &str, constraint: &str) -> bool {
    if constraint.starts_with('.') {
        ends_with_ci(host, constraint)
    } else {
        host.eq_ignore_ascii_case(constraint)
    }
}

fn host_within(host: &str, constraint: &str) -> Result<bool, MatchError> {
    host_constraint_ok(constraint)?;
    Ok(host_in(host, constraint))
}

/// The host of a URI, for a name constraint. RFC 3986 3 (scheme, authority), 3.2.1 (userinfo), 3.2.2 (host) and RFC
/// 5280 4.2.1.10 paragraph 6: the URI must have an authority whose host is a fully qualified domain name.
///
/// # Errors
/// [`MatchError::NotConstrainable`] for a URI without a scheme or an authority, with an IP address (a bracketed
/// literal, or a last label of digits only) or a name with an empty label or a byte outside letters, digits, hyphen
/// and underscore (a percent-encoded name included: see [`uri_host_normalised`]), or with a malformed port or more than
/// one `@`.
pub fn uri_host(uri: &str) -> Result<&str, MatchError> {
    let host = uri_authority_host(uri)?;
    uri_host_ok(host)?;
    Ok(host)
}

/// The host subcomponent of a URI as written, after the syntax checks of [`uri_host`] that concern the scheme, the
/// authority, the userinfo and the port.
fn uri_authority_host(uri: &str) -> Result<&str, MatchError> {
    let bad = MatchError::NotConstrainable;
    let (scheme, rest) = uri.split_once(':').ok_or(bad)?;
    let mut sb = scheme.bytes();
    if !sb.next().is_some_and(|b| b.is_ascii_alphabetic())
        || !sb.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return Err(bad);
    }
    let after = rest.strip_prefix("//").ok_or(bad)?;
    let end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let authority = &after[..end];
    let mut at = authority.split('@');
    let ((Some(hostport), None, _) | (Some(_), Some(hostport), None)) =
        (at.next(), at.next(), at.next())
    else {
        return Err(bad);
    };
    let (host, port) = match hostport.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (hostport, None),
    };
    if port.is_some_and(|p| !p.bytes().all(|b| b.is_ascii_digit())) {
        return Err(bad);
    }
    Ok(host)
}

/// A host a URI constraint can be applied to: a fully qualified domain name (valid labels, A-labels valid) that is not
/// an IPv4 address in text.
fn uri_host_ok(host: &str) -> Result<(), MatchError> {
    let bad = MatchError::NotConstrainable;
    // A bracketed IP literal has its colons inside the brackets and is refused here: `[` is not a label byte.
    if !labels_valid(host, false) {
        return Err(bad);
    }
    let last = host.rsplit('.').next().unwrap_or("");
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad);
    }
    Ok(())
}

/// [`uri_host`] for the comparison of RFC 5280 7.4: a host with percent-encodings is normalized first (the octets that
/// are unreserved characters decoded, and percent-encoded UTF-8 converted to A-labels by IDNA2008:
/// `names::uri::normalize_host`), so `ex%61mple.com` is `example.com` and `r%C3%A9sum%C3%A9.example` is
/// `xn--rsum-bpad.example`. A host without a `%` is returned as written.
///
/// # Errors
/// [`MatchError::NotConstrainable`] as for [`uri_host`], and for a percent-encoding that is malformed, whose octets
/// are not UTF-8, that encodes a reserved character in a name, or whose name is not a valid IDN.
pub fn uri_host_normalised(uri: &str) -> Result<alloc::borrow::Cow<'_, str>, MatchError> {
    let host = uri_authority_host(uri)?;
    if !host.contains('%') {
        uri_host_ok(host)?;
        return Ok(alloc::borrow::Cow::Borrowed(host));
    }
    let normal = names::uri::normalize_host(host).map_err(|_| MatchError::NotConstrainable)?;
    uri_host_ok(&normal)?;
    Ok(alloc::borrow::Cow::Owned(normal))
}

/// RFC 5280 4.2.1.10 paragraph 6: the URI constraint applies to the host part, with the host and domain forms of
/// mailbox constraints.
///
/// # Errors
/// [`MatchError::NotConstrainable`] as for [`uri_host`]; [`MatchError::Malformed`] and [`MatchError::Unsupported`]
/// for a bad constraint as for [`rfc822_within`].
pub fn uri_within(uri: &str, constraint: &str) -> Result<bool, MatchError> {
    let host = uri_host_normalised(uri)?;
    host_within(&host, constraint)
}

// ---------------------------------------------------------------------------------------------------------------
// IP addresses
// ---------------------------------------------------------------------------------------------------------------

/// An address and the length of its mask in bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cidr<'a> {
    addr: &'a [u8],
    prefix: usize,
}

/// The number of leading one bits of `mask`, when the mask is a run of ones then zeros.
fn contiguous_prefix(mask: &[u8]) -> Option<usize> {
    let mut ones = 0usize;
    let mut zero = false;
    for &byte in mask {
        for bit in (0..8).rev() {
            if (byte >> bit) & 1 == 1 {
                if zero {
                    return None;
                }
                ones += 1;
            } else {
                zero = true;
            }
        }
    }
    Some(ones)
}

fn parse_cidr(constraint: &[u8]) -> Result<Cidr<'_>, MatchError> {
    if !matches!(constraint.len(), 8 | 32) {
        return Err(MatchError::Malformed);
    }
    let (addr, mask) = constraint.split_at(constraint.len() / 2);
    let prefix = contiguous_prefix(mask).ok_or(MatchError::Malformed)?;
    Ok(Cidr { addr, prefix })
}

/// The first `bits` bits of `a` and `b` are equal; both are at least `bits` long.
fn prefix_equal(a: &[u8], b: &[u8], bits: usize) -> bool {
    let (whole, rest) = (bits / 8, bits % 8);
    a[..whole] == b[..whole] && (rest == 0 || (a[whole] ^ b[whole]) >> (8 - rest) == 0)
}

impl Cidr<'_> {
    fn contains(&self, address: &[u8]) -> bool {
        address.len() == self.addr.len() && prefix_equal(address, self.addr, self.prefix)
    }

    /// Every address of `self` is in `outer`.
    fn within(&self, outer: &Cidr<'_>) -> bool {
        self.addr.len() == outer.addr.len()
            && outer.prefix <= self.prefix
            && prefix_equal(self.addr, outer.addr, outer.prefix)
    }
}

/// RFC 5280 4.2.1.10 paragraph 12: `address` (4 or 16 octets) is within the constraint of 8 or 32 octets, an address
/// and a mask. An address of the other family is never within.
///
/// # Errors
/// [`MatchError::Malformed`] for an address or constraint of another length or a mask that is not a prefix.
pub fn ip_within(address: &[u8], constraint: &[u8]) -> Result<bool, MatchError> {
    if !matches!(address.len(), 4 | 16) {
        return Err(MatchError::Malformed);
    }
    Ok(parse_cidr(constraint)?.contains(address))
}

/// RFC 5280 4.2.1.6 paragraph 5: two addresses are equal when the octets are, four or sixteen of them.
#[must_use]
pub fn ip_addresses_equal(a: &[u8], b: &[u8]) -> bool {
    matches!(a.len(), 4 | 16) && a == b
}

// ---------------------------------------------------------------------------------------------------------------
// The state
// ---------------------------------------------------------------------------------------------------------------

/// The name types this crate constrains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NameKind {
    /// `dNSName`.
    Dns,
    /// `rfc822Name`.
    Email,
    /// `uniformResourceIdentifier`.
    Uri,
    /// `iPAddress`.
    Ip,
    /// `directoryName`.
    DirectoryName,
}

/// Permitted and excluded subtrees of one name type.
#[derive(Clone, Debug)]
struct Pair<T> {
    /// `None`: no restriction. `Some(empty)`: no name of the type is acceptable.
    permitted: Option<Vec<T>>,
    excluded: Vec<T>,
}

impl<T> Pair<T> {
    const fn new() -> Self {
        Self {
            permitted: None,
            excluded: Vec::new(),
        }
    }

    fn constrained(&self) -> bool {
        self.permitted.is_some() || !self.excluded.is_empty()
    }
}

/// Bits of [`NameConstraintState::distance`]: a form that had a subtree with `minimum` or `maximum`.
const fn kind_bit(kind: NameKind) -> u8 {
    1 << kind as u8
}

const OTHER_NAME: u8 = 1;
const X400: u8 = 2;
const EDI_PARTY: u8 = 4;
const REGISTERED_ID: u8 = 8;

/// One extension's subtrees, split by type.
#[derive(Default)]
struct Batch<'a> {
    dns: Vec<&'a str>,
    email: Vec<&'a str>,
    uri: Vec<&'a str>,
    ip: Vec<Cidr<'a>>,
    dn: Vec<Name<'a>>,
}

impl Batch<'_> {
    fn len(&self) -> usize {
        self.dns.len() + self.email.len() + self.uri.len() + self.ip.len() + self.dn.len()
    }
}

/// The `permitted_subtrees` and `excluded_subtrees` state variables of RFC 5280 6.1.2 (b), (c).
#[derive(Clone, Debug)]
pub struct NameConstraintState<'a> {
    dns: Pair<&'a str>,
    email: Pair<&'a str>,
    uri: Pair<&'a str>,
    ip: Pair<Cidr<'a>>,
    dn: Pair<Name<'a>>,
    /// Forms with a nonzero minimum or a maximum in some subtree, by [`kind_bit`].
    distance: u8,
    /// Unsupported forms that some subtree constrained, by `OTHER_NAME` and the like.
    unsupported: u8,
    /// The work left in the budget (see [`DEFAULT_WORK_LIMIT`]); spent by matching and by folding constraints in.
    work: Cell<u64>,
    /// The local choices of the `directoryName` comparison (what a `TeletexString` means).
    names: NameOptions,
}

impl Default for NameConstraintState<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> NameConstraintState<'a> {
    /// The state before any input or certificate imposes a restriction: every name of every type is acceptable.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            dns: Pair::new(),
            email: Pair::new(),
            uri: Pair::new(),
            ip: Pair::new(),
            dn: Pair::new(),
            distance: 0,
            unsupported: 0,
            work: Cell::new(DEFAULT_WORK_LIMIT),
            names: NameOptions::new(),
        }
    }

    /// Set the local choices of the `directoryName` comparison ([`NameOptions`]): what a `TeletexString` means.
    pub fn set_name_options(&mut self, options: NameOptions) {
        self.names = options;
    }

    /// Replace the work budget (what is left of it): [`Reason::NameConstraintLimit`] is returned by the first
    /// operation that would spend more.
    pub fn set_work_limit(&mut self, units: u64) {
        self.work.set(units);
    }

    /// The work left in the budget.
    #[must_use]
    pub fn work_left(&self) -> u64 {
        self.work.get()
    }

    /// Spend `units` of the budget, or fail with [`Reason::NameConstraintLimit`] without spending any.
    fn spend(&self, units: u64) -> Result<(), Reason> {
        charge(&self.work, units)
    }

    /// The state for the inputs `initial-permitted-subtrees` and `initial-excluded-subtrees` (RFC 5280 6.1.1 (h),
    /// (i)): the `iPAddress` bases are an address and a mask (8 or 32 octets). A type with no base in
    /// `permitted` stays unrestricted; use [`NameConstraintState::permit_nothing`] for the empty set.
    ///
    /// # Errors
    /// [`Reason::NameMalformed`] or [`Reason::NameConstraintUnsupported`] for a base the matching rules do not
    /// define, [`Reason::NameConstraintLimit`] for more than [`MAX_SUBTREES`] of one type.
    pub fn with_initial(
        permitted: &[GeneralName<'a>],
        excluded: &[GeneralName<'a>],
    ) -> Result<Self, Reason> {
        let mut state = Self::new();
        let mut p = Batch::default();
        let mut e = Batch::default();
        for base in permitted {
            state.sort(*base, &mut p)?;
        }
        for base in excluded {
            state.sort(*base, &mut e)?;
        }
        state.intersect_in(&p)?;
        state.union_in(e)?;
        Ok(state)
    }

    /// Make the permitted set of `kind` empty: any name of that type is refused (RFC 5280 6.1.1 (h)).
    pub fn permit_nothing(&mut self, kind: NameKind) {
        match kind {
            NameKind::Dns => self.dns.permitted = Some(Vec::new()),
            NameKind::Email => self.email.permitted = Some(Vec::new()),
            NameKind::Uri => self.uri.permitted = Some(Vec::new()),
            NameKind::Ip => self.ip.permitted = Some(Vec::new()),
            NameKind::DirectoryName => self.dn.permitted = Some(Vec::new()),
        }
    }

    /// True when no restriction of any kind is in force, so steps (b) and (c) cannot fail.
    #[must_use]
    pub fn is_unconstrained(&self) -> bool {
        !(self.dns.constrained()
            || self.email.constrained()
            || self.uri.constrained()
            || self.ip.constrained()
            || self.dn.constrained())
            && self.distance == 0
            && self.unsupported == 0
    }

    /// Whether any subtree of `kind` is in force (a permitted set, even an empty one, or an excluded subtree).
    #[must_use]
    pub fn constrains(&self, kind: NameKind) -> bool {
        match kind {
            NameKind::Dns => self.dns.constrained(),
            NameKind::Email => self.email.constrained(),
            NameKind::Uri => self.uri.constrained(),
            NameKind::Ip => self.ip.constrained(),
            NameKind::DirectoryName => self.dn.constrained(),
        }
    }

    /// The number of permitted subtrees of `kind`, or `None` when the type is unrestricted.
    #[must_use]
    pub fn permitted_count(&self, kind: NameKind) -> Option<usize> {
        match kind {
            NameKind::Dns => self.dns.permitted.as_ref().map(Vec::len),
            NameKind::Email => self.email.permitted.as_ref().map(Vec::len),
            NameKind::Uri => self.uri.permitted.as_ref().map(Vec::len),
            NameKind::Ip => self.ip.permitted.as_ref().map(Vec::len),
            NameKind::DirectoryName => self.dn.permitted.as_ref().map(Vec::len),
        }
    }

    /// The number of excluded subtrees of `kind`.
    #[must_use]
    pub fn excluded_count(&self, kind: NameKind) -> usize {
        match kind {
            NameKind::Dns => self.dns.excluded.len(),
            NameKind::Email => self.email.excluded.len(),
            NameKind::Uri => self.uri.excluded.len(),
            NameKind::Ip => self.ip.excluded.len(),
            NameKind::DirectoryName => self.dn.excluded.len(),
        }
    }

    /// Put one base into `batch`, validating its syntax, or record that its form is not processed.
    fn sort(&mut self, base: GeneralName<'a>, batch: &mut Batch<'a>) -> Result<(), Reason> {
        match base {
            GeneralName::DnsName(s) => {
                dns_constraint_ok(s).map_err(reason_of)?;
                batch.dns.push(s);
            }
            GeneralName::Rfc822Name(s) => {
                host_constraint_ok(s).map_err(reason_of)?;
                batch.email.push(s);
            }
            GeneralName::Uri(s) => {
                host_constraint_ok(s).map_err(reason_of)?;
                batch.uri.push(s);
            }
            GeneralName::IpAddress(b) => batch.ip.push(parse_cidr(b).map_err(reason_of)?),
            GeneralName::DirectoryName(n) => batch.dn.push(n),
            GeneralName::OtherName { .. } => self.unsupported |= OTHER_NAME,
            GeneralName::X400Address(_) => self.unsupported |= X400,
            GeneralName::EdiPartyName(_) => self.unsupported |= EDI_PARTY,
            GeneralName::RegisteredId(_) => self.unsupported |= REGISTERED_ID,
            _ => return Err(Reason::NameConstraintUnsupported),
        }
        if batch.len() > MAX_SUBTREES {
            return Err(Reason::NameConstraintLimit);
        }
        Ok(())
    }

    fn sort_subtrees(&mut self, list: &GeneralSubtrees<'a>) -> Result<Batch<'a>, Reason> {
        let mut batch = Batch::default();
        for GeneralSubtree {
            base,
            minimum,
            maximum,
        } in list
        {
            if minimum != 0 || maximum.is_some() {
                // RFC 5280 4.2.1.10 paragraph 5: not processed, so a name of this form is refused later.
                match base {
                    GeneralName::DnsName(_) => self.distance |= kind_bit(NameKind::Dns),
                    GeneralName::Rfc822Name(_) => self.distance |= kind_bit(NameKind::Email),
                    GeneralName::Uri(_) => self.distance |= kind_bit(NameKind::Uri),
                    GeneralName::IpAddress(_) => self.distance |= kind_bit(NameKind::Ip),
                    GeneralName::DirectoryName(_) => {
                        self.distance |= kind_bit(NameKind::DirectoryName);
                    }
                    _ => {}
                }
            }
            self.sort(base, &mut batch)?;
        }
        Ok(batch)
    }

    /// RFC 5280 6.1.4 (g): fold the name constraints extension of `cert`, if it has one, into the state.
    ///
    /// # Errors
    /// [`Reason::UnparsedExtension`] or [`Reason::UndecodableExtension`] for the extension; the
    /// reasons of [`NameConstraintState::with_initial`] for a subtree.
    pub fn apply(&mut self, cert: &CertView<'a>) -> Result<(), Reason> {
        match cert
            .decoded(oids::NAME_CONSTRAINTS)
            .map_err(lookup_reason)?
        {
            None => Ok(()),
            Some((_, Decoded::NameConstraints(nc))) => self.apply_extension(&nc),
            Some(_) => Err(Reason::UndecodableExtension),
        }
    }

    /// RFC 5280 6.1.4 (g) (1) and (2) for a decoded extension.
    ///
    /// # Errors
    /// As for [`NameConstraintState::apply`], without the extension errors.
    pub fn apply_extension(&mut self, nc: &NameConstraints<'a>) -> Result<(), Reason> {
        if let Some(list) = &nc.permitted {
            let batch = self.sort_subtrees(list)?;
            self.intersect_in(&batch)?;
        }
        if let Some(list) = &nc.excluded {
            let batch = self.sort_subtrees(list)?;
            self.union_in(batch)?;
        }
        Ok(())
    }

    /// 6.1.4 (g) (1): for every type the batch lists, the permitted set becomes the intersection.
    fn intersect_in(&mut self, batch: &Batch<'a>) -> Result<(), Reason> {
        let work = &self.work;
        let options = self.names;
        narrow(&mut self.dns, &batch.dns, work, |a, b| Ok(dns_suffix(a, b)))?;
        // Host and domain forms: `a` is within `b` when `b` is a domain that `a` ends with, or both are the same host.
        narrow(&mut self.email, &batch.email, work, |a, b| {
            Ok(host_in_form(a, b))
        })?;
        narrow(&mut self.uri, &batch.uri, work, |a, b| {
            Ok(host_in_form(a, b))
        })?;
        narrow(&mut self.ip, &batch.ip, work, |a, b| Ok(a.within(&b)))?;
        narrow(&mut self.dn, &batch.dn, work, |a, b| {
            names::dn_within_with(a, b, options).map_err(name_reason)
        })
    }

    /// 6.1.4 (g) (2): the excluded set of every type the batch lists grows by union.
    fn union_in(&mut self, batch: Batch<'a>) -> Result<(), Reason> {
        widen(&mut self.dns.excluded, batch.dns)?;
        widen(&mut self.email.excluded, batch.email)?;
        widen(&mut self.uri.excluded, batch.uri)?;
        widen(&mut self.ip.excluded, batch.ip)?;
        widen(&mut self.dn.excluded, batch.dn)
    }

    /// RFC 5280 6.1.3 (b) and (c): every name of `cert` (the subject DN, the `subjectAltName` names, and the subject's
    /// `emailAddress` attributes when there is no `subjectAltName`) is within a permitted subtree of its type and
    /// within no excluded subtree. The caller skips this for a self-issued certificate that is not the last.
    ///
    /// # Errors
    /// [`Reason::NameNotPermitted`] or [`Reason::NameExcluded`]; [`Reason::NameConstraintBaseDistance`],
    /// [`Reason::NameConstraintUnsupported`] or [`Reason::NameMalformed`] for a name that appears in a form that is
    /// not processed; [`Reason::UnparsedExtension`] or [`Reason::UndecodableExtension`] for the
    /// `subjectAltName`.
    pub fn check(&self, cert: &CertView<'a>) -> Result<(), Reason> {
        if self.is_unconstrained() {
            return Ok(());
        }
        self.pass(cert, Pass::Permitted)?;
        self.pass(cert, Pass::Excluded)
    }

    fn pass(&self, cert: &CertView<'a>, pass: Pass) -> Result<(), Reason> {
        let subject = cert.subject();
        if !subject.is_empty() {
            self.test(Candidate::Dn(subject), pass)?;
        }
        match cert
            .decoded(oids::SUBJECT_ALT_NAME)
            .map_err(lookup_reason)?
        {
            Some((_, Decoded::SubjectAltName(names))) => {
                for gn in &names {
                    self.test(Candidate::of(gn)?, pass)?;
                }
            }
            Some(_) => return Err(Reason::UndecodableExtension),
            None => {
                // RFC 5280 4.2.1.10 paragraph 9: no subjectAltName, so the rfc822Name constraint applies to the
                // emailAddress attributes of the subject.
                for rdn in subject.rdns() {
                    for attribute in rdn.attributes() {
                        if oids::is(&attribute.oid, oids::EMAIL_ADDRESS) {
                            let Ok(
                                x509kit::AttributeValue::Ia5(text)
                                | x509kit::AttributeValue::Utf8(text)
                                | x509kit::AttributeValue::Printable(text),
                            ) = attribute.typed_value()
                            else {
                                return Err(Reason::NameMalformed);
                            };
                            self.test(Candidate::Email(text), pass)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn test(&self, name: Candidate<'a>, pass: Pass) -> Result<(), Reason> {
        match name {
            Candidate::Dn(n) => {
                self.refuse_distance(NameKind::DirectoryName)?;
                // A comparison reads at most every RDN of the name: charge them for each subtree to be tried.
                let tried = match pass {
                    Pass::Permitted => self.dn.permitted.as_ref().map_or(0, Vec::len),
                    Pass::Excluded => self.dn.excluded.len(),
                };
                let rdns = n.rdns().count() as u64;
                self.spend(rdns.saturating_mul(tried as u64))?;
                verdict(&self.dn, pass, &self.work, |s| {
                    names::dn_within_with(n, s, self.names).map_err(name_reason)
                })
            }
            Candidate::Dns(s) => {
                self.refuse_distance(NameKind::Dns)?;
                if !self.dns.constrained() {
                    return Ok(());
                }
                if !labels_valid(s, true) {
                    return Err(Reason::NameMalformed);
                }
                verdict(&self.dns, pass, &self.work, |c| Ok(dns_suffix(s, c)))
            }
            Candidate::Email(s) => {
                self.refuse_distance(NameKind::Email)?;
                if !self.email.constrained() {
                    return Ok(());
                }
                let host = rfc822_host(s).map_err(reason_of)?;
                verdict(&self.email, pass, &self.work, |c| Ok(host_in(host, c)))
            }
            Candidate::SmtpUtf8(mailbox) => {
                // RFC 9598 6: the rfc822Name constraints cover the host of an `SmtpUTF8Mailbox`, compared after the
                // local part is stripped. A constraint on `otherName` (never defined here) refuses the name, as it
                // refuses every other `otherName`.
                self.test(Candidate::Unsupported(OTHER_NAME), pass)?;
                self.refuse_distance(NameKind::Email)?;
                if !self.email.constrained() {
                    return Ok(());
                }
                let host = mailbox_host_lenient(mailbox.ok_or(Reason::NameMalformed)?)
                    .map_err(reason_of)?;
                verdict(&self.email, pass, &self.work, |c| Ok(host_in(host, c)))
            }
            Candidate::Uri(s) => {
                self.refuse_distance(NameKind::Uri)?;
                if !self.uri.constrained() {
                    return Ok(());
                }
                let host = uri_host_normalised(s).map_err(reason_of)?;
                verdict(&self.uri, pass, &self.work, |c| Ok(host_in(&host, c)))
            }
            Candidate::Ip(a) => {
                self.refuse_distance(NameKind::Ip)?;
                if !self.ip.constrained() {
                    return Ok(());
                }
                if !matches!(a.len(), 4 | 16) {
                    return Err(Reason::NameMalformed);
                }
                verdict(&self.ip, pass, &self.work, |c| Ok(c.contains(a)))
            }
            Candidate::Unsupported(bit) => {
                if self.unsupported & bit == 0 {
                    Ok(())
                } else {
                    Err(Reason::NameConstraintUnsupported)
                }
            }
        }
    }

    const fn refuse_distance(&self, kind: NameKind) -> Result<(), Reason> {
        if self.distance & kind_bit(kind) == 0 {
            Ok(())
        } else {
            Err(Reason::NameConstraintBaseDistance)
        }
    }
}

fn lookup_reason(e: LookupError) -> Reason {
    match e {
        LookupError::Unparsed => Reason::UnparsedExtension,
        _ => Reason::UndecodableExtension,
    }
}

/// `a` is within `b` for host and domain forms (both valid): a domain holds the hosts and domains that end with it,
/// a host holds only itself.
fn host_in_form(a: &str, b: &str) -> bool {
    if b.starts_with('.') {
        ends_with_ci(a, b)
    } else {
        !a.starts_with('.') && a.eq_ignore_ascii_case(b)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    Permitted,
    Excluded,
}

/// A name to test: its text, not yet parsed beyond its choice.
#[derive(Clone, Copy)]
enum Candidate<'a> {
    Dn(Name<'a>),
    Dns(&'a str),
    Email(&'a str),
    /// An `otherName` of type `id-on-SmtpUTF8Mailbox` (RFC 9598 3): the mailbox, or `None` when its value does not
    /// decode (malformed once an email constraint applies).
    SmtpUtf8(Option<&'a str>),
    Uri(&'a str),
    Ip(&'a [u8]),
    /// A form that is not processed, with its bit.
    Unsupported(u8),
}

impl<'a> Candidate<'a> {
    fn of(name: GeneralName<'a>) -> Result<Self, Reason> {
        Ok(match name {
            GeneralName::DnsName(s) => Self::Dns(s),
            GeneralName::Rfc822Name(s) => Self::Email(s),
            GeneralName::Uri(s) => Self::Uri(s),
            GeneralName::IpAddress(a) => Self::Ip(a),
            GeneralName::DirectoryName(n) => Self::Dn(n),
            GeneralName::OtherName { .. } => match name.smtp_utf8_mailbox(&Policy::STRICT) {
                Some(mailbox) => Self::SmtpUtf8(mailbox.ok()),
                None => Self::Unsupported(OTHER_NAME),
            },
            GeneralName::X400Address(_) => Self::Unsupported(X400),
            GeneralName::EdiPartyName(_) => Self::Unsupported(EDI_PARTY),
            GeneralName::RegisteredId(_) => Self::Unsupported(REGISTERED_ID),
            _ => return Err(Reason::NameConstraintUnsupported),
        })
    }
}

/// 6.1.3 (b) for `Pass::Permitted`: some permitted subtree holds the name, when the type is restricted. 6.1.3 (c) for
/// `Pass::Excluded`: no excluded subtree holds it.
fn verdict<T: Copy>(
    pair: &Pair<T>,
    pass: Pass,
    work: &Cell<u64>,
    mut inside: impl FnMut(T) -> Result<bool, Reason>,
) -> Result<(), Reason> {
    match pass {
        Pass::Permitted => {
            let Some(set) = &pair.permitted else {
                return Ok(());
            };
            // At worst every subtree is tried: charge that, plus one for the name itself.
            charge(work, 1 + set.len() as u64)?;
            for &subtree in set {
                if inside(subtree)? {
                    return Ok(());
                }
            }
            Err(Reason::NameNotPermitted)
        }
        Pass::Excluded => {
            charge(work, 1 + pair.excluded.len() as u64)?;
            for &subtree in &pair.excluded {
                if inside(subtree)? {
                    return Err(Reason::NameExcluded);
                }
            }
            Ok(())
        }
    }
}

/// Intersect the permitted set of `pair` with `new`, when `new` lists any subtree of the type. Two unions of nested
/// or disjoint subtrees intersect in the subtrees of either that lie inside a subtree of the other.
fn narrow<T: Copy>(
    pair: &mut Pair<T>,
    new: &[T],
    work: &Cell<u64>,
    mut within: impl FnMut(T, T) -> Result<bool, Reason>,
) -> Result<(), Reason> {
    if new.is_empty() {
        return Ok(());
    }
    let Some(old) = pair.permitted.take() else {
        pair.permitted = Some(new.to_vec());
        return Ok(());
    };
    // Both loops below compare every old subtree with every new one at worst: charge the product up front.
    charge(work, 2 * (old.len() as u64) * (new.len() as u64))?;
    let mut out: Vec<T> = Vec::new();
    for &a in &old {
        for &b in new {
            if within(a, b)? {
                out.push(a);
                break;
            }
        }
    }
    for &b in new {
        for &a in &old {
            // A subtree equal to one of `old` was kept above.
            if within(b, a)? && !within(a, b)? {
                out.push(b);
                break;
            }
        }
    }
    if out.len() > MAX_SUBTREES {
        return Err(Reason::NameConstraintLimit);
    }
    pair.permitted = Some(out);
    Ok(())
}

/// Spend `units` of `work`, or fail with [`Reason::NameConstraintLimit`].
fn charge(work: &Cell<u64>, units: u64) -> Result<(), Reason> {
    if let Some(left) = work.get().checked_sub(units) {
        work.set(left);
        Ok(())
    } else {
        work.set(0);
        Err(Reason::NameConstraintLimit)
    }
}

fn widen<T>(excluded: &mut Vec<T>, new: Vec<T>) -> Result<(), Reason> {
    excluded.extend(new);
    if excluded.len() > MAX_SUBTREES {
        return Err(Reason::NameConstraintLimit);
    }
    Ok(())
}
