//! URIs and IRIs for name comparison: the IRI to URI mapping of RFC 3987 3.1 (with the clarifications of RFC 5280 7.4),
//! the syntax-based and scheme-based normalization of RFC 3986 6.2.2 and 6.2.3 (RFC 3987 5.3.2, 5.3.3) that RFC 5280 7.4
//! requires before two URIs are compared, and the extraction of the DNS host of a URI with the conversion of an
//! internationalized host to A-labels (RFC 5280 7.4 paragraph 7 with RFC 9549 2.3, so IDNA2008: [`super::idna`]).
//! `docs/notes/idna.md` is the reading record.
//!
//! Only what the certificate checks need is built. A URI of a certificate is an `IA5String`, so the IRI mapping matters
//! for the reference identifiers a caller builds ([`crate::hostname::Reference::UriU`]); the normalization and the host
//! extraction matter for `uniformResourceIdentifier` names under name constraints and for URI-IDs, and
//! [`uris_equal`] is the comparison of RFC 5280 7.4 paragraph 13 (a case-sensitive exact match of the normalized
//! URIs). The fragment is kept (it is syntax-normalized, never scheme-normalized, RFC 3987 5.3.3 paragraph 5).
//!
//! Everything fails closed: a string that is not a URI or IRI of the generic syntax, a percent-encoding that is not
//! `%` and two hexadecimal digits, a percent-encoded host that is not UTF-8 or not a valid IDNA2008 name, and any input
//! over 8192 octets is an [`Error`], never normalized "as far as possible".

use alloc::string::String;
use alloc::vec::Vec;

use super::idna;

/// The longest URI or IRI this module looks at, in octets (RFC 9110 4.1 paragraph 5 recommends supporting 8000).
const MAX_URI: usize = 8192;

/// Why a string could not be mapped, normalized or reduced to a host. No variant carries input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input exceeds the bound.
    TooLong,
    /// Not a URI of the generic syntax (RFC 3986 3): no scheme, a bad authority, port or component.
    Syntax,
    /// A character that neither an IRI nor a URI may hold in that place (RFC 3987 2.2, 3.1 paragraph 29).
    Character,
    /// A `%` that is not followed by two hexadecimal digits.
    Percent,
    /// A percent-encoded host whose octets are not UTF-8.
    Utf8,
    /// A registered name that is not a valid internationalized domain name (IDNA2008).
    Host,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::TooLong => "URI too long",
            Self::Syntax => "not a URI of the generic syntax",
            Self::Character => "character not allowed",
            Self::Percent => "malformed percent-encoding",
            Self::Utf8 => "percent-encoded host is not UTF-8",
            Self::Host => "host is not a valid internationalized domain name",
        })
    }
}

impl core::error::Error for Error {}

// ---------------------------------------------------------------------------------------------------------------
// Character classes, RFC 3986 2 and RFC 3987 2.2
// ---------------------------------------------------------------------------------------------------------------

const fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

const fn sub_delim(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

const fn gen_delim(b: u8) -> bool {
    matches!(b, b':' | b'/' | b'?' | b'#' | b'[' | b']' | b'@')
}

/// RFC 3987 2.2 `ucschar`.
const fn ucschar(c: u32) -> bool {
    matches!(c,
        0xA0..=0xD7FF | 0xF900..=0xFDCF | 0xFDF0..=0xFFEF
        | 0x10000..=0x1FFFD | 0x20000..=0x2FFFD | 0x30000..=0x3FFFD | 0x40000..=0x4FFFD
        | 0x50000..=0x5FFFD | 0x60000..=0x6FFFD | 0x70000..=0x7FFFD | 0x80000..=0x8FFFD
        | 0x90000..=0x9FFFD | 0xA0000..=0xAFFFD | 0xB0000..=0xBFFFD | 0xC0000..=0xCFFFD
        | 0xD0000..=0xDFFFD | 0xE1000..=0xEFFFD)
}

/// RFC 3987 2.2 `iprivate`.
const fn iprivate(c: u32) -> bool {
    matches!(c, 0xE000..=0xF8FF | 0xF_0000..=0xF_FFFD | 0x10_0000..=0x10_FFFD)
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

fn push_pct(out: &mut String, byte: u8) {
    out.push('%');
    out.push(char::from(HEX_UPPER[usize::from(byte >> 4)]));
    out.push(char::from(HEX_UPPER[usize::from(byte & 15)]));
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// IRI to URI, RFC 3987 3.1 with RFC 5280 7.4 paragraphs 2 to 5
// ---------------------------------------------------------------------------------------------------------------

/// Map an IRI to a URI (RFC 3987 3.1): the characters are first normalized to NFC (RFC 5280 7.4 paragraph 3: step 1,
/// variant b), then each character of `ucschar` or `iprivate` is replaced by its UTF-8 octets as `%HH` with upper-case
/// hexadecimal digits (step 2). The `ireg-name` is **not** converted first (RFC 5280 7.4 paragraph 5): its non-ASCII
/// characters are percent-encoded like any other, and [`normalize_host`] turns the percent-encoded host into A-labels when
/// URIs are compared. The mapping is the identity on a URI and idempotent (RFC 3987 3.1 paragraph 14).
///
/// A private-use character is allowed only in the query part (RFC 3987 2.2 paragraph 2). The ASCII characters a URI
/// cannot hold (control characters, space and `<>"{}|\^` and the grave accent) make the conversion fail (3.1 paragraph
/// 29); `#`, `%`, `[` and `]` are not converted.
///
/// # Errors
/// [`Error::TooLong`] and [`Error::Character`].
pub fn iri_to_uri(iri: &str) -> Result<String, Error> {
    if iri.len() > MAX_URI {
        return Err(Error::TooLong);
    }
    let normalized = idna::nfc_normalize(iri);
    if normalized.len() > MAX_URI {
        return Err(Error::TooLong);
    }
    let mut out = String::with_capacity(normalized.len());
    let (mut in_query, mut in_fragment) = (false, false);
    for c in normalized.chars() {
        let cp = u32::from(c);
        if c.is_ascii() {
            let b = c as u8;
            if !(unreserved(b) || sub_delim(b) || gen_delim(b) || b == b'%') {
                return Err(Error::Character);
            }
            match b {
                b'?' if !in_fragment => in_query = true,
                b'#' => in_fragment = true,
                _ => {}
            }
            out.push(c);
        } else if ucschar(cp) || (iprivate(cp) && in_query && !in_fragment) {
            let mut buf = [0u8; 4];
            for &b in c.encode_utf8(&mut buf).as_bytes() {
                push_pct(&mut out, b);
            }
        } else {
            return Err(Error::Character);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------------------------
// Parsing, RFC 3986 3
// ---------------------------------------------------------------------------------------------------------------

struct Parts<'a> {
    scheme: &'a str,
    authority: Option<&'a str>,
    path: &'a str,
    query: Option<&'a str>,
    fragment: Option<&'a str>,
}

struct Authority<'a> {
    userinfo: Option<&'a str>,
    host: &'a str,
    port: Option<&'a str>,
}

/// Check that `s` holds only `allowed` characters and well-formed percent-encodings.
fn component_ok(s: &str, allowed: impl Fn(u8) -> bool) -> Result<(), Error> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if b.len() < i + 3 || hex_val(b[i + 1]).is_none() || hex_val(b[i + 2]).is_none() {
                return Err(Error::Percent);
            }
            i += 3;
        } else if allowed(b[i]) {
            i += 1;
        } else {
            return Err(Error::Syntax);
        }
    }
    Ok(())
}

fn split(uri: &str) -> Result<Parts<'_>, Error> {
    if uri.len() > MAX_URI {
        return Err(Error::TooLong);
    }
    if !uri.is_ascii() {
        return Err(Error::Character);
    }
    let (scheme, rest) = uri.split_once(':').ok_or(Error::Syntax)?;
    let mut sb = scheme.bytes();
    if !sb.next().is_some_and(|b| b.is_ascii_alphabetic())
        || !sb.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return Err(Error::Syntax);
    }
    let (rest, fragment) = match rest.split_once('#') {
        Some((r, f)) => (r, Some(f)),
        None => (rest, None),
    };
    let (rest, query) = match rest.split_once('?') {
        Some((r, q)) => (r, Some(q)),
        None => (rest, None),
    };
    let (authority, path) = match rest.strip_prefix("//") {
        Some(after) => {
            let end = after.find('/').unwrap_or(after.len());
            (Some(&after[..end]), &after[end..])
        }
        None => (None, rest),
    };
    let pchar = |b: u8| unreserved(b) || sub_delim(b) || b == b':' || b == b'@';
    component_ok(path, |b| pchar(b) || b == b'/')?;
    if let Some(q) = query {
        component_ok(q, |b| pchar(b) || matches!(b, b'/' | b'?'))?;
    }
    if let Some(f) = fragment {
        component_ok(f, |b| pchar(b) || matches!(b, b'/' | b'?'))?;
    }
    // RFC 3986 3.3: with an authority the path is empty or starts with "/"; without one it does not start with "//".
    if authority.is_none() && path.starts_with("//") {
        return Err(Error::Syntax);
    }
    Ok(Parts {
        scheme,
        authority,
        path,
        query,
        fragment,
    })
}

fn split_authority(authority: &str) -> Result<Authority<'_>, Error> {
    // At most one `@`: the userinfo cannot hold one (RFC 3986 3.2.1), so the last is the delimiter and a second is
    // an error.
    let (userinfo, hostport) = match authority.split_once('@') {
        Some((u, h)) if !h.contains('@') => (Some(u), h),
        Some(_) => return Err(Error::Syntax),
        None => (None, authority),
    };
    if let Some(u) = userinfo {
        component_ok(u, |b| unreserved(b) || sub_delim(b) || b == b':')?;
    }
    let (host, port) = if hostport.starts_with('[') {
        let close = hostport.find(']').ok_or(Error::Syntax)?;
        let after = &hostport[close + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p),
            None if after.is_empty() => None,
            None => return Err(Error::Syntax),
        };
        (&hostport[..=close], port)
    } else {
        match hostport.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        }
    };
    if port.is_some_and(|p| !p.bytes().all(|b| b.is_ascii_digit())) {
        return Err(Error::Syntax);
    }
    if host.starts_with('[') {
        ip_literal_ok(host)?;
    } else {
        component_ok(host, |b| unreserved(b) || sub_delim(b))?;
    }
    Ok(Authority {
        userinfo,
        host,
        port,
    })
}

/// `IP-literal = "[" ( IPv6address / IPvFuture ) "]"` (RFC 3986 3.2.2); no zone identifier.
fn ip_literal_ok(host: &str) -> Result<(), Error> {
    let inner = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .ok_or(Error::Syntax)?;
    if let Some(rest) = inner.strip_prefix(['v', 'V']) {
        // IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )
        let (hex, tail) = rest.split_once('.').ok_or(Error::Syntax)?;
        let ok = !hex.is_empty()
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
            && !tail.is_empty()
            && tail
                .bytes()
                .all(|b| unreserved(b) || sub_delim(b) || b == b':');
        return if ok { Ok(()) } else { Err(Error::Syntax) };
    }
    inner
        .parse::<core::net::Ipv6Addr>()
        .map(|_| ())
        .map_err(|_| Error::Syntax)
}

// ---------------------------------------------------------------------------------------------------------------
// Normalization, RFC 3986 6.2.2, 6.2.3; RFC 3987 5.3.2, 5.3.3; RFC 5280 7.4 paragraphs 6 to 12
// ---------------------------------------------------------------------------------------------------------------

/// Percent-encoding normalization (RFC 3987 5.3.2.3, RFC 3986 6.2.2.2) with case normalization of the hexadecimal digits
/// (6.2.2.1): an encoded octet that is an unreserved character is decoded, every other percent-encoding keeps its
/// triplet with upper-case digits. The input has been checked by [`component_ok`].
fn normalize_percent(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let v = (hex_val(b[i + 1]).unwrap_or(0) << 4) | hex_val(b[i + 2]).unwrap_or(0);
            if unreserved(v) {
                out.push(char::from(v));
            } else {
                push_pct(&mut out, v);
            }
            i += 3;
        } else {
            out.push(char::from(b[i]));
            i += 1;
        }
    }
    out
}

/// `remove_dot_segments` of RFC 3986 5.2.4, used by path segment normalization (RFC 3987 5.3.2.4).
fn remove_dot_segments(path: &str) -> String {
    fn pop(out: &mut String) {
        match out.rfind('/') {
            Some(i) => out.truncate(i),
            None => out.clear(),
        }
    }
    let mut input = path;
    let mut out = String::with_capacity(path.len());
    while !input.is_empty() {
        if let Some(r) = input
            .strip_prefix("../")
            .or_else(|| input.strip_prefix("./"))
        {
            input = r; // A
        } else if input.starts_with("/./") {
            input = &input[2..]; // B
        } else if input == "/." {
            input = "/"; // B
        } else if input.starts_with("/../") {
            input = &input[3..]; // C
            pop(&mut out);
        } else if input == "/.." {
            input = "/"; // C
            pop(&mut out);
        } else if input == "." || input == ".." {
            input = ""; // D
        } else {
            // E: the first path segment, with its initial "/" if any.
            let start = usize::from(input.starts_with('/'));
            let end = input[start..].find('/').map_or(input.len(), |i| i + start);
            out.push_str(&input[..end]);
            input = &input[end..];
        }
    }
    out
}

/// The default port of the schemes RFC 5280 7.4 paragraph 12 names: `http` 80 and `https` 443 (RFC 9110 4.2.1, 4.2.2),
/// `ftp` 21 (RFC 1738 3.2, obsolete but the only definition of the scheme), `ldap` 389 (RFC 4516 3).
fn default_port(scheme: &str) -> Option<&'static str> {
    match scheme {
        "http" => Some("80"),
        "https" => Some("443"),
        "ftp" => Some("21"),
        "ldap" => Some("389"),
        _ => None,
    }
}

/// Lower-case the ASCII letters of `s` except the hexadecimal digits of a percent-encoding triplet, which stay upper
/// case (RFC 3986 3.2.2 paragraph 3: "only using uppercase letters for percent-encodings").
fn lower_keeping_triplets(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut keep = 0u8;
    for c in s.chars() {
        if keep > 0 {
            keep -= 1;
            out.push(c);
        } else if c == '%' {
            keep = 2;
            out.push(c);
        } else {
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

/// The registered name of an `authority` host, normalized: percent-encodings normalized (an encoded octet that is an unreserved character is decoded); when
/// a non-ASCII character is present (percent-encoded UTF-8: `%80` to `%FF`), every octet is decoded, the text must be
/// UTF-8 and is converted with IDNA2008 to A-labels (RFC 5280 7.4 paragraph 7 with RFC 9549 2.3); the result is lower
/// case (RFC 3986 6.2.2.1). Another percent-encoded octet (a reserved character) stays encoded, and then cannot be part
/// of an internationalized name.
///
/// # Errors
/// [`Error::Percent`], [`Error::Utf8`] and [`Error::Host`].
pub fn normalize_host(host: &str) -> Result<String, Error> {
    if host.len() > MAX_URI {
        return Err(Error::TooLong);
    }
    component_ok(host, |b| unreserved(b) || sub_delim(b))?;
    let text = normalize_percent(host);
    let b = text.as_bytes();
    // After normalization a remaining triplet is a reserved ASCII octet or a non-ASCII one.
    let high = b
        .windows(3)
        .any(|w| w[0] == b'%' && hex_val(w[1]).is_some_and(|h| h >= 8));
    if !high {
        return Ok(lower_keeping_triplets(&text));
    }
    let mut raw: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let v = (hex_val(b[i + 1]).unwrap_or(0) << 4) | hex_val(b[i + 2]).unwrap_or(0);
            if v < 0x80 {
                return Err(Error::Host); // a reserved character cannot be in an internationalized name
            }
            raw.push(v);
            i += 3;
        } else {
            raw.push(b[i]);
            i += 1;
        }
    }
    let unicode = core::str::from_utf8(&raw).map_err(|_| Error::Utf8)?;
    idna::domain_to_ascii(unicode)
        .map(|a| a.to_ascii_lowercase())
        .map_err(|_| Error::Host)
}

/// RFC 5280 7.4 paragraphs 6 to 12 and RFC 3986 6.2.2, 6.2.3 on a URI (use [`iri_to_uri`] first for an IRI): the scheme
/// and the host lower case, percent-encodings normalized, an internationalized host converted to A-labels, the dot
/// segments of the path removed; and, for the schemes `ldap`, `http`, `https` and `ftp` only (paragraph 12), an empty
/// port or the default port of the scheme removed and an empty path of a URI with an authority replaced by `/`
/// (RFC 3987 5.3.3 paragraph 3, RFC 9110 4.2.3 paragraph 4). Delimiters of empty components are kept
/// (RFC 3987 5.3.3 paragraph 5), and so is the fragment.
///
/// # Errors
/// [`Error::TooLong`], [`Error::Syntax`], [`Error::Character`], [`Error::Percent`], [`Error::Utf8`], [`Error::Host`].
pub fn normalize(uri: &str) -> Result<String, Error> {
    let p = split(uri)?;
    let scheme = p.scheme.to_ascii_lowercase();
    let known = default_port(&scheme);
    let mut out = String::with_capacity(uri.len());
    out.push_str(&scheme);
    out.push(':');
    if let Some(a) = p.authority {
        let auth = split_authority(a)?;
        out.push_str("//");
        if let Some(u) = auth.userinfo {
            out.push_str(&normalize_percent(u));
            out.push('@');
        }
        if auth.host.starts_with('[') {
            out.push_str(&auth.host.to_ascii_lowercase());
        } else {
            out.push_str(&normalize_host(auth.host)?);
        }
        if let Some(port) = auth.port {
            // Scheme-based: an empty port or the default one is dropped together with its colon.
            let drop = known.is_some_and(|d| port.is_empty() || port == d);
            if !drop {
                out.push(':');
                out.push_str(port);
            }
        }
    }
    let path = remove_dot_segments(&normalize_percent(p.path));
    // Removing dot segments from a path without an authority can leave one that starts with "//", which would read as
    // an authority when the URI is written out (RFC 3986 3.3): such a URI is refused, not rewritten.
    if p.authority.is_none() && path.starts_with("//") {
        return Err(Error::Syntax);
    }
    if path.is_empty() && p.authority.is_some() && known.is_some() {
        out.push('/');
    } else {
        out.push_str(&path);
    }
    if let Some(q) = p.query {
        out.push('?');
        out.push_str(&normalize_percent(q));
    }
    if let Some(f) = p.fragment {
        out.push('#');
        out.push_str(&normalize_percent(f));
    }
    Ok(out)
}

/// Whether two URIs are equivalent for RFC 5280 7.4: both are normalized as [`normalize`] does, then compared as a
/// case-sensitive exact match (paragraph 13).
///
/// # Errors
/// An error of [`normalize`] for either URI: a string that is no URI is never equal to anything.
pub fn uris_equal(a: &str, b: &str) -> Result<bool, Error> {
    Ok(normalize(a)? == normalize(b)?)
}

/// The scheme (lower case) and the DNS host of a URI after normalization, for a name constraint or a URI-ID: `None`
/// for a URI without an authority or whose host is an IP literal; an IPv4 address in text is returned as a name (the
/// caller decides what a last label of digits means, RFC 5280 4.2.1.10 paragraph 6, RFC 9525 7.4 paragraph 2).
///
/// # Errors
/// As [`normalize`].
pub fn scheme_and_host(uri: &str) -> Result<Option<(String, String)>, Error> {
    let p = split(uri)?;
    let Some(a) = p.authority else {
        return Ok(None);
    };
    let auth = split_authority(a)?;
    if auth.host.starts_with('[') {
        return Ok(None);
    }
    Ok(Some((
        p.scheme.to_ascii_lowercase(),
        normalize_host(auth.host)?,
    )))
}
