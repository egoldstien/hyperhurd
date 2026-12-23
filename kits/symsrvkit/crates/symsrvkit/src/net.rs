//! Network policy decisions for the HTTP server and the upstream client, as pure functions: no socket is opened and no
//! name is resolved here. See `docs/architecture.md` sections 5 and 7.
//!
//! Address blocks are from the special-purpose address registries as published in RFC 6890 sections 2.2.2 and 2.2.3
//! (with RFC 8190 and the verified errata) and the RFCs cited on each block. The live IANA registries were not served by
//! `primarysource` on 2026-12-20, so entries added by RFCs not cited here may be missing. For IPv6 that is harmless
//! outside `2000::/3`, all of which is refused.

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::time::Duration;

/// Longest URL accepted, in bytes.
pub const MAX_URL_LEN: usize = 8192;

/// Most redirects followed for one fetch.
pub const MAX_REDIRECT_HOPS: u8 = 3;

/// What kind of address an [`IpAddr`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressClass {
    /// None of the blocks below.
    Global,
    /// `127.0.0.0/8` (RFC 6890) and `::1/128` (RFC 4291 section 2.4).
    Loopback,
    /// `10/8`, `172.16/12`, `192.168/16` (RFC 1918) and `fc00::/7` (RFC 4193), as listed in RFC 6890.
    Private,
    /// `100.64.0.0/10` shared address space (RFC 6598).
    Shared,
    /// `169.254.0.0/16` (RFC 3927) and `fe80::/10` (RFC 4291 section 2.4).
    LinkLocal,
    /// `224.0.0.0/4` (RFC 5771 section 3) and `ff00::/8` (RFC 4291 section 2.4).
    Multicast,
    /// `0.0.0.0/8` (RFC 6890, erratum 6404: "this network") and `::/128`.
    Unspecified,
    /// `255.255.255.255/32` limited broadcast (RFC 919, RFC 8190 section 2.2).
    Broadcast,
    /// `192.0.2/24`, `198.51.100/24`, `203.0.113/24` (RFC 5737), `2001:db8::/32` (RFC 3849) and `3fff::/20` (RFC 9637).
    Documentation,
    /// `198.18.0.0/15` (RFC 2544).
    Benchmarking,
    /// `::ffff:0:0/96` IPv4-mapped (RFC 4291), whatever the embedded address is.
    Mapped,
    /// Other special blocks: `192.0.0.0/24` and `240/4` (RFC 6890), `192.88.99/24` (deprecated, RFC 7526), `2001::/23`
    /// and `2002::/16` (RFC 6890), and every IPv6 address outside `2000::/3`. The last is this crate's policy, stricter
    /// than the "treat as global unicast" rule of RFC 4291 section 2.4.
    Reserved,
}

/// Classifies an address.
///
/// An address in the NAT64 well-known prefix `64:ff9b::/96` is [`AddressClass::Global`] only when the IPv4 address it
/// embeds is; RFC 6052 section 3.1 forbids the prefix for non-global IPv4, so anything else is
/// [`AddressClass::Reserved`], which no [`Reach`] admits.
#[must_use]
pub fn classify(address: IpAddr) -> AddressClass {
    match address {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(address: Ipv4Addr) -> AddressClass {
    use AddressClass as C;
    match address.octets() {
        [0, ..] => C::Unspecified,
        [10, ..] | [192, 168, ..] => C::Private,
        [172, b, ..] if (16..=31).contains(&b) => C::Private,
        [100, b, ..] if (64..=127).contains(&b) => C::Shared,
        [127, ..] => C::Loopback,
        [169, 254, ..] => C::LinkLocal,
        [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _] => C::Documentation,
        [198, 18 | 19, ..] => C::Benchmarking,
        [224..=239, ..] => C::Multicast,
        [255, 255, 255, 255] => C::Broadcast,
        [192, 0, 0, _] | [192, 88, 99, _] | [240..=255, ..] => C::Reserved,
        _ => C::Global,
    }
}

fn classify_v6(address: Ipv6Addr) -> AddressClass {
    use AddressClass as C;
    let seg = address.segments();
    if address.is_unspecified() {
        C::Unspecified
    } else if address.is_loopback() {
        C::Loopback
    } else if seg[..5] == [0; 5] && seg[5] == 0xffff {
        C::Mapped
    } else if seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        let embedded = u32::from(seg[6]) << 16 | u32::from(seg[7]);
        match classify_v4(Ipv4Addr::from(embedded)) {
            C::Global => C::Global,
            _ => C::Reserved,
        }
    } else if seg[0] & 0xff00 == 0xff00 {
        C::Multicast
    } else if seg[0] & 0xffc0 == 0xfe80 {
        C::LinkLocal
    } else if seg[0] & 0xfe00 == 0xfc00 {
        C::Private
    } else if (seg[0] == 0x2001 && seg[1] == 0x0db8) || (seg[0] == 0x3fff && seg[1] & 0xf000 == 0) {
        C::Documentation
    } else if (seg[0] == 0x2001 && seg[1] & 0xfe00 == 0)
        || seg[0] == 0x2002
        || seg[0] & 0xe000 != 0x2000
    {
        C::Reserved
    } else {
        C::Global
    }
}

/// How far an upstream is allowed to point, set by configuration and never by a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Only [`AddressClass::Global`].
    Public,
    /// The operator configured the upstream as local: also loopback, private and shared space. Link-local (which holds
    /// cloud metadata services), multicast and the rest stay refused.
    Local,
}

/// Why a set of resolved addresses was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressError {
    /// Resolution produced no address.
    None,
    /// An address is of a class the upstream may not reach.
    Refused(IpAddr, AddressClass),
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("no address"),
            Self::Refused(address, class) => write!(f, "address {address} refused: {class:?}"),
        }
    }
}

impl std::error::Error for AddressError {}

/// Checks every address a name resolved to; one refused address refuses the whole answer. The caller must then connect
/// to one of exactly these addresses, without resolving the name again.
///
/// # Errors
///
/// [`AddressError`] when the list is empty or any address is out of `reach`.
pub fn check_resolved(addresses: &[IpAddr], reach: Reach) -> Result<(), AddressError> {
    if addresses.is_empty() {
        return Err(AddressError::None);
    }
    for &address in addresses {
        let class = classify(address);
        let admitted = match class {
            AddressClass::Global => true,
            AddressClass::Loopback | AddressClass::Private | AddressClass::Shared => {
                reach == Reach::Local
            }
            _ => false,
        };
        if !admitted {
            return Err(AddressError::Refused(address, class));
        }
    }
    Ok(())
}

/// The host part of an authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    /// A DNS name, lower-cased.
    Name(String),
    /// An IP literal.
    Ip(IpAddr),
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => f.write_str(name),
            Self::Ip(IpAddr::V4(v4)) => write!(f, "{v4}"),
            Self::Ip(IpAddr::V6(v6)) => write!(f, "[{v6}]"),
        }
    }
}

/// Parses `host[:port]` with no userinfo. Names are letter-digit-hyphen-underscore labels with no trailing dot. A name
/// whose last label is a number is refused unless the whole is a dotted-quad address, so that no resolver can read it as
/// an address this module did not see.
fn parse_authority(text: &str) -> Option<(Host, Option<u16>)> {
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (literal, after) = rest.split_once(']')?;
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':')?),
        };
        (Host::Ip(IpAddr::V6(literal.parse().ok()?)), port)
    } else {
        let (name, port) = match text.split_once(':') {
            Some((name, port)) => (name, Some(port)),
            None => (text, None),
        };
        (parse_name(name)?, port)
    };
    let port = match port {
        None => None,
        Some(digits) if digits.bytes().all(|b| b.is_ascii_digit()) => {
            Some(digits.parse().ok().filter(|&p: &u16| p != 0)?)
        }
        Some(_) => return None,
    };
    Some((host, port))
}

fn parse_name(name: &str) -> Option<Host> {
    if let Ok(v4) = name.parse::<Ipv4Addr>() {
        return Some(Host::Ip(IpAddr::V4(v4)));
    }
    let label_ok = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if name.len() > 253 || !name.split('.').all(label_ok) {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    let last = lower.rsplit('.').next()?;
    let numeric = last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()));
    (!numeric).then_some(Host::Name(lower))
}

/// Why a URL or a redirect was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlError {
    /// Longer than [`MAX_URL_LEN`].
    TooLong,
    /// A space, control, non-ASCII or other character a URL may not hold, or a bad percent escape.
    Character,
    /// Not `https`.
    Scheme,
    /// Userinfo in the authority (RFC 9110 section 4.2.4 says to treat it as an error).
    Userinfo,
    /// The host or port does not parse.
    Authority,
    /// A fragment.
    Fragment,
    /// A `.` or `..` path segment, plain or percent-encoded.
    DotSegment,
    /// The status is not a redirect that is followed.
    Status,
    /// [`MAX_REDIRECT_HOPS`] redirects were already followed.
    TooManyHops,
    /// The host and port are not on the allow-list.
    NotAllowed,
}

impl fmt::Display for UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "URL too long",
            Self::Character => "character not allowed in a URL",
            Self::Scheme => "scheme is not https",
            Self::Userinfo => "userinfo in URL",
            Self::Authority => "bad host or port",
            Self::Fragment => "fragment in URL",
            Self::DotSegment => "dot segment in URL path",
            Self::Status => "not a followable redirect status",
            Self::TooManyHops => "too many redirects",
            Self::NotAllowed => "redirect host is not allow-listed",
        })
    }
}

impl std::error::Error for UrlError {}

/// An absolute `https` URL that passed the strict parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsUrl {
    /// The host.
    pub host: Host,
    /// The port; 443 when the URL names none.
    pub port: u16,
    path_and_query: String,
}

impl HttpsUrl {
    /// Parses an absolute `https` URL. Nothing is repaired or decoded.
    ///
    /// # Errors
    ///
    /// [`UrlError`] naming the first rule broken.
    pub fn parse(url: &str) -> Result<Self, UrlError> {
        check_characters(url)?;
        let (scheme, rest) = url.split_once("://").ok_or(UrlError::Scheme)?;
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(UrlError::Scheme);
        }
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        if authority.contains('@') {
            return Err(UrlError::Userinfo);
        }
        let (host, port) = parse_authority(authority).ok_or(UrlError::Authority)?;
        let path_and_query = if tail.starts_with('/') {
            tail.to_owned()
        } else {
            format!("/{tail}")
        };
        check_path(&path_and_query)?;
        Ok(Self {
            host,
            port: port.unwrap_or(443),
            path_and_query,
        })
    }

    /// The path and query, starting with `/`: the origin-form request target (RFC 9112 section 3.2.1).
    #[must_use]
    pub fn path_and_query(&self) -> &str {
        &self.path_and_query
    }
}

fn check_characters(url: &str) -> Result<(), UrlError> {
    if url.len() > MAX_URL_LEN {
        return Err(UrlError::TooLong);
    }
    if url.contains('#') {
        return Err(UrlError::Fragment);
    }
    if !url
        .bytes()
        .all(|b| b.is_ascii_graphic() && !b"\"<>\\^`{|}".contains(&b))
    {
        return Err(UrlError::Character);
    }
    for part in url.split('%').skip(1) {
        let escape = part.as_bytes().get(..2);
        if !escape.is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit)) {
            return Err(UrlError::Character);
        }
    }
    Ok(())
}

fn check_path(path_and_query: &str) -> Result<(), UrlError> {
    let path = path_and_query.split('?').next().unwrap_or("");
    if path.contains(['[', ']']) {
        return Err(UrlError::Character);
    }
    let dot = |segment: &str| {
        let decoded = segment.to_ascii_lowercase().replace("%2e", ".");
        decoded == "." || decoded == ".."
    };
    if path.split('/').any(dot) {
        return Err(UrlError::DotSegment);
    }
    Ok(())
}

/// One allow-list entry's host.
#[derive(Debug, Clone)]
enum Allowed {
    Exact(Host),
    /// A name with a fixed number of digits between two fixed parts, for a numbered set of storage hosts.
    Numbered(String, String, usize),
}

impl Allowed {
    /// Each `#` of one run in an entry stands for one digit. The run must be in the first label, which needs a fixed
    /// start, and at least two whole labels must follow that label.
    fn parse(entry: &str) -> Option<(Self, u16)> {
        let Some((before, after)) = entry.split_once('#') else {
            let (host, port) = parse_authority(entry)?;
            return Some((Self::Exact(host), port.unwrap_or(443)));
        };
        let rest = after.trim_start_matches('#');
        let count = 1 + after.len() - rest.len();
        let after = rest;
        let (host, port) = parse_authority(&format!("{before}{}{after}", "0".repeat(count)))?;
        let Host::Name(name) = host else {
            return None;
        };
        let digit = before.len();
        if before.is_empty() || before.contains('.') || after.contains('#') {
            return None;
        }
        let (start, end) = (name.get(..digit)?, name.get(digit + count..)?);
        (end.split_once('.')?.1.contains('.')).then(|| {
            (
                Self::Numbered(start.to_owned(), end.to_owned(), count),
                port.unwrap_or(443),
            )
        })
    }

    fn admits(&self, host: &Host) -> bool {
        match (self, host) {
            (Self::Exact(allowed), _) => allowed == host,
            (Self::Numbered(start, end, count), Host::Name(name)) => name
                .strip_prefix(start.as_str())
                .and_then(|rest| rest.strip_suffix(end.as_str()))
                .is_some_and(|digits| {
                    digits.len() == *count && digits.bytes().all(|b| b.is_ascii_digit())
                }),
            (Self::Numbered(..), Host::Ip(_)) => false,
        }
    }
}

/// Which hosts a redirect may lead to. Built from configuration.
#[derive(Debug, Clone, Default)]
pub struct RedirectPolicy {
    allowed: Vec<(Allowed, u16)>,
}

impl RedirectPolicy {
    /// Builds the allow-list from `host` or `host:port` entries (port 443 when absent). Matching is exact, with no
    /// subdomains; the one pattern is one `#` per digit inside the first label (`shard##.example.net`).
    ///
    /// # Errors
    ///
    /// [`UrlError::Authority`] if an entry does not parse.
    pub fn new<'a>(entries: impl IntoIterator<Item = &'a str>) -> Result<Self, UrlError> {
        let allowed = entries
            .into_iter()
            .map(|entry| Allowed::parse(entry).ok_or(UrlError::Authority))
            .collect::<Result<_, _>>()?;
        Ok(Self { allowed })
    }

    /// Decides whether to follow a redirect answered by `from`, after `hops_followed` earlier redirects of this fetch.
    /// `location` is an absolute `https` URL or an absolute path on the same host (RFC 9110 section 10.2.2); other
    /// relative references are refused. The caller must send no credentials and must run [`check_resolved`] on the new
    /// host's addresses.
    ///
    /// # Errors
    ///
    /// [`UrlError`] when the redirect must not be followed.
    pub fn follow(
        &self,
        from: &HttpsUrl,
        status: u16,
        location: &str,
        hops_followed: u8,
    ) -> Result<HttpsUrl, UrlError> {
        if !matches!(status, 301 | 302 | 303 | 307 | 308) {
            return Err(UrlError::Status);
        }
        if hops_followed >= MAX_REDIRECT_HOPS {
            return Err(UrlError::TooManyHops);
        }
        let target = if location.starts_with('/') && !location.starts_with("//") {
            check_characters(location)?;
            check_path(location)?;
            HttpsUrl {
                host: from.host.clone(),
                port: from.port,
                path_and_query: location.to_owned(),
            }
        } else {
            HttpsUrl::parse(location)?
        };
        if !self
            .allowed
            .iter()
            .any(|(host, port)| host.admits(&target.host) && *port == target.port)
        {
            return Err(UrlError::NotAllowed);
        }
        Ok(target)
    }
}

/// Why a request to the loopback server was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestError {
    /// No `Host`, more than one, or one that does not name this server (RFC 9112 section 3.2: answer 400).
    Host,
    /// An `Origin` that is not allowed, more than one, or none where one is required.
    Origin,
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Host => "Host does not name this server",
            Self::Origin => "Origin is not allowed",
        })
    }
}

impl std::error::Error for RequestError {}

/// The DNS-rebinding defence of a server bound to loopback: the request must name the server by a loopback name, and a
/// browser-supplied `Origin` (RFC 6454 section 7) must be the server's own or one the operator configured.
#[derive(Debug, Clone)]
pub struct LoopbackGuard {
    port: u16,
    origins: Vec<String>,
}

impl LoopbackGuard {
    /// A guard for a server listening on `port`, additionally accepting `extra_origins` (compared without case).
    #[must_use]
    pub fn new(port: u16, extra_origins: Vec<String>) -> Self {
        Self {
            port,
            origins: extra_origins,
        }
    }

    /// `authority` names this server: `localhost`, `127.0.0.1` or `[::1]` with its port, which may be left out only
    /// for port 80.
    fn is_self(&self, authority: &str) -> bool {
        let Some((host, port)) = parse_authority(authority) else {
            return false;
        };
        let loopback = match host {
            Host::Name(name) => name == "localhost",
            Host::Ip(ip) => ip == Ipv4Addr::LOCALHOST || ip == Ipv6Addr::LOCALHOST,
        };
        loopback && port.unwrap_or(80) == self.port
    }

    /// Checks the values of every `Host` and `Origin` field line of a request. `require_origin` is for a surface that
    /// rejects a browser-style request with no `Origin` (`docs/mcp.md` section 1); a debugger sends none. This does not
    /// replace the server's handling of an absolute-form request target (RFC 9112 section 3.2.2).
    ///
    /// # Errors
    ///
    /// [`RequestError`] when the request must be refused.
    pub fn check(
        &self,
        hosts: &[&str],
        origins: &[&str],
        require_origin: bool,
    ) -> Result<(), RequestError> {
        let trim = |value: &str| value.trim_matches([' ', '\t']).to_owned();
        match hosts {
            [host] if self.is_self(&trim(host)) => {}
            _ => return Err(RequestError::Host),
        }
        match origins {
            [] if !require_origin => Ok(()),
            [origin] if self.origin_allowed(&trim(origin)) => Ok(()),
            _ => Err(RequestError::Origin),
        }
    }

    fn origin_allowed(&self, origin: &str) -> bool {
        self.origins.iter().any(|o| o.eq_ignore_ascii_case(origin))
            || origin.split_once("://").is_some_and(|(scheme, authority)| {
                scheme.eq_ignore_ascii_case("http") && self.is_self(authority)
            })
    }
}

/// A monotonic clock: the time since any fixed start.
pub trait Clock {
    /// Now.
    fn now(&self) -> Duration;
}

/// A token bucket: at most `capacity` requests at once, one more every `period`.
#[derive(Debug)]
pub struct TokenBucket<C> {
    clock: C,
    capacity: u32,
    period: Duration,
    tokens: u32,
    refilled_at: Duration,
}

impl<C: Clock> TokenBucket<C> {
    /// A full bucket, or `None` when `capacity` or `period` is zero.
    pub fn new(clock: C, capacity: u32, period: Duration) -> Option<Self> {
        if capacity == 0 || period.is_zero() {
            return None;
        }
        let refilled_at = clock.now();
        Some(Self {
            clock,
            capacity,
            period,
            tokens: capacity,
            refilled_at,
        })
    }

    /// Takes one token.
    ///
    /// # Errors
    ///
    /// When the bucket is empty, the time until the next token.
    pub fn try_take(&mut self) -> Result<(), Duration> {
        let now = self.clock.now();
        let earned = now.saturating_sub(self.refilled_at).as_nanos() / self.period.as_nanos();
        let room = self.capacity - self.tokens;
        match u32::try_from(earned) {
            Ok(earned) if earned < room => {
                self.tokens += earned;
                // Keep the remainder, so that frequent polling does not stop the refill.
                self.refilled_at += self.period * earned;
            }
            // Full: time spent full earns nothing.
            _ => {
                self.tokens = self.capacity;
                self.refilled_at = self.refilled_at.max(now);
            }
        }
        if self.tokens == 0 {
            return Err(self
                .period
                .saturating_sub(now.saturating_sub(self.refilled_at)));
        }
        self.tokens -= 1;
        Ok(())
    }
}
