//! A read-only view of `ClientHello` and `ServerHello` bodies, for `inspect` and for the listener's choice between
//! the TLS 1.3 and TLS 1.2 test peers. Every read goes through `tlskit::wire::Reader`: a short or inconsistent
//! message is an `Err`, never a panic.

use tlskit::Result;
use tlskit::wire::Reader;

/// `supported_versions`.
pub const SUPPORTED_VERSIONS: u16 = 43;

/// A parsed `ClientHello` (RFC 9846 B.3.1; the DTLS form adds a cookie after the session id).
#[derive(Clone, Debug)]
pub struct ClientHello<'a> {
    /// `legacy_version`.
    pub version: u16,
    /// `random`.
    pub random: &'a [u8],
    /// `legacy_session_id`.
    pub session_id: &'a [u8],
    /// The DTLS cookie, for a DTLS hello.
    pub cookie: Option<&'a [u8]>,
    /// The offered cipher suites.
    pub suites: Vec<u16>,
    /// The compression methods.
    pub compression: &'a [u8],
    /// The extensions in order: type and body.
    pub extensions: Vec<(u16, &'a [u8])>,
}

/// A parsed `ServerHello`.
#[derive(Clone, Debug)]
pub struct ServerHello<'a> {
    /// `legacy_version`.
    pub version: u16,
    /// `random`.
    pub random: &'a [u8],
    /// `legacy_session_id_echo`.
    pub session_id: &'a [u8],
    /// The selected suite.
    pub suite: u16,
    /// The compression method.
    pub compression: u8,
    /// The extensions in order.
    pub extensions: Vec<(u16, &'a [u8])>,
}

fn extensions<'a>(r: &mut Reader<'a>) -> Result<Vec<(u16, &'a [u8])>> {
    let mut out = Vec::new();
    if r.is_empty() {
        return Ok(out);
    }
    let mut list = r.vec16()?;
    while !list.is_empty() {
        let t = list.u16()?;
        let body = list.vec16()?;
        out.push((t, body.peek_rest()));
    }
    Ok(out)
}

/// Parses a `ClientHello` body (the handshake header removed).
///
/// # Errors
///
/// `Truncated` or `Invalid` for a malformed body.
pub fn parse_client_hello(body: &[u8], dtls: bool) -> Result<ClientHello<'_>> {
    let mut r = Reader::new(body);
    let version = r.u16()?;
    let random = r.take(32)?;
    let session_id = r.vec8()?.peek_rest();
    let cookie = if dtls {
        Some(r.vec8()?.peek_rest())
    } else {
        None
    };
    let mut s = r.vec16()?;
    let mut suites = Vec::new();
    while !s.is_empty() {
        suites.push(s.u16()?);
    }
    let compression = r.vec8()?.peek_rest();
    let extensions = extensions(&mut r)?;
    r.finish()?;
    Ok(ClientHello {
        version,
        random,
        session_id,
        cookie,
        suites,
        compression,
        extensions,
    })
}

/// Parses a `ServerHello` body.
///
/// # Errors
///
/// `Truncated` or `Invalid` for a malformed body.
pub fn parse_server_hello(body: &[u8]) -> Result<ServerHello<'_>> {
    let mut r = Reader::new(body);
    let version = r.u16()?;
    let random = r.take(32)?;
    let session_id = r.vec8()?.peek_rest();
    let suite = r.u16()?;
    let compression = r.u8()?;
    let extensions = extensions(&mut r)?;
    r.finish()?;
    Ok(ServerHello {
        version,
        random,
        session_id,
        suite,
        compression,
        extensions,
    })
}

/// The versions in a `supported_versions` extension of a `ClientHello`.
#[must_use]
pub fn supported_versions(h: &ClientHello<'_>) -> Vec<u16> {
    let Some((_, data)) = h.extensions.iter().find(|(t, _)| *t == SUPPORTED_VERSIONS) else {
        return Vec::new();
    };
    let mut r = Reader::new(data);
    let Ok(mut l) = r.vec8() else {
        return Vec::new();
    };
    let mut v = Vec::new();
    while let Ok(x) = l.u16() {
        v.push(x);
    }
    v
}

/// What the first octets of a stream say about the connection's first message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peek {
    /// More octets are needed to decide.
    NeedMore,
    /// A `ClientHello` that offers TLS 1.3.
    Tls13,
    /// A `ClientHello` that does not offer TLS 1.3.
    Tls12,
    /// Not a `ClientHello` (or one that does not parse).
    NotHello,
}

/// Reads the first handshake message of a TLS stream (it may span records) and says whether it is a `ClientHello`
/// offering TLS 1.3.
#[must_use]
pub fn peek_client_hello(stream: &[u8]) -> Peek {
    let mut pos = 0;
    let mut hs: Vec<u8> = Vec::new();
    loop {
        let rest = &stream[pos..];
        let Some(h) = rest.get(..5) else {
            return Peek::NeedMore;
        };
        let len = usize::from(u16::from_be_bytes([h[3], h[4]]));
        if h[0] != 22 || h[1] != 3 || len > 16384 + 256 {
            return Peek::NotHello;
        }
        if rest.len() < 5 + len {
            return Peek::NeedMore;
        }
        hs.extend_from_slice(&rest[5..5 + len]);
        pos += 5 + len;
        if hs.len() >= 4 {
            if hs[0] != 1 {
                return Peek::NotHello;
            }
            let need =
                4 + ((usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]));
            if need > 1 << 16 {
                return Peek::NotHello;
            }
            if hs.len() >= need {
                return match parse_client_hello(&hs[4..need], false) {
                    Ok(c) if supported_versions(&c).contains(&0x0304) => Peek::Tls13,
                    Ok(_) => Peek::Tls12,
                    Err(_) => Peek::NotHello,
                };
            }
        }
    }
}
