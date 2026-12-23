//! One `https` request on one connection: resolve, check the addresses, connect only to them, TLS, then the response
//! head through `httpkit` and the content streamed to the caller. Redirects are not followed here.
//!
//! `httpkit`'s `ClientConnection` holds a whole body in memory, so it is given the head only: one connection that
//! believes it sent `HEAD` returns the status and fields, and one that sent `GET` sees the same octets and so applies
//! its framing rules. The content is then read here, chunked coding by `httpkit`'s [`ChunkedDecoder`].

use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use httpkit::client::{ClientConnection, ClientError, ClientLimits, RequestSpec, Response};
use httpkit::{ChunkedDecoder, ChunkedError, ChunkedLimits};
use symsrvkit::net::{AddressError, Host, HttpsUrl, Reach, check_resolved};
use tlskit_io::clock::MonotonicClock;
use tlskit_io::tcp::TcpDriver;
use tlskit_io::{DriveError, random};

use crate::trust::{Anchors, Checker, Distrust, Name};

/// Why a request failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpError {
    /// The name did not resolve.
    Resolve,
    /// The name resolved to an address this upstream may not reach; nothing was connected.
    Address,
    /// No address accepted a connection.
    Connect,
    /// The server was not trusted.
    Distrust(Distrust),
    /// The TLS or socket layer failed.
    Transport,
    /// The deadline passed.
    Timeout,
    /// The response broke HTTP framing, was cut short, or carried a content coding.
    Response,
    /// The content is longer than the cap.
    TooLarge,
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Resolve => f.write_str("name did not resolve"),
            Self::Address => f.write_str("address refused"),
            Self::Connect => f.write_str("cannot connect"),
            Self::Distrust(why) => write!(f, "server not trusted: {why:?}"),
            Self::Transport => f.write_str("TLS or socket failure"),
            Self::Timeout => f.write_str("timed out"),
            Self::Response => f.write_str("bad or truncated response"),
            Self::TooLarge => f.write_str("content is larger than the cap"),
        }
    }
}

impl std::error::Error for HttpError {}

fn drive(error: &DriveError) -> HttpError {
    match error {
        DriveError::Timeout => HttpError::Timeout,
        DriveError::Truncated => HttpError::Response,
        _ => HttpError::Transport,
    }
}

/// What every request of one upstream shares.
#[derive(Debug, Clone)]
pub struct Client {
    /// The trust anchors.
    pub anchors: Anchors,
    /// Which addresses may be connected to.
    pub reach: Reach,
    /// The `User-Agent` sent.
    pub user_agent: String,
}

fn left(deadline: Instant) -> Result<Duration, HttpError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(HttpError::Timeout)
    } else {
        Ok(left)
    }
}

/// The addresses of `host`, resolved once. The standard resolver has no time limit, so it runs on its own thread.
fn resolve(host: &Host, port: u16, deadline: Instant) -> Result<Vec<SocketAddr>, HttpError> {
    let name = match host {
        Host::Ip(ip) => return Ok(vec![SocketAddr::new(*ip, port)]),
        Host::Name(name) => name.clone(),
    };
    let (send, receive) = mpsc::channel();
    std::thread::Builder::new()
        .name("symsrvkit-resolve".to_owned())
        .spawn(move || {
            let found = (name.as_str(), port)
                .to_socket_addrs()
                .map(Iterator::collect);
            // The receiver is gone when the deadline passed first.
            let _ = send.send(found);
        })
        .map_err(|_| HttpError::Resolve)?;
    receive
        .recv_timeout(left(deadline)?)
        .map_err(|_| HttpError::Timeout)?
        .map_err(|_| HttpError::Resolve)
}

/// The TLS stream, closed with `close_notify` when dropped (RFC 9112 section 9.8).
struct Tls(TcpDriver<tlskit::tls::Client<Checker>>);

impl Tls {
    /// The next application data; `None` only after the server's `close_notify`. A close without one is an error,
    /// never an end of content.
    fn recv(&mut self, deadline: Instant) -> Result<Option<Vec<u8>>, HttpError> {
        let timeout = left(deadline)?;
        self.0.recv(timeout).map_err(|e| drive(&e))
    }
}

impl Drop for Tls {
    fn drop(&mut self) {
        // The connection is finished either way.
        let _ = self.0.close();
    }
}

#[derive(Debug)]
enum Framing {
    Length(u64),
    Chunked(Box<ChunkedDecoder>),
    Close,
}

/// A response whose content has not been read. Reading yields the content, never more than the cap, and fails rather
/// than ending early.
pub struct Reply {
    /// The status code.
    pub status: u16,
    head: Response,
    tls: Tls,
    framing: Framing,
    /// Octets received and not yet interpreted.
    raw: Vec<u8>,
    /// Content not yet handed out.
    ready: Vec<u8>,
    taken: usize,
    deadline: Instant,
    cap: u64,
    received: u64,
}

impl Reply {
    /// The first value of a response field.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.head.header(name)
    }

    /// Refills `ready`. `false` at the end of the content.
    fn more(&mut self) -> Result<bool, HttpError> {
        self.ready.clear();
        self.taken = 0;
        loop {
            match &self.framing {
                Framing::Length(0) => return Ok(false),
                Framing::Chunked(decoder) if decoder.is_done() => return Ok(false),
                _ => {}
            }
            if self.raw.is_empty() {
                match self.tls.recv(self.deadline)? {
                    Some(data) => self.raw = data,
                    None if matches!(self.framing, Framing::Close) => return Ok(false),
                    None => return Err(HttpError::Response),
                }
            }
            let raw = std::mem::take(&mut self.raw);
            match &mut self.framing {
                Framing::Length(remaining) => {
                    let n = usize::try_from(*remaining)
                        .unwrap_or(usize::MAX)
                        .min(raw.len());
                    *remaining -= n as u64;
                    self.ready
                        .extend_from_slice(raw.get(..n).unwrap_or_default());
                }
                Framing::Chunked(decoder) => {
                    let ready = &mut self.ready;
                    decoder
                        .feed_with(&raw, |chunk| ready.extend_from_slice(chunk))
                        .map_err(|e| match e {
                            ChunkedError::BodyTooLarge => HttpError::TooLarge,
                            _ => HttpError::Response,
                        })?;
                }
                Framing::Close => self.ready = raw,
            }
            self.received = self.received.saturating_add(self.ready.len() as u64);
            if self.received > self.cap {
                return Err(HttpError::TooLarge);
            }
            if !self.ready.is_empty() {
                return Ok(true);
            }
        }
    }
}

impl Read for Reply {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.taken >= self.ready.len() {
            let more = self.more().map_err(|e| {
                let kind = match e {
                    HttpError::TooLarge => io::ErrorKind::FileTooLarge,
                    HttpError::Timeout => io::ErrorKind::TimedOut,
                    _ => io::ErrorKind::UnexpectedEof,
                };
                io::Error::new(kind, e)
            })?;
            if !more {
                return Ok(0);
            }
        }
        let rest = self.ready.get(self.taken..).unwrap_or_default();
        let n = rest.len().min(buffer.len());
        if let (Some(to), Some(from)) = (buffer.get_mut(..n), rest.get(..n)) {
            to.copy_from_slice(from);
        }
        self.taken += n;
        Ok(n)
    }
}

fn parser_error(error: ClientError) -> HttpError {
    match error {
        ClientError::BodyTooLarge => HttpError::TooLarge,
        _ => HttpError::Response,
    }
}

impl Client {
    fn connect(&self, url: &HttpsUrl, deadline: Instant) -> Result<Tls, HttpError> {
        let addresses = resolve(&url.host, url.port, deadline)?;
        let ips: Vec<IpAddr> = addresses.iter().map(SocketAddr::ip).collect();
        check_resolved(&ips, self.reach).map_err(|e| match e {
            AddressError::None => HttpError::Resolve,
            AddressError::Refused(..) => HttpError::Address,
        })?;
        // Only the addresses just checked are used; the name is not resolved again.
        let mut stream = None;
        for address in &addresses {
            if let Ok(connected) = TcpStream::connect_timeout(address, left(deadline)?) {
                stream = Some(connected);
                break;
            }
        }
        let stream = stream.ok_or(HttpError::Connect)?;
        let (name, server_name) = match &url.host {
            Host::Name(name) => (Name::Dns(name.clone()), name.clone()),
            Host::Ip(ip) => (Name::Ip(*ip), ip.to_string()),
        };
        let mut builder = tlskit::tls::Config::builder();
        builder.server_name = Some(server_name);
        builder.alpn = vec![b"http/1.1".to_vec()];
        let config = builder.build().map_err(|_| HttpError::Transport)?;
        let checker = Checker::new(self.anchors.clone(), name);
        let engine = tlskit::tls::Client::new(config, random::boxed(), checker)
            .map_err(|_| HttpError::Transport)?;
        let mut driver = TcpDriver::new(engine, stream, MonotonicClock::new())
            .map_err(|_| HttpError::Transport)?;
        let done = driver.handshake(left(deadline)?);
        let verdict = driver.engine().authenticator().and_then(|a| a.verdict);
        match (done, verdict) {
            (_, Some(Err(why))) => Err(HttpError::Distrust(why)),
            (Err(e), _) => Err(drive(&e)),
            // A handshake that never asked for a verdict is not trusted.
            (Ok(()), None) => Err(HttpError::Transport),
            (Ok(()), Some(Ok(()))) => Ok(Tls(driver)),
        }
    }

    /// Sends `method` (`GET` or `HEAD`) for `url` and reads the response head. The content of the reply is limited to
    /// `cap` bytes, and everything, reading it included, to `deadline`.
    ///
    /// # Errors
    ///
    /// [`HttpError`].
    pub fn request(
        &self,
        method: &str,
        url: &HttpsUrl,
        cap: u64,
        deadline: Instant,
    ) -> Result<Reply, HttpError> {
        let host = match url.port {
            443 => url.host.to_string(),
            port => format!("{}:{port}", url.host),
        };
        let limits = ClientLimits {
            max_body: usize::try_from(cap).unwrap_or(usize::MAX),
            ..ClientLimits::default()
        };
        let fields = [
            ("User-Agent", self.user_agent.as_str()),
            ("Accept-Encoding", "identity"),
            ("Connection", "close"),
        ];
        let parser = |method| {
            let mut connection = ClientConnection::new(limits);
            connection
                .send_request(&RequestSpec {
                    method,
                    target: url.path_and_query(),
                    host: &host,
                    headers: &fields,
                    body: b"",
                })
                .map_err(|_| HttpError::Response)?;
            Ok::<_, HttpError>(connection)
        };
        let mut fields_only = parser("HEAD")?;
        let mut framing_rules = parser("GET")?;
        let after_method = fields_only.pending_transmit().get(4..).unwrap_or_default();
        let request = [method.as_bytes(), after_method].concat();
        for connection in [&mut fields_only, &mut framing_rules] {
            let pending = connection.pending_transmit().len();
            connection.advance_transmit(pending);
        }

        let mut tls = self.connect(url, deadline)?;
        tls.0.send(&request).map_err(|e| drive(&e))?;
        let (head, raw) = 'head: loop {
            let data = tls.recv(deadline)?.ok_or(HttpError::Response)?;
            for (at, octet) in data.chunks(1).enumerate() {
                fields_only.feed(octet).map_err(parser_error)?;
                framing_rules.feed(octet).map_err(parser_error)?;
                if let Some(head) = fields_only.poll_response() {
                    break 'head (head, data.get(at + 1..).unwrap_or_default().to_vec());
                }
            }
        };
        if head
            .header("content-encoding")
            .is_some_and(|c| !c.eq_ignore_ascii_case("identity"))
        {
            return Err(HttpError::Response);
        }
        let framing = if method == "HEAD" || matches!(head.status, 204 | 304) {
            Framing::Length(0)
        } else if head.header("transfer-encoding").is_some() {
            Framing::Chunked(Box::new(ChunkedDecoder::new(chunk_limits(cap))))
        } else if let Some(length) = head.header("content-length") {
            let first = length.split(',').next().unwrap_or_default().trim();
            Framing::Length(first.parse().map_err(|_| HttpError::Response)?)
        } else {
            Framing::Close
        };
        Ok(Reply {
            status: head.status,
            head,
            tls,
            framing,
            raw,
            ready: Vec::new(),
            taken: 0,
            deadline,
            cap,
            received: 0,
        })
    }
}

/// Chunked limits for a body of up to `cap` bytes. `httpkit` counts framing octets over the whole body, so its
/// default would stop a large PDB sent in small chunks part way; the allowance grows with the cap.
fn chunk_limits(cap: u64) -> ChunkedLimits {
    let default = ChunkedLimits::default();
    ChunkedLimits {
        max_body: cap,
        max_chunk_overhead: default
            .max_chunk_overhead
            .max(usize::try_from(cap / 64).unwrap_or(usize::MAX)),
        ..default
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_allowance_covers_a_large_body_in_small_chunks() {
        let cap = 1 << 30;
        // 8 KiB chunks cost 8 framing octets each: "2000", CRLF, and the CRLF after the data.
        assert!(chunk_limits(cap).max_chunk_overhead as u64 > cap / 8192 * 8);
        assert_eq!(
            chunk_limits(1024).max_chunk_overhead,
            ChunkedLimits::default().max_chunk_overhead
        );
    }
}
