//! One connection: the socket loop around [`Connection`], and the answer to each request.

use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use httpkit::conn::{
    ConnConfig, Connection, Event, RequestContent, RequestHead, Response, SendError, Transport,
};
use httpkit::{Authority, CloseStage, Host, RangeOutcome, evaluate_range, sanitize_path};

use pdbkit::key::{FileName, SymbolId, SymbolKey};
use symsrvkit::expand::CompressedLimits;
use symsrvkit::net::RequestError;
use symsrvkit::resolver::{
    Answer, Budget, Cache, Content, FetchError, Found, Index, Resolver, Upstream,
};
use symsrvkit::store::{LocalIndex, Store, StoreError, SystemClock};

use crate::Shared;

const CHUNK: usize = 32 * 1024;

/// The resolver owns its parts and is not `Send`, so each request gets one over the shared store and indexes.
struct SharedCache(Arc<Store>);

impl Cache for SharedCache {
    fn find(&self, key: &SymbolKey) -> Option<Found> {
        Cache::find(&*self.0, key)
    }

    fn store(
        &self,
        key: &SymbolKey,
        content: &mut dyn io::Read,
        upstream: &str,
    ) -> Result<Found, StoreError> {
        Cache::store(&*self.0, key, content, upstream)
    }

    fn negative_until(&self, key: &SymbolKey) -> Option<SystemTime> {
        Cache::negative_until(&*self.0, key)
    }

    fn record_miss(&self, key: &SymbolKey) -> Option<SystemTime> {
        Cache::record_miss(&*self.0, key)
    }

    fn clear_negative(&self, key: &SymbolKey) {
        Cache::clear_negative(&*self.0, key);
    }

    fn refused(&self, key: &SymbolKey) -> bool {
        Cache::refused(&*self.0, key)
    }

    fn record_rejected(&self, key: &SymbolKey) {
        Cache::record_rejected(&*self.0, key);
    }
}

struct SharedIndex(Arc<LocalIndex>);

impl Index for SharedIndex {
    fn name(&self) -> &str {
        self.0.name()
    }

    fn find(&self, key: &SymbolKey) -> Option<Found> {
        self.0.find(key)
    }
}

/// File content still to be written.
struct Body {
    content: Content,
    left: u64,
}

impl Body {
    /// Hands the connection as much of the next piece as it has room for. `true` once all of it is taken.
    fn pump(&mut self, conn: &mut Connection, buffer: &mut [u8]) -> io::Result<bool> {
        if self.left == 0 {
            return Ok(true);
        }
        let want = usize::try_from(self.left)
            .unwrap_or(usize::MAX)
            .min(buffer.len());
        let piece = buffer.get_mut(..want).unwrap_or_default();
        let read = self.content.file.read(piece)?;
        if read == 0 {
            // The file shrank under a Content-Length already sent: abort, so the client sees it cut short.
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let taken = conn
            .write_body(piece.get(..read).unwrap_or_default())
            .map_err(io::Error::other)?;
        let back = i64::try_from(read.saturating_sub(taken)).map_err(io::Error::other)?;
        if back > 0 {
            self.content.file.seek(SeekFrom::Current(-back))?;
        }
        self.left = self.left.saturating_sub(taken as u64);
        Ok(self.left == 0)
    }
}

fn configure(shared: &Shared) -> ConnConfig {
    let mut config = ConnConfig::default();
    // No request content is read.
    config.limits.content.max_body = 0;
    config.timeouts.head = Some(shared.config.head_timeout);
    config.timeouts.idle = Some(shared.config.idle_timeout);
    config
}

pub(crate) fn run(shared: &Shared, mut stream: TcpStream) -> io::Result<()> {
    let mut conn = Connection::new(configure(shared), Transport::Plain);
    let started = Instant::now();
    // What the connection may use: a fixed time, more for every byte the client takes, and whatever the server itself
    // spends answering. A client that reads or writes slower than that is cut off, which frees its slot.
    let mut sent = 0_u64;
    let mut excused = Duration::ZERO;
    let mut input = [0_u8; 4096];
    let (mut at, mut end) = (0, 0);
    let mut output = vec![0; CHUNK];
    let mut file_buffer = vec![0; CHUNK];
    let mut request: Option<Box<RequestHead>> = None;
    let mut body: Option<Body> = None;
    let mut served = 0_u32;
    let mut half_closed = false;
    let mut ended = false;
    loop {
        conn.on_time(started.elapsed());
        conn.set_time(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs()),
        );
        let taken = conn.feed(input.get(at..end).unwrap_or_default());
        at += taken;
        let mut progressed = taken > 0;

        while let Some(event) = conn.poll_event() {
            progressed = true;
            match event {
                Event::Head(head) if head.content == RequestContent::Empty => request = Some(head),
                Event::Head(_) => {
                    conn.respond(text(400).close()).map_err(io::Error::other)?;
                }
                Event::End(_) => {
                    if let Some(head) = request.take() {
                        served = served.saturating_add(1);
                        let last = served >= shared.config.max_requests;
                        let asked = Instant::now();
                        body = respond(shared, &mut conn, &head, last).map_err(io::Error::other)?;
                        excused = excused.saturating_add(asked.elapsed());
                    }
                }
                // The connection has queued its own answer.
                _ => {}
            }
        }

        if let Some(sending) = &mut body {
            progressed = true;
            if sending.pump(&mut conn, &mut file_buffer)? {
                conn.finish().map_err(io::Error::other)?;
                body = None;
            }
        }

        loop {
            let n = conn.poll_transmit(&mut output);
            if n == 0 {
                break;
            }
            let piece = output.get(..n).unwrap_or_default();
            send(shared, &mut stream, piece, (started, excused), &mut sent)?;
            progressed = true;
            conn.on_time(started.elapsed());
        }

        match conn.close_stage() {
            CloseStage::Close => return Ok(()),
            CloseStage::HalfClose if !half_closed => {
                stream.shutdown(Shutdown::Write)?;
                half_closed = true;
            }
            _ => {}
        }
        if progressed {
            continue;
        }
        // Nothing moved: only new input or the passing of time can change that.
        if ended || at < end {
            return Ok(());
        }
        let due = conn.next_deadline().map(|due| due.at);
        let wait = due.map_or(shared.config.idle_timeout, |at| {
            at.saturating_sub(started.elapsed())
        });
        let wait = wait.min(time_left(shared, started, sent, excused)?);
        stream.set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
        match stream.read(&mut input) {
            Ok(0) => {
                conn.peer_closed();
                ended = true;
                (at, end) = (0, 0);
            }
            Ok(n) => (at, end) = (0, n),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                (at, end) = (0, 0);
            }
            Err(e) => return Err(e),
        }
    }
}

/// Writes all of `rest`, within what is left of the connection's time.
fn send(
    shared: &Shared,
    stream: &mut TcpStream,
    mut rest: &[u8],
    (started, excused): (Instant, Duration),
    sent: &mut u64,
) -> io::Result<()> {
    while !rest.is_empty() {
        let left = time_left(shared, started, *sent, excused)?;
        stream.set_write_timeout(Some(left.min(shared.config.write_timeout)))?;
        let written = match stream.write(rest) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => written,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        *sent = sent.saturating_add(written as u64);
        rest = rest.get(written..).unwrap_or_default();
    }
    Ok(())
}

/// The time the connection still has, or `TimedOut`.
fn time_left(
    shared: &Shared,
    started: Instant,
    sent: u64,
    excused: Duration,
) -> io::Result<Duration> {
    let earned = Duration::from_secs(sent / shared.config.min_rate.max(1));
    shared
        .config
        .connection_time
        .saturating_add(earned)
        .saturating_add(excused)
        .checked_sub(started.elapsed())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

/// A short plain-text answer.
fn text(status: u16) -> Response {
    Response::new(status)
        .header("Content-Type", "text/plain; charset=us-ascii")
        .body(format!("{status}\n").into_bytes())
}

fn authority_text(authority: &Authority) -> String {
    let host = match &authority.host {
        Host::Name(name) => name.clone(),
        Host::V4(v4) => v4.to_string(),
        Host::V6(v6) => format!("[{v6}]"),
    };
    match authority.port {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }
}

/// The `Host` and `Origin` check. The authority is that of an absolute-form target when there is one.
fn admit(shared: &Shared, head: &RequestHead) -> Result<(), RequestError> {
    if head.header_count("host") > 1 {
        return Err(RequestError::Host);
    }
    let named = head.authority.as_ref().map(authority_text);
    let configured = |name: &str| {
        shared.config.allow_non_loopback
            && shared
                .config
                .allowed_hosts
                .iter()
                .any(|h| h.eq_ignore_ascii_case(name))
    };
    let host = match &named {
        Some(name) if configured(name) => Some(shared.own_authority.as_str()),
        other => other.as_deref(),
    };
    let origins: Vec<&str> = head
        .headers
        .iter()
        .filter(|(name, _)| name == "origin")
        .map(|(_, value)| value.as_str())
        .collect();
    shared.guard.check(host.as_slice(), &origins, false)?;
    // A browser's no-cors request (an image or a script tag) carries no `Origin`, but says where it comes from
    // (Fetch Metadata Request Headers section 2.3). Values it does not define are ignored, as it asks. A debugger sends
    // no such field.
    let foreign = head.headers.iter().any(|(name, value)| {
        name == "sec-fetch-site" && matches!(value.trim(), "cross-site" | "same-site")
    });
    if foreign && origins.is_empty() {
        return Err(RequestError::Origin);
    }
    Ok(())
}

/// `/<file>/<id>/<file>`, and nothing else. A pointer file is never a key.
fn key_of(path: &str) -> Option<SymbolKey> {
    let path = sanitize_path(path).ok()?;
    let [first, id, last] = path.segments() else {
        return None;
    };
    if !first.eq_ignore_ascii_case(last) || first.to_ascii_lowercase().ends_with(".ptr") {
        return None;
    }
    Some(SymbolKey {
        file: FileName::new(first).ok()?,
        id: SymbolId::new(id).ok()?,
    })
}

fn find(shared: &Shared, key: &SymbolKey) -> Answer {
    let indexes = shared
        .indexes
        .iter()
        .map(|i| Box::new(SharedIndex(Arc::clone(i))) as Box<dyn Index>)
        .collect();
    let cache = Box::new(SharedCache(Arc::clone(&shared.store)));
    let upstreams = shared
        .upstream
        .iter()
        .map(|u| Box::new(Arc::clone(u)) as Box<dyn Upstream>)
        .collect();
    Resolver::new(indexes, cache, upstreams, Box::new(SystemClock))
        .with_flights(Arc::clone(&shared.flights))
        .with_budget(Budget::new(shared.config.fetch_timeout, u64::MAX))
        .with_compressed(CompressedLimits::default())
        .resolve(key, false)
}

/// The answer when there is no file. A failure is not a 404, which a client may remember.
fn absent(failure: Option<FetchError>) -> Response {
    match failure {
        None => text(404),
        Some(FetchError::RateLimited(wait)) => {
            text(503).header("Retry-After", wait.as_secs().saturating_add(1).to_string())
        }
        Some(_) => text(502),
    }
}

/// Writes the head of the answer, and returns the content that is to follow it.
fn respond(
    shared: &Shared,
    conn: &mut Connection,
    head: &RequestHead,
    last: bool,
) -> Result<Option<Body>, SendError> {
    let close = |response: Response| if last { response.close() } else { response };
    let refusal = match admit(shared, head) {
        Err(RequestError::Host) => Some(text(400).close()),
        Err(RequestError::Origin) => Some(text(403).close()),
        Ok(()) => match head.method.as_str() {
            "GET" | "HEAD" => None,
            "POST" | "PUT" | "DELETE" | "OPTIONS" | "TRACE" | "PATCH" => {
                Some(close(text(405).header("Allow", "GET, HEAD")))
            }
            _ => Some(close(text(501))),
        },
    };
    if let Some(response) = refusal {
        conn.respond(response)?;
        return Ok(None);
    }
    // Ghidra's PDB loader and Microsoft's own clients ask a server for `/` or `/pingme.txt` before using it
    // (`docs/sources.md`, Ghidra 12.0.4). Both are answered here and neither touches the cache or an upstream.
    let ping = sanitize_path(&head.path).is_ok_and(|path| match path.segments() {
        [] => true,
        [name] => name == "pingme.txt",
        _ => false,
    });
    if ping {
        conn.respond(close(text(200)))?;
        return Ok(None);
    }
    let (found, failure) = key_of(&head.path).map_or((None, None), |key| {
        let answer = find(shared, &key);
        (answer.found, answer.failure)
    });
    let Some(Found {
        size,
        content: Some(mut content),
        ..
    }) = found
    else {
        conn.respond(close(absent(failure)))?;
        return Ok(None);
    };

    // Range is for GET alone, and without validators an If-Range can never match (RFC 9110 sections 14.2 and 13.1.5).
    let range = (head.method == "GET"
        && head.header_count("range") == 1
        && head.header("if-range").is_none())
    .then(|| head.header("range"))
    .flatten();
    let (status, start, length, content_range) = match evaluate_range(range, size) {
        RangeOutcome::Partial { start, end } => (
            206,
            start,
            end - start + 1,
            Some(format!("bytes {start}-{end}/{size}")),
        ),
        // Every other Range is ignored, which RFC 9110 section 14.2 permits.
        RangeOutcome::Full | RangeOutcome::Unsatisfiable => (200, 0, size, None),
    };
    if content.file.seek(SeekFrom::Start(start)).is_err() {
        conn.respond(text(500).close())?;
        return Ok(None);
    }
    let mut response = Response::new(status)
        .header("Content-Type", "application/octet-stream")
        .header("Accept-Ranges", "bytes");
    if let Some(value) = content_range {
        response = response.header("Content-Range", value);
    }
    conn.start_response(close(response), Some(length))?;
    if head.method == "HEAD" {
        conn.finish()?;
        return Ok(None);
    }
    Ok(Some(Body {
        content,
        left: length,
    }))
}
