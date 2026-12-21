//! A dual-stack DTLS 1.2 / 1.3 client and server (RFC 9147 section 5.2 paragraph 8: "A dual-stack DTLS 1.2 / DTLS 1.3
//! client MUST, however, be prepared to interact with a DTLS 1.2 server"), the datagram counterpart of the combined
//! [`crate::tls::Client`] and [`crate::tls::Server`].
//!
//! # The client
//!
//! [`Client`] sends one ClientHello that both protocols can answer: `legacy_version` {254,253}, `supported_versions`
//! listing DTLS 1.3 (0xfefc) and DTLS 1.2 (0xfefd), the DTLS 1.3 suites and key share beside the DTLS 1.2 suites and
//! extensions (RFC 9147 section 5.3). The first answer decides which engine takes over:
//!
//! * a DTLS 1.3 ServerHello or HelloRetryRequest (it names 0xfefc in `supported_versions`), or a protected record: the
//!   DTLS 1.3 client carries on;
//! * a `HelloVerifyRequest`, a ServerHello without that extension, or a plaintext Certificate, ServerKeyExchange or
//!   ServerHelloDone: the server speaks DTLS 1.2, and the DTLS 1.2 client **adopts the ClientHello already sent** (its
//!   transcript starts with exactly the octets the server saw), answers the `HelloVerifyRequest` with the cookie and
//!   goes on. The downgrade sentinel in the server's random is enforced (RFC 9147 section 5.3, `random`): a DTLS 1.2
//!   ServerHello that carries it ends the handshake.
//!
//! The datagrams that arrive before the decision are kept (at most sixteen) and given to the chosen engine. The
//! Authenticator and the client credentials the caller gave go to whichever engine runs.
//!
//! # The server
//!
//! [`Server`] holds a [`crate::dtls13_server::Server`] and a [`crate::dtls_server::Server`], either of which may be
//! absent, and chooses from the first ClientHello it can read whole (fragments are reassembled, bounded): a ClientHello
//! that lists 0xfefc in `supported_versions` goes to DTLS 1.3 when the server has it, anything else to DTLS 1.2 when the
//! server has that (a client without `supported_versions` is a DTLS 1.2 client). Both engines are stateless until a
//! ClientHello arrives, so the buffered datagrams are replayed to the chosen one and nothing is lost. It implements
//! [`crate::dtls13_assoc::Peer`], so a caller-side [`crate::dtls13_assoc::AssociationTable`] can hold it.
#![allow(clippy::doc_markdown)] // protocol message names such as ClientHello are not code

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::auth::{Authenticator, ClientCredential};
use crate::dtls::{self, Client as Client12};
use crate::dtls_frag::{Accepted, Fragment, Limits, Reassembler};
use crate::dtls_server::Server as Server12;
use crate::dtls13::{ContentType13, Record13, split_datagram};
use crate::dtls13_client::{Client as Client13, Config as Config13, V12Offer};
use crate::dtls13_server::{Server as Server13, Signer};
use crate::error::{Alert, Error, Result};
use crate::tls::Random;
use crate::tls12::Offered;
use crate::tls13_msg::{self, ext};

/// How many datagrams are kept before the version is known.
const HOLD: usize = 16;
/// The largest ClientHello the server reassembles to choose the version.
const HELLO_LIMIT: usize = 1 << 14;

/// The protocol a dual-stack association runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    /// DTLS 1.2 (RFC 6347 and the updates).
    Dtls12,
    /// DTLS 1.3 (RFC 9147).
    Dtls13,
}

/// What a dual-stack engine reports.
#[derive(PartialEq, Eq)]
pub enum Event {
    /// The handshake is complete, in this version.
    HandshakeComplete {
        /// The version that was negotiated.
        version: Version,
    },
    /// One application data record from the peer.
    ApplicationData(Vec<u8>),
    /// The peer sent a fatal alert: the association is over.
    Alert(Alert),
    /// The peer's `close_notify` arrived.
    Closed,
    /// Any other event of a DTLS 1.3 association (tickets, key updates, early data, authentication).
    Dtls13(crate::dtls13_handshake::Event),
}

impl core::fmt::Debug for Event {
    /// Application data is plaintext: only its length is shown.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::HandshakeComplete { version } => f
                .debug_struct("HandshakeComplete")
                .field("version", version)
                .finish(),
            Self::ApplicationData(d) => write!(f, "ApplicationData({} octets)", d.len()),
            Self::Alert(a) => f.debug_tuple("Alert").field(a).finish(),
            Self::Closed => f.write_str("Closed"),
            Self::Dtls13(e) => f.debug_tuple("Dtls13").field(e).finish(),
        }
    }
}

fn from13(e: crate::dtls13_handshake::Event) -> Event {
    use crate::dtls13_handshake::Event as E;
    match e {
        E::HandshakeComplete => Event::HandshakeComplete {
            version: Version::Dtls13,
        },
        E::ApplicationData(d) => Event::ApplicationData(d),
        E::Alert(a) => Event::Alert(a),
        E::Closed => Event::Closed,
        other => Event::Dtls13(other),
    }
}

fn from12(e: dtls::Event) -> Event {
    match e {
        dtls::Event::HandshakeComplete => Event::HandshakeComplete {
            version: Version::Dtls12,
        },
        dtls::Event::ApplicationData(d) => Event::ApplicationData(d),
        dtls::Event::Alert(a) => Event::Alert(a),
        dtls::Event::Closed => Event::Closed,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The client.

/// What the dual-stack client offers: the DTLS 1.3 settings and the DTLS 1.2 ones. The DTLS 1.2 `session_id` must be
/// empty and no CBC suite may be listed (the DTLS record layer is AEAD only).
#[derive(Clone, Debug)]
pub struct Config {
    /// The DTLS 1.3 client's configuration (its `v12` field is set by [`Client::new`]).
    pub v13: Config13,
    /// The DTLS 1.2 client's configuration (its `tls.tls13_capable` is set by [`Client::new`]).
    pub v12: dtls::Config,
}

enum Which<A: Authenticator> {
    /// The ClientHello is out and no answer has said which version the server speaks.
    Probe(Box<Probe<A>>),
    V13(Box<Client13<A>>),
    V12(Box<Client12<A>>),
    /// Only while the engine of the answered version is being built.
    Switching,
}

struct Probe<A: Authenticator> {
    c13: Client13<A>,
    cfg12: dtls::Config,
    rng12: Box<dyn crate::tls12::Random + Send>,
    reassembly: Reassembler,
    held: Vec<Vec<u8>>,
    started: u64,
}

/// The sans-I/O dual-stack client. See the module documentation.
pub struct Client<A: Authenticator> {
    which: Which<A>,
    events: VecDeque<Event>,
}

impl<A: Authenticator> core::fmt::Debug for Client<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.which {
            Which::Probe(_) | Which::Switching => f.write_str("dtls_dual::Client(probing)"),
            Which::V13(c) => write!(f, "dtls_dual::Client({c:?})"),
            Which::V12(c) => write!(f, "dtls_dual::Client({c:?})"),
        }
    }
}

/// What a server's first datagram says about its version.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    V13,
    V12,
    Wait,
}

fn classify_server(datagram: &[u8], reasm: &mut Reassembler) -> Verdict {
    for rec in split_datagram(datagram, 0) {
        match rec {
            Ok(Record13::Ciphertext(_)) => return Verdict::V13,
            Ok(Record13::Plaintext(p)) if p.content_type == ContentType13::Handshake => {
                let Ok(frags) = Fragment::parse_all(p.fragment) else {
                    return Verdict::Wait;
                };
                for f in frags {
                    match f.msg_type {
                        // HelloVerifyRequest, and the DTLS 1.2 server flight in plaintext: never DTLS 1.3.
                        3 | 11..=14 => return Verdict::V12,
                        2 => {
                            let at0 = Fragment {
                                message_seq: 0,
                                ..f
                            };
                            if !matches!(reasm.accept(&at0), Ok(Accepted::Buffered)) {
                                continue;
                            }
                            if let Some(m) = reasm.pop() {
                                return version_of_server_hello(&m.body);
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Verdict::Wait
}

/// DTLS 1.3 names 0xfefc in the `supported_versions` of its ServerHello and HelloRetryRequest; a DTLS 1.2 ServerHello
/// has no such extension (and may have no extension block at all, which does not parse here).
fn version_of_server_hello(body: &[u8]) -> Verdict {
    match tls13_msg::parse_server_hello(body) {
        Ok(sh)
            if sh
                .extensions
                .iter()
                .any(|e| e.typ == ext::SUPPORTED_VERSIONS && e.data == [0xFE, 0xFC]) =>
        {
            Verdict::V13
        }
        _ => Verdict::V12,
    }
}

impl<A: Authenticator> Client<A> {
    /// Starts an association at `now_ms` and queues the dual ClientHello (read it with [`Client::poll_transmit`]).
    /// `rng13` and `rng12` are the randomness of the two engines (only the one that runs is drawn from after the
    /// ClientHello).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for a configuration the DTLS 1.3 engine refuses, a non-empty DTLS 1.2 `session_id` or a failing
    /// random source. A DTLS 1.2 configuration that engine refuses is found when the server turns out to speak DTLS 1.2.
    pub fn new(
        config: Config,
        rng13: Box<dyn Random + Send>,
        rng12: Box<dyn crate::tls12::Random + Send>,
        auth: A,
        now_ms: u64,
    ) -> Result<Self> {
        let Config { mut v13, mut v12 } = config;
        if !v12.tls.session_id.is_empty() {
            return Err(Error::Invalid(
                "a dual-stack ClientHello carries no DTLS 1.2 session id",
            ));
        }
        v13.v12 = Some(V12Offer {
            cipher_suites: v12.tls.cipher_suites.iter().map(|s| s.0).collect(),
            groups: v12.tls.groups.iter().map(|g| g.0).collect(),
            signature_schemes: v12.tls.signature_schemes.iter().map(|s| s.0).collect(),
        });
        // The engine enforces the downgrade sentinel of a DTLS 1.3 capable client (RFC 9147 section 5.3, `random`).
        v12.tls.tls13_capable = true;
        let c13 = Client13::new(v13, rng13, auth, now_ms)?;
        let reassembly = Reassembler::new(Limits {
            max_message_len: HELLO_LIMIT,
            max_buffered_bytes: HELLO_LIMIT,
            max_future_messages: 1,
        })?;
        Ok(Self {
            which: Which::Probe(Box::new(Probe {
                c13,
                cfg12: v12,
                rng12,
                reassembly,
                held: Vec::new(),
                started: now_ms,
            })),
            events: VecDeque::new(),
        })
    }

    /// The version of the association, once the server's first answer has said.
    #[must_use]
    pub const fn version(&self) -> Option<Version> {
        match &self.which {
            Which::Probe(_) | Which::Switching => None,
            Which::V13(_) => Some(Version::Dtls13),
            Which::V12(_) => Some(Version::Dtls12),
        }
    }

    /// Gives the credentials an engine may answer a `CertificateRequest` with (see
    /// [`crate::dtls13_client::Client::set_client_credentials`] and [`crate::dtls::Client::set_client_credentials`]).
    pub fn set_client_credentials(&mut self, credentials: Vec<ClientCredential>) {
        match &mut self.which {
            Which::Probe(p) => p.c13.set_client_credentials(credentials),
            Which::Switching => {}
            Which::V13(c) => c.set_client_credentials(credentials),
            Which::V12(c) => c.set_client_credentials(credentials),
        }
    }

    /// True once the handshake is complete and until the association ends.
    #[must_use]
    pub fn is_established(&self) -> bool {
        match &self.which {
            Which::Probe(_) | Which::Switching => false,
            Which::V13(c) => c.is_established(),
            Which::V12(c) => c.is_established(),
        }
    }

    /// True once the association is over.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        match &self.which {
            Which::Probe(p) => p.c13.is_closed(),
            Which::Switching => false,
            Which::V13(c) => c.is_closed(),
            Which::V12(c) => c.is_closed(),
        }
    }

    /// The next datagram to send, if any.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        match &mut self.which {
            Which::Probe(p) => p.c13.poll_transmit(),
            Which::Switching => None,
            Which::V13(c) => c.poll_transmit(),
            Which::V12(c) => c.poll_transmit(),
        }
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        if let Some(e) = self.events.pop_front() {
            return Some(e);
        }
        match &mut self.which {
            Which::Probe(_) | Which::Switching => None,
            Which::V13(c) => c.poll_event().map(from13),
            Which::V12(c) => c.poll_event().map(from12),
        }
    }

    /// When [`Client::handle_timeout`] must be called, if a timer runs.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        match &self.which {
            Which::Probe(p) => p.c13.next_deadline(),
            Which::Switching => None,
            Which::V13(c) => c.next_deadline(),
            Which::V12(c) => c.next_deadline(),
        }
    }

    /// The caller's clock reached [`Client::next_deadline`].
    ///
    /// # Errors
    ///
    /// The engine's: a flight's retransmission budget is spent.
    pub fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        match &mut self.which {
            Which::Probe(p) => p.c13.handle_timeout(now_ms),
            Which::Switching => Ok(()),
            Which::V13(c) => c.handle_timeout(now_ms),
            Which::V12(c) => c.handle_timeout(now_ms),
        }
    }

    /// Sends application data as one record in one datagram.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` before the handshake is complete; `Error::TooLong` when the data does not fit one datagram.
    pub fn send_application_data(&mut self, now_ms: u64, data: &[u8]) -> Result<()> {
        match &mut self.which {
            Which::Probe(_) | Which::Switching => Err(Error::Invalid(
                "application data before the handshake is complete",
            )),
            Which::V13(c) => c.send_application_data(now_ms, data),
            Which::V12(c) => c.send_application_data(data),
        }
    }

    /// Closes the association with a `close_notify`.
    ///
    /// # Errors
    ///
    /// When the association is already over or the version is not known yet.
    pub fn close(&mut self) -> Result<()> {
        match &mut self.which {
            Which::Probe(_) | Which::Switching => {
                Err(Error::Invalid("the handshake has not begun"))
            }
            Which::V13(c) => c.close(),
            Which::V12(c) => c.close(),
        }
    }

    /// Consumes one received datagram. Until the first answer says which version the server speaks, datagrams are held.
    ///
    /// # Errors
    ///
    /// The engine's: a protocol violation (fatal; the alert is queued) or a fatal alert from the server.
    pub fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        let Which::Probe(p) = &mut self.which else {
            return match &mut self.which {
                Which::V13(c) => c.handle_datagram(now_ms, datagram),
                Which::V12(c) => c.handle_datagram(now_ms, datagram),
                Which::Probe(_) | Which::Switching => Ok(()),
            };
        };
        if p.c13.is_closed() {
            return p.c13.handle_datagram(now_ms, datagram);
        }
        let verdict = classify_server(datagram, &mut p.reassembly);
        if verdict == Verdict::Wait {
            if p.held.len() < HOLD {
                p.held.push(datagram.to_vec());
            }
            return Ok(());
        }
        let Which::Probe(p) = core::mem::replace(&mut self.which, Which::Switching) else {
            return Ok(());
        };
        let Probe {
            c13,
            cfg12,
            rng12,
            held,
            started,
            ..
        } = *p;
        let mut datagrams = held;
        datagrams.push(datagram.to_vec());
        if verdict == Verdict::V13 {
            let mut c = Box::new(c13);
            let r = Self::replay13(&mut c, now_ms, &datagrams);
            self.which = Which::V13(c);
            r
        } else {
            let hello = c13.first_hello_tls_form()?;
            let (auth, credentials, _policy) = c13.into_parts();
            let extensions = cfg12_extensions(&hello);
            let offered = Offered {
                extended_master_secret: true,
                // `status_request` (5) only if the hello really carried it, so the engine accepts its answer.
                status_request: extensions.contains(&5),
                extensions,
                // The ALPN answer of a DTLS 1.2 server is not checked against the list on this fallback path (the
                // `Offered::alpn` check of the 1.2 engine needs the offered `ProtocolNameList`, which this adoption
                // does not extract yet): a documented gap, as before that field existed.
                alpn: None,
            };
            let mut c = Client12::continue_after_client_hello(
                cfg12, offered, rng12, auth, started, &hello,
            )?;
            c.set_client_credentials(credentials);
            // The ClientHello is already on the wire: what the engine queued for it is a repeat.
            let _ = c.take_datagrams();
            let mut c = Box::new(c);
            let mut r = Ok(());
            for d in &datagrams {
                if let Err(e) = c.handle_datagram(now_ms, d) {
                    r = Err(e);
                    break;
                }
            }
            self.which = Which::V12(c);
            r
        }
    }

    fn replay13(c: &mut Client13<A>, now_ms: u64, datagrams: &[Vec<u8>]) -> Result<()> {
        for d in datagrams {
            c.handle_datagram(now_ms, d)?;
        }
        Ok(())
    }
}

/// The extension types of the DTLS 1.2 ClientHello that a server may answer and that this crate's DTLS 1.2 engine
/// does not know as its own (ALPN, when the ClientHello carries it).
fn cfg12_extensions(hello_body: &[u8]) -> Vec<u16> {
    let mut out = Vec::new();
    let mut r = crate::wire::Reader::new(hello_body);
    let go = (|| -> Result<()> {
        r.u16()?;
        r.take(32)?;
        r.vec8()?;
        r.vec16()?;
        r.vec8()?;
        let mut e = r.vec16()?;
        while !e.is_empty() {
            let t = e.u16()?;
            e.vec16()?;
            if t == ext::ALPN {
                out.push(t);
            }
        }
        Ok(())
    })();
    let _ = go;
    out
}

// ---------------------------------------------------------------------------------------------------------------
// The server.

enum SWhich<S: Signer> {
    Undecided(Box<Undecided<S>>),
    V13(Box<Server13<S>>),
    V12(Box<Server12>),
}

struct Undecided<S: Signer> {
    s13: Option<Server13<S>>,
    s12: Option<Server12>,
    reasm: Option<(u16, Reassembler)>,
    held: Vec<(u64, Vec<u8>)>,
}

/// The sans-I/O dual-stack server. See the module documentation.
pub struct Server<S: Signer> {
    which: SWhich<S>,
    events: VecDeque<Event>,
}

impl<S: Signer> core::fmt::Debug for Server<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.which {
            SWhich::Undecided(_) => f.write_str("dtls_dual::Server(undecided)"),
            SWhich::V13(s) => write!(f, "dtls_dual::Server({s:?})"),
            SWhich::V12(s) => write!(f, "dtls_dual::Server({s:?})"),
        }
    }
}

/// Whether a ClientHello body lists DTLS 1.3 in `supported_versions`.
fn offers_dtls13(body: &[u8]) -> Option<bool> {
    let mut hello = crate::wire::Reader::new(body);
    hello.u16().ok()?;
    hello.take(32).ok()?;
    hello.vec8().ok()?;
    hello.vec8().ok()?;
    hello.vec16().ok()?;
    hello.vec8().ok()?;
    let mut exts = hello.vec16().ok()?;
    while !exts.is_empty() {
        let typ = exts.u16().ok()?;
        let data = exts.vec16().ok()?.rest();
        if typ == ext::SUPPORTED_VERSIONS {
            let mut versions = crate::wire::Reader::new(data);
            let list = versions.vec8().ok()?.rest();
            return Some(list.chunks_exact(2).any(|v| v == [0xFE, 0xFC]));
        }
    }
    Some(false)
}

impl<S: Signer> Server<S> {
    /// A server that serves DTLS 1.3 with `s13`, DTLS 1.2 with `s12`, or both.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when neither is given.
    pub fn new(s13: Option<Server13<S>>, s12: Option<Server12>) -> Result<Self> {
        if s13.is_none() && s12.is_none() {
            return Err(Error::Invalid("a dual-stack server needs an engine"));
        }
        Ok(Self {
            which: SWhich::Undecided(Box::new(Undecided {
                s13,
                s12,
                reasm: None,
                held: Vec::new(),
            })),
            events: VecDeque::new(),
        })
    }

    /// The version of the association, once a ClientHello has been read whole.
    #[must_use]
    pub const fn version(&self) -> Option<Version> {
        match &self.which {
            SWhich::Undecided(_) => None,
            SWhich::V13(_) => Some(Version::Dtls13),
            SWhich::V12(_) => Some(Version::Dtls12),
        }
    }

    /// True once the handshake is complete and until the association ends.
    #[must_use]
    pub fn is_established(&self) -> bool {
        match &self.which {
            SWhich::Undecided(_) => false,
            SWhich::V13(s) => s.is_established(),
            SWhich::V12(s) => s.is_established(),
        }
    }

    /// True once the association is over.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        match &self.which {
            SWhich::Undecided(_) => false,
            SWhich::V13(s) => s.is_closed(),
            SWhich::V12(s) => s.is_closed(),
        }
    }

    /// The next datagram to send, if any.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        match &mut self.which {
            SWhich::Undecided(_) => None,
            SWhich::V13(s) => s.poll_transmit(),
            SWhich::V12(s) => s.poll_transmit(),
        }
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        if let Some(e) = self.events.pop_front() {
            return Some(e);
        }
        match &mut self.which {
            SWhich::Undecided(_) => None,
            SWhich::V13(s) => s.poll_event().map(from13),
            SWhich::V12(s) => s.poll_event().map(from12),
        }
    }

    /// When [`Server::handle_timeout`] must be called, if a timer runs.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        match &self.which {
            SWhich::Undecided(_) => None,
            SWhich::V13(s) => s.next_deadline(),
            SWhich::V12(s) => s.next_deadline(),
        }
    }

    /// The caller's clock reached [`Server::next_deadline`].
    ///
    /// # Errors
    ///
    /// The engine's.
    pub fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        match &mut self.which {
            SWhich::Undecided(_) => Ok(()),
            SWhich::V13(s) => s.handle_timeout(now_ms),
            SWhich::V12(s) => s.handle_timeout(now_ms),
        }
    }

    /// Sends application data as one record in one datagram.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` before the handshake is complete.
    pub fn send_application_data(&mut self, now_ms: u64, data: &[u8]) -> Result<()> {
        match &mut self.which {
            SWhich::Undecided(_) => Err(Error::Invalid(
                "application data before the handshake is complete",
            )),
            SWhich::V13(s) => s.send_application_data(now_ms, data),
            SWhich::V12(s) => s.send_application_data(data),
        }
    }

    /// Consumes one received datagram. Until a ClientHello has been read whole, datagrams are held.
    ///
    /// # Errors
    ///
    /// The engine's.
    pub fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        let SWhich::Undecided(u) = &mut self.which else {
            return match &mut self.which {
                SWhich::V13(s) => s.handle_datagram(now_ms, datagram),
                SWhich::V12(s) => s.handle_datagram(now_ms, datagram),
                SWhich::Undecided(_) => Ok(()),
            };
        };
        if u.held.len() < HOLD {
            u.held.push((now_ms, datagram.to_vec()));
        }
        let Some(body) = Self::read_hello(u, datagram) else {
            return Ok(());
        };
        let offers13 = offers_dtls13(&body);
        let SWhich::Undecided(u) = core::mem::replace(
            &mut self.which,
            SWhich::Undecided(Box::new(Undecided {
                s13: None,
                s12: None,
                reasm: None,
                held: Vec::new(),
            })),
        ) else {
            return Ok(());
        };
        let Undecided { s13, s12, held, .. } = *u;
        // DTLS 1.3 when the client lists it and this server has it; otherwise DTLS 1.2 when the server has that. A
        // server with only DTLS 1.3 answers a client without it with its own protocol_version alert.
        let use13 = match (s13.is_some(), s12.is_some(), offers13) {
            (true, _, Some(true)) | (true, false, _) => true,
            (_, true, _) => false,
            _ => true,
        };
        let mut result = Ok(());
        if use13 {
            let mut s = Box::new(s13.ok_or(Error::Invalid("no DTLS 1.3 engine"))?);
            for (t, d) in &held {
                if let Err(e) = s.handle_datagram(*t, d) {
                    result = Err(e);
                    break;
                }
            }
            self.which = SWhich::V13(s);
        } else {
            let mut s = Box::new(s12.ok_or(Error::Invalid("no DTLS 1.2 engine"))?);
            for (t, d) in &held {
                if let Err(e) = s.handle_datagram(*t, d) {
                    result = Err(e);
                    break;
                }
            }
            self.which = SWhich::V12(s);
        }
        result
    }

    /// Reassembles the first ClientHello out of the plaintext handshake records of `datagram`.
    fn read_hello(u: &mut Undecided<S>, datagram: &[u8]) -> Option<Vec<u8>> {
        for rec in split_datagram(datagram, 0) {
            let Ok(Record13::Plaintext(p)) = rec else {
                continue;
            };
            if p.content_type != ContentType13::Handshake {
                continue;
            }
            let Ok(frags) = Fragment::parse_all(p.fragment) else {
                continue;
            };
            for f in frags {
                if f.msg_type != 1 || f.message_seq > 1 {
                    continue;
                }
                if u.reasm.as_ref().is_none_or(|(s, _)| *s != f.message_seq) {
                    let limits = Limits {
                        max_message_len: HELLO_LIMIT,
                        max_buffered_bytes: HELLO_LIMIT,
                        max_future_messages: 1,
                    };
                    u.reasm = Some((f.message_seq, Reassembler::new(limits).ok()?));
                }
                let (_, reasm) = u.reasm.as_mut()?;
                let at0 = Fragment {
                    message_seq: 0,
                    ..f
                };
                if reasm.accept(&at0).is_err() {
                    continue;
                }
                if let Some(m) = reasm.pop() {
                    u.reasm = None;
                    return Some(m.body);
                }
            }
        }
        None
    }
}

impl<S: Signer> crate::dtls13_assoc::Peer for Server<S> {
    type Event = Event;

    fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        Self::handle_datagram(self, now_ms, datagram)
    }

    fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        Self::poll_transmit(self)
    }

    fn poll_event(&mut self) -> Option<Event> {
        Self::poll_event(self)
    }

    fn next_deadline(&self) -> Option<u64> {
        Self::next_deadline(self)
    }

    fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        Self::handle_timeout(self, now_ms)
    }

    fn is_established(&self) -> bool {
        Self::is_established(self)
    }

    fn is_closed(&self) -> bool {
        Self::is_closed(self)
    }
}
