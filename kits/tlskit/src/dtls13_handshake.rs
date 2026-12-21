//! What the DTLS 1.3 client and server engines share (RFC 9147): the hello codecs with the DTLS differences (section
//! 5.3 and 5.4), the key schedule with the `dtls13` label prefix (section 5.9), the connection state after the
//! handshake (application data, `KeyUpdate` of section 8, `NewSessionTicket`, alerts of section 5.10) and the events
//! both engines report.
//!
//! Private: the public faces are [`crate::dtls13_client`] and [`crate::dtls13_server`]. The TLS 1.3 message bodies
//! that DTLS leaves unchanged are read with the codecs of `tls13_msg`; the transcript, the traffic secret and the
//! Finished arithmetic come from `tls13_keys`, with the one difference that every `HKDF-Expand-Label` here uses the
//! prefix `dtls13` (section 5.9).
#![allow(clippy::doc_markdown)] // protocol message names such as ClientHello are not code
#![allow(clippy::many_single_char_names)] // reader and list cursors

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::ct;
use crate::dtls_frag::Message;
use crate::dtls13_flight::{Kind, Link, Rx};
use crate::error::{Alert, Error, Result};
use crate::exporter::Tls13Exporter;
use crate::hkdf::{DTLS13_PREFIX, expand_label_with_prefix};
use crate::record::Tls13Suite;
use crate::resume::Ticket13;
use crate::sha2::{Sha256, Sha384};
use crate::tls13_keys::{HashAlg, Secret};
use crate::tls13_msg::{self, Extension, ext, frame};
use crate::wire::{Reader, Writer};

/// `legacy_version` of every DTLS 1.3 hello: DTLS 1.2 (RFC 9147 section 5.3, 5.4).
pub(crate) const LEGACY_VERSION: u16 = 0xFEFD;
/// The `supported_versions` value of DTLS 1.3 (RFC 9147 section 5.3).
pub(crate) const DTLS13_VERSION: u16 = 0xFEFC;

pub(crate) const HT_CLIENT_HELLO: u8 = 1;
pub(crate) const HT_SERVER_HELLO: u8 = 2;
pub(crate) const HT_NEW_SESSION_TICKET: u8 = 4;
pub(crate) const HT_ENCRYPTED_EXTENSIONS: u8 = 8;
pub(crate) const HT_CERTIFICATE: u8 = 11;
pub(crate) const HT_CERTIFICATE_REQUEST: u8 = 13;
pub(crate) const HT_CERTIFICATE_VERIFY: u8 = 15;
pub(crate) const HT_FINISHED: u8 = 20;
pub(crate) const HT_KEY_UPDATE: u8 = 24;
/// `request_connection_id` (RFC 9147 section 5.2, appendix A.4).
pub(crate) const HT_REQUEST_CONNECTION_ID: u8 = 9;
/// `new_connection_id` (RFC 9147 section 5.2, appendix A.4).
pub(crate) const HT_NEW_CONNECTION_ID: u8 = 10;
/// The `connection_id` extension (RFC 9146 section 3).
pub(crate) const EXT_CONNECTION_ID: u16 = 54;
/// The `rrc` extension (RFC 9853 section 3).
pub(crate) const EXT_RRC: u16 = 61;
/// How long a return routability check waits for its answer when nothing says better (RFC 9853 section 5.5: 1 second).
pub(crate) const RRC_DEFAULT_TIMER_MS: u64 = 1000;
/// `rrc_msg_type` values (RFC 9853 section 4).
const RRC_PATH_CHALLENGE: u8 = 0;
const RRC_PATH_RESPONSE: u8 = 1;
const RRC_PATH_DROP: u8 = 2;
/// How many `RequestConnectionId` messages one association answers before it ends with `too_many_cids_requested`
/// (RFC 9147 section 9 paragraph 9: a MAY; the number is this crate's).
pub(crate) const MAX_CID_REQUESTS: u32 = 16;
/// How many spare connection IDs one association keeps (extra ones are discarded, section 9 paragraph 4).
const MAX_SPARE_CIDS: usize = 16;

/// The suite's hash.
pub(crate) const fn alg_of(suite: Tls13Suite) -> HashAlg {
    match suite {
        Tls13Suite::Aes256GcmSha384 => HashAlg::Sha384,
        _ => HashAlg::Sha256,
    }
}

/// `HKDF-Expand-Label` with the DTLS 1.3 prefix (RFC 9147 section 5.9).
pub(crate) fn expand(
    alg: HashAlg,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Result<Secret> {
    let mut out = alloc::vec![0u8; len];
    let r = match alg {
        HashAlg::Sha256 => {
            expand_label_with_prefix::<Sha256>(secret, DTLS13_PREFIX, label, context, &mut out)
        }
        HashAlg::Sha384 => {
            expand_label_with_prefix::<Sha384>(secret, DTLS13_PREFIX, label, context, &mut out)
        }
    };
    match r {
        Ok(()) => {
            let s = Secret::from_slice(&out);
            crate::ct::zeroize(&mut out);
            Ok(s)
        }
        Err(e) => {
            crate::ct::zeroize(&mut out);
            Err(e)
        }
    }
}

/// `Derive-Secret(secret, label, Messages)` from the transcript hash.
pub(crate) fn derive(alg: HashAlg, secret: &[u8], label: &[u8], th: &[u8]) -> Result<Secret> {
    expand(alg, secret, label, th, alg.len())
}

/// The traffic secrets of the schedule (RFC 9846 section 7.1 with the prefix of RFC 9147 section 5.9).
pub(crate) struct Schedule {
    alg: HashAlg,
    handshake: Secret,
    master: Option<Secret>,
}

impl Schedule {
    /// Early secret (from the PSK, or `Hash.length` zero octets without one: RFC 9846 section 7.1), `derived`, and the
    /// handshake secret from the (EC)DHE output; with `psk_ke` the caller passes `Hash.length` zero octets as `ecdhe`.
    pub(crate) fn with_psk(alg: HashAlg, psk: Option<&[u8]>, ecdhe: &[u8]) -> Result<Self> {
        let zeros = Secret::zeros(alg.len());
        let early = alg.extract(zeros.as_bytes(), psk.unwrap_or(zeros.as_bytes()));
        let derived = derive(alg, early.as_bytes(), b"derived", &alg.digest(b""))?;
        let handshake = alg.extract(derived.as_bytes(), ecdhe);
        Ok(Self {
            alg,
            handshake,
            master: None,
        })
    }

    /// `client_handshake_traffic_secret` and `server_handshake_traffic_secret` over `ClientHello..ServerHello`.
    pub(crate) fn handshake_secrets(&self, th: &[u8]) -> Result<(Secret, Secret)> {
        Ok((
            derive(self.alg, self.handshake.as_bytes(), b"c hs traffic", th)?,
            derive(self.alg, self.handshake.as_bytes(), b"s hs traffic", th)?,
        ))
    }

    /// `client_application_traffic_secret_0` and `server_application_traffic_secret_0` over
    /// `ClientHello..server Finished`.
    pub(crate) fn application_secrets(&mut self, th: &[u8]) -> Result<(Secret, Secret)> {
        self.ensure_master()?;
        let m = self.master.as_ref().ok_or(Error::Invalid("schedule"))?;
        Ok((
            derive(self.alg, m.as_bytes(), b"c ap traffic", th)?,
            derive(self.alg, m.as_bytes(), b"s ap traffic", th)?,
        ))
    }

    fn ensure_master(&mut self) -> Result<()> {
        if self.master.is_none() {
            let derived = derive(
                self.alg,
                self.handshake.as_bytes(),
                b"derived",
                &self.alg.digest(b""),
            )?;
            let zeros = Secret::zeros(self.alg.len());
            self.master = Some(self.alg.extract(derived.as_bytes(), zeros.as_bytes()));
        }
        Ok(())
    }

    /// `resumption_secret` over `ClientHello..client Finished` (RFC 9846 section 7.1).
    pub(crate) fn resumption_secret(&mut self, th: &[u8]) -> Result<Secret> {
        self.ensure_master()?;
        let m = self.master.as_ref().ok_or(Error::Invalid("schedule"))?;
        derive(self.alg, m.as_bytes(), b"res master", th)
    }

    /// `exporter_secret` over `ClientHello..server Finished` (RFC 9846 section 7.1).
    pub(crate) fn exporter_secret(&mut self, th: &[u8]) -> Result<Secret> {
        self.ensure_master()?;
        let m = self.master.as_ref().ok_or(Error::Invalid("schedule"))?;
        derive(self.alg, m.as_bytes(), b"exp master", th)
    }

    /// `verify_data` of a Finished (RFC 9846 section 4.5.3) with the DTLS prefix on `finished_key`.
    pub(crate) fn finished(&self, base: &[u8], th: &[u8]) -> Result<Vec<u8>> {
        finished_data(self.alg, base, th)
    }
}

/// `verify_data` of a Finished (RFC 9846 section 4.5.3) over transcript hash `th` with the DTLS prefix on
/// `finished_key`: also the key of a post-handshake authentication response, from the application traffic secret.
pub(crate) fn finished_data(alg: HashAlg, base: &[u8], th: &[u8]) -> Result<Vec<u8>> {
    let fk = expand(alg, base, b"finished", b"", alg.len())?;
    Ok(alg.hmac(fk.as_bytes(), th))
}

/// `application_traffic_secret_N+1` (RFC 9846 section 7.2 with the DTLS prefix).
pub(crate) fn next_traffic_secret(alg: HashAlg, secret: &[u8]) -> Result<Secret> {
    expand(alg, secret, b"traffic upd", b"", alg.len())
}

/// A transcript of whole TLS handshake messages (RFC 9147 section 5.2 paragraph 4), kept as octets until the hash is
/// known (the client learns the suite from the ServerHello) and as a running hash after.
pub(crate) struct TranscriptBuf {
    raw: Vec<u8>,
    hash: Option<crate::tls13_keys::Transcript>,
}

impl TranscriptBuf {
    pub(crate) const fn new() -> Self {
        Self {
            raw: Vec::new(),
            hash: None,
        }
    }

    pub(crate) fn push(&mut self, msg: &[u8]) {
        match &mut self.hash {
            Some(h) => h.update(msg),
            None => self.raw.extend_from_slice(msg),
        }
    }

    /// Fixes the hash; what was pushed so far is absorbed.
    pub(crate) fn set_hash(&mut self, alg: HashAlg) {
        if self.hash.is_none() {
            let mut h = crate::tls13_keys::Transcript::new(alg);
            h.update(&self.raw);
            self.raw.clear();
            self.hash = Some(h);
        }
    }

    /// The HelloRetryRequest rule (RFC 9147 section 5.1 paragraph 9, RFC 9846 section 4.4.1): replace the first
    /// ClientHello by a `message_hash` message of its hash, then absorb the HelloRetryRequest.
    pub(crate) fn restart_with_hrr(&mut self, alg: HashAlg, hello_hash: &[u8], hrr: &[u8]) {
        let mut t = crate::tls13_keys::Transcript::new(alg);
        t.update(&[
            tls13_msg::ht::MESSAGE_HASH,
            0,
            0,
            u8::try_from(hello_hash.len()).unwrap_or(u8::MAX),
        ]);
        t.update(hello_hash);
        t.update(hrr);
        self.raw.clear();
        self.hash = Some(t);
    }

    /// A copy of the running hash (the Handshake Context a post-handshake authentication starts from).
    pub(crate) fn snapshot(&self) -> Result<crate::tls13_keys::Transcript> {
        self.hash
            .clone()
            .ok_or(Error::Invalid("transcript hash not fixed"))
    }

    /// The hash of everything pushed.
    pub(crate) fn current(&self) -> Result<Vec<u8>> {
        self.hash
            .as_ref()
            .map(crate::tls13_keys::Transcript::current)
            .ok_or(Error::Invalid("transcript hash not fixed"))
    }

    /// The hash of the first ClientHello alone (before the suite chose the hash: the suite is known by then).
    pub(crate) fn hash_of_raw(&self, alg: HashAlg) -> Vec<u8> {
        alg.digest(&self.raw)
    }
}

/// A `NewSessionTicket` as received (RFC 9846 section 4.7.1). The crate does not resume DTLS 1.3 sessions yet: the
/// ticket is handed over for the caller to keep.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionTicket {
    /// `ticket_lifetime` in seconds.
    pub lifetime: u32,
    /// `ticket_age_add`.
    pub age_add: u32,
    /// `ticket_nonce`.
    pub nonce: Vec<u8>,
    /// The opaque `ticket`.
    pub ticket: Vec<u8>,
}

impl core::fmt::Debug for SessionTicket {
    /// A ticket is a bearer credential: only its length is shown.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SessionTicket")
            .field("lifetime", &self.lifetime)
            .field("ticket_len", &self.ticket.len())
            .finish_non_exhaustive()
    }
}

/// How a return routability check this side started ended (RFC 9853 section 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathOutcome {
    /// A basic check (section 5.1): the `path_response` with our cookie arrived. The caller may bind the new address, if
    /// the answer came from it.
    Validated,
    /// An enhanced check (section 5.2): the peer answered `path_response` on the old path, which is still the preferred
    /// one: keep it, the address binding does not change.
    KeepOldPath,
    /// An enhanced check: the peer answered `path_drop`, the old path is no longer preferred. The caller starts a basic
    /// check on the new address (section 5.2 paragraph 4).
    OldPathDropped,
    /// No answer within the timer (section 5.5): the address binding is not updated; after an enhanced check the caller
    /// starts a basic one (section 5.2 paragraph 5).
    TimedOut,
}

/// What a DTLS 1.3 engine reports to the caller.
#[derive(PartialEq, Eq)]
pub enum Event {
    /// The handshake is complete; application data may flow both ways.
    HandshakeComplete,
    /// One application data record from the peer.
    ApplicationData(Vec<u8>),
    /// A post-handshake authentication response arrived (server): the client's certificate chain, leaf first, or empty
    /// when it declined with an empty Certificate (RFC 9846 section 4.7.2, over RFC 9147 section 5.8.4).
    PostHandshakeAuth {
        /// The chain as sent, one opaque DER string per entry.
        certificates: Vec<Vec<u8>>,
        /// The scheme of its CertificateVerify (`None` when it declined).
        scheme: Option<u16>,
    },
    /// The peer sent `NewConnectionId` (RFC 9147 section 9): the connection IDs it wants this side to send with.
    /// `immediate` says whether one is already in use (`cid_immediate`); the others wait for
    /// [`crate::dtls13_client::Client::use_spare_connection_id`].
    NewConnectionIds {
        /// The connection IDs, in the order the peer gave them.
        cids: Vec<Vec<u8>>,
        /// `usage` was `cid_immediate`.
        immediate: bool,
    },
    /// The peer sent `RequestConnectionId` (section 9): it wants `num_cids` more connection IDs of this side, which the
    /// caller supplies with `send_new_connection_ids` (usage `cid_spare`, "as soon as possible", section 9 paragraph 9).
    ConnectionIdsRequested {
        /// The number of connection IDs wanted.
        num_cids: u8,
    },
    /// A return routability check ended (RFC 9853 section 5): see [`PathOutcome`].
    PathValidation(PathOutcome),
    /// One 0-RTT application data record (epoch 1) the server accepted: it can be replayed by an attacker unless the
    /// replay defence of [`crate::dtls13_psk::ServerPsk::early_data`] holds, and it arrives before the handshake is
    /// complete (RFC 9147 section 5.6, RFC 9846 section 8 and appendix F.5).
    EarlyData(Vec<u8>),
    /// The client offered early data and the server accepted it (the `early_data` extension in EncryptedExtensions).
    EarlyDataAccepted,
    /// The client offered early data and it was not accepted: the server rejected it, or a HelloRetryRequest made it
    /// moot (RFC 9846 section 4.2.10). What it sent in epoch 1 must be sent again if it still matters.
    EarlyDataRejected,
    /// The peer sent a `NewSessionTicket` (acknowledged).
    NewSessionTicket(SessionTicket),
    /// A `KeyUpdate` of ours was acknowledged and we now send in `send_epoch` (RFC 9147 section 8).
    KeyUpdated {
        /// The epoch records are now sent in.
        send_epoch: u64,
    },
    /// The peer sent a fatal alert (or one this crate treats as one): the association is over.
    Alert(Alert),
    /// The peer's `close_notify` arrived: the association is over.
    Closed,
}

impl core::fmt::Debug for Event {
    /// Application data is plaintext and a ticket a credential: only lengths are shown.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::HandshakeComplete => f.write_str("HandshakeComplete"),
            Self::ApplicationData(d) => write!(f, "ApplicationData({} octets)", d.len()),
            Self::EarlyData(d) => write!(f, "EarlyData({} octets)", d.len()),
            Self::PathValidation(o) => f.debug_tuple("PathValidation").field(o).finish(),
            Self::NewConnectionIds { cids, immediate } => f
                .debug_struct("NewConnectionIds")
                .field("count", &cids.len())
                .field("immediate", immediate)
                .finish(),
            Self::ConnectionIdsRequested { num_cids } => f
                .debug_struct("ConnectionIdsRequested")
                .field("num_cids", num_cids)
                .finish(),
            Self::PostHandshakeAuth { certificates, .. } => {
                write!(f, "PostHandshakeAuth({} certificates)", certificates.len())
            }
            Self::EarlyDataAccepted => f.write_str("EarlyDataAccepted"),
            Self::EarlyDataRejected => f.write_str("EarlyDataRejected"),
            Self::NewSessionTicket(t) => f.debug_tuple("NewSessionTicket").field(t).finish(),
            Self::KeyUpdated { send_epoch } => f
                .debug_struct("KeyUpdated")
                .field("send_epoch", send_epoch)
                .finish(),
            Self::Alert(a) => f.debug_tuple("Alert").field(a).finish(),
            Self::Closed => f.write_str("Closed"),
        }
    }
}

/// The alert an error maps to when the engine must end the handshake.
pub(crate) fn alert_for(e: &Error) -> Alert {
    match e {
        Error::Alert(a) => *a,
        Error::Truncated | Error::Invalid(_) | Error::TooLong(_) => Alert::DecodeError,
        Error::Unsupported(_) => Alert::HandshakeFailure,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Hello and message codecs.

/// An extension on the wire.
pub(crate) fn put_ext(
    w: &mut Writer,
    typ: u16,
    f: impl FnOnce(&mut Writer) -> Result<()>,
) -> Result<()> {
    w.u16(typ);
    w.vec16(f)
}

/// What a ClientHello offers, read by the server.
pub(crate) struct ClientHelloView<'a> {
    pub(crate) cookie: &'a [u8],
    pub(crate) suites: Vec<u16>,
    pub(crate) compression: &'a [u8],
    pub(crate) extensions: Vec<Extension<'a>>,
}

/// Reads a DTLS 1.3 ClientHello body (RFC 9147 section 5.3).
pub(crate) fn parse_client_hello(body: &[u8]) -> Result<ClientHelloView<'_>> {
    let mut r = Reader::new(body);
    let version = r.u16()?;
    if version != LEGACY_VERSION {
        return Err(Error::Alert(Alert::DecodeError));
    }
    r.take(32)?;
    let session_id = r.vec8()?.rest();
    if session_id.len() > 32 {
        return Err(Error::Alert(Alert::DecodeError));
    }
    let cookie = r.vec8()?.rest();
    let mut s = r.vec16()?;
    let mut suites = Vec::new();
    while !s.is_empty() {
        suites.push(s.u16()?);
    }
    if suites.is_empty() {
        return Err(Error::Alert(Alert::DecodeError));
    }
    let compression = r.vec8()?.rest();
    if compression.is_empty() {
        return Err(Error::Alert(Alert::DecodeError));
    }
    let extensions = tls13_msg::parse_extensions(&mut r)?;
    r.finish()?;
    Ok(ClientHelloView {
        cookie,
        suites,
        compression,
        extensions,
    })
}

/// `extension_data` of `supported_versions` in a ClientHello: does the list hold DTLS 1.3?
pub(crate) fn offers_dtls13(data: &[u8]) -> Result<bool> {
    let mut r = Reader::new(data);
    let l = r.vec8()?.rest();
    r.finish()?;
    if l.len() % 2 != 0 || l.is_empty() {
        return Err(Error::Alert(Alert::DecodeError));
    }
    Ok(l.chunks_exact(2)
        .any(|c| u16::from_be_bytes([c[0], c[1]]) == DTLS13_VERSION))
}

/// A list of `u16` behind a 16-bit length (`supported_groups`, `signature_algorithms`).
pub(crate) fn u16_list(data: &[u8]) -> Result<Vec<u16>> {
    let mut r = Reader::new(data);
    let l = r.vec16()?.rest();
    r.finish()?;
    if l.len() % 2 != 0 {
        return Err(Error::Alert(Alert::DecodeError));
    }
    Ok(l.chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect())
}

/// The shares of a ClientHello `key_share`.
pub(crate) fn client_shares(data: &[u8]) -> Result<Vec<(u16, &[u8])>> {
    let mut r = Reader::new(data);
    let mut l = r.vec16()?;
    r.finish()?;
    let mut v: Vec<(u16, &[u8])> = Vec::new();
    while !l.is_empty() {
        let g = l.u16()?;
        let k = l.vec16()?.rest();
        if v.iter().any(|&(x, _)| x == g) {
            return Err(Error::Alert(Alert::IllegalParameter));
        }
        v.push((g, k));
    }
    Ok(v)
}

/// The host name of a `server_name` extension, if it carries one.
pub(crate) fn server_name_of(data: &[u8]) -> Result<Option<&[u8]>> {
    let mut r = Reader::new(data);
    let mut l = r.vec16()?;
    r.finish()?;
    let mut name = None;
    while !l.is_empty() {
        let t = l.u8()?;
        let n = l.vec16()?.rest();
        if t == 0 && name.is_none() {
            name = Some(n);
        }
    }
    Ok(name)
}

/// The names of an ALPN extension.
pub(crate) fn alpn_list(data: &[u8]) -> Result<Vec<&[u8]>> {
    let mut r = Reader::new(data);
    let mut l = r.vec16()?;
    r.finish()?;
    let mut v = Vec::new();
    while !l.is_empty() {
        let p = l.vec8()?.rest();
        if p.is_empty() {
            return Err(Error::Alert(Alert::DecodeError));
        }
        v.push(p);
    }
    Ok(v)
}

/// A ServerHello body (RFC 9147 section 5.4): `legacy_version` {254,253}, an empty `legacy_session_id_echo`.
#[allow(clippy::too_many_arguments)] // one parameter per ServerHello field this crate can send
pub(crate) fn server_hello_body(
    random: &[u8; 32],
    suite: u16,
    share: Option<(u16, &[u8])>,
    hrr_group: Option<u16>,
    cookie: Option<&[u8]>,
    psk: Option<u16>,
    cert_with_psk: bool,
    cid: Option<&[u8]>,
    rrc: bool,
) -> Result<Vec<u8>> {
    let mut w = Writer::new();
    w.u16(LEGACY_VERSION);
    w.bytes(random);
    w.vec8(|_| Ok(()))?;
    w.u16(suite);
    w.u8(0);
    w.vec16(|w| {
        put_ext(w, ext::SUPPORTED_VERSIONS, |w| {
            w.u16(DTLS13_VERSION);
            Ok(())
        })?;
        if let Some((g, k)) = share {
            put_ext(w, ext::KEY_SHARE, |w| {
                w.u16(g);
                w.vec16(|w| {
                    w.bytes(k);
                    Ok(())
                })
            })?;
        }
        if let Some(g) = hrr_group {
            put_ext(w, ext::KEY_SHARE, |w| {
                w.u16(g);
                Ok(())
            })?;
        }
        if let Some(c) = cookie {
            put_ext(w, ext::COOKIE, |w| {
                w.vec16(|w| {
                    w.bytes(c);
                    Ok(())
                })
            })?;
        }
        if let Some(i) = psk {
            put_ext(w, ext::PRE_SHARED_KEY, |w| {
                w.u16(i);
                Ok(())
            })?;
        }
        if cert_with_psk {
            // RFC 9973 section 4.
            put_ext(w, ext::CERT_WITH_EXTERN_PSK, |_| Ok(()))?;
        }
        if let Some(c) = cid {
            put_ext(w, EXT_CONNECTION_ID, |w| {
                w.vec8(|w| {
                    w.bytes(c);
                    Ok(())
                })
            })?;
        }
        if rrc {
            put_ext(w, EXT_RRC, |_| Ok(()))?;
        }
        Ok(())
    })?;
    Ok(w.into_vec())
}

/// A Certificate body of the main handshake: empty request context, the chain with no entry extensions.
pub(crate) fn certificate_body(context: &[u8], chain: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut w = Writer::new();
    w.vec8(|w| {
        w.bytes(context);
        Ok(())
    })?;
    w.vec24(|w| {
        for c in chain {
            w.vec24(|w| {
                w.bytes(c);
                Ok(())
            })?;
            w.vec16(|_| Ok(()))?;
        }
        Ok(())
    })?;
    Ok(w.into_vec())
}

/// A KeyUpdate message body is one octet (RFC 9846 section 4.7.2).
pub(crate) fn parse_key_update(body: &[u8]) -> Result<bool> {
    match body {
        [0] => Ok(false),
        [1] => Ok(true),
        [_] => Err(Error::Alert(Alert::IllegalParameter)),
        _ => Err(Error::Alert(Alert::DecodeError)),
    }
}

/// A whole TLS handshake message for the transcript.
pub(crate) fn whole(typ: u8, body: &[u8]) -> Result<Vec<u8>> {
    frame(typ, body)
}

// ---------------------------------------------------------------------------------------------------------------
// The connection state shared by both roles.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Handshaking,
    Established,
    /// We sent `close_notify` and wait for the peer's.
    Closing,
    Closed,
    Dead,
}

#[allow(clippy::struct_excessive_bools)] // independent protocol flags
pub(crate) struct Conn {
    pub(crate) link: Link,
    pub(crate) phase: Phase,
    pub(crate) suite: Option<Tls13Suite>,
    pub(crate) events: VecDeque<Event>,
    pub(crate) client: bool,
    /// A CNSA 2.0 preset association (see [`crate::cnsa2`]).
    pub(crate) cnsa2: bool,
    /// The `exporter_secret`, until the association fails.
    pub(crate) exporter_secret: Option<Secret>,
    /// How the last return routability check ended, for the caller-side address rule.
    pub(crate) path_result: Option<PathOutcome>,
    pub(crate) tx_secret: Option<Secret>,
    pub(crate) rx_secret: Option<Secret>,
    /// The next sending secret, derived when a `KeyUpdate` was sent and used once it is acknowledged.
    pending_tx: Option<Secret>,
    /// An `update_requested` that arrived while our own `KeyUpdate` was unacknowledged.
    owed_update: bool,
    rx_epoch: u64,
    retire_rx_below: Option<u64>,
    /// Plaintext alerts are honoured only before any key exists (a client waiting for the ServerHello).
    pub(crate) plaintext_alerts: bool,
    early: VecDeque<Vec<u8>>,
    /// A fatal alert from the peer, returned by the call that read it.
    pub(crate) peer_alert: Option<Alert>,
    /// The main flight was acknowledged (explicitly or by the peer's response).
    pub(crate) main_done: bool,
    /// The fatal alert this side sent when it failed, repeated when the offending record arrives again.
    failed: Option<Alert>,
    repeats: u8,
    /// A client that keeps the tickets it receives (RFC 9846 section 4.7.1): what a ticket needs to become a PSK.
    pub(crate) ticket_ctx: Option<TicketCtx>,
    /// The tickets kept (at most [`MAX_KEPT_TICKETS`]).
    pub(crate) tickets: Vec<Ticket13>,
    /// A server that accepted early data: `(octets received, octets allowed)`.
    pub(crate) early_budget: Option<(u64, u64)>,
    /// The transcript through the client's Finished: the Handshake Context post-handshake authentication starts from.
    pub(crate) base_transcript: Option<crate::tls13_keys::Transcript>,
    /// A client that offered `post_handshake_auth`: what it answers a request with.
    pub(crate) pha_client: Option<crate::dtls13_auth::PhaClient>,
    /// The return routability check (RFC 9853), when both sides exchanged `rrc` (and so `connection_id`).
    pub(crate) rrc: Option<RrcState>,
    /// The negotiated Connection ID state (RFC 9146, RFC 9147 section 9), when `connection_id` was exchanged.
    pub(crate) cid: Option<CidState>,
    /// A server that asks for client certificates: the requests it has made and the responses under way.
    pub(crate) pha_server: Option<crate::dtls13_auth::PhaServer>,
}

/// Connection ID state of one association.
pub(crate) struct CidState {
    /// The connection ID this side receives with (possibly empty).
    pub(crate) own: Vec<u8>,
    /// The connection ID this side sends with now (possibly empty).
    pub(crate) peer: Vec<u8>,
    /// Spare connection IDs the peer supplied, in order.
    spare: VecDeque<Vec<u8>>,
    /// A `RequestConnectionId` of ours has not been answered.
    request_unfulfilled: bool,
    /// `RequestConnectionId` messages received.
    requests_seen: u32,
}

/// Return routability check state (RFC 9853) once `rrc` was negotiated.
pub(crate) struct RrcState {
    /// The check this side started and has not seen answered.
    challenge: Option<Challenge>,
    /// Datagrams for the NEW address (the basic check's `path_challenge`).
    pub(crate) probe_out: VecDeque<Vec<u8>>,
    /// Datagrams that go back to the source address of the datagram that elicited them (`path_response`, `path_drop`).
    pub(crate) reply_out: VecDeque<Vec<u8>>,
    /// Whether the path a `path_challenge` arrives on is the preferred one (section 5.2): `path_response`, else `path_drop`.
    pub(crate) prefer_current: bool,
    pub(crate) timer_ms: u64,
}

struct Challenge {
    cookie: [u8; 8],
    enhanced: bool,
    deadline: u64,
}

/// What turns a received `NewSessionTicket` into a [`Ticket13`].
pub(crate) struct TicketCtx {
    pub(crate) resumption_secret: Secret,
    pub(crate) alg: HashAlg,
    pub(crate) suite: u16,
    pub(crate) server_name: alloc::string::String,
    pub(crate) alpn: Option<Vec<u8>>,
}

/// How many received tickets one association keeps.
const MAX_KEPT_TICKETS: usize = 8;

/// How many times a fatal alert is sent again when a datagram arrives after the association failed (RFC 9147 section
/// 5.10 paragraph 1: a new alert for a repeated offending record, and an end to a peer that persists).
const MAX_ALERT_REPEATS: u8 = 4;

/// How many application data records that arrive before the peer's Finished are held (RFC 9147 section 5.8.1
/// paragraph 10: discard or buffer).
const EARLY_HOLD: usize = 16;

impl Conn {
    pub(crate) fn new(link: Link, client: bool) -> Self {
        Self {
            cnsa2: false,
            link,
            phase: Phase::Handshaking,
            suite: None,
            events: VecDeque::new(),
            client,
            exporter_secret: None,
            path_result: None,
            tx_secret: None,
            rx_secret: None,
            pending_tx: None,
            owed_update: false,
            rx_epoch: 0,
            retire_rx_below: None,
            plaintext_alerts: false,
            early: VecDeque::new(),
            peer_alert: None,
            main_done: false,
            failed: None,
            repeats: MAX_ALERT_REPEATS,
            ticket_ctx: None,
            tickets: Vec::new(),
            early_budget: None,
            rrc: None,
            cid: None,
            base_transcript: None,
            pha_client: None,
            pha_server: None,
        }
    }

    /// A datagram arrived after this side ended the association with a fatal alert: send the alert again, a few times.
    pub(crate) fn repeat_alert(&mut self) {
        if let Some(a) = self.failed {
            if self.repeats > 0 {
                self.repeats -= 1;
                self.link.send_alert(a, true);
            }
        }
    }

    pub(crate) fn alg(&self) -> Result<HashAlg> {
        self.suite
            .map(alg_of)
            .ok_or(Error::Invalid("suite not chosen"))
    }

    pub(crate) fn is_closed(&self) -> bool {
        matches!(self.phase, Phase::Closed | Phase::Dead)
    }

    /// Ends the association with a fatal alert for `e`; returns the error to hand to the caller.
    pub(crate) fn fail(&mut self, e: Error) -> Error {
        if !self.is_closed() {
            let a = alert_for(&e);
            self.link.send_alert(a, true);
            self.failed = Some(a);
        }
        self.phase = Phase::Dead;
        self.exporter_secret = None;
        self.link.clear();
        match e {
            Error::Alert(_) => e,
            other => other,
        }
    }

    /// Installs the application secrets: epoch 3 in both directions, and what `KeyUpdate` needs later.
    pub(crate) fn install_application(&mut self, tx: Secret, rx: Secret) -> Result<()> {
        let suite = self.suite.ok_or(Error::Invalid("suite not chosen"))?;
        self.link.install_tx(3, suite, tx.as_bytes())?;
        self.link.install_rx(3, suite, rx.as_bytes())?;
        self.tx_secret = Some(tx);
        self.rx_secret = Some(rx);
        self.rx_epoch = 3;
        Ok(())
    }

    /// The handshake is complete.
    pub(crate) fn establish(&mut self) {
        self.phase = Phase::Established;
        self.link.handshake_over = true;
        self.events.push_back(Event::HandshakeComplete);
        while let Some(d) = self.early.pop_front() {
            self.events.push_back(Event::ApplicationData(d));
        }
    }

    pub(crate) fn hold_early(&mut self, data: Vec<u8>) {
        if self.early.len() < EARLY_HOLD {
            self.early.push_back(data);
        }
    }

    /// Sends our `KeyUpdate` (RFC 9147 section 8): the new keys are used only after it is acknowledged.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` before the handshake is complete or while one of ours is unacknowledged;
    /// `Error::TooLong` when the epoch would pass 2^48-1.
    pub(crate) fn key_update(&mut self, now: u64, request_peer: bool) -> Result<()> {
        if self.phase != Phase::Established {
            return Err(Error::Invalid("KeyUpdate needs an established connection"));
        }
        if self.link.has_flight(Kind::KeyUpdate) || self.pending_tx.is_some() {
            return Err(Error::Invalid("a KeyUpdate is already unacknowledged"));
        }
        self.link.tx.next_epoch()?;
        let alg = self.alg()?;
        let cur = self
            .tx_secret
            .as_ref()
            .ok_or(Error::Invalid("no sending secret"))?;
        let next = next_traffic_secret(alg, cur.as_bytes())?;
        let epoch = self.link.active_tx;
        self.link.start_flight(
            Kind::KeyUpdate,
            alloc::vec![(HT_KEY_UPDATE, alloc::vec![u8::from(request_peer)], epoch)],
            now,
        )?;
        self.pending_tx = Some(next);
        Ok(())
    }

    /// Switches the sending keys once the `KeyUpdate` and every message before it is acknowledged (erratum 8047).
    fn try_switch_tx(&mut self, now: u64) -> Result<()> {
        if self.pending_tx.is_none()
            || self.link.has_flight(Kind::KeyUpdate)
            || self.link.has_flight(Kind::Ticket)
        {
            return Ok(());
        }
        let suite = self.suite.ok_or(Error::Invalid("suite not chosen"))?;
        let next = self
            .pending_tx
            .take()
            .ok_or(Error::Invalid("no pending secret"))?;
        let epoch = self.link.tx.next_epoch()?;
        self.link.install_tx(epoch, suite, next.as_bytes())?;
        self.link.active_tx = epoch;
        self.tx_secret = Some(next);
        self.events
            .push_back(Event::KeyUpdated { send_epoch: epoch });
        self.link.retire_tx_before_when_idle(epoch);
        if core::mem::take(&mut self.owed_update) {
            self.key_update(now, false)?;
        }
        Ok(())
    }

    /// Handles one item of a datagram that needs no engine knowledge: application data, alerts and (once the
    /// handshake is complete) post-handshake messages. Returns the handshake message the engine must handle while
    /// the handshake is still running.
    pub(crate) fn dispatch(&mut self, now: u64, item: Rx) -> Result<Option<(Message, u64)>> {
        match item {
            Rx::Data { data, epoch } => {
                if epoch == 1 {
                    // 0-RTT (RFC 9147 section 6.1): only a server that accepted early data has epoch 1 keys.
                    if let Some((got, max)) = self.early_budget.as_mut() {
                        *got += data.len() as u64;
                        if *got > *max {
                            // RFC 9846 section 4.7.1: more than `max_early_data_size` is unexpected_message.
                            return Err(Error::Alert(Alert::UnexpectedMessage));
                        }
                        self.events.push_back(Event::EarlyData(data));
                    }
                    return Ok(None);
                }
                match self.phase {
                    Phase::Established => self.events.push_back(Event::ApplicationData(data)),
                    Phase::Handshaking => self.hold_early(data),
                    _ => {}
                }
                Ok(None)
            }
            Rx::Rrc { data } => {
                if self.phase == Phase::Established {
                    self.on_rrc(&data)?;
                }
                Ok(None)
            }
            Rx::Alert {
                data,
                protected,
                epoch,
                seq,
            } => {
                self.on_alert(&data, protected, epoch, seq);
                Ok(None)
            }
            Rx::Handshake { msg, epoch } => {
                if self.phase == Phase::Handshaking {
                    Ok(Some((msg, epoch)))
                } else if self.phase == Phase::Established {
                    self.on_post_handshake(now, &msg, epoch)?;
                    Ok(None)
                } else {
                    Ok(None)
                }
            }
        }
    }

    /// Bookkeeping after any datagram: epochs, the ACK, `KeyUpdate` completion, the limits.
    pub(crate) fn after_receive(&mut self, now: u64) -> Result<()> {
        if let Some(below) = self.retire_rx_below {
            if self.link.rx_seen >= below {
                self.link.rx.retire_epochs_before(below);
                self.retire_rx_below = None;
            }
        }
        while let Some((kind, _)) = self.link.take_completed() {
            if kind == Kind::Main {
                self.main_done = true;
            }
        }
        self.try_switch_tx(now)?;
        if self.phase == Phase::Established
            && !self.link.has_flight(Kind::KeyUpdate)
            && self.pending_tx.is_none()
            && self.link.rx.forgery_status(self.rx_epoch)
                == Some(crate::dtls13::ForgeryStatus::KeyUpdateAdvised)
        {
            self.key_update(now, true)?;
        }
        self.link.maybe_retire();
        self.link.finish_receive(now)
    }

    fn on_alert(&mut self, data: &[u8], protected: bool, epoch: u64, seq: u64) {
        if !protected && !self.plaintext_alerts {
            return;
        }
        let &[_, desc] = data else {
            return;
        };
        let a = Alert::from_u8(desc);
        if a.is_closure() && protected {
            self.link.note_closure(epoch, seq);
            if self.phase == Phase::Established {
                // Answer, then the association is over (RFC 9846 section 6.1).
                self.link.send_alert(Alert::CloseNotify, false);
            }
            self.phase = Phase::Closed;
            self.link.clear();
            self.events.push_back(Event::Closed);
            return;
        }
        if a.is_closure() {
            return;
        }
        // Every other alert is fatal in TLS 1.3 whatever its level.
        self.link.note_closure(epoch, seq);
        self.phase = Phase::Dead;
        self.exporter_secret = None;
        self.link.clear();
        self.events.push_back(Event::Alert(a));
        self.peer_alert = Some(a);
    }

    /// `rrc` was exchanged: the check is available (RFC 9853 section 3).
    pub(crate) fn enable_rrc(&mut self, timer_ms: u64) {
        self.rrc = Some(RrcState {
            challenge: None,
            probe_out: VecDeque::new(),
            reply_out: VecDeque::new(),
            prefer_current: true,
            timer_ms,
        });
    }

    /// Starts a return routability check with `cookie`, fresh random octets (RFC 9853 section 4 paragraph 3 and section 8
    /// paragraph 2). A basic check's `path_challenge` waits in `probe_out` for the new address, an enhanced one's goes out
    /// on the current path with everything else.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when `rrc` was not negotiated, the handshake is not complete or a check is already under way (the
    /// algorithms do not nest, section 5 paragraph 5).
    pub(crate) fn rrc_begin(&mut self, now: u64, cookie: [u8; 8], enhanced: bool) -> Result<()> {
        if self.phase != Phase::Established {
            return Err(Error::Invalid("the handshake is not complete"));
        }
        let Some(r) = self.rrc.as_mut() else {
            return Err(Error::Invalid("rrc was not negotiated"));
        };
        if r.challenge.is_some() {
            return Err(Error::Invalid("a return routability check is under way"));
        }
        let mut m = alloc::vec![RRC_PATH_CHALLENGE];
        m.extend_from_slice(&cookie);
        self.link.touch(now);
        let dg = self.link.seal_rrc(&m)?;
        let deadline = now.saturating_add(r.timer_ms);
        r.challenge = Some(Challenge {
            cookie,
            enhanced,
            deadline,
        });
        if enhanced {
            self.link.push_out(dg);
        } else {
            r.probe_out.push_back(dg);
        }
        Ok(())
    }

    /// The time the check in progress gives up, if one is.
    pub(crate) fn rrc_deadline(&self) -> Option<u64> {
        self.rrc.as_ref()?.challenge.as_ref().map(|c| c.deadline)
    }

    /// Ends a check whose timer ran out (RFC 9853 section 5.1 step 5, 5.2 step 5).
    pub(crate) fn rrc_timeout(&mut self, now: u64) {
        let Some(r) = self.rrc.as_mut() else {
            return;
        };
        if r.challenge.as_ref().is_some_and(|c| now >= c.deadline) {
            r.challenge = None;
            self.path_result = Some(PathOutcome::TimedOut);
            self.events
                .push_back(Event::PathValidation(PathOutcome::TimedOut));
        }
    }

    /// One `return_routability_check` message (RFC 9853 section 4): the three types are understood, an unknown type is
    /// ignored (paragraph 6), a known one of the wrong length is `decode_error`, and a record is ignored when `rrc` was not
    /// negotiated ("MUST NOT use RRC unless both sides exchanged `rrc`", section 3).
    fn on_rrc(&mut self, data: &[u8]) -> Result<()> {
        let Some(r) = self.rrc.as_mut() else {
            return Ok(());
        };
        let Some((&typ, rest)) = data.split_first() else {
            return Err(Error::Alert(Alert::DecodeError));
        };
        if !matches!(typ, RRC_PATH_CHALLENGE | RRC_PATH_RESPONSE | RRC_PATH_DROP) {
            return Ok(());
        }
        let cookie: [u8; 8] = rest
            .try_into()
            .map_err(|_| Error::Alert(Alert::DecodeError))?;
        #[allow(clippy::single_match_else)]
        // the two arms are the two roles: responder and initiator
        match typ {
            RRC_PATH_CHALLENGE => {
                // Exactly one answer, at once, to the address the challenge came from (section 5.4).
                let answer = if r.prefer_current {
                    RRC_PATH_RESPONSE
                } else {
                    RRC_PATH_DROP
                };
                let mut m = alloc::vec![answer];
                m.extend_from_slice(&cookie);
                let dg = self.link.seal_rrc(&m)?;
                if let Some(r) = self.rrc.as_mut() {
                    r.reply_out.push_back(dg);
                }
            }
            _ => {
                // An answer: valid only when it carries the cookie of the check under way (section 5.4).
                let Some((expected, enhanced)) =
                    r.challenge.as_ref().map(|c| (c.cookie, c.enhanced))
                else {
                    return Ok(());
                };
                if !ct::eq(&expected, &cookie) {
                    return Ok(());
                }
                let outcome = match (typ, enhanced) {
                    (RRC_PATH_RESPONSE, false) => PathOutcome::Validated,
                    (RRC_PATH_RESPONSE, true) => PathOutcome::KeepOldPath,
                    (_, true) => PathOutcome::OldPathDropped,
                    // A path_drop answers an enhanced check only: to a basic one it is not valid and is discarded.
                    (_, false) => return Ok(()),
                };
                r.challenge = None;
                self.path_result = Some(outcome);
                self.events.push_back(Event::PathValidation(outcome));
            }
        }
        Ok(())
    }

    /// Applies the negotiated connection IDs (RFC 9146 section 3): `own` is what this side receives with, `peer` what it
    /// sends with; either may be empty, which means no connection ID in that direction.
    pub(crate) fn negotiate_cid(&mut self, own: Vec<u8>, peer: Vec<u8>) -> Result<()> {
        self.link.rx.set_connection_id(&own)?;
        self.link.tx.set_connection_id(&peer)?;
        self.cid = Some(CidState {
            own,
            peer,
            spare: VecDeque::new(),
            request_unfulfilled: false,
            requests_seen: 0,
        });
        Ok(())
    }

    /// Sends `NewConnectionId` with `cids` (RFC 9147 section 9): the receiver is to send with one of them (`immediate`) or
    /// keep them spare. They must have the length of this side's own connection ID, which is how the record parser knows
    /// where one ends; they are accepted from now on.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when no connection ID was negotiated or this side receives with an empty one (section 9 paragraph
    /// 5), while an earlier `NewConnectionId` is unacknowledged (paragraph 4), or for a connection ID of another length.
    pub(crate) fn send_new_cids(
        &mut self,
        now: u64,
        cids: &[Vec<u8>],
        immediate: bool,
    ) -> Result<()> {
        let state = self
            .cid
            .as_ref()
            .filter(|s| !s.own.is_empty())
            .ok_or(Error::Invalid(
                "no connection id was negotiated for receiving",
            ))?;
        if self.phase != Phase::Established {
            return Err(Error::Invalid("the handshake is not complete"));
        }
        if self.link.has_flight(Kind::NewCid) {
            return Err(Error::Invalid(
                "a NewConnectionId is already unacknowledged",
            ));
        }
        if cids.is_empty() && immediate {
            return Err(Error::Invalid("cid_immediate without a connection id"));
        }
        if cids.iter().any(|c| c.len() != state.own.len()) {
            return Err(Error::Invalid(
                "connection ids are as long as this side's own",
            ));
        }
        let mut w = Writer::new();
        w.vec16(|w| {
            for c in cids {
                w.vec8(|w| {
                    w.bytes(c);
                    Ok(())
                })?;
            }
            Ok(())
        })?;
        w.u8(u8::from(!immediate));
        for c in cids {
            self.link.rx.add_connection_id(c)?;
        }
        let epoch = self.link.active_tx;
        self.link.start_flight(
            Kind::NewCid,
            alloc::vec![(HT_NEW_CONNECTION_ID, w.into_vec(), epoch)],
            now,
        )?;
        Ok(())
    }

    /// Sends `RequestConnectionId` for `num_cids` connection IDs (section 9 paragraph 9).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when no connection ID was negotiated or this side sends with an empty one (paragraph 5), while an
    /// earlier request is unanswered or unacknowledged.
    pub(crate) fn request_cids(&mut self, now: u64, num_cids: u8) -> Result<()> {
        let state = self
            .cid
            .as_mut()
            .filter(|s| !s.peer.is_empty())
            .ok_or(Error::Invalid("no connection id is sent with"))?;
        if self.phase != Phase::Established {
            return Err(Error::Invalid("the handshake is not complete"));
        }
        if state.request_unfulfilled || self.link.has_flight(Kind::RequestCid) {
            return Err(Error::Invalid("an earlier request is unfulfilled"));
        }
        state.request_unfulfilled = true;
        let epoch = self.link.active_tx;
        self.link.start_flight(
            Kind::RequestCid,
            alloc::vec![(HT_REQUEST_CONNECTION_ID, alloc::vec![num_cids], epoch)],
            now,
        )?;
        Ok(())
    }

    /// Sends with the next spare connection ID the peer supplied (a new path, section 9 paragraph 6). Returns false when
    /// there is none.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when no connection ID was negotiated.
    pub(crate) fn use_spare_cid(&mut self) -> Result<bool> {
        let state = self
            .cid
            .as_mut()
            .ok_or(Error::Invalid("no connection id was negotiated"))?;
        let Some(next) = state.spare.pop_front() else {
            return Ok(false);
        };
        self.link.tx.set_connection_id(&next)?;
        state.peer = next;
        Ok(true)
    }

    fn on_new_cid(&mut self, msg: &Message) -> Result<()> {
        let unexpected = Error::Alert(Alert::UnexpectedMessage);
        // The peer must not send it when it receives with an empty connection ID, which is the one this side sends with.
        let state = self
            .cid
            .as_mut()
            .filter(|s| !s.peer.is_empty())
            .ok_or(unexpected)?;
        let mut r = Reader::new(&msg.body);
        let mut list = r.vec16()?;
        let usage = r.u8()?;
        r.finish()?;
        if usage > 1 {
            return Err(Error::Alert(Alert::IllegalParameter));
        }
        let mut cids = Vec::new();
        while !list.is_empty() {
            let c = list.vec8()?.rest();
            if c.is_empty() {
                return Err(Error::Alert(Alert::IllegalParameter));
            }
            cids.push(c.to_vec());
        }
        if usage == 0 {
            let first = cids.first().ok_or(Error::Alert(Alert::IllegalParameter))?;
            self.link.tx.set_connection_id(first)?;
            state.peer.clone_from(first);
            for c in cids.iter().skip(1) {
                if state.spare.len() < MAX_SPARE_CIDS {
                    state.spare.push_back(c.clone());
                }
            }
        } else {
            for c in &cids {
                if state.spare.len() < MAX_SPARE_CIDS {
                    state.spare.push_back(c.clone());
                }
            }
            state.request_unfulfilled = false;
        }
        self.events.push_back(Event::NewConnectionIds {
            cids,
            immediate: usage == 0,
        });
        Ok(())
    }

    fn on_request_cid(&mut self, msg: &Message) -> Result<()> {
        let unexpected = Error::Alert(Alert::UnexpectedMessage);
        // The peer must not request while sending an empty connection ID, which is the one this side receives with.
        let state = self
            .cid
            .as_mut()
            .filter(|s| !s.own.is_empty())
            .ok_or(unexpected)?;
        let [num_cids] = msg.body.as_slice() else {
            return Err(Error::Alert(Alert::DecodeError));
        };
        state.requests_seen += 1;
        if state.requests_seen > MAX_CID_REQUESTS {
            return Err(Error::Alert(Alert::TOO_MANY_CIDS_REQUESTED));
        }
        self.events.push_back(Event::ConnectionIdsRequested {
            num_cids: *num_cids,
        });
        Ok(())
    }

    /// A CertificateRequest after the handshake (RFC 9846 section 4.7.2): the client answers with Certificate,
    /// CertificateVerify (when a credential fits) and Finished as one flight, or `unexpected_message` when it did not
    /// offer `post_handshake_auth`.
    fn on_pha_request(&mut self, now: u64, msg: &Message) -> Result<()> {
        let unexpected = Error::Alert(Alert::UnexpectedMessage);
        let alg = self.alg()?;
        let base = self.base_transcript.clone().ok_or(unexpected)?;
        let secret = self
            .tx_secret
            .as_ref()
            .ok_or(Error::Invalid("no sending secret"))?
            .clone();
        let pha = self.pha_client.as_mut().ok_or(unexpected)?;
        let messages = pha.respond(msg, base, alg, secret.as_bytes())?;
        let epoch = self.link.active_tx;
        self.link.start_flight(
            Kind::Auth,
            messages.into_iter().map(|(t, b)| (t, b, epoch)).collect(),
            now,
        )?;
        Ok(())
    }

    /// One message of a client's response to a post-handshake CertificateRequest (server).
    fn on_pha_response(&mut self, now: u64, msg: &Message) -> Result<()> {
        let alg = self.alg()?;
        let secret = self
            .rx_secret
            .as_ref()
            .ok_or(Error::Invalid("no receiving secret"))?
            .clone();
        let pha = self
            .pha_server
            .as_mut()
            .ok_or(Error::Alert(Alert::UnexpectedMessage))?;
        let (outcome, began) = pha.on_message(msg, alg, secret.as_bytes())?;
        if let Some(seq) = began {
            // The response is the implicit acknowledgement of the request's flight (RFC 9147 section 7.1).
            self.link.implicit_ack_seq(seq, now);
        }
        match outcome {
            crate::dtls13_auth::Outcome::More => {}
            crate::dtls13_auth::Outcome::Declined => {
                self.events.push_back(Event::PostHandshakeAuth {
                    certificates: Vec::new(),
                    scheme: None,
                });
            }
            crate::dtls13_auth::Outcome::Authenticated(certificates, scheme) => {
                self.events.push_back(Event::PostHandshakeAuth {
                    certificates,
                    scheme: Some(scheme),
                });
            }
        }
        Ok(())
    }

    fn on_post_handshake(&mut self, now: u64, msg: &Message, epoch: u64) -> Result<()> {
        if epoch < 3 {
            return Err(Error::Alert(Alert::UnexpectedMessage));
        }
        // RFC 9846 section 4.7.2: the messages of one response appear consecutively, nothing else between them.
        if self
            .pha_server
            .as_ref()
            .is_some_and(crate::dtls13_auth::PhaServer::in_progress)
            && !matches!(msg.msg_type, HT_CERTIFICATE_VERIFY | HT_FINISHED)
        {
            return Err(Error::Alert(Alert::UnexpectedMessage));
        }
        match msg.msg_type {
            HT_NEW_CONNECTION_ID => self.on_new_cid(msg),
            HT_REQUEST_CONNECTION_ID => self.on_request_cid(msg),
            HT_CERTIFICATE_REQUEST if self.client => self.on_pha_request(now, msg),
            HT_CERTIFICATE | HT_CERTIFICATE_VERIFY | HT_FINISHED if !self.client => {
                self.on_pha_response(now, msg)
            }
            HT_KEY_UPDATE => {
                let request = parse_key_update(&msg.body)?;
                let alg = self.alg()?;
                let cur = self
                    .rx_secret
                    .as_ref()
                    .ok_or(Error::Invalid("no receiving secret"))?;
                let next = next_traffic_secret(alg, cur.as_bytes())?;
                let suite = self.suite.ok_or(Error::Invalid("suite"))?;
                let e = self.link.rx.next_epoch()?;
                self.link.install_rx(e, suite, next.as_bytes())?;
                self.rx_secret = Some(next);
                self.rx_epoch = e;
                self.retire_rx_below = Some(e);
                if request {
                    // Section 8 paragraph 6: past the epoch limit, ignore the request.
                    if self.link.tx.next_epoch().is_ok() {
                        if self.link.has_flight(Kind::KeyUpdate) || self.pending_tx.is_some() {
                            self.owed_update = true;
                        } else {
                            self.key_update(now, false)?;
                        }
                    }
                }
                Ok(())
            }
            HT_NEW_SESSION_TICKET if self.client => {
                tls13_msg::check_new_session_ticket(&msg.body)?;
                // CNSA 2.0 (`draft-becker-cnsa2-tls-profile-07` section 12): neither side includes `early_data`.
                if self.cnsa2
                    && crate::resume::NewSessionTicket::decode_with_early_data(&msg.body)?
                        .1
                        .is_some()
                {
                    return Err(Error::Alert(Alert::IllegalParameter));
                }
                let mut r = Reader::new(&msg.body);
                let lifetime = r.u32()?;
                let age_add = r.u32()?;
                let nonce = r.vec8()?.rest().to_vec();
                let ticket = r.vec16()?.rest().to_vec();
                self.keep_ticket(now, &msg.body)?;
                self.events
                    .push_back(Event::NewSessionTicket(SessionTicket {
                        lifetime,
                        age_add,
                        nonce,
                        ticket,
                    }));
                Ok(())
            }
            _ => Err(Error::Alert(Alert::UnexpectedMessage)),
        }
    }

    /// Turns a received `NewSessionTicket` into a resumable ticket when the caller asked to keep them.
    fn keep_ticket(&mut self, now: u64, body: &[u8]) -> Result<()> {
        let Some(ctx) = &self.ticket_ctx else {
            return Ok(());
        };
        let (nst, max_early) = crate::resume::NewSessionTicket::decode_with_early_data(body)?;
        if nst.lifetime == 0 {
            return Ok(());
        }
        let psk = crate::dtls13_psk::resumption_psk(
            ctx.alg,
            ctx.resumption_secret.as_bytes(),
            &nst.nonce,
        )?;
        let mut t = Ticket13::from_parts(
            &nst.ticket,
            psk.as_bytes(),
            nst.lifetime,
            nst.age_add,
            now,
            ctx.suite,
            crate::dtls13_psk::kdf(ctx.alg),
            &ctx.server_name,
        )?;
        if let Some(max) = max_early {
            t = t.with_early_data(max, ctx.alpn.clone());
        }
        if self.cnsa2 {
            t.mark_cnsa2(crate::resume::Transport::Dtls);
        }
        if self.tickets.len() >= MAX_KEPT_TICKETS {
            self.tickets.remove(0);
        }
        self.tickets.push(t);
        Ok(())
    }

    pub(crate) fn send_application_data(&mut self, now: u64, data: &[u8]) -> Result<()> {
        if self.phase != Phase::Established {
            return Err(Error::Invalid(
                "application data before the handshake is complete",
            ));
        }
        if self.link.tx.needs_key_update(self.link.active_tx)
            && !self.link.has_flight(Kind::KeyUpdate)
            && self.pending_tx.is_none()
        {
            self.key_update(now, false)?;
        }
        self.link.touch(now);
        self.link.send_app(data)
    }

    /// The keying material exporter (RFC 9846 section 7.5 under the `dtls13` labels, RFC 9147 section 5.9), once the
    /// handshake is complete.
    pub(crate) fn export_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> Result<Vec<u8>> {
        let secret = self
            .exporter_secret
            .as_ref()
            .filter(|_| self.link.handshake_over && self.phase != Phase::Dead)
            .ok_or(Error::Invalid("the handshake is not complete"))?;
        match self.alg()? {
            HashAlg::Sha256 => Tls13Exporter::<Sha256>::new_dtls13(secret.as_bytes())?
                .export(label, context, length),
            HashAlg::Sha384 => Tls13Exporter::<Sha384>::new_dtls13(secret.as_bytes())?
                .export(label, context, length),
        }
    }

    pub(crate) fn close(&mut self) -> Result<()> {
        if matches!(self.phase, Phase::Closing | Phase::Closed | Phase::Dead) {
            return Err(Error::Invalid("connection is closed"));
        }
        self.link.send_alert(Alert::CloseNotify, false);
        self.link.clear();
        self.phase = Phase::Closing;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dtls_frag::Limits;
    use crate::dtls13::MAX_SENDER_EPOCH;
    use crate::dtls13_flight::LinkConfig;

    fn established() -> Conn {
        let link = Link::new(LinkConfig {
            pmtu: 1200,
            min_pmtu: 512,
            timer: crate::dtls_timer::Config::default(),
            reassembly: Limits::default(),
        })
        .unwrap();
        let mut c = Conn::new(link, true);
        c.suite = Some(Tls13Suite::Aes128GcmSha256);
        c.install_application(Secret::from_slice(&[1; 32]), Secret::from_slice(&[2; 32]))
            .unwrap();
        c.phase = Phase::Established;
        c.link.handshake_over = true;
        c.link.active_tx = 3;
        c
    }

    /// RFC 9147 section 8 paragraph 6 (and erratum 8050): a sender never lets its epoch pass 2^48-1, and ignores
    /// `update_requested` rather than send a `KeyUpdate` that would; the receiving side does not enforce the limit.
    #[test]
    fn a_key_update_at_the_epoch_limit_is_refused_and_update_requested_ignored() {
        let suite = Tls13Suite::Aes128GcmSha256;
        // At the last epoch: no KeyUpdate of ours, and a received update_requested is ignored.
        let mut c = established();
        c.link
            .install_tx(MAX_SENDER_EPOCH, suite, &[3; 32])
            .unwrap();
        c.link.active_tx = MAX_SENDER_EPOCH;
        assert!(matches!(c.key_update(0, false), Err(Error::TooLong(_))));
        assert!(!c.link.has_flight(Kind::KeyUpdate));
        let ku = Message {
            msg_type: HT_KEY_UPDATE,
            message_seq: 0,
            body: alloc::vec![1],
        };
        c.on_post_handshake(0, &ku, 3).unwrap();
        assert!(
            !c.link.has_flight(Kind::KeyUpdate),
            "update_requested ignored"
        );
        assert_eq!(c.rx_epoch, 4, "the receive side still follows the peer");
        // One epoch below the limit: allowed, and update_requested is honoured.
        let mut c = established();
        c.link
            .install_tx(MAX_SENDER_EPOCH - 1, suite, &[3; 32])
            .unwrap();
        c.link.active_tx = MAX_SENDER_EPOCH - 1;
        c.on_post_handshake(0, &ku, 3).unwrap();
        assert!(c.link.has_flight(Kind::KeyUpdate));
    }

    /// A CNSA 2.0 preset client aborts a `NewSessionTicket` that carries `early_data`
    /// (`draft-becker-cnsa2-tls-profile-07` section 12). The preset lists no PSK mode, so a conforming server sends it no
    /// ticket at all: this is the answer to one that does.
    #[test]
    fn a_cnsa2_client_aborts_a_ticket_that_offers_early_data() {
        // lifetime 100, age_add 0, a one-octet nonce and ticket, early_data with max_early_data_size 1.
        let ticket = msg(
            HT_NEW_SESSION_TICKET,
            &[
                0, 0, 0, 100, 0, 0, 0, 0, 1, 0, 0, 1, 7, 0, 8, 0, 42, 0, 4, 0, 0, 0, 1,
            ],
        );
        let mut c = established();
        c.on_post_handshake(0, &ticket, 3).unwrap();
        let mut c = established();
        c.cnsa2 = true;
        assert_eq!(
            c.on_post_handshake(0, &ticket, 3),
            Err(Error::Alert(Alert::IllegalParameter))
        );
    }

    fn cid_conn(own: &[u8], peer: &[u8]) -> Conn {
        let mut c = established();
        c.client = false;
        c.negotiate_cid(own.to_vec(), peer.to_vec()).unwrap();
        c
    }

    fn msg(t: u8, body: &[u8]) -> Message {
        Message {
            msg_type: t,
            message_seq: 0,
            body: body.to_vec(),
        }
    }

    /// RFC 9147 section 9 paragraphs 3 to 10: who may send and receive `NewConnectionId` and `RequestConnectionId`, and
    /// what a violation costs (`unexpected_message`).
    #[test]
    fn connection_id_messages_follow_the_negotiated_directions() {
        let unexpected = Err(Error::Alert(Alert::UnexpectedMessage));
        let new_cid = |usage: u8, cids: &[&[u8]]| {
            let mut w = Writer::new();
            w.vec16(|w| {
                for c in cids {
                    w.vec8(|w| {
                        w.bytes(c);
                        Ok(())
                    })?;
                }
                Ok(())
            })
            .unwrap();
            w.u8(usage);
            msg(HT_NEW_CONNECTION_ID, w.as_slice())
        };
        // Nothing negotiated: both are unexpected_message (paragraph 10).
        let mut c = established();
        assert_eq!(c.on_post_handshake(0, &new_cid(1, &[&[1]]), 3), unexpected);
        assert_eq!(
            c.on_post_handshake(0, &msg(HT_REQUEST_CONNECTION_ID, &[1]), 3),
            unexpected
        );
        // This side sends with an empty ID (the peer receives with none): a NewConnectionId from the peer breaks paragraph 5.
        let mut c = cid_conn(&[1, 2], &[]);
        assert_eq!(
            c.on_post_handshake(0, &new_cid(1, &[&[1, 1]]), 3),
            unexpected
        );
        c.on_post_handshake(0, &msg(HT_REQUEST_CONNECTION_ID, &[2]), 3)
            .unwrap();
        // This side receives with an empty ID: a RequestConnectionId from the peer breaks paragraph 5.
        let mut c = cid_conn(&[], &[3, 3]);
        assert_eq!(
            c.on_post_handshake(0, &msg(HT_REQUEST_CONNECTION_ID, &[2]), 3),
            unexpected
        );
        c.on_post_handshake(0, &new_cid(1, &[&[4, 4]]), 3).unwrap();
        assert!(
            c.send_new_cids(0, &[alloc::vec![1]], false).is_err(),
            "no NewConnectionId when receiving with an empty ID"
        );
        let mut c = cid_conn(&[1, 2], &[]);
        assert!(
            c.request_cids(0, 1).is_err(),
            "no RequestConnectionId when sending an empty ID"
        );
        // Malformed or odd bodies of an acceptable peer.
        let mut c = cid_conn(&[1, 2], &[3, 3]);
        assert_eq!(
            c.on_post_handshake(0, &new_cid(2, &[&[4, 4]]), 3),
            Err(Error::Alert(Alert::IllegalParameter)),
            "a usage that is not cid_immediate or cid_spare"
        );
        assert_eq!(
            c.on_post_handshake(0, &new_cid(0, &[]), 3),
            Err(Error::Alert(Alert::IllegalParameter)),
            "cid_immediate names a connection ID to use"
        );
        assert_eq!(
            c.on_post_handshake(0, &new_cid(1, &[&[]]), 3),
            Err(Error::Alert(Alert::IllegalParameter)),
            "an empty entry"
        );
        assert_eq!(
            c.on_post_handshake(0, &msg(HT_REQUEST_CONNECTION_ID, &[1, 2]), 3),
            Err(Error::Alert(Alert::DecodeError))
        );
        // Spare connection IDs beyond what is kept are discarded (paragraph 4), the first spare is the first used.
        let mut c = cid_conn(&[1, 2], &[3, 3]);
        let many: Vec<[u8; 2]> = (0..40u8).map(|i| [i, 9]).collect();
        let refs: Vec<&[u8]> = many.iter().map(<[u8; 2]>::as_slice).collect();
        c.on_post_handshake(0, &new_cid(1, &refs), 3).unwrap();
        for i in 0..MAX_SPARE_CIDS {
            assert!(c.use_spare_cid().unwrap());
            assert_eq!(c.cid.as_ref().unwrap().peer, [u8::try_from(i).unwrap(), 9]);
        }
        assert!(!c.use_spare_cid().unwrap());
        // The seventeenth request ends with too_many_cids_requested (alert 52).
        let mut c = cid_conn(&[1, 2], &[3, 3]);
        for _ in 0..MAX_CID_REQUESTS {
            c.on_post_handshake(0, &msg(HT_REQUEST_CONNECTION_ID, &[1]), 3)
                .unwrap();
        }
        assert_eq!(
            c.on_post_handshake(0, &msg(HT_REQUEST_CONNECTION_ID, &[1]), 3),
            Err(Error::Alert(Alert::TOO_MANY_CIDS_REQUESTED))
        );
        assert_eq!(Alert::TOO_MANY_CIDS_REQUESTED.to_u8(), 52);
    }

    /// RFC 9846 section 4.7.2: the messages of one post-handshake response appear consecutively, so a KeyUpdate in the
    /// middle of one is `unexpected_message`; a CertificateRequest at a server and a response at a client are refused.
    #[test]
    fn nothing_may_come_between_the_messages_of_a_response() {
        use crate::auth::{Authenticator, ClientAuthConfig, ServerAuth, Verdict};
        use crate::dtls13_auth::{PhaServer, ServerAuthState};
        struct Judge;
        impl Authenticator for Judge {
            fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
                Verdict::Reject(Alert::InternalError)
            }
        }
        let mut c = established();
        c.client = false;
        let mut pha = PhaServer::new(ServerAuthState {
            config: ClientAuthConfig::required(),
            auth: alloc::boxed::Box::new(Judge),
            server_name: None,
        });
        let mut th = crate::tls13_keys::Transcript::new(HashAlg::Sha256);
        th.update(b"context");
        pha.add_request(b"ctx", th, b"request", 0).unwrap();
        c.pha_server = Some(pha);
        c.base_transcript = Some(crate::tls13_keys::Transcript::new(HashAlg::Sha256));
        // The Certificate of a response: empty context length byte, the context, an empty list... one entry.
        let mut body = alloc::vec![3u8];
        body.extend_from_slice(b"ctx");
        body.extend_from_slice(&[0, 0, 6, 0, 0, 1, 7, 0, 0]);
        let cert = Message {
            msg_type: HT_CERTIFICATE,
            message_seq: 0,
            body,
        };
        c.on_post_handshake(0, &cert, 3).unwrap();
        let ku = Message {
            msg_type: HT_KEY_UPDATE,
            message_seq: 1,
            body: alloc::vec![0],
        };
        assert_eq!(
            c.on_post_handshake(0, &ku, 3),
            Err(Error::Alert(Alert::UnexpectedMessage))
        );
        // A client with no `post_handshake_auth` takes a CertificateRequest as unexpected_message, and a server takes
        // no CertificateRequest at all.
        let req = Message {
            msg_type: HT_CERTIFICATE_REQUEST,
            message_seq: 2,
            body: alloc::vec![0, 0, 0],
        };
        let mut client = established();
        client.base_transcript = Some(crate::tls13_keys::Transcript::new(HashAlg::Sha256));
        assert_eq!(
            client.on_post_handshake(0, &req, 3),
            Err(Error::Alert(Alert::UnexpectedMessage))
        );
        let mut server = established();
        server.client = false;
        assert_eq!(
            server.on_post_handshake(0, &req, 3),
            Err(Error::Alert(Alert::UnexpectedMessage))
        );
    }

    /// RFC 9147 section 4.5.3 paragraph 1: a key update is started before the AEAD usage limit is reached.
    #[test]
    fn the_engine_starts_a_key_update_near_the_usage_limit() {
        let mut c = established();
        c.link
            .tx
            .fast_forward_sequence(3, 23_726_566 - 100)
            .unwrap();
        assert!(!c.link.has_flight(Kind::KeyUpdate));
        c.send_application_data(0, b"x").unwrap();
        assert!(
            c.link.has_flight(Kind::KeyUpdate),
            "the KeyUpdate goes out with the data"
        );
        let mut early = established();
        early.send_application_data(0, b"x").unwrap();
        assert!(
            !early.link.has_flight(Kind::KeyUpdate),
            "not before it is due"
        );
    }
}
