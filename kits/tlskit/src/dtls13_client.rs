//! The DTLS 1.3 client handshake engine (RFC 9147), sans I/O.
//!
//! It mirrors [`crate::dtls::Client`]: the caller owns the socket and the clock and passes the time with every call.
//!
//! - [`Client::handle_datagram`] takes exactly one received datagram. Invalid records are dropped silently (RFC 9147
//!   section 4.5.2); an `Err` is fatal and the alert, if one is due, is already queued.
//! - [`Client::poll_transmit`] yields the datagrams to send, each at most [`Config::pmtu`] octets.
//! - [`Client::next_deadline`] says when [`Client::handle_timeout`] must be called: it retransmits flights with the
//!   back-off of section 5.8.2 and sends a delayed `ACK` (section 7.1).
//! - [`Client::poll_event`] yields the [`Event`]s; [`Client::send_application_data`] sends one record.
//!
//! # What is built
//!
//! The full 1-RTT handshake of RFC 9147 sections 5 and 5.7 with a certificate the caller's [`Authenticator`] judges:
//! the ClientHello of section 5.3 (`legacy_version` {254,253}, `supported_versions` 0xfefc, empty `legacy_cookie`), the
//! cookie exchange through a HelloRetryRequest (section 5.1), the flights, `ACK`s and retransmission (sections 5.8 and
//! 7), the epochs 2 and 3, `KeyUpdate` (section 8), `NewSessionTicket` delivery and alerts (section 5.10).
//!
//! Beyond that, each opt-in: pre-shared keys, resumption from the tickets of [`Client::take_tickets`] and 0-RTT early data
//! ([`crate::dtls13_psk`]), client certificates and post-handshake authentication ([`Client::set_client_credentials`]), the
//! Connection ID ([`Config::connection_id`]) and the return routability check of RFC 9853 ([`Config::rrc`]); the
//! dual-stack client is [`crate::dtls_dual`]. The keying material exporter is [`Client::export_keying_material`]; the
//! rule for a peer whose address changes is [`crate::dtls13_assoc::PeerAddress`]. `docs/notes/dtls13-handshake.md` is
//! the reading record of the handshake and `docs/notes/dtls13-rest.md` of the rest.

#![allow(clippy::doc_markdown)] // protocol message names such as ClientHello are not code
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use crate::auth::{
    Authenticator, CertificateRequestPolicy, ClientCredential, ProtocolVersion, ServerAuth,
    SignatureScheme, Verdict,
};
use crate::ct;
use crate::dtls_frag::{Limits, Message};
use crate::dtls_timer;
use crate::dtls13_auth::{self, PhaClient, Request};
use crate::dtls13_flight::{self, Kind, Link, LinkConfig};
use crate::dtls13_handshake::{
    Conn, DTLS13_VERSION, EXT_CONNECTION_ID, EXT_RRC, HT_CERTIFICATE, HT_CERTIFICATE_REQUEST,
    HT_CERTIFICATE_VERIFY, HT_CLIENT_HELLO, HT_ENCRYPTED_EXTENSIONS, HT_FINISHED, HT_SERVER_HELLO,
    LEGACY_VERSION, Phase, Schedule, TicketCtx, TranscriptBuf, alg_of, alpn_list, put_ext, whole,
};
pub use crate::dtls13_handshake::{Event, PathOutcome, SessionTicket};
use crate::dtls13_psk::{ClientPsk, PskOffer};
use crate::error::{Alert, Error, Result};
use crate::record::Tls13Suite;
use crate::resume::{OfferedPsks, Ticket13};
use crate::tls::{Random, draw, draw_group_secret};
use crate::tls13::{CipherSuite, Ephemeral, NamedGroup};
use crate::tls13_keys::{Secret, certificate_verify_content};
use crate::tls13_msg::{self, HELLO_RETRY_REQUEST_RANDOM, ext};
use crate::wire::Writer;

/// What the client offers and how it behaves on the datagram path.
#[derive(Clone, Debug)]
pub struct Config {
    /// The name for `server_name` and for [`ServerAuth::server_name`].
    pub server_name: Option<String>,
    /// The offered cipher suites, most preferred first (the three TLS 1.3 suites; only suites with DTLS-OK=Y may be
    /// used, RFC 9147 section 5.3).
    pub cipher_suites: Vec<CipherSuite>,
    /// The `supported_groups` this crate can generate a share for, most preferred first; the first gets the key share
    /// of the first ClientHello, a HelloRetryRequest may select another.
    pub groups: Vec<NamedGroup>,
    /// The `signature_algorithms` code points, most preferred first.
    pub signature_algorithms: Vec<u16>,
    /// The ALPN protocol names offered (empty: no ALPN).
    pub alpn: Vec<Vec<u8>>,
    /// The largest datagram payload the caller can send (the path MTU less the IP and UDP headers). At least
    /// [`crate::dtls13_client::MIN_PMTU`].
    pub pmtu: usize,
    /// The smallest datagram size the record size may back off to after repeated unanswered retransmissions (RFC
    /// 9147 section 4.4 paragraph 12; the default of 512 is this crate's choice, as for DTLS 1.2).
    pub min_pmtu: usize,
    /// Timer values (RFC 9147 section 5.8.2: 1000 ms doubling to 60 s are the defaults) and the retransmission
    /// budget (this crate's policy).
    pub timer: dtls_timer::Config,
    /// Bounds on the memory the reassembly of the server's messages may use.
    pub reassembly: Limits,
    /// Offer the `connection_id` extension (RFC 9146 section 3, RFC 9147 section 5.1 paragraph 17) with this value: the
    /// connection ID the server is to send with. `Some(vec![])` says "prepared to send with a connection ID, but wants
    /// none back", which RFC 9147 asks a client that wants none to do; `None` (the default, so that a ClientHello is
    /// unchanged for a caller that never heard of connection IDs) offers nothing. A non-empty value must be 1 to 255
    /// octets, and all the connection IDs this client issues later have its length.
    pub connection_id: Option<Vec<u8>>,
    /// Also offer DTLS 1.2 in the same ClientHello (set by [`crate::dtls_dual::Client`]; a caller of this engine alone
    /// leaves it `None`): the DTLS 1.2 suites, groups and signature schemes join the lists, `supported_versions` names 0xfefd
    /// beside 0xfefc, and the DTLS 1.2 extensions (`extended_master_secret`, `renegotiation_info`, `ec_point_formats`) are
    /// sent (RFC 9147 section 5.3).
    pub v12: Option<V12Offer>,
    /// Offer the `rrc` extension (RFC 9853 section 3): the return routability check. It needs `connection_id` (the client
    /// MUST offer both), so [`Client::new`] refuses `rrc` without it.
    pub rrc: bool,
    /// How long a return routability check waits for its answer, in milliseconds (RFC 9853 section 5.5: three round trips
    /// of the active path when known, otherwise one second, which is the default).
    pub rrc_timer_ms: u64,
    /// Offer `post_handshake_auth` (RFC 9846 section 4.3.6): the server may then request a client certificate at any
    /// time after the handshake, and the client answers from the credentials of [`Client::set_client_credentials`]
    /// (an empty Certificate when none fits). Off by default; a PSK handshake with an external PSK never uses it.
    pub post_handshake_auth: bool,
}

/// The settings of a CNSA 2.0 DTLS 1.3 client (see [`crate::cnsa2`]), made by [`Config::cnsa2`] and used with
/// [`Client::new_cnsa2`]. It has the settings that cannot weaken the profile and no other: the version (DTLS 1.3), the
/// cipher suite, the group, the signature scheme, the X.509 authentication and the absence of early data are fixed.
/// [`Client::new_cnsa2`] offers no PSK; [`Client::new_cnsa2_with_psks`] resumes, or adds an external PSK beside the
/// certificates.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Cnsa2Config {
    /// As [`Config::server_name`].
    pub server_name: Option<String>,
    /// As [`Config::alpn`].
    pub alpn: Vec<Vec<u8>>,
    /// As [`Config::pmtu`].
    pub pmtu: usize,
    /// As [`Config::min_pmtu`].
    pub min_pmtu: usize,
    /// As [`Config::timer`].
    pub timer: dtls_timer::Config,
    /// As [`Config::reassembly`].
    pub reassembly: Limits,
    /// As [`Config::connection_id`].
    pub connection_id: Option<Vec<u8>>,
    /// As [`Config::rrc`].
    pub rrc: bool,
    /// As [`Config::rrc_timer_ms`].
    pub rrc_timer_ms: u64,
    /// As [`Config::post_handshake_auth`].
    pub post_handshake_auth: bool,
}

impl Config {
    /// The CNSA 2.0 preset (`draft-becker-cnsa2-tls-profile-07` section 13, work in progress): see [`crate::cnsa2`] for
    /// what it enforces and what it leaves to the Authenticator.
    #[must_use]
    pub fn cnsa2() -> Cnsa2Config {
        let d = Self::default();
        Cnsa2Config {
            server_name: None,
            alpn: Vec::new(),
            pmtu: d.pmtu,
            min_pmtu: d.min_pmtu,
            timer: d.timer,
            reassembly: d.reassembly,
            connection_id: None,
            rrc: false,
            rrc_timer_ms: d.rrc_timer_ms,
            post_handshake_auth: false,
        }
    }
}

/// What a dual-stack ClientHello adds for DTLS 1.2 (see [`Config::v12`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct V12Offer {
    /// The DTLS 1.2 cipher suite code points, most preferred first.
    pub cipher_suites: Vec<u16>,
    /// The DTLS 1.2 `supported_groups` not already listed for DTLS 1.3.
    pub groups: Vec<u16>,
    /// The DTLS 1.2 `signature_algorithms` not already listed for DTLS 1.3.
    pub signature_schemes: Vec<u16>,
}

const EXTENDED_MASTER_SECRET: u16 = 23;
const RENEGOTIATION_INFO: u16 = 0xFF01;
const EC_POINT_FORMATS: u16 = 11;

/// The groups the DTLS 1.3 engines implement: X25519, secp256r1, secp384r1 and the ML-KEM groups (pure and hybrid).
pub(crate) fn dtls13_group(g: u16) -> bool {
    matches!(g, 0x001D | 0x0017 | 0x0018)
        || crate::tls13_kem::KemGroup::from_code_point(g).is_some()
}

/// The smallest `pmtu` the engines accept: one octet of a handshake fragment in a protected record.
pub const MIN_PMTU: usize = dtls13_flight::MIN_PMTU;

impl Default for Config {
    fn default() -> Self {
        Self {
            server_name: None,
            cipher_suites: alloc::vec![
                CipherSuite::AES_128_GCM_SHA256,
                CipherSuite::AES_256_GCM_SHA384,
                CipherSuite::CHACHA20_POLY1305_SHA256,
            ],
            groups: alloc::vec![
                NamedGroup::X25519,
                NamedGroup::SECP256R1,
                NamedGroup::SECP384R1
            ],
            signature_algorithms: alloc::vec![
                SignatureScheme::ECDSA_SECP256R1_SHA256.0,
                SignatureScheme::ECDSA_SECP384R1_SHA384.0,
                SignatureScheme::RSA_PSS_RSAE_SHA256.0,
                SignatureScheme::RSA_PSS_RSAE_SHA384.0,
                SignatureScheme::RSA_PSS_RSAE_SHA512.0,
            ],
            alpn: Vec::new(),
            pmtu: 1200,
            min_pmtu: 512,
            timer: dtls_timer::Config::default(),
            reassembly: Limits::default(),
            v12: None,
            connection_id: None,
            rrc: false,
            rrc_timer_ms: crate::dtls13_handshake::RRC_DEFAULT_TIMER_MS,
            post_handshake_auth: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum St {
    WaitServerHello,
    WaitEncryptedExtensions,
    WaitCertificateOrRequest,
    WaitCertificate,
    WaitCertificateVerify,
    WaitFinished,
    Connected,
}

/// The sans-I/O DTLS 1.3 client. See the module documentation.
#[allow(clippy::struct_excessive_bools)] // independent protocol flags
pub struct Client<A: Authenticator> {
    conn: Conn,
    auth: A,
    cfg: Config,
    rng: Box<dyn Random + Send>,
    st: St,
    random: [u8; 32],
    ephemerals: Vec<(u16, Ephemeral)>,
    transcript: TranscriptBuf,
    hrr_seen: bool,
    hrr_suite: Option<u16>,
    hrr_group: Option<u16>,
    cookie: Option<Vec<u8>>,
    sent_groups: Vec<u16>,
    schedule: Option<Schedule>,
    c_hs: Option<Secret>,
    s_hs: Option<Secret>,
    chain: Vec<Vec<u8>>,
    cert_th: Vec<u8>,
    request: Option<Request>,
    credentials: Vec<ClientCredential>,
    cert_policy: CertificateRequestPolicy,
    psk_external: bool,
    /// The handshake took up `tls_cert_with_extern_psk` (RFC 9973).
    cert_with_psk: bool,
    /// A later call asked a CNSA 2.0 client for something the profile forbids.
    refused: bool,
    alpn: Option<Vec<u8>>,
    group: Option<NamedGroup>,
    scheme: Option<SignatureScheme>,
    psk: Option<ClientPsk>,
    /// A PSK handshake: no Certificate follows the EncryptedExtensions (RFC 9846 appendix F.1).
    psk_accepted: bool,
    early: EarlyState,
    /// What the first PSK allows and how much of it was sent (plaintext octets).
    early_max: u64,
    early_sent: u64,
    /// The server selected the first PSK (early data needs that).
    psk_first: bool,
    /// The body of the first ClientHello (the one a dual-stack client's DTLS 1.2 engine adopts).
    first_hello: Vec<u8>,
}

/// What became of the early data this client offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EarlyState {
    /// Not offered.
    NotOffered,
    /// Offered, the server has not answered (data may be sent).
    Offered,
    /// The server accepted it.
    Accepted,
    /// The server rejected it, or a HelloRetryRequest made it moot: nothing more is sent in epoch 1.
    Rejected,
}

impl<A: Authenticator> core::fmt::Debug for Client<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "dtls13_client::Client({:?}, {:?})",
            self.conn.phase, self.st
        )
    }
}

impl<A: Authenticator> Client<A> {
    /// Starts an association at `now_ms` and queues the first ClientHello (read it with [`Client::poll_transmit`]).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for a configuration this engine refuses (no suite, no group, a suite or group it does not
    /// implement, a `pmtu` below [`MIN_PMTU`], zero timer values) or a failing random source.
    pub fn new(config: Config, rng: Box<dyn Random + Send>, auth: A, now_ms: u64) -> Result<Self> {
        Self::new_with_psks(config, rng, auth, now_ms, PskOffer::default())
    }

    /// Starts a CNSA 2.0 association (see [`crate::cnsa2`]). A `CertificateRequest` that no `mldsa87` credential
    /// answers ends the handshake with `handshake_failure`, no PSK is offered and no ticket asked for, and
    /// [`Client::set_certificate_request_policy`] with anything but an alert makes the next datagram fail.
    ///
    /// # Errors
    ///
    /// As [`Client::new`].
    pub fn new_cnsa2(
        config: Cnsa2Config,
        rng: Box<dyn Random + Send>,
        auth: A,
        now_ms: u64,
    ) -> Result<Self> {
        Self::start_cnsa2(config, rng, auth, now_ms, PskOffer::default())
    }

    /// As [`Client::new_cnsa2`], with what the profile admits of `offer`:
    ///
    /// * **resumption**: tickets are asked for (with `psk_dhe_ke` alone, and ML-KEM-1024), and `offer.ticket` is
    ///   offered when a CNSA 2.0 DTLS client received it ([`Client::take_tickets`]); any other ticket, one rebuilt with
    ///   [`Ticket13::from_parts`] included, is dropped and the handshake is a full one;
    /// * **an external PSK beside certificates** ([`PskOffer::with_certificate`], RFC 9973): at least
    ///   [`crate::cnsa2::MIN_EXTERNAL_PSK_LEN`] octets, with SHA-384. No ticket goes with it.
    ///
    /// # Errors
    ///
    /// As [`Client::new_with_psks`], and `Error::Invalid` for early data, `psk_ke`, an external PSK without
    /// `with_certificate` or a short one.
    pub fn new_cnsa2_with_psks(
        config: Cnsa2Config,
        rng: Box<dyn Random + Send>,
        auth: A,
        now_ms: u64,
        mut offer: PskOffer,
    ) -> Result<Self> {
        if offer.early_data || offer.allow_psk_ke {
            return Err(Error::Invalid("CNSA 2.0: no early data and no psk_ke"));
        }
        if !offer.external.is_empty() && !offer.with_certificate {
            return Err(Error::Invalid(
                "CNSA 2.0: an external PSK only together with certificates",
            ));
        }
        if offer
            .external
            .iter()
            .any(|e| e.secret().len() < crate::cnsa2::MIN_EXTERNAL_PSK_LEN)
        {
            return Err(Error::Invalid(
                "CNSA 2.0: an external PSK is at least 256 bits",
            ));
        }
        offer.ticket = offer
            .ticket
            .filter(|t| t.is_cnsa2(crate::resume::Transport::Dtls));
        offer.request_tickets = !offer.with_certificate;
        Self::start_cnsa2(config, rng, auth, now_ms, offer)
    }

    fn start_cnsa2(
        config: Cnsa2Config,
        rng: Box<dyn Random + Send>,
        auth: A,
        now_ms: u64,
        offer: PskOffer,
    ) -> Result<Self> {
        let config = Config {
            server_name: config.server_name,
            cipher_suites: alloc::vec![CipherSuite(crate::cnsa2::CIPHER_SUITE)],
            groups: alloc::vec![NamedGroup(crate::cnsa2::GROUP)],
            signature_algorithms: alloc::vec![crate::cnsa2::SIGNATURE_SCHEME.0],
            alpn: config.alpn,
            pmtu: config.pmtu,
            min_pmtu: config.min_pmtu,
            timer: config.timer,
            reassembly: config.reassembly,
            connection_id: config.connection_id,
            v12: None,
            rrc: config.rrc,
            rrc_timer_ms: config.rrc_timer_ms,
            post_handshake_auth: config.post_handshake_auth,
        };
        let mut c = Self::new_with_psks(config, rng, auth, now_ms, offer)?;
        c.conn.cnsa2 = true;
        c.cert_policy = CertificateRequestPolicy::Abort(Alert::HandshakeFailure);
        Ok(c)
    }

    /// As [`Client::new`], offering the PSKs of `offer`: a ticket from [`Client::take_tickets`] of an earlier
    /// association, external PSKs, and (only when `offer.early_data` is set) early data with the first of them (RFC
    /// 9147 sections 5.6 and 6.1 with RFC 9846 sections 4.3.9 to 4.3.11). A server that declines them runs a full
    /// handshake and the certificate is judged by the [`Authenticator`] as usual.
    ///
    /// # Errors
    ///
    /// As [`Client::new`], and `Error::Invalid` for an offer the configuration cannot carry (a ticket for another
    /// server name, an external PSK whose hash no offered suite has, early data parameters that name an unoffered
    /// suite).
    pub fn new_with_psks(
        config: Config,
        mut rng: Box<dyn Random + Send>,
        auth: A,
        now_ms: u64,
        offer: PskOffer,
    ) -> Result<Self> {
        if config.rrc && config.connection_id.is_none() {
            return Err(Error::Invalid(
                "rrc needs the connection_id extension (RFC 9853 section 3)",
            ));
        }
        if config.cipher_suites.is_empty()
            || config.cipher_suites.iter().any(|s| s.hash().is_none())
            || config.groups.is_empty()
            || config.groups.iter().any(|g| !dtls13_group(g.0))
            || config.signature_algorithms.is_empty()
        {
            return Err(Error::Invalid("DTLS 1.3 client configuration"));
        }
        if offer.with_certificate && config.v12.is_some() {
            return Err(Error::Invalid(
                "a certificate with an external PSK is not offered beside DTLS 1.2",
            ));
        }
        let link = Link::new(LinkConfig {
            pmtu: config.pmtu,
            min_pmtu: config.min_pmtu.min(config.pmtu),
            timer: config.timer,
            reassembly: config.reassembly,
        })?;
        let mut conn = Conn::new(link, true);
        conn.plaintext_alerts = true;
        conn.link.ack_without_keys = true;
        conn.link.repeat_ack = true;
        conn.link.hellos_expected = true;
        let random: [u8; 32] = draw(rng.as_mut())?;
        let psk = ClientPsk::new(
            offer,
            &config.cipher_suites,
            config.server_name.as_deref(),
            now_ms,
        )?;
        let mut c = Self {
            conn,
            auth,
            cfg: config,
            rng,
            st: St::WaitServerHello,
            random,
            ephemerals: Vec::new(),
            transcript: TranscriptBuf::new(),
            hrr_seen: false,
            hrr_suite: None,
            hrr_group: None,
            cookie: None,
            sent_groups: Vec::new(),
            schedule: None,
            c_hs: None,
            s_hs: None,
            chain: Vec::new(),
            cert_th: Vec::new(),
            request: None,
            credentials: Vec::new(),
            cert_policy: CertificateRequestPolicy::SendEmptyCertificate,
            psk_external: false,
            cert_with_psk: false,
            refused: false,
            alpn: None,
            group: None,
            scheme: None,
            psk,
            psk_accepted: false,
            early: EarlyState::NotOffered,
            early_max: 0,
            early_sent: 0,
            psk_first: false,
            first_hello: Vec::new(),
        };
        let first = c.cfg.groups[0].0;
        c.add_share(first)?;
        c.send_client_hello(now_ms)?;
        Ok(c)
    }

    fn add_share(&mut self, group: u16) -> Result<()> {
        if self.ephemerals.iter().any(|(g, _)| *g == group) {
            return Ok(());
        }
        let e = match draw_group_secret(self.rng.as_mut(), group)? {
            crate::tls::GroupSecret::X25519(s) => {
                Ephemeral::X25519(crate::x25519::SecretKey::from_random_octets(s))
            }
            crate::tls::GroupSecret::P256(s) => {
                Ephemeral::P256(crate::p256::SecretKey::from_random_octets(&s)?)
            }
            crate::tls::GroupSecret::P384(s) => {
                Ephemeral::P384(crate::p384::SecretKey::from_random_octets(&s)?)
            }
            crate::tls::GroupSecret::Kem(g, s) => crate::tls13_kem::ephemeral(g, s, false)?,
            _ => return Err(Error::Invalid("group not implemented for DTLS 1.3")),
        };
        self.ephemerals.push((group, e));
        Ok(())
    }

    #[allow(clippy::too_many_lines)] // one ClientHello, field by field
    fn client_hello_body(&mut self, group: u16) -> Result<(Vec<u8>, Option<OfferedPsks>, bool)> {
        let retry_hash = if self.hrr_seen {
            self.conn.suite.map(alg_of)
        } else {
            None
        };
        let offered = match self.psk.as_mut() {
            Some(p) => p.offered(retry_hash)?,
            None => None,
        };
        let cert_with_psk = self.psk.as_ref().is_some_and(ClientPsk::with_certificate);
        // A HelloRetryRequest that leaves no PSK of its hash leaves nothing to put beside the certificate.
        if cert_with_psk && offered.is_none() {
            return Err(Error::Alert(Alert::HandshakeFailure));
        }
        // Early data only in the first ClientHello and only with the first PSK (RFC 9846 section 4.2.10).
        let early = !self.hrr_seen
            && offered.is_some()
            && self
                .psk
                .as_ref()
                .is_some_and(|p| p.first_is_offered() && p.early_candidate().is_some());
        let modes = self.psk.as_ref().map(ClientPsk::modes);
        let share = self
            .ephemerals
            .iter()
            .find(|(g, _)| *g == group)
            .map(|(_, e)| e.public())
            .ok_or(Error::Invalid("no share"))?;
        let mut w = Writer::new();
        w.u16(LEGACY_VERSION);
        w.bytes(&self.random);
        w.vec8(|_| Ok(()))?; // legacy_session_id: empty (no compatibility mode, RFC 9147 section 5)
        w.vec8(|_| Ok(()))?; // legacy_cookie: zero length (section 5.1 paragraph 7, section 5.3)
        w.vec16(|w| {
            for s in &self.cfg.cipher_suites {
                w.u16(s.0);
            }
            if let Some(o) = &self.cfg.v12 {
                for s in &o.cipher_suites {
                    w.u16(*s);
                }
            }
            Ok(())
        })?;
        w.vec8(|w| {
            w.u8(0);
            Ok(())
        })?;
        w.vec16(|w| {
            put_ext(w, ext::SUPPORTED_VERSIONS, |w| {
                w.vec8(|w| {
                    w.u16(DTLS13_VERSION);
                    if self.cfg.v12.is_some() {
                        w.u16(LEGACY_VERSION);
                    }
                    Ok(())
                })
            })?;
            put_ext(w, ext::SUPPORTED_GROUPS, |w| {
                w.vec16(|w| {
                    for g in &self.cfg.groups {
                        w.u16(g.0);
                    }
                    if let Some(o) = &self.cfg.v12 {
                        for g in &o.groups {
                            if !self.cfg.groups.iter().any(|x| x.0 == *g) {
                                w.u16(*g);
                            }
                        }
                    }
                    Ok(())
                })
            })?;
            put_ext(w, ext::SIGNATURE_ALGORITHMS, |w| {
                w.vec16(|w| {
                    for s in &self.cfg.signature_algorithms {
                        w.u16(*s);
                    }
                    if let Some(o) = &self.cfg.v12 {
                        for s in &o.signature_schemes {
                            if !self.cfg.signature_algorithms.contains(s) {
                                w.u16(*s);
                            }
                        }
                    }
                    Ok(())
                })
            })?;
            put_ext(w, ext::KEY_SHARE, |w| {
                w.vec16(|w| {
                    w.u16(group);
                    w.vec16(|w| {
                        w.bytes(&share);
                        Ok(())
                    })
                })
            })?;
            if let Some(name) = &self.cfg.server_name {
                put_ext(w, ext::SERVER_NAME, |w| {
                    w.vec16(|w| {
                        w.u8(0);
                        w.vec16(|w| {
                            w.bytes(name.as_bytes());
                            Ok(())
                        })
                    })
                })?;
            }
            if !self.cfg.alpn.is_empty() {
                put_ext(w, ext::ALPN, |w| {
                    w.vec16(|w| {
                        for p in &self.cfg.alpn {
                            w.vec8(|w| {
                                w.bytes(p);
                                Ok(())
                            })?;
                        }
                        Ok(())
                    })
                })?;
            }
            if let Some(cid) = &self.cfg.connection_id {
                put_ext(w, EXT_CONNECTION_ID, |w| {
                    w.vec8(|w| {
                        w.bytes(cid);
                        Ok(())
                    })
                })?;
            }
            if self.cfg.v12.is_some() {
                // What a DTLS 1.2 server expects of a client (RFC 7627 section 5.1, RFC 5746 section 3.2, RFC 8422
                // section 5.1.2); a DTLS 1.3 server ignores them.
                put_ext(w, EXTENDED_MASTER_SECRET, |_| Ok(()))?;
                put_ext(w, RENEGOTIATION_INFO, |w| w.vec8(|_| Ok(())))?;
                put_ext(w, EC_POINT_FORMATS, |w| {
                    w.vec8(|w| {
                        w.u8(0);
                        Ok(())
                    })
                })?;
            }
            if self.cfg.rrc {
                put_ext(w, EXT_RRC, |_| Ok(()))?;
            }
            if self.cfg.post_handshake_auth {
                put_ext(w, ext::POST_HANDSHAKE_AUTH, |_| Ok(()))?;
            }
            if let Some(c) = &self.cookie {
                put_ext(w, ext::COOKIE, |w| {
                    w.vec16(|w| {
                        w.bytes(c);
                        Ok(())
                    })
                })?;
            }
            if cert_with_psk {
                // RFC 9973 section 4: the flag, repeated in a second ClientHello (section 5).
                put_ext(w, ext::CERT_WITH_EXTERN_PSK, |_| Ok(()))?;
            }
            // RFC 9846 section 4.3.11: pre_shared_key is the last extension.
            if let Some(modes) = &modes {
                put_ext(w, ext::PSK_KEY_EXCHANGE_MODES, |w| {
                    w.bytes(modes);
                    Ok(())
                })?;
            }
            if early {
                put_ext(w, ext::EARLY_DATA, |_| Ok(()))?;
            }
            if let Some(offer) = &offered {
                put_ext(w, ext::PRE_SHARED_KEY, |w| {
                    w.bytes(offer.as_bytes());
                    Ok(())
                })?;
            }
            Ok(())
        })?;
        Ok((w.into_vec(), offered, early))
    }

    fn send_client_hello(&mut self, now: u64) -> Result<()> {
        if let Some(p) = self.psk.as_mut() {
            p.set_time(now);
        }
        let group = self.hrr_group.unwrap_or(self.cfg.groups[0].0);
        let (mut body, offered, early) = self.client_hello_body(group)?;
        if let (Some(offer), Some(p)) = (offered, self.psk.as_ref()) {
            let mut m = whole(HT_CLIENT_HELLO, &body)?;
            p.finish_binders(&mut m, offer)?;
            body = m[4..].to_vec();
        }
        if !self.hrr_seen && self.first_hello.is_empty() {
            self.first_hello.clone_from(&body);
        }
        let msg = whole(HT_CLIENT_HELLO, &body)?;
        if early {
            self.start_early_data(&msg)?;
        }
        self.transcript.push(&msg);
        self.sent_groups.push(group);
        self.conn
            .link
            .start_flight(Kind::Main, alloc::vec![(HT_CLIENT_HELLO, body, 0)], now)?;
        Ok(())
    }

    /// True once the handshake is complete and until the association ends.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.conn.phase == Phase::Established
    }

    /// True once the association is over: closed by either side, failed, or timed out.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.conn.is_closed()
    }

    /// The negotiated cipher suite.
    #[must_use]
    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.conn.suite.map(|s| CipherSuite(s.code()))
    }

    /// The negotiated key exchange group.
    #[must_use]
    pub const fn named_group(&self) -> Option<NamedGroup> {
        self.group
    }

    /// The signature scheme of the server's CertificateVerify.
    #[must_use]
    pub const fn server_signature_scheme(&self) -> Option<SignatureScheme> {
        self.scheme
    }

    /// The ALPN protocol the server selected.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// The server's certificate chain as sent, leaf first.
    #[must_use]
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        &self.chain
    }

    /// The epoch records are sent in now (3, or higher after a `KeyUpdate`).
    #[must_use]
    pub fn send_epoch(&self) -> u64 {
        self.conn.link.active_tx
    }

    /// The datagram size the client packs to now: [`Config::pmtu`], smaller after back-off.
    #[must_use]
    pub fn current_pmtu(&self) -> usize {
        self.conn.link.pmtu()
    }

    /// Tells the engine the path MTU is smaller (or larger) than it was told (RFC 9147 section 4.4): it takes effect
    /// for the next record sealed.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` below [`MIN_PMTU`].
    pub fn set_pmtu(&mut self, pmtu: usize) -> Result<()> {
        self.conn.link.set_pmtu(pmtu)
    }

    /// The octets a protected record adds to application data (RFC 9147 section 4.4 paragraph 6: the caller can find
    /// the expansion and size its data).
    #[must_use]
    pub const fn record_expansion() -> usize {
        dtls13_flight::PROTECTED_OVERHEAD
    }

    /// The next datagram to send, if any.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.conn.link.poll_transmit()
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.conn.events.pop_front()
    }

    /// The time at which [`Client::handle_timeout`] must be called, if a timer runs.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        if self.is_closed() {
            None
        } else {
            [self.conn.link.next_deadline(), self.conn.rrc_deadline()]
                .into_iter()
                .flatten()
                .min()
        }
    }

    /// The caller's clock reached [`Client::next_deadline`] (calling earlier does nothing).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when a flight's retransmission budget is spent (no alert is sent: the peer is not
    /// answering).
    pub fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        if self.is_closed() {
            return Ok(());
        }
        self.conn.rrc_timeout(now_ms);
        match self.conn.link.handle_timeout(now_ms) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.conn.phase = Phase::Dead;
                self.conn.link.clear();
                Err(e)
            }
        }
    }

    /// Consumes one received datagram at time `now_ms`. Once the association is over, datagrams are ignored.
    ///
    /// # Errors
    ///
    /// A protocol violation by the peer or a refused parameter (fatal; the alert is already queued), a fatal alert
    /// from the server as `Error::Alert` (with [`Event::Alert`] queued and nothing sent back). A `close_notify` is
    /// not an error: it is [`Event::Closed`].
    pub fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        self.conn.link.clear_newest();
        if self.is_closed() {
            self.conn.repeat_alert();
            return Ok(());
        }
        if self.refused {
            return Err(self.conn.fail(Error::Alert(Alert::InternalError)));
        }
        match self.process(now_ms, datagram) {
            Ok(()) => match self.conn.peer_alert.take() {
                Some(a) => Err(Error::Alert(a)),
                None => Ok(()),
            },
            Err(e) => Err(self.conn.fail(e)),
        }
    }

    fn process(&mut self, now: u64, datagram: &[u8]) -> Result<()> {
        self.conn.link.begin_datagram(datagram.len());
        let mut duplicate = false;
        let mut handshake_seen = false;
        let mut rest = datagram;
        while !rest.is_empty() {
            let (got, used) = self.conn.link.receive_record(now, rest)?;
            rest = &rest[used..];
            duplicate |= got.duplicate;
            handshake_seen |= got.duplicate;
            for item in got.items {
                if matches!(item, dtls13_flight::Rx::Handshake { .. }) {
                    handshake_seen = true;
                }
                if let Some((msg, epoch)) = self.conn.dispatch(now, item)? {
                    self.on_message(now, &msg, epoch)?;
                }
                if self.is_closed() {
                    return Ok(());
                }
            }
        }
        self.conn.link.end_datagram(now);
        if self.conn.phase == Phase::Established
            && handshake_seen
            && self.conn.link.pending_acks() > 0
        {
            self.conn.link.request_ack();
        }
        if duplicate && self.st == St::Connected {
            self.conn.link.retransmit_main(now)?;
        }
        self.conn.after_receive(now)?;
        // `main_done` is also set by the implicit acknowledgement of the ClientHello: the handshake keys stay until the
        // final flight itself is acknowledged, or its ACKs (epoch 2) could not be read and a flight longer than one
        // transmission would never complete.
        if self.conn.main_done && self.st == St::Connected && !self.conn.link.has_flight(Kind::Main)
        {
            self.conn.main_done = false;
            self.conn.link.rx.retire_epochs_before(3);
            self.conn.link.retire_tx_before_when_idle(3);
        }
        Ok(())
    }

    fn on_message(&mut self, now: u64, msg: &Message, epoch: u64) -> Result<()> {
        let unexpected = Error::Alert(Alert::UnexpectedMessage);
        let whole_msg = whole(msg.msg_type, &msg.body)?;
        match (self.st, msg.msg_type) {
            (St::WaitServerHello, HT_SERVER_HELLO) => {
                if epoch != 0 {
                    return Err(unexpected);
                }
                self.on_server_hello(now, &msg.body, &whole_msg)
            }
            (St::WaitEncryptedExtensions, HT_ENCRYPTED_EXTENSIONS) => {
                Self::need_epoch(epoch, 2)?;
                self.on_encrypted_extensions(&msg.body, &whole_msg)
            }
            (St::WaitCertificateOrRequest, HT_CERTIFICATE_REQUEST) => {
                Self::need_epoch(epoch, 2)?;
                let request = dtls13_auth::read_request(
                    &msg.body,
                    &self.credentials,
                    self.cert_policy,
                    self.conn.cnsa2,
                )?;
                // RFC 9846 section 4.4.2: the context is zero length except for post-handshake authentication.
                if !request.context.is_empty() {
                    return Err(Error::Alert(Alert::IllegalParameter));
                }
                self.request = Some(request);
                self.transcript.push(&whole_msg);
                self.st = St::WaitCertificate;
                Ok(())
            }
            (St::WaitCertificateOrRequest | St::WaitCertificate, HT_CERTIFICATE) => {
                Self::need_epoch(epoch, 2)?;
                self.on_certificate(&msg.body, &whole_msg)
            }
            (St::WaitCertificateVerify, HT_CERTIFICATE_VERIFY) => {
                Self::need_epoch(epoch, 2)?;
                self.on_certificate_verify(&msg.body, &whole_msg)
            }
            (St::WaitFinished, HT_FINISHED) => {
                Self::need_epoch(epoch, 2)?;
                self.on_finished(now, &msg.body, &whole_msg)
            }
            _ => Err(unexpected),
        }
    }

    fn need_epoch(got: u64, want: u64) -> Result<()> {
        if got == want {
            Ok(())
        } else {
            Err(Error::Alert(Alert::UnexpectedMessage))
        }
    }

    #[allow(clippy::too_many_lines)] // the ServerHello checks, in the order of the RFC
    fn on_server_hello(&mut self, now: u64, body: &[u8], whole_msg: &[u8]) -> Result<()> {
        let illegal = Error::Alert(Alert::IllegalParameter);
        let sh = tls13_msg::parse_server_hello(body)?;
        if sh.legacy_version != LEGACY_VERSION {
            return Err(illegal);
        }
        // Erratum 8066: legacy_session_id_echo is empty in DTLS 1.3 and the client aborts otherwise.
        if !sh.session_id_echo.is_empty() || sh.compression != 0 {
            return Err(illegal);
        }
        let suite = Tls13Suite::from_code(sh.cipher_suite)
            .filter(|_| {
                self.cfg
                    .cipher_suites
                    .iter()
                    .any(|s| s.0 == sh.cipher_suite)
            })
            .ok_or(illegal)?;
        let hrr = sh.random == HELLO_RETRY_REQUEST_RANDOM;
        let mut versions = false;
        let mut selected: Option<u16> = None;
        let mut server_cid: Option<Vec<u8>> = None;
        let mut server_rrc = false;
        let mut cert_answered = false;
        for e in &sh.extensions {
            match e.typ {
                ext::SUPPORTED_VERSIONS => {
                    if e.data != DTLS13_VERSION.to_be_bytes() {
                        return Err(Error::Alert(Alert::IllegalParameter));
                    }
                    versions = true;
                }
                ext::KEY_SHARE => {}
                ext::COOKIE if hrr => {}
                EXT_CONNECTION_ID if !hrr && self.cfg.connection_id.is_some() => {
                    let mut r = crate::wire::Reader::new(e.data);
                    let cid = r.vec8()?.rest();
                    r.finish()?;
                    server_cid = Some(cid.to_vec());
                }
                EXT_RRC if !hrr && self.cfg.rrc => {
                    if !e.data.is_empty() {
                        return Err(illegal);
                    }
                    server_rrc = true;
                }
                ext::CERT_WITH_EXTERN_PSK
                    if !hrr && self.psk.as_ref().is_some_and(ClientPsk::with_certificate) =>
                {
                    if !e.data.is_empty() {
                        return Err(Error::Alert(Alert::DecodeError));
                    }
                    cert_answered = true;
                }
                ext::PRE_SHARED_KEY if !hrr => {
                    let b: [u8; 2] = e.data.try_into().map_err(|_| illegal)?;
                    selected = Some(u16::from_be_bytes(b));
                }
                _ if ext::KNOWN.contains(&e.typ) => return Err(illegal),
                _ => return Err(Error::Alert(Alert::UnsupportedExtension)),
            }
        }
        if !versions {
            return Err(Error::Alert(Alert::IllegalParameter));
        }
        if hrr {
            return self.on_hello_retry_request(now, &sh, suite, whole_msg);
        }
        // The downgrade sentinels do not apply to a DTLS 1.3 negotiation (RFC 9147 section 5.3, random).
        let tail = &sh.random[24..];
        if tail == tls13_msg::DOWNGRADE_TLS12 || tail == tls13_msg::DOWNGRADE_TLS11 {
            return Err(illegal);
        }
        if self.hrr_seen && self.hrr_suite != Some(sh.cipher_suite) {
            return Err(illegal);
        }
        let alg = alg_of(suite);
        let share = sh.extensions.iter().find(|e| e.typ == ext::KEY_SHARE);
        // RFC 9973 section 4: asked for, it must be taken up, with a PSK and a key share.
        let cert_with_psk = self.psk.as_ref().is_some_and(ClientPsk::with_certificate);
        if cert_with_psk {
            if !cert_answered {
                return Err(Error::Alert(Alert::HandshakeFailure));
            }
            if selected.is_none() || share.is_none() {
                return Err(Error::Alert(Alert::MissingExtension));
            }
        }
        // RFC 9846 section 4.3.11: the PSK the server selected (and that it suits the offered modes).
        let used = match self.psk.as_mut() {
            Some(p) => p.on_server_hello(selected, alg, share.is_some())?,
            None if selected.is_some() => return Err(illegal),
            None => None,
        };
        let (shared, group) = match share {
            Some(share) => {
                let mut r = crate::wire::Reader::new(share.data);
                let group = r.u16()?;
                let key = r.vec16()?.rest();
                r.finish()?;
                if self.sent_groups.last() != Some(&group) {
                    return Err(illegal);
                }
                let eph = self
                    .ephemerals
                    .iter()
                    .find(|(g, _)| *g == group)
                    .map(|(_, e)| e)
                    .ok_or(illegal)?;
                (Secret::from_slice(eph.agree(key)?.as_bytes()), Some(group))
            }
            // psk_ke: no key exchange, `Hash.length` zero octets in its place (RFC 9846 section 7.1).
            None if used.is_some() => (Secret::zeros(alg.len()), None),
            None => return Err(Error::Alert(Alert::MissingExtension)),
        };
        self.conn.suite = Some(suite);
        self.transcript.set_hash(alg);
        self.transcript.push(whole_msg);
        let sched = Schedule::with_psk(
            alg,
            used.as_ref().map(|u| u.psk.as_bytes()),
            shared.as_bytes(),
        )?;
        // RFC 9146 section 3: the server's connection_id answers ours; this side receives with its own value and sends
        // with the server's from the next record on.
        if let (Some(own), Some(peer)) = (self.cfg.connection_id.clone(), server_cid) {
            self.conn.negotiate_cid(own, peer)?;
        }
        if server_rrc {
            // RFC 9853 section 3: rrc is used only with connection_id, which the server must have answered too.
            if self.conn.cid.is_none() {
                return Err(illegal);
            }
            self.conn.enable_rrc(self.cfg.rrc_timer_ms);
        }
        self.psk_accepted = used.is_some();
        self.cert_with_psk = cert_with_psk && used.is_some();
        // An external PSK standing alone, which no certificate authentication may follow.
        self.psk_external = !cert_with_psk
            && used
                .as_ref()
                .is_some_and(|u| u.kind == crate::resume::PskKind::External);
        self.psk_first = used.as_ref().is_some_and(|u| u.index == 0);
        let (c_hs, s_hs) = sched.handshake_secrets(&self.transcript.current()?)?;
        self.conn.link.install_tx(2, suite, c_hs.as_bytes())?;
        self.conn.link.install_rx(2, suite, s_hs.as_bytes())?;
        self.conn.link.active_tx = 2;
        self.conn.plaintext_alerts = false;
        self.conn.link.hellos_expected = false;
        self.conn.link.implicit_ack_main(now);
        self.schedule = Some(sched);
        self.c_hs = Some(c_hs);
        self.s_hs = Some(s_hs);
        self.group = group.map(NamedGroup);
        self.ephemerals.clear();
        self.st = St::WaitEncryptedExtensions;
        Ok(())
    }

    fn on_hello_retry_request(
        &mut self,
        now: u64,
        sh: &tls13_msg::ServerHello<'_>,
        suite: Tls13Suite,
        whole_msg: &[u8],
    ) -> Result<()> {
        // RFC 9147 section 5.1 paragraph 16: a second HelloRetryRequest is unexpected_message.
        if self.hrr_seen {
            return Err(Error::Alert(Alert::UnexpectedMessage));
        }
        let illegal = Error::Alert(Alert::IllegalParameter);
        let mut group = None;
        let mut cookie = None;
        for e in &sh.extensions {
            match e.typ {
                ext::KEY_SHARE => {
                    let g: [u8; 2] = e.data.try_into().map_err(|_| illegal)?;
                    group = Some(u16::from_be_bytes(g));
                }
                ext::COOKIE => {
                    let mut r = crate::wire::Reader::new(e.data);
                    let c = r.vec16()?.rest();
                    r.finish()?;
                    if c.is_empty() {
                        return Err(illegal);
                    }
                    cookie = Some(c.to_vec());
                }
                _ => {}
            }
        }
        if group.is_none() && cookie.is_none() {
            return Err(illegal);
        }
        if let Some(g) = group {
            // The group must be one we offered and not the one we already sent a share for.
            if !self.cfg.groups.iter().any(|x| x.0 == g) || self.sent_groups.contains(&g) {
                return Err(illegal);
            }
            self.add_share(g)?;
        }
        let alg = alg_of(suite);
        let first_hash = self.transcript.hash_of_raw(alg);
        self.transcript
            .restart_with_hrr(alg, &first_hash, whole_msg);
        if let Some(p) = self.psk.as_mut() {
            p.set_retry_prefix(&first_hash, whole_msg)?;
        }
        // RFC 9846 section 4.2.10: no early data after a HelloRetryRequest; the server ignores what was sent.
        if self.early == EarlyState::Offered {
            self.early = EarlyState::Rejected;
            self.conn.events.push_back(Event::EarlyDataRejected);
        }
        self.conn.suite = Some(suite);
        self.hrr_seen = true;
        self.hrr_suite = Some(sh.cipher_suite);
        self.hrr_group = group;
        self.cookie = cookie;
        self.conn.link.implicit_ack_main(now);
        // The second ClientHello is a new message (message_seq 1) and its transcript entry follows the HRR.
        self.send_client_hello(now)
    }

    fn on_encrypted_extensions(&mut self, body: &[u8], whole_msg: &[u8]) -> Result<()> {
        let mut r = crate::wire::Reader::new(body);
        let exts = tls13_msg::parse_extensions(&mut r)?;
        r.finish()?;
        let mut early_ext = false;
        for e in &exts {
            if e.typ == ext::EARLY_DATA {
                if !e.data.is_empty() {
                    return Err(Error::Alert(Alert::DecodeError));
                }
                early_ext = true;
            }
            if !ext::IN_ENCRYPTED_EXTENSIONS.contains(&e.typ) {
                return Err(Error::Alert(if ext::KNOWN.contains(&e.typ) {
                    Alert::IllegalParameter
                } else {
                    Alert::UnsupportedExtension
                }));
            }
            if e.typ == ext::ALPN {
                let list = alpn_list(e.data)?;
                match list.as_slice() {
                    [one] if self.cfg.alpn.iter().any(|p| p == one) => {
                        self.alpn = Some(one.to_vec());
                    }
                    _ => return Err(Error::Alert(Alert::IllegalParameter)),
                }
            }
        }
        match (self.early, early_ext) {
            (EarlyState::Offered, true) => {
                // RFC 9846 section 4.2.10: accepted only with the first PSK, which the server must have selected.
                if !self.psk_accepted || !self.psk_first {
                    return Err(Error::Alert(Alert::IllegalParameter));
                }
                self.early = EarlyState::Accepted;
                self.conn.events.push_back(Event::EarlyDataAccepted);
            }
            (EarlyState::Offered, false) => {
                self.early = EarlyState::Rejected;
                self.conn.events.push_back(Event::EarlyDataRejected);
            }
            (_, true) => return Err(Error::Alert(Alert::IllegalParameter)),
            _ => {}
        }
        self.transcript.push(whole_msg);
        // A PSK handshake has no Certificate (RFC 9846 appendix F.1): the server's Finished is next.
        // RFC 9973 section 5.2: a certificate beside an external PSK comes as in a full handshake.
        self.st = if self.psk_accepted && !self.cert_with_psk {
            St::WaitFinished
        } else {
            St::WaitCertificateOrRequest
        };
        Ok(())
    }

    fn on_certificate(&mut self, body: &[u8], whole_msg: &[u8]) -> Result<()> {
        let m = tls13_msg::parse_certificate(body)?;
        if !m.context.is_empty() {
            return Err(Error::Alert(Alert::IllegalParameter));
        }
        if m.entries.is_empty() {
            return Err(Error::Alert(Alert::DecodeError));
        }
        tls13_msg::refuse_cert_with_extern_psk(&m.entries)?;
        if m.entries.iter().any(|(_, x)| !x.is_empty()) {
            // Nothing that belongs in a Certificate entry (status_request, SCTs) was requested.
            return Err(Error::Alert(Alert::UnsupportedExtension));
        }
        self.chain = m.entries.iter().map(|(c, _)| c.to_vec()).collect();
        self.transcript.push(whole_msg);
        self.cert_th = self.transcript.current()?;
        self.st = St::WaitCertificateVerify;
        Ok(())
    }

    fn on_certificate_verify(&mut self, body: &[u8], whole_msg: &[u8]) -> Result<()> {
        let (scheme, sig) = tls13_msg::parse_certificate_verify(body)?;
        if !dtls13_auth::valid_in_certificate_verify(scheme)
            || !self.cfg.signature_algorithms.contains(&scheme)
        {
            return Err(Error::Alert(Alert::IllegalParameter));
        }
        let content = certificate_verify_content(true, &self.cert_th);
        let certs: Vec<&[u8]> = self.chain.iter().map(Vec::as_slice).collect();
        let verdict = self.auth.authenticate_server(&ServerAuth {
            version: ProtocolVersion::Tls13,
            server_name: self.cfg.server_name.as_deref(),
            certificates: certs,
            scheme: SignatureScheme(scheme),
            signed_content: &content,
            signature: sig,
        });
        match verdict {
            Verdict::Accept => {}
            Verdict::Reject(a) => return Err(Error::Alert(a)),
            Verdict::Defer => return Err(Error::Alert(Alert::InternalError)),
        }
        self.scheme = Some(SignatureScheme(scheme));
        self.transcript.push(whole_msg);
        self.st = St::WaitFinished;
        Ok(())
    }

    fn on_finished(&mut self, now: u64, body: &[u8], whole_msg: &[u8]) -> Result<()> {
        let sched = self.schedule.as_mut().ok_or(Error::Invalid("schedule"))?;
        let s_hs = self.s_hs.as_ref().ok_or(Error::Invalid("secret"))?;
        let expected = sched.finished(s_hs.as_bytes(), &self.transcript.current()?)?;
        if !ct::eq(&expected, body) {
            return Err(Error::Alert(Alert::DecryptError));
        }
        self.transcript.push(whole_msg);
        let (c_ap, s_ap) = sched.application_secrets(&self.transcript.current()?)?;
        self.conn.exporter_secret = Some(sched.exporter_secret(&self.transcript.current()?)?);
        self.conn.install_application(c_ap, s_ap)?;
        // The client's final flight: an empty Certificate when asked, then Finished, both in epoch 2.
        let mut flight = Vec::new();
        if let Some(request) = self.request.take() {
            // RFC 9846 section 4.5: Certificate and CertificateVerify over the context ending at the server's Finished.
            let mut th = self.transcript.snapshot()?;
            for (t, b) in dtls13_auth::answer(&request, &mut self.credentials, &mut th)? {
                self.transcript.push(&whole(t, &b)?);
                flight.push((t, b, 2));
            }
        }
        let c_hs = self.c_hs.as_ref().ok_or(Error::Invalid("secret"))?;
        let verify = sched.finished(c_hs.as_bytes(), &self.transcript.current()?)?;
        let w = whole(HT_FINISHED, &verify)?;
        self.transcript.push(&w);
        flight.push((HT_FINISHED, verify, 2));
        self.conn.base_transcript = Some(self.transcript.snapshot()?);
        if self.cfg.post_handshake_auth && !self.psk_external {
            self.conn.pha_client = Some(PhaClient {
                credentials: core::mem::take(&mut self.credentials),
                policy: self.cert_policy,
                cnsa2: self.conn.cnsa2,
            });
        }
        // No ticket of a connection with a certificate beside an external PSK is kept.
        if let (false, Some(name), Some(suite)) = (
            self.cert_with_psk,
            self.cfg.server_name.clone(),
            self.conn.suite,
        ) {
            let res = sched.resumption_secret(&self.transcript.current()?)?;
            self.conn.ticket_ctx = Some(TicketCtx {
                resumption_secret: res,
                alg: alg_of(suite),
                suite: suite.code(),
                server_name: name,
                alpn: self.alpn.clone(),
            });
        }
        self.conn.link.start_flight(Kind::Main, flight, now)?;
        self.conn.link.active_tx = 3;
        self.st = St::Connected;
        self.conn.establish();
        Ok(())
    }

    fn start_early_data(&mut self, client_hello: &[u8]) -> Result<()> {
        let p = self.psk.as_ref().ok_or(Error::Invalid("no PSK"))?;
        let params = p.early_candidate().ok_or(Error::Invalid("no early data"))?;
        let suite = Tls13Suite::from_code(params.suite).ok_or(Error::Invalid("early suite"))?;
        let max = u64::from(params.max_early_data_size);
        let (secret, _) = p.early_secret_of(client_hello)?;
        self.conn.link.install_tx(1, suite, secret.as_bytes())?;
        self.early = EarlyState::Offered;
        self.early_max = max;
        Ok(())
    }

    /// Gives the engine the credentials it may answer a server's `CertificateRequest` with, in order of preference (the
    /// first whose signer has a scheme the request lists; RFC 9846 sections 4.4.2 and 4.5.1). Without any, the answer
    /// is an empty Certificate (or the alert of [`Client::set_certificate_request_policy`]). Call it before the
    /// handshake reaches the request; they serve post-handshake requests too when
    /// [`Config::post_handshake_auth`] is set.
    pub fn set_client_credentials(&mut self, credentials: Vec<ClientCredential>) {
        self.credentials = credentials;
    }

    /// What to do with a `CertificateRequest` no credential fits: answer with an empty Certificate (the default) or end
    /// the handshake with an alert.
    pub fn set_certificate_request_policy(&mut self, policy: CertificateRequestPolicy) {
        if self.conn.cnsa2 && !matches!(policy, CertificateRequestPolicy::Abort(_)) {
            // An empty client Certificate is outside CNSA 2.0 (see `crate::cnsa2`).
            self.refused = true;
            return;
        }
        self.cert_policy = policy;
    }

    /// The connection IDs in use: `(received with, sent with)`, or `None` when none was negotiated.
    #[must_use]
    pub fn connection_ids(&self) -> Option<(&[u8], &[u8])> {
        self.conn
            .cid
            .as_ref()
            .map(|s| (s.own.as_slice(), s.peer.as_slice()))
    }

    /// Sends `NewConnectionId` (RFC 9147 section 9): the connection IDs the server is to send with, all as long as this
    /// client's own. With `immediate` (`cid_immediate`) the server uses one at once; otherwise they are spare. They are
    /// accepted from now on.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when no connection ID was negotiated for receiving, one is already unacknowledged or a connection ID
    /// has the wrong length.
    pub fn send_new_connection_ids(
        &mut self,
        now_ms: u64,
        cids: &[Vec<u8>],
        immediate: bool,
    ) -> Result<()> {
        self.conn.send_new_cids(now_ms, cids, immediate)
    }

    /// Sends `RequestConnectionId` for `num_cids` more connection IDs of the server (section 9 paragraph 9).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when no connection ID is sent with or an earlier request is unfulfilled.
    pub fn request_connection_ids(&mut self, now_ms: u64, num_cids: u8) -> Result<()> {
        self.conn.request_cids(now_ms, num_cids)
    }

    /// Sends with the next spare connection ID the server supplied (a new path; section 9 paragraph 6). False when none.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when no connection ID was negotiated.
    pub fn use_spare_connection_id(&mut self) -> Result<bool> {
        self.conn.use_spare_cid()
    }

    /// The first ClientHello's body with the empty `legacy_cookie` taken out: the TLS form a DTLS 1.2 engine adopts
    /// ([`crate::dtls::Client::continue_after_client_hello`]).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` before a ClientHello was built or when it does not parse.
    pub(crate) fn first_hello_tls_form(&self) -> Result<Vec<u8>> {
        let b = &self.first_hello;
        let sid = usize::from(*b.get(34).ok_or(Error::Invalid("ClientHello"))?);
        let at = 35 + sid;
        if b.get(at) != Some(&0) {
            return Err(Error::Invalid("ClientHello legacy_cookie"));
        }
        let mut out = b[..at].to_vec();
        out.extend_from_slice(&b[at + 1..]);
        Ok(out)
    }

    /// Takes the engine apart: the Authenticator, the credentials and the policy the caller gave (a dual-stack client
    /// hands them to the DTLS 1.2 engine).
    pub(crate) fn into_parts(self) -> (A, Vec<ClientCredential>, CertificateRequestPolicy) {
        (self.auth, self.credentials, self.cert_policy)
    }

    /// True when both sides exchanged `rrc` (RFC 9853 section 3).
    #[must_use]
    pub const fn rrc_negotiated(&self) -> bool {
        self.conn.rrc.is_some()
    }

    /// Starts a return routability check of the peer's new address (RFC 9853 section 5): `enhanced` sends the
    /// `path_challenge` on the current path with everything else (section 5.2), otherwise it is the datagram of
    /// [`Client::poll_path_probe`], which the caller sends to the **new** address (section 5.1). The answer arrives as
    /// [`Event::PathValidation`]; so does the timer's expiry. The cookie is eight fresh random octets.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when `rrc` was not negotiated, the handshake is not complete or a check is under way;
    /// the random source's error.
    pub fn begin_path_validation(&mut self, now_ms: u64, enhanced: bool) -> Result<()> {
        let cookie: [u8; 8] = draw(self.rng.as_mut())?;
        self.conn.rrc_begin(now_ms, cookie, enhanced)
    }

    /// The next datagram to send to the **new** address (a basic check's `path_challenge`).
    pub fn poll_path_probe(&mut self) -> Option<Vec<u8>> {
        self.conn.rrc.as_mut()?.probe_out.pop_front()
    }

    /// The next datagram answering a `path_challenge`: it goes to the **source address of the datagram that brought the
    /// challenge** (RFC 9853 section 5.4), not to the address the association sends to.
    pub fn poll_path_response(&mut self) -> Option<Vec<u8>> {
        self.conn.rrc.as_mut()?.reply_out.pop_front()
    }

    /// Whether the path a `path_challenge` arrives on is the preferred one (the default): `path_response`, otherwise
    /// `path_drop` (RFC 9853 section 5.2). A caller that migrated voluntarily sets it false for the old path.
    pub fn set_current_path_preferred(&mut self, preferred: bool) {
        if let Some(r) = self.conn.rrc.as_mut() {
            r.prefer_current = preferred;
        }
    }

    /// What became of the early data this client offered.
    #[must_use]
    pub const fn early_data_state(&self) -> EarlyState {
        self.early
    }

    /// True when the server took up `tls_cert_with_extern_psk` (RFC 9973): the external PSK is in the key schedule and
    /// the server authenticates with its certificate. See [`PskOffer::with_certificate`].
    #[must_use]
    pub const fn external_psk_with_certificate(&self) -> bool {
        self.cert_with_psk
    }

    /// True when the server accepted a PSK: a resumed or externally keyed handshake, and then no certificate is used,
    /// unless [`Client::external_psk_with_certificate`].
    #[must_use]
    pub const fn psk_accepted(&self) -> bool {
        self.psk_accepted
    }

    /// Sends early data (0-RTT) as one record in epoch 1 (RFC 9147 sections 5.6 and 6.1), while the server has not
    /// rejected it and the handshake is not complete. The data is not retransmitted (it is application data) and can
    /// be replayed: use it only for what is safe to be seen twice. EndOfEarlyData does not exist in DTLS 1.3.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when early data was not offered or was rejected, or the handshake is over;
    /// `Error::TooLong` beyond the `max_early_data_size` of the PSK or for data that does not fit one datagram
    /// (nothing is sent in those cases).
    pub fn send_early_data(&mut self, data: &[u8]) -> Result<()> {
        if !matches!(self.early, EarlyState::Offered | EarlyState::Accepted)
            || self.conn.phase != Phase::Handshaking
            || self.st == St::Connected
        {
            return Err(Error::Invalid("early data is not being offered"));
        }
        let total = self.early_sent.saturating_add(data.len() as u64);
        if total > self.early_max {
            return Err(Error::TooLong("more early data than the PSK allows"));
        }
        self.conn.link.send_app_in(1, data)?;
        self.early_sent = total;
        Ok(())
    }

    /// The tickets received on this association, turned into PSKs under the DTLS 1.3 labels (RFC 9846 section 4.7.1
    /// with RFC 9147 section 5.9), ready for [`PskOffer::ticket`] of a later association. Needs
    /// [`Config::server_name`]. At most eight are kept; calling this empties the list.
    pub fn take_tickets(&mut self) -> Vec<Ticket13> {
        core::mem::take(&mut self.conn.tickets)
    }

    /// Sends application data as one record in one datagram.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` before the handshake is complete or after the association ends; `Error::TooLong` when the
    /// data does not fit one datagram (see [`Client::record_expansion`]).
    pub fn send_application_data(&mut self, now_ms: u64, data: &[u8]) -> Result<()> {
        self.conn.send_application_data(now_ms, data)
    }

    /// The keying material exporter (RFC 9846 section 7.5 under the `dtls13` labels of RFC 9147 section 5.9): `length`
    /// octets for `label` and `context`, an absent context being the empty one. Both ends of an association get the
    /// same octets. It uses the `exporter_secret`; there is no early exporter.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` before the handshake is complete or after a failure, and the errors of
    /// [`Tls13Exporter::export`](crate::exporter::Tls13Exporter::export) for a reserved or oversize label, context or
    /// length.
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> Result<Vec<u8>> {
        self.conn.export_keying_material(label, context, length)
    }

    /// Whether the datagram of the last [`Client::handle_datagram`] carried a record that authenticated and is newer,
    /// by epoch and sequence number, than every record before it: the first two conditions of RFC 9146 section 6 for
    /// sending to a new source address. The third, that the address receives, is a return routability check or the
    /// application's own; [`crate::dtls13_assoc::PeerAddress`] applies the whole rule.
    #[must_use]
    pub const fn received_newest_record(&self) -> bool {
        self.conn.link.newest_in_datagram()
    }

    /// How the last return routability check ended, once.
    pub(crate) fn take_path_outcome(&mut self) -> Option<PathOutcome> {
        self.conn.path_result.take()
    }

    /// Starts a `KeyUpdate` (RFC 9147 section 8); `request_peer` asks the server to update as well. Records go out
    /// under the new keys only after the `KeyUpdate` is acknowledged ([`Event::KeyUpdated`]).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when not established or one is still unacknowledged; `Error::TooLong` at the epoch limit.
    pub fn key_update(&mut self, now_ms: u64, request_peer: bool) -> Result<()> {
        self.conn.key_update(now_ms, request_peer)
    }

    /// Closes: queues a `close_notify` (alerts are not retransmitted, RFC 9147 section 5.10).
    ///
    /// # Errors
    ///
    /// When the association is already over or closing.
    pub fn close(&mut self) -> Result<()> {
        self.conn.close()
    }

    /// The authenticator the caller gave.
    #[must_use]
    pub const fn authenticator(&self) -> &A {
        &self.auth
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{ServerAuth, Verdict};

    struct Accept;

    impl Authenticator for Accept {
        fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
            Verdict::Accept
        }
    }

    struct Zero;

    impl Random for Zero {
        fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), crate::tls::RandomError> {
            out.fill(7);
            Ok(())
        }
    }

    /// RFC 9973 section 5: `tls_cert_with_extern_psk` in an entry of the server's Certificate is `illegal_parameter`,
    /// where another extension nobody asked for is `unsupported_extension`.
    #[test]
    fn a_server_certificate_entry_with_the_external_psk_extension_is_illegal_parameter() {
        let mut c = Client::new(Config::default(), Box::new(Zero), Accept, 0).unwrap();
        let body = |typ: u8| [0, 0, 0, 10, 0, 0, 1, 0xaa, 0, 4, 0, typ, 0, 0];
        for (typ, alert) in [
            (33, Alert::IllegalParameter),
            (5, Alert::UnsupportedExtension),
        ] {
            assert_eq!(c.on_certificate(&body(typ), &[]), Err(Error::Alert(alert)));
        }
    }
}
