//! Resumption, the exporter, the accessors and KeyUpdate of the combined client `tls::Client` against the crate's own
//! test-peer servers (`tls13_server`, `tls12_server`) over the record layer in memory. Sources, decisions and the
//! mutation table: `docs/notes/tls-facade2.md`. The scripted-peer tests of the facade are in `tls_facade.rs`.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::items_after_statements
)]

mod cache_support;
mod common;
mod facade_support;
mod tls12_support;

use common::sha256;
use common::tls13_peer::{Alg, HmacFor, fake_chain, signing_key};
use facade_support::{FAuth, hello_of, rng};
use tls12_support::{TestSigner as Signer12, chain, random, tls_prf};
use tlskit::auth::SignatureScheme;
use tlskit::exporter::CertSignatureHash;
use tlskit::resume::{MemorySessionStore, Policy12};
use tlskit::tls::{Client, ConfigBuilder, ConfigError, Event, ExtendedMainSecret, ProtocolVersion};
use tlskit::tls12_msg::CipherSuite as Suite12;
use tlskit::tls12_server::{Credential, Server as Server12, ServerConfig as ServerConfig12};
use tlskit::tls12_server_resume::{Resumption12, SessionCache12};
use tlskit::tls13::{
    CipherSuite, NamedGroup, Server as Server13, ServerConfig as ServerConfig13, ServerInputs,
    Signer as Signer13,
};
use tlskit::tls13_server_resume::{Resumption13, TicketKey, TicketLedger};
use tlskit::{Error, Result, ecdsa};

const NAME: &str = "example.test";
const T0: u64 = 1_000_000;
const X25519: u16 = 0x001d;
const P256: u16 = 0x0017;
const P384: u16 = 0x0018;

// ---------------------------------------------------------------------------------------------------- servers

struct Sig13;

impl Signer13 for Sig13 {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, content: &[u8]) -> Result<Vec<u8>> {
        let sig =
            ecdsa::p256::sign_deterministic(&signing_key(), &sha256(content), &HmacFor(Alg::S256))?;
        Ok(ecdsa::p256::encode_der(&sig)?)
    }
}

/// Either server, behind the three calls a test needs.
enum Srv {
    V13(Box<Server13<Sig13>>),
    V12(Box<Server12>),
}

impl Srv {
    fn feed(&mut self, d: &[u8]) -> Result<()> {
        match self {
            Self::V13(s) => s.handle_input(d),
            Self::V12(s) => s.handle_input(d),
        }
    }
    fn take(&mut self) -> Vec<u8> {
        match self {
            Self::V13(s) => s.take_output(),
            Self::V12(s) => s.take_output(),
        }
    }
    fn send(&mut self, d: &[u8]) -> Result<()> {
        match self {
            Self::V13(s) => s.send_application_data(d),
            Self::V12(s) => s.send_application_data(d),
        }
    }
    fn connected(&self) -> bool {
        match self {
            Self::V13(s) => s.is_connected(),
            Self::V12(s) => s.is_established(),
        }
    }
    fn resumed(&self) -> bool {
        match self {
            Self::V13(s) => s.handshake().is_resumed(),
            Self::V12(s) => s.handshake().resumed(),
        }
    }
    fn data(&mut self) -> Vec<u8> {
        let mut v = Vec::new();
        match self {
            Self::V13(s) => {
                while let Some(e) = s.poll_event() {
                    if let tlskit::tls13::Event::ApplicationData(d) = e {
                        v.extend(d);
                    }
                }
            }
            Self::V12(s) => {
                while let Some(e) = s.poll_event() {
                    if let tlskit::tls12::Event::ApplicationData(d) = e {
                        v.extend(d);
                    }
                }
            }
        }
        v
    }
}

fn ticket_key() -> TicketKey {
    TicketKey::new([0x7e; 32])
}

fn server13(group_list: &[u16], alpn: &[&str], resume: Option<Resumption13>, seed: u8) -> Srv {
    let cfg = ServerConfig13 {
        cipher_suites: vec![CipherSuite(0x1301)],
        groups: group_list.iter().copied().map(NamedGroup).collect(),
        certificate_chain: fake_chain(),
        alpn: alpn.iter().map(|a| a.as_bytes().to_vec()).collect(),
        ..ServerConfig13::default()
    };
    let inputs = ServerInputs {
        random: [seed; 32],
        x25519_secret: Some([0x21; 32]),
        p256_secret: Some([0x22; 32]),
        p384_secret: Some([0x23; 48]),
    };
    let mut s = Server13::new(cfg, inputs, Sig13).expect("server 1.3");
    if let Some(r) = resume {
        s = s.with_resumption(r).expect("resumption");
    }
    Srv::V13(Box::new(s))
}

fn resumption13(now: u64, ledger: Option<&TicketLedger>, key: TicketKey) -> Resumption13 {
    // Each server draws its own nonces: two with one seed would issue the same ticket identity, which a shared ledger
    // then (rightly) calls spent.
    static SEED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x7700);
    let seed = SEED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut r = Resumption13::new(key, random(seed));
    r.now_ms = now;
    r.ledger = ledger.cloned();
    r
}

fn server12(suite: u16, resume: Option<Resumption12>) -> Srv {
    static SEED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x6e00);
    let seed = SEED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut cfg = ServerConfig12::new(vec![Credential::ecdhe(
        chain(),
        Box::new(Signer12::ecdsa_p256()),
    )]);
    cfg.cipher_suites = vec![Suite12(suite)];
    let mut s = Server12::new(cfg, random(seed)).expect("server 1.2");
    if let Some(r) = resume {
        s = s.with_resumption(r);
    }
    Srv::V12(Box::new(s))
}

fn res12(cache: Option<&SessionCache12>, tickets: bool, now: u64) -> Resumption12 {
    Resumption12 {
        cache: cache.cloned(),
        ticket_key: tickets.then(ticket_key),
        now_ms: now,
        ..Resumption12::default()
    }
}

// ---------------------------------------------------------------------------------------------------- clients

type Store = std::sync::Arc<common::Locked<MemorySessionStore>>;

fn store() -> Store {
    common::Locked::new(MemorySessionStore::new(8, Policy12::default()))
}

fn builder(store: Option<&Store>, resumption: bool) -> ConfigBuilder {
    ConfigBuilder {
        server_name: Some(NAME.into()),
        resumption,
        session_store: store.map(common::Locked::handle),
        ..tlskit::tls::Config::builder()
    }
}

fn client(b: ConfigBuilder, seed: u64, now: u64) -> Client<FAuth> {
    Client::new_at(b.build().unwrap(), rng(seed), FAuth::default(), now).expect("client")
}

/// Moves octets between the two until both are quiet; the first error either side reported.
fn run(c: &mut Client<FAuth>, s: &mut Srv, chunk: usize) -> Result<()> {
    let mut first = None;
    for _ in 0..60 {
        let (oc, os) = (c.take_output(), s.take());
        if oc.is_empty() && os.is_empty() {
            return first.map_or(Ok(()), Err);
        }
        for part in oc.chunks(chunk) {
            if let Err(e) = s.feed(part) {
                first.get_or_insert(e);
                break;
            }
        }
        for part in os.chunks(chunk) {
            if let Err(e) = c.handle_input(part) {
                first.get_or_insert(e);
                break;
            }
        }
    }
    panic!("never quiet");
}

/// Takes the client's `ClientHello`, gives it to the server and returns it parsed; `run` carries on from there.
fn open(c: &mut Client<FAuth>, s: &mut Srv) -> common::tls13_peer::ParsedClientHello {
    let out = c.take_output();
    s.feed(&out).unwrap();
    hello_of(&out)
}

fn drain(c: &mut Client<FAuth>) -> Vec<Event> {
    std::iter::from_fn(|| c.poll_event()).collect()
}

/// One round of application data both ways.
fn talk(c: &mut Client<FAuth>, s: &mut Srv) {
    assert!(c.is_established() && s.connected());
    c.send_application_data(b"client says hi").unwrap();
    s.send(b"server says hi").unwrap();
    run(c, s, usize::MAX).unwrap();
    assert_eq!(s.data(), b"client says hi");
    let got: Vec<u8> = drain(c)
        .into_iter()
        .filter_map(|e| match e {
            Event::ApplicationData(d) => Some(d),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(got, b"server says hi");
}

// ---------------------------------------------------------------------------------------------------- config rules

#[test]
fn the_resumption_switch_needs_a_store_and_a_name_and_the_clock() {
    let s = store();
    // The switch without a store, or without a name, is refused at build time, not ignored.
    assert_eq!(
        builder(None, true).build().unwrap_err(),
        ConfigError::ResumptionWithoutStore
    );
    let mut b = builder(Some(&s), true);
    b.server_name = None;
    assert_eq!(
        b.build().unwrap_err(),
        ConfigError::ResumptionWithoutServerName
    );
    // A store with the switch off is allowed (one template for connections that do and do not resume).
    let off = builder(Some(&s), false).build().unwrap();
    assert!(!off.resumption() && !off.resumption_active() && off.session_store().is_some());
    let on = builder(Some(&s), true).build().unwrap();
    assert!(on.resumption_active());
    // Resumption needs a clock: `new` refuses, `new_at` is the constructor.
    assert!(Client::new(on.clone(), rng(1), FAuth::default()).is_err());
    assert!(Client::new_at(on, rng(1), FAuth::default(), T0).is_ok());
    // Off, `new` works as ever.
    assert!(Client::new(off, rng(1), FAuth::default()).is_ok());
    assert!(format!("{:?}", builder(Some(&s), true).session_store.unwrap()).contains("(..)"));
}

// ---------------------------------------------------------------------------------------------------- the hello

#[test]
fn a_resuming_hello_asks_for_tickets_and_offers_what_is_stored() {
    let st = store();
    // Nothing stored: the hello asks for TLS 1.3 tickets (psk_key_exchange_modes, 45) and a TLS 1.2 ticket (an empty
    // session_ticket, 35), and offers no PSK (41) and no session id.
    let mut c = client(builder(Some(&st), true), 5, T0);
    let h = hello_of(&c.take_output());
    assert_eq!(h.ext(45), Some(&[1u8, 1][..]), "psk_dhe_ke only");
    assert_eq!(h.ext(35), Some(&[][..]));
    assert!(h.ext(41).is_none() && h.session_id.is_empty());
    // Switched off, even with the store present: the bytes of a configuration without a store (psk_key_exchange_modes
    // is listed either way, so a server that needs it, Schannel, is satisfied).
    let off = client(builder(Some(&st), false), 5, T0).take_output();
    let plain = client(builder(None, false), 5, T0).take_output();
    assert_eq!(off, plain);
    for t in [35u16, 41] {
        assert!(hello_of(&off).ext(t).is_none(), "extension {t}");
    }
    // Floor TLS 1.3: tickets for TLS 1.3 only, no TLS 1.2 ticket request.
    let mut b13 = builder(Some(&st), true);
    b13.floor = ProtocolVersion::Tls13;
    b13.cipher_suites.retain(|s| (0x1301..=0x1305).contains(s));
    let h = hello_of(&client(b13, 5, T0).take_output());
    assert!(h.ext(45).is_some() && h.ext(35).is_none());
    // Ceiling TLS 1.2: the other way round.
    let mut b12 = builder(Some(&st), true);
    b12.ceiling = ProtocolVersion::Tls12;
    b12.cipher_suites.retain(|s| !(0x1301..=0x1305).contains(s));
    let h = hello_of(&client(b12, 5, T0).take_output());
    assert!(h.ext(45).is_none() && h.ext(35).is_some());
}

// ---------------------------------------------------------------------------------------------------- TLS 1.3

#[test]
fn tls13_full_then_resumed_then_resumed_again() {
    let st = store();
    let ledger = cache_support::ledger13(16);
    let mut c1 = client(builder(Some(&st), true), 1, T0);
    let mut s1 = server13(
        &[X25519],
        &[],
        Some(resumption13(T0, Some(&ledger), ticket_key())),
        1,
    );
    run(&mut c1, &mut s1, usize::MAX).unwrap();
    assert!(c1.is_established() && !c1.resumed() && !s1.resumed());
    assert_eq!(c1.version(), Some(ProtocolVersion::Tls13));
    assert_eq!(c1.peer_certificates().len(), fake_chain().len());
    assert_eq!(st.lock().ticket_count(), 1, "the NewSessionTicket was kept");
    talk(&mut c1, &mut s1);

    // The ticket is single use: resumption takes it out and the resumed connection leaves a new one.
    let later = T0 + 5_000;
    let mut c2 = client(builder(Some(&st), true), 2, later);
    assert_eq!(st.lock().ticket_count(), 0, "taken by the new connection");
    let mut s2 = server13(
        &[X25519],
        &[],
        Some(resumption13(later, Some(&ledger), ticket_key())),
        2,
    );
    let h = open(&mut c2, &mut s2);
    assert!(h.ext(41).is_some(), "pre_shared_key offered");
    run(&mut c2, &mut s2, 7).unwrap();
    assert!(c2.resumed() && s2.resumed(), "resumed");
    assert_eq!(
        c2.authenticator().unwrap().calls,
        0,
        "no Certificate to authenticate"
    );
    assert!(c2.peer_certificates().is_empty());
    assert_eq!(
        c2.signature_scheme(),
        None,
        "a resumed handshake has no CertificateVerify"
    );
    assert_eq!(
        c2.named_group(),
        Some(X25519),
        "psk_dhe_ke keeps the key exchange"
    );
    assert_eq!(st.lock().ticket_count(), 1);
    talk(&mut c2, &mut s2);

    // And again, from the ticket the resumed connection left.
    let mut c3 = client(builder(Some(&st), true), 3, later + 1);
    let mut s3 = server13(
        &[X25519],
        &[],
        Some(resumption13(later + 1, Some(&ledger), ticket_key())),
        3,
    );
    run(&mut c3, &mut s3, usize::MAX).unwrap();
    assert!(c3.resumed() && s3.resumed());
}

#[test]
fn tls13_resumption_through_a_hello_retry_request() {
    let st = store();
    let mut c1 = client(builder(Some(&st), true), 1, T0);
    let mut s1 = server13(&[P256], &[], Some(resumption13(T0, None, ticket_key())), 1);
    run(&mut c1, &mut s1, usize::MAX).unwrap();
    assert_eq!(c1.named_group(), Some(P256), "the group of the retry");
    assert_eq!(st.lock().ticket_count(), 1);
    let mut c2 = client(builder(Some(&st), true), 2, T0 + 1000);
    let mut s2 = server13(
        &[P256],
        &[],
        Some(resumption13(T0 + 1000, None, ticket_key())),
        2,
    );
    run(&mut c2, &mut s2, usize::MAX).unwrap();
    assert!(c2.resumed() && s2.resumed());
    talk(&mut c2, &mut s2);
}

#[test]
fn tls13_a_server_that_refuses_the_ticket_gets_a_full_handshake() {
    let st = store();
    let mut c1 = client(builder(Some(&st), true), 1, T0);
    let mut s1 = server13(
        &[X25519],
        &[],
        Some(resumption13(T0, None, ticket_key())),
        1,
    );
    run(&mut c1, &mut s1, usize::MAX).unwrap();
    // The second server has another ticket key: it cannot open the ticket and goes on without it.
    let mut c2 = client(builder(Some(&st), true), 2, T0 + 1000);
    let mut s2 = server13(
        &[X25519],
        &[],
        Some(resumption13(T0 + 1000, None, TicketKey::new([0x11; 32]))),
        2,
    );
    run(&mut c2, &mut s2, usize::MAX).unwrap();
    assert!(!c2.resumed() && !s2.resumed());
    assert_eq!(
        c2.authenticator().unwrap().calls,
        1,
        "a full handshake authenticated the server"
    );
    assert!(c2.signature_scheme().is_some());
    assert_eq!(
        st.lock().ticket_count(),
        1,
        "the new connection left a new ticket"
    );
    talk(&mut c2, &mut s2);
    // A server without resumption at all: the offer is ignored the same way.
    let mut c3 = client(builder(Some(&st), true), 3, T0 + 2000);
    let mut s3 = server13(&[X25519], &[], None, 3);
    run(&mut c3, &mut s3, usize::MAX).unwrap();
    assert!(!c3.resumed());
    talk(&mut c3, &mut s3);
}

#[test]
fn tls13_a_ticket_for_another_name_is_not_offered() {
    let st = store();
    let mut c1 = client(builder(Some(&st), true), 1, T0);
    let mut s1 = server13(
        &[X25519],
        &[],
        Some(resumption13(T0, None, ticket_key())),
        1,
    );
    run(&mut c1, &mut s1, usize::MAX).unwrap();
    let mut other = builder(Some(&st), true);
    other.server_name = Some("other.test".into());
    let mut c2 = client(other, 2, T0 + 10);
    assert_eq!(
        st.lock().ticket_count(),
        1,
        "still there: it is for example.test"
    );
    assert!(hello_of(&c2.take_output()).ext(41).is_none());
}

#[test]
fn tls13_alpn_is_answered_on_the_full_and_the_resumed_handshake() {
    let st = store();
    let b = |s: &Store| {
        let mut b = builder(Some(s), true);
        b.alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        b
    };
    let mut c1 = client(b(&st), 1, T0);
    let mut s1 = server13(
        &[X25519],
        &["http/1.1"],
        Some(resumption13(T0, None, ticket_key())),
        1,
    );
    run(&mut c1, &mut s1, usize::MAX).unwrap();
    assert_eq!(c1.alpn_protocol().as_deref(), Some(&b"http/1.1"[..]));
    let mut c2 = client(b(&st), 2, T0 + 5);
    let mut s2 = server13(
        &[X25519],
        &["http/1.1"],
        Some(resumption13(T0 + 5, None, ticket_key())),
        2,
    );
    run(&mut c2, &mut s2, usize::MAX).unwrap();
    assert!(c2.resumed());
    assert_eq!(c2.alpn_protocol().as_deref(), Some(&b"http/1.1"[..]));
}

// ---------------------------------------------------------------------------------------------------- TLS 1.2

#[test]
fn tls12_resumption_by_session_id_and_by_ticket() {
    for (by_ticket, suite) in [(false, 0xc02b_u16), (true, 0xc02c), (false, 0xcca9)] {
        let st = store();
        let cache = cache_support::cache12(4);
        let mk = |now| {
            let r = if by_ticket {
                res12(None, true, now)
            } else {
                res12(Some(&cache), false, now)
            };
            server12(suite, Some(r))
        };
        let mut c1 = client(builder(Some(&st), true), 1, T0);
        let mut s1 = mk(T0);
        run(&mut c1, &mut s1, 211).unwrap();
        assert_eq!(c1.version(), Some(ProtocolVersion::Tls12));
        assert!(!c1.resumed() && !s1.resumed());
        assert_eq!(c1.named_group(), Some(X25519));
        assert_eq!(
            c1.signature_scheme(),
            Some(SignatureScheme::ECDSA_SECP256R1_SHA256)
        );
        assert_eq!(st.lock().session_count(), 1, "the session was kept");
        talk(&mut c1, &mut s1);

        let later = T0 + 60_000;
        let mut c2 = client(builder(Some(&st), true), 2, later);
        let mut s2 = mk(later);
        let h = open(&mut c2, &mut s2);
        if by_ticket {
            assert!(
                h.ext(35).is_some_and(|t| !t.is_empty()),
                "the ticket is in the hello"
            );
        } else {
            assert!(
                !h.session_id.is_empty() && h.ext(35) == Some(&[][..]),
                "id and a ticket request"
            );
        }
        assert!(h.ext(23).is_some(), "extended_master_secret");
        run(&mut c2, &mut s2, 1).unwrap();
        assert!(
            c2.resumed() && s2.resumed(),
            "{suite:#x} by_ticket={by_ticket}"
        );
        assert_eq!(c2.version(), Some(ProtocolVersion::Tls12));
        assert_eq!(c2.cipher_suite(), Some(suite));
        assert_eq!(c2.authenticator().unwrap().calls, 0);
        assert_eq!(
            c2.named_group(),
            None,
            "no key exchange in an abbreviated handshake"
        );
        assert_eq!(c2.signature_scheme(), None);
        assert_eq!(c2.extended_main_secret(), Some(true));
        talk(&mut c2, &mut s2);
        // A TLS 1.2 session is reusable.
        let mut c3 = client(builder(Some(&st), true), 3, later + 1);
        let mut s3 = mk(later + 1);
        run(&mut c3, &mut s3, usize::MAX).unwrap();
        assert!(c3.resumed() && s3.resumed());
        talk(&mut c3, &mut s3);
    }
}

#[test]
fn tls12_a_server_that_forgot_the_session_gets_a_full_handshake() {
    let st = store();
    let cache = cache_support::cache12(4);
    let mut c1 = client(builder(Some(&st), true), 1, T0);
    let mut s1 = server12(0xc02b, Some(res12(Some(&cache), false, T0)));
    run(&mut c1, &mut s1, usize::MAX).unwrap();
    assert_eq!(st.lock().session_count(), 1);
    // A new server with an empty cache: the id is not echoed, the handshake is a full one, a new session is stored.
    let empty = cache_support::cache12(4);
    let mut c2 = client(builder(Some(&st), true), 2, T0 + 1000);
    let mut s2 = server12(0xc02b, Some(res12(Some(&empty), false, T0 + 1000)));
    run(&mut c2, &mut s2, usize::MAX).unwrap();
    assert!(!c2.resumed() && !s2.resumed());
    assert_eq!(c2.authenticator().unwrap().calls, 1);
    assert_eq!(c2.named_group(), Some(X25519));
    assert_eq!(
        st.lock().session_count(),
        2,
        "the new session next to the old one"
    );
    talk(&mut c2, &mut s2);
    // A server with no resumption at all.
    let mut c3 = client(builder(Some(&st), true), 3, T0 + 2000);
    let mut s3 = server12(0xc02b, None);
    run(&mut c3, &mut s3, usize::MAX).unwrap();
    assert!(!c3.resumed());
    talk(&mut c3, &mut s3);
}

#[test]
fn tls12_a_failed_connection_makes_the_client_forget_the_session() {
    let st = store();
    let cache = cache_support::cache12(4);
    let mut c1 = client(builder(Some(&st), true), 1, T0);
    let mut s1 = server12(0xc02b, Some(res12(Some(&cache), false, T0)));
    run(&mut c1, &mut s1, usize::MAX).unwrap();
    assert_eq!(st.lock().session_count(), 1);
    // The resumed connection is damaged in flight: the client ends it with a fatal alert, and the session it used
    // must not be offered again (RFC 5246 section 7.2.2).
    let mut c2 = client(builder(Some(&st), true), 2, T0 + 1000);
    let mut s2 = server12(0xc02b, Some(res12(Some(&cache), false, T0 + 1000)));
    let hello = c2.take_output();
    s2.feed(&hello).unwrap();
    let mut flight = s2.take();
    let n = flight.len();
    flight[n - 3] ^= 0x55; // inside the server's Finished
    assert!(c2.handle_input(&flight).is_err());
    assert!(c2.is_closed());
    assert_eq!(st.lock().session_count(), 0, "removed");
}

#[test]
fn tls12_ceiling_resumption_and_the_extended_main_secret_policy() {
    let st = store();
    let cache = cache_support::cache12(4);
    let b = |s: &Store| {
        let mut b = builder(Some(s), true);
        b.ceiling = ProtocolVersion::Tls12;
        b.cipher_suites.retain(|c| !(0x1301..=0x1305).contains(c));
        b
    };
    let mut c1 = client(b(&st), 1, T0);
    let mut s1 = server12(0xc02b, Some(res12(Some(&cache), false, T0)));
    run(&mut c1, &mut s1, usize::MAX).unwrap();
    assert!(!c1.resumed());
    assert_eq!(st.lock().session_count(), 1);
    let mut c2 = client(b(&st), 2, T0 + 1);
    let mut s2 = server12(0xc02b, Some(res12(Some(&cache), false, T0 + 1)));
    let h = open(&mut c2, &mut s2);
    assert!(
        !h.session_id.is_empty(),
        "the stored id is the hello's session id"
    );
    run(&mut c2, &mut s2, usize::MAX).unwrap();
    assert!(c2.resumed() && s2.resumed());
    talk(&mut c2, &mut s2);
    // With the extended main secret switched off, a session that has it is not offered (the hello would lack the
    // extension, which RFC 7627 section 5.3 requires of an abbreviated handshake).
    let mut off = b(&st);
    off.extended_main_secret = ExtendedMainSecret::Off;
    let mut c3 = client(off, 3, T0 + 2);
    let h = hello_of(&c3.take_output());
    assert!(h.session_id.is_empty() && h.ext(23).is_none());
}

// ---------------------------------------------------------------------------------------------------- fallback

#[test]
fn version_fallback_a_tls12_only_server_after_a_tls13_ticket() {
    // The store holds a TLS 1.3 ticket and a TLS 1.2 session for the name. The combined hello offers both; a TLS 1.2
    // server resumes the session, a TLS 1.3 server resumes the ticket.
    let st = store();
    let cache = cache_support::cache12(4);
    let ledger = cache_support::ledger13(8);
    let mut c = client(builder(Some(&st), true), 1, T0);
    let mut s = server13(
        &[X25519],
        &[],
        Some(resumption13(T0, Some(&ledger), ticket_key())),
        1,
    );
    run(&mut c, &mut s, usize::MAX).unwrap();
    let mut c = client(builder(Some(&st), true), 2, T0);
    let mut s = server12(0xc02b, Some(res12(Some(&cache), false, T0)));
    run(&mut c, &mut s, usize::MAX).unwrap();
    assert_eq!(c.version(), Some(ProtocolVersion::Tls12));
    assert_eq!(
        {
            let g = st.lock();
            (g.ticket_count(), g.session_count())
        },
        (0, 1),
        "the 1.3 ticket was spent by the hello"
    );
    // Refill the TLS 1.3 ticket.
    let mut c = client(builder(Some(&st), true), 3, T0 + 1);
    let mut s = server13(
        &[X25519],
        &[],
        Some(resumption13(T0 + 1, Some(&ledger), ticket_key())),
        3,
    );
    run(&mut c, &mut s, usize::MAX).unwrap();
    assert!(!c.resumed(), "no ticket to offer, so a full handshake");
    assert_eq!(
        {
            let g = st.lock();
            (g.ticket_count(), g.session_count())
        },
        (1, 1)
    );

    // Now both are stored: the hello carries the PSK and the TLS 1.2 session id together.
    let mut c = client(builder(Some(&st), true), 4, T0 + 2);
    let hello = c.take_output();
    let h = hello_of(&hello);
    assert!(h.ext(41).is_some(), "PSK");
    assert!(!h.session_id.is_empty(), "the TLS 1.2 session id");
    assert!(h.ext(35).is_some(), "ticket extension present");
    // ... a TLS 1.2 only server resumes the TLS 1.2 session from that very hello.
    let mut s = server12(0xc02b, Some(res12(Some(&cache), false, T0 + 2)));
    s.feed(&hello).unwrap();
    run(&mut c, &mut s, usize::MAX).unwrap();
    assert_eq!(c.version(), Some(ProtocolVersion::Tls12));
    assert!(c.resumed() && s.resumed());
    talk(&mut c, &mut s);
    // ... and a TLS 1.3 server resumes the PSK from an identical one (the TLS 1.3 ticket was spent: store it again).
    let mut c = client(builder(Some(&st), true), 5, T0 + 3);
    let mut s = server13(
        &[X25519],
        &[],
        Some(resumption13(T0 + 3, Some(&ledger), ticket_key())),
        5,
    );
    run(&mut c, &mut s, usize::MAX).unwrap();
    assert_eq!(c.version(), Some(ProtocolVersion::Tls13));
    assert!(
        !c.resumed(),
        "the ticket of the previous hello was spent on the TLS 1.2 server"
    );
}

// ---------------------------------------------------------------------------------------------------- accessors

#[test]
fn the_accessors_report_what_was_negotiated() {
    // TLS 1.3, every group; the answer names the group and the scheme.
    for (g, name) in [(X25519, "x25519"), (P256, "secp256r1"), (P384, "secp384r1")] {
        let mut b = builder(None, false);
        b.alpn = vec![b"h2".to_vec()];
        let mut c = client(b, 1, 0);
        assert_eq!(
            (c.named_group(), c.signature_scheme(), c.version()),
            (None, None, None)
        );
        let mut s = server13(&[g], &["h2"], None, 1);
        run(&mut c, &mut s, usize::MAX).unwrap();
        assert_eq!(c.named_group(), Some(g));
        assert_eq!(c.named_group_name(), Some(name));
        assert_eq!(
            c.signature_scheme(),
            Some(SignatureScheme::ECDSA_SECP256R1_SHA256)
        );
        assert_eq!(c.signature_scheme_name(), Some("ecdsa_secp256r1_sha256"));
        assert_eq!(c.cipher_suite(), Some(0x1301));
        assert_eq!(c.version(), Some(ProtocolVersion::Tls13));
        assert_eq!(c.alpn_protocol().as_deref(), Some(&b"h2"[..]));
        assert_eq!(c.extended_main_secret(), Some(true));
        assert!(!c.resumed());
    }
    // TLS 1.2: group of the ServerKeyExchange, the scheme it was signed with.
    for (suite, g) in [(0xc02b_u16, X25519), (0xc02c, P256), (0xcca9, P384)] {
        let mut c = client(builder(None, false), 1, 0);
        let mut sc = ServerConfig12::new(vec![Credential::ecdhe(
            chain(),
            Box::new(Signer12::ecdsa_p256()),
        )]);
        sc.cipher_suites = vec![Suite12(suite)];
        sc.groups = vec![tlskit::tls12_msg::NamedGroup(g)];
        let mut s = Srv::V12(Box::new(Server12::new(sc, random(9)).unwrap()));
        run(&mut c, &mut s, usize::MAX).unwrap();
        assert_eq!(c.version(), Some(ProtocolVersion::Tls12));
        assert_eq!(c.named_group(), Some(g), "{suite:#x}");
        assert_eq!(
            c.signature_scheme(),
            Some(SignatureScheme::ECDSA_SECP256R1_SHA256)
        );
        assert_eq!(c.cipher_suite(), Some(suite));
        assert_eq!(c.alpn_protocol(), None, "not offered, not answered");
        assert_eq!(c.extended_main_secret(), Some(true));
        if let Srv::V12(s) = &s {
            assert_eq!(s.handshake().group().map(|g| g.0), c.named_group());
            assert_eq!(s.handshake().signature_scheme(), c.signature_scheme());
        }
    }
    // The names.
    assert_eq!(tlskit::tls::group_name(0x0019), Some("secp521r1"));
    assert_eq!(tlskit::tls::group_name(0x1234), None);
    assert_eq!(
        tlskit::tls::signature_scheme_name(0x0804),
        Some("rsa_pss_rsae_sha256")
    );
    assert_eq!(
        tlskit::tls::signature_scheme_name(0x0401),
        Some("rsa_pkcs1_sha256")
    );
    assert_eq!(tlskit::tls::signature_scheme_name(0x0807), Some("ed25519"));
    assert_eq!(tlskit::tls::signature_scheme_name(0x0000), None);
}

#[test]
fn the_engine_clients_report_the_same() {
    // tls13::Client and tls12::Client carry the accessors too (the CLI drives them directly for nothing now, but
    // an application that picked an engine wants the group as well).
    use tlskit::tls13::{Client as C13, ClientInputs, Config as Cfg13};
    let inputs = ClientInputs {
        random: [1; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([2; 32]),
        p256_secret: None,
        p384_secret: None,
    };
    let cfg = Cfg13 {
        server_name: Some(NAME.into()),
        supported_groups: vec![X25519],
        key_share_groups: vec![NamedGroup(X25519)],
        ..Cfg13::default()
    };
    let mut c = C13::new(cfg, inputs, FAuth::default()).unwrap();
    assert_eq!(
        (
            c.named_group(),
            c.server_signature_scheme(),
            c.cipher_suite()
        ),
        (None, None, None)
    );
    let mut s = server13(&[X25519], &[], None, 1);
    for _ in 0..10 {
        let o = c.take_output();
        s.feed(&o).unwrap();
        let so = s.take();
        if so.is_empty() && o.is_empty() {
            break;
        }
        c.handle_input(&so).unwrap();
    }
    assert!(c.is_connected());
    assert_eq!(c.named_group(), Some(NamedGroup(X25519)));
    assert_eq!(
        c.server_signature_scheme(),
        Some(SignatureScheme::ECDSA_SECP256R1_SHA256)
    );
    assert_eq!(c.cipher_suite(), Some(CipherSuite(0x1301)));
    assert_eq!(c.alpn_protocol(), None);

    use tlskit::tls12::{Client as C12, Config as Cfg12};
    let cfg = Cfg12 {
        server_name: Some(NAME.into()),
        ..Cfg12::default()
    };
    let mut c = C12::new(cfg, random(5), FAuth::default()).unwrap();
    let mut s = server12(0xc02b, None);
    for _ in 0..10 {
        let o = c.take_output();
        s.feed(&o).unwrap();
        let so = s.take();
        if so.is_empty() && o.is_empty() {
            break;
        }
        c.handle_input(&so).unwrap();
    }
    assert!(c.is_established());
    assert_eq!(c.named_group().map(|g| g.0), Some(X25519));
    assert_eq!(
        c.server_signature_scheme(),
        Some(SignatureScheme::ECDSA_SECP256R1_SHA256)
    );
    assert_eq!(c.cipher_suite(), Some(Suite12(0xc02b)));
    assert!(c.extended_master_secret());
    assert_eq!(c.alpn_protocol(), None);
}

// ---------------------------------------------------------------------------------------------------- exporter

/// `HKDF-Expand-Label` of RFC 9846 section 7.1, written out with HMAC alone (no `hkdf` module of the crate).
fn expand_label(secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
    use tlskit::hmac::Hmac;
    use tlskit::sha2::Sha256;
    let full = format!("tls13 {label}");
    let mut info = Vec::new();
    info.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
    info.push(u8::try_from(full.len()).unwrap());
    info.extend_from_slice(full.as_bytes());
    info.push(u8::try_from(context.len()).unwrap());
    info.extend_from_slice(context);
    let mut out = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    let mut i = 1u8;
    while out.len() < len {
        let mut m = Hmac::<Sha256>::new(secret);
        m.update(&prev);
        m.update(&info);
        m.update(&[i]);
        prev = m.finalize().as_bytes().to_vec();
        out.extend_from_slice(&prev);
        i += 1;
    }
    out.truncate(len);
    out
}

/// The TLS 1.3 exporter by the RFC's formula (SHA-256 suite): `HKDF-Expand-Label(Derive-Secret(exporter_secret,
/// label, ""), "exporter", Hash(context), len)`.
fn reference13(exporter_secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
    let label = std::str::from_utf8(label).unwrap();
    let derived = expand_label(exporter_secret, label, &sha256(b""), 32);
    expand_label(&derived, "exporter", &sha256(context), len)
}

#[test]
fn tls13_exporter_and_channel_bindings_match_the_formula_and_the_peer() {
    let mut c = client(builder(None, false), 1, 0);
    let mut s = server13(&[X25519], &[], None, 1);
    assert!(
        c.export_keying_material(b"EXPERIMENTAL x", None, 8)
            .is_err(),
        "before the handshake"
    );
    run(&mut c, &mut s, usize::MAX).unwrap();
    let secret = c
        .tls13_secrets()
        .unwrap()
        .exporter_secret()
        .unwrap()
        .to_vec();
    if let Srv::V13(srv) = &s {
        assert_eq!(
            srv.handshake().secrets().exporter_secret().unwrap(),
            secret.as_slice()
        );
    }
    for (label, ctx, n) in [
        (&b"EXPERIMENTAL one"[..], Some(&b"context"[..]), 32usize),
        (b"EXPERIMENTAL two", Some(&b""[..]), 16),
        (b"EXPERIMENTAL two", None, 16),
        (b"EXPERIMENTAL three", Some(&[7u8; 300][..]), 100),
    ] {
        let got = c.export_keying_material(label, ctx, n).unwrap();
        assert_eq!(got, reference13(&secret, label, ctx.unwrap_or(&[]), n));
        assert_eq!(
            c.export_keying_material_without_ems(label, ctx, n).unwrap(),
            got,
            "same on 1.3"
        );
    }
    // Absent and empty contexts are the same in TLS 1.3 and the label and the context both matter.
    let a = c
        .export_keying_material(b"EXPERIMENTAL two", None, 16)
        .unwrap();
    assert_eq!(
        a,
        c.export_keying_material(b"EXPERIMENTAL two", Some(b""), 16)
            .unwrap()
    );
    assert_ne!(
        a,
        c.export_keying_material(b"EXPERIMENTAL two", Some(b"x"), 16)
            .unwrap()
    );
    assert_ne!(
        a,
        c.export_keying_material(b"EXPERIMENTAL tw0", None, 16)
            .unwrap()
    );
    // The engine refuses a reserved label (RFC 5705's registry) and an empty request.
    assert!(
        c.export_keying_material(b"client finished", None, 16)
            .is_err()
    );
    assert!(
        c.export_keying_material(b"EXPERIMENTAL x", None, 0)
            .is_err()
    );

    // tls-exporter (RFC 9266): the label EXPORTER-Channel-Binding, empty context, 32 octets.
    let cb = c.tls_exporter_channel_binding().unwrap();
    assert_eq!(
        cb.to_vec(),
        reference13(&secret, b"EXPORTER-Channel-Binding", b"", 32)
    );
    // tls-server-end-point (RFC 5929 section 4.1): the hash of the leaf as received.
    let leaf = &fake_chain()[0];
    assert_eq!(
        c.tls_server_end_point(CertSignatureHash::Sha256)
            .unwrap()
            .as_bytes(),
        sha256(leaf).as_slice()
    );
    assert_eq!(
        c.tls_server_end_point(CertSignatureHash::Sha1)
            .unwrap()
            .as_bytes(),
        sha256(leaf).as_slice(),
        "SHA-1 signatures select SHA-256"
    );
    assert_eq!(
        c.tls_server_end_point(CertSignatureHash::Sha384)
            .unwrap()
            .as_bytes(),
        common::sha384(leaf).as_slice()
    );
}

/// The server random and the client random of a TLS 1.2 handshake, for the RFC 5705 reference.
fn randoms12(client_hello: &[u8], server_flight: &[u8]) -> ([u8; 32], [u8; 32]) {
    let ch = hello_of(client_hello).random;
    // Record header (5), handshake header (4), legacy_version (2), random (32).
    assert_eq!(
        (server_flight[0], server_flight[5]),
        (22, 2),
        "a ServerHello first"
    );
    let sr: [u8; 32] = server_flight[11..43].try_into().unwrap();
    (ch, sr)
}

#[test]
fn tls12_exporter_matches_the_prf_and_refuses_without_the_extended_main_secret() {
    for (suite, sha384) in [(0xc02b_u16, false), (0xc02c, true)] {
        let mut c = client(builder(None, false), 1, 0);
        let mut s = server12(suite, None);
        let hello = c.take_output();
        s.feed(&hello).unwrap();
        let flight = s.take();
        let (cr, sr) = randoms12(&hello, &flight);
        c.handle_input(&flight).unwrap();
        run(&mut c, &mut s, usize::MAX).unwrap();
        assert!(c.is_established());
        let master = c.tls12_main_secret().unwrap().to_vec();
        for (label, ctx, n) in [
            (&b"EXPERIMENTAL a"[..], Some(&b"ctx"[..]), 40usize),
            (b"EXPERIMENTAL a", Some(&b""[..]), 40),
            (b"EXPERIMENTAL a", None, 40),
        ] {
            let mut seed = [cr.as_slice(), sr.as_slice()].concat();
            if let Some(c) = ctx {
                seed.extend_from_slice(&u16::try_from(c.len()).unwrap().to_be_bytes());
                seed.extend_from_slice(c);
            }
            let want = tls_prf(sha384, &master, label, &seed, n);
            assert_eq!(
                c.export_keying_material(label, ctx, n).unwrap(),
                want,
                "{suite:#x} {ctx:?}"
            );
        }
        // Absent and empty contexts differ in TLS 1.2.
        assert_ne!(
            c.export_keying_material(b"EXPERIMENTAL a", None, 20)
                .unwrap(),
            c.export_keying_material(b"EXPERIMENTAL a", Some(b""), 20)
                .unwrap()
        );
        let seed = [cr.as_slice(), sr.as_slice(), &[0, 0]].concat();
        assert_eq!(
            c.tls_exporter_channel_binding().unwrap().to_vec(),
            tls_prf(sha384, &master, b"EXPORTER-Channel-Binding", &seed, 32)
        );
        assert_eq!(
            c.tls_server_end_point(CertSignatureHash::Sha256)
                .unwrap()
                .as_bytes(),
            sha256(&chain()[0]).as_slice()
        );
    }
    // Without the extended main secret (policy `OfferedAndTolerated`, a server that does not agree) the exporter
    // refuses and the explicit opt in is the only way (RFC 7627 section 5.4); the channel binding has no opt in.
    let mut b = builder(None, false);
    b.extended_main_secret = ExtendedMainSecret::OfferedAndTolerated;
    let mut c = client(b, 1, 0);
    let mut scripted = facade_support::server12();
    scripted.ems = false;
    let mut p = facade_support::Peer12::new(scripted);
    let hello = c.take_output();
    let flight = p.hello_flight(&hello);
    let (cr, sr) = randoms12(&hello, &flight);
    facade_support::feed(&mut c, &flight, usize::MAX).unwrap();
    let (wire, _) = p.second_flight(c.take_output());
    facade_support::feed(&mut c, &wire, usize::MAX).unwrap();
    assert!(c.is_established());
    assert_eq!(c.extended_main_secret(), Some(false));
    assert_eq!(
        c.export_keying_material(b"EXPERIMENTAL a", None, 16),
        Err(Error::Unsupported(
            "exporter on a session without extended master secret"
        ))
    );
    assert!(c.tls_exporter_channel_binding().is_err());
    let master = c.tls12_main_secret().unwrap().to_vec();
    let seed = [cr.as_slice(), sr.as_slice()].concat();
    assert_eq!(
        c.export_keying_material_without_ems(b"EXPERIMENTAL a", None, 16)
            .unwrap(),
        tls_prf(false, &master, b"EXPERIMENTAL a", &seed, 16)
    );
}

// ---------------------------------------------------------------------------------------------------- KeyUpdate

fn secrets13(c: &Client<FAuth>) -> (Vec<u8>, Vec<u8>) {
    let s = c.tls13_secrets().unwrap();
    (
        s.client_application_traffic_secret().unwrap().to_vec(),
        s.server_application_traffic_secret().unwrap().to_vec(),
    )
}

fn secrets13_server(s: &Srv) -> (Vec<u8>, Vec<u8>) {
    let Srv::V13(s) = s else { panic!("TLS 1.3") };
    let sec = s.handshake().secrets();
    (
        sec.client_application_traffic_secret().unwrap().to_vec(),
        sec.server_application_traffic_secret().unwrap().to_vec(),
    )
}

#[test]
fn tls13_key_update_by_the_application_on_the_facade() {
    let mut c = client(builder(None, false), 1, 0);
    let mut s = server13(&[X25519], &[], None, 1);
    assert!(c.key_update(false).is_err(), "before the handshake");
    run(&mut c, &mut s, usize::MAX).unwrap();
    let (c0, s0) = secrets13(&c);
    assert_eq!((c0.clone(), s0.clone()), secrets13_server(&s));

    // Our keys only: the client's sending secret moves, the server's follows when it reads the message.
    c.key_update(false).unwrap();
    let (c1, s1) = secrets13(&c);
    assert_ne!(c1, c0, "the sending secret changed");
    assert_eq!(s1, s0, "the receiving secret did not");
    talk(&mut c, &mut s);
    assert_eq!(secrets13_server(&s), (c1.clone(), s0.clone()));

    // A request: the server answers with a KeyUpdate of its own, and both directions keep working.
    c.key_update(true).unwrap();
    assert!(c.key_update(true).is_err(), "one request at a time");
    talk(&mut c, &mut s);
    let (c2, s2) = secrets13(&c);
    assert_ne!(c2, c1);
    assert_ne!(s2, s0, "the server updated at our request");
    assert_eq!(secrets13_server(&s), (c2.clone(), s2.clone()));
    // The answer arrived, so a new request is allowed again.
    c.key_update(true).unwrap();
    talk(&mut c, &mut s);
    assert_ne!(secrets13(&c).0, c2);

    // The server asks (its own application call, in `tls13_server`): the client follows by itself.
    if let Srv::V13(srv) = &mut s {
        srv.key_update(true).unwrap();
    }
    let before = secrets13(&c);
    talk(&mut c, &mut s);
    let after = secrets13(&c);
    assert_ne!(after.1, before.1, "the client read the server's update");
    assert_ne!(after.0, before.0, "and answered with its own");
    assert_eq!(secrets13_server(&s), after);

    // After close nothing is sent.
    c.close().unwrap();
    assert!(c.key_update(false).is_err());
}

#[test]
fn tls12_has_no_key_update() {
    let mut c = client(builder(None, false), 1, 0);
    let mut s = server12(0xc02b, None);
    assert!(c.key_update(false).is_err());
    run(&mut c, &mut s, usize::MAX).unwrap();
    assert_eq!(
        c.key_update(false),
        Err(Error::Unsupported("TLS 1.2 has no KeyUpdate"))
    );
    talk(&mut c, &mut s);
}

#[test]
fn tls13_engine_client_key_update() {
    use tlskit::tls13::{Client as C13, ClientInputs, Config as Cfg13};
    let inputs = ClientInputs {
        random: [1; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([2; 32]),
        p256_secret: None,
        p384_secret: None,
    };
    let cfg = Cfg13 {
        server_name: Some(NAME.into()),
        supported_groups: vec![X25519],
        key_share_groups: vec![NamedGroup(X25519)],
        ..Cfg13::default()
    };
    let mut c = C13::new(cfg, inputs, FAuth::default()).unwrap();
    assert!(c.key_update(false).is_err(), "before the handshake");
    let mut s = server13(&[X25519], &[], None, 1);
    let pump = |c: &mut C13<FAuth>, s: &mut Srv| {
        for _ in 0..10 {
            let o = c.take_output();
            s.feed(&o).unwrap();
            let so = s.take();
            if so.is_empty() && o.is_empty() {
                break;
            }
            c.handle_input(&so).unwrap();
        }
    };
    pump(&mut c, &mut s);
    assert!(c.is_connected());
    let before = c
        .handshake()
        .secrets()
        .client_application_traffic_secret()
        .unwrap()
        .to_vec();
    c.key_update(true).unwrap();
    assert_ne!(
        c.handshake()
            .secrets()
            .client_application_traffic_secret()
            .unwrap(),
        before.as_slice()
    );
    c.send_application_data(b"after the update").unwrap();
    pump(&mut c, &mut s);
    assert_eq!(s.data(), b"after the update");
    assert_eq!(
        secrets13_server(&s).0,
        c.handshake()
            .secrets()
            .client_application_traffic_secret()
            .unwrap()
    );
    assert_eq!(
        secrets13_server(&s).1,
        c.handshake()
            .secrets()
            .server_application_traffic_secret()
            .unwrap()
    );
    c.close();
    assert!(c.key_update(false).is_err());
}

#[test]
fn a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec() {
    // RFC 9846 Appendix E.4 (read): a client that sends a non-empty session id sends the dummy ChangeCipherSpec before
    // its second flight, and the server echoes the id and sends one too. A client without an id sends none.
    let first_record_after_the_server_flight = |c: &mut Client<FAuth>, s: &mut Srv| {
        let hello = c.take_output();
        s.feed(&hello).unwrap();
        c.handle_input(&s.take()).unwrap();
        let second_flight = c.take_output();
        s.feed(&second_flight).unwrap();
        facade_support::plain_records(&second_flight)
    };
    let st = store();
    let cache = cache_support::cache12(4);
    let mut c = client(builder(Some(&st), true), 1, T0);
    let mut s = server12(0xc02b, Some(res12(Some(&cache), false, T0)));
    run(&mut c, &mut s, usize::MAX).unwrap();
    assert_eq!(st.lock().session_count(), 1);

    // With the session id: the first record of the second flight is the dummy ChangeCipherSpec, and the TLS 1.3 server
    // that answers carries on to a full handshake (it does not know the id).
    let mut c = client(builder(Some(&st), true), 2, T0 + 1);
    let mut s = server13(&[X25519], &[], None, 1);
    let recs = first_record_after_the_server_flight(&mut c, &mut s);
    assert_eq!(recs.first(), Some(&(20u8, vec![1u8])), "{recs:?}");
    run(&mut c, &mut s, usize::MAX).unwrap();
    assert_eq!(c.version(), Some(ProtocolVersion::Tls13));
    assert!(c.is_established() && !c.resumed());
    talk(&mut c, &mut s);

    // Without one: no dummy record, the second flight is the one encrypted record.
    let mut c = client(builder(None, false), 3, 0);
    let mut s = server13(&[X25519], &[], None, 2);
    let recs = first_record_after_the_server_flight(&mut c, &mut s);
    assert_eq!(recs.first().map(|r| r.0), Some(23), "{recs:?}");
}

// ---------------------------------------------------------------------------------------------------- fallback signal

/// RFC 7507 section 4: a resumption at the negotiated version MUST NOT carry `TLS_FALLBACK_SCSV`, so a client with the
/// option set and a cached session to offer does not start; one that only asks for a ticket (nothing cached) does,
/// and its hello carries the value last.
#[test]
fn tls12_fallback_scsv_is_never_sent_with_a_resumption() {
    let st = store();
    let cache = cache_support::cache12(4);
    let b = |s: &Store| {
        let mut b = builder(Some(s), true);
        b.ceiling = ProtocolVersion::Tls12;
        b.cipher_suites.retain(|c| !(0x1301..=0x1305).contains(c));
        b
    };
    let fb = |s: &Store| {
        let mut b = b(s);
        b.fallback_scsv = true;
        b
    };
    // Nothing cached: a ticket request only, the value is allowed and last.
    let mut c = client(fb(&st), 1, T0);
    let h = hello_of(&c.take_output());
    assert_eq!(h.suites.last(), Some(&0x5600));
    assert!(h.ext(35).is_some(), "the ticket request is still there");
    // Cache a session by a full handshake without the option.
    let mut c1 = client(b(&st), 2, T0);
    let mut s1 = server12(0xc02b, Some(res12(Some(&cache), false, T0)));
    run(&mut c1, &mut s1, usize::MAX).unwrap();
    assert_eq!(st.lock().session_count(), 1);
    // Cached: the combination is refused, and the session stays for a later attempt.
    let e = Client::new_at(fb(&st).build().unwrap(), rng(3), FAuth::default(), T0 + 1).err();
    assert!(
        matches!(e, Some(Error::Invalid(m)) if m.contains("TLS_FALLBACK_SCSV")),
        "{e:?}"
    );
    assert_eq!(st.lock().session_count(), 1);
    // Without the option the session is offered as before.
    let mut c3 = client(b(&st), 4, T0 + 1);
    assert!(!hello_of(&c3.take_output()).suites.contains(&0x5600));
}

// ---------------------------------------------------------------------------------------------------- ALPN

#[test]
fn tls13_the_server_picks_dot_http11_or_h2_and_the_client_reports_it() {
    let offered: [&[u8]; 3] = [b"dot", b"http/1.1", b"h2"];
    for (accepted, chosen) in [
        (&["dot"][..], "dot"),
        (&["http/1.1"], "http/1.1"),
        (&["h2"], "h2"),
        // The server's preference decides between two the client offers.
        (&["h2", "http/1.1"], "h2"),
    ] {
        let mut b = builder(None, false);
        b.alpn = offered.iter().map(|n| n.to_vec()).collect();
        let mut c = client(b, 1, 0);
        let mut s = server13(&[X25519], accepted, None, 1);
        run(&mut c, &mut s, usize::MAX).unwrap();
        assert!(c.is_established(), "{chosen}");
        assert_eq!(c.alpn_protocol().as_deref(), Some(chosen.as_bytes()));
    }
}
