//! The `loopback` rows of `ROADMAP.md` (M7): the crate's own clients against the crate's own test-peer servers through
//! in-memory queues, over the record layer, with application data both ways and `close_notify`. TLS 1.3 and TLS 1.2,
//! the engines and the combined `tls::Client`; resumption (full, resumed, ticket reuse refused) with the server sides
//! of `tlskit::tls13_server_resume` and `tlskit::tls12_server_resume`. The DTLS loopback row belongs to the `dtls`
//! work and stays open. Sources, decisions and the mutation table: `docs/notes/loopback.md`.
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
use facade_support::FAuth;
use tls12_support::{
    P256, P384, SUITES, TestAuth, TestSigner as Signer12, X25519, chain, random, rsa_private,
};
use tlskit::auth::SignatureScheme;
use tlskit::resume::{
    MemorySessionStore, NewSessionTicket, Policy12, Session12, SessionStore, Ticket12, Ticket13,
};
use tlskit::tls::{ConfigBuilder, ExtendedMainSecret, ProtocolVersion};
use tlskit::tls12::{Client as Client12, Config as Config12, Resume12};
use tlskit::tls12_msg::CipherSuite as Suite12;
use tlskit::tls12_server::{Credential, Server as Server12, ServerConfig as ServerConfig12};
use tlskit::tls12_server_resume::{Resumption12, SessionCache12};
use tlskit::tls13::{
    CipherSuite, Client as Client13, ClientExtension, ClientInputs, Config as Config13, NamedGroup,
    ResumeConfig, Server as Server13, ServerConfig as ServerConfig13, ServerInputs,
    Signer as Signer13,
};
use tlskit::tls13_server_resume::{Resumption13, TicketKey, TicketLedger};
use tlskit::{Alert, Error, Result, ecdsa};

const NAME: &str = "example.test";
const T0: u64 = 1_000_000;

// ------------------------------------------------------------------------------------------------ one interface

/// What an endpoint reports, whichever engine it is.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Ev {
    Complete,
    Data(Vec<u8>),
    Closed,
    Alert(Alert),
}

trait End {
    fn feed(&mut self, data: &[u8]) -> Result<()>;
    fn take_out(&mut self) -> Vec<u8>;
    fn send(&mut self, data: &[u8]) -> Result<()>;
    fn close(&mut self);
    fn events(&mut self) -> Vec<Ev>;
    fn connected(&self) -> bool;
}

/// An engine and the caller's clock.
struct W<T> {
    t: T,
    now: u64,
}

fn w<T>(t: T) -> W<T> {
    W { t, now: T0 }
}

impl End for W<Client13<TestAuth>> {
    fn feed(&mut self, data: &[u8]) -> Result<()> {
        self.t.handle_input_at(data, self.now)
    }
    fn take_out(&mut self) -> Vec<u8> {
        self.t.take_output()
    }
    fn send(&mut self, data: &[u8]) -> Result<()> {
        self.t.send_application_data(data)
    }
    fn close(&mut self) {
        self.t.close();
    }
    fn events(&mut self) -> Vec<Ev> {
        use tlskit::tls13::Event;
        let mut v = Vec::new();
        while let Some(e) = self.t.poll_event() {
            match e {
                Event::HandshakeComplete => v.push(Ev::Complete),
                Event::ApplicationData(d) => v.push(Ev::Data(d)),
                Event::PeerClosed => v.push(Ev::Closed),
                Event::AlertReceived(a) => v.push(Ev::Alert(a)),
                _ => {}
            }
        }
        v
    }
    fn connected(&self) -> bool {
        self.t.is_connected()
    }
}

impl End for W<Server13<Sig13>> {
    fn feed(&mut self, data: &[u8]) -> Result<()> {
        self.t.handle_input(data)
    }
    fn take_out(&mut self) -> Vec<u8> {
        self.t.take_output()
    }
    fn send(&mut self, data: &[u8]) -> Result<()> {
        self.t.send_application_data(data)
    }
    fn close(&mut self) {
        self.t.close();
    }
    fn events(&mut self) -> Vec<Ev> {
        use tlskit::tls13::Event;
        let mut v = Vec::new();
        while let Some(e) = self.t.poll_event() {
            match e {
                Event::HandshakeComplete => v.push(Ev::Complete),
                Event::ApplicationData(d) => v.push(Ev::Data(d)),
                Event::PeerClosed => v.push(Ev::Closed),
                Event::AlertReceived(a) => v.push(Ev::Alert(a)),
                _ => {}
            }
        }
        v
    }
    fn connected(&self) -> bool {
        self.t.is_connected()
    }
}

fn events12(poll: &mut dyn FnMut() -> Option<tlskit::tls12::Event>) -> Vec<Ev> {
    use tlskit::tls12::Event;
    let mut v = Vec::new();
    while let Some(e) = poll() {
        match e {
            Event::HandshakeComplete => v.push(Ev::Complete),
            Event::ApplicationData(d) => v.push(Ev::Data(d)),
            Event::Closed => v.push(Ev::Closed),
            Event::AlertReceived(a) => v.push(Ev::Alert(a)),
            _ => {}
        }
    }
    v
}

impl End for W<Client12<TestAuth>> {
    fn feed(&mut self, data: &[u8]) -> Result<()> {
        self.t.set_time(self.now);
        self.t.handle_input(data)
    }
    fn take_out(&mut self) -> Vec<u8> {
        self.t.take_output()
    }
    fn send(&mut self, data: &[u8]) -> Result<()> {
        self.t.send_application_data(data)
    }
    fn close(&mut self) {
        let _ = self.t.close();
    }
    fn events(&mut self) -> Vec<Ev> {
        events12(&mut || self.t.poll_event())
    }
    fn connected(&self) -> bool {
        self.t.is_established()
    }
}

impl End for W<Server12> {
    fn feed(&mut self, data: &[u8]) -> Result<()> {
        self.t.handle_input(data)
    }
    fn take_out(&mut self) -> Vec<u8> {
        self.t.take_output()
    }
    fn send(&mut self, data: &[u8]) -> Result<()> {
        self.t.send_application_data(data)
    }
    fn close(&mut self) {
        let _ = self.t.close();
    }
    fn events(&mut self) -> Vec<Ev> {
        events12(&mut || self.t.poll_event())
    }
    fn connected(&self) -> bool {
        self.t.is_established()
    }
}

impl End for W<tlskit::tls::Client<FAuth>> {
    fn feed(&mut self, data: &[u8]) -> Result<()> {
        self.t.handle_input(data)
    }
    fn take_out(&mut self) -> Vec<u8> {
        self.t.take_output()
    }
    fn send(&mut self, data: &[u8]) -> Result<()> {
        self.t.send_application_data(data)
    }
    fn close(&mut self) {
        let _ = self.t.close();
    }
    fn events(&mut self) -> Vec<Ev> {
        use tlskit::tls::Event;
        let mut v = Vec::new();
        while let Some(e) = self.t.poll_event() {
            match e {
                Event::HandshakeComplete => v.push(Ev::Complete),
                Event::ApplicationData(d) => v.push(Ev::Data(d)),
                Event::PeerClosed => v.push(Ev::Closed),
                Event::AlertReceived(a) => v.push(Ev::Alert(a)),
                _ => {}
            }
        }
        v
    }
    fn connected(&self) -> bool {
        self.t.is_established()
    }
}

/// Moves the octets between the two until both are quiet, `chunk` octets at a time. Returns the first error either
/// side reported, after the alert it queued has been delivered to the other.
fn run(a: &mut dyn End, b: &mut dyn End, chunk: usize) -> Result<()> {
    let mut first = None;
    for _ in 0..80 {
        let oa = a.take_out();
        let ob = b.take_out();
        if oa.is_empty() && ob.is_empty() {
            return first.map_or(Ok(()), Err);
        }
        for part in oa.chunks(chunk) {
            if let Err(e) = b.feed(part) {
                first.get_or_insert(e);
                break;
            }
        }
        for part in ob.chunks(chunk) {
            if let Err(e) = a.feed(part) {
                first.get_or_insert(e);
                break;
            }
        }
    }
    panic!("the two ends never went quiet");
}

fn data_of(evs: &[Ev]) -> Vec<u8> {
    evs.iter()
        .filter_map(|e| match e {
            Ev::Data(d) => Some(d.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

/// Application data in both directions (one message over the record limit), then `close_notify` from the client,
/// answered by the server.
fn exchange(c: &mut dyn End, s: &mut dyn End, chunk: usize) {
    assert!(c.connected() && s.connected(), "both ends connected");
    let big = vec![0x6bu8; 20_000];
    c.send(&big).unwrap();
    c.send(b"ping").unwrap();
    s.send(b"hello from the server").unwrap();
    run(c, s, chunk).unwrap();
    let mut want = big;
    want.extend_from_slice(b"ping");
    assert_eq!(data_of(&s.events()), want);
    assert_eq!(data_of(&c.events()), b"hello from the server");
    c.close();
    run(c, s, chunk).unwrap();
    assert!(
        s.events().contains(&Ev::Closed),
        "the server saw close_notify"
    );
    s.close();
    run(c, s, chunk).unwrap();
    assert!(
        c.events().contains(&Ev::Closed),
        "the client saw close_notify"
    );
    assert!(
        c.send(b"after close").is_err(),
        "nothing is sent after close"
    );
}

// ------------------------------------------------------------------------------------------------ TLS 1.3 peers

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

const ALL13: [u16; 3] = [0x1301, 0x1302, 0x1303];
const GROUPS: [u16; 3] = [0x001d, 0x0017, 0x0018];

fn cfg13(suite: u16, shares: &[u16]) -> Config13 {
    cfg13_with(&[suite], shares, Some(vec![1]))
}

/// `modes`: the `psk_key_exchange_modes` the client lists (`None`: the extension is not sent, unless a ticket is
/// offered, when the engine adds `psk_dhe_ke` itself).
fn cfg13_with(suites: &[u16], shares: &[u16], modes: Option<Vec<u8>>) -> Config13 {
    let mut cfg = Config13 {
        server_name: Some(NAME.into()),
        cipher_suites: suites.iter().copied().map(CipherSuite).collect(),
        key_share_groups: shares.iter().copied().map(NamedGroup).collect(),
        ..Config13::default()
    };
    // A client that wants tickets says so (RFC 9846 4.3.9), also when it has no ticket to offer.
    if let Some(m) = modes {
        cfg.extensions.push(ClientExtension::PskKeyExchangeModes(m));
    }
    cfg
}

fn client13(suite: u16, shares: &[u16], resume: ResumeConfig) -> W<Client13<TestAuth>> {
    client13_cfg(cfg13(suite, shares), resume)
}

fn client13_cfg(cfg: Config13, resume: ResumeConfig) -> W<Client13<TestAuth>> {
    let inputs = ClientInputs {
        random: [0x31; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([0x32; 32]),
        p256_secret: Some([0x33; 32]),
        p384_secret: Some([0x34; 48]),
    };
    w(Client13::new_with_resumption(cfg, inputs, TestAuth::default(), resume).expect("client"))
}

fn ticket_key() -> TicketKey {
    TicketKey::new([0x7e; 32])
}

fn resumption13(now: u64, tickets: u8, ledger: Option<TicketLedger>) -> Resumption13 {
    let mut r = Resumption13::new(ticket_key(), random(0x77));
    r.now_ms = now;
    r.tickets = tickets;
    r.ledger = ledger;
    r
}

fn server13_with(
    suite: u16,
    groups: &[u16],
    resume: Option<Resumption13>,
) -> Result<Server13<Sig13>> {
    let cfg = ServerConfig13 {
        cipher_suites: vec![CipherSuite(suite)],
        groups: groups.iter().copied().map(NamedGroup).collect(),
        certificate_chain: fake_chain(),
        ..ServerConfig13::default()
    };
    let inputs = ServerInputs {
        random: [0x5a; 32],
        x25519_secret: Some([0x21; 32]),
        p256_secret: Some([0x22; 32]),
        p384_secret: Some([0x23; 48]),
    };
    let mut s = Server13::new(cfg, inputs, Sig13)?;
    if let Some(r) = resume {
        s = s.with_resumption(r)?;
    }
    Ok(s)
}

fn server13(suite: u16, groups: &[u16], resume: Option<Resumption13>) -> W<Server13<Sig13>> {
    w(server13_with(suite, groups, resume).expect("server"))
}

fn hs13_done(c: &mut W<Client13<TestAuth>>, s: &mut W<Server13<Sig13>>) {
    assert!(c.events().contains(&Ev::Complete));
    assert!(s.events().contains(&Ev::Complete));
    let (cs, ss) = (c.t.handshake().secrets(), s.t.handshake().secrets());
    assert_eq!(
        cs.client_application_traffic_secret(),
        ss.client_application_traffic_secret()
    );
    assert_eq!(cs.exporter_secret(), ss.exporter_secret());
    assert_eq!(cs.resumption_secret(), ss.resumption_secret());
}

#[test]
fn tls13_client_server_loopback() {
    // Every suite and every group, in pieces of one and of a whole flight, data both ways, close_notify.
    for suite in ALL13 {
        for group in GROUPS {
            for chunk in [1usize, 997, usize::MAX] {
                let mut c = client13(suite, &[group], ResumeConfig::off());
                let mut s = server13(suite, &[group], None);
                run(&mut c, &mut s, chunk).unwrap();
                hs13_done(&mut c, &mut s);
                assert_eq!(s.t.handshake().cipher_suite(), Some(CipherSuite(suite)));
                assert_eq!(s.t.handshake().named_group(), Some(NamedGroup(group)));
                assert!(!s.t.handshake().retry_sent());
                assert!(!c.t.is_resumed() && !s.t.handshake().is_resumed());
                assert_eq!(c.t.handshake().authenticator().calls.len(), 1);
                assert_eq!(c.t.handshake().authenticator().calls[0].chain, fake_chain());
                exchange(&mut c, &mut s, chunk);
            }
        }
    }
    // A HelloRetryRequest: the client's only share is not one the server accepts.
    for (cg, sg) in [(0x001d, 0x0017), (0x0017, 0x0018), (0x0018, 0x001d)] {
        for suite in ALL13 {
            let mut c = client13(suite, &[cg], ResumeConfig::off());
            let mut s = server13(suite, &[sg], None);
            run(&mut c, &mut s, 31).unwrap();
            hs13_done(&mut c, &mut s);
            assert!(s.t.handshake().retry_sent());
            assert_eq!(s.t.handshake().named_group(), Some(NamedGroup(sg)));
            exchange(&mut c, &mut s, 1000);
        }
    }
    // Resumption, the whole sequence: a full handshake that leaves tickets, a resumed one, the same ticket refused.
    resumption_sequence13(&[0x001d], &[0x001d]);
    // The same through a HelloRetryRequest (the binder covers ClientHello1 and the HelloRetryRequest).
    resumption_sequence13(&[0x001d], &[0x0017]);
}

/// A copy of `t` rebuilt from its parts (the type is not `Clone`: a client never offers a ticket twice), so a test
/// can replay a ticket the way an attacker or a buggy client would.
fn replay13(
    t: &Ticket13,
    resumption_secret: &[u8],
    lifetime: u32,
    mutate: impl FnOnce(&mut NewSessionTicket),
) -> Ticket13 {
    let mut nst = NewSessionTicket {
        lifetime,
        // At the instant of receipt the obfuscated age is the ticket_age_add.
        age_add: t.obfuscated_age(T0).unwrap(),
        // The server numbers the tickets of a connection from zero and sends one here.
        nonce: vec![0],
        ticket: t.identity().to_vec(),
    };
    mutate(&mut nst);
    Ticket13::new(&nst, resumption_secret, t.hash(), t.suite(), NAME, T0)
        .unwrap()
        .unwrap()
}

/// Full, resumed, replayed. `client_groups` are the groups the client sends shares for, `server_groups` the server's.
fn resumption_sequence13(client_groups: &[u16], server_groups: &[u16]) {
    for suite in ALL13 {
        let mut store = MemorySessionStore::new(8, Policy12::default());
        let ledger = cache_support::ledger13(16);
        // 1. Full handshake: the server issues one ticket after the client's Finished.
        let mut c1 = client13(
            suite,
            client_groups,
            ResumeConfig::from_store(&mut store, NAME, T0),
        );
        let mut s1 = server13(
            suite,
            server_groups,
            Some(resumption13(T0, 1, Some(ledger.clone()))),
        );
        run(&mut c1, &mut s1, usize::MAX).unwrap();
        hs13_done(&mut c1, &mut s1);
        assert!(!c1.t.is_resumed() && !s1.t.handshake().is_resumed());
        assert_eq!(c1.t.store_tickets(&mut store, T0), 1);
        let secret =
            c1.t.handshake()
                .secrets()
                .resumption_secret()
                .unwrap()
                .to_vec();
        exchange(&mut c1, &mut s1, 1000);

        // A copy of the ticket for the replay below (the store hands the original out once).
        let t = store.take(NAME, T0).unwrap();
        let dup = replay13(&t, &secret, t.lifetime_secs(), |_| {});
        store.insert(t, T0);

        // 2. Resumption at a later time: no Certificate, the PSK accepted, new tickets issued.
        let later = T0 + 5_000;
        let mut c2 = client13(
            suite,
            client_groups,
            ResumeConfig::from_store(&mut store, NAME, later),
        );
        c2.now = later;
        let mut s2 = server13(
            suite,
            server_groups,
            Some(resumption13(later, 1, Some(ledger.clone()))),
        );
        run(&mut c2, &mut s2, 13).unwrap();
        hs13_done(&mut c2, &mut s2);
        assert!(
            c2.t.is_resumed() && s2.t.handshake().is_resumed(),
            "{suite:#x}"
        );
        assert_eq!(
            s2.t.handshake().retry_sent(),
            client_groups != server_groups
        );
        assert_eq!(
            c2.t.handshake().authenticator().calls.len(),
            0,
            "no Certificate"
        );
        assert_eq!(s2.t.handshake().cipher_suite(), Some(CipherSuite(suite)));
        assert_eq!(c2.t.store_tickets(&mut store, later), 1, "tickets renewed");
        exchange(&mut c2, &mut s2, 1000);
        assert_eq!(ledger.len(), 1);
        assert_eq!(store.ticket_count(), 1);

        // 3. The same ticket again: the server's ledger refuses it and does a full handshake; nothing breaks.
        let mut store3 = MemorySessionStore::new(8, Policy12::default());
        store3.insert(dup, later);
        let mut c3 = client13(
            suite,
            client_groups,
            ResumeConfig::from_store(&mut store3, NAME, later),
        );
        c3.now = later;
        let mut s3 = server13(
            suite,
            server_groups,
            Some(resumption13(later, 1, Some(ledger.clone()))),
        );
        run(&mut c3, &mut s3, usize::MAX).unwrap();
        hs13_done(&mut c3, &mut s3);
        assert!(
            !c3.t.is_resumed() && !s3.t.handshake().is_resumed(),
            "ticket reuse refused"
        );
        assert_eq!(
            c3.t.handshake().authenticator().calls.len(),
            1,
            "full handshake"
        );
        exchange(&mut c3, &mut s3, 1000);
        // The client's own store handed the ticket out once and holds none now.
        assert_eq!(store3.ticket_count(), 0);
    }
}

/// One ticket, two server connections on two threads sharing one ledger (`SharedLedger`): the ticket resumes on exactly
/// one of them, whichever spends it first, and the other does a full handshake. (If the ledger did not record a spent
/// ticket, or the check and the spend were not one step under the lock, both would resume.)
#[test]
fn tls13_a_ticket_resumes_once_across_threads() {
    use std::sync::{Arc, Barrier};
    let suite = 0x1301;
    let g = [0x001d_u16];
    let mut store = MemorySessionStore::new(8, Policy12::default());
    let ledger = cache_support::ledger13(16);
    let mut c1 = client13(suite, &g, ResumeConfig::from_store(&mut store, NAME, T0));
    let mut s1 = server13(suite, &g, Some(resumption13(T0, 1, Some(ledger.clone()))));
    run(&mut c1, &mut s1, usize::MAX).unwrap();
    assert_eq!(c1.t.store_tickets(&mut store, T0), 1);
    let secret =
        c1.t.handshake()
            .secrets()
            .resumption_secret()
            .unwrap()
            .to_vec();
    let t = store.take(NAME, T0).unwrap();
    let dup = replay13(&t, &secret, t.lifetime_secs(), |_| {});
    store.insert(t, T0);
    let mut store2 = MemorySessionStore::new(8, Policy12::default());
    let later = T0 + 5_000;
    store2.insert(dup, later);

    // Both connections are built here and moved to their threads; only the ledger is shared.
    let mut pairs = Vec::new();
    for st in [&mut store, &mut store2] {
        let mut c = client13(suite, &g, ResumeConfig::from_store(st, NAME, later));
        c.now = later;
        let s = server13(
            suite,
            &g,
            Some(resumption13(later, 1, Some(ledger.clone()))),
        );
        pairs.push((c, s));
    }
    let barrier = Arc::new(Barrier::new(2));
    let threads: Vec<_> = pairs
        .into_iter()
        .map(|(mut c, mut s)| {
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                run(&mut c, &mut s, usize::MAX).unwrap();
                hs13_done(&mut c, &mut s);
                (c.t.is_resumed(), s.t.handshake().is_resumed())
            })
        })
        .collect();
    let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    let resumed = results.iter().filter(|r| r.1).count();
    assert_eq!(resumed, 1, "the ticket resumed once: {results:?}");
    assert!(
        results.iter().all(|r| r.0 == r.1),
        "client and server agree: {results:?}"
    );
    assert_eq!(
        ledger.len(),
        1,
        "one spent ticket, from the first connection"
    );
}

#[test]
fn tls13_resumption_server_policy() {
    let suite = 0x1301;
    let g = [0x001d_u16];
    // One full handshake gives the ticket and the secret the tests below replay with changes.
    let mut store = MemorySessionStore::new(8, Policy12::default());
    let mut c1 = client13(suite, &g, ResumeConfig::from_store(&mut store, NAME, T0));
    let mut s1 = server13(suite, &g, Some(resumption13(T0, 1, None)));
    run(&mut c1, &mut s1, usize::MAX).unwrap();
    assert_eq!(c1.t.store_tickets(&mut store, T0), 1);
    let secret =
        c1.t.handshake()
            .secrets()
            .resumption_secret()
            .unwrap()
            .to_vec();
    let original = store.take(NAME, T0).unwrap();

    // Tries a resumption with a rebuilt ticket against a server with the given setup and clock.
    let attempt =
        |ticket: Ticket13, server: Option<Resumption13>, client_now: u64, server_now: u64| {
            let mut st = MemorySessionStore::new(8, Policy12::default());
            st.insert(ticket, client_now);
            let mut c = client13(
                suite,
                &g,
                ResumeConfig::from_store(&mut st, NAME, client_now),
            );
            c.now = client_now;
            let mut s = server13(suite, &g, server);
            s.t.set_time(server_now);
            let r = run(&mut c, &mut s, usize::MAX);
            (c, s, r)
        };
    let same = |lifetime: u32| replay13(&original, &secret, lifetime, |_| {});
    let nothing = |c: &mut W<Client13<TestAuth>>| {
        c.t.store_tickets(&mut MemorySessionStore::new(4, Policy12::default()), T0)
    };

    // Control: the same ticket at consistent clocks resumes.
    let (c, s, r) = attempt(
        same(3600),
        Some(resumption13(T0 + 100, 1, None)),
        T0 + 100,
        T0 + 100,
    );
    r.unwrap();
    assert!(c.t.is_resumed() && s.t.handshake().is_resumed());

    // No resumption configured on the server: the pre_shared_key is ignored, a full handshake follows and no
    // ticket is sent.
    let (mut c, s, r) = attempt(same(3600), None, T0 + 100, T0 + 100);
    r.unwrap();
    assert!(!c.t.is_resumed() && !s.t.handshake().is_resumed());
    assert_eq!(nothing(&mut c), 0);

    // A ticket sealed under another key is not ours: full handshake.
    let mut other = resumption13(T0 + 100, 1, None);
    other.key = TicketKey::new([0x11; 32]);
    let (c, s, r) = attempt(same(3600), Some(other), T0 + 100, T0 + 100);
    r.unwrap();
    assert!(!c.t.is_resumed() && !s.t.handshake().is_resumed());

    // A ticket with one bit changed fails the AEAD: full handshake.
    let flipped = replay13(&original, &secret, 3600, |n| n.ticket[20] ^= 1);
    let (c, s, r) = attempt(
        flipped,
        Some(resumption13(T0 + 100, 1, None)),
        T0 + 100,
        T0 + 100,
    );
    r.unwrap();
    assert!(!c.t.is_resumed() && !s.t.handshake().is_resumed());

    // The ticket is older than the lifetime the server sealed into it (3600 s), though the client, rebuilt to
    // claim seven days, still offers it and reports the true age.
    let (c, s, r) = attempt(
        same(604_800),
        Some(resumption13(T0 + 4_000_000, 1, None)),
        T0 + 4_000_000,
        T0 + 4_000_000,
    );
    r.unwrap();
    assert!(!c.t.is_resumed() && !s.t.handshake().is_resumed());

    // Clock skew between the reported age and the server's own: refused beyond the window, accepted inside it.
    let (c, s, r) = attempt(
        same(3600),
        Some(resumption13(T0 + 30_000, 1, None)),
        T0 + 5_000,
        T0 + 30_000,
    );
    r.unwrap();
    assert!(
        !c.t.is_resumed() && !s.t.handshake().is_resumed(),
        "25 s skew, 10 s window"
    );
    let mut wide = resumption13(T0 + 30_000, 1, None);
    wide.age_window_ms = 30_000;
    let (c, s, r) = attempt(same(3600), Some(wide), T0 + 5_000, T0 + 30_000);
    r.unwrap();
    assert!(
        c.t.is_resumed() && s.t.handshake().is_resumed(),
        "25 s skew, 30 s window"
    );

    // A server clock behind the ticket's issue time never resumes it.
    let (c, s, r) = attempt(
        same(3600),
        Some(resumption13(T0 - 500, 1, None)),
        T0 + 100,
        T0 - 500,
    );
    r.unwrap();
    assert!(!c.t.is_resumed() && !s.t.handshake().is_resumed());

    // The right identity with a PSK the server did not derive (so a binder it cannot verify): the server aborts with
    // decrypt_error, the alert reaches the client, and neither side accepts application data.
    let mut bad_secret = secret.clone();
    bad_secret[0] ^= 0x80;
    let wrong = replay13(&original, &bad_secret, 3600, |_| {});
    let (mut c, s, r) = attempt(
        wrong,
        Some(resumption13(T0 + 100, 1, None)),
        T0 + 100,
        T0 + 100,
    );
    assert_eq!(r.unwrap_err(), Error::Alert(Alert::DecryptError));
    assert!(
        c.events().contains(&Ev::Alert(Alert::DecryptError)),
        "the alert reached the client"
    );
    assert!(!c.connected() && !s.connected());
    assert!(!s.t.handshake().is_resumed() && s.t.is_dead());
    let mut s = s;
    assert!(c.send(b"x").is_err() && s.send(b"x").is_err());

    // Zero tickets issues none; a lifetime outside 1 to 604800 seconds is refused.
    let (mut c, _s, r) = attempt(
        same(3600),
        Some(resumption13(T0 + 100, 0, None)),
        T0 + 100,
        T0 + 100,
    );
    r.unwrap();
    assert!(c.t.is_resumed());
    assert_eq!(nothing(&mut c), 0);
    let mut zero = resumption13(T0, 1, None);
    zero.lifetime_secs = 0;
    assert!(server13_with(suite, &g, Some(zero)).is_err());
    let mut over = resumption13(T0, 1, None);
    over.lifetime_secs = 604_801;
    assert!(server13_with(suite, &g, Some(over)).is_err());
}

#[test]
fn tls13_replayed_ticket_without_a_ledger_resumes_twice() {
    // The ledger is what makes a ticket single use on the server: without one the same ticket resumes again.
    let suite = 0x1302;
    let g = [0x0017_u16];
    let mut store = MemorySessionStore::new(8, Policy12::default());
    let mut c1 = client13(suite, &g, ResumeConfig::from_store(&mut store, NAME, T0));
    let mut s1 = server13(suite, &g, Some(resumption13(T0, 1, None)));
    run(&mut c1, &mut s1, usize::MAX).unwrap();
    c1.t.store_tickets(&mut store, T0);
    let secret =
        c1.t.handshake()
            .secrets()
            .resumption_secret()
            .unwrap()
            .to_vec();
    let t = store.take(NAME, T0).unwrap();
    for _ in 0..2 {
        let mut st = MemorySessionStore::new(8, Policy12::default());
        st.insert(replay13(&t, &secret, t.lifetime_secs(), |_| {}), T0);
        let mut c = client13(suite, &g, ResumeConfig::from_store(&mut st, NAME, T0));
        let mut s = server13(suite, &g, Some(resumption13(T0, 1, None)));
        run(&mut c, &mut s, usize::MAX).unwrap();
        assert!(c.t.is_resumed() && s.t.handshake().is_resumed());
        exchange(&mut c, &mut s, usize::MAX);
    }
}

// ------------------------------------------------------------------------------------------------ TLS 1.2 peers

fn cfg12(suite: u16, group: u16) -> Config12 {
    Config12 {
        server_name: Some(NAME.into()),
        cipher_suites: vec![Suite12(suite)],
        groups: vec![tlskit::tls12_msg::NamedGroup(group)],
        ..Config12::default()
    }
}

fn rsa_chain() -> Vec<Vec<u8>> {
    vec![b"\x30\x05rsa!!".to_vec()]
}

fn creds12() -> ServerConfig12 {
    ServerConfig12::new(vec![
        Credential::ecdhe(chain(), Box::new(Signer12::ecdsa_p256())),
        Credential::ecdhe(rsa_chain(), Box::new(Signer12::rsa()))
            .with_rsa_decryption_key(rsa_private()),
    ])
}

fn client12(cfg: Config12, seed: u64, resume: Option<Resume12>) -> W<Client12<TestAuth>> {
    let c = match resume {
        Some(r) => Client12::new_resuming(cfg, random(seed), TestAuth::default(), r),
        None => Client12::new(cfg, random(seed), TestAuth::default()),
    };
    w(c.expect("client"))
}

fn server12(cfg: ServerConfig12, resumption: Option<Resumption12>) -> W<Server12> {
    // Every server has its own randomness: two with the same seed would assign the same session id.
    static SEED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x5e00);
    let seed = SEED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut s = Server12::new(cfg, random(seed)).expect("server");
    if let Some(r) = resumption {
        s = s.with_resumption(r);
    }
    w(s)
}

fn hs12_done(c: &mut W<Client12<TestAuth>>, s: &mut W<Server12>) {
    assert!(c.events().contains(&Ev::Complete), "client complete");
    assert!(s.events().contains(&Ev::Complete), "server complete");
}

fn facade(
    floor: ProtocolVersion,
    ceiling: ProtocolVersion,
    ems: ExtendedMainSecret,
    seed: u64,
) -> W<tlskit::tls::Client<FAuth>> {
    let mut b = ConfigBuilder {
        server_name: Some(NAME.into()),
        floor,
        ceiling,
        extended_main_secret: ems,
        ..tlskit::tls::Config::builder()
    };
    // The suites must fit the version range: TLS 1.3 suites need the ceiling, TLS 1.2 suites need a lower floor.
    b.cipher_suites.retain(|s| {
        let is13 = (0x1301..=0x1305).contains(s);
        (!is13 || ceiling == ProtocolVersion::Tls13) && (is13 || floor == ProtocolVersion::Tls12)
    });
    w(tlskit::tls::Client::new(
        b.build().unwrap(),
        facade_support::rng(seed),
        FAuth::default(),
    )
    .unwrap())
}

#[test]
fn tls12_client_server_loopback() {
    // Every AEAD suite and every group, in several piece sizes, data both ways, close_notify, extended main secret on.
    for (suite, name) in SUITES {
        for group in [X25519, P256, P384] {
            for chunk in [1usize, 101, usize::MAX] {
                let mut c = client12(cfg12(suite, group), 3, None);
                let mut s = server12(creds12(), None);
                run(&mut c, &mut s, chunk).unwrap();
                hs12_done(&mut c, &mut s);
                let h = s.t.handshake();
                assert_eq!(h.cipher_suite(), Some(Suite12(suite)), "{name}");
                assert!(h.extended_master_secret() && !h.resumed());
                let want = if matches!(suite, 0xc02b | 0xc02c | 0xcca9) {
                    chain()
                } else {
                    rsa_chain()
                };
                assert_eq!(c.t.authenticator().calls[0].chain, want);
                exchange(&mut c, &mut s, chunk);
            }
        }
    }
    // The extended main secret off: a server that does not require it and a client that does not offer it (the
    // combined client with the extension switched off); both derive the classic master secret.
    // (The combined client's authenticator here verifies ECDSA P-256 only, so the ECDSA suites.)
    for suite in [0xc02b, 0xc02c, 0xcca9] {
        let mut c = facade(
            ProtocolVersion::Tls12,
            ProtocolVersion::Tls12,
            ExtendedMainSecret::Off,
            4,
        );
        let mut sc = creds12();
        sc.cipher_suites = vec![Suite12(suite)];
        sc.require_extended_master_secret = false;
        let mut s = server12(sc, None);
        run(&mut c, &mut s, 77).unwrap();
        assert!(c.events().contains(&Ev::Complete));
        assert_eq!(
            c.t.extended_main_secret(),
            Some(false),
            "classic derivation"
        );
        assert!(!s.t.handshake().extended_master_secret());
        exchange(&mut c, &mut s, 77);
    }
    // A server that requires the extension refuses the same client with handshake_failure, before any data.
    let mut c = facade(
        ProtocolVersion::Tls12,
        ProtocolVersion::Tls12,
        ExtendedMainSecret::Off,
        4,
    );
    let mut s = server12(creds12(), None);
    assert!(run(&mut c, &mut s, usize::MAX).is_err());
    assert!(c.events().contains(&Ev::Alert(Alert::HandshakeFailure)));
    assert!(!c.connected() && !s.connected());
    assert!(c.send(b"x").is_err() && s.send(b"x").is_err());

    // CBC suites: the server has none, so a client that offers only those is refused with handshake_failure and one
    // that also offers an AEAD suite is served with the AEAD suite.
    let cbc: Vec<Suite12> = [
        0xc009u16, 0xc00a, 0xc013, 0xc014, 0xc023, 0xc024, 0xc027, 0xc028,
    ]
    .into_iter()
    .map(Suite12)
    .collect();
    let mut both = Config12::default().with_cbc_suites();
    both.server_name = Some(NAME.into());
    let only = Config12 {
        cipher_suites: cbc,
        server_name: Some(NAME.into()),
        ..Config12::default()
    };
    let mut c = client12(only, 5, None);
    let mut s = server12(creds12(), None);
    assert!(run(&mut c, &mut s, usize::MAX).is_err());
    assert!(c.events().contains(&Ev::Alert(Alert::HandshakeFailure)));
    assert!(c.send(b"x").is_err());
    let mut c = client12(both, 5, None);
    let mut s = server12(creds12(), None);
    run(&mut c, &mut s, usize::MAX).unwrap();
    assert!(matches!(
        s.t.handshake().cipher_suite(),
        Some(Suite12(0xc02b | 0xc02f | 0xc02c | 0xc030 | 0xcca8 | 0xcca9))
    ));
    exchange(&mut c, &mut s, 1000);

    // RSA key transport only behind both flags.
    let mut cc = Config12 {
        server_name: Some(NAME.into()),
        cipher_suites: vec![Suite12::RSA_AES_128_GCM_SHA256],
        ..Config12::default()
    };
    cc.allow_rsa_key_transport = true;
    let mut c = client12(cc.clone(), 6, None);
    let mut s = server12(creds12().with_rsa_key_transport(), None);
    run(&mut c, &mut s, 500).unwrap();
    hs12_done(&mut c, &mut s);
    assert_eq!(
        s.t.handshake().cipher_suite(),
        Some(Suite12::RSA_AES_128_GCM_SHA256)
    );
    assert_eq!(c.t.authenticator().rsa_calls.len(), 1);
    exchange(&mut c, &mut s, 500);
    let mut c = client12(cc, 6, None);
    let mut s = server12(creds12(), None);
    assert!(
        run(&mut c, &mut s, usize::MAX).is_err(),
        "the server never selects it without its flag"
    );
    assert!(c.events().contains(&Ev::Alert(Alert::HandshakeFailure)));
}

// ----------------------------------------------------------------------------------- TLS 1.2 resumption (id, ticket)

fn policy() -> Policy12 {
    Policy12::default()
}

fn res12(cache: Option<&SessionCache12>, key: bool, now: u64) -> Resumption12 {
    Resumption12 {
        cache: cache.cloned(),
        ticket_key: key.then(ticket_key),
        now_ms: now,
        ..Resumption12::default()
    }
}

/// A first connection that leaves a session in `store`.
fn first12(
    suite: u16,
    group: u16,
    by_ticket: bool,
    cache: &SessionCache12,
    store: &mut MemorySessionStore,
) -> (W<Client12<TestAuth>>, W<Server12>) {
    let r = Resume12::new(policy(), T0).with_tickets(by_ticket);
    let mut c = client12(cfg12(suite, group), 1, Some(r));
    let mut s = server12(creds12(), Some(res12(Some(cache), true, T0)));
    run(&mut c, &mut s, 211).unwrap();
    hs12_done(&mut c, &mut s);
    assert!(!c.t.resumed() && !s.t.handshake().resumed());
    exchange(&mut c, &mut s, 211);
    c.t.update_store(store, T0);
    (c, s)
}

#[test]
fn tls12_resumption_by_session_id() {
    for (suite, group) in [(0xc02b, X25519), (0xc030, P256), (0xcca8, P384)] {
        let cache = cache_support::cache12(4);
        let mut store = MemorySessionStore::new(4, policy());
        let (c1, _s1) = first12(suite, group, false, &cache, &mut store);
        assert_eq!(c1.t.authenticator().calls.len(), 1);
        assert_eq!((cache.len(), store.session_count()), (1, 1));
        // Resumed: the server echoes the id, no Certificate, no key exchange, the same suite.
        let later = T0 + 60_000;
        let r = Resume12::from_store(&mut store, NAME, policy(), later).with_tickets(false);
        let mut c2 = client12(cfg12(suite, group), 2, Some(r));
        c2.now = later;
        let mut s2 = server12(creds12(), Some(res12(Some(&cache), true, later)));
        run(&mut c2, &mut s2, 1).unwrap();
        hs12_done(&mut c2, &mut s2);
        assert!(c2.t.resumed() && s2.t.handshake().resumed(), "{suite:#x}");
        assert_eq!(
            c2.t.authenticator().calls.len(),
            0,
            "no Certificate to authenticate"
        );
        assert_eq!(s2.t.handshake().cipher_suite(), Some(Suite12(suite)));
        assert!(s2.t.handshake().extended_master_secret());
        exchange(&mut c2, &mut s2, 333);
        // The session is reusable (TLS 1.2 sessions are), and the cache still holds exactly it.
        assert_eq!(cache.len(), 1);
        let r = Resume12::from_store(&mut store, NAME, policy(), later).with_tickets(false);
        let mut c3 = client12(cfg12(suite, group), 3, Some(r));
        let mut s3 = server12(creds12(), Some(res12(Some(&cache), true, later)));
        run(&mut c3, &mut s3, usize::MAX).unwrap();
        assert!(c3.t.resumed() && s3.t.handshake().resumed());
        exchange(&mut c3, &mut s3, usize::MAX);
    }
}

#[test]
fn tls12_resumption_by_ticket() {
    for (suite, group) in [(0xc02c, X25519), (0xc02f, P256), (0xcca9, P384)] {
        for renew in [false, true] {
            let cache = cache_support::cache12(4);
            let mut store = MemorySessionStore::new(4, policy());
            let (c1, s1) = first12(suite, group, true, &cache, &mut store);
            assert_eq!(c1.t.authenticator().calls.len(), 1);
            assert!(cache.is_empty(), "a ticket replaces the session id");
            assert!(!s1.t.handshake().resumed());
            let later = T0 + 90_000;
            let old = ticket_of(&mut store, later);
            let r = Resume12::from_store(&mut store, NAME, policy(), later);
            let mut c2 = client12(cfg12(suite, group), 2, Some(r));
            c2.now = later;
            let mut rs = res12(Some(&cache), true, later);
            rs.renew_tickets = renew;
            let mut s2 = server12(creds12(), Some(rs));
            run(&mut c2, &mut s2, 7).unwrap();
            hs12_done(&mut c2, &mut s2);
            assert!(
                c2.t.resumed() && s2.t.handshake().resumed(),
                "{suite:#x} renew {renew}"
            );
            assert_eq!(c2.t.authenticator().calls.len(), 0);
            exchange(&mut c2, &mut s2, 1000);
            // A third connection resumes again (with the renewed ticket when the server renewed).
            c2.t.update_store(&mut store, later);
            let new = ticket_of(&mut store, later);
            assert_eq!(
                old != new,
                renew,
                "the ticket is replaced exactly when the server renews it"
            );
            let r = Resume12::from_store(&mut store, NAME, policy(), later + 1);
            let mut c3 = client12(cfg12(suite, group), 3, Some(r));
            let mut s3 = server12(creds12(), Some(res12(Some(&cache), true, later + 1)));
            run(&mut c3, &mut s3, usize::MAX).unwrap();
            assert!(c3.t.resumed() && s3.t.handshake().resumed());
            exchange(&mut c3, &mut s3, usize::MAX);
        }
    }
}

#[test]
fn tls12_resumption_falls_back_to_a_full_handshake() {
    let (suite, group) = (0xc02b, X25519);
    let later = T0 + 10_000;
    let fresh_client = |store: &mut MemorySessionStore, now: u64, tickets: bool| {
        let r = Resume12::from_store(store, NAME, policy(), now).with_tickets(tickets);
        let mut c = client12(cfg12(suite, group), 2, Some(r));
        c.now = now;
        c
    };
    // By id: an id the server never issued, a session older than the server's limit.
    for case in 0..2 {
        let cache = cache_support::cache12(4);
        let mut store = MemorySessionStore::new(4, policy());
        first12(suite, group, false, &cache, &mut store);
        let (server_cache, max_age) = match case {
            0 => (cache_support::cache12(4), 3600),
            _ => (cache.clone(), 5),
        };
        let mut c = fresh_client(&mut store, later, false);
        let mut rs = res12(Some(&server_cache), false, later);
        rs.max_age_secs = max_age;
        let mut s = server12(creds12(), Some(rs));
        run(&mut c, &mut s, usize::MAX).unwrap();
        hs12_done(&mut c, &mut s);
        assert!(
            !c.t.resumed() && !s.t.handshake().resumed(),
            "id case {case}"
        );
        assert_eq!(
            c.t.authenticator().calls.len(),
            1,
            "the full handshake authenticated the server"
        );
        exchange(&mut c, &mut s, 1000);
        assert!(
            !server_cache.is_empty(),
            "the full handshake made a new session"
        );
    }
    // By ticket: another key, a flipped bit, a server that stopped issuing tickets, a ticket past the server's limit.
    for case in 0..4 {
        let cache = cache_support::cache12(4);
        let mut store = MemorySessionStore::new(4, policy());
        let (c1, _) = first12(suite, group, true, &cache, &mut store);
        if case == 1 {
            drop(c1);
            let mut sess = store.get12(NAME, T0).unwrap();
            let mut bytes = sess.ticket.as_ref().unwrap().as_bytes().to_vec();
            bytes[40] ^= 1;
            let mut body = 3600u32.to_be_bytes().to_vec();
            body.extend_from_slice(&u16::try_from(bytes.len()).unwrap().to_be_bytes());
            body.extend_from_slice(&bytes);
            sess.ticket = Ticket12::decode(&body, T0).unwrap();
            store = MemorySessionStore::new(4, policy());
            store.insert12(sess, T0);
        }
        let mut c = fresh_client(&mut store, later, true);
        let mut rs = res12(Some(&cache), true, later);
        match case {
            0 => rs.ticket_key = Some(TicketKey::new([0x01; 32])),
            2 => rs.ticket_key = None,
            3 => rs.max_age_secs = 1,
            _ => {}
        }
        let mut s = server12(creds12(), Some(rs));
        run(&mut c, &mut s, usize::MAX).unwrap();
        hs12_done(&mut c, &mut s);
        assert!(
            !c.t.resumed() && !s.t.handshake().resumed(),
            "ticket case {case}"
        );
        assert_eq!(c.t.authenticator().calls.len(), 1);
        exchange(&mut c, &mut s, 1000);
    }
    // A client that presents a ticket the server cannot use and a session id that is in its cache: the id is not
    // used for resumption while a ticket is presented (RFC 5077 section 3.4), so this is a full handshake.
    let cache = cache_support::cache12(4);
    let mut store = MemorySessionStore::new(4, policy());
    first12(suite, group, false, &cache, &mut store);
    assert_eq!(cache.len(), 1);
    let mut sess = store.get12(NAME, T0).unwrap();
    let mut body = 3600u32.to_be_bytes().to_vec();
    body.extend_from_slice(&40u16.to_be_bytes());
    body.extend_from_slice(&[0x5a; 40]);
    sess.ticket = Ticket12::decode(&body, T0).unwrap();
    let mut store = MemorySessionStore::new(4, policy());
    store.insert12(sess, T0);
    let mut c = fresh_client(&mut store, later, true);
    let mut s = server12(creds12(), Some(res12(Some(&cache), true, later)));
    run(&mut c, &mut s, usize::MAX).unwrap();
    hs12_done(&mut c, &mut s);
    assert!(!c.t.resumed() && !s.t.handshake().resumed());
    assert_eq!(c.t.authenticator().calls.len(), 1);
    exchange(&mut c, &mut s, 1000);
}

#[test]
fn tls12_resumption_requires_the_same_server_name() {
    // RFC 6066 section 3: a session is resumed only for the name it was created for, by id and by ticket; another
    // name (or none) is a full handshake, never an alert. A case-different spelling of the name is the same name.
    let (suite, group) = (0xc02b, X25519);
    let later = T0 + 10_000;
    for by_ticket in [false, true] {
        for (name, resumes) in [
            ("EXAMPLE.test", true),
            ("other.test", false),
            ("example.tes", false),
        ] {
            let cache = cache_support::cache12(4);
            let mut store = MemorySessionStore::new(4, policy());
            first12(suite, group, by_ticket, &cache, &mut store);
            // The client itself offers a session only to the name it was made for, so the stored session is
            // relabelled: the server is then offered another name with a session it made for NAME.
            let mut sess = store.get12(NAME, T0).unwrap();
            sess.server_name = name.into();
            let mut store = MemorySessionStore::new(4, policy());
            store.insert12(sess, T0);
            let r = Resume12::from_store(&mut store, name, policy(), later).with_tickets(by_ticket);
            let mut cfg = cfg12(suite, group);
            cfg.server_name = Some(name.into());
            let mut c = client12(cfg, 2, Some(r));
            c.now = later;
            let mut s = server12(creds12(), Some(res12(Some(&cache), true, later)));
            run(&mut c, &mut s, usize::MAX).unwrap();
            hs12_done(&mut c, &mut s);
            assert_eq!(
                (c.t.resumed(), s.t.handshake().resumed()),
                (resumes, resumes),
                "ticket {by_ticket}, name {name:?}"
            );
            exchange(&mut c, &mut s, 1000);
        }
    }
}

#[test]
fn tls12_resumption_and_the_extended_main_secret() {
    // A real session, copied into a client record that claims it had or had not used the extension (the client's
    // session type is public data), and the server's cache seeded with the same master secret: this drives the EMS
    // rules of RFC 7627 5.3 on the server without a client that can omit the extension in a full handshake.
    let (suite, group) = (0xc02b, X25519);
    let cache = cache_support::cache12(4);
    let mut store = MemorySessionStore::new(4, policy());
    let (c1, _) = first12(suite, group, false, &cache, &mut store);
    drop(c1);
    let real = store.get12(NAME, T0).unwrap();
    let master: [u8; 48] = real.main_secret.as_bytes().try_into().unwrap();
    let id = real.session_id.clone();
    let claim = |ems: bool| Session12::new(&id, &master, suite, ems, NAME, T0).unwrap();
    let lenient = Policy12 {
        allow_legacy_without_ems: true,
        ..policy()
    };
    let attempt = |client_ems: bool, server_ems: bool, allow: bool| {
        let cache = cache_support::cache12(4);
        cache.insert(&id, &master, suite, server_ems, T0, Some(NAME));
        let mut c = client12(
            cfg12(suite, group),
            2,
            Some(
                Resume12::new(lenient, T0 + 1)
                    .with_tickets(false)
                    .with_session(claim(client_ems)),
            ),
        );
        c.now = T0 + 1;
        let mut sc = creds12();
        sc.require_extended_master_secret = false;
        let mut rs = res12(Some(&cache), false, T0 + 1);
        rs.allow_legacy_without_ems = allow;
        let mut s = server12(sc, Some(rs));
        let r = run(&mut c, &mut s, usize::MAX);
        (c, s, r)
    };
    // Both had the extension: resumed, and the ServerHello repeats it.
    let (mut c, mut s, r) = attempt(true, true, false);
    r.unwrap();
    hs12_done(&mut c, &mut s);
    assert!(c.t.resumed() && s.t.handshake().resumed() && s.t.handshake().extended_master_secret());
    exchange(&mut c, &mut s, 1000);
    // The session had it, the hello has not: the server aborts the abbreviated handshake.
    let (mut c, s, r) = attempt(false, true, true);
    assert!(r.is_err());
    assert!(c.events().contains(&Ev::Alert(Alert::HandshakeFailure)));
    assert!(!c.connected() && !s.connected());
    // The session lacked it, the hello has it: a full handshake instead (the client then sees another session id).
    let (mut c, mut s, r) = attempt(true, false, true);
    r.unwrap();
    hs12_done(&mut c, &mut s);
    assert!(!c.t.resumed() && !s.t.handshake().resumed());
    assert!(s.t.handshake().extended_master_secret());
    exchange(&mut c, &mut s, 1000);
    // Neither had it: the server aborts unless the legacy flag is set, in which case it resumes without the extension.
    let (mut c, s, r) = attempt(false, false, false);
    assert!(r.is_err());
    assert!(c.events().contains(&Ev::Alert(Alert::HandshakeFailure)));
    assert!(!s.connected());
    let (mut c, mut s, r) = attempt(false, false, true);
    r.unwrap();
    hs12_done(&mut c, &mut s);
    assert!(c.t.resumed() && s.t.handshake().resumed());
    assert!(!s.t.handshake().extended_master_secret());
    exchange(&mut c, &mut s, 1000);
}

#[test]
fn tls12_a_failed_connection_makes_the_server_forget_the_session() {
    // RFC 5246 7.2.2: the identifier of a connection that ended with a fatal alert must not be resumed again.
    let (suite, group) = (0xc02b, X25519);
    let cache = cache_support::cache12(4);
    let mut store = MemorySessionStore::new(4, policy());
    first12(suite, group, false, &cache, &mut store);
    assert_eq!(cache.len(), 1);
    let r = Resume12::from_store(&mut store, NAME, policy(), T0 + 1).with_tickets(false);
    let mut c = client12(cfg12(suite, group), 2, Some(r));
    let mut s = server12(creds12(), Some(res12(Some(&cache), false, T0 + 1)));
    // The ClientHello gets the abbreviated flight; then a fatal alert arrives instead of the client's Finished.
    let ch = c.take_out();
    s.feed(&ch).unwrap();
    assert!(s.t.handshake().resumed());
    assert_eq!(cache.len(), 1, "still cached while the connection is alive");
    let fatal = [21u8, 3, 3, 0, 2, 2, 40];
    assert!(s.feed(&fatal).is_err());
    assert!(
        cache.is_empty(),
        "the failed connection's session is forgotten"
    );
    // A client that tries the same id now gets a full handshake.
    let r = Resume12::from_store(&mut store, NAME, policy(), T0 + 2).with_tickets(false);
    let mut c = client12(cfg12(suite, group), 3, Some(r));
    let mut s = server12(creds12(), Some(res12(Some(&cache), false, T0 + 2)));
    run(&mut c, &mut s, usize::MAX).unwrap();
    assert!(!c.t.resumed() && !s.t.handshake().resumed());
}

#[test]
fn tls12_resumption_is_off_without_the_server_setting() {
    // A server without a Resumption12 assigns no session id and issues no ticket, and ignores an offer.
    let (suite, group) = (0xc02b, X25519);
    let mut store = MemorySessionStore::new(4, policy());
    let r = Resume12::new(policy(), T0);
    let mut c = client12(cfg12(suite, group), 1, Some(r));
    let mut s = server12(creds12(), None);
    run(&mut c, &mut s, usize::MAX).unwrap();
    hs12_done(&mut c, &mut s);
    c.t.update_store(&mut store, T0);
    assert_eq!(
        store.session_count(),
        0,
        "nothing to resume: no id and no ticket were issued"
    );
    exchange(&mut c, &mut s, usize::MAX);
}

// ------------------------------------------------------------------------------------------------ the facade

#[test]
fn facade_client_against_both_servers() {
    let auto = ExtendedMainSecret::Required;
    // The combined client against the TLS 1.3 server: TLS 1.3, every suite the server offers.
    for suite in ALL13 {
        let mut c = facade(ProtocolVersion::Tls12, ProtocolVersion::Tls13, auto, 8);
        let mut s = server13(suite, &[0x001d, 0x0017], None);
        run(&mut c, &mut s, 211).unwrap();
        assert!(c.events().contains(&Ev::Complete));
        assert_eq!(c.t.version(), Some(ProtocolVersion::Tls13));
        assert_eq!(c.t.cipher_suite(), Some(suite));
        exchange(&mut c, &mut s, 211);
    }
    // ... and against the TLS 1.2 server: TLS 1.2, with the extended main secret.
    for suite in [0xc02b, 0xcca9, 0xc02c] {
        let mut c = facade(ProtocolVersion::Tls12, ProtocolVersion::Tls13, auto, 8);
        let mut sc = creds12();
        sc.cipher_suites = vec![Suite12(suite)];
        let mut s = server12(sc, None);
        run(&mut c, &mut s, usize::MAX).unwrap();
        assert!(c.events().contains(&Ev::Complete));
        assert_eq!(c.t.version(), Some(ProtocolVersion::Tls12));
        assert_eq!(c.t.cipher_suite(), Some(suite));
        assert_eq!(c.t.extended_main_secret(), Some(true));
        exchange(&mut c, &mut s, 97);
    }
    // A floor of TLS 1.3 refuses the TLS 1.2 server, a ceiling of TLS 1.2 refuses the TLS 1.3 server.
    let mut c = facade(ProtocolVersion::Tls13, ProtocolVersion::Tls13, auto, 8);
    let mut s = server12(creds12(), None);
    assert!(run(&mut c, &mut s, usize::MAX).is_err());
    assert!(!c.connected() && !s.connected());
    let mut c = facade(ProtocolVersion::Tls12, ProtocolVersion::Tls12, auto, 8);
    let mut s = server13(0x1301, &[0x001d], None);
    assert!(run(&mut c, &mut s, usize::MAX).is_err());
    assert!(!c.connected() && !s.connected());
    // A TLS 1.3 capable TLS 1.2 server sets the downgrade sentinel: the combined client refuses it, a TLS 1.2 only
    // client does not check (RFC 9846 4.2.3).
    let mut sc = creds12();
    sc.tls13_capable = true;
    let mut c = facade(ProtocolVersion::Tls12, ProtocolVersion::Tls13, auto, 8);
    let mut s = server12(sc, None);
    assert!(run(&mut c, &mut s, usize::MAX).is_err());
    assert!(!c.connected());
    let mut sc = creds12();
    sc.tls13_capable = true;
    let mut c = facade(ProtocolVersion::Tls12, ProtocolVersion::Tls12, auto, 8);
    let mut s = server12(sc, None);
    run(&mut c, &mut s, usize::MAX).unwrap();
    exchange(&mut c, &mut s, usize::MAX);
}

// ------------------------------------------------------------------------------------------------ DTLS (open)

/// The ticket bytes the client's store holds for the name.
fn ticket_of(store: &mut MemorySessionStore, now: u64) -> Vec<u8> {
    store
        .get12(NAME, now)
        .unwrap()
        .ticket
        .expect("a ticket")
        .as_bytes()
        .to_vec()
}

#[test]
fn tls13_tickets_only_for_clients_that_allow_psk_dhe_ke_and_one_per_nonce() {
    let g = [0x001d_u16];
    // NewSessionTicket goes only to a client whose psk_key_exchange_modes list psk_dhe_ke (RFC 9846 4.7.1, 4.3.9).
    for (modes, want) in [
        (None, 0),
        (Some(vec![0]), 0),
        (Some(vec![1]), 1),
        (Some(vec![0, 1]), 1),
    ] {
        let mut store = MemorySessionStore::new(8, Policy12::default());
        let mut c = client13_cfg(
            cfg13_with(&[0x1301], &g, modes.clone()),
            ResumeConfig::from_store(&mut store, NAME, T0),
        );
        let mut s = server13(0x1301, &g, Some(resumption13(T0, 1, None)));
        run(&mut c, &mut s, usize::MAX).unwrap();
        hs13_done(&mut c, &mut s);
        assert_eq!(c.t.store_tickets(&mut store, T0), want, "modes {modes:?}");
        exchange(&mut c, &mut s, 1000);
    }
    // Two tickets of one connection carry different PSKs (the nonce differs): each resumes, one after the other.
    let mut store = MemorySessionStore::new(8, Policy12::default());
    let mut c = client13(0x1303, &g, ResumeConfig::from_store(&mut store, NAME, T0));
    let mut s = server13(0x1303, &g, Some(resumption13(T0, 2, None)));
    run(&mut c, &mut s, usize::MAX).unwrap();
    assert_eq!(c.t.store_tickets(&mut store, T0), 2);
    {
        let a = store.take(NAME, T0).unwrap();
        let b = store.take(NAME, T0).unwrap();
        assert_ne!(a.psk(), b.psk(), "one PSK per ticket nonce");
        assert_eq!(
            a.lifetime_secs(),
            3600,
            "the lifetime sent is the one sealed"
        );
        let (_, _) = (a, b);
    }
    let mut store = MemorySessionStore::new(8, Policy12::default());
    let mut c = client13(0x1303, &g, ResumeConfig::from_store(&mut store, NAME, T0));
    let mut s = server13(0x1303, &g, Some(resumption13(T0, 2, None)));
    run(&mut c, &mut s, usize::MAX).unwrap();
    assert_eq!(c.t.store_tickets(&mut store, T0), 2);
    for round in 0..2 {
        let mut c = client13(0x1303, &g, ResumeConfig::from_store(&mut store, NAME, T0));
        let mut s = server13(0x1303, &g, Some(resumption13(T0, 0, None)));
        run(&mut c, &mut s, usize::MAX).unwrap();
        assert!(
            c.t.is_resumed() && s.t.handshake().is_resumed(),
            "ticket {round}"
        );
        hs13_done(&mut c, &mut s);
    }
    assert_eq!(store.ticket_count(), 0);

    // A ticket resumes only with a suite of the same KDF hash: the client offers both hashes, the server's suite has
    // the other one, so the ticket is not used and the handshake is a full one with the server's suite.
    let mut store = MemorySessionStore::new(8, Policy12::default());
    let mut c = client13(0x1301, &g, ResumeConfig::from_store(&mut store, NAME, T0));
    let mut s = server13(0x1301, &g, Some(resumption13(T0, 1, None)));
    run(&mut c, &mut s, usize::MAX).unwrap();
    assert_eq!(c.t.store_tickets(&mut store, T0), 1);
    let mut c = client13_cfg(
        cfg13_with(&[0x1302, 0x1301], &g, Some(vec![1])),
        ResumeConfig::from_store(&mut store, NAME, T0),
    );
    let mut s = server13(0x1302, &g, Some(resumption13(T0, 1, None)));
    run(&mut c, &mut s, usize::MAX).unwrap();
    hs13_done(&mut c, &mut s);
    assert!(!c.t.is_resumed() && !s.t.handshake().is_resumed());
    assert_eq!(s.t.handshake().cipher_suite(), Some(CipherSuite(0x1302)));
    assert_eq!(c.t.handshake().authenticator().calls.len(), 1);
    exchange(&mut c, &mut s, 1000);
}
