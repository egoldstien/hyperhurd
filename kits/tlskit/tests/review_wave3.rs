//! Findings of the independent review of the code merged on 2026-12-05 (0-RTT, external PSKs, client authentication,
//! the server `Send` caches, P-521 and FFDHE, legacy TLS, the DTLS 1.3 record layer, the CLI). One test per finding,
//! named for the issue; each was written first and failed against the code it reviews. The notes are in
//! `docs/notes/review-wave3.md`.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::items_after_statements
)]

mod cache_support;
mod common;

use common::sha256;
use common::tls13_peer::{Alg, HmacFor, fake_chain, signing_key};
use tlskit::auth::{Authenticator, ServerAuth, SignatureScheme, Verdict};
use tlskit::resume::{MemorySessionStore, Policy12};
use tlskit::tls13::{
    Action, CipherSuite, Client, ClientExtension, ClientInputs, Config, EarlyDataStatus, Handshake,
    NamedGroup, PskConfig, ResumeConfig, Server, ServerConfig, ServerInputs, Signer,
};
use tlskit::tls13_server_resume::{
    AntiReplay, EarlyDataPolicy, ReplayDefence, ReplayQuery, ReplayState, Resumption13, TicketKey,
};
use tlskit::{Result, ecdsa};

const NAME: &str = "example.test";
const T0: u64 = 1_000_000;
const SUITE: u16 = 0x1301;
const MAX_EARLY: u32 = 4096;

#[derive(Default)]
struct Auth;

impl Authenticator for Auth {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Accept
    }
}

struct Sig;

impl Signer for Sig {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, content: &[u8]) -> Result<Vec<u8>> {
        let sig =
            ecdsa::p256::sign_deterministic(&signing_key(), &sha256(content), &HmacFor(Alg::S256))?;
        Ok(ecdsa::p256::encode_der(&sig)?)
    }
}

struct Counter(u64);

impl tlskit::tls12::Random for Counter {
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (self.0 >> 33) as u8;
        }
    }
}

fn inputs(seed: u8) -> ClientInputs {
    ClientInputs {
        random: [seed; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([seed.wrapping_add(1); 32]),
        p256_secret: Some([seed.wrapping_add(2); 32]),
        p384_secret: Some([seed.wrapping_add(3); 48]),
    }
}

fn client_cfg(alpn: Option<&[u8]>) -> Config {
    let mut c = Config {
        server_name: Some(NAME.into()),
        cipher_suites: vec![CipherSuite(SUITE)],
        ..Config::default()
    };
    c.extensions
        .push(ClientExtension::PskKeyExchangeModes(vec![1]));
    if let Some(a) = alpn {
        let mut list = vec![a.len() as u8];
        list.extend_from_slice(a);
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        c.extensions.push(ClientExtension::Raw { typ: 16, data });
    }
    c
}

fn server_cfg() -> ServerConfig {
    ServerConfig {
        cipher_suites: vec![CipherSuite(SUITE)],
        groups: vec![NamedGroup::X25519, NamedGroup::SECP256R1],
        certificate_chain: fake_chain(),
        ..ServerConfig::default()
    }
}

fn server_inputs() -> ServerInputs {
    ServerInputs {
        random: [0x5a; 32],
        x25519_secret: Some([0x21; 32]),
        p256_secret: Some([0x22; 32]),
        p384_secret: Some([0x23; 48]),
    }
}

fn resumption(now: u64, ledger: Option<tlskit::tls13_server_resume::TicketLedger>) -> Resumption13 {
    // Every server connection draws its own nonces (two with one seed would issue one ticket identity twice).
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x77);
    let seed = NEXT.fetch_add(0x101, std::sync::atomic::Ordering::Relaxed);
    let mut r = Resumption13::new(TicketKey::new([0x7e; 32]), Box::new(Counter(seed)));
    r.now_ms = now;
    r.tickets = 1;
    r.ledger = ledger;
    r.allow_psk_ke = true;
    r
}

fn resuming_server(r: Resumption13, early: Option<EarlyDataPolicy>) -> Server<Sig> {
    let mut s = Server::new(server_cfg(), server_inputs(), Sig)
        .unwrap()
        .with_resumption(r)
        .unwrap();
    if let Some(p) = early {
        s = s.with_early_data(p).unwrap();
    }
    s
}

fn pump(c: &mut Client<Auth>, s: &mut Server<Sig>, now: u64) -> Result<()> {
    let mut first = None;
    for _ in 0..60 {
        let (co, so) = (c.take_output(), s.take_output());
        if co.is_empty() && so.is_empty() {
            return first.map_or(Ok(()), Err);
        }
        if !co.is_empty() {
            if let Err(e) = s.handle_input(&co) {
                first.get_or_insert(e);
            }
        }
        if !so.is_empty() {
            if let Err(e) = c.handle_input_at(&so, now) {
                first.get_or_insert(e);
            }
        }
    }
    panic!("the two ends never went quiet");
}

fn policy_single_use() -> EarlyDataPolicy {
    let mut p = EarlyDataPolicy::new(MAX_EARLY, ReplayDefence::SingleUseTickets);
    p.freshness_window_ms = 5_000;
    p
}

/// One full handshake at `T0` that leaves one ticket (with the early data extension) in a fresh store.
fn store_with_ticket(
    seed: u8,
    ledger: &tlskit::tls13_server_resume::TicketLedger,
) -> MemorySessionStore {
    let mut store = MemorySessionStore::new(4, Policy12::default());
    let mut c = Client::new_with_resumption(
        client_cfg(None),
        inputs(seed),
        Auth,
        ResumeConfig {
            ticket: None,
            now_ms: T0,
            store_tickets: true,
        },
    )
    .unwrap();
    let mut s = resuming_server(
        resumption(T0, Some(ledger.clone())),
        Some(policy_single_use()),
    );
    s.set_time(T0);
    pump(&mut c, &mut s, T0).unwrap();
    assert!(c.is_connected() && s.is_connected());
    assert_eq!(c.store_tickets(&mut store, T0), 1);
    store
}

fn early_client(store: &mut MemorySessionStore, now: u64, seed: u8) -> Client<Auth> {
    Client::new_with_psks(
        client_cfg(None),
        inputs(seed),
        Auth,
        ResumeConfig::from_store(store, NAME, now),
        PskConfig {
            early_data: true,
            ..PskConfig::default()
        },
    )
    .unwrap()
}

// ---------------------------------------------------------------------------------------------------- RW3-1

/// RW3-1 (Medium). A single-use ledger that forgets the oldest ticket when it is full lets anyone who can complete
/// `capacity` resumptions inside the freshness window push a victim's spent ticket out and replay the victim's
/// recorded 0-RTT ClientHello: the replay is accepted with its early data, which is exactly what RFC 9846 section 8.1
/// says single-use tickets prevent. A full ledger must refuse (a full handshake), never forget.
#[test]
fn rw3_1_flooding_the_ledger_cannot_evict_a_spent_ticket_to_replay_zero_rtt() {
    let ledger = cache_support::ledger13(2);
    let mut victim = store_with_ticket(0x10, &ledger);
    let mut a1 = store_with_ticket(0x20, &ledger);
    let mut a2 = store_with_ticket(0x30, &ledger);
    let t1 = T0 + 5_000;

    // The victim sends a ClientHello with early data; the network attacker records the first flight.
    let mut c = early_client(&mut victim, t1, 0x44);
    assert_eq!(c.early_data_status(), EarlyDataStatus::Offered);
    c.send_early_data(b"POST /transfer?to=mallory").unwrap();
    let recorded = c.take_output();
    let mut s = resuming_server(
        resumption(t1, Some(ledger.clone())),
        Some(policy_single_use()),
    );
    s.set_time(t1);
    s.handle_input(&recorded).unwrap();
    assert!(s.early_data_accepted(), "the first use is accepted");
    assert_eq!(ledger.len(), 1);

    // The attacker, an ordinary client, resumes two tickets of its own at the same instant: the ledger holds two.
    for (store, seed) in [(&mut a1, 0x45u8), (&mut a2, 0x46)] {
        let mut ac = early_client(store, t1, seed);
        let mut asv = resuming_server(
            resumption(t1, Some(ledger.clone())),
            Some(policy_single_use()),
        );
        asv.set_time(t1);
        pump(&mut ac, &mut asv, t1).unwrap();
    }

    // The replay, a moment later and well inside the freshness window of the recorded ClientHello.
    let t2 = t1 + 100;
    let mut replayed = resuming_server(
        resumption(t2, Some(ledger.clone())),
        Some(policy_single_use()),
    );
    replayed.set_time(t2);
    let _ = replayed.handle_input(&recorded);
    assert!(
        !replayed.early_data_accepted(),
        "a replayed 0-RTT ClientHello was accepted after the ledger was flooded"
    );
    assert!(replayed.poll_early_data().is_none());
}

// ---------------------------------------------------------------------------------------------------- RW3-2

fn query<'a>(binder: &'a [u8], now: u64) -> ReplayQuery<'a> {
    ReplayQuery {
        binder,
        identity: b"id",
        now_ms: now,
        ticket_age_ms: Some(1_000),
        freshness_window_ms: 5_000,
    }
}

/// RW3-2 (Low). A ClientHello recorded at `t` can still look fresh at `t + 2 * freshness_window` (section 8.3 allows a
/// skew of one window in each direction), so the entry must live through that instant. `ReplayState` dropped it one
/// millisecond early (`expires > now` where the last replayable instant is `expires`), so a replay at exactly
/// `t + retention` was recorded as new.
#[test]
fn rw3_2_the_replay_store_keeps_an_entry_through_the_last_instant_a_replay_can_look_fresh() {
    let mut store = ReplayState::new(0, 16, 0);
    let t = 100_000;
    assert!(store.record(&query(b"binder-1", t)));
    let last = t + 10_000; // twice the freshness window
    assert!(
        !store.record(&query(b"binder-1", last)),
        "a repeat at the end of the retention was taken for a new ClientHello"
    );
    // And it is forgotten once that instant has passed, so the store does not grow for ever.
    assert!(store.record(&query(b"binder-1", last + 1)));
}

// ---------------------------------------------------------------------------------------------------- RW3-3

/// RW3-3 (Low, RFC 9325 section 3.8 paragraph 4: clients SHOULD abort). A server that acknowledges ALPN with a
/// protocol the client never offered is accepted by the TLS 1.3 engine (ALPACA: the application then speaks the
/// protocol the attacker picked, and the CLI printed the name raw).
#[test]
fn rw3_3_an_alpn_answer_the_client_did_not_offer_aborts_the_handshake() {
    let alpn_ext = |name: &[u8]| {
        let mut list = vec![name.len() as u8];
        list.extend_from_slice(name);
        let mut d = (list.len() as u16).to_be_bytes().to_vec();
        d.extend_from_slice(&list);
        d
    };
    let run = |answer: &[u8]| {
        let mut h = Handshake::new(client_cfg(Some(b"http/1.1")), inputs(0x50), Auth).unwrap();
        let Some(Action::SendHandshake { message, .. }) = h.poll() else {
            panic!("no ClientHello")
        };
        let mut s = common::tls13_peer::Server::new(0x1301, 0x001d);
        let ch = s.take_client_hello(&message);
        let sh = s.server_hello(&ch);
        h.handle_message(&sh).unwrap();
        let ee = s.encrypted_extensions(&[(16, alpn_ext(answer))]);
        h.handle_message(&ee)
    };
    // The control: the protocol it offered.
    assert!(run(b"http/1.1").is_ok());
    // One it did not: illegal_parameter (RFC 9325 3.8: abort).
    assert_eq!(
        run(b"smtp"),
        Err(tlskit::Error::Alert(tlskit::Alert::IllegalParameter)),
        "the client accepted ALPN `smtp` after offering only `http/1.1`"
    );
}
