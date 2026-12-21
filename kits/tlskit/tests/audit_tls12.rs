//! Killing tests for the survivors of the TLS 1.2 mutation audit (`docs/notes/audit-tls12.md`): the client engine
//! (`tls12`, `tls12_msg`, `tls12_resume`, `tls12_cbc`), the test-peer server (`tls12_server`,
//! `tls12_server_resume`) and the policy types. Every test names the mutants it kills in the table of the note.

// Test code: pedantic style lints add noise without catching defects here; the library is held to the full table.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect
)]

mod cache_support;
mod common;
mod tls12_resume_support;
mod tls12_support;

use tls12_resume_support::{FullOpts, NAME, cfg_ems, parse_hello};
use tls12_support::*;
use tlskit::aead::Aead;
use tlskit::auth::{Authenticator, ProtocolVersion, ServerAuth, Verdict};
use tlskit::chacha::ChaCha20Poly1305;
use tlskit::resume::{Policy12, Session12};
use tlskit::tls12::{Client, Config, DOWNGRADE_TLS12, Event, Handshake, Output, Resume12};
use tlskit::tls12_msg::CipherSuite as Suite;
use tlskit::tls12_msg::NamedGroup;
use tlskit::tls12_server::{Credential, Server, ServerConfig, ServerHandshake};
use tlskit::tls12_server_resume::{Resumption12, SessionCache12};
use tlskit::tls13_server_resume::TicketKey;
use tlskit::{Alert, Error};

// ---- helpers (written for this file only, so they share no bug with the encoders under test) ---------------------

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

/// The extensions of a ClientHello message as `(type, data)`.
fn hello_extensions(msg: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let (t, b) = split(msg);
    assert_eq!(t, CLIENT_HELLO);
    let sl = usize::from(b[34]);
    let mut i = 35 + sl;
    i += 2 + usize::from(u16_at(b, i));
    i += 1 + usize::from(b[i]);
    let end = i + 2 + usize::from(u16_at(b, i));
    i += 2;
    let mut v = Vec::new();
    while i < end {
        let l = usize::from(u16_at(b, i + 2));
        v.push((u16_at(b, i), b[i + 4..i + 4 + l].to_vec()));
        i += 4 + l;
    }
    assert_eq!(i, end);
    v
}

fn hello_for(cfg: Config) -> Result<Vec<u8>, tlskit::Error> {
    Handshake::new(cfg, random(7)).map(|(_, ch)| ch)
}

fn named(name: &str) -> Config {
    Config {
        server_name: Some(name.to_owned()),
        ..Config::default()
    }
}

// ---- ClientHello encoder: the name rules ----------------------------------------------------------------------------

/// Kills `msg_ip_len3`, `msg_ip_empty`, `msg_sni_255b`.
#[test]
fn the_host_name_rules_of_the_client_hello() {
    let sni = |name: &str| -> Option<Vec<u8>> {
        let ch = hello_for(named(name)).unwrap();
        hello_extensions(&ch)
            .into_iter()
            .find(|(t, _)| *t == 0)
            .map(|(_, d)| d)
    };
    // Literal addresses are never sent (RFC 6066 section 3): a dotted quad, and anything with a colon.
    assert!(sni("192.0.2.1").is_none());
    assert!(sni("::1").is_none());
    assert!(sni("[2001:db8::1]").is_none());
    // Names that only look a little like an address are host names: a part of four digits, an empty part, three
    // parts, five parts, a letter in a part.
    for n in [
        "1000.2.3.4",
        "1..2.3",
        "1.2.3",
        "1.2.3.4.5",
        "1.2.3.x",
        "1.2.3.4a",
    ] {
        let d = sni(n).unwrap_or_else(|| panic!("{n} is a host name and must be sent"));
        // ServerNameList { name_type 0, HostName }
        assert_eq!(usize::from(u16_at(&d, 0)), d.len() - 2, "{n}");
        assert_eq!(d[2], 0, "{n}");
        assert_eq!(&d[5..], n.as_bytes(), "{n}");
    }
    // A trailing dot is dropped from the wire name; the length bound is 255 octets of the name as configured.
    let d = sni("example.test.").unwrap();
    assert_eq!(&d[5..], b"example.test");
    let long = |n: usize| "a".repeat(n);
    assert_eq!(sni(&long(255)).unwrap()[5..].len(), 255);
    assert!(hello_for(named(&long(256))).is_err());
    assert!(hello_for(named("")).is_err());
    assert!(hello_for(named(".")).is_err());
    assert!(hello_for(named("b\u{fc}cher.example")).is_err());
}

// ---- configuration limits -----------------------------------------------------------------------------------------

/// Kills `t_scheme_ecdsa_0808`: both EdDSA code points the engine counts in the ECDSA family are accepted in the
/// configured list, and a scheme in neither family is refused.
#[test]
fn every_scheme_the_engine_can_verify_may_be_offered() {
    use tlskit::auth::SignatureScheme;
    let one = |s: u16| {
        let cfg = Config {
            signature_schemes: vec![SignatureScheme(s)],
            ..Config::default()
        };
        hello_for(cfg)
    };
    for s in [
        0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808,
        0x0809, 0x080a, 0x080b,
    ] {
        let ch = one(s).unwrap_or_else(|e| panic!("{s:#06x}: {e:?}"));
        let exts = hello_extensions(&ch);
        let (_, d) = exts.iter().find(|(t, _)| *t == 13).unwrap();
        assert_eq!(d.as_slice(), [0, 2, (s >> 8) as u8, s as u8]);
    }
    for s in [0x0201u16, 0x0203, 0x080c, 0x0301, 0x0000] {
        assert!(one(s).is_err(), "{s:#06x} would be refused by the engine");
    }
}

/// Kills `s_new_chain2`: the certificate list is a `uint24`, so a chain of 2^24 octets or more (each entry costs
/// its length and three more) cannot be a credential; one octet less can.
#[test]
fn a_credential_chain_must_fit_a_uint24() {
    use tlskit::tls12_server::{Credential, ServerConfig, ServerHandshake};
    let build = |entry: usize| {
        let cred = Credential::ecdhe(vec![vec![0x30; entry]], Box::new(TestSigner::ecdsa_p256()));
        ServerHandshake::new(ServerConfig::new(vec![cred]), random(1))
    };
    assert!(build((1 << 24) - 4).is_ok(), "2^24 - 1 octets of list fit");
    assert!(build((1 << 24) - 3).is_err(), "2^24 octets of list do not");
    assert!(build(1 << 24).is_err());
}

// ---- the real client against the real server --------------------------------------------------------------------------

fn server_config() -> ServerConfig {
    ServerConfig::new(vec![
        Credential::ecdhe(chain(), Box::new(TestSigner::ecdsa_p256())),
        Credential::ecdhe(vec![b"0rsa!!".to_vec()], Box::new(TestSigner::rsa())),
    ])
}

fn client_config() -> Config {
    Config {
        server_name: Some("example.test".into()),
        ..Config::default()
    }
}

/// Moves octets until both ends are silent. Errors are collected, the first returned.
fn pump(c: &mut Client<TestAuth>, s: &mut Server) -> Result<(), Error> {
    let mut first = None;
    for _ in 0..50 {
        let from_c = c.take_output();
        let from_s = s.take_output();
        if from_c.is_empty() && from_s.is_empty() {
            break;
        }
        if let Err(e) = s.handle_input(&from_c) {
            first.get_or_insert(e);
        }
        if let Err(e) = c.handle_input(&from_s) {
            first.get_or_insert(e);
        }
    }
    first.map_or(Ok(()), Err)
}

fn established() -> (Client<TestAuth>, Server) {
    let mut c = Client::new(client_config(), random(3), TestAuth::default()).unwrap();
    let mut s = Server::new(server_config(), random(9)).unwrap();
    pump(&mut c, &mut s).unwrap();
    assert!(c.is_established() && s.is_established());
    (c, s)
}

/// Kills `c_end_flight_sealed`: each call queues its own flight, delimited from what was queued before.
#[test]
fn flights_are_delimited_by_call() {
    let (mut c, _s) = established();
    c.send_application_data(b"first").unwrap();
    c.send_application_data(b"second flight").unwrap();
    let a = c.take_flight().unwrap();
    let b = c.take_flight().unwrap();
    assert!(c.take_flight().is_none());
    assert_eq!(a.len(), 5 + 8 + 5 + 16, "header, explicit nonce, data, tag");
    assert_eq!(b.len(), 5 + 8 + 13 + 16);
    // An empty write queues nothing, and so makes no flight.
    c.send_application_data(b"").unwrap();
    assert!(c.take_flight().is_none());
    assert!(c.take_output().is_empty());
}

/// An Authenticator that defers every verdict.
struct Defer;

impl Authenticator for Defer {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Defer
    }
}

/// The server's whole first flight (records) for a ClientHello from `c`.
fn server_flight<A: Authenticator>(c: &mut Client<A>, s: &mut Server) -> Vec<u8> {
    s.handle_input(&c.take_output()).unwrap();
    s.take_output()
}

/// Kills `c_hi_await`: while a verdict is pending nothing is parsed, whatever the record type; the octets wait.
#[test]
fn octets_wait_while_a_verdict_is_pending() {
    let mut c = Client::new(client_config(), random(3), Defer).unwrap();
    let mut s = Server::new(server_config(), random(9)).unwrap();
    let mut input = server_flight(&mut c, &mut s);
    // A fatal alert record (handshake_failure) behind the flight: it must not be read before the verdict.
    input.extend_from_slice(&[21, 3, 3, 0, 2, 2, 40]);
    c.handle_input(&input).unwrap();
    assert_eq!(c.poll_event(), Some(Event::AuthenticationNeeded));
    assert_eq!(c.poll_event(), None, "no alert was read");
    assert!(!c.is_closed() && c.take_output().is_empty());
    // More octets while waiting change nothing either.
    c.handle_input(&[21, 3, 3, 0, 2, 1, 0]).unwrap();
    assert_eq!(c.poll_event(), None);
    assert!(c.take_output().is_empty());
    // The verdict releases them in order: the server's hello done, then the alert.
    let r = c.resolve_authentication(Verdict::Accept);
    assert_eq!(r.unwrap_err(), Error::Alert(Alert::HandshakeFailure));
    assert_eq!(
        c.poll_event(),
        Some(Event::AlertReceived(Alert::HandshakeFailure))
    );
    assert!(c.is_closed());
}

// ---- ClientHello encoder and the combined-client entry --------------------------------------------------------------

/// Kills `msg_ch_nogroup_or`: a hello that offers only RSA key transport needs no group, and carries no group
/// extension.
#[test]
fn an_rsa_only_hello_needs_no_groups() {
    let cfg = Config {
        cipher_suites: vec![Suite::RSA_AES_128_GCM_SHA256],
        groups: vec![],
        ..Config::default()
    }
    .with_flag();
    let ch = hello_for(cfg).unwrap();
    let types: Vec<u16> = hello_extensions(&ch).iter().map(|(t, _)| *t).collect();
    assert!(!types.contains(&10) && !types.contains(&11), "{types:?}");
    // With an ECDHE suite in the list the groups are required.
    let cfg = Config {
        groups: vec![],
        ..Config::default()
    };
    assert!(hello_for(cfg).is_err());
}

trait Flag {
    fn with_flag(self) -> Self;
}

impl Flag for Config {
    fn with_flag(mut self) -> Self {
        self.allow_rsa_key_transport = true;
        self
    }
}

/// Kills `t_cont_sid`: the combined client hands over a `ClientHello` it built; the engine insists that the session
/// id of the configuration is the one in that message.
#[test]
fn a_continued_hello_must_carry_the_configured_session_id() {
    use tlskit::tls12::Offered;
    let with_sid = |sid: &[u8]| Config {
        session_id: sid.to_vec(),
        ..Config::default()
    };
    let (_, ch) = Handshake::new(with_sid(&[7; 32]), random(1)).unwrap();
    let go = |cfg: Config| {
        Handshake::continue_after_client_hello(cfg, Offered::default(), random(2), &ch).map(|_| ())
    };
    go(with_sid(&[7; 32])).unwrap();
    assert!(go(with_sid(&[8; 32])).is_err());
    assert!(go(with_sid(&[])).is_err());
    assert!(go(with_sid(&[7; 31])).is_err());
    // It must also be a ClientHello.
    let mut not_hello = ch.clone();
    not_hello[0] = SERVER_HELLO;
    assert!(
        Handshake::continue_after_client_hello(
            with_sid(&[7; 32]),
            Offered::default(),
            random(2),
            &not_hello
        )
        .is_err()
    );
}

// ---- the server: resumption and extensions --------------------------------------------------------------------------

struct Hello2 {
    random: [u8; 32],
    sid: Vec<u8>,
    suite: u16,
    exts: Vec<(u16, Vec<u8>)>,
}

/// The `ServerHello` among the outputs of the server engine, read by a reader written here.
fn server_hello_of(outs: &[Output]) -> Hello2 {
    let m = outs
        .iter()
        .find_map(|o| match o {
            Output::Handshake(m) if m[0] == SERVER_HELLO => Some(m),
            _ => None,
        })
        .expect("a ServerHello");
    let b = &m[4..];
    let sl = usize::from(b[34]);
    let mut i = 35 + sl;
    let suite = u16_at(b, i);
    i += 3;
    let end = i + 2 + usize::from(u16_at(b, i));
    i += 2;
    let mut exts = Vec::new();
    while i < end {
        let l = usize::from(u16_at(b, i + 2));
        exts.push((u16_at(b, i), b[i + 4..i + 4 + l].to_vec()));
        i += 4 + l;
    }
    Hello2 {
        random: b[2..34].try_into().unwrap(),
        sid: b[35..35 + sl].to_vec(),
        suite,
        exts,
    }
}

const NOW: u64 = 5_000_000;

fn cached_server(tls13: bool, cache: &SessionCache12) -> ServerHandshake {
    let mut cfg = ServerConfig::new(vec![Credential::ecdhe(
        chain(),
        Box::new(TestSigner::ecdsa_p256()),
    )]);
    cfg.tls13_capable = tls13;
    let r = Resumption12 {
        cache: Some(cache.clone()),
        now_ms: NOW,
        ..Resumption12::default()
    };
    ServerHandshake::new(cfg, random(0x77))
        .unwrap()
        .with_resumption(r)
}

/// A ClientHello that offers the session `sid` (suite 0xc02b, extended master secret) for `NAME`.
fn resuming_hello(sid: &[u8]) -> Vec<u8> {
    let s = Session12::new(sid, &[9; 48], 0xc02b, true, NAME, NOW).unwrap();
    let r = Resume12::new(Policy12::default(), NOW)
        .with_session(s)
        .with_tickets(false);
    Handshake::new_resuming(cfg_ems(0xc02b, true), random(2), r)
        .unwrap()
        .1
}

/// Kills `s_rf_downgrade`: an abbreviated handshake carries the downgrade sentinel too, when the server is also
/// TLS 1.3 capable, and not otherwise.
#[test]
fn a_resumed_server_hello_carries_the_downgrade_sentinel() {
    for tls13 in [true, false] {
        let cache = cache_support::cache12(4);
        cache.insert(&[1; 32], &[9; 48], 0xc02b, true, NOW, Some(NAME));
        let mut s = cached_server(tls13, &cache);
        let outs = s.handle_handshake(&resuming_hello(&[1; 32])).unwrap();
        assert!(s.resumed());
        let sh = server_hello_of(&outs);
        assert_eq!(sh.sid, [1; 32], "the id is echoed");
        assert_eq!(sh.random[24..] == DOWNGRADE_TLS12, tls13);
    }
}

/// Kills `s_fs_suite_offered`: a session is not resumed when the client's hello no longer lists its suite.
#[test]
fn a_session_whose_suite_the_client_dropped_is_not_resumed() {
    let cache = cache_support::cache12(4);
    cache.insert(&[1; 32], &[9; 48], 0xc02b, true, NOW, None);
    for (suites, resumed) in [
        (vec![Suite::ECDHE_ECDSA_AES_128_GCM_SHA256], true),
        (
            vec![
                Suite::ECDHE_ECDSA_AES_128_GCM_SHA256,
                Suite::ECDHE_RSA_AES_128_GCM_SHA256,
            ],
            true,
        ),
        (
            vec![
                Suite::ECDHE_RSA_AES_128_GCM_SHA256,
                Suite::ECDHE_ECDSA_CHACHA20_POLY1305_SHA256,
            ],
            false,
        ),
    ] {
        let cfg = Config {
            session_id: vec![1; 32],
            cipher_suites: suites,
            ..Config::default()
        };
        let (_, ch) = Handshake::new(cfg, random(2)).unwrap();
        let mut s = cached_server(false, &cache);
        let outs = s.handle_handshake(&ch).unwrap();
        assert_eq!(s.resumed(), resumed);
        let sh = server_hello_of(&outs);
        if !resumed {
            assert_eq!(
                sh.suite, 0xcca9,
                "a full handshake picks the first of the server's suites that was offered"
            );
            assert!(sh.sid.len() == 32 && sh.sid != [1; 32], "a new id");
        }
    }
}

/// A ClientHello with one more extension appended, lengths fixed (written here, not the crate's encoder).
fn with_extension(ch: &[u8], ty: u16, data: &[u8]) -> Vec<u8> {
    let mut m = ch.to_vec();
    // The extension block is last: its length sits at the offset the parser of `hello_extensions` finds.
    let b = &ch[4..];
    let mut i = 35 + usize::from(b[34]);
    i += 2 + usize::from(u16_at(b, i));
    i += 1 + usize::from(b[i]);
    let ext_len_at = 4 + i;
    m.extend_from_slice(&ty.to_be_bytes());
    m.extend_from_slice(&(data.len() as u16).to_be_bytes());
    m.extend_from_slice(data);
    let new_ext = u16_at(&m, ext_len_at) as usize + 4 + data.len();
    m[ext_len_at..ext_len_at + 2].copy_from_slice(&(new_ext as u16).to_be_bytes());
    let body = m.len() - 4;
    m[1..4].copy_from_slice(&(body as u32).to_be_bytes()[1..]);
    m
}

const TICKET_KEY: [u8; 32] = [0x5a; 32];

/// A TLS 1.2 ticket as the server seals them (RFC 5077 leaves the format to the server): `nonce || AEAD`, with the
/// additional data the server module documents. The record is written byte by byte by the caller.
fn seal_ticket(plain: &[u8]) -> Vec<u8> {
    let nonce = [3u8; 12];
    let aead = ChaCha20Poly1305::new(&TICKET_KEY).unwrap();
    let mut buf = plain.to_vec();
    buf.extend_from_slice(&[0; 16]);
    aead.seal(&nonce, b"tlskit tls12 ticket v1", &mut buf)
        .unwrap();
    [nonce.as_slice(), &buf].concat()
}

/// version 3, suite, ems flag, master secret, creation time, server name flag (0: none), `max_fragment_length` code
/// (0: none).
fn ticket_record(version: u8, suite: u16, ems: u8, time: u64, name: &[u8]) -> Vec<u8> {
    let mut r = vec![version];
    r.extend_from_slice(&suite.to_be_bytes());
    r.push(ems);
    r.extend_from_slice(&[9; 48]);
    r.extend_from_slice(&time.to_be_bytes());
    r.extend_from_slice(name);
    r.push(0);
    r
}

fn ticket_server() -> ServerHandshake {
    let cfg = ServerConfig::new(vec![Credential::ecdhe(
        chain(),
        Box::new(TestSigner::ecdsa_p256()),
    )]);
    let r = Resumption12 {
        ticket_key: Some(TicketKey::new(TICKET_KEY)),
        now_ms: NOW,
        ..Resumption12::default()
    };
    ServerHandshake::new(cfg, random(0x77))
        .unwrap()
        .with_resumption(r)
}

/// Kills `v_decode_ver`, `v_decode_ems`, `v_decode_finish`, `v_decode_name`, `v_decode_time` (and the fresh-ticket
/// controls kill the mutants that spoil a good record): a ticket record is read exactly or not at all, and a record
/// that does not read is a full handshake, never an alert.
#[test]
fn a_ticket_record_is_read_exactly_or_not_at_all() {
    let (_, plain) = Handshake::new(Config::default(), random(2)).unwrap();
    let hello = |ticket: &[u8]| with_extension(&plain, 35, ticket);
    let run = |record: &[u8]| {
        let mut s = ticket_server();
        let outs = s.handle_handshake(&hello(&seal_ticket(record))).unwrap();
        (s.resumed(), server_hello_of(&outs))
    };
    // The control: a good record resumes, with the extension echoed and the session id (empty) echoed.
    let good = ticket_record(3, 0xc02b, 1, NOW, &[0]);
    let (resumed, sh) = run(&good);
    assert!(resumed);
    assert_eq!(sh.suite, 0xc02b);
    assert!(sh.exts.iter().any(|(t, _)| *t == 0x0017), "ems echoed");
    // The same with a server name (flag 1, vec16) does not resume a hello without one; with the name it would.
    let named = ticket_record(3, 0xc02b, 1, NOW, &[1, 0, 3, b'a', b'.', b'b']);
    assert!(!run(&named).0, "a different name is a full handshake");
    // Every defect of the record is a full handshake.
    let defects: Vec<(&str, Vec<u8>)> = vec![
        ("version 1", ticket_record(1, 0xc02b, 1, NOW, &[0])),
        ("version 2", ticket_record(2, 0xc02b, 1, NOW, &[0])),
        ("ems flag 2", ticket_record(3, 0xc02b, 2, NOW, &[0])),
        ("name flag 2", ticket_record(3, 0xc02b, 1, NOW, &[2])),
        ("trailing octet", ticket_record(3, 0xc02b, 1, NOW, &[0, 0])),
        ("no name flag", ticket_record(3, 0xc02b, 1, NOW, &[])),
        (
            "short name",
            ticket_record(3, 0xc02b, 1, NOW, &[1, 0, 3, b'a']),
        ),
        (
            "bad utf-8 name",
            ticket_record(3, 0xc02b, 1, NOW, &[1, 0, 1, 0xff]),
        ),
        (
            "created in the future by 2^32 ms",
            ticket_record(3, 0xc02b, 1, NOW + (1 << 32), &[0]),
        ),
        (
            "created in the future",
            ticket_record(3, 0xc02b, 1, NOW + 1, &[0]),
        ),
        (
            "expired",
            ticket_record(3, 0xc02b, 1, NOW - 3_600_000, &[0]),
        ),
        (
            "suite the server does not offer",
            ticket_record(3, 0xc009, 1, NOW, &[0]),
        ),
        (
            "no ems but the hello has it",
            ticket_record(3, 0xc02b, 0, NOW, &[0]),
        ),
    ];
    let mut unknown_length = good.clone();
    *unknown_length.last_mut().unwrap() = 5;
    let without_length = good[..good.len() - 1].to_vec();
    let lengths = [
        ("unknown fragment length code", unknown_length),
        ("no fragment length octet", without_length),
    ];
    for (what, rec) in defects.into_iter().chain(lengths) {
        let (resumed, sh) = run(&rec);
        assert!(!resumed, "{what}");
        assert_ne!(
            sh.exts.iter().find(|(t, _)| *t == 35),
            None,
            "{what}: a new ticket is offered"
        );
    }
    // The age limit: the last millisecond that is still fresh.
    assert!(run(&ticket_record(3, 0xc02b, 1, NOW - 3_599_999, &[0])).0);
    // A ticket sealed under another key or another context is not ours.
    let mut other = seal_ticket(&good);
    other[20] ^= 1;
    let mut s = ticket_server();
    s.handle_handshake(&hello(&other)).unwrap();
    assert!(!s.resumed());
}

/// Kills `s_ch_sh_pointfmt2`: the `ec_point_formats` answer belongs to an ECC suite; an RSA key transport suite
/// gets none even when the hello carried the extension.
#[test]
fn the_point_format_answer_is_only_for_ecc_suites() {
    let cfg = Config {
        cipher_suites: vec![
            Suite::ECDHE_ECDSA_AES_128_GCM_SHA256,
            Suite::RSA_AES_128_GCM_SHA256,
        ],
        ..Config::default()
    }
    .with_flag();
    let (_, ch) = Handshake::new(cfg, random(2)).unwrap();
    assert!(hello_extensions(&ch).iter().any(|(t, _)| *t == 11));
    // An ECC-capable server answers the extension; an RSA-only one must not.
    let ecc = ServerConfig::new(vec![Credential::ecdhe(
        chain(),
        Box::new(TestSigner::ecdsa_p256()),
    )]);
    let mut s = ServerHandshake::new(ecc, random(1)).unwrap();
    let sh = server_hello_of(&s.handle_handshake(&ch).unwrap());
    assert_eq!(sh.suite, 0xc02b);
    assert!(sh.exts.contains(&(11, vec![1, 0])));
    let mut rsa = ServerConfig::new(vec![
        Credential::ecdhe(vec![b"0rsa!!".to_vec()], Box::new(TestSigner::rsa()))
            .with_rsa_decryption_key(rsa_private()),
    ])
    .with_rsa_key_transport();
    rsa.cipher_suites = vec![Suite::RSA_AES_128_GCM_SHA256];
    let mut s = ServerHandshake::new(rsa, random(1)).unwrap();
    let sh = server_hello_of(&s.handle_handshake(&ch).unwrap());
    assert_eq!(sh.suite, 0x009c);
    assert!(sh.exts.iter().all(|(t, _)| *t != 11), "{:?}", sh.exts);
}

/// Kills `t_new_offered_ems`: a legacy offer leaves the extension out of the hello, so a `ServerHello` that answers
/// it (the server fell back to a full handshake) answers something never asked.
#[test]
fn a_legacy_offer_does_not_license_the_extension_in_the_fallback() {
    let suite = 0xc02b;
    let pol = Policy12 {
        allow_legacy_without_ems: true,
        ..Policy12::default()
    };
    let go = |server_ems: bool| {
        let r2 = Resume12::new(pol, NOW)
            .with_session(Session12::new(&[0x55; 32], &[7; 48], suite, false, NAME, NOW).unwrap())
            .with_tickets(false);
        let (mut hs, ch) = Handshake::new_resuming(cfg_ems(suite, false), random(2), r2).unwrap();
        let h = parse_hello(&ch);
        assert_eq!(h.sid, [0x55; 32]);
        assert!(
            h.ext(0x0017).is_none(),
            "a legacy offer omits the extension"
        );
        let mut server = tls12_support::Server::new(suite, X25519);
        server.ems = server_ems;
        server.read_client_hello(&ch);
        let sh = server.default_sh();
        assert_ne!(sh.sid, [0x55; 32], "the server chose a full handshake");
        let r = hs.handle_handshake(&encode_sh(&sh), &mut TestAuth::default());
        (r.is_ok(), hs.take_alert())
    };
    assert_eq!(go(true), (false, Some(Alert::UnsupportedExtension)));
    assert_eq!(go(false), (true, None));
}

/// Kills `s_srv_rec_ch_version`: the first record of a connection may carry any `{3,XX}` version; once the
/// `ClientHello` is read every later record must say 3,3.
#[test]
fn the_server_pins_the_record_version_after_the_client_hello() {
    let mut c = Client::new(client_config(), random(3), TestAuth::default()).unwrap();
    let mut hello = c.take_output();
    hello[1..3].copy_from_slice(&[3, 1]);
    let alert = |minor: u8| [21, 3, minor, 0, 2, 1, 0];
    // Old record version on the hello, then a record with the same version: refused.
    let mut s = Server::new(server_config(), random(9)).unwrap();
    s.handle_input(&hello).unwrap();
    assert!(s.handle_input(&alert(1)).is_err());
    assert!(s.is_closed());
    // The pinned version is accepted: close_notify ends the connection quietly.
    let mut s = Server::new(server_config(), random(9)).unwrap();
    s.handle_input(&hello).unwrap();
    s.handle_input(&alert(3)).unwrap();
    assert_eq!(s.poll_event(), Some(Event::Closed));
}

/// All the records of `flight` (handshake records only) rewritten as one record.
fn coalesce(flight: &[u8]) -> Vec<u8> {
    let (mut i, mut body) = (0, Vec::new());
    while i < flight.len() {
        assert_eq!(flight[i], 22);
        let n = usize::from(u16_at(flight, i + 3));
        body.extend_from_slice(&flight[i + 5..i + 5 + n]);
        i += 5 + n;
    }
    let mut r = vec![22, 3, 3];
    r.extend_from_slice(&(body.len() as u16).to_be_bytes());
    r.extend_from_slice(&body);
    r
}

/// Kills `c_resolve_drain`: messages that arrived in the same record as the one that was deferred are processed
/// when the verdict is given, without waiting for more octets.
#[test]
fn a_verdict_releases_the_messages_buffered_behind_it() {
    let mut c = Client::new(client_config(), random(3), Defer).unwrap();
    let mut s = Server::new(server_config(), random(9)).unwrap();
    let one_record = coalesce(&server_flight(&mut c, &mut s));
    c.handle_input(&one_record).unwrap();
    assert_eq!(c.poll_event(), Some(Event::AuthenticationNeeded));
    assert!(c.take_output().is_empty(), "nothing is sent while waiting");
    c.resolve_authentication(Verdict::Accept).unwrap();
    let out = c.take_output();
    assert_eq!(
        out[0], 22,
        "the client's second flight starts with its handshake record"
    );
    // ... and the handshake completes with the server.
    s.handle_input(&out).unwrap();
    c.handle_input(&s.take_output()).unwrap();
    assert!(c.is_established() && s.is_established());
}

// ---- the client engine over a scripted server -------------------------------------------------------------------------

/// Kills `msg_cr_dn`: every distinguished name of a `CertificateRequest` has at least one octet.
#[test]
fn a_certificate_request_may_not_hold_an_empty_distinguished_name() {
    let suite = 0xc02b;
    let request = |cas: &[u8]| {
        // certificate_types {rsa_sign}, one scheme, certificate_authorities.
        let mut b = vec![1, 1, 0, 2, 4, 3];
        b.extend_from_slice(&(cas.len() as u16).to_be_bytes());
        b.extend_from_slice(cas);
        hs(CERTIFICATE_REQUEST, &b)
    };
    let attempt = |cas: &[u8]| {
        let mut server = tls12_support::Server::new(suite, X25519);
        let mut auth = TestAuth::default();
        let (mut hs, _) = up_to(Config::default(), &mut server, &mut auth, 3);
        let r = hs.handle_handshake(&request(cas), &mut auth);
        (r.is_ok(), hs.take_alert())
    };
    assert_eq!(attempt(&[]), (true, None));
    assert_eq!(attempt(&[0, 2, 0x30, 0]), (true, None));
    assert_eq!(attempt(&[0, 2, 0x30, 0, 0, 1, 0x30]), (true, None));
    assert_eq!(attempt(&[0, 0]), (false, Some(Alert::DecodeError)));
    assert_eq!(
        attempt(&[0, 2, 0x30, 0, 0, 0]),
        (false, Some(Alert::DecodeError))
    );
}

/// Kills `t_main_secret`: the main secret is there between the key exchange and the end of the connection, and
/// nowhere else.
#[test]
fn the_main_secret_is_exposed_only_while_it_lives() {
    let suite = 0xc02b;
    let (hs0, _) = start(Config::default(), 1);
    assert!(hs0.main_secret().is_none(), "before the key exchange");
    let mut server = tls12_support::Server::new(suite, X25519);
    let mut auth = TestAuth::default();
    let mut c = complete(Config::default(), &mut server, &mut auth, 1);
    assert_eq!(c.hs.main_secret(), Some(server.master.as_slice()));
    assert_eq!(c.hs.main_secret().map(<[u8]>::len), Some(48));
    c.hs.close().unwrap();
    assert!(c.hs.main_secret().is_none(), "after close");
    // A failed connection forgets it too: fail after the key exchange has derived it.
    let mut server = tls12_support::Server::new(suite, X25519);
    let (mut hs, rest) = up_to(Config::default(), &mut server, &mut auth, 3);
    hs.handle_handshake(&rest[0], &mut auth).unwrap();
    assert!(hs.main_secret().is_some(), "derived at the ServerHelloDone");
    hs.fail_with(Alert::InternalError);
    assert!(hs.main_secret().is_none(), "after a failure");
}

/// Kills `ske_store_group`: what the `ServerKeyExchange` negotiated is reported once it was accepted, and not
/// before.
#[test]
fn the_negotiated_group_and_scheme_are_reported() {
    for (suite, group, scheme) in [
        (0xc02b, X25519, ECDSA_P256_SHA256),
        (0xc02c, P384, ECDSA_P384_SHA384),
        (0xc02f, P256, RSA_PKCS1_SHA256),
    ] {
        let mut server = tls12_support::Server::new(suite, group);
        let mut auth = TestAuth::default();
        let cfg = Config {
            cipher_suites: vec![Suite(suite)],
            ..Config::default()
        };
        let (hs, _) = start(cfg.clone(), 1);
        assert_eq!(
            (hs.named_group(), hs.server_signature_scheme()),
            (None, None)
        );
        let c = complete(cfg, &mut server, &mut auth, 1);
        assert_eq!(c.hs.named_group(), Some(NamedGroup(group)));
        assert_eq!(
            c.hs.server_signature_scheme(),
            Some(tlskit::auth::SignatureScheme(scheme))
        );
        assert_eq!(c.hs.cipher_suite(), Some(Suite(suite)));
        assert!(c.hs.extended_master_secret());
    }
}

/// Kills `t_fail_with_guard` and `t_fail_with_pending`: failing an engine from outside takes its keys and secrets
/// (and the alert is the caller's to send, so none is queued); failing one that is already over changes nothing,
/// in particular the session of a connection that ended cleanly stays cacheable.
#[test]
fn failing_an_engine_from_outside() {
    use tlskit::resume::Policy12;
    let suite = 0xc02b;
    let new = || {
        tls12_resume_support::full(
            suite,
            X25519,
            Resume12::new(Policy12::default(), 1_000).with_tickets(false),
            1,
            FullOpts::default(),
        )
    };
    // A live engine: failed, no alert queued, secrets gone.
    let mut c = new();
    assert!(c.hs.main_secret().is_some() && c.hs.session().is_some());
    c.hs.fail_with(Alert::InternalError);
    assert!(c.hs.is_closed() && !c.hs.accepts_application_data());
    assert_eq!(c.hs.take_alert(), None, "the caller sends the alert itself");
    assert!(c.hs.main_secret().is_none() && c.hs.session().is_none());
    // An engine that ended with the peer's close_notify: failing it afterwards is a no-op.
    let mut c = new();
    let outs = c.hs.handle_alert(&[1, 0]).unwrap();
    assert!(matches!(outs.last(), Some(Output::Closed)));
    assert!(c.hs.is_closed());
    c.hs.fail_with(Alert::InternalError);
    assert!(c.hs.session().is_some(), "a clean close keeps the session");
    // ... and so, through the store, does a clean close with the engine's own state not Failed.
    let mut store = tlskit::resume::MemorySessionStore::new(4, Policy12::default());
    c.hs.update_store(&mut store, 1_000);
    assert_eq!(store.session_count(), 1);
}

/// Records what the engine hands the Authenticator.
#[derive(Default)]
struct Record {
    versions: Vec<ProtocolVersion>,
}

impl Authenticator for Record {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.versions.push(a.version);
        Verdict::Accept
    }
}

/// Kills `ske_auth_version`: the Authenticator is told the connection is TLS 1.2.
#[test]
fn the_authenticator_is_told_the_version() {
    let mut c = Client::new(client_config(), random(3), Record::default()).unwrap();
    let mut s = Server::new(server_config(), random(9)).unwrap();
    pump_with(&mut c, &mut s);
    assert!(c.is_established());
    assert_eq!(c.authenticator().versions, [ProtocolVersion::Tls12]);
}

fn pump_with<A: Authenticator>(c: &mut Client<A>, s: &mut Server) {
    for _ in 0..50 {
        let (a, b) = (c.take_output(), s.take_output());
        if a.is_empty() && b.is_empty() {
            return;
        }
        s.handle_input(&a).unwrap();
        c.handle_input(&b).unwrap();
    }
}

/// A `Random` that gives an unusable scalar (all zero) for `zero_draws` fills after the first (the client random)
/// and a good one after that.
struct ZeroDraws {
    zero_draws: usize,
    calls: usize,
}

impl tlskit::tls12::Random for ZeroDraws {
    fn fill(&mut self, out: &mut [u8]) {
        let n = self.calls;
        self.calls += 1;
        if n >= 1 && n <= self.zero_draws {
            out.fill(0);
        } else {
            out.fill(0x42);
        }
    }
}

/// Kills `draw_p256_tries`, `draw_p384_tries` (the other `draw` mutants too): the ephemeral scalar is redrawn up to
/// eight times when the source gives an unusable one, and then the handshake fails with `internal_error`.
#[test]
fn an_unusable_ephemeral_scalar_is_redrawn_eight_times() {
    for (suite, group) in [(0xc02b, P256), (0xc02c, P384)] {
        for zero_draws in [0, 1, 7, 8, 9] {
            let mut server = tls12_support::Server::new(suite, group);
            let cfg = Config {
                cipher_suites: vec![Suite(suite)],
                groups: vec![NamedGroup(group)],
                ..Config::default()
            };
            let (mut hs, ch) = Handshake::new(
                cfg,
                Box::new(ZeroDraws {
                    zero_draws,
                    calls: 0,
                }),
            )
            .unwrap();
            let msgs = server.hello_flight(&ch);
            let r = deliver(&mut hs, &msgs, &mut TestAuth::default());
            if zero_draws <= 7 {
                assert!(r.is_ok(), "{suite:#x} {zero_draws} bad draws");
                assert!(hs.main_secret().is_some());
            } else {
                assert!(r.is_err(), "{suite:#x} {zero_draws} bad draws");
                assert_eq!(hs.take_alert(), Some(Alert::InternalError));
            }
        }
    }
}

/// Kills `c_drain_version`: the record version is free on the `ServerHello` record and fixed from then on.
#[test]
fn the_client_pins_the_record_version_after_the_server_hello() {
    let flight = |c: &mut Client<TestAuth>, s: &mut Server| server_flight(c, s);
    let split_records = |f: &[u8]| {
        let (mut v, mut i) = (Vec::new(), 0);
        while i < f.len() {
            let n = 5 + usize::from(u16_at(f, i + 3));
            v.push(f[i..i + n].to_vec());
            i += n;
        }
        v
    };
    let mk = || {
        (
            Client::new(client_config(), random(3), TestAuth::default()).unwrap(),
            Server::new(server_config(), random(9)).unwrap(),
        )
    };
    // The ServerHello record may carry 3,1.
    let (mut c, mut s) = mk();
    let mut recs = split_records(&flight(&mut c, &mut s));
    assert!(recs.len() >= 4);
    recs[0][1..3].copy_from_slice(&[3, 1]);
    c.handle_input(&recs.concat()).unwrap();
    // The one after it may not.
    let (mut c, mut s) = mk();
    let mut recs = split_records(&flight(&mut c, &mut s));
    recs[1][1..3].copy_from_slice(&[3, 1]);
    assert!(c.handle_input(&recs.concat()).is_err());
    assert!(c.is_closed());
}

/// Kills `c_fail_toolong`: a handshake message longer than the buffer limit is `record_overflow`, not `decode_error`
/// (a record longer than its limit is refused the same way by the record layer, which names the alert itself).
#[test]
fn an_oversize_handshake_message_is_a_record_overflow() {
    let mut c = Client::new(client_config(), random(3), TestAuth::default()).unwrap();
    c.take_output();
    // A handshake header that announces 2^24 - 1 octets.
    let e = c
        .handle_input(&[22, 3, 3, 0, 4, 2, 0xff, 0xff, 0xff])
        .unwrap_err();
    assert!(matches!(e, Error::TooLong(_)), "{e:?}");
    let out = c.take_output();
    assert_eq!(&out[..3], &[21, 3, 3], "an alert record");
    assert_eq!(&out[5..], &[2, Alert::RecordOverflow.to_u8()]);
    assert_eq!(
        c.poll_event(),
        Some(Event::AlertSent(Alert::RecordOverflow))
    );
}

/// Kills `t_resolve_reject_noabort` (and the other branches of the engine's verdict answer): a rejection fails the
/// engine with that alert, a deferred answer is not an answer, and an answer without a question is refused.
#[test]
fn the_engine_answers_a_deferred_verdict_exactly_once() {
    let suite = 0xc02b;
    let pending = || {
        let mut server = tls12_support::Server::new(suite, X25519);
        let mut ok = TestAuth::default();
        let (mut hs, rest) = up_to(Config::default(), &mut server, &mut ok, 2);
        assert!(!hs.awaiting_authentication());
        hs.handle_handshake(&rest[0], &mut Defer).unwrap();
        assert!(hs.awaiting_authentication());
        hs
    };
    // No question pending.
    let mut server = tls12_support::Server::new(suite, X25519);
    let (mut hs, _) = up_to(Config::default(), &mut server, &mut TestAuth::default(), 2);
    assert!(hs.resolve_authentication(Verdict::Accept).is_err());
    assert!(!hs.is_closed(), "a wrong call is not fatal");
    // Deferring again is refused and leaves the question open.
    let mut hs = pending();
    assert!(matches!(
        hs.resolve_authentication(Verdict::Defer),
        Err(Error::Invalid(_))
    ));
    assert!(hs.awaiting_authentication() && !hs.is_closed());
    // A rejection fails the engine with its alert.
    let mut hs = pending();
    let e = hs.resolve_authentication(Verdict::Reject(Alert::BadCertificate));
    assert_eq!(e.unwrap_err(), Error::Alert(Alert::BadCertificate));
    assert!(hs.is_closed() && !hs.awaiting_authentication());
    assert_eq!(hs.take_alert(), Some(Alert::BadCertificate));
    assert!(hs.main_secret().is_none());
    // An acceptance ends the question and lets the next message in.
    let mut hs = pending();
    hs.resolve_authentication(Verdict::Accept).unwrap();
    assert!(!hs.awaiting_authentication() && !hs.is_closed());
    assert!(
        hs.resolve_authentication(Verdict::Accept).is_err(),
        "only once"
    );
    // Failing the engine from outside, or by a fatal alert, ends the question too (kills `t_abort_authpending`).
    let mut hs = pending();
    hs.fail_with(Alert::InternalError);
    assert!(hs.is_closed() && !hs.awaiting_authentication());
    let mut hs = pending();
    assert!(hs.handle_alert(&[2, 40]).is_err());
    assert!(hs.is_closed());
    let mut hs = pending();
    assert!(hs.handle_handshake(&hs_pending_junk(), &mut Defer).is_err());
    assert!(
        hs.is_closed() && !hs.awaiting_authentication(),
        "a message while waiting is fatal"
    );
    assert_eq!(hs.take_alert(), Some(Alert::UnexpectedMessage));
}

fn hs_pending_junk() -> Vec<u8> {
    hs(SERVER_HELLO_DONE, &[])
}

/// Pins the rule that `c_apply_aligned` removes a second guard for (the mutant is equivalent, see the note:
/// `reject_interleaving` refuses the record first, so the test passes with either guard): the server's
/// `ChangeCipherSpec` may not arrive while part of a handshake message is buffered, since what follows it would be
/// protected under new keys.
#[test]
fn a_change_cipher_spec_behind_a_partial_message_is_refused() {
    let go = |partial: &[u8]| {
        let mut c = Client::new(client_config(), random(3), TestAuth::default()).unwrap();
        let mut s = Server::new(server_config(), random(9)).unwrap();
        let flight = server_flight(&mut c, &mut s);
        c.handle_input(&flight).unwrap();
        c.take_output();
        if !partial.is_empty() {
            c.handle_input(partial).unwrap();
        }
        c.handle_input(&[20, 3, 3, 0, 1, 1])
    };
    assert!(go(&[]).is_ok(), "aligned: the keys are installed");
    // A NewSessionTicket header cut short, and one cut after its first octet.
    assert!(go(&[22, 3, 3, 0, 1, 4]).is_err());
    assert!(go(&[22, 3, 3, 0, 3, 4, 0, 0]).is_err());
}

/// Kills `r_sh_dupticket`: a `session_ticket` extension repeated in the `ServerHello` is `illegal_parameter` (not the
/// `unsupported_extension` its second copy would be taken for), and one copy is fine.
#[test]
fn a_repeated_session_ticket_extension_is_illegal() {
    let suite = 0xc02b;
    let go = |copies: usize| {
        let r = Resume12::new(Policy12::default(), NOW);
        let (mut hs, ch) = Handshake::new_resuming(cfg_ems(suite, true), random(2), r).unwrap();
        let mut server = tls12_support::Server::new(suite, X25519);
        server.read_client_hello(&ch);
        let mut sh = server.default_sh();
        for _ in 0..copies {
            sh.exts.as_mut().unwrap().push((35, vec![]));
        }
        let r = hs.handle_handshake(&encode_sh(&sh), &mut TestAuth::default());
        (r.is_ok(), hs.take_alert())
    };
    assert_eq!(go(0), (true, None));
    assert_eq!(go(1), (true, None));
    assert_eq!(go(2), (false, Some(Alert::IllegalParameter)));
    assert_eq!(go(3), (false, Some(Alert::IllegalParameter)));
}

/// Kills `t_alert_closed_closed`, `t_alert_close_forget` and `t_hr_live`: an alert after the connection closed is refused, and a
/// `HelloRequest` is answered only while the connection is live (not once we have sent our `close_notify`).
#[test]
fn alerts_and_hello_requests_after_the_end() {
    use tlskit::tls12::HelloRequestPolicy;
    let suite = 0xc02b;
    let new = || {
        let mut server = tls12_support::Server::new(suite, X25519);
        complete(Config::default(), &mut server, &mut TestAuth::default(), 1).hs
    };
    let request = hs(0, &[]);
    let mut auth = TestAuth::default();
    // Live: refused with a warning no_renegotiation, or ignored by policy.
    let mut h = new();
    let outs = h.handle_handshake(&request, &mut auth).unwrap();
    assert!(matches!(
        outs.as_slice(),
        [Output::Alert {
            fatal: false,
            alert: Alert::NoRenegotiation
        }]
    ));
    h.set_hello_request_policy(HelloRequestPolicy::Ignore);
    assert!(h.handle_handshake(&request, &mut auth).unwrap().is_empty());
    // Closing (our close_notify sent, the peer's awaited): nothing is said.
    let mut h = new();
    h.close().unwrap();
    assert!(h.handle_handshake(&request, &mut auth).unwrap().is_empty());
    // Closed by the peer: a second alert is an error, and so is any further call.
    let mut h = new();
    assert!(h.handle_alert(&[1, 0]).is_ok());
    assert!(
        h.main_secret().is_none(),
        "close_notify forgets the secrets"
    );
    assert!(h.handle_alert(&[1, 0]).is_err());
    assert!(h.handle_alert(&[1, 100]).is_err());
    assert!(h.handle_handshake(&request, &mut auth).is_err());
}

/// A store that counts what it is given.
#[derive(Default)]
struct Counting {
    inserted: Vec<Session12>,
    removed: Vec<(String, Vec<u8>)>,
}

impl tlskit::resume::SessionStore for Counting {
    fn insert(&mut self, _: tlskit::resume::Ticket13, _: u64) {}
    fn take(&mut self, _: &str, _: u64) -> Option<tlskit::resume::Ticket13> {
        None
    }
    fn insert12(&mut self, s: Session12, _: u64) {
        self.inserted.push(s);
    }
    fn get12(&mut self, _: &str, _: u64) -> Option<Session12> {
        None
    }
    fn remove12(&mut self, name: &str, id: &[u8]) {
        self.removed.push((name.to_owned(), id.to_vec()));
    }
}

/// Kills `r_update_take`: `update_store` acts once, whatever the number of calls.
#[test]
fn the_store_is_updated_once() {
    let new = || {
        tls12_resume_support::full(
            0xc02b,
            X25519,
            Resume12::new(Policy12::default(), 1_000).with_tickets(false),
            1,
            FullOpts::default(),
        )
    };
    let mut c = new();
    let mut store = Counting::default();
    c.hs.update_store(&mut store, 1_000);
    c.hs.update_store(&mut store, 1_001);
    assert_eq!(store.inserted.len(), 1);
    assert!(store.removed.is_empty());
    assert!(c.hs.session().is_none(), "taken by the store");
    // A connection that used a stored session and then failed: removed once.
    let mut c = new();
    let mut s = Counting::default();
    c.hs.fail_with(Alert::InternalError);
    c.hs.update_store(&mut s, 1_000);
    c.hs.update_store(&mut s, 1_001);
    assert!(s.inserted.is_empty());
    assert_eq!(s.removed.len(), 1, "removed once, and never inserted");
}
