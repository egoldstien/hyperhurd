//! Tests added by the mutation audit of the TLS 1.3 engines and the facade (`docs/notes/audit-tls13.md`). Each test
//! names the mutants of the audit it kills; a mutant is "old text => new text" of one source line, tried alone.
//! The peers are the scripted server of `tests/common/tls13_peer.rs` and a minimal scripted client written here from
//! the RFC 9846 wire layouts and the crate's primitives only.
#![allow(clippy::doc_markdown)]
#![allow(clippy::many_single_char_names, clippy::cast_possible_truncation)]
#![allow(clippy::too_many_lines, clippy::type_complexity)]
#![allow(
    clippy::items_after_statements,
    clippy::similar_names,
    clippy::assert_is_empty
)]

mod cache_support;
mod common;

use common::sha256;
use common::tls13_peer::{Alg, HmacFor, KeyPair, exts, fake_chain, frame, u16be, vec8, vec16};
use tlskit::auth::{Authenticator, ServerAuth, SignatureScheme, Verdict};
use tlskit::record::{ContentType, Tls13Sender, Tls13Suite};
use tlskit::resume::{MemorySessionStore, Policy12};
use tlskit::tls13::ResumeConfig;
use tlskit::tls13::{
    Action, CipherSuite, Client, ClientInputs, Config, Handshake, NamedGroup, Server, ServerConfig,
    ServerHandshake, ServerInputs, Signer,
};
use tlskit::tls13_server_resume::{Resumption13, TicketKey, TicketLedger};
use tlskit::{Alert, Error, Result, ecdsa, p256};

// ------------------------------------------------------------------ the two sides' callbacks

/// Signs with ECDSA P-256 (deterministic), as the scripted peers do.
struct EcSigner;

impl Signer for EcSigner {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, content: &[u8]) -> Result<Vec<u8>> {
        let k = common::tls13_peer::signing_key();
        let sig = ecdsa::p256::sign_deterministic(&k, &sha256(content), &HmacFor(Alg::S256))?;
        Ok(ecdsa::p256::encode_der(&sig)?)
    }
}

/// Accepts a CertificateVerify made by [`EcSigner`].
struct EcVerifier;

impl Authenticator for EcVerifier {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        let pk: p256::PublicKey = common::tls13_peer::signing_key().public_key();
        match ecdsa::p256::verify_der(&pk, &sha256(a.signed_content), a.signature) {
            Ok(()) => Verdict::Accept,
            Err(_) => Verdict::Reject(Alert::DecryptError),
        }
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

fn client_inputs() -> ClientInputs {
    ClientInputs {
        random: [0x31; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([0x32; 32]),
        p256_secret: Some([0x33; 32]),
        p384_secret: Some([0x34; 48]),
    }
}

fn server_cfg() -> ServerConfig {
    ServerConfig {
        certificate_chain: fake_chain(),
        cipher_suites: vec![CipherSuite(0x1301)],
        groups: vec![NamedGroup(0x001d)],
        ..ServerConfig::default()
    }
}

fn client_cfg() -> Config {
    Config {
        server_name: Some("example.test".into()),
        cipher_suites: vec![CipherSuite(0x1301)],
        key_share_groups: vec![NamedGroup(0x001d)],
        ..Config::default()
    }
}

/// The crate's client and server over records, handshake finished on both sides.
fn connected_pair() -> (Client<EcVerifier>, Server<EcSigner>) {
    let mut c = Client::new(client_cfg(), client_inputs(), EcVerifier).unwrap();
    let mut s = Server::new(server_cfg(), server_inputs(), EcSigner).unwrap();
    shuttle(&mut c, &mut s);
    assert!(c.is_connected() && s.is_connected());
    (c, s)
}

fn shuttle(c: &mut Client<EcVerifier>, s: &mut Server<EcSigner>) {
    for _ in 0..20 {
        let co = c.take_output();
        let so = s.take_output();
        if co.is_empty() && so.is_empty() {
            return;
        }
        if !co.is_empty() {
            s.handle_input(&co).unwrap();
        }
        if !so.is_empty() {
            c.handle_input(&so).unwrap();
        }
    }
    panic!("the two sides never went quiet");
}

// ------------------------------------------------------------------ a scripted client hello

/// A first ClientHello (x25519 only, TLS_AES_128_GCM_SHA256) with `early_data`, and an optional trailing partial
/// message, as one plaintext handshake record, from the RFC 9846 4.1.2 layout.
fn hello_record(early_data: bool, tail: &[u8]) -> Vec<u8> {
    hello_record_sni(early_data, tail, b"example.test")
}

fn hello_record_sni(early_data: bool, tail: &[u8], name: &[u8]) -> Vec<u8> {
    hello_record_without(early_data, tail, name, &[])
}

fn hello_record_without(early_data: bool, tail: &[u8], name: &[u8], drop: &[u16]) -> Vec<u8> {
    hello_record_edit(early_data, tail, name, drop, &[])
}

/// As above; each `(type, data)` of `replace` replaces the data of that extension of the hello.
fn hello_record_edit(
    early_data: bool,
    tail: &[u8],
    name: &[u8],
    drop: &[u16],
    replace: &[(u16, Vec<u8>)],
) -> Vec<u8> {
    let kp = KeyPair::new(0x001d, 0x61);
    let mut share = u16be(0x001d).to_vec();
    share.extend_from_slice(&vec16(&kp.public()));
    let mut sni = vec![0u8];
    sni.extend_from_slice(&vec16(name));
    let mut list = vec![
        (0u16, vec16(&sni)),
        (10, vec16(&0x001du16.to_be_bytes())),
        (51, vec16(&share)),
        (43, vec8(&[3, 4])),
        (13, vec16(&[0x04, 0x03])),
        (45, vec8(&[1])),
    ];
    if early_data {
        list.push((42, vec![]));
    }
    list.retain(|(t, _)| !drop.contains(t));
    for (t, d) in replace {
        if let Some(e) = list.iter_mut().find(|(x, _)| x == t) {
            e.1.clone_from(d);
        }
    }
    let mut b = vec![3, 3];
    b.extend_from_slice(&[0x11; 32]);
    b.extend_from_slice(&vec8(&[]));
    b.extend_from_slice(&vec16(&0x1301u16.to_be_bytes()));
    b.extend_from_slice(&vec8(&[0]));
    b.extend_from_slice(&exts(&list));
    let mut msg = frame(1, &b);
    msg.extend_from_slice(tail);
    let mut out = vec![22, 3, 3];
    out.extend_from_slice(&u16::try_from(msg.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&msg);
    out
}

/// A record the server cannot decrypt, of `n` plaintext octets: 5 header octets, `n`, the inner type and the tag.
fn early_record(n: usize) -> Vec<u8> {
    let mut tx = Tls13Sender::new();
    tx.install(Tls13Suite::Aes128GcmSha256, &[0xee; 32])
        .unwrap();
    let mut out = Vec::new();
    tx.write(ContentType::ApplicationData, &vec![7u8; n], &mut out)
        .unwrap();
    assert_eq!(out.len(), 5 + n + 1 + 16);
    out
}

fn skipping_server(budget: usize) -> Server<EcSigner> {
    Server::new(
        ServerConfig {
            max_skipped_early_data: budget,
            ..server_cfg()
        },
        server_inputs(),
        EcSigner,
    )
    .unwrap()
}

/// Kills `early_budget_le` (`if left < total` => `if left <= total`, `tls13_server.rs` skip_early_data): the budget
/// is a limit on the octets skipped, so a record that exactly uses it up is skipped and the one after it is not.
#[test]
fn skipped_early_data_may_use_the_whole_budget() {
    let rec = early_record(50);
    let total = rec.len();
    // Exactly one record fits: skipped, the connection lives.
    let mut s = skipping_server(total);
    let mut wire = hello_record(true, &[]);
    wire.extend_from_slice(&rec);
    assert_eq!(s.handle_input(&wire), Ok(()));
    assert!(!s.is_dead());
    // A second one does not fit.
    let mut s = skipping_server(total);
    wire.extend_from_slice(&rec);
    assert_eq!(
        s.handle_input(&wire),
        Err(Error::Alert(Alert::BadRecordMac))
    );
    assert!(s.is_dead());
    // One octet less than the record: it does not fit at all.
    let mut s = skipping_server(total - 1);
    let mut wire = hello_record(true, &[]);
    wire.extend_from_slice(&rec);
    assert_eq!(
        s.handle_input(&wire),
        Err(Error::Alert(Alert::BadRecordMac))
    );
}

/// Kills `srv_misaligned_not_dead` (`self.dead = true` => `self.dead = false` after the abort in `pump`, server
/// side `SetReadKeys`): a ClientHello followed in its record by the first octet of another message makes the read key
/// change span a message, which RFC 9846 section 5.1 forbids; the connection is dead afterwards.
#[test]
fn a_client_hello_record_that_spans_the_key_change_kills_the_server() {
    let mut s = skipping_server(1 << 14);
    let wire = hello_record(false, &[20]);
    let r = s.handle_input(&wire);
    assert_eq!(r, Err(Error::Alert(Alert::UnexpectedMessage)));
    assert!(s.is_dead());
    assert!(s.handle_input(&[21, 3, 3, 0, 2, 1, 0]).is_err());
}

// ------------------------------------------------------------------ the engines over messages

/// A client `Handshake` and a `ServerHandshake` that finished a handshake by exchanging whole messages.
fn message_pair() -> (Handshake<EcVerifier>, ServerHandshake<EcSigner>) {
    let mut c = Handshake::new(client_cfg(), client_inputs(), EcVerifier).unwrap();
    let mut s = ServerHandshake::new(server_cfg(), server_inputs(), EcSigner).unwrap();
    for _ in 0..20 {
        let mut moved = false;
        while let Some(a) = c.poll() {
            if let Action::SendHandshake { message, .. } = a {
                s.handle_message(&message).unwrap();
                moved = true;
            }
        }
        while let Some(a) = s.poll() {
            if let Action::SendHandshake { message, .. } = a {
                c.handle_message(&message).unwrap();
                moved = true;
            }
        }
        if !moved {
            break;
        }
    }
    assert!(c.is_connected() && s.is_connected());
    (c, s)
}

/// A KeyUpdate message (`update_not_requested`).
fn key_update_message() -> Vec<u8> {
    frame(24, &[0])
}

/// Kills `srv_close_state` (`self.state == State::Connected && self.closure.peer` => `!=`, `ServerHandshake::close`):
/// after the peer's `close_notify` and the server's own, the connection is closed (a message is out of order and a
/// second `close_notify` is no longer a clean end), not still connected.
#[test]
fn the_server_engine_is_closed_after_both_close_notifies() {
    let (_c, mut s) = message_pair();
    s.receive_alert(Alert::CloseNotify).unwrap();
    assert!(s.peer_closed());
    s.close();
    assert_eq!(
        s.handle_message(&key_update_message()),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
    // Half closed only (the peer has not closed): a KeyUpdate is still read.
    let (_c, mut s) = message_pair();
    s.close();
    assert_eq!(s.handle_message(&key_update_message()), Ok(()));
}

/// Kills `cli_close_state` (`self.state == State::Connected && self.closure.peer` => `!=`, `Handshake::close`): the
/// client engine is closed after both `close_notify`s.
#[test]
fn the_client_engine_is_closed_after_both_close_notifies() {
    let (mut c, _s) = message_pair();
    c.receive_alert(Alert::CloseNotify).unwrap();
    assert!(c.peer_closed());
    c.close();
    assert_eq!(
        c.handle_message(&key_update_message()),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
    let (mut c, _s) = message_pair();
    c.close();
    assert_eq!(c.handle_message(&key_update_message()), Ok(()));
}

// ------------------------------------------------------------------ the facade's configuration

/// Kills `cfg_alpn_total_fffe` (`if total > 0xffff` => `0xfffe`, `tls.rs` `ConfigBuilder::build`): a protocol list that
/// takes exactly the 65535 octets a `uint16` length can hold is valid, one octet more is not.
#[test]
fn an_alpn_list_of_exactly_65535_octets_is_accepted() {
    let mut names: Vec<Vec<u8>> = (0..255u8)
        .map(|i| {
            let mut n = vec![b'a'; 255];
            n[0] = i.max(1);
            n
        })
        .collect();
    // 255 names of 255 octets cost 255 * 256 = 65280; a name of 254 octets costs 255 more: 65535.
    names.push(vec![b'z'; 254]);
    let mut b = tlskit::tls::Config::builder();
    b.alpn = names.clone();
    assert!(b.build().is_ok());
    // One octet more.
    let mut b = tlskit::tls::Config::builder();
    names.pop();
    names.push(vec![b'z'; 255]);
    b.alpn = names;
    assert_eq!(
        b.build().unwrap_err(),
        tlskit::tls::ConfigError::InvalidAlpnProtocol
    );
}

// ------------------------------------------------------------------ the signer helpers

struct Counter(u8);

impl tlskit::tls::Random for Counter {
    fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), tlskit::tls::RandomError> {
        for b in out {
            self.0 = self.0.wrapping_add(1);
            *b = self.0;
        }
        Ok(())
    }
}

impl tlskit::tls12::Random for Counter {
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            self.0 = self.0.wrapping_add(1);
            *b = self.0;
        }
    }
}

fn rsa_key() -> tlskit::rsa::RsaPrivateKey {
    let t = common::gen_key(0x5eed_0013, 1024, 65537);
    tlskit::rsa::RsaPrivateKey::from_be_bytes(&t.n, &t.e, &t.d).unwrap()
}

/// Kills `signer_pick_or_and` (`schemes.is_empty() || schemes.iter().any(..)` => `&&`, `signer.rs` `pick`): an empty
/// list and a list with a scheme the signer cannot make are each refused, for both signers.
#[test]
fn signer_scheme_lists_are_checked() {
    use tlskit::signer::{RsaPkcs1Signer, RsaPssSigner};
    let pss = [
        SignatureScheme::RSA_PSS_RSAE_SHA256,
        SignatureScheme::RSA_PSS_RSAE_SHA384,
        SignatureScheme::RSA_PSS_RSAE_SHA512,
    ];
    let pkcs1 = [
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512,
    ];
    let new_pss = || RsaPssSigner::new(rsa_key(), Box::new(Counter(0)));
    assert!(new_pss().with_schemes(&[]).is_err());
    assert!(new_pss().with_schemes(&pss[1..]).is_ok());
    assert!(new_pss().with_schemes(&[pss[0], pkcs1[0]]).is_err());
    assert!(
        new_pss()
            .with_schemes(&[SignatureScheme::ECDSA_SECP256R1_SHA256])
            .is_err()
    );
    assert!(RsaPkcs1Signer::new(rsa_key()).with_schemes(&[]).is_err());
    assert!(
        RsaPkcs1Signer::new(rsa_key())
            .with_schemes(&pkcs1[..2])
            .is_ok()
    );
    assert!(
        RsaPkcs1Signer::new(rsa_key())
            .with_schemes(&[pkcs1[0], pss[0]])
            .is_err()
    );
}

// ------------------------------------------------------------------ the usage-limit KeyUpdate (a soak test)

/// AES-GCM key usage limit of `record_tls13.rs` less its margin: the sender asks for a KeyUpdate from here on.
const RECORDS_BEFORE_AUTOMATIC_KEY_UPDATE: u64 = 23_726_566 - 1024;

fn drain_events_c(c: &mut Client<EcVerifier>) -> usize {
    let mut n = 0;
    while let Some(e) = c.poll_event() {
        if let tlskit::tls13::Event::ApplicationData(d) = e {
            n += d.len();
        }
    }
    n
}

fn drain_events_s(s: &mut Server<EcSigner>) -> usize {
    let mut n = 0;
    while let Some(e) = s.poll_event() {
        if let tlskit::tls13::Event::ApplicationData(d) = e {
            n += d.len();
        }
    }
    n
}

/// Kills `cli_auto_ku_requests` (`self.hs.key_update(false)` => `(true)` in `Client::send_application_data`) and the
/// same mutant of `Server::send_application_data`: the KeyUpdate a sender makes near its key usage limit does not
/// ask the peer to update in return (RFC 9846 section 4.7.3), so the peer answers with nothing. The sequence numbers
/// of both ends are moved to `start` (`fast_forward_sequences`), so the walk to the limit is a few records.
fn automatic_key_update_near_the_limit(start: u64) {
    // Client to server.
    let (mut c, mut s) = connected_pair();
    if start > 0 {
        c.fast_forward_sequences(start, start).unwrap();
        s.fast_forward_sequences(start, start).unwrap();
    }
    let mut sent = start;
    let mut batch = 0;
    while sent < RECORDS_BEFORE_AUTOMATIC_KEY_UPDATE {
        c.send_application_data(b"x").unwrap();
        sent += 1;
        batch += 1;
        if batch == 8192 {
            s.handle_input(&c.take_output()).unwrap();
            assert_eq!(drain_events_s(&mut s), 8192);
            assert!(s.take_output().is_empty());
            batch = 0;
        }
    }
    s.handle_input(&c.take_output()).unwrap();
    let _ = drain_events_s(&mut s);
    let before = c
        .handshake()
        .secrets()
        .client_application_traffic_secret()
        .map(<[u8]>::to_vec);
    c.send_application_data(b"y").unwrap();
    s.handle_input(&c.take_output()).unwrap();
    assert_eq!(
        drain_events_s(&mut s),
        1,
        "the data after the KeyUpdate arrives"
    );
    assert!(
        s.take_output().is_empty(),
        "a KeyUpdate that asks nothing is answered with nothing"
    );
    let after = c
        .handshake()
        .secrets()
        .client_application_traffic_secret()
        .map(<[u8]>::to_vec);
    assert_ne!(before, after, "the sender ratcheted");
    assert_eq!(
        s.handshake().secrets().client_application_traffic_secret(),
        after.as_deref()
    );
    // Server to client.
    let (mut c, mut s) = connected_pair();
    if start > 0 {
        c.fast_forward_sequences(start, start).unwrap();
        s.fast_forward_sequences(start, start).unwrap();
    }
    let mut sent = start;
    let mut batch = 0;
    while sent < RECORDS_BEFORE_AUTOMATIC_KEY_UPDATE {
        s.send_application_data(b"x").unwrap();
        sent += 1;
        batch += 1;
        if batch == 8192 {
            c.handle_input(&s.take_output()).unwrap();
            assert_eq!(drain_events_c(&mut c), 8192);
            assert!(c.take_output().is_empty());
            batch = 0;
        }
    }
    c.handle_input(&s.take_output()).unwrap();
    let _ = drain_events_c(&mut c);
    s.send_application_data(b"y").unwrap();
    c.handle_input(&s.take_output()).unwrap();
    assert_eq!(drain_events_c(&mut c), 1);
    assert!(c.take_output().is_empty());
}

/// The default run: both ends start 50 records short of the point where the sender asks for a KeyUpdate.
#[test]
fn the_automatic_key_update_near_the_usage_limit_asks_for_nothing() {
    automatic_key_update_near_the_limit(RECORDS_BEFORE_AUTOMATIC_KEY_UPDATE - 50);
}

/// The soak run from sequence number zero (23.7 million records each way): only when `TLSKIT_SOAK` is set, which the
/// nightly workflow does: `TLSKIT_SOAK=1 cargo test --release --test audit_tls13 soak -- --nocapture`.
#[test]
fn soak_the_automatic_key_update_near_the_usage_limit_from_zero() {
    if std::env::var_os("TLSKIT_SOAK").is_none() {
        eprintln!("soak test skipped: set TLSKIT_SOAK=1 and run in release mode");
        return;
    }
    automatic_key_update_near_the_limit(0);
}

// ------------------------------------------------------------------ the extension table of RFC 9846 section 4.3

/// Table 1 of RFC 9846 section 4.3 (read through `primarysource`: `RFC9846§4.3`, `[#table-1]`): extension type and the
/// messages it may appear in.
const TABLE: &[(u16, &str)] = &[
    (0, "CH EE CR"),
    (5, "CH CR CT"),
    (10, "CH EE"),
    (13, "CH CR"),
    (14, "CH EE"),
    (15, "CH EE"),
    (16, "CH EE"),
    (19, "CH EE"),
    (20, "CH EE"),
    (21, "CH"),
    (27, "CH CR"),
    (28, "CH EE"),
    (34, "CH CR CT"),
    (39, "CH EE"),
    (41, "CH SH"),
    (42, "CH EE NST"),
    (43, "CH SH HRR"),
    (44, "CH HRR"),
    (45, "CH"),
    (47, "CH CR"),
    (48, "CR"),
    (49, "CH"),
    (50, "CH CR"),
    (51, "CH SH HRR"),
    (52, "CH CR CT"),
    (55, "CH EE"),
    (56, "CH EE"),
    (57, "CH EE"),
    (58, "CH EE"),
    (64768, "CH"),
    (65037, "CH HRR EE"),
];

/// The extensions the default client of these tests offers in its ClientHello.
const OFFERED: [u16; 5] = [0, 10, 13, 43, 51];

fn allowed(t: u16, msg: &str) -> bool {
    TABLE
        .iter()
        .find(|(x, _)| *x == t)
        .is_some_and(|(_, w)| w.split(' ').any(|m| m == msg))
}

struct Scripted {
    h: Handshake<EcVerifier>,
    s: common::tls13_peer::Server,
    ch: common::tls13_peer::ParsedClientHello,
}

fn scripted() -> Scripted {
    let mut h = Handshake::new(client_cfg(), client_inputs(), EcVerifier).unwrap();
    let Some(Action::SendHandshake { message, .. }) = h.poll() else {
        panic!("no ClientHello")
    };
    let mut s = common::tls13_peer::Server::new(0x1301, 0x001d);
    let ch = s.take_client_hello(&message);
    Scripted { h, s, ch }
}

fn alert_of(r: Result<()>) -> Option<Alert> {
    match r {
        Ok(()) => None,
        Err(Error::Alert(a)) => Some(a),
        Err(e) => panic!("not an alert: {e:?}"),
    }
}

/// Kills the extension-code-point mutants of `tls13_msg.rs` (`ext::*` constants, the `KNOWN`, `IN_ENCRYPTED_EXTENSIONS`,
/// `IN_CERTIFICATE`, `IN_CERTIFICATE_REQUEST` tables; for example `RECORD_SIZE_LIMIT = 28` => `29`): for every
/// extension of the RFC table, in each of ServerHello, HelloRetryRequest, EncryptedExtensions, Certificate and
/// CertificateRequest, the client answers as RFC 9846 section 4.3 says: an extension the table does not list for the
/// message is `illegal_parameter`; one it lists but the client did not offer is `unsupported_extension`.
#[test]
fn every_extension_of_the_table_is_judged_in_every_server_message() {
    for &(t, _) in TABLE {
        let offered = OFFERED.contains(&t);
        // ServerHello (pre_shared_key, supported_versions and key_share are its own).
        if !allowed(t, "SH") {
            let mut c = scripted();
            let mut p = c.s.sh_params(&c.ch);
            p.extensions.push((t, vec![0, 0]));
            let m = c.s.server_hello_from(&p, &c.ch);
            assert_eq!(
                alert_of(c.h.handle_message(&m)),
                Some(Alert::IllegalParameter),
                "SH {t}"
            );
        }
        // HelloRetryRequest (cookie, supported_versions, key_share are its own).
        if !allowed(t, "HRR") {
            let mut c = scripted();
            let mut p = c.s.sh_params(&c.ch);
            p.random = common::tls13_peer::HRR_RANDOM;
            p.extensions = vec![
                (43, vec![3, 4]),
                (t, vec![0, 0]),
                (51, u16be(0x0017).to_vec()),
            ];
            let m = c.s.hello_retry_request_from(&p);
            assert_eq!(
                alert_of(c.h.handle_message(&m)),
                Some(Alert::IllegalParameter),
                "HRR {t}"
            );
        }
        // EncryptedExtensions.
        {
            let mut c = scripted();
            let sh = c.s.server_hello(&c.ch);
            c.h.handle_message(&sh).unwrap();
            let m = c.s.encrypted_extensions(&[(t, vec![0, 0])]);
            let want = if allowed(t, "EE") {
                if offered {
                    None
                } else {
                    Some(Alert::UnsupportedExtension)
                }
            } else {
                Some(Alert::IllegalParameter)
            };
            assert_eq!(alert_of(c.h.handle_message(&m)), want, "EE {t}");
        }
        // A Certificate entry.
        {
            let mut c = scripted();
            let sh = c.s.server_hello(&c.ch);
            c.h.handle_message(&sh).unwrap();
            let ee = c.s.encrypted_extensions(&[]);
            c.h.handle_message(&ee).unwrap();
            let entry_exts = common::tls13_peer::vec16(&common::tls13_peer::ext(t, &[0, 0]));
            let mut entry = common::tls13_peer::vec24(&[1, 2, 3]);
            entry.extend_from_slice(&entry_exts);
            let mut body = vec8(&[]);
            body.extend_from_slice(&common::tls13_peer::vec24(&entry));
            let m = c.s.message(11, &body);
            let want = if allowed(t, "CT") {
                if offered {
                    None
                } else {
                    Some(Alert::UnsupportedExtension)
                }
            } else {
                Some(Alert::IllegalParameter)
            };
            assert_eq!(alert_of(c.h.handle_message(&m)), want, "CT {t}");
        }
        // CertificateRequest: a known extension the table does not list for it.
        if !allowed(t, "CR") {
            let mut c = scripted();
            let sh = c.s.server_hello(&c.ch);
            c.h.handle_message(&sh).unwrap();
            let ee = c.s.encrypted_extensions(&[]);
            c.h.handle_message(&ee).unwrap();
            let list = vec![(13u16, vec16(&[0x04, 0x03])), (t, vec![0, 0])];
            let mut body = vec8(&[]);
            body.extend_from_slice(&exts(&list));
            let m = c.s.message(13, &body);
            assert_eq!(
                alert_of(c.h.handle_message(&m)),
                Some(Alert::IllegalParameter),
                "CR {t}"
            );
        }
    }
}

// ------------------------------------------------------------------ the exporter limits

/// Kills `exp13_len_ge` and `exp12_len_ge` (`if length > MAX_OUTPUT_LEN` => `>=` in `Tls13Exporter::export` and
/// `Tls12Exporter::export`) through the error each refusal carries: HKDF-Expand cannot give more than 255 hash
/// lengths, so 65535 octets are refused by the key derivation (its own error), and 65536 by the exporter's own limit
/// (`TooLong("exporter length")`); a context of 65535 octets is allowed, one octet more is not.
#[test]
fn exporter_limits_are_exact() {
    use tlskit::exporter::{MAX_CONTEXT_LEN, MAX_OUTPUT_LEN, Tls12Exporter, Tls13Exporter};
    use tlskit::sha2::Sha256;
    let e13 = Tls13Exporter::<Sha256>::new(&[7; 32]).unwrap();
    let at = e13.export(b"l", b"", MAX_OUTPUT_LEN).unwrap_err();
    let over = e13.export(b"l", b"", MAX_OUTPUT_LEN + 1).unwrap_err();
    assert_eq!(over, Error::TooLong("exporter length"));
    assert_ne!(
        at, over,
        "65535 is refused by the derivation, not by the exporter's own limit"
    );
    assert!(e13.export(b"l", b"", 0).is_err());
    assert!(e13.export(b"l", &vec![0; MAX_CONTEXT_LEN], 1).is_ok());
    assert!(e13.export(b"l", &vec![0; MAX_CONTEXT_LEN + 1], 1).is_err());
    let e12 = Tls12Exporter::<Sha256>::new(&[7; 48], [1; 32], [2; 32], true);
    // The TLS 1.2 PRF has no output limit of its own: 65535 octets are given, 65536 are refused.
    assert_eq!(e12.export(b"l", None, MAX_OUTPUT_LEN).unwrap().len(), 65535);
    assert_eq!(
        e12.export(b"l", None, MAX_OUTPUT_LEN + 1).unwrap_err(),
        Error::TooLong("exporter length")
    );
    assert!(e12.export(b"l", Some(&vec![0; MAX_CONTEXT_LEN]), 1).is_ok());
    assert!(
        e12.export(b"l", Some(&vec![0; MAX_CONTEXT_LEN + 1]), 1)
            .is_err()
    );
}

// ------------------------------------------------------------------ the server's ticket age window

/// One full handshake that leaves a ticket in a store (clocks at `t0_`), then a resumption attempt with the client's
/// clock at `client_now` and the server's at `server_now` and an age window of `window_ms`. Returns whether the
/// server resumed.
fn resume_attempt(t0: u64, window_ms: u64, client_now: u64, server_now: u64) -> bool {
    resume_with(t0, window_ms, client_now, server_now, None, 0x40)
}

fn resume_with(
    t0: u64,
    window_ms: u64,
    client_now: u64,
    server_now: u64,
    ledger: Option<&TicketLedger>,
    seed: u8,
) -> bool {
    let t0_ = t0;
    let resumption = |now: u64, w: u64| {
        let mut r = Resumption13::new(TicketKey::new([0x7e; 32]), Box::new(Counter(seed)));
        r.now_ms = now;
        r.ledger = ledger.cloned();
        r.age_window_ms = w;
        r
    };
    let cfg = || {
        let mut c = client_cfg();
        c.extensions
            .push(tlskit::tls13::ClientExtension::PskKeyExchangeModes(vec![1]));
        c
    };
    let mut store = MemorySessionStore::new(8, Policy12::default());
    let mut c = Client::new_with_resumption(
        cfg(),
        client_inputs(),
        EcVerifier,
        ResumeConfig::from_store(&mut store, "example.test", t0_),
    )
    .unwrap();
    let mut s = Server::new(server_cfg(), server_inputs(), EcSigner)
        .unwrap()
        .with_resumption(resumption(t0_, 10_000))
        .unwrap();
    pump_at(&mut c, &mut s, t0_);
    assert!(c.is_connected() && s.is_connected());
    assert_eq!(c.store_tickets(&mut store, t0_), 1);
    let mut c = Client::new_with_resumption(
        cfg(),
        client_inputs(),
        EcVerifier,
        ResumeConfig::from_store(&mut store, "example.test", client_now),
    )
    .unwrap();
    let mut s = Server::new(server_cfg(), server_inputs(), EcSigner)
        .unwrap()
        .with_resumption(resumption(server_now, window_ms))
        .unwrap();
    pump_at(&mut c, &mut s, client_now);
    assert!(c.is_connected() && s.is_connected());
    assert_eq!(c.is_resumed(), s.handshake().is_resumed());
    c.is_resumed()
}

fn pump_at(c: &mut Client<EcVerifier>, s: &mut Server<EcSigner>, now: u64) {
    for _ in 0..20 {
        let co = c.take_output();
        let so = s.take_output();
        if co.is_empty() && so.is_empty() {
            return;
        }
        if !co.is_empty() {
            s.handle_input(&co).unwrap();
        }
        if !so.is_empty() {
            c.handle_input_at(&so, now).unwrap();
        }
    }
    panic!("the two sides never went quiet");
}

/// Kills `srv_age_window_ge` (`reported.abs_diff(age_ms) > self.age_window_ms` => `>=`, `tls13_server_resume.rs`
/// `open_ticket`): a ticket whose reported age differs from the server's by exactly the window is accepted, by one
/// millisecond more it is not.
#[test]
fn the_ticket_age_window_is_inclusive() {
    // The client's clock says 5 s passed, the server's 30 s: the ages differ by 25000 ms.
    let t0 = 1_000_000;
    let (c, s) = (t0 + 5_000, t0 + 30_000);
    assert!(resume_attempt(t0, 25_000, c, s), "skew equal to the window");
    assert!(
        !resume_attempt(t0, 24_999, c, s),
        "skew one millisecond over the window"
    );
    assert!(resume_attempt(t0, 26_000, c, s));
}

/// Kills `srv_ticket_lifetime_gt` (`age_ms >= lifetime * 1000` => `>`, `open_ticket`): the client still offers a
/// ticket whose age equals its lifetime (its own test is `>`), and the server refuses it at that very moment, not
/// a millisecond later.
#[test]
fn a_ticket_is_refused_at_the_instant_its_lifetime_ends() {
    let t0 = 1_000_000;
    let life = 3_600_000;
    assert!(resume_attempt(t0, 10_000, t0 + life - 1, t0 + life - 1));
    assert!(!resume_attempt(t0, 10_000, t0 + life, t0 + life));
}

/// Kills `srv_ticket_issued_shr` (`(u64::from(hi) << 32) | u64::from(lo)` => `>>`, `tls13_server_resume.rs` ticket
/// decoding): a ticket issued at a clock reading beyond 2^32 ms (49 days) is still resumable five seconds later.
#[test]
fn a_ticket_issued_after_the_clock_passed_2_pow_32_ms_resumes() {
    let t0 = (3u64 << 32) + 12_345;
    assert!(resume_attempt(t0, 10_000, t0 + 5_000, t0 + 5_000));
}

// ------------------------------------------------------------------ configuration and message checks

/// Kills `cli_modes_or_and` (`m.is_empty() || m.len() > 255` => `&&`, `Handshake::validate`): an empty
/// `psk_key_exchange_modes` list and one of 256 modes are refused.
#[test]
fn psk_key_exchange_modes_list_is_validated() {
    use tlskit::tls13::ClientExtension;
    for modes in [vec![], vec![1u8; 256]] {
        let mut cfg = client_cfg();
        cfg.extensions
            .push(ClientExtension::PskKeyExchangeModes(modes));
        assert!(Handshake::new(cfg, client_inputs(), EcVerifier).is_err());
    }
    let mut cfg = client_cfg();
    cfg.extensions
        .push(ClientExtension::PskKeyExchangeModes(vec![1]));
    assert!(Handshake::new(cfg, client_inputs(), EcVerifier).is_ok());
}

/// Kills `srv_cert_len_shl` (`c.len() >= 1 << 24` => `2 << 24`), `srv_alpn_len_256` (`p.len() > 255` => `256`) in
/// `ServerHandshake::new`: a certificate of 2^24 octets and an ALPN name of 256 are refused, one octet less accepted.
#[test]
fn server_configuration_limits_are_exact() {
    let mk = |cfg: ServerConfig| ServerHandshake::new(cfg, server_inputs(), EcSigner);
    let mut cfg = server_cfg();
    cfg.certificate_chain = vec![vec![0x30; (1 << 24) - 1]];
    assert!(mk(cfg).is_ok());
    let mut cfg = server_cfg();
    cfg.certificate_chain = vec![vec![0x30; 1 << 24]];
    assert!(mk(cfg).is_err());
    let mut cfg = server_cfg();
    cfg.alpn = vec![vec![b'a'; 255]];
    assert!(mk(cfg).is_ok());
    let mut cfg = server_cfg();
    cfg.alpn = vec![vec![b'a'; 256]];
    assert!(mk(cfg).is_err());
}

/// Kills `srv_sni_or_and` (`name.is_empty() || !name.is_ascii()` => `&&`, the `server_name` parser of the server):
/// an empty host name and a host name with an octet outside ASCII are each `decode_error`.
#[test]
fn a_bad_host_name_in_the_client_hello_is_a_decode_error() {
    for name in [&b""[..], &[0x65, 0xc3, 0xa9][..]] {
        let mut s = skipping_server(1 << 14);
        assert_eq!(
            s.handle_input(&hello_record_sni(false, &[], name)),
            Err(Error::Alert(Alert::DecodeError)),
            "{name:?}"
        );
    }
    let mut s = skipping_server(1 << 14);
    assert_eq!(
        s.handle_input(&hello_record_sni(false, &[], b"example.test")),
        Ok(())
    );
}

/// Kills `cfg_ip_literal_or_and` (`p.is_empty() || p.len() > 3 || !digits` with `&&` for the last `||`,
/// `tls.rs` `is_ip_literal`): `parse::<u16>` accepts a leading `+`, so only the digit test stops "+1.2.3.4" from
/// being taken as an IPv4 literal, which would suppress the `server_name` extension of a host name.
#[test]
fn a_host_name_is_not_taken_for_an_ip_literal() {
    let sni = |n: &str| {
        let mut b = tlskit::tls::Config::builder();
        b.server_name = Some(n.to_owned());
        b.build().unwrap().sni_name().map(str::to_owned)
    };
    assert_eq!(sni("+1.2.3.4").as_deref(), Some("+1.2.3.4"));
    assert_eq!(sni("1.2.3.4"), None);
    assert_eq!(sni("255.255.255.255"), None);
    assert_eq!(sni("256.1.1.1").as_deref(), Some("256.1.1.1"));
    assert_eq!(sni("1.2.3").as_deref(), Some("1.2.3"));
    assert_eq!(sni("1.2.3.4.5").as_deref(), Some("1.2.3.4.5"));
    assert_eq!(sni("1234.1.1.1").as_deref(), Some("1234.1.1.1"));
    assert_eq!(
        sni("0001.2.3.4").as_deref(),
        Some("0001.2.3.4"),
        "four digits are not an octet"
    );
    assert_eq!(sni("001.2.3.4"), None);
    assert_eq!(sni("1..3.4").as_deref(), Some("1..3.4"));
    assert_eq!(sni("::1"), None);
    assert_eq!(sni("[::1]"), None);
    assert_eq!(sni("example.test").as_deref(), Some("example.test"));
}

/// The facade classifies the first server message without interpreting it; a `ServerHello` that does not parse, or
/// has octets after its extensions, is the TLS 1.3 engine's to refuse (it owns the alert), never the TLS 1.2 engine's.
fn server_hello_record(body: &[u8]) -> Vec<u8> {
    let mut msg = vec![2, 0, 0, body.len() as u8];
    msg.extend_from_slice(body);
    let mut rec = vec![22, 3, 3, 0, msg.len() as u8];
    rec.extend_from_slice(&msg);
    rec
}

/// Kills `cfg_classify_take32_ok` (`r.take(32)?` => `.ok()`), `cfg_classify_vec8_ok` (`r.vec8()?`),
/// `cfg_classify_finish_ok` (`r.finish()?`) in `Client::classify_message`.
#[test]
fn a_malformed_server_hello_is_left_to_the_tls13_engine() {
    use tlskit::tls::{Client as Facade, Config as FConfig, ProtocolVersion};
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    // Too short for the random: the rest would parse as a TLS 1.2 hello if the failed read were ignored.
    cases.push(("short random", vec![3, 3, 0, 0x13, 1, 0, 0, 0]));
    // A session id that runs past the end, then what would parse as suite, compression and empty extensions.
    let mut b = vec![3, 3];
    b.extend_from_slice(&[0x77; 32]);
    b.extend_from_slice(&[0x20, 0x13, 1, 0, 0, 0]);
    cases.push(("session id past the end", b));
    // The same with only as many octets after the length as a bad parser would read as suite and compression.
    let mut b = vec![3, 3];
    b.extend_from_slice(&[0x77; 32]);
    b.extend_from_slice(&[0x20, 0x13, 1]);
    cases.push(("session id length with nothing behind it", b));
    // A complete TLS 1.2 style hello with one stray octet after the extensions.
    let mut b = vec![3, 3];
    b.extend_from_slice(&[0x77; 32]);
    b.extend_from_slice(&[0, 0xc0, 0x2b, 0, 0, 0, 9]);
    cases.push(("octet after the extensions", b));
    for (name, body) in cases {
        let mut c = Facade::new(
            FConfig::builder().build().unwrap(),
            Box::new(Counter(0)),
            EcVerifier,
        )
        .unwrap();
        assert!(
            c.handle_input(&server_hello_record(&body)).is_err(),
            "{name}"
        );
        assert_eq!(c.version(), Some(ProtocolVersion::Tls13), "{name}");
    }
}

/// Kills `signer_schemes_index1` (`self.schemes[0]` => `[1]` in the `tls13_server::Signer` impl of `RsaPssSigner`):
/// the TLS 1.3 scheme is the first of the configured list, not the second.
#[test]
fn the_tls13_signer_uses_the_first_configured_scheme() {
    use tlskit::signer::RsaPssSigner;
    let first = SignatureScheme::RSA_PSS_RSAE_SHA384;
    let s = RsaPssSigner::new(rsa_key(), Box::new(Counter(0)))
        .with_schemes(&[first, SignatureScheme::RSA_PSS_RSAE_SHA256])
        .unwrap();
    assert_eq!(Signer::scheme(&s), first);
    let mut s = s;
    // The signature is made with that scheme: it verifies as SHA-384 PSS under the key.
    let content = b"content";
    let sig = Signer::sign(&mut s, content).unwrap();
    let t = common::gen_key(0x5eed_0013, 1024, 65537);
    let public = tlskit::sigverify::PublicKeyMaterial::Rsa {
        modulus: &t.n,
        exponent: &t.e,
    };
    tlskit::sigverify::verify(
        first,
        &public,
        content,
        &sig,
        tlskit::sigverify::ProtocolVersion::Tls13,
    )
    .unwrap();
}

/// Kills `srv_ledger_if_neg` (`if s.len() >= self.capacity` => `!(..)`, `TicketLedger::spend`): the ledger keeps
/// at most `capacity` identities and, while none of them may be forgotten yet (twice the age window after its spend),
/// refuses the next ticket instead of forgetting one (review wave 3, RW3-1); a refused ticket is a full handshake.
#[test]
fn the_ticket_ledger_refuses_beyond_its_capacity_until_an_entry_may_be_forgotten() {
    let t0 = 1_000_000;
    let ledger = cache_support::ledger13(2);
    assert!(ledger.is_empty());
    for (i, resumed, want) in [
        (0u8, true, 1usize),
        (1, true, 2),
        (2, false, 2),
        (3, false, 2),
    ] {
        assert_eq!(
            resume_with(
                t0,
                10_000,
                t0 + 1_000,
                t0 + 1_000,
                Some(&ledger),
                0x10 + i * 0x20
            ),
            resumed,
            "resumption {}",
            i + 1
        );
        assert_eq!(ledger.len(), want, "after {} resumptions", i + 1);
    }
    // One window and a tick after the spends the ClientHellos could still be replayed (the reported age may be a whole
    // window behind the server's, so the replay stays fresh for up to twice the window): still refused.
    let mid = t0 + 1_000 + 10_001;
    assert!(!resume_with(t0, 10_000, mid, mid, Some(&ledger), 0x70));
    assert_eq!(ledger.len(), 2);
    // Twice the window (20 s) and a tick after the two spends they may be forgotten: a new ticket fits, alone.
    let later = t0 + 1_000 + 20_001;
    assert!(resume_with(t0, 10_000, later, later, Some(&ledger), 0x90));
    assert_eq!(ledger.len(), 1);
}

/// Kills `cli_cr_sigalgs_or_and` (`list.is_empty() || list.remaining() % 2 != 0` => `&&`, `on_certificate_request`)
/// and `msg_cr_finish` (`r.finish()?` dropped in `parse_certificate_request`): a CertificateRequest whose
/// `signature_algorithms` is empty or of odd length, or that has an octet after its extensions, is a decode error.
#[test]
fn malformed_certificate_requests_are_decode_errors() {
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut body = vec8(&[]);
    body.extend_from_slice(&exts(&[(13, vec16(&[]))]));
    cases.push(("empty list", body));
    let mut body = vec8(&[]);
    body.extend_from_slice(&exts(&[(13, vec16(&[4, 3, 8]))]));
    cases.push(("odd list", body));
    let mut body = vec8(&[]);
    body.extend_from_slice(&exts(&[(13, vec16(&[4, 3]))]));
    body.push(0);
    cases.push(("octet after the extensions", body));
    for (name, body) in cases {
        let mut c = scripted();
        let sh = c.s.server_hello(&c.ch);
        c.h.handle_message(&sh).unwrap();
        let ee = c.s.encrypted_extensions(&[]);
        c.h.handle_message(&ee).unwrap();
        let m = c.s.message(13, &body);
        assert_eq!(
            alert_of(c.h.handle_message(&m)),
            Some(Alert::DecodeError),
            "{name}"
        );
    }
    // The control: one scheme, nothing after.
    let mut c = scripted();
    let sh = c.s.server_hello(&c.ch);
    c.h.handle_message(&sh).unwrap();
    let ee = c.s.encrypted_extensions(&[]);
    c.h.handle_message(&ee).unwrap();
    let m = c.s.certificate_request(&[], true);
    assert_eq!(alert_of(c.h.handle_message(&m)), None);
}

/// Kills `msg_split_off_5` (`self.buf.split_off(4 + len)` => `5 + len`) and the length bound mutants of
/// `MessageBuffer::next_message`: messages that share a buffer come out one at a time and whole; the bound is
/// 2^18 octets of body.
#[test]
fn the_message_buffer_splits_coalesced_messages_and_bounds_their_size() {
    use tlskit::tls13::MessageBuffer;
    let a = frame(20, &[1; 32]);
    let b = frame(24, &[0]);
    let mut buf = MessageBuffer::new();
    buf.push(&a);
    buf.push(&b);
    buf.push(&[11, 0]);
    assert_eq!(buf.next_message().unwrap().as_deref(), Some(&a[..]));
    assert_eq!(buf.next_message().unwrap().as_deref(), Some(&b[..]));
    assert_eq!(buf.next_message().unwrap(), None);
    assert!(!buf.is_empty(), "two octets of the next header remain");
    // Exactly one message: the buffer is empty afterwards.
    let mut buf = MessageBuffer::new();
    buf.push(&a);
    assert_eq!(buf.next_message().unwrap().as_deref(), Some(&a[..]));
    assert!(buf.is_empty());
    // A header alone, then the body in a later push.
    let mut buf = MessageBuffer::new();
    buf.push(&a[..4]);
    assert_eq!(buf.next_message().unwrap(), None);
    buf.push(&a[4..]);
    assert_eq!(buf.next_message().unwrap().as_deref(), Some(&a[..]));
    // The announced length: 2^18 is accepted (and awaited), one more is refused.
    let mut buf = MessageBuffer::new();
    buf.push(&[11, 4, 0, 0]);
    assert_eq!(buf.next_message().unwrap(), None);
    let mut buf = MessageBuffer::new();
    buf.push(&[11, 4, 0, 1]);
    assert_eq!(buf.next_message(), Err(Error::TooLong("handshake message")));
}

/// Kills `exp_label_7f` (`(0x20..=0x7e)` => `0x7f`, `exporter.rs` `check`): a label is printable ASCII, 0x20 to 0x7e.
#[test]
fn exporter_labels_are_printable_ascii() {
    use tlskit::exporter::Tls13Exporter;
    use tlskit::sha2::Sha256;
    let e = Tls13Exporter::<Sha256>::new(&[7; 32]).unwrap();
    assert!(e.export(b" ~", b"", 8).is_ok());
    assert!(e.export(b"a\x7fb", b"", 8).is_err());
    assert!(e.export(b"a\x1fb", b"", 8).is_err());
    assert!(e.export(b"a\x80b", b"", 8).is_err());
    assert!(e.export(b"", b"", 8).is_err());
}

/// Kills `cfg_scheme_name_0600` (the code point of `rsa_pkcs1_sha512` in `tls.rs` `signature_scheme_name`) and its
/// neighbours: every name is the one of RFC 9846 Appendix B.3.1.3 (read: `RFC9846` section B.3.1.3) and the groups
/// of B.3.1.4.
#[test]
fn scheme_and_group_names_follow_the_registry() {
    use tlskit::tls::{group_name, signature_scheme_name};
    for (code, name) in [
        (0x0401, "rsa_pkcs1_sha256"),
        (0x0501, "rsa_pkcs1_sha384"),
        (0x0601, "rsa_pkcs1_sha512"),
        (0x0403, "ecdsa_secp256r1_sha256"),
        (0x0503, "ecdsa_secp384r1_sha384"),
        (0x0603, "ecdsa_secp521r1_sha512"),
        (0x0804, "rsa_pss_rsae_sha256"),
        (0x0805, "rsa_pss_rsae_sha384"),
        (0x0806, "rsa_pss_rsae_sha512"),
        (0x0807, "ed25519"),
        (0x0808, "ed448"),
        (0x0809, "rsa_pss_pss_sha256"),
        (0x080a, "rsa_pss_pss_sha384"),
        (0x080b, "rsa_pss_pss_sha512"),
        (0x0201, "rsa_pkcs1_sha1"),
        (0x0203, "ecdsa_sha1"),
    ] {
        assert_eq!(signature_scheme_name(code), Some(name), "{code:#06x}");
    }
    for code in [
        0x0600, 0x0602, 0x0400, 0x0402, 0x0500, 0x0802, 0x080c, 0x0202, 0x0204, 0,
    ] {
        assert_eq!(signature_scheme_name(code), None, "{code:#06x}");
    }
    for (code, name) in [
        (0x001d, "x25519"),
        (0x0017, "secp256r1"),
        (0x0018, "secp384r1"),
        (0x0019, "secp521r1"),
        (0x001e, "x448"),
        (0x0100, "ffdhe2048"),
        (0x0101, "ffdhe3072"),
        (0x0102, "ffdhe4096"),
        (0x0103, "ffdhe6144"),
        (0x0104, "ffdhe8192"),
    ] {
        assert_eq!(group_name(code), Some(name));
    }
    for code in [0x0016, 0x001a, 0x001c, 0x001f, 0x0105, 0x01fc, 0] {
        assert_eq!(group_name(code), None);
    }
}

/// Kills `cfg_classify_hdr_gt4` (`if hs.len() >= 4` => `> 4`, `Client::classify`): a ServerHello that is only its
/// four octets of header is looked at at once (it is not a hello: the TLS 1.3 engine refuses it), not waited for.
#[test]
fn a_header_only_server_hello_is_judged_at_once() {
    use tlskit::tls::{Client as Facade, Config as FConfig};
    let mut c = Facade::new(
        FConfig::builder().build().unwrap(),
        Box::new(Counter(0)),
        EcVerifier,
    )
    .unwrap();
    assert!(c.handle_input(&[22, 3, 3, 0, 4, 2, 0, 0, 0]).is_err());
}

/// Kills `srv_compat_ccs_after_keys` (`self.rx.set_compat_ccs_allowed(false)` => `(true)` when the server installs
/// the client's application read keys) and its client twin: once the handshake is complete a `change_cipher_spec`
/// record is an `unexpected_message` for both sides (RFC 9846 Appendix E.4 allows it only during the handshake).
#[test]
fn a_change_cipher_spec_after_the_handshake_is_refused() {
    let ccs = [20, 3, 3, 0, 1, 1];
    let (mut c, mut s) = connected_pair();
    assert_eq!(
        s.handle_input(&ccs),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
    assert_eq!(
        c.handle_input(&ccs),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
}

/// Kills `srv_ch_sigalgs_or_and` (`sig.is_none() || grp.is_none()` => `&&`, the extension checks of the server for a
/// ClientHello without a PSK) and checks the neighbours: a ClientHello with `supported_groups` but no
/// `signature_algorithms` (or the other way round) is `missing_extension`.
#[test]
fn a_client_hello_without_signature_algorithms_or_groups_is_missing_an_extension() {
    for drop in [13u16, 10] {
        let mut s = skipping_server(1 << 14);
        let r = s.handle_input(&hello_record_without(false, &[], b"example.test", &[drop]));
        assert_eq!(
            r,
            Err(Error::Alert(Alert::MissingExtension)),
            "without {drop}"
        );
    }
}

/// Kills `msg_sid_33` (`sid.len() > 32` => `> 33`, `parse_server_hello`): a 33-octet `legacy_session_id_echo` is a
/// decode error (the vector is `<0..32>`), not an echo mismatch.
#[test]
fn a_session_id_echo_of_33_octets_is_a_decode_error() {
    for (len, want) in [(33usize, Alert::DecodeError), (32, Alert::IllegalParameter)] {
        let mut c = scripted();
        let mut p = c.s.sh_params(&c.ch);
        p.session_id = vec![0x55; len];
        let m = c.s.server_hello_from(&p, &c.ch);
        assert_eq!(alert_of(c.h.handle_message(&m)), Some(want), "{len}");
    }
}

/// Kills `msg_frame_u24_ok` (`w.u24(..)?` => `.ok()`, `tls13_msg::frame`): a message whose body does not fit the
/// three-octet length is an error, not a message with a truncated length. One certificate of 2^24 - 6 octets fills
/// the `uint24` list of entries exactly (3 + n + 2 = 2^24 - 1) and leaves the body 4 octets over the limit.
#[test]
fn a_certificate_message_longer_than_2_pow_24_is_an_error() {
    let mut cfg = server_cfg();
    cfg.certificate_chain = vec![vec![0x30; (1 << 24) - 6]];
    let mut s = ServerHandshake::new(cfg, server_inputs(), EcSigner).unwrap();
    let mut c = Handshake::new(client_cfg(), client_inputs(), EcVerifier).unwrap();
    let Some(Action::SendHandshake { message, .. }) = c.poll() else {
        panic!("no ClientHello")
    };
    assert!(s.handle_message(&message).is_err());
    assert!(!s.is_connected());
}

/// Kills `cfg_classify_len_minus` (`len > 16384 + 256` => `16384 - 256`, `Client::classify`): a first server record
/// whose length field is up to 16640 octets is waited for, one of 16641 octets is the TLS 1.3 engine's to refuse.
#[test]
fn the_first_server_record_may_announce_16640_octets() {
    use tlskit::tls::{Client as Facade, Config as FConfig};
    let new = || {
        Facade::new(
            FConfig::builder().build().unwrap(),
            Box::new(Counter(0)),
            EcVerifier,
        )
        .unwrap()
    };
    let mut c = new();
    c.handle_input(&[22, 3, 3, 0x40, 0x10]).unwrap();
    assert!(
        c.version().is_none(),
        "16400 octets announced: waiting for them"
    );
    let mut c = new();
    c.handle_input(&[22, 3, 3, 0x41, 0x00]).unwrap();
    assert!(
        c.version().is_none(),
        "16640 octets announced: waiting for them"
    );
    let mut c = new();
    assert!(
        c.handle_input(&[22, 3, 3, 0x41, 0x01]).is_err(),
        "16641 octets"
    );
}

/// Kills `srv_ku_ok` (`self.hs.key_update(request_peer)?` => `.ok()` in `Server::key_update`): the refusals of the
/// engine reach the caller: before the handshake, and a second request while one is outstanding.
#[test]
fn the_servers_key_update_refusals_reach_the_caller() {
    let mut s = Server::new(server_cfg(), server_inputs(), EcSigner).unwrap();
    assert!(s.key_update(false).is_err());
    let (_c, mut s) = connected_pair();
    s.key_update(true).unwrap();
    assert!(s.key_update(true).is_err(), "a request is outstanding");
    assert!(s.key_update(false).is_ok(), "no request asked: allowed");
    s.close();
    assert!(s.key_update(false).is_err(), "closed");
}

/// Kills `srv_ks_finish` (`kr.finish()?` => `.ok()` in the ClientHello parser): an octet after the `key_share` list
/// is a decode error.
#[test]
fn trailing_octets_in_the_key_share_extension_are_a_decode_error() {
    let ok = hello_record(false, &[]);
    let kp = KeyPair::new(0x001d, 0x61);
    let mut share = u16be(0x001d).to_vec();
    share.extend_from_slice(&vec16(&kp.public()));
    let mut data = vec16(&share);
    data.push(0);
    let mut s = skipping_server(1 << 14);
    assert_eq!(
        s.handle_input(&hello_record_edit(
            false,
            &[],
            b"example.test",
            &[],
            &[(51, data)]
        )),
        Err(Error::Alert(Alert::DecodeError))
    );
    let mut s = skipping_server(1 << 14);
    assert_eq!(s.handle_input(&ok), Ok(()));
}

/// Kills `srv_lifetime_ge_max` (`self.lifetime_secs > MAX_TICKET_LIFETIME_SECS` => `>=`, `Resumption13::validate`):
/// seven days is the longest lifetime a server may give (the limit of `MAX_TICKET_LIFETIME_SECS`, which the source cites
/// as RFC 9846 section 4.7.1; not re-read for this audit), and one second more is refused.
#[test]
fn a_ticket_lifetime_of_seven_days_is_allowed() {
    let mk = |secs: u32| {
        let mut r = Resumption13::new(TicketKey::new([1; 32]), Box::new(Counter(0)));
        r.lifetime_secs = secs;
        Server::new(server_cfg(), server_inputs(), EcSigner)
            .unwrap()
            .with_resumption(r)
            .map(|_| ())
    };
    assert!(mk(604_800).is_ok());
    assert!(mk(604_801).is_err());
    assert!(mk(1).is_ok());
    assert!(mk(0).is_err());
}

/// Kills `cli_hrr_ccs_flag` (`self.ccs_sent = true` => `false` after the compatibility `ChangeCipherSpec` that goes
/// with the second ClientHello, `tls13.rs` `on_hello_retry_request`): in compatibility mode one dummy
/// `change_cipher_spec` is sent in the whole handshake, also when a HelloRetryRequest came first.
#[test]
fn compatibility_mode_sends_one_change_cipher_spec_after_a_retry() {
    let mut cfg = client_cfg();
    cfg.compatibility_mode = true;
    let mut inputs = client_inputs();
    inputs.legacy_session_id = vec![0x44; 32];
    let mut h = Handshake::new(cfg, inputs, EcVerifier).unwrap();
    let mut ccs = 0;
    let mut count = |h: &mut Handshake<EcVerifier>| -> Vec<Vec<u8>> {
        let mut msgs = Vec::new();
        while let Some(a) = h.poll() {
            match a {
                Action::SendChangeCipherSpec => ccs += 1,
                Action::SendHandshake { message, .. } => msgs.push(message),
                _ => {}
            }
        }
        msgs
    };
    let ch1 = count(&mut h).remove(0);
    let mut s = common::tls13_peer::Server::new(0x1301, 0x0017);
    let p1 = s.take_client_hello(&ch1);
    let hrr = s.hello_retry_request(&p1, Some(0x0017), None);
    h.handle_message(&hrr).unwrap();
    let ch2 = count(&mut h).remove(0);
    let p2 = s.take_client_hello(&ch2);
    let sh = s.server_hello(&p2);
    h.handle_message(&sh).unwrap();
    for m in s.flight(&fake_chain()) {
        h.handle_message(&m).unwrap();
    }
    let _ = count(&mut h);
    assert!(h.is_connected());
    assert_eq!(
        ccs, 1,
        "one dummy change_cipher_spec in the whole handshake"
    );
}
