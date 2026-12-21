//! The `M9 Consumer needs (rdpkit)` rows of `ROADMAP.md`. Rows still `[open]` keep their ignored stub here; never
//! delete one. The deferred-verdict, certificate-chain, caller-alert, truncated-close and HelloRequest rows run
//! against the scripted TLS 1.2 server (`tests/tls12_support`) and the scripted TLS 1.3 server
//! (`tests/common/tls13_peer.rs`), over the record layer, for `tls12::Client` and `tls13::Client`.
#![allow(clippy::pedantic, clippy::type_complexity, clippy::too_many_lines)]

mod common;
mod dtls_support;
mod facade_support;
mod tls12_support;

use common::tls13_peer as p13;
use tls12_support::{
    P256, SUITES, Server as Server12, TestAuth, X25519, chain as chain12, hs, random,
};
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::record::{
    ContentType, Tls12Protection, Tls12Receiver, Tls12Sender, Tls12WriteKeys, Tls13Receiver,
    Tls13Sender, Tls13Suite,
};
use tlskit::tls::{Config, ConfigBuilder, Event, ExtendedMainSecret, ProtocolVersion};
use tlskit::tls12::{self, HelloRequestPolicy};
use tlskit::tls12_msg::CipherSuite;
use tlskit::tls13;
use tlskit::{Alert, Error};

use facade_support::{
    FAuth, Peer12, Peer13, client, complete12, complete12_edit, complete13, exchange12, exchange13,
    feed, hello_of, named, plain_records, rng_failing_at, server12,
};

// ---------------------------------------------------------------- an Authenticator that can defer

/// Wraps an Authenticator; when `defer` is set an Accept becomes a Defer (the signature was checked by the inner
/// one, as a caller that prompts later would have done before asking).
struct Deferring<A> {
    inner: A,
    defer: bool,
    calls: usize,
    chain: Vec<Vec<u8>>,
}

impl<A: Authenticator> Authenticator for Deferring<A> {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.calls += 1;
        self.chain = a.certificates.iter().map(|c| c.to_vec()).collect();
        match self.inner.authenticate_server(a) {
            Verdict::Accept if self.defer => Verdict::Defer,
            v => v,
        }
    }
}

fn deferring<A>(inner: A, defer: bool) -> Deferring<A> {
    Deferring {
        inner,
        defer,
        calls: 0,
        chain: Vec::new(),
    }
}

/// The TLS 1.3 test authenticator: verifies the scripted server's ECDSA P-256 CertificateVerify.
struct Ec13;

impl Authenticator for Ec13 {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        let key = p13::signing_key().public_key();
        match tlskit::ecdsa::p256::verify_der(&key, &common::sha256(a.signed_content), a.signature)
        {
            Ok(()) => Verdict::Accept,
            Err(_) => Verdict::Reject(Alert::DecryptError),
        }
    }
}

// ---------------------------------------------------------------- TLS 1.2 over records

const SUITE12: u16 = 0xc02b;

struct P12 {
    server: Server12,
    tx: Tls12Sender,
    rx: Tls12Receiver,
}

fn keys12(k: &(Vec<u8>, Vec<u8>)) -> Tls12WriteKeys {
    Tls12WriteKeys::new(Tls12Protection::AesGcm128, &[], &k.0, &k.1).unwrap()
}

fn cfg12() -> tls12::Config {
    tls12::Config {
        server_name: Some("example.test".into()),
        cipher_suites: vec![CipherSuite(SUITE12)],
        ..tls12::Config::default()
    }
}

/// A client, the scripted server and the server's whole first flight as records (not yet delivered).
fn client12<A: Authenticator>(auth: A) -> (tls12::Client<A>, P12, Vec<u8>) {
    let mut c = tls12::Client::new(cfg12(), random(7), auth).unwrap();
    let mut p = P12 {
        server: Server12::new(SUITE12, X25519),
        tx: Tls12Sender::new(),
        rx: Tls12Receiver::new(),
    };
    let out = c.take_output();
    let (rec, used) = p.rx.read(&out).unwrap();
    assert_eq!(
        (used, rec.content_type),
        (out.len(), ContentType::Handshake)
    );
    let flight = p.server.hello_flight(&rec.data);
    let mut wire = Vec::new();
    for m in &flight {
        p.tx.write(ContentType::Handshake, m, &mut wire).unwrap();
    }
    (c, p, wire)
}

/// Reads every record the client wrote; the server's receiver switches to the client's keys at its
/// ChangeCipherSpec. Returns the alerts seen and, when the client flight was complete, the server's reply octets.
fn finish12<A: Authenticator>(c: &mut tls12::Client<A>, p: &mut P12) -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut bytes = c.take_output();
    let mut re = tlskit::record::HandshakeBuffer::new();
    let (mut cke, mut fin, mut alerts, mut ccs) = (Vec::new(), None, Vec::new(), false);
    while let Ok((r, n)) = p.rx.read(&bytes) {
        bytes.drain(..n);
        match r.content_type {
            ContentType::Handshake => {
                re.push(&r.data).unwrap();
                while let Some(m) = re.next_message().unwrap() {
                    if ccs {
                        fin = Some(m.encoded);
                    } else {
                        cke.push(m.encoded);
                    }
                }
            }
            ContentType::ChangeCipherSpec => {
                p.server.client_keys(&cke).unwrap();
                p.rx.install(&keys12(&p.server.client_write)).unwrap();
                ccs = true;
            }
            ContentType::Alert => alerts.push(r.data),
            other => panic!("unexpected {other:?}"),
        }
    }
    let Some(fin) = fin else {
        return (alerts, Vec::new());
    };
    let server_finished = p.server.client_finished(&fin).unwrap();
    let mut wire = Vec::new();
    p.tx.write(ContentType::ChangeCipherSpec, &[1], &mut wire)
        .unwrap();
    p.tx.install(&keys12(&p.server.server_write)).unwrap();
    p.tx.write(ContentType::Handshake, &server_finished, &mut wire)
        .unwrap();
    (alerts, wire)
}

/// A whole TLS 1.2 handshake, no deferral.
fn connect12<A: Authenticator>(auth: A) -> (tls12::Client<A>, P12) {
    let (mut c, mut p, wire) = client12(auth);
    c.handle_input(&wire).unwrap();
    let (_, reply) = finish12(&mut c, &mut p);
    c.handle_input(&reply).unwrap();
    assert_eq!(c.poll_event(), Some(tls12::Event::HandshakeComplete));
    (c, p)
}

fn drain12<A: Authenticator>(c: &mut tls12::Client<A>) -> Vec<tls12::Event> {
    std::iter::from_fn(|| c.poll_event()).collect()
}

// ---------------------------------------------------------------- TLS 1.3 over records

struct W13 {
    tx: Tls13Sender,
    rx: Tls13Receiver,
    suite: Tls13Suite,
}

fn read13(rx: &mut Tls13Receiver, mut input: &[u8]) -> Vec<(ContentType, Vec<u8>)> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let (r, n) = rx.read(input).expect("record");
        input = &input[n..];
        if let Some(r) = r {
            out.push((r.content_type, r.data));
        }
    }
    out
}

fn cfg13() -> tls13::Config {
    tls13::Config {
        server_name: Some("example.test".into()),
        key_share_groups: vec![tls13::NamedGroup(0x001d)],
        ..tls13::Config::default()
    }
}

fn inputs13() -> tls13::ClientInputs {
    tls13::ClientInputs {
        random: [0x11; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([0x22; 32]),
        p256_secret: Some([0x33; 32]),
        p384_secret: Some([0x44; 48]),
    }
}

/// A client, the scripted server and the server's whole first flight as records (not yet delivered).
fn client13<A: Authenticator>(auth: A) -> (tls13::Client<A>, p13::Server, W13, Vec<u8>) {
    let mut c = tls13::Client::new(cfg13(), inputs13(), auth).unwrap();
    let out = c.take_output();
    let mut rx0 = Tls13Receiver::new();
    rx0.set_endpoint(tlskit::record::Endpoint::Server);
    let recs = read13(&mut rx0, &out);
    let mut s = p13::Server::new(0x1301, 0x001d);
    let ch = s.take_client_hello(&recs[0].1);
    let mut w = W13 {
        tx: Tls13Sender::new(),
        rx: Tls13Receiver::new(),
        suite: Tls13Suite::from_code(0x1301).unwrap(),
    };
    let sh = s.server_hello(&ch);
    let mut wire = Vec::new();
    w.tx.write(ContentType::Handshake, &sh, &mut wire).unwrap();
    w.tx.install(w.suite, &s.s_hs).unwrap();
    let flight = s.flight(&p13::fake_chain()).concat();
    w.tx.write(ContentType::Handshake, &flight, &mut wire)
        .unwrap();
    w.tx.install(w.suite, &s.s_ap).unwrap();
    w.rx.install(w.suite, &s.c_hs).unwrap();
    (c, s, w, wire)
}

fn connect13<A: Authenticator>(auth: A) -> (tls13::Client<A>, p13::Server, W13) {
    let (mut c, s, mut w, wire) = client13(auth);
    c.handle_input(&wire).unwrap();
    assert_eq!(c.poll_event(), Some(tls13::Event::HandshakeComplete));
    let recs = read13(&mut w.rx, &c.take_output());
    assert_eq!(
        recs,
        [(ContentType::Handshake, s.expected_client_finished())]
    );
    w.rx.install(w.suite, &s.c_ap).unwrap();
    (c, s, w)
}

fn drain13<A: Authenticator>(c: &mut tls13::Client<A>) -> Vec<tls13::Event> {
    std::iter::from_fn(|| c.poll_event()).collect()
}

// ================================================================ M9 N1: the chain after the handshake

#[test]
fn peer_certificate_chain_after_handshake() {
    // TLS 1.2: exactly the octets the Authenticator was handed, leaf first, and the scripted server's chain.
    let (c, _) = connect12(deferring(TestAuth::default(), false));
    assert!(chain12().len() >= 2);
    assert_eq!(c.peer_certificates(), chain12().as_slice());
    assert_eq!(c.peer_certificates(), c.authenticator().chain.as_slice());
    // TLS 1.3.
    let (c, _, _) = connect13(deferring(Ec13, false));
    assert_eq!(c.peer_certificates(), p13::fake_chain().as_slice());
    assert_eq!(
        c.peer_certificates(),
        c.handshake().authenticator().chain.as_slice()
    );
    // Before the Certificate message there is no chain.
    let c = tls12::Client::new(cfg12(), random(7), TestAuth::default()).unwrap();
    assert!(c.peer_certificates().is_empty());
    let c = tls13::Client::new(cfg13(), inputs13(), Ec13).unwrap();
    assert!(c.peer_certificates().is_empty());
}

// ================================================================ M9 N2: the verdict can be deferred

#[test]
fn authentication_can_be_deferred() {
    // TLS 1.2: the flight is delivered whole; the engine stops at the ServerKeyExchange decision.
    let (mut c, mut p, wire) = client12(deferring(TestAuth::default(), true));
    c.handle_input(&wire).unwrap();
    assert_eq!(drain12(&mut c), [tls12::Event::AuthenticationNeeded]);
    assert_eq!(c.authenticator().calls, 1);
    assert!(
        c.take_output().is_empty(),
        "no octet while the verdict is pending"
    );
    assert!(!c.is_established() && !c.is_closed());
    assert!(c.handshake().awaiting_authentication());
    assert_eq!(c.peer_certificates(), chain12().as_slice());
    // More input while pending is held, not parsed, and still produces nothing.
    c.handle_input(&[]).unwrap();
    assert!(c.take_output().is_empty() && c.poll_event().is_none());
    // A second deferral is not an answer; an answer to nothing is an error.
    assert!(matches!(
        c.resolve_authentication(Verdict::Defer),
        Err(Error::Invalid(_))
    ));
    assert!(c.handshake().awaiting_authentication());
    c.resolve_authentication(Verdict::Accept).unwrap();
    assert!(!c.handshake().awaiting_authentication());
    assert!(matches!(
        c.resolve_authentication(Verdict::Accept),
        Err(Error::Invalid(_))
    ));
    // The held ServerHelloDone is processed now: the client flight appears and the handshake completes.
    let (alerts, reply) = finish12(&mut c, &mut p);
    assert!(alerts.is_empty() && !reply.is_empty());
    c.handle_input(&reply).unwrap();
    assert_eq!(drain12(&mut c), [tls12::Event::HandshakeComplete]);
    assert!(c.is_established());
    assert_eq!(c.authenticator().calls, 1, "called once per handshake");

    // A rejection after the deferral ends the handshake with that alert.
    let (mut c, mut p, wire) = client12(deferring(TestAuth::default(), true));
    c.handle_input(&wire).unwrap();
    assert_eq!(drain12(&mut c), [tls12::Event::AuthenticationNeeded]);
    let e = c
        .resolve_authentication(Verdict::Reject(Alert::UnknownCa))
        .unwrap_err();
    assert_eq!(e, Error::Alert(Alert::UnknownCa));
    assert!(c.is_closed());
    let (alerts, reply) = finish12(&mut c, &mut p);
    assert_eq!(alerts, [vec![2, Alert::UnknownCa.to_u8()]]);
    assert!(reply.is_empty());
    assert_eq!(drain12(&mut c), [tls12::Event::AlertSent(Alert::UnknownCa)]);
    assert!(c.handle_input(&[0]).is_err());

    // An Authenticator that does not defer behaves as before: no event, no waiting.
    let (c, _) = connect12(deferring(TestAuth::default(), false));
    assert!(c.is_established());

    // TLS 1.3: stops after CertificateVerify, the held Finished is processed on Accept, and the client Finished
    // proves the CertificateVerify joined the transcript only then.
    let (mut c, s, mut w, wire) = client13(deferring(Ec13, true));
    c.handle_input(&wire).unwrap();
    assert_eq!(drain13(&mut c), [tls13::Event::AuthenticationNeeded]);
    assert!(
        read13(&mut w.rx, &c.take_output()).is_empty(),
        "nothing sent while pending"
    );
    assert!(c.handshake().awaiting_authentication() && !c.is_connected());
    assert_eq!(c.peer_certificates(), p13::fake_chain().as_slice());
    assert!(matches!(
        c.resolve_authentication(Verdict::Defer),
        Err(Error::Invalid(_))
    ));
    c.resolve_authentication(Verdict::Accept).unwrap();
    assert_eq!(drain13(&mut c), [tls13::Event::HandshakeComplete]);
    let recs = read13(&mut w.rx, &c.take_output());
    assert_eq!(
        recs,
        [(ContentType::Handshake, s.expected_client_finished())]
    );
    assert!(c.is_connected());
    assert!(matches!(
        c.resolve_authentication(Verdict::Accept),
        Err(Error::Invalid(_))
    ));

    // TLS 1.3 rejection after the deferral.
    let (mut c, _s, mut w, wire) = client13(deferring(Ec13, true));
    c.handle_input(&wire).unwrap();
    assert_eq!(drain13(&mut c), [tls13::Event::AuthenticationNeeded]);
    assert_eq!(
        c.resolve_authentication(Verdict::Reject(Alert::BadCertificate)),
        Err(Error::Alert(Alert::BadCertificate))
    );
    assert!(c.is_dead());
    assert_eq!(
        read13(&mut w.rx, &c.take_output()),
        [(ContentType::Alert, vec![2, Alert::BadCertificate.to_u8()])]
    );
    assert_eq!(
        drain13(&mut c),
        [tls13::Event::AlertSent(Alert::BadCertificate)]
    );
}

// ================================================================ M9 N10: the caller sends a fatal alert

#[test]
fn caller_can_send_fatal_alert() {
    // TLS 1.2 in the middle of the handshake (pending verdict): a plaintext fatal alert, then nothing works.
    let (mut c, mut p, wire) = client12(deferring(TestAuth::default(), true));
    c.handle_input(&wire).unwrap();
    assert_eq!(drain12(&mut c), [tls12::Event::AuthenticationNeeded]);
    c.abort_with_alert(Alert::AccessDenied).unwrap();
    let (alerts, reply) = finish12(&mut c, &mut p);
    assert_eq!(alerts, [vec![2, 49]]);
    assert!(reply.is_empty());
    assert_eq!(
        drain12(&mut c),
        [tls12::Event::AlertSent(Alert::AccessDenied)]
    );
    assert!(c.is_closed() && !c.is_established());
    assert!(c.handle_input(&[22]).is_err());
    assert!(c.send_application_data(b"x").is_err());
    assert!(c.abort_with_alert(Alert::BadCertificate).is_err());
    // After the handshake: the alert is protected under the session keys.
    let (mut c, mut p) = connect12(TestAuth::default());
    assert!(
        c.abort_with_alert(Alert::CloseNotify).is_err(),
        "a closure alert is close()"
    );
    assert!(c.is_established());
    c.abort_with_alert(Alert::CertificateExpired).unwrap();
    let out = c.take_output();
    let (r, n) = p.rx.read(&out).unwrap();
    assert_eq!(n, out.len());
    assert_eq!((r.content_type, r.data), (ContentType::Alert, vec![2, 45]));
    assert!(c.is_closed() && c.send_application_data(b"x").is_err());
    // Alerts received are visible, including one TLS 1.2 does not define (decryption_failed, 21).
    for code in [21u8, 40] {
        let (mut c, mut p) = connect12(TestAuth::default());
        let mut w = Vec::new();
        p.tx.write(ContentType::Alert, &[2, code], &mut w).unwrap();
        assert_eq!(c.handle_input(&w), Err(Error::Alert(Alert::from_u8(code))));
        assert_eq!(
            drain12(&mut c),
            [tls12::Event::AlertReceived(Alert::from_u8(code))]
        );
        assert!(
            c.take_output().is_empty(),
            "nothing is sent in answer to an alert"
        );
    }

    // TLS 1.3 after the handshake, protected.
    let (mut c, _s, mut w) = connect13(Ec13);
    assert!(c.abort_with_alert(Alert::CloseNotify).is_err());
    assert!(c.is_connected());
    c.abort_with_alert(Alert::AccessDenied).unwrap();
    assert_eq!(
        read13(&mut w.rx, &c.take_output()),
        [(ContentType::Alert, vec![2, 49])]
    );
    assert_eq!(
        drain13(&mut c),
        [tls13::Event::AlertSent(Alert::AccessDenied)]
    );
    assert!(c.is_dead() && !c.is_connected());
    assert!(c.send_application_data(b"x").is_err() && c.handle_input(&[0]).is_err());
    assert!(c.abort_with_alert(Alert::AccessDenied).is_err());
    // TLS 1.3 while the verdict is pending.
    let (mut c, _s, mut w, wire) = client13(deferring(Ec13, true));
    c.handle_input(&wire).unwrap();
    drain13(&mut c);
    c.abort_with_alert(Alert::UnknownCa).unwrap();
    assert_eq!(
        read13(&mut w.rx, &c.take_output()),
        [(ContentType::Alert, vec![2, 48])]
    );
    assert!(c.is_dead());
    // A received alert is visible (TLS 1.3 already had the event); decryption_failed (21) survives as Unknown.
    let (mut c, _s, mut w) = connect13(Ec13);
    let mut out = Vec::new();
    w.tx.write(ContentType::Alert, &[2, 21], &mut out).unwrap();
    assert_eq!(c.handle_input(&out), Err(Error::Alert(Alert::Unknown(21))));
    assert_eq!(
        drain13(&mut c),
        [tls13::Event::AlertReceived(Alert::Unknown(21))]
    );
}

// ================================================================ M9 N11: end of stream without close_notify

#[test]
fn eof_without_close_notify_is_reported() {
    // TLS 1.2 after the handshake.
    let (mut c, _p) = connect12(TestAuth::default());
    c.transport_closed();
    assert_eq!(drain12(&mut c), [tls12::Event::TruncatedClose]);
    assert!(c.is_closed() && !c.is_established());
    assert!(c.send_application_data(b"x").is_err());
    c.transport_closed();
    assert!(c.poll_event().is_none(), "reported once");
    // After the server's close_notify the same call is a clean end: Closed, never TruncatedClose.
    let (mut c, mut p) = connect12(TestAuth::default());
    let mut w = Vec::new();
    p.tx.write(ContentType::Alert, &[1, 0], &mut w).unwrap();
    c.handle_input(&w).unwrap();
    c.transport_closed();
    assert_eq!(drain12(&mut c), [tls12::Event::Closed]);
    // In the middle of the handshake too.
    let (mut c, _p, wire) = client12(TestAuth::default());
    c.handle_input(&wire[..10]).unwrap();
    c.transport_closed();
    assert_eq!(drain12(&mut c), [tls12::Event::TruncatedClose]);
    assert!(c.is_closed());
    // Our own close_notify unanswered is no clean close either.
    let (mut c, _p) = connect12(TestAuth::default());
    c.close().unwrap();
    drain12(&mut c);
    c.transport_closed();
    assert_eq!(drain12(&mut c), [tls12::Event::TruncatedClose]);

    // TLS 1.3.
    let (mut c, _s, _w) = connect13(Ec13);
    c.transport_closed();
    assert_eq!(drain13(&mut c), [tls13::Event::TruncatedClose]);
    assert!(c.is_dead() && !c.is_connected());
    assert!(c.send_application_data(b"x").is_err());
    assert!(
        c.take_output().is_empty(),
        "nothing is sent to a transport that is gone"
    );
    c.transport_closed();
    assert!(c.poll_event().is_none());
    let (mut c, _s, mut w) = connect13(Ec13);
    let mut out = Vec::new();
    w.tx.write(ContentType::Alert, &[1, 0], &mut out).unwrap();
    c.handle_input(&out).unwrap();
    c.transport_closed();
    assert_eq!(drain13(&mut c), [tls13::Event::PeerClosed]);
    let (mut c, _s, _w, wire) = client13(Ec13);
    c.handle_input(&wire[..20]).unwrap();
    c.transport_closed();
    assert_eq!(drain13(&mut c), [tls13::Event::TruncatedClose]);
}

// ================================================================ M9 N12: HelloRequest by policy

#[test]
fn hello_request_is_refused_not_ignored() {
    let hello_request = hs(0, &[]);
    // Established, default policy: a warning no_renegotiation (100), the connection carries on.
    let (mut c, mut p) = connect12(TestAuth::default());
    let mut w = Vec::new();
    p.tx.write(ContentType::Handshake, &hello_request, &mut w)
        .unwrap();
    c.handle_input(&w).unwrap();
    let out = c.take_output();
    let (r, n) = p.rx.read(&out).unwrap();
    assert_eq!(n, out.len());
    assert_eq!((r.content_type, r.data), (ContentType::Alert, vec![1, 100]));
    assert!(c.is_established() && !c.is_closed());
    assert_eq!(
        drain12(&mut c),
        [tls12::Event::AlertSent(Alert::NoRenegotiation)]
    );
    let mut w = Vec::new();
    p.tx.write(ContentType::ApplicationData, b"still here", &mut w)
        .unwrap();
    c.handle_input(&w).unwrap();
    assert_eq!(
        c.poll_event(),
        Some(tls12::Event::ApplicationData(b"still here".to_vec()))
    );
    // Policy Ignore: silence.
    let (mut c, mut p) = connect12(TestAuth::default());
    c.set_hello_request_policy(HelloRequestPolicy::Ignore);
    let mut w = Vec::new();
    p.tx.write(ContentType::Handshake, &hello_request, &mut w)
        .unwrap();
    c.handle_input(&w).unwrap();
    assert!(c.take_output().is_empty() && c.poll_event().is_none() && c.is_established());

    // In the middle of the handshake (before the ServerHello and between flight messages): refused with the
    // warning, the message is not hashed, and the handshake still completes.
    for policy in [
        HelloRequestPolicy::RefuseWithNoRenegotiation,
        HelloRequestPolicy::Ignore,
    ] {
        let (mut c, mut p, _) = client12(TestAuth::default());
        c.set_hello_request_policy(policy);
        // Rebuild the flight with HelloRequests interleaved (the scripted server was already given the hello).
        let mut flight = Vec::new();
        p.tx.write(ContentType::Handshake, &hello_request, &mut flight)
            .unwrap();
        for m in p.server.hello_parts() {
            p.tx.write(ContentType::Handshake, &m, &mut flight).unwrap();
            p.tx.write(ContentType::Handshake, &hello_request, &mut flight)
                .unwrap();
        }
        c.handle_input(&flight).unwrap();
        let (alerts, reply) = finish12(&mut c, &mut p);
        let expected = usize::from(policy == HelloRequestPolicy::RefuseWithNoRenegotiation);
        // One refusal for the handshake, however many HelloRequests arrive in it.
        assert_eq!(alerts.len(), expected, "{policy:?}");
        assert!(alerts.iter().all(|a| a == &[1, 100]));
        c.handle_input(&reply).unwrap();
        assert!(c.is_established(), "{policy:?}");
    }
    // A HelloRequest with a body is malformed under either policy.
    let (mut c, mut p) = connect12(TestAuth::default());
    c.set_hello_request_policy(HelloRequestPolicy::Ignore);
    let mut w = Vec::new();
    p.tx.write(ContentType::Handshake, &hs(0, &[1]), &mut w)
        .unwrap();
    assert!(c.handle_input(&w).is_err() && c.is_closed());

    // TLS 1.3 has no HelloRequest: type 0 is not a message of that protocol, so it is unexpected_message.
    let (mut c, _s, mut w) = connect13(Ec13);
    let mut out = Vec::new();
    w.tx.write(ContentType::Handshake, &p13::frame(0, &[]), &mut out)
        .unwrap();
    assert_eq!(
        c.handle_input(&out),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
    assert!(c.is_dead());
}

/// Resumption is a per-connection switch that is off by default (a CredSSP connection must not resume, [MS-CSSP]
/// 3.1.5 step 1): with the switch off a connection offers nothing, keeps nothing and ignores a ticket without error,
/// also when the configuration carries a session store; with the switch on the same ticket is kept.
#[test]
fn resumption_disabled_per_connection() {
    use tlskit::resume::{MemorySessionStore, Policy12};

    let store = common::Locked::new(MemorySessionStore::new(4, Policy12::default()));
    let config = |switch: bool| {
        ConfigBuilder {
            resumption: switch,
            session_store: Some(store.handle()),
            ..named("rdp.test")
        }
        .build()
        .unwrap()
    };
    // A NewSessionTicket the server sends after the handshake (lifetime, age_add, nonce, ticket, no extensions).
    let nst = {
        let mut body = vec![0, 0, 0x1c, 0x20, 1, 2, 3, 4, 0];
        body.extend_from_slice(&[0, 4, 9, 9, 9, 9]);
        body.extend_from_slice(&[0, 0]);
        p13::frame(4, &body)
    };
    let mut results = Vec::new();
    for switch in [false, true] {
        let mut c = tlskit::tls::Client::new_at(
            config(switch),
            facade_support::rng(9),
            FAuth::default(),
            5_000,
        )
        .unwrap();
        // The hello: the default offers nothing about resumption in either version.
        let first = c.take_output();
        let h = hello_of(&first);
        assert!(h.ext(41).is_none(), "never a PSK without a stored ticket");
        assert!(
            h.ext(45).is_some(),
            "psk_key_exchange_modes is always listed (Schannel answers a hello without it with internal_error)"
        );
        assert_eq!(
            h.ext(35).is_some(),
            switch,
            "session_ticket only when asking for tickets"
        );
        assert!(h.session_id.is_empty());
        // The scripted server answers; the ticket arrives after the handshake.
        let mut p = {
            let mut p = Peer13::new(&first, 0x1301, 0x001d);
            let flight = p.flight(&[]);
            feed(&mut c, &flight, usize::MAX).unwrap();
            assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
            p.take_client_finished(&c.take_output());
            p
        };
        let mut wire = Vec::new();
        p.tx.write(ContentType::Handshake, &nst, &mut wire).unwrap();
        c.handle_input(&wire).unwrap();
        assert!(c.is_established());
        assert!(c.poll_event().is_none(), "a ticket is no event");
        results.push(store.lock().ticket_count());
    }
    assert_eq!(
        results,
        [0, 1],
        "the switch decides whether the ticket is kept"
    );
}

// ---- DTLS over RDP-UDP payloads (rows N15 to N17): the DTLS client against the scripted DTLS server -----------------

/// A chain of six certificates of 1000 octets each: the Certificate message is about 6 kB.
fn chain_6k() -> Vec<Vec<u8>> {
    (0..6u8)
        .map(|i| {
            let mut c = vec![0x30, 0x82, 0x03, 0xe0 + i];
            c.extend((0..1000).map(|k| (k as u8).wrapping_mul(11).wrapping_add(i)));
            c
        })
        .collect()
}

fn dtls_pair_with_chain(pmtu: usize, cookie_rounds: u8, seed: u64) -> dtls_support::Sim {
    let mut s = dtls_support::sim(
        0xc02b,
        P256,
        pmtu,
        cookie_rounds,
        dtls_support::NetConfig::default(),
        seed,
    );
    s.server.chain = chain_6k();
    s
}

/// The handshake fragments of the plaintext (epoch 0) records of `datagrams`, as (type, offset, fragment length).
fn plain_fragments(datagrams: &[Vec<u8>]) -> Vec<(u8, u32, usize)> {
    let mut v = Vec::new();
    for d in datagrams {
        for (h, f) in dtls_support::records_of(d) {
            if h.epoch == 0 && h.content_type == ContentType::Handshake {
                for fr in tlskit::dtls_frag::Fragment::parse_all(&f).unwrap() {
                    v.push((fr.msg_type, fr.fragment_offset, fr.body.len()));
                }
            }
        }
    }
    v
}

fn assert_established(s: &dtls_support::Sim) {
    assert!(s.client.is_established(), "{:?}", s.client_error);
    assert!(s.server.log.is_empty(), "{:?}", s.server.log);
    assert!(s.events.contains(&tlskit::dtls::Event::HandshakeComplete));
}

#[test]
fn dtls_handshake_fits_1132_octet_datagrams() {
    for pmtu in [150usize, 1132, 1133, 1200, 1232] {
        for cookie_rounds in [0u8, 1] {
            let mut s = dtls_pair_with_chain(pmtu, cookie_rounds, 41);
            s.run_handshake();
            assert_established(&s);
            let mut server_frags = Vec::new();
            for (dir, d, _) in &s.log {
                assert!(
                    d.len() <= pmtu,
                    "{dir:?} datagram of {} over {pmtu}",
                    d.len()
                );
                if *dir == dtls_support::Dir::ServerToClient {
                    server_frags.push(d.clone());
                }
            }
            // The 6 kB Certificate message is fragmented: at 1132 at least six fragments, none longer than the
            // datagram could carry, and they tile the message with no gap (offsets strictly increasing).
            let cert: Vec<_> = plain_fragments(&server_frags)
                .into_iter()
                .filter(|f| f.0 == 11)
                .collect();
            let total: usize = cert.iter().map(|f| f.2).sum();
            assert!(total >= 6_000 + 18, "certificate octets {total}");
            assert!(cert.len() >= 6, "{} fragments", cert.len());
            assert!(cert.iter().all(|f| f.2 < pmtu));
            assert_eq!(cert[0].1, 0);
            // An application data record that exactly fills the limit goes out, one more octet is refused.
            let room = pmtu - (13 + 8 + 16);
            s.client.send_application_data(&vec![9u8; room]).unwrap();
            assert_eq!(s.client.poll_transmit().unwrap().len(), pmtu);
            assert!(
                s.client
                    .send_application_data(&vec![9u8; room + 1])
                    .is_err()
            );
            assert!(s.client.poll_transmit().is_none());
        }
    }
    // The same at the floor with the lossy simulator: loss, duplication and reordering, many seeds.
    for seed in 1..=12u64 {
        let net = dtls_support::NetConfig {
            latency_ms: 20,
            jitter_ms: 30,
            loss_permille: 80,
            dup_permille: 50,
            ..dtls_support::NetConfig::default()
        };
        let mut s = dtls_support::sim(0xc02b, P256, 1132, 1, net, seed);
        s.server.chain = chain_6k();
        s.run_handshake();
        assert_established(&s);
        assert!(s.max_client_datagram <= 1132);
        assert!(s.log.iter().all(|(_, d, _)| d.len() <= 1132));
    }
}

#[test]
fn dtls_retransmit_timeouts_are_settings() {
    use tlskit::dtls_timer::Config as Timer;
    let config = |timer: Timer| {
        let mut c = dtls_support::dtls_config(0xc02b, P256, 1200);
        c.timer = timer;
        c
    };
    let make = |timer: Timer, now: u64| {
        tlskit::dtls::Client::new(config(timer), random(3), TestAuth::default(), now)
    };
    // The defaults are the dtls_timer defaults.
    assert_eq!(tlskit::dtls::Config::default().timer, Timer::default());
    // Zero or inverted values are refused, with nothing queued.
    for bad in [
        Timer {
            initial_ms: 0,
            ..Timer::default()
        },
        Timer {
            initial_ms: 500,
            max_ms: 499,
            ..Timer::default()
        },
        Timer {
            max_retransmits: 0,
            ..Timer::default()
        },
    ] {
        assert!(matches!(make(bad, 0), Err(Error::Invalid(_))), "{bad:?}");
    }
    // The boundaries are accepted.
    make(
        Timer {
            initial_ms: 1,
            max_ms: 1,
            max_retransmits: 1,
            ..Timer::default()
        },
        0,
    )
    .unwrap();

    // The exact schedule: 300 ms doubling to a ceiling of 1000 ms, four retransmissions, from a clock at 5000.
    let t = Timer {
        initial_ms: 300,
        max_ms: 1000,
        max_retransmits: 4,
        ..Timer::default()
    };
    let mut c = make(t, 5_000).unwrap();
    let first = c.take_datagrams();
    assert_eq!(first.len(), 1);
    let mut fired = Vec::new();
    while let Some(d) = c.next_deadline() {
        // One millisecond early does nothing.
        c.handle_timeout(d - 1).unwrap();
        assert!(c.take_datagrams().is_empty());
        assert_eq!(c.next_deadline(), Some(d));
        match c.handle_timeout(d) {
            Ok(()) => {
                let out = c.take_datagrams();
                assert_eq!(out.len(), 1, "one ClientHello datagram again");
                assert_ne!(out[0], first[0], "a new record sequence number");
                fired.push(d);
            }
            Err(e) => {
                assert!(matches!(e, Error::Invalid(_)));
                fired.push(d);
                break;
            }
        }
    }
    assert_eq!(fired, [5_300, 5_900, 6_900, 7_900, 8_900]);
    assert!(c.is_closed());
    assert_eq!(c.next_deadline(), None);
    assert!(c.take_datagrams().is_empty(), "a give-up sends no alert");

    // A constant schedule (ceiling equal to the initial value) and a count of one.
    let t = Timer {
        initial_ms: 250,
        max_ms: 250,
        max_retransmits: 1,
        ..Timer::default()
    };
    let mut c = make(t, 0).unwrap();
    assert_eq!(c.take_datagrams().len(), 1);
    assert_eq!(c.next_deadline(), Some(250));
    c.handle_timeout(250).unwrap();
    assert_eq!(c.take_datagrams().len(), 1);
    assert_eq!(c.next_deadline(), Some(500));
    assert!(c.handle_timeout(500).is_err());

    // Through the simulator: the same settings end a silent peer at the computed time.
    let net = dtls_support::NetConfig {
        drop: (0..1000).collect(),
        ..Default::default()
    };
    let t = Timer {
        initial_ms: 300,
        max_ms: 1000,
        max_retransmits: 4,
        ..Timer::default()
    };
    let client = dtls_support::client_with(config(t), 5);
    let server = dtls_support::DtlsServer::new(0xc02b, P256);
    let mut s = dtls_support::Sim::new(client, server, net, 1);
    s.run(1_000_000, |s| s.client.is_closed());
    assert!(s.client.is_closed());
    assert_eq!(s.now, 3_900);
    assert_eq!(
        s.transmitted, 5,
        "the first flight and four retransmissions"
    );

    // The default schedule is unchanged: 1 s doubling to 60 s, ten retransmissions.
    let mut c = make(Timer::default(), 0).unwrap();
    let mut at = Vec::new();
    while let Some(d) = c.next_deadline() {
        at.push(d);
        if c.handle_timeout(d).is_err() {
            break;
        }
    }
    assert_eq!(
        at,
        [
            1_000, 3_000, 7_000, 15_000, 31_000, 63_000, 123_000, 183_000, 243_000, 303_000,
            363_000
        ]
    );
}

#[test]
fn dtls_output_is_one_datagram_per_item() {
    use dtls_support::{Pair, records_of};
    // take_datagrams is the whole queue, in the order poll_transmit gives it, and drains it.
    let twin =
        |seed| dtls_support::client_with(dtls_support::dtls_config(0xc02b, P256, 1132), seed);
    let mut a = twin(9);
    let mut b = twin(9);
    let all = a.take_datagrams();
    let mut one_by_one = Vec::new();
    while let Some(d) = b.poll_transmit() {
        one_by_one.push(d);
    }
    assert_eq!(all, one_by_one);
    assert_eq!(all.len(), 1);
    assert!(a.take_datagrams().is_empty() && a.poll_transmit().is_none());
    // Several queued items come out as several datagrams, one record each, in order.
    let mut s = dtls_pair_with_chain(1132, 0, 2);
    s.run_handshake();
    assert_established(&s);
    for i in 0..3u8 {
        s.client
            .send_application_data(&vec![i; 100 + usize::from(i)])
            .unwrap();
    }
    let items = s.client.take_datagrams();
    assert_eq!(items.len(), 3);
    for (i, d) in items.iter().enumerate() {
        let rs = records_of(d);
        assert_eq!(rs.len(), 1);
        assert_eq!(d.len(), 13 + 8 + 16 + 100 + i);
    }
    assert!(s.client.poll_transmit().is_none());

    // Drive a handshake with a 6 kB chain by hand at 1132: every item is whole records, no record spans two items,
    // no item passes the limit, and flight 5 packs several records into one item.
    let mut server = dtls_support::DtlsServer::new(0xc02b, P256);
    server.chain = chain_6k();
    server.set_pmtu(1132);
    server.cookie_rounds = 0;
    let client = dtls_support::client_with(dtls_support::dtls_config(0xc02b, P256, 1132), 4);
    let mut p = Pair::from_parts(client, server);
    let flight4 = p.to_flight4();
    assert!(flight4.len() >= 6);
    let mut multi = None;
    for d in &flight4 {
        let rs = records_of(d);
        assert_eq!(rs.iter().map(|(_, f)| 13 + f.len()).sum::<usize>(), d.len());
        if rs.len() >= 2 && multi.is_none() {
            multi = Some(d.clone());
        }
    }
    let multi = multi.expect("a datagram with several records");

    // A datagram of several records is processed record by record: flight 4 delivered as ONE merged buffer of all
    // its datagrams (a fresh pair) gets the same answer as delivered one by one.
    let merged: Vec<u8> = flight4.concat();
    let mut q = {
        let mut server = dtls_support::DtlsServer::new(0xc02b, P256);
        server.chain = chain_6k();
        server.set_pmtu(1132);
        server.cookie_rounds = 0;
        let client = dtls_support::client_with(dtls_support::dtls_config(0xc02b, P256, 1132), 4);
        Pair::from_parts(client, server)
    };
    let flight4_q = q.to_flight4();
    assert_eq!(flight4_q.concat(), merged, "deterministic twin");
    q.client.handle_datagram(0, &merged).unwrap();
    let from_merged = q.client.take_datagrams();
    p.to_client(&flight4);
    let from_parts = p.client_out();
    assert!(!from_parts.is_empty());
    assert_eq!(from_merged.len(), from_parts.len());
    for d in &from_parts {
        assert!(d.len() <= 1132);
        let rs = records_of(d);
        assert_eq!(rs.iter().map(|(_, f)| 13 + f.len()).sum::<usize>(), d.len());
    }
    assert!(p.client_error.is_none());

    // A cut datagram is an invalid record (RFC 6347 section 4.1.1: records may not span datagrams; section 4.1.2.7:
    // invalid records are silently discarded): no error, no output, no event, no alert, no state change, and the
    // whole datagram delivered afterwards still counts (the cut copy did not poison the replay window).
    let mut p = {
        let mut server = dtls_support::DtlsServer::new(0xc02b, P256);
        server.chain = chain_6k();
        server.set_pmtu(1132);
        server.cookie_rounds = 0;
        let client = dtls_support::client_with(dtls_support::dtls_config(0xc02b, P256, 1132), 4);
        Pair::from_parts(client, server)
    };
    let flight4 = p.to_flight4();
    let first = records_of(&flight4[0]);
    let cut_points = [
        1usize,
        12,
        13,
        14,
        flight4[0].len() / 2,
        flight4[0].len() - 1,
    ];
    let before = p.client.hello_verify_requests();
    for n in cut_points {
        p.client.handle_datagram(0, &flight4[0][..n]).unwrap();
        assert!(p.client.take_datagrams().is_empty(), "cut at {n}");
        assert!(p.client.poll_event().is_none());
        assert!(!p.client.is_closed());
    }
    // Halves of one datagram delivered as two datagrams: both discarded.
    let mid = 13 + first[0].1.len() / 2;
    p.client.handle_datagram(0, &flight4[0][..mid]).unwrap();
    p.client.handle_datagram(0, &flight4[0][mid..]).unwrap();
    assert!(p.client.take_datagrams().is_empty());
    // Junk and an empty datagram.
    p.client.handle_datagram(0, &[]).unwrap();
    p.client.handle_datagram(0, &[0xff; 40]).unwrap();
    assert!(p.client.take_datagrams().is_empty() && !p.client.is_closed());
    assert_eq!(p.client.hello_verify_requests(), before);
    let _ = multi;
    // The uncut flight still completes the handshake.
    p.to_client(&flight4);
    p.settle();
    assert!(p.client.is_established(), "{:?}", p.client_error);
    assert!(p.client_error.is_none());
}

// ---- records and flights: the TLS 1.2 and TLS 1.3 clients against scripted servers (rows N3, N4, N14) -----------

/// Raw header walk, written here so the record count does not depend on the receiver under test: (type, body length).
fn raw_records(mut b: &[u8]) -> Vec<(u8, usize)> {
    let mut v = Vec::new();
    while !b.is_empty() {
        assert!(b.len() >= 5, "header cut");
        let n = usize::from(u16::from_be_bytes([b[3], b[4]]));
        assert!(b.len() >= 5 + n, "body cut");
        v.push((b[0], n));
        b = &b[5 + n..];
    }
    v
}

mod t12 {
    use crate::tls12_support::*;
    use tlskit::record::{
        ContentType, Received, Tls12Protection, Tls12Receiver, Tls12Sender, Tls12WriteKeys,
    };
    use tlskit::tls12::{Client, Config, Event};
    use tlskit::tls12_msg::CipherSuite;

    pub fn keys(suite: u16, k: &(Vec<u8>, Vec<u8>)) -> Tls12WriteKeys {
        let p = match suite {
            0xc02b | 0xc02f => Tls12Protection::AesGcm128,
            0xc02c | 0xc030 => Tls12Protection::AesGcm256,
            _ => Tls12Protection::ChaCha20Poly1305,
        };
        Tls12WriteKeys::new(p, &[], &k.0, &k.1).unwrap()
    }

    pub fn cfg(suite: u16) -> Config {
        Config {
            server_name: Some("example.test".into()),
            cipher_suites: vec![CipherSuite(suite)],
            ..Config::default()
        }
    }

    pub fn read_all(rx: &mut Tls12Receiver, mut b: &[u8]) -> Vec<Received> {
        let mut out = Vec::new();
        while !b.is_empty() {
            let (r, n) = rx.read(b).unwrap();
            b = &b[n..];
            out.push(r);
        }
        out
    }

    /// Everything a replay needs: the server's flight, the client's last flight, the server's tail (ChangeCipherSpec,
    /// Finished and the application records), and the server's record halves after the handshake.
    pub struct Script {
        pub suite: u16,
        pub wire1: Vec<u8>,
        pub flight: Vec<u8>,
        pub tail: Vec<u8>,
        pub server: Server,
        pub tx: Tls12Sender,
        pub rx: Tls12Receiver,
    }

    pub const SEED: u64 = 7;

    pub fn script(suite: u16, group: u16, app: &[&[u8]]) -> Script {
        let mut client = Client::new(cfg(suite), random(SEED), TestAuth::default()).unwrap();
        let hello = client.take_flight().expect("the ClientHello is a flight");
        assert!(client.take_flight().is_none());
        let mut rx = Tls12Receiver::new();
        let recs = read_all(&mut rx, &hello);
        assert_eq!(recs.len(), 1);
        let mut server = Server::new(suite, group);
        let mut tx = Tls12Sender::new();
        let mut wire1 = Vec::new();
        for m in server.hello_flight(&recs[0].data) {
            tx.write(ContentType::Handshake, &m, &mut wire1).unwrap();
        }
        client.handle_input(&wire1).unwrap();
        let flight = client.take_flight().expect("the last client flight");
        assert!(client.take_flight().is_none(), "one flight, not two");
        // Read it with the server's keys.
        let mut b = &flight[..];
        let (r, n) = rx.read(b).unwrap();
        b = &b[n..];
        assert_eq!(r.content_type, ContentType::Handshake);
        server.client_keys(&[r.data]).unwrap();
        let (r, n) = rx.read(b).unwrap();
        b = &b[n..];
        assert_eq!(
            (r.content_type, r.data.as_slice()),
            (ContentType::ChangeCipherSpec, &[1u8][..])
        );
        rx.install(&keys(suite, &server.client_write)).unwrap();
        let (r, n) = rx.read(b).unwrap();
        assert_eq!(n, b.len());
        let sf = server.client_finished(&r.data).unwrap();
        let mut tail = Vec::new();
        tx.write(ContentType::ChangeCipherSpec, &[1], &mut tail)
            .unwrap();
        tx.install(&keys(suite, &server.server_write)).unwrap();
        tx.write(ContentType::Handshake, &sf, &mut tail).unwrap();
        for a in app {
            tx.write(ContentType::ApplicationData, a, &mut tail)
                .unwrap();
        }
        Script {
            suite,
            wire1,
            flight,
            tail,
            server,
            tx,
            rx,
        }
    }

    /// What a replay observed.
    #[derive(Debug, PartialEq, Eq)]
    pub struct Outcome {
        pub events: Vec<Event>,
        pub output: Vec<u8>,
        pub established: bool,
    }

    pub fn replay(s: &Script, cuts1: usize, cuts2: usize) -> Outcome {
        let mut c = Client::new(cfg(s.suite), random(SEED), TestAuth::default()).unwrap();
        let mut output = c.take_output();
        for p in s.wire1.chunks(cuts1) {
            c.handle_input(p).unwrap();
        }
        for p in s.tail.chunks(cuts2) {
            c.handle_input(p).unwrap();
        }
        output.extend(c.take_output());
        let mut events = Vec::new();
        while let Some(e) = c.poll_event() {
            events.push(e);
        }
        Outcome {
            events,
            output,
            established: c.is_established(),
        }
    }

    /// An established client and the server's halves.
    pub fn connected(suite: u16, group: u16) -> (Client<TestAuth>, Tls12Sender, Tls12Receiver) {
        let s = script(suite, group, &[]);
        let mut c = Client::new(cfg(suite), random(SEED), TestAuth::default()).unwrap();
        c.take_output();
        c.handle_input(&s.wire1).unwrap();
        c.take_output();
        c.handle_input(&s.tail).unwrap();
        assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
        (c, s.tx, s.rx)
    }
}

mod t13 {
    use crate::common::sha256;
    use crate::common::tls13_peer::{Server, fake_chain};
    use tlskit::auth::{Authenticator, ServerAuth, Verdict};
    use tlskit::record::{ContentType, Tls13Receiver, Tls13Sender, Tls13Suite};
    use tlskit::tls13::{Client, ClientInputs, Config, Event, NamedGroup};
    use tlskit::{Alert, p256};

    pub struct Auth(p256::PublicKey);

    impl Authenticator for Auth {
        fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
            let d = sha256(a.signed_content);
            match tlskit::ecdsa::p256::verify_der(&self.0, &d, a.signature) {
                Ok(()) => Verdict::Accept,
                Err(_) => Verdict::Reject(Alert::DecryptError),
            }
        }
    }

    pub fn auth() -> Auth {
        Auth(crate::common::tls13_peer::signing_key().public_key())
    }

    pub fn inputs() -> ClientInputs {
        ClientInputs {
            random: [0x11; 32],
            legacy_session_id: vec![0x55; 32],
            x25519_secret: Some([0x22; 32]),
            p256_secret: None,
            p384_secret: None,
        }
    }

    pub fn cfg() -> Config {
        Config {
            server_name: Some("example.test".into()),
            key_share_groups: vec![NamedGroup(0x001d)],
            compatibility_mode: true,
            ..Config::default()
        }
    }

    pub fn read_all(rx: &mut Tls13Receiver, mut b: &[u8]) -> Vec<(ContentType, Vec<u8>)> {
        let mut out = Vec::new();
        while !b.is_empty() {
            let (r, n) = rx.read(b).unwrap();
            b = &b[n..];
            if let Some(r) = r {
                out.push((r.content_type, r.data));
            }
        }
        out
    }

    pub struct Script {
        pub wire: Vec<u8>,
        pub flight: Vec<u8>,
        pub expected_flight: Vec<u8>,
        pub rx: Tls13Receiver,
    }

    /// The server's whole answer (ServerHello, flight, then `app` records under the application keys), the client's
    /// Finished flight as the client produced it, and the same flight built by the test's own record halves.
    pub fn script(suite: u16, app: &[&[u8]]) -> Script {
        let mut c = Client::new(cfg(), inputs(), auth()).unwrap();
        let hello = c.take_flight().expect("the ClientHello is a flight");
        assert!(c.take_flight().is_none());
        let mut hello_rx = Tls13Receiver::new();
        hello_rx.set_endpoint(tlskit::record::Endpoint::Server);
        let recs = read_all(&mut hello_rx, &hello);
        let mut s = Server::new(suite, 0x001d);
        let ch = s.take_client_hello(&recs[0].1);
        let st = Tls13Suite::from_code(suite).unwrap();
        let sh = s.server_hello(&ch);
        let mut tx = Tls13Sender::new();
        let mut wire = Vec::new();
        tx.write(ContentType::Handshake, &sh, &mut wire).unwrap();
        tx.install(st, &s.s_hs).unwrap();
        let flight = s.flight(&fake_chain()).concat();
        tx.write(ContentType::Handshake, &flight, &mut wire)
            .unwrap();
        tx.install(st, &s.s_ap).unwrap();
        let mut rx = Tls13Receiver::new();
        rx.install(st, &s.c_hs).unwrap();
        for a in app {
            tx.write(ContentType::ApplicationData, a, &mut wire)
                .unwrap();
        }
        c.handle_input(&wire).unwrap();
        assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
        let flight = c.take_flight().expect("the client's Finished flight");
        assert!(c.take_flight().is_none(), "one flight, not two");
        // The same flight from the test's own halves: the compatibility ChangeCipherSpec, then Finished.
        let mut expected = Vec::new();
        Tls13Sender::new().write_compat_change_cipher_spec(&mut expected);
        let mut ctx = Tls13Sender::new();
        ctx.install(st, &s.c_hs).unwrap();
        ctx.write(
            ContentType::Handshake,
            &s.expected_client_finished(),
            &mut expected,
        )
        .unwrap();
        rx.install(st, &s.c_hs).unwrap();
        let mut srx = Tls13Receiver::new();
        srx.install(st, &s.c_ap).unwrap();
        Script {
            wire,
            flight,
            expected_flight: expected,
            rx: srx,
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub struct Outcome {
        pub events: Vec<Event>,
        pub output: Vec<u8>,
        pub connected: bool,
    }

    pub fn replay(s: &Script, cuts: &[usize]) -> Outcome {
        let mut c = Client::new(cfg(), inputs(), auth()).unwrap();
        let mut output = c.take_output();
        let mut at = 0;
        for &k in cuts.iter().chain(Some(&s.wire.len())) {
            c.handle_input(&s.wire[at..k]).unwrap();
            at = k;
        }
        output.extend(c.take_output());
        let mut events = Vec::new();
        while let Some(e) = c.poll_event() {
            events.push(e);
        }
        Outcome {
            events,
            output,
            connected: c.is_connected(),
        }
    }

    pub fn connected(suite: u16) -> (Client<Auth>, Script) {
        let s = script(suite, &[]);
        let mut c = Client::new(cfg(), inputs(), auth()).unwrap();
        c.take_output();
        c.handle_input(&s.wire).unwrap();
        c.take_output();
        assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
        (c, s)
    }
}

/// N3: header of the tests below. Writes of 0, 1, limit-1, limit, limit+1, two limits and two limits plus one
/// produce 0, 1, 1, 1, 2, 2 and 3 records; every body has the exact expected length (no padding, no 1/n-1 split).
const L: usize = tlskit::record::MAX_PLAINTEXT_LEN;
const SIZES: [(usize, usize); 8] = [
    (0, 0),
    (1, 1),
    (L - 1, 1),
    (L, 1),
    (L + 1, 2),
    (2 * L, 2),
    (2 * L + 1, 3),
    (3, 1),
];

#[test]
fn one_write_is_one_record() {
    use tlskit::record::ContentType;
    // TLS 1.2: GCM body = 8 explicit nonce + plaintext + 16 tag; ChaCha body = plaintext + 16.
    for (suite, overhead) in [(0xc02bu16, 24usize), (0xc030, 24), (0xcca9, 16)] {
        let (mut c, mut tx, mut rx) =
            t12::connected(suite, if suite == 0xc030 { P256 } else { X25519 });
        for (n, records) in SIZES {
            let data = common::pattern(n);
            c.send_application_data(&data).unwrap();
            let out = c.take_flight();
            if n == 0 {
                assert!(out.is_none(), "an empty write queues nothing");
                continue;
            }
            let out = out.unwrap();
            assert!(c.take_flight().is_none(), "one write is one flight");
            let walk = raw_records(&out);
            assert_eq!(walk.len(), records, "TLS 1.2 suite {suite:04x}, {n} octets");
            assert!(walk.iter().all(|(t, _)| *t == 0x17));
            let mut expect: Vec<usize> = Vec::new();
            let mut left = n;
            while left > 0 {
                expect.push(left.min(L) + overhead);
                left -= left.min(L);
            }
            assert_eq!(walk.iter().map(|w| w.1).collect::<Vec<_>>(), expect);
            let got: Vec<u8> = t12::read_all(&mut rx, &out)
                .into_iter()
                .flat_map(|r| r.data)
                .collect();
            assert_eq!(got, data);
        }
        // Two writes stay two records: never coalesced.
        c.send_application_data(b"abc").unwrap();
        c.send_application_data(b"defg").unwrap();
        let both = c.take_output();
        assert_eq!(raw_records(&both).len(), 2);
        let _ = (&mut tx, ContentType::ApplicationData);
    }
    // TLS 1.3: body = plaintext + 1 (content type) + 16 tag; padding is off.
    for suite in [0x1301u16, 0x1302, 0x1303] {
        let (mut c, mut s) = t13::connected(suite);
        for (n, records) in SIZES {
            let data = common::pattern(n);
            c.send_application_data(&data).unwrap();
            let out = c.take_flight();
            if n == 0 {
                assert!(out.is_none(), "an empty write queues nothing");
                continue;
            }
            let out = out.unwrap();
            assert!(c.take_flight().is_none());
            let walk = raw_records(&out);
            assert_eq!(walk.len(), records, "TLS 1.3 suite {suite:04x}, {n} octets");
            assert!(walk.iter().all(|(t, _)| *t == 0x17));
            let mut expect: Vec<usize> = Vec::new();
            let mut left = n;
            while left > 0 {
                expect.push(left.min(L) + 1 + 16);
                left -= left.min(L);
            }
            assert_eq!(walk.iter().map(|w| w.1).collect::<Vec<_>>(), expect);
            let got: Vec<u8> = t13::read_all(&mut s.rx, &out)
                .into_iter()
                .flat_map(|r| r.1)
                .collect();
            assert_eq!(got, data);
        }
        c.send_application_data(b"abc").unwrap();
        c.send_application_data(b"defg").unwrap();
        assert_eq!(raw_records(&c.take_output()).len(), 2);
    }
}

#[test]
fn client_final_flight_is_one_buffer() {
    use tlskit::record::ContentType;
    // TLS 1.2: ClientKeyExchange, ChangeCipherSpec, Finished, three records in one buffer, byte for byte the
    // records the test's own sender makes from the same messages and keys.
    for (suite, _) in SUITES {
        let s = t12::script(suite, if suite % 2 == 0 { P256 } else { X25519 }, &[]);
        assert_eq!(
            raw_records(&s.flight)
                .iter()
                .map(|r| r.0)
                .collect::<Vec<_>>(),
            [0x16, 0x14, 0x16],
            "handshake, change_cipher_spec, handshake"
        );
        let mut rx = tlskit::record::Tls12Receiver::new();
        let first = t12::read_all(&mut rx, &s.flight[..5 + raw_records(&s.flight)[0].1]);
        assert_eq!(first[0].data[0], 16, "ClientKeyExchange");
        let cke = first[0].data.clone();
        let mut again = Vec::new();
        let mut tx = tlskit::record::Tls12Sender::new();
        tx.write(ContentType::Handshake, &cke, &mut again).unwrap();
        tx.write(ContentType::ChangeCipherSpec, &[1], &mut again)
            .unwrap();
        tx.install(&t12::keys(suite, &s.server.client_write))
            .unwrap();
        // The Finished message is the engine's; its plaintext is recovered with the server's keys.
        let mut rx = tlskit::record::Tls12Receiver::new();
        let recs = {
            let mut b = &s.flight[..];
            let mut v = Vec::new();
            for i in 0..3 {
                if i == 2 {
                    rx.install(&t12::keys(suite, &s.server.client_write))
                        .unwrap();
                }
                let (r, n) = rx.read(b).unwrap();
                b = &b[n..];
                v.push(r);
            }
            v
        };
        tx.write(ContentType::Handshake, &recs[2].data, &mut again)
            .unwrap();
        assert_eq!(again, s.flight, "suite {suite:04x}");
        // The same connection driven in one-octet slices gives the same single flight.
        let mut c =
            tlskit::tls12::Client::new(t12::cfg(suite), random(t12::SEED), TestAuth::default())
                .unwrap();
        c.take_output();
        for p in s.wire1.chunks(1) {
            c.handle_input(p).unwrap();
        }
        assert_eq!(c.take_flight().as_deref(), Some(&s.flight[..]));
        assert!(c.take_flight().is_none());
    }
    // take_output is the concatenation of the flights.
    let s = t12::script(0xc02b, X25519, &[]);
    let mut c =
        tlskit::tls12::Client::new(t12::cfg(0xc02b), random(t12::SEED), TestAuth::default())
            .unwrap();
    let hello = c.take_flight().unwrap();
    c.handle_input(&s.wire1).unwrap();
    let mut c2 =
        tlskit::tls12::Client::new(t12::cfg(0xc02b), random(t12::SEED), TestAuth::default())
            .unwrap();
    c2.handle_input(&s.wire1).unwrap();
    assert_eq!([hello, c.take_flight().unwrap()].concat(), c2.take_output());

    // TLS 1.3: the compatibility ChangeCipherSpec and Finished in one buffer.
    for suite in [0x1301u16, 0x1302, 0x1303] {
        let s = t13::script(suite, &[]);
        assert_eq!(
            raw_records(&s.flight)
                .iter()
                .map(|r| r.0)
                .collect::<Vec<_>>(),
            [0x14, 0x17]
        );
        assert_eq!(s.flight, s.expected_flight, "suite {suite:04x}");
        let mut c = tlskit::tls13::Client::new(t13::cfg(), t13::inputs(), t13::auth()).unwrap();
        c.take_output();
        for p in s.wire.chunks(1) {
            c.handle_input(p).unwrap();
        }
        assert_eq!(c.take_flight().as_deref(), Some(&s.flight[..]));
        assert!(c.take_flight().is_none());
    }
}

#[test]
fn input_split_at_every_octet() {
    use tlskit::tls12::Event as E12;
    use tlskit::tls13::Event as E13;
    // TLS 1.2: the server's Finished record shares its buffer with application data; nothing is dropped, and every
    // split of the tail, and one-octet delivery of everything, gives the same events and the same output.
    let app: [&[u8]; 2] = [b"first", b"second"];
    for suite in [0xc02bu16, 0xcca8] {
        let s = t12::script(suite, if suite == 0xcca8 { P256 } else { X25519 }, &app);
        let whole = t12::replay(&s, usize::MAX, usize::MAX);
        assert!(whole.established);
        assert_eq!(
            whole.events,
            [
                E12::HandshakeComplete,
                E12::ApplicationData(app[0].to_vec()),
                E12::ApplicationData(app[1].to_vec())
            ]
        );
        assert_eq!(t12::replay(&s, 1, 1), whole, "one octet at a time");
        // Every two-slice split of the tail.
        let cut = |k: usize| {
            let mut c =
                tlskit::tls12::Client::new(t12::cfg(suite), random(t12::SEED), TestAuth::default())
                    .unwrap();
            let mut output = c.take_output();
            c.handle_input(&s.wire1).unwrap();
            c.handle_input(&s.tail[..k]).unwrap();
            c.handle_input(&s.tail[k..]).unwrap();
            output.extend(c.take_output());
            let mut events = Vec::new();
            while let Some(e) = c.poll_event() {
                events.push(e);
            }
            t12::Outcome {
                events,
                output,
                established: c.is_established(),
            }
        };
        for k in 1..s.tail.len() {
            assert_eq!(cut(k), whole, "TLS 1.2 tail split at {k}");
        }
        // Slices of 2, 3 and 7 over both stages.
        for n in [2usize, 3, 7] {
            assert_eq!(t12::replay(&s, n, n), whole, "slices of {n}");
        }
    }
    // TLS 1.3: ServerHello, the flight and application data in one buffer or many.
    for suite in [0x1301u16, 0x1303] {
        let s = t13::script(suite, &app);
        let whole = t13::replay(&s, &[]);
        assert!(whole.connected);
        assert_eq!(
            whole.events,
            [
                E13::HandshakeComplete,
                E13::ApplicationData(app[0].to_vec()),
                E13::ApplicationData(app[1].to_vec())
            ]
        );
        let ones: Vec<usize> = (1..s.wire.len()).collect();
        assert_eq!(t13::replay(&s, &ones), whole, "one octet at a time");
        // Splits inside and around the last records (the Finished record and the data after it), then a stride.
        let tail = s
            .wire
            .len()
            .saturating_sub(app[0].len() + app[1].len() + 2 * 22 + 60);
        for k in tail..s.wire.len() {
            assert_eq!(t13::replay(&s, &[k]), whole, "TLS 1.3 split at {k}");
        }
        for k in (1..tail).step_by(13) {
            assert_eq!(t13::replay(&s, &[k]), whole, "TLS 1.3 split at {k}");
        }
    }
}

// ---- the `tls::Client` front end (rows N5, N6, N7, N9, N13) -------------------------------------------------------
// Scripted servers and drivers are in `tests/facade_support`; the broader suite is `tests/tls_facade.rs`.

fn ext_of(h: &common::tls13_peer::ParsedClientHello, t: u16) -> Option<Vec<u8>> {
    h.ext(t).map(<[u8]>::to_vec)
}

fn alerts(out: &[u8]) -> Vec<(u8, u8)> {
    plain_records(out)
        .into_iter()
        .filter(|(t, _)| *t == 21)
        .map(|(_, d)| (d[0], d[1]))
        .collect()
}

fn alpn_list(names: &[&[u8]]) -> Vec<u8> {
    let body: Vec<u8> = names
        .iter()
        .flat_map(|n| [&[n.len() as u8][..], n].concat())
        .collect();
    [&(body.len() as u16).to_be_bytes()[..], &body].concat()
}

#[test]
fn client_negotiates_tls12_or_tls13() {
    // One front end, one ClientHello, two servers: the ServerHello decides, whatever the slicing.
    for chunk in [usize::MAX, 1] {
        let cfg = named("rdp.test").build().unwrap();
        let mut c = client(cfg.clone(), 11);
        let hello = c.take_output();
        let h = hello_of(&hello);
        assert!(h.suites.contains(&0x1301) && h.suites.contains(&0xc02b));
        let mut c13 = client(cfg.clone(), 11);
        let mut p13 = complete13(&mut c13, 0x1301, 0x001d, chunk);
        assert_eq!(c13.version(), Some(ProtocolVersion::Tls13));
        exchange13(&mut c13, &mut p13);
        let mut c12 = client(cfg.clone(), 11);
        let mut p12 = complete12(&mut c12, server12(), chunk);
        assert_eq!(c12.version(), Some(ProtocolVersion::Tls12));
        exchange12(&mut c12, &mut p12);
        // Same ClientHello octets for both: the choice is the server's.
        assert_eq!(c13.authenticator().unwrap().calls, 1);
        assert_eq!(c12.authenticator().unwrap().calls, 1);
    }
    // A HelloRetryRequest keeps the connection on the TLS 1.3 engine.
    let mut c = client(named("rdp.test").build().unwrap(), 12);
    let mut p = Peer13::new(&c.take_output(), 0x1301, 0x0017);
    let hrr = p.s.hello_retry_request(&p.ch.clone(), Some(0x0017), None);
    let wire = p.records_of(&hrr);
    feed(&mut c, &wire, usize::MAX).unwrap();
    assert_eq!(c.version(), Some(ProtocolVersion::Tls13));
    // A TLS 1.2 server that sets the downgrade sentinel is refused by a client that offered 1.3.
    let mut s = server12();
    s.random[24..].copy_from_slice(&tlskit::tls12::DOWNGRADE_TLS12);
    let mut c = client(named("rdp.test").build().unwrap(), 13);
    let flight = Peer12::new(s).hello_flight(&c.take_output());
    assert!(feed(&mut c, &flight, usize::MAX).is_err());
    assert_eq!(
        alerts(&c.take_output()),
        [(2, Alert::IllegalParameter.to_u8())]
    );
}

#[test]
fn offer_policy_is_caller_supplied() {
    // The default offer, then the same builder widened and narrowed by the caller: the wire follows the value.
    let default = hello_of(&client(Config::builder().build().unwrap(), 1).take_output());
    assert!(!default.suites.contains(&0x009c) && !default.suites.contains(&0x009d));
    assert_eq!(default.groups(), [0x001d, 0x0017, 0x0018]);
    assert!(default.suites.starts_with(&[0x1301]));

    // Widened for a legacy peer: RSA key transport, behind its explicit flag, and more schemes.
    let wide = ConfigBuilder {
        allow_rsa_key_transport: true,
        cipher_suites: vec![0x1301, 0xc02b, 0xc02f, 0x009c],
        signature_schemes: vec![
            tlskit::auth::SignatureScheme(0x0403),
            tlskit::auth::SignatureScheme(0x0201),
        ],
        ..Config::builder()
    };
    let h = hello_of(&client(wide.build().unwrap(), 1).take_output());
    assert_eq!(h.suites, [0x1301, 0xc02b, 0xc02f, 0x009c]);
    assert_eq!(ext_of(&h, 13), Some(vec![0, 4, 0x04, 0x03, 0x02, 0x01]));

    // Narrowed: one group, one scheme, TLS 1.3 only.
    let narrow = ConfigBuilder {
        floor: ProtocolVersion::Tls13,
        cipher_suites: vec![0x1303],
        groups: vec![0x0017],
        signature_schemes: vec![tlskit::auth::SignatureScheme(0x0804)],
        ..Config::builder()
    };
    let h = hello_of(&client(narrow.build().unwrap(), 1).take_output());
    assert_eq!(h.suites, [0x1303]);
    assert_eq!(h.groups(), [0x0017]);
    assert_eq!(h.shares()[0].0, 0x0017);
    assert_eq!(ext_of(&h, 13), Some(vec![0, 2, 0x08, 0x04]));
    assert_eq!(ext_of(&h, 43), Some(vec![2, 3, 4]));

    // A TLS 1.2 ceiling: the TLS 1.2 hello carries the caller's suites, groups and schemes and nothing of 1.3.
    let tls12 = ConfigBuilder {
        ceiling: ProtocolVersion::Tls12,
        cipher_suites: vec![0xcca9, 0xc02b],
        groups: vec![0x0018, 0x001d],
        signature_schemes: vec![tlskit::auth::SignatureScheme(0x0503)],
        ..Config::builder()
    };
    let h = hello_of(&client(tls12.build().unwrap(), 1).take_output());
    assert_eq!(h.suites, [0xcca9, 0xc02b]);
    assert_eq!(h.groups(), [0x0018, 0x001d]);
    assert_eq!(ext_of(&h, 13), Some(vec![0, 2, 0x05, 0x03]));
    assert!(h.ext(43).is_none() && h.ext(51).is_none());

    // The offer is enforced as well as sent: a server that picks a suite or group outside it is refused.
    let cfg = ConfigBuilder {
        cipher_suites: vec![0x1301, 0xc02b],
        groups: vec![0x001d],
        ..Config::builder()
    }
    .build()
    .unwrap();
    let mut c = client(cfg.clone(), 1);
    let mut s = server12();
    s.suite = 0xc02f;
    let flight = Peer12::new(s).hello_flight(&c.take_output());
    assert!(feed(&mut c, &flight, usize::MAX).is_err());
    assert_eq!(
        alerts(&c.take_output()),
        [(2, Alert::IllegalParameter.to_u8())]
    );
    let mut c = client(cfg, 1);
    let flight = Peer12::new(tls12_support::Server::new(0xc02b, tls12_support::P256))
        .hello_flight(&c.take_output());
    assert!(feed(&mut c, &flight, usize::MAX).is_err());
}

#[test]
fn extended_main_secret_policy_and_report() {
    use ExtendedMainSecret::{Off, OfferedAndTolerated, Required};
    let with = |ems, ceiling| {
        ConfigBuilder {
            extended_main_secret: ems,
            ceiling,
            cipher_suites: if ceiling == ProtocolVersion::Tls12 {
                vec![0xc02b]
            } else {
                Config::builder().cipher_suites
            },
            ..named("rdp.test")
        }
        .build()
        .unwrap()
    };
    for ceiling in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        for (policy, server_agrees, expect) in [
            (Required, true, Some(Some(true))),
            (Required, false, None),
            (OfferedAndTolerated, true, Some(Some(true))),
            (OfferedAndTolerated, false, Some(Some(false))),
            (Off, false, Some(Some(false))),
        ] {
            let mut c = client(with(policy, ceiling), 21);
            let mut s = server12();
            s.ems = server_agrees;
            let hello = c.take_output();
            // What was offered.
            assert_eq!(
                hello_of(&hello).ext(0x0017).is_some(),
                policy != Off,
                "{policy:?}"
            );
            let mut p = Peer12::new(s);
            let flight = p.hello_flight(&hello);
            let r = feed(&mut c, &flight, 1);
            match expect {
                None => {
                    assert!(r.is_err(), "{policy:?} {server_agrees}");
                    assert_eq!(
                        alerts(&c.take_output()),
                        [(2, Alert::HandshakeFailure.to_u8())]
                    );
                    assert!(c.extended_main_secret().is_none());
                }
                Some(report) => {
                    r.unwrap();
                    // The derivation follows: the scripted server uses the session hash only when it agreed, and
                    // checks the client's Finished with it.
                    let (wire, _) = p.second_flight(c.take_output());
                    feed(&mut c, &wire, 1).unwrap();
                    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
                    assert_eq!(
                        c.extended_main_secret(),
                        report,
                        "{policy:?} {server_agrees}"
                    );
                    assert!(!p.server.session_hash.is_empty());
                    assert_eq!(c.version(), Some(ProtocolVersion::Tls12));
                }
            }
        }
        // Off: a server that answers an extension that was never offered is refused.
        let mut c = client(with(Off, ceiling), 22);
        let flight = Peer12::new(server12()).hello_flight(&c.take_output());
        assert!(feed(&mut c, &flight, usize::MAX).is_err());
        assert_eq!(
            alerts(&c.take_output()),
            [(2, Alert::UnsupportedExtension.to_u8())]
        );
    }
    // TLS 1.3 always reports it in effect, whatever the TLS 1.2 policy.
    let mut c = client(with(Off, ProtocolVersion::Tls13), 23);
    complete13(&mut c, 0x1301, 0x001d, usize::MAX);
    assert_eq!(c.extended_main_secret(), Some(true));
}

#[test]
fn sni_absent_for_ip_literal_and_alpn_optional() {
    let sni = |h: &common::tls13_peer::ParsedClientHello| ext_of(h, 0);
    // ServerNameList: list length, name_type 0 (host_name), name length, name (RFC 6066 section 3).
    let name_ext = |n: &str| {
        let mut l = ((n.len() + 3) as u16).to_be_bytes().to_vec();
        l.push(0);
        l.extend_from_slice(&(n.len() as u16).to_be_bytes());
        l.extend_from_slice(n.as_bytes());
        l
    };
    for ceiling in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        let build = |name: Option<&str>, alpn: Vec<Vec<u8>>| {
            ConfigBuilder {
                ceiling,
                cipher_suites: if ceiling == ProtocolVersion::Tls12 {
                    vec![0xc02b]
                } else {
                    Config::builder().cipher_suites
                },
                server_name: name.map(str::to_owned),
                alpn,
                ..Config::builder()
            }
            .build()
            .unwrap()
        };
        // A DNS name is sent, a literal address or no name is not.
        let h = hello_of(&client(build(Some("rdp.example"), vec![]), 1).take_output());
        assert_eq!(sni(&h), Some(name_ext("rdp.example")));
        for lit in ["192.0.2.7", "2001:db8::1", "[::1]", "fe80::1%eth0"] {
            let h = hello_of(&client(build(Some(lit), vec![]), 1).take_output());
            assert_eq!(sni(&h), None, "{lit}");
            // The name still reaches the Authenticator, which is where an address is matched.
            let mut c = client(build(Some(lit), vec![]), 1);
            if ceiling == ProtocolVersion::Tls13 {
                complete13(&mut c, 0x1301, 0x001d, usize::MAX);
            } else {
                complete12(&mut c, server12(), usize::MAX);
            }
            assert_eq!(c.authenticator().unwrap().names, [Some(lit.to_owned())]);
        }
        // Names that look like addresses but are not literals stay names.
        for host in ["1.2.3", "192.0.2.256", "a.b.c.d", "10.0.0.1.example"] {
            let h = hello_of(&client(build(Some(host), vec![]), 1).take_output());
            assert_eq!(sni(&h), Some(name_ext(host)), "{host}");
        }
        let h = hello_of(&client(build(None, vec![]), 1).take_output());
        assert_eq!(sni(&h), None);
        // ALPN only when protocols are listed.
        assert_eq!(ext_of(&h, 16), None);
        let h = hello_of(
            &client(build(None, vec![b"h2".to_vec(), b"http/1.1".to_vec()]), 1).take_output(),
        );
        assert_eq!(ext_of(&h, 16), Some(alpn_list(&[b"h2", b"http/1.1"])));
    }
    // The server's choice is reported, over either version.
    let cfg = ConfigBuilder {
        alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        ..named("rdp.test")
    }
    .build()
    .unwrap();
    let mut c = client(cfg.clone(), 2);
    let mut p = Peer13::new(&c.take_output(), 0x1301, 0x001d);
    let flight = p.flight(&[(16, alpn_list(&[b"h2"]))]);
    feed(&mut c, &flight, usize::MAX).unwrap();
    assert_eq!(c.alpn_protocol(), Some(b"h2".to_vec()));
    let mut c = client(cfg.clone(), 2);
    complete12_edit(&mut c, server12(), usize::MAX, |sh| {
        sh.exts
            .as_mut()
            .unwrap()
            .push((16, alpn_list(&[b"http/1.1"])));
    });
    assert_eq!(c.alpn_protocol(), Some(b"http/1.1".to_vec()));
    // No answer, no protocol; and an answer to an ALPN that was not offered is refused by the TLS 1.2 engine.
    let mut c = client(cfg, 2);
    complete12(&mut c, server12(), usize::MAX);
    assert_eq!(c.alpn_protocol(), None);
    let mut c = client(named("rdp.test").build().unwrap(), 2);
    let mut p = Peer12::new(server12());
    let flight = p.hello_flight_edit(&c.take_output(), |sh| {
        sh.exts.as_mut().unwrap().push((16, alpn_list(&[b"h2"])));
    });
    assert!(feed(&mut c, &flight, usize::MAX).is_err());
}

#[test]
fn random_source_failure_is_an_error() {
    let is_failure = |e: &Error| *e == Error::Invalid("random source failed");
    let cfg = named("rdp.test").build().unwrap();
    // Combined client: draws are the random, then one secret per configured group (3), then, on a TLS 1.2 server,
    // the ECDH secret. Every failure point ends the handshake; none yields a zero or repeated value on the wire.
    for n in 0..4 {
        match tlskit::tls::Client::new(cfg.clone(), rng_failing_at(5, n), FAuth::default()) {
            Err(e) => assert!(is_failure(&e), "{e:?}"),
            Ok(_) => panic!("draw {n} failed but the client was built"),
        }
    }
    let mut c =
        tlskit::tls::Client::new(cfg.clone(), rng_failing_at(5, 4), FAuth::default()).unwrap();
    let hello = c.take_output();
    let flight = Peer12::new(server12()).hello_flight(&hello);
    let e = feed(&mut c, &flight, usize::MAX).unwrap_err();
    assert!(is_failure(&e), "{e:?}");
    // Nothing of the failed flight was sent: only the fatal internal_error alert, unprotected.
    let out = c.take_output();
    assert_eq!(out, [21, 3, 3, 0, 2, 2, Alert::InternalError.to_u8()]);
    assert!(c.is_closed() && !c.is_established());
    assert!(c.handle_input(&[0]).is_err());
    assert!(c.send_application_data(b"x").is_err());
    assert!(c.take_output().is_empty());
    // The same source failing later than every need changes nothing; a TLS 1.3 server needs no later draw.
    let mut c =
        tlskit::tls::Client::new(cfg.clone(), rng_failing_at(5, 4), FAuth::default()).unwrap();
    let mut p = Peer13::new(&c.take_output(), 0x1301, 0x001d);
    let flight = p.flight(&[]);
    feed(&mut c, &flight, usize::MAX).unwrap();
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    let mut c = tlskit::tls::Client::new(cfg, rng_failing_at(5, 5), FAuth::default()).unwrap();
    complete12(&mut c, server12(), usize::MAX);
    // A TLS 1.2 client: the random, then the ECDH secret.
    let cfg12 = ConfigBuilder {
        ceiling: ProtocolVersion::Tls12,
        cipher_suites: vec![0xc02b],
        ..named("rdp.test")
    }
    .build()
    .unwrap();
    assert!(matches!(
        tlskit::tls::Client::new(cfg12.clone(), rng_failing_at(5, 0), FAuth::default()),
        Err(ref e) if is_failure(e)
    ));
    let mut c =
        tlskit::tls::Client::new(cfg12.clone(), rng_failing_at(5, 1), FAuth::default()).unwrap();
    let flight = Peer12::new(server12()).hello_flight(&c.take_output());
    assert!(is_failure(&feed(&mut c, &flight, 1).unwrap_err()));
    assert_eq!(
        c.take_output(),
        [21, 3, 3, 0, 2, 2, Alert::InternalError.to_u8()]
    );
}
