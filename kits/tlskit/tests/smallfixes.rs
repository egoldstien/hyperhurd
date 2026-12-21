//! The `smallfixes` rows of `ROADMAP.md`: (a) the TLS 1.2, DTLS 1.2 and legacy (TLS 1.0/1.1) clients keep the ALPN list
//! they offered and abort with `illegal_parameter` when the server answers a protocol that is not on it (RFC 9325
//! section 3.8, RFC 7301 section 3.1; RW3-3); (b) the TLS 1.2 `CertificateStatus` message (RFC 6066 section 8) in the
//! client and the server engines, and in DTLS 1.2, which shares them. Sources and mutations: `docs/notes/smallfixes.md`.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::items_after_statements,
    clippy::field_reassign_with_default
)]

mod common;
mod dtls_support;
mod facade_support;
mod tls12_support;

use dtls_support::{DtlsServer, NetConfig, Sim, dtls_config};
use tls12_support::{
    ECDSA256_SECRET, SERVER_HELLO_DONE, SERVER_KEY_EXCHANGE, Server, TestAuth, X25519, chain,
    encode_certificate, encode_sh, hs, random,
};
use tlskit::auth::{Authenticator, CertificateStatus, ProtocolVersion, ServerAuth, Verdict};
use tlskit::dtls::{self, Client as DtlsClient};
use tlskit::dtls_server::{Config as DtlsServerConfig, Server as DtlsServer12};
use tlskit::signer::EcdsaSigner;
use tlskit::tls12::{Client, Config, Event, Handshake, Output};
use tlskit::tls12_msg::{CipherSuite, NamedGroup};
use tlskit::tls12_server::{Credential, Server as TlsServer, ServerConfig};
use tlskit::{Alert, Error, p256};

const CERTIFICATE_STATUS: u8 = 22;
const ALPN: u16 = 16;
const STATUS_REQUEST: u16 = 5;
const OCSP: &[u8] = b"\x30\x03\x0a\x01\x00ocsp-response-bytes";

// ---------------------------------------------------------------------------------------------------- helpers

/// An Authenticator that verifies the way `TestAuth` does and records what it was asked about a certificate status.
#[derive(Default)]
struct Wrap {
    inner: TestAuth,
    seen: Vec<(ProtocolVersion, usize, u8, Vec<u8>, usize, Option<String>)>,
    reject: Option<Alert>,
    defer: bool,
}

impl Authenticator for Wrap {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.inner.authenticate_server(a)
    }
    fn on_certificate_status(&mut self, s: &CertificateStatus<'_>) -> Verdict {
        self.seen.push((
            s.version,
            s.entry,
            s.status_type,
            s.response.to_vec(),
            s.certificates.len(),
            s.server_name.map(str::to_owned),
        ));
        if self.defer {
            return Verdict::Defer;
        }
        self.reject.map_or(Verdict::Accept, Verdict::Reject)
    }
}

/// The `extension_data` of an ALPN extension naming `names`.
fn alpn_data(names: &[&[u8]]) -> Vec<u8> {
    let mut list = Vec::new();
    for n in names {
        list.push(u8::try_from(n.len()).unwrap());
        list.extend_from_slice(n);
    }
    let mut d = u16::try_from(list.len()).unwrap().to_be_bytes().to_vec();
    d.extend_from_slice(&list);
    d
}

/// The `extension_data` of extension `typ` in a ClientHello handshake message.
fn hello_ext(ch: &[u8], typ: u16) -> Option<Vec<u8>> {
    let body = &ch[4..];
    let mut i = 2 + 32;
    i += 1 + usize::from(body[i]);
    i += 2 + usize::from(u16::from_be_bytes([body[i], body[i + 1]]));
    i += 1 + usize::from(body[i]);
    let end = i + 2 + usize::from(u16::from_be_bytes([body[i], body[i + 1]]));
    i += 2;
    while i < end {
        let t = u16::from_be_bytes([body[i], body[i + 1]]);
        let l = usize::from(u16::from_be_bytes([body[i + 2], body[i + 3]]));
        if t == typ {
            return Some(body[i + 4..i + 4 + l].to_vec());
        }
        i += 4 + l;
    }
    None
}

fn cfg() -> Config {
    Config {
        server_name: Some("example.test".into()),
        cipher_suites: vec![CipherSuite(0xc02b)],
        groups: vec![NamedGroup(X25519)],
        ..Config::default()
    }
}

/// The body of a `CertificateStatus`: `ocsp(1)` and an `OCSPResponse<1..2^24-1>`.
fn status_body(resp: &[u8]) -> Vec<u8> {
    let mut b = vec![1];
    b.extend_from_slice(&u32::try_from(resp.len()).unwrap().to_be_bytes()[1..]);
    b.extend_from_slice(resp);
    b
}

/// Starts the client over `cfg` and delivers a scripted server flight (ServerHello with `sh_exts` added, Certificate,
/// `status` message(s) at the given position, ServerKeyExchange, ServerHelloDone) message by message; returns the
/// engine, the client hello, the first error and the outputs delivered so far.
fn scripted(
    cfg: Config,
    sh_exts: Vec<(u16, Vec<u8>)>,
    status: Option<(usize, Vec<u8>)>,
    auth: &mut Wrap,
) -> (Handshake, Vec<u8>, Option<Error>, Vec<Output>) {
    let (mut h, ch) = Handshake::new(cfg, random(7)).unwrap();
    let mut server = Server::new(0xc02b, X25519);
    server.read_client_hello(&ch);
    let mut sh = server.default_sh();
    sh.exts.as_mut().unwrap().extend(sh_exts);
    let mut parts = vec![
        encode_sh(&sh),
        encode_certificate(&chain()),
        server.default_ske(),
        hs(SERVER_HELLO_DONE, &[]),
    ];
    if let Some((at, body)) = status {
        parts.insert(at, hs(CERTIFICATE_STATUS, &body));
    }
    let mut outputs = Vec::new();
    for p in &parts {
        server.record(p);
        match h.handle_handshake(p, auth) {
            Ok(o) => outputs.extend(o),
            Err(e) => return (h, ch, Some(e), outputs),
        }
    }
    (h, ch, None, outputs)
}

// ---------------------------------------------------------------------------------------------------- ALPN

fn alpn_cfg() -> Config {
    Config {
        alpn: vec![b"http/1.1".to_vec(), b"h2".to_vec()],
        ..cfg()
    }
}

#[test]
fn the_tls12_client_offers_alpn_and_keeps_the_protocol_the_server_chose() {
    let mut auth = Wrap::default();
    let (h, ch, err, _) = scripted(
        alpn_cfg(),
        vec![(ALPN, alpn_data(&[b"h2"]))],
        None,
        &mut auth,
    );
    assert_eq!(
        hello_ext(&ch, ALPN),
        Some(alpn_data(&[b"http/1.1", b"h2"])),
        "the ClientHello lists the names in the order given"
    );
    assert!(err.is_none(), "{err:?}");
    assert_eq!(h.alpn_protocol(), Some(b"h2".to_vec()));
    // No ALPN configured: nothing in the hello.
    let (_, ch, _, _) = scripted(cfg(), vec![], None, &mut Wrap::default());
    assert_eq!(hello_ext(&ch, ALPN), None);
}

#[test]
fn a_tls12_alpn_answer_the_client_did_not_offer_is_illegal_parameter() {
    // RFC 9325 section 3.8: the server may select only from the client's list (ALPACA).
    for (answer, why) in [
        (alpn_data(&[b"smtp"]), "a protocol that was not offered"),
        (
            alpn_data(&[b"http/1.1", b"h2"]),
            "two names (RFC 7301 section 3.1: exactly one)",
        ),
        (alpn_data(&[b"http"]), "a prefix of an offered name"),
        (vec![0, 3, 2, b'h'], "a truncated name"),
        (vec![], "an empty extension"),
    ] {
        let mut auth = Wrap::default();
        let (mut h, _, err, _) = scripted(alpn_cfg(), vec![(ALPN, answer)], None, &mut auth);
        assert!(err.is_some(), "{why}: accepted");
        assert_eq!(h.take_alert(), Some(Alert::IllegalParameter), "{why}");
        assert!(h.alpn_protocol().is_none(), "{why}");
    }
}

#[test]
fn an_alpn_answer_to_a_hello_without_alpn_is_still_refused_by_the_tls12_client() {
    let mut auth = Wrap::default();
    let (mut h, _, err, _) = scripted(cfg(), vec![(ALPN, alpn_data(&[b"h2"]))], None, &mut auth);
    assert!(err.is_some());
    assert_eq!(h.take_alert(), Some(Alert::UnsupportedExtension));
}

#[test]
fn the_dtls12_client_offers_alpn_and_refuses_an_answer_it_did_not_offer() {
    let run = |answer: Option<&[u8]>| {
        let mut c = dtls_config(0xc02b, X25519, 1200);
        c.tls.alpn = vec![b"coap".to_vec(), b"h3".to_vec()];
        let client = dtls_support::client_with(c, 3);
        let mut server = DtlsServer::new(0xc02b, X25519);
        if let Some(a) = answer {
            server.extra_sh_exts.push((ALPN, alpn_data(&[a])));
        }
        let mut sim = Sim::new(client, server, NetConfig::default(), 9);
        sim.run_handshake();
        sim
    };
    let sim = run(Some(b"h3"));
    assert!(sim.client.is_established(), "{:?}", sim.client_error);
    assert_eq!(sim.client.alpn_protocol(), Some(b"h3".to_vec()));
    // The first ClientHello carries the extension.
    let hello = &sim.server.client_hellos[0].1;
    let data = alpn_data(&[b"coap", b"h3"]);
    let mut ext = ALPN.to_be_bytes().to_vec();
    ext.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    ext.extend_from_slice(&data);
    assert!(
        hello.windows(ext.len()).any(|w| w == ext.as_slice()),
        "ALPN extension in the DTLS ClientHello"
    );
    let sim = run(Some(b"smtp"));
    assert!(!sim.client.is_established());
    assert!(sim.client_error.is_some());
    assert!(sim.client.is_closed());
    // The server answers nothing: established, no protocol.
    let sim = run(None);
    assert!(sim.client.is_established());
    assert_eq!(sim.client.alpn_protocol(), None);
}

#[test]
fn the_legacy_client_refuses_an_alpn_answer_it_did_not_offer() {
    use tlskit::tls10::{Client as Legacy, Config as LegacyConfig, Offered};
    use tlskit::tls12_msg::{ClientHelloParams, encode_client_hello};
    let run = |answer: &[u8]| {
        let random32 = [1u8; 32];
        let hello = encode_client_hello(&ClientHelloParams {
            random: &random32,
            session_id: &[],
            suites: &[CipherSuite::ECDHE_RSA_AES_128_CBC_SHA],
            server_name: None,
            groups: &[NamedGroup::SECP256R1],
            signature_schemes: &[tlskit::auth::SignatureScheme::RSA_PKCS1_SHA256],
            offer_tls13: false,
            fallback_scsv: false,
        })
        .unwrap();
        let mut cfg = LegacyConfig::deprecated_opt_in();
        cfg.cipher_suites = vec![CipherSuite::ECDHE_RSA_AES_128_CBC_SHA];
        let mut c = Legacy::continue_after_client_hello(
            cfg,
            Offered {
                extended_master_secret: false,
                extensions: vec![ALPN],
                alpn: Some(alpn_data(&[b"http/1.1", b"h2"])),
            },
            random_legacy(2),
            Wrap::default(),
            &hello,
        )
        .unwrap();
        let _ = c.take_output();
        // A ServerHello (TLS 1.1) with an ALPN extension.
        let mut sh = vec![0x03, 0x02];
        sh.extend_from_slice(&[9u8; 32]);
        sh.push(0);
        sh.extend_from_slice(&0xc013u16.to_be_bytes());
        sh.push(0);
        let ext = {
            let mut e = ALPN.to_be_bytes().to_vec();
            e.extend_from_slice(&u16::try_from(answer.len()).unwrap().to_be_bytes());
            e.extend_from_slice(answer);
            e
        };
        sh.extend_from_slice(&u16::try_from(ext.len()).unwrap().to_be_bytes());
        sh.extend_from_slice(&ext);
        let mut m = vec![2u8, 0, 0, u8::try_from(sh.len()).unwrap()];
        m.extend_from_slice(&sh);
        let mut wire = vec![22, 3, 2];
        wire.extend_from_slice(&u16::try_from(m.len()).unwrap().to_be_bytes());
        wire.extend_from_slice(&m);
        let r = c.handle_input(&wire);
        let out = c.take_output();
        (r, out, c.server_extensions().to_vec())
    };
    let (r, _, kept) = run(&alpn_data(&[b"h2"]));
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(kept, vec![(ALPN, alpn_data(&[b"h2"]))]);
    for answer in [alpn_data(&[b"smtp"]), alpn_data(&[b"http/1.1", b"h2"])] {
        let (r, out, kept) = run(&answer);
        assert!(r.is_err());
        assert!(kept.is_empty());
        // The alert record: content type 21, level fatal, illegal_parameter.
        assert!(
            out.windows(2)
                .any(|w| w == [2, Alert::IllegalParameter.to_u8()])
                && out[0] == 21,
            "{out:?}"
        );
    }
}

fn random_legacy(seed: u64) -> Box<dyn tlskit::tls12::Random + Send> {
    random(seed)
}

// ---------------------------------------------------------------------------------------------------- CertificateStatus (client)

fn status_cfg() -> Config {
    Config {
        request_certificate_status: true,
        ..cfg()
    }
}

#[test]
fn the_client_asks_for_ocsp_only_when_configured() {
    let (_, ch, _, _) = scripted(status_cfg(), vec![], None, &mut Wrap::default());
    // RFC 6066 section 8: ocsp(1), an empty responder_id_list, empty request_extensions.
    assert_eq!(hello_ext(&ch, STATUS_REQUEST), Some(vec![1, 0, 0, 0, 0]));
    let (_, ch, _, _) = scripted(cfg(), vec![], None, &mut Wrap::default());
    assert_eq!(hello_ext(&ch, STATUS_REQUEST), None);
}

#[test]
fn a_certificate_status_after_the_certificate_reaches_the_authenticator() {
    let mut auth = Wrap::default();
    let (h, _, err, outputs) = scripted(
        status_cfg(),
        vec![(STATUS_REQUEST, vec![])],
        Some((2, status_body(OCSP))),
        &mut auth,
    );
    assert!(err.is_none(), "{err:?}");
    assert!(
        !outputs.is_empty(),
        "the client answered the ServerHelloDone"
    );
    assert_eq!(h.certificate_status(), Some(OCSP));
    assert_eq!(
        auth.seen,
        vec![(
            ProtocolVersion::Tls12,
            0,
            1,
            OCSP.to_vec(),
            chain().len(),
            Some("example.test".to_owned())
        )]
    );
}

#[test]
fn a_server_may_agree_to_status_request_and_send_no_certificate_status() {
    // RFC 6066 section 8: a server MAY choose not to send the message.
    let mut auth = Wrap::default();
    let (h, _, err, outputs) = scripted(
        status_cfg(),
        vec![(STATUS_REQUEST, vec![])],
        None,
        &mut auth,
    );
    assert!(err.is_none() && !outputs.is_empty());
    assert_eq!(h.certificate_status(), None);
    assert!(auth.seen.is_empty());
}

#[test]
fn an_unsatisfactory_ocsp_response_aborts_with_bad_certificate_status_response() {
    let mut auth = Wrap {
        reject: Some(Alert::BadCertificateStatusResponse),
        ..Wrap::default()
    };
    let (mut h, _, err, _) = scripted(
        status_cfg(),
        vec![(STATUS_REQUEST, vec![])],
        Some((2, status_body(OCSP))),
        &mut auth,
    );
    assert!(err.is_some());
    assert_eq!(h.take_alert(), Some(Alert::BadCertificateStatusResponse));
    assert_eq!(h.certificate_status(), None);
    // A deferred verdict is not available here: internal_error.
    let mut auth = Wrap {
        defer: true,
        ..Wrap::default()
    };
    let (mut h, _, err, _) = scripted(
        status_cfg(),
        vec![(STATUS_REQUEST, vec![])],
        Some((2, status_body(OCSP))),
        &mut auth,
    );
    assert!(err.is_some());
    assert_eq!(h.take_alert(), Some(Alert::InternalError));
}

#[test]
fn a_certificate_status_the_server_did_not_agree_to_send_is_unexpected_message() {
    // RFC 6066 section 8: a server MUST NOT send it without having sent the extension in the ServerHello.
    for (cfg, exts) in [(status_cfg(), vec![]), (cfg(), vec![])] {
        let mut auth = Wrap::default();
        let (mut h, _, err, _) = scripted(cfg, exts, Some((2, status_body(OCSP))), &mut auth);
        assert!(err.is_some());
        assert_eq!(h.take_alert(), Some(Alert::UnexpectedMessage));
        assert!(auth.seen.is_empty());
    }
}

#[test]
fn a_status_request_answer_to_a_hello_without_it_is_unsupported_extension() {
    let mut auth = Wrap::default();
    let (mut h, _, err, _) = scripted(cfg(), vec![(STATUS_REQUEST, vec![])], None, &mut auth);
    assert!(err.is_some());
    assert_eq!(h.take_alert(), Some(Alert::UnsupportedExtension));
}

#[test]
fn the_status_request_answer_must_be_empty() {
    let mut auth = Wrap::default();
    let (mut h, _, err, _) = scripted(
        status_cfg(),
        vec![(STATUS_REQUEST, vec![1])],
        None,
        &mut auth,
    );
    assert!(err.is_some());
    assert_eq!(h.take_alert(), Some(Alert::IllegalParameter));
}

#[test]
fn a_certificate_status_must_follow_the_certificate_immediately() {
    // After the ServerKeyExchange (position 3) it is out of order, and so is a second one.
    for at in [3usize, 4] {
        let mut auth = Wrap::default();
        let (mut h, _, err, _) = scripted(
            status_cfg(),
            vec![(STATUS_REQUEST, vec![])],
            Some((at, status_body(OCSP))),
            &mut auth,
        );
        assert!(err.is_some(), "position {at}");
        assert_eq!(
            h.take_alert(),
            Some(Alert::UnexpectedMessage),
            "position {at}"
        );
        assert!(auth.seen.is_empty());
    }
}

#[test]
fn a_malformed_certificate_status_is_a_decode_error() {
    let long_len = {
        let mut b = vec![1, 0, 0, 5];
        b.extend_from_slice(b"abc");
        b
    };
    for (body, why) in [
        (vec![2, 0, 0, 1, 0xaa], "status type other than ocsp"),
        (vec![1, 0, 0, 0], "empty response"),
        (long_len, "response longer than the message"),
        (
            {
                let mut b = status_body(OCSP);
                b.push(0);
                b
            },
            "trailing octet",
        ),
        (vec![], "empty message"),
    ] {
        let mut auth = Wrap::default();
        let (mut h, _, err, _) = scripted(
            status_cfg(),
            vec![(STATUS_REQUEST, vec![])],
            Some((2, body)),
            &mut auth,
        );
        assert!(err.is_some(), "{why}");
        assert_eq!(h.take_alert(), Some(Alert::DecodeError), "{why}");
        assert!(auth.seen.is_empty(), "{why}");
    }
}

// ---------------------------------------------------------------------------------------------------- the engines against each other

fn key() -> p256::SecretKey {
    p256::SecretKey::from_bytes(&ECDSA256_SECRET).unwrap()
}

fn server_cfg(ocsp: Option<&[u8]>) -> ServerConfig {
    let mut cred = Credential::ecdhe(chain(), Box::new(EcdsaSigner::p256(key())));
    if let Some(r) = ocsp {
        cred = cred.with_ocsp_response(r.to_vec());
    }
    let mut c = ServerConfig::new(vec![cred]);
    c.cipher_suites = vec![CipherSuite(0xc02b)];
    c.groups = vec![NamedGroup(X25519)];
    c
}

fn pump(c: &mut Client<Wrap>, s: &mut TlsServer) {
    for _ in 0..50 {
        let from_c = c.take_output();
        let from_s = s.take_output();
        if from_c.is_empty() && from_s.is_empty() {
            break;
        }
        let _ = s.handle_input(&from_c);
        let _ = c.handle_input(&from_s);
    }
}

fn events(c: &mut Client<Wrap>) -> Vec<Event> {
    let mut v = Vec::new();
    while let Some(e) = c.poll_event() {
        v.push(e);
    }
    v
}

#[test]
fn the_server_staples_to_a_client_that_asked_and_the_finished_messages_agree() {
    let mut client = Client::new(status_cfg(), random(3), Wrap::default()).unwrap();
    let mut server = TlsServer::new(server_cfg(Some(OCSP)), random(9)).unwrap();
    pump(&mut client, &mut server);
    assert!(client.is_established() && server.is_established());
    let ev = events(&mut client);
    let pos = ev
        .iter()
        .position(|e| matches!(e, Event::CertificateStatus { .. }))
        .expect("CertificateStatus event");
    assert_eq!(
        ev[pos],
        Event::CertificateStatus {
            entry: 0,
            response: OCSP.to_vec()
        }
    );
    assert!(
        matches!(ev[pos + 1], Event::HandshakeComplete),
        "before the handshake completes: {ev:?}"
    );
    assert_eq!(client.authenticator().seen.len(), 1);
    assert_eq!(client.authenticator().seen[0].3, OCSP);
}

#[test]
fn the_server_does_not_staple_unasked_or_without_a_response() {
    // The client did not ask: the credential's response is not sent and the extension is not answered.
    let mut client = Client::new(cfg(), random(3), Wrap::default()).unwrap();
    let mut server = TlsServer::new(server_cfg(Some(OCSP)), random(9)).unwrap();
    pump(&mut client, &mut server);
    assert!(client.is_established());
    assert!(
        !events(&mut client)
            .iter()
            .any(|e| matches!(e, Event::CertificateStatus { .. }))
    );
    assert!(client.authenticator().seen.is_empty());
    // The client asked and the credential holds no response: not answered, and the handshake still completes.
    let mut client = Client::new(status_cfg(), random(3), Wrap::default()).unwrap();
    let mut server = TlsServer::new(server_cfg(None), random(9)).unwrap();
    pump(&mut client, &mut server);
    assert!(client.is_established());
    assert!(
        !events(&mut client)
            .iter()
            .any(|e| matches!(e, Event::CertificateStatus { .. }))
    );
    // An empty response is not sent (the OCSPResponse vector is 1..2^24-1).
    let mut client = Client::new(status_cfg(), random(3), Wrap::default()).unwrap();
    let mut server = TlsServer::new(server_cfg(Some(b"")), random(9)).unwrap();
    pump(&mut client, &mut server);
    assert!(client.is_established());
    assert!(client.authenticator().seen.is_empty());
}

#[test]
fn the_server_reads_a_status_request_with_responder_ids_and_extensions() {
    // RFC 6066 section 8: `responder_id_list<0..2^16-1>` of `ResponderID<1..2^16-1>` and `request_extensions`: the
    // server reads and ignores them. Build the hello of the client and replace the extension data.
    let (_, mut ch) = Handshake::new(status_cfg(), random(3)).unwrap();
    let old = [1u8, 0, 0, 0, 0];
    let pos = ch
        .windows(9)
        .position(|w| w == [0, 5, 0, 5, 1, 0, 0, 0, 0])
        .expect("status_request");
    let new_data = [1u8, 0, 4, 0, 2, 0xaa, 0xbb, 0, 2, 0xcc, 0xdd];
    let mut new = vec![0, 5, 0, u8::try_from(new_data.len()).unwrap()];
    new.extend_from_slice(&new_data);
    let grow = new_data.len() - old.len();
    ch.splice(pos..pos + 9, new);
    // Fix the handshake length (3 octets at 1..4) and the extension block length (which precedes the first extension).
    let hl = u32::from_be_bytes([0, ch[1], ch[2], ch[3]]) + u32::try_from(grow).unwrap();
    ch[1..4].copy_from_slice(&hl.to_be_bytes()[1..]);
    let body = &ch[4..];
    let mut i = 2 + 32;
    i += 1 + usize::from(body[i]);
    i += 2 + usize::from(u16::from_be_bytes([body[i], body[i + 1]]));
    i += 1 + usize::from(body[i]);
    let el = u16::from_be_bytes([body[i], body[i + 1]]) + u16::try_from(grow).unwrap();
    ch[4 + i..4 + i + 2].copy_from_slice(&el.to_be_bytes());
    let mut server =
        tlskit::tls12_server::ServerHandshake::new(server_cfg(Some(OCSP)), random(9)).unwrap();
    let out = server.handle_handshake(&ch).unwrap();
    let types: Vec<u8> = out
        .iter()
        .filter_map(|o| match o {
            Output::Handshake(m) => Some(m[0]),
            _ => None,
        })
        .collect();
    assert_eq!(
        types,
        vec![
            2,
            11,
            CERTIFICATE_STATUS,
            SERVER_KEY_EXCHANGE,
            SERVER_HELLO_DONE
        ]
    );
}

#[test]
fn the_server_refuses_a_malformed_status_request() {
    let (_, mut ch) = Handshake::new(status_cfg(), random(3)).unwrap();
    let pos = ch
        .windows(9)
        .position(|w| w == [0, 5, 0, 5, 1, 0, 0, 0, 0])
        .unwrap();
    // The request_extensions vector claims more than the extension holds: same length, bad inner length.
    ch[pos + 8] = 9;
    let mut server =
        tlskit::tls12_server::ServerHandshake::new(server_cfg(Some(OCSP)), random(9)).unwrap();
    assert!(server.handle_handshake(&ch).is_err());
    assert_eq!(server.take_alert(), Some(Alert::DecodeError));
}

#[test]
fn dtls12_staples_through_the_same_messages() {
    let mut cc = dtls::Config::default();
    cc.tls = status_cfg();
    let mut c = DtlsClient::new(cc, random(5), Wrap::default(), 0).unwrap();
    let sc = DtlsServerConfig::new(
        server_cfg(Some(OCSP)),
        b"198.51.100.7:50123".to_vec(),
        [0x5a; 32],
    );
    let mut s = DtlsServer12::new(sc, random(6)).unwrap();
    for step in 0..60u64 {
        let now = step * 10;
        let mut moved = false;
        while let Some(d) = c.poll_transmit() {
            moved = true;
            s.handle_datagram(now, &d).unwrap();
        }
        while let Some(d) = s.poll_transmit() {
            moved = true;
            c.handle_datagram(now, &d).unwrap();
        }
        if !moved {
            break;
        }
    }
    assert!(c.is_established() && s.is_established());
    assert_eq!(c.certificate_status(), Some(OCSP));
    assert_eq!(c.authenticator().seen.len(), 1);
    assert_eq!(c.authenticator().seen[0].0, ProtocolVersion::Tls12);
}

// ---------------------------------------------------------------------------------------------------- the combined client

#[test]
fn the_combined_client_checks_the_alpn_answer_of_a_tls12_server() {
    use facade_support::{Peer12, client, complete12_edit, feed, named, server12};
    let mk = || {
        let mut b = named("example.test");
        b.alpn = vec![b"http/1.1".to_vec(), b"h2".to_vec()];
        b.build().unwrap()
    };
    // An offered protocol is kept.
    let mut c = client(mk(), 21);
    complete12_edit(&mut c, server12(), 4096, |sh| {
        sh.exts.as_mut().unwrap().push((ALPN, alpn_data(&[b"h2"])));
    });
    assert_eq!(c.alpn_protocol(), Some(b"h2".to_vec()));
    // One that was not offered ends the handshake with illegal_parameter.
    let mut c = client(mk(), 22);
    let mut p = Peer12::new(server12());
    let flight = p.hello_flight_edit(&c.take_output(), |sh| {
        sh.exts
            .as_mut()
            .unwrap()
            .push((ALPN, alpn_data(&[b"smtp"])));
    });
    assert!(feed(&mut c, &flight, 4096).is_err());
    let alerts = facade_support::plain_records(&c.take_output());
    assert!(
        alerts
            .iter()
            .any(|(t, b)| *t == 21 && b[..] == [2, Alert::IllegalParameter.to_u8()]),
        "{alerts:?}"
    );
}

#[test]
fn the_combined_client_reports_a_tls12_certificate_status() {
    use facade_support::{Peer12, client, feed, hello_message, named, server12};
    use tlskit::tls::Event as FEvent;
    let mk = |ask: bool| {
        let mut b = named("example.test");
        b.request_certificate_status = ask;
        b.build().unwrap()
    };
    let flight = |c: &mut tlskit::tls::Client<facade_support::FAuth>| {
        let out = c.take_output();
        let ch = hello_message(&out);
        let asked = hello_ext(&ch, STATUS_REQUEST);
        let mut p = Peer12::new(server12());
        p.server.read_client_hello(&ch);
        let mut parts = p.server.hello_parts();
        let mut sh = p.server.default_sh();
        sh.exts.as_mut().unwrap().push((STATUS_REQUEST, vec![]));
        parts[0] = encode_sh(&sh);
        parts.insert(2, hs(CERTIFICATE_STATUS, &status_body(OCSP)));
        for m in &parts {
            p.server.record(m);
        }
        let wire = p.records(&parts);
        (p, wire, asked)
    };
    let mut c = client(mk(true), 31);
    let (mut p, wire, asked) = flight(&mut c);
    assert_eq!(asked, Some(vec![1, 0, 0, 0, 0]));
    feed(&mut c, &wire, 4096).unwrap();
    let (wire, _) = p.second_flight(c.take_output());
    feed(&mut c, &wire, 4096).unwrap();
    assert_eq!(
        c.poll_event(),
        Some(FEvent::CertificateStatus {
            entry: 0,
            response: OCSP.to_vec()
        })
    );
    assert_eq!(c.poll_event(), Some(FEvent::HandshakeComplete));
    // Not asked: the same flight is refused (the extension answer was not solicited).
    let mut c = client(mk(false), 32);
    let (_, wire, asked) = flight(&mut c);
    assert_eq!(asked, None);
    assert!(feed(&mut c, &wire, 4096).is_err());
}
