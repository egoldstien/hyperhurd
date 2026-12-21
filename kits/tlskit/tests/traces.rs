//! The RFC 8448 traces, byte for byte: the TLS 1.3 client engine is driven with the private inputs and the fixed
//! randomness of the trace and the server messages of the trace, and everything it emits and derives is compared with
//! the RFC: the handshake messages it sends, every secret, key and IV, and (with the crate's own AES-GCM and a
//! test-side record frame) the ciphertext of the client's encrypted record. The record layer itself belongs to the
//! `record` module; the framing here is the five-octet header and the inner content type of RFC 9846 section 5.2.
#![allow(clippy::doc_markdown)]

mod common;
#[path = "common/rfc8448_resumption.rs"]
mod rfc8448_resumption;

use common::rfc8448_trace::{Block, COMPAT, HRR, SIMPLE};
use common::{TestHasher, sha256, unhex};
use tlskit::aead::Aead;
use tlskit::auth::{Authenticator, ServerAuth, SignatureScheme, Verdict};
use tlskit::gcm::Aes128Gcm;
use tlskit::rsa::{HashAlg, RsaPublicKey};
use tlskit::tls13::{
    Action, CipherSuite, Client, ClientExtension, ClientInputs, Config, Event, Handshake, Level,
    NamedGroup, TrafficKeys,
};

fn nth<'a>(t: &'a [Block], role: &str, prefix: &str, n: usize) -> &'a Block {
    t.iter()
        .filter(|b| b.role == role && b.desc.starts_with(prefix))
        .nth(n)
        .unwrap_or_else(|| panic!("no block {role} {prefix} #{n}"))
}

fn field(b: &Block, name: &str) -> Vec<u8> {
    let (_, h) = b
        .fields
        .iter()
        .find(|(n, _)| *n == name)
        .unwrap_or_else(|| panic!("no field {name} in {}", b.desc));
    unhex(h)
}

fn val(t: &[Block], role: &str, prefix: &str, n: usize, name: &str) -> Vec<u8> {
    field(nth(t, role, prefix, n), name)
}

/// The last block with this role and description prefix.
fn last(t: &[Block], role: &str, prefix: &str, name: &str) -> Vec<u8> {
    let b = t
        .iter()
        .rfind(|b| b.role == role && b.desc.starts_with(prefix))
        .expect("block");
    field(b, name)
}

/// The authenticator of the trace tests: checks the RSA-PSS signature with the `rsa` module (the key of the
/// certificate in the RFC 8448 server flight) and records what it was given.
struct TraceAuth {
    verified: bool,
    chain: Vec<Vec<u8>>,
    content: Vec<u8>,
    scheme: u16,
    name: Option<String>,
}

impl Authenticator for TraceAuth {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.chain = a.certificates.iter().map(|c| c.to_vec()).collect();
        self.content = a.signed_content.to_vec();
        self.scheme = a.scheme.0;
        self.name = a.server_name.map(str::to_owned);
        assert_eq!(a.scheme, SignatureScheme::RSA_PSS_RSAE_SHA256);
        let n = unhex(common::rfc8448::RFC8448_0_N);
        let key = RsaPublicKey::from_be_bytes(&n, &common::rfc8448::RFC8448_0_E.to_be_bytes())
            .expect("key");
        let d = sha256(a.signed_content);
        match key.verify_pss(
            &TestHasher,
            HashAlg::Sha256,
            HashAlg::Sha256,
            32,
            &d,
            a.signature,
        ) {
            Ok(()) => {
                self.verified = true;
                Verdict::Accept
            }
            Err(_) => Verdict::Reject(tlskit::Alert::DecryptError),
        }
    }
}

fn auth() -> TraceAuth {
    TraceAuth {
        verified: false,
        chain: Vec::new(),
        content: Vec::new(),
        scheme: 0,
        name: None,
    }
}

const GROUPS: &[u16] = &[
    0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104,
];
/// The `signature_algorithms` of the RFC 8448 ClientHello, DSA values included (RFC 8448 errata 5720 says they
/// should not be there; the trace as published has them, and so the byte-for-byte comparison needs them).
const TRACE_SIGALGS: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0203, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201, 0x0402,
    0x0502, 0x0602, 0x0202,
];

fn trace_config(session_ticket: bool, hrr: bool, compat: bool) -> Config {
    let mut ext = vec![
        ClientExtension::ServerName,
        ClientExtension::Raw {
            typ: 65281,
            data: vec![0],
        },
        ClientExtension::SupportedGroups,
    ];
    if session_ticket {
        ext.push(ClientExtension::Raw {
            typ: 35,
            data: vec![],
        });
    }
    ext.push(ClientExtension::KeyShare);
    ext.push(ClientExtension::SupportedVersions);
    // The published list has DSA pairs in it, which `Config::signature_algorithms` refuses (RFC 9846 4.3.3), so the
    // extension goes out as raw octets; the Config list below is the part of it the engine may use.
    let mut sigalgs = vec![];
    sigalgs.extend_from_slice(
        &u16::try_from(TRACE_SIGALGS.len() * 2)
            .unwrap()
            .to_be_bytes(),
    );
    for s in TRACE_SIGALGS {
        sigalgs.extend_from_slice(&s.to_be_bytes());
    }
    ext.push(ClientExtension::Raw {
        typ: 13,
        data: sigalgs,
    });
    ext.push(ClientExtension::Cookie);
    ext.push(ClientExtension::PskKeyExchangeModes(vec![1]));
    ext.push(ClientExtension::Raw {
        typ: 28,
        data: vec![0x40, 0x01],
    });
    if hrr {
        ext.push(ClientExtension::PaddingAfterRetry(512));
    }
    Config {
        server_name: Some("server".into()),
        cipher_suites: vec![
            CipherSuite::AES_128_GCM_SHA256,
            CipherSuite::CHACHA20_POLY1305_SHA256,
            CipherSuite::AES_256_GCM_SHA384,
        ],
        supported_groups: if hrr {
            GROUPS[..3].to_vec()
        } else {
            GROUPS.to_vec()
        },
        key_share_groups: vec![NamedGroup::X25519],
        signature_algorithms: TRACE_SIGALGS
            .iter()
            .copied()
            .filter(|s| ![0x0402, 0x0502, 0x0602, 0x0202, 0x0203].contains(s))
            .collect(),
        extensions: ext,
        compatibility_mode: compat,
        ..Config::default()
    }
}

fn arr32(v: &[u8]) -> [u8; 32] {
    v.try_into().unwrap()
}

fn inputs(t: &[Block], ch: &[u8], compat: bool, p256: bool) -> ClientInputs {
    // ClientHello: type, length (3), version (2), then the random.
    let random = arr32(&ch[6..38]);
    let sid = if compat {
        ch[39..71].to_vec()
    } else {
        Vec::new()
    };
    ClientInputs {
        random,
        legacy_session_id: sid,
        x25519_secret: Some(arr32(&val(
            t,
            "client",
            "create an ephemeral x25519",
            0,
            "private key",
        ))),
        p256_secret: p256.then(|| {
            arr32(&val(
                t,
                "client",
                "create an ephemeral P-256",
                0,
                "private key",
            ))
        }),
        p384_secret: None,
    }
}

fn sent(h: &mut Handshake<TraceAuth>) -> (Level, Vec<u8>) {
    match h.poll() {
        Some(Action::SendHandshake { level, message }) => (level, message),
        other => panic!("expected a handshake message, got {other:?}"),
    }
}

fn keys_of(a: Option<Action>, write: bool, level: Level) -> TrafficKeys {
    match a {
        Some(Action::SetWriteKeys { level: l, keys }) if write && l == level => keys,
        Some(Action::SetReadKeys { level: l, keys }) if !write && l == level => keys,
        other => panic!("expected keys at {level:?} (write {write}), got {other:?}"),
    }
}

fn check_keys(k: &TrafficKeys, t: &[Block], secret: &[u8], keyblock: (&str, &str, usize)) {
    assert_eq!(k.suite, CipherSuite::AES_128_GCM_SHA256);
    assert_eq!(k.secret.as_bytes(), secret);
    let (role, prefix, n) = keyblock;
    assert_eq!(k.key.as_bytes(), val(t, role, prefix, n, "key expanded"));
    assert_eq!(k.iv.as_slice(), val(t, role, prefix, n, "iv expanded"));
}

/// Seals `msg` as the TLSInnerPlaintext of a handshake record with the given key and IV (sequence number 0) and
/// returns the five-octet header followed by the ciphertext, as RFC 9846 section 5.2 lays it out.
fn seal_record(key: &[u8], iv: &[u8], inner_type: u8, msg: &[u8]) -> Vec<u8> {
    let mut buf = msg.to_vec();
    buf.push(inner_type);
    buf.extend_from_slice(&[0u8; 16]);
    let len = u16::try_from(buf.len()).unwrap();
    let mut aad = vec![0x17, 0x03, 0x03];
    aad.extend_from_slice(&len.to_be_bytes());
    Aes128Gcm::new(key)
        .unwrap()
        .seal(iv, &aad, &mut buf)
        .unwrap();
    aad.extend_from_slice(&buf);
    aad
}

/// Runs the part of a trace from the ServerHello on and compares everything. `transcript_prefix` is what the
/// transcript holds before the ServerHello.
#[allow(clippy::too_many_lines)]
fn run_server_flight(
    t: &[Block],
    h: &mut Handshake<TraceAuth>,
    sh_n: usize,
    transcript_prefix: &[u8],
    compat: bool,
) {
    let sh = val(t, "server", "construct a ServerHello", sh_n, "ServerHello");
    let ee = val(
        t,
        "server",
        "construct an EncryptedExtensions",
        0,
        "EncryptedExtensions",
    );
    let cert = val(t, "server", "construct a Certificate", 0, "Certificate");
    let cv = val(
        t,
        "server",
        "construct a CertificateVerify",
        0,
        "CertificateVerify",
    );
    let sfin = val(t, "server", "construct a Finished", 0, "Finished");
    let cfin = val(t, "client", "construct a Finished", 0, "Finished");

    h.handle_message(&sh).expect("ServerHello");
    let s = h.secrets();
    assert_eq!(
        s.early_secret().unwrap(),
        val(t, "server", "extract secret \"early\"", 0, "secret")
    );
    assert_eq!(
        s.handshake_secret().unwrap(),
        val(t, "server", "extract secret \"handshake\"", 0, "secret")
    );
    assert_eq!(
        s.master_secret().unwrap(),
        val(t, "server", "extract secret \"master\"", 0, "secret")
    );
    let c_hs = val(
        t,
        "server",
        "derive secret \"tls13 c hs traffic\"",
        0,
        "expanded",
    );
    let s_hs = val(
        t,
        "server",
        "derive secret \"tls13 s hs traffic\"",
        0,
        "expanded",
    );
    assert_eq!(s.client_handshake_traffic_secret().unwrap(), c_hs);
    assert_eq!(s.server_handshake_traffic_secret().unwrap(), s_hs);
    // The transcript hash in the trace is SHA-256 over ClientHello...ServerHello as sent and received.
    let th_sh = sha256(&[transcript_prefix, &sh].concat());
    assert_eq!(
        th_sh,
        val(
            t,
            "server",
            "derive secret \"tls13 c hs traffic\"",
            0,
            "hash"
        )
    );
    let read = keys_of(h.poll(), false, Level::Handshake);
    check_keys(
        &read,
        t,
        &s_hs,
        ("server", "derive write traffic keys for handshake data", 0),
    );
    let write = keys_of(h.poll(), true, Level::Handshake);
    check_keys(
        &write,
        t,
        &c_hs,
        ("server", "derive read traffic keys for handshake data", 0),
    );
    assert!(h.poll().is_none());

    h.handle_message(&ee).expect("EncryptedExtensions");
    assert!(h.poll().is_none());
    h.handle_message(&cert).expect("Certificate");
    h.handle_message(&cv).expect("CertificateVerify");
    // The CertificateVerify content the authenticator was handed: 64 spaces, the context string, a zero octet and
    // the transcript hash through the Certificate message.
    let th_cert = sha256(&[transcript_prefix, &sh, &ee, &cert].concat());
    let mut content = vec![0x20u8; 64];
    content.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    content.push(0);
    content.extend_from_slice(&th_cert);
    assert_eq!(h.authenticator().content, content);
    assert!(h.authenticator().verified);
    assert_eq!(h.authenticator().scheme, 0x0804);
    assert_eq!(h.authenticator().name.as_deref(), Some("server"));
    assert_eq!(h.authenticator().chain.len(), 1);
    // The chain is the certificate_data of the single entry of the Certificate message, unparsed.
    // (4 header, 1 context, 3 list length, 3 entry length, the certificate, 2 for the empty entry extensions.)
    assert!(cert[11..cert.len() - 2] == h.authenticator().chain[0][..]);
    assert!(h.poll().is_none());

    h.handle_message(&sfin).expect("server Finished");
    let th_server_fin = sha256(&[transcript_prefix, &sh, &ee, &cert, &cv, &sfin].concat());
    assert_eq!(
        th_server_fin,
        val(
            t,
            "server",
            "derive secret \"tls13 c ap traffic\"",
            0,
            "hash"
        )
    );
    let s = h.secrets();
    let c_ap = val(
        t,
        "server",
        "derive secret \"tls13 c ap traffic\"",
        0,
        "expanded",
    );
    let s_ap = val(
        t,
        "server",
        "derive secret \"tls13 s ap traffic\"",
        0,
        "expanded",
    );
    assert_eq!(s.client_application_traffic_secret().unwrap(), c_ap);
    assert_eq!(s.server_application_traffic_secret().unwrap(), s_ap);
    assert_eq!(
        s.exporter_secret().unwrap(),
        val(
            t,
            "server",
            "derive secret \"tls13 exp master\"",
            0,
            "expanded"
        )
    );
    assert_eq!(
        s.resumption_secret().unwrap(),
        val(
            t,
            "client",
            "derive secret \"tls13 res master\"",
            0,
            "expanded"
        )
    );
    // Actions: read keys for the application, (compat: the dummy ChangeCipherSpec), the Finished, write keys.
    let read_app = keys_of(h.poll(), false, Level::Application);
    check_keys(
        &read_app,
        t,
        &s_ap,
        (
            "server",
            "derive write traffic keys for application data",
            0,
        ),
    );
    if compat {
        assert!(matches!(h.poll(), Some(Action::SendChangeCipherSpec)));
    }
    let (level, fin) = sent(h);
    assert_eq!(level, Level::Handshake);
    assert_eq!(fin, cfin);
    let write_app = keys_of(h.poll(), true, Level::Application);
    check_keys(
        &write_app,
        t,
        &c_ap,
        (
            "client",
            "derive write traffic keys for application data",
            0,
        ),
    );
    assert!(matches!(h.poll(), Some(Action::Complete)));
    assert!(h.poll().is_none());
    assert!(h.is_connected());
    // The client's encrypted record in the trace: the Finished under the client handshake write keys.
    let record = last(t, "client", "send handshake record", "complete record");
    assert_eq!(
        seal_record(write.key.as_bytes(), &write.iv, 0x16, &fin),
        record
    );
}

fn ch_record(msg: &[u8], version: u8) -> Vec<u8> {
    let mut r = vec![0x16, 0x03, version];
    r.extend_from_slice(&u16::try_from(msg.len()).unwrap().to_be_bytes());
    r.extend_from_slice(msg);
    r
}

#[test]
fn rfc8448_simple_1rtt_byte_for_byte() {
    let t = SIMPLE;
    let ch = val(t, "client", "construct a ClientHello", 0, "ClientHello");
    let mut h = Handshake::new(
        trace_config(true, false, false),
        inputs(t, &ch, false, false),
        auth(),
    )
    .expect("new");
    let (level, sent_ch) = sent(&mut h);
    assert_eq!(level, Level::Initial);
    assert_eq!(sent_ch, ch);
    assert_eq!(
        ch_record(&sent_ch, 1),
        val(t, "client", "send handshake record", 0, "complete record")
    );
    assert!(h.poll().is_none());
    run_server_flight(t, &mut h, 0, &ch, false);

    // The NewSessionTicket of the trace is accepted after the handshake and ignored (psk_key_exchange_modes was
    // offered, no resumption is enabled).
    let nst = val(
        t,
        "server",
        "construct a NewSessionTicket",
        0,
        "NewSessionTicket",
    );
    h.handle_message(&nst).expect("NewSessionTicket");
    assert!(h.poll().is_none());
    assert!(h.is_connected());
}

#[test]
fn rfc8448_hello_retry_request_byte_for_byte() {
    let t = HRR;
    let ch1 = val(t, "client", "construct a ClientHello", 0, "ClientHello");
    let hrr = val(t, "server", "construct a ServerHello", 0, "ServerHello");
    let ch2 = val(t, "client", "construct a ClientHello", 1, "ClientHello");
    let mut h = Handshake::new(
        trace_config(false, true, false),
        inputs(t, &ch1, false, true),
        auth(),
    )
    .expect("new");
    let (_, sent1) = sent(&mut h);
    assert_eq!(sent1, ch1);
    h.handle_message(&hrr).expect("HelloRetryRequest");
    let (level, sent2) = sent(&mut h);
    assert_eq!(level, Level::Initial);
    assert_eq!(sent2, ch2);
    assert_eq!(sent2.len(), 512);
    assert!(h.poll().is_none());
    // Transcript-Hash(ClientHello1, HelloRetryRequest, ...) replaces ClientHello1 with message_hash (section 4.1).
    let mut prefix = vec![254, 0, 0, 32];
    prefix.extend_from_slice(&sha256(&ch1));
    prefix.extend_from_slice(&hrr);
    prefix.extend_from_slice(&ch2);
    run_server_flight(t, &mut h, 1, &prefix, false);
}

#[test]
fn rfc8448_compatibility_mode_byte_for_byte() {
    let t = COMPAT;
    let ch = val(t, "client", "construct a ClientHello", 0, "ClientHello");
    let mut h = Handshake::new(
        trace_config(false, false, true),
        inputs(t, &ch, true, false),
        auth(),
    )
    .expect("new");
    let (_, sent_ch) = sent(&mut h);
    assert_eq!(sent_ch, ch);
    assert_eq!(sent_ch[39..71], ch[39..71]);
    // The server's dummy ChangeCipherSpec is a record, not a message: nothing for the engine to see. The client's
    // own is requested just before its encrypted flight, and its record is the trace's.
    let ccs = val(
        t,
        "client",
        "send change_cipher_spec record",
        0,
        "complete record",
    );
    assert_eq!(ccs, [0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    run_server_flight(t, &mut h, 0, &ch, true);
}

/// Drives the `Client` (engine plus the `record` module) with the records of a trace, split into `chunk` octets,
/// and compares every octet it writes with the RFC: ClientHello records, the compatibility ChangeCipherSpec, the
/// encrypted Finished record, a 50-octet application data record, the closing alert record; and what it delivers.
#[allow(clippy::too_many_lines)]
fn run_records(t: &[Block], cfg: Config, hrr: bool, compat: bool, p256: bool, chunk: usize) {
    use tlskit::tls13::{Client, Event};
    let ch = val(t, "client", "construct a ClientHello", 0, "ClientHello");
    let mut c = Client::new(cfg, inputs(t, &ch, compat, p256), auth()).expect("new");
    let recs = |role: &str, prefix: &str, name: &str| -> Vec<Vec<u8>> {
        t.iter()
            .filter(|b| b.role == role && b.desc.starts_with(prefix))
            .map(|b| field(b, name))
            .collect()
    };
    let client_hs = recs("client", "send handshake record", "complete record");
    let server_hs = recs("server", "send handshake record", "complete record");
    let feed = |c: &mut Client<TraceAuth>, bytes: &[u8]| {
        for part in bytes.chunks(chunk) {
            c.handle_input(part).expect("input");
        }
    };
    assert_eq!(c.take_output(), client_hs[0], "first ClientHello record");
    let mut next_server = 0;
    let mut next_client = 1;
    if hrr {
        feed(&mut c, &server_hs[0]);
        next_server = 1;
        assert_eq!(c.take_output(), client_hs[1], "second ClientHello record");
        next_client = 2;
    }
    feed(&mut c, &server_hs[next_server]);
    assert_eq!(c.take_output(), Vec::<u8>::new());
    if compat {
        feed(
            &mut c,
            &recs(
                "server",
                "send change_cipher_spec record",
                "complete record",
            )[0],
        );
        assert_eq!(c.take_output(), Vec::<u8>::new());
    }
    assert!(c.poll_event().is_none());
    feed(&mut c, &server_hs[next_server + 1]);
    let mut expect = Vec::new();
    if compat {
        expect.extend(
            recs(
                "client",
                "send change_cipher_spec record",
                "complete record",
            )[0]
            .clone(),
        );
    }
    expect.extend_from_slice(&client_hs[next_client]);
    assert_eq!(c.take_output(), expect, "client flight");
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    assert!(c.is_connected());
    // A NewSessionTicket record, when the trace has one, is accepted silently.
    if server_hs.len() > next_server + 2 {
        feed(&mut c, &server_hs[next_server + 2]);
        assert!(c.poll_event().is_none());
        assert_eq!(c.take_output(), Vec::<u8>::new());
    }
    // Application data both ways: the 50-octet records of the trace.
    let has_data = t
        .iter()
        .any(|b| b.desc.starts_with("send application_data record"));
    if has_data {
        let cdata = val(t, "client", "send application_data record", 0, "payload");
        c.send_application_data(&cdata).unwrap();
        assert_eq!(
            c.take_output(),
            val(
                t,
                "client",
                "send application_data record",
                0,
                "complete record"
            )
        );
        feed(
            &mut c,
            &val(
                t,
                "server",
                "send application_data record",
                0,
                "complete record",
            ),
        );
        assert_eq!(
            c.poll_event(),
            Some(Event::ApplicationData(val(
                t,
                "server",
                "send application_data record",
                0,
                "payload"
            )))
        );
    }
    // Closure: our close_notify record, the peer's.
    c.close();
    assert_eq!(
        c.take_output(),
        val(t, "client", "send alert record", 0, "complete record")
    );
    feed(
        &mut c,
        &val(t, "server", "send alert record", 0, "complete record"),
    );
    assert_eq!(c.poll_event(), Some(Event::PeerClosed));
    assert!(c.send_application_data(b"x").is_err());
}

#[test]
fn rfc8448_records_through_the_client_byte_for_byte() {
    for chunk in [usize::MAX, 7, 1] {
        run_records(
            SIMPLE,
            trace_config(true, false, false),
            false,
            false,
            false,
            chunk,
        );
        run_records(
            HRR,
            trace_config(false, true, false),
            true,
            false,
            true,
            chunk,
        );
        run_records(
            COMPAT,
            trace_config(false, false, true),
            false,
            true,
            false,
            chunk,
        );
    }
}

/// `HKDF`/`HMAC` chain of the PSK binder written out from RFC 9846 sections 4.3.11.2, 4.5.3 and 7.1 (not `resume`).
fn ref_binder(psk: &[u8], truncated: &[u8]) -> Vec<u8> {
    use tlskit::sha2::Sha256;
    let early = tlskit::hkdf::extract::<Sha256>(&[0u8; 32], psk);
    let mut bk = [0u8; 32];
    tlskit::hkdf::expand_label::<Sha256>(early.as_bytes(), b"res binder", &sha256(b""), &mut bk)
        .unwrap();
    let mut fk = [0u8; 32];
    tlskit::hkdf::expand_label::<Sha256>(&bk, b"finished", b"", &mut fk).unwrap();
    tlskit::hmac::Hmac::<Sha256>::mac(&fk, &sha256(truncated))
        .as_bytes()
        .to_vec()
}

/// RFC 8448 section 4, the resumed handshake **with 0-RTT**, replayed byte for byte through the record-layer client:
/// the 512-octet ClientHello with `early_data` and the binder of the trace (the binder also equals an independent
/// chain with the `res binder` label), the early traffic and exporter secrets, the 28-octet early data record, the
/// server's flight accepted (`early_data` in EncryptedExtensions, selected identity 0), then the client's
/// EndOfEarlyData record under the early keys and its Finished under the handshake keys (the Finished covers the
/// EndOfEarlyData), the resumption secret over the transcript that includes it, and the application data records.
#[test]
#[allow(clippy::too_many_lines)]
fn rfc8448_resumption_byte_for_byte() {
    use rfc8448_resumption as r;
    use tlskit::resume::{KdfHash, NewSessionTicket, Ticket13};
    use tlskit::tls13::{EarlyDataStatus, PskConfig, ResumeConfig};

    let trace_ch = unhex(r::RFC8448_RESUMPTION_CLIENT_HELLO);
    assert_eq!(trace_ch.len(), 512);
    // The ticket of section 3 (205-octet message, its early_data extension allows 1024 octets), received 6 ms before.
    let nst_msg = unhex(r::RFC8448_NST);
    let (nst, max_early) = NewSessionTicket::decode_with_early_data(&nst_msg[4..]).unwrap();
    assert_eq!(max_early, Some(1024));
    let ticket = Ticket13::new(
        &nst,
        &unhex(r::RFC8448_RESUMPTION_SECRET),
        KdfHash::Sha256,
        0x1301,
        "server",
        1_000_000,
    )
    .unwrap()
    .unwrap()
    .with_early_data(1024, None);
    assert_eq!(ticket.psk(), unhex(r::RFC8448_PSK));
    let mut cfg = trace_config(false, false, false);
    cfg.extensions.push(ClientExtension::Raw {
        typ: 21,
        data: vec![0; 87],
    });
    // The extension list of the trace puts early_data right after key_share.
    let at = cfg
        .extensions
        .iter()
        .position(|e| matches!(e, ClientExtension::KeyShare))
        .unwrap();
    cfg.extensions.insert(at + 1, ClientExtension::EarlyData);
    let inp = ClientInputs {
        random: arr32(&trace_ch[6..38]),
        legacy_session_id: Vec::new(),
        x25519_secret: Some(arr32(&unhex(r::CLIENT_X25519_PRIVATE))),
        p256_secret: None,
        p384_secret: None,
    };
    let now = 1_000_006;
    let mut c = Client::new_with_psks(
        cfg,
        inp,
        auth(),
        ResumeConfig {
            ticket: Some(ticket),
            now_ms: now,
            store_tickets: true,
        },
        PskConfig {
            early_data: true,
            ..PskConfig::default()
        },
    )
    .expect("new");
    assert_eq!(c.early_data_status(), EarlyDataStatus::Offered);

    // The first flight: the record of the trace (version 0x0301, 512 octets of ClientHello).
    let mut want = vec![0x16, 0x03, 0x01, 0x02, 0x00];
    want.extend_from_slice(&trace_ch);
    assert_eq!(
        c.take_output(),
        want,
        "ClientHello with early_data and the trace's binder"
    );
    // The binder is the independent chain's too (the label is `res binder`, a ticket).
    assert_eq!(
        trace_ch[trace_ch.len() - 32..],
        ref_binder(&unhex(r::RFC8448_PSK), &trace_ch[..trace_ch.len() - 35])[..]
    );
    // The early secrets and the 0-RTT record.
    let s = c.handshake().secrets();
    assert_eq!(
        s.client_early_traffic_secret().unwrap(),
        unhex(r::CLIENT_EARLY_TRAFFIC_SECRET)
    );
    assert_eq!(
        s.early_exporter_secret().unwrap(),
        unhex(r::EARLY_EXPORTER_SECRET)
    );
    c.send_early_data(&[0x41, 0x42, 0x43, 0x44, 0x45, 0x46])
        .unwrap();
    assert_eq!(c.take_output(), unhex(r::EARLY_DATA_RECORD));
    // More than the 1024 octets of the ticket cannot be sent.
    assert!(c.send_early_data(&[0u8; 1019]).is_err());
    assert!(c.take_output().is_empty(), "a refused write sends nothing");

    // The server's ServerHello record and its protected flight (EncryptedExtensions with early_data, Finished).
    let mut sh_rec = vec![0x16, 0x03, 0x03, 0x00, 0x60];
    sh_rec.extend_from_slice(&unhex(r::SERVER_HELLO));
    c.handle_input_at(&sh_rec, now).unwrap();
    let secrets = c.handshake().secrets();
    assert_eq!(secrets.early_secret().unwrap(), unhex(r::EARLY_SECRET));
    assert_eq!(
        secrets.handshake_secret().unwrap(),
        unhex(r::HANDSHAKE_SECRET)
    );
    assert_eq!(
        secrets.client_handshake_traffic_secret().unwrap(),
        unhex(r::CLIENT_HANDSHAKE_TRAFFIC_SECRET),
        "the transcript includes the early_data extension"
    );
    assert_eq!(
        c.early_data_status(),
        EarlyDataStatus::Offered,
        "not decided before EncryptedExtensions"
    );
    assert_eq!(c.take_output(), Vec::<u8>::new());
    c.handle_input_at(&unhex(r::SERVER_FLIGHT_RECORD), now)
        .unwrap();
    assert_eq!(c.early_data_status(), EarlyDataStatus::Accepted);
    assert!(c.is_connected());
    // EndOfEarlyData under the early keys, then the Finished under the handshake keys.
    let mut want = unhex(r::END_OF_EARLY_DATA_RECORD);
    want.extend_from_slice(&unhex(r::CLIENT_FINISHED_RECORD));
    assert_eq!(c.take_output(), want);
    assert_eq!(
        c.handshake().secrets().resumption_secret().unwrap(),
        unhex(r::RESUMPTION_SECRET_2),
        "the resumption secret covers the EndOfEarlyData"
    );
    assert!(
        c.send_early_data(b"late").is_err(),
        "no early data after EndOfEarlyData"
    );
    // Application data both ways, from the trace.
    let payload: Vec<u8> = (0u8..50).collect();
    c.send_application_data(&payload).unwrap();
    assert_eq!(c.take_output(), unhex(r::CLIENT_APP_RECORD));
    c.handle_input_at(&unhex(r::SERVER_APP_RECORD), now)
        .unwrap();
    let mut got = Vec::new();
    while let Some(e) = c.poll_event() {
        if let Event::ApplicationData(d) = e {
            got.extend(d);
        }
    }
    assert_eq!(got, payload);
}
